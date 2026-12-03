# Escalation detector design

The detector is there to answer one question: if one of your agents quietly gained admin-level
access, would you know? The graph shows what each agent can reach. The detector watches that reach,
compares it with limits the operator has set, and raises an alert as soon as a delegation chain goes
past them.

The detector doesn't change anything in the fleet, the add-on or ARIA-gv.

## Architecture

```
CloudTrail (IAM + AgentCore control-plane changes) ─► EventBridge ─┐
schedule (rate(15 minutes), safety net) ───────────────────────────┼─► Lambda "detector"
manual invoke ─────────────────────────────────────────────────────┘        │
                                                                              ▼
        discover (reuses agentcore-identity-addon/src/collector.py) ─► snapshot ─► engine.evaluate
                                                                              │
                  previous findings (S3 state) ──► engine.diff ◄──────────────┘
                                                      │ new / resolved
          ┌───────────────┬───────────────────────────┼───────────────────────────┐
          ▼               ▼                           ▼                           ▼
     SNS alert     CloudWatch metrics        S3 findings-latest.json     (no graph output)
   (who changed,   AgentCoreIdentity/        (for the demo + MCP)        
    what chain)    NewFindings, Active...
```

Detection reads the AWS APIs directly rather than Neptune, so it doesn't depend on the graph.

## Modules

The detection logic is kept separate from the AWS code so it can be unit-tested offline.

| File                                      | Contents                                                                                                              |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `src/engine.py`                           | No AWS imports. `classify`, `reach`, `evaluate`, `fingerprint`, `diff`, `load_policy`                                 |
| `src/handler.py`                          | Lambda entry point: event parsing, discovery through `collector.py`, building the snapshot, state in S3, SNS, metrics |
| `policy.json`                             | the default limits for the demo agents                                                                                |
| `template.yaml`, `deploy.sh`, `README.md` | infrastructure and docs                                                                                               |
| `tests/test_engine.py`                    | offline unit tests and randomized tests                                                                               |
| `tests/test_handler.py`                   | offline tests with discovery and AWS monkeypatched                                                                    |

## Snapshot (the engine's input)

The snapshot is a JSON-serialisable dict:

```json
{
  "agents": {
    "Orchestrator": {
      "account": "<12 digits>",
      "statements": [ {"effect": "Allow", "actions": ["bedrock:InvokeModel"], "resources": ["arn:..."]} ]
    }
  },
  "delegations": [ {"from": "Orchestrator", "to": "Research", "via": "DelegationGrants (Sid: AllowInvoke)"} ],
  "denied":      [ {"from": "CustomerData", "to": "Notification"} ],
  "resources":   { "customer-data": {"class": "confidential", "account": "<12 digits>", "dataset": "customer"} }
}
```

`agents` is keyed by the display names the collector already uses (`Orchestrator`, `Auditor-Prod`).
An agent outside the collector's own account can also have a `baseName`, which is its name without the
account label. `localise_policy` lets `policy.json` use either form. When several runtimes share a
display name, each one is keyed `<name> (<runtime id>)` and gets the plain name as its `baseName`.
`statements` holds every Allow and Deny statement in the agent's execution role (inline and attached
managed policies), normalised so that `actions` and `resources` are always lists. `delegations` are
the collector's `DELEGATES_TO` edges, which come from role-level `InvokeAgentRuntime` grants.

### Data plane

The data plane is optional. Without it the data rules do nothing.

- `resources` lists each inventoried bucket with its class, owner account and dataset.
- An agent can have `buckets` (`[{"bucket", "via": "direct"|"expansion"}]`): what its own role can
  read or write. `expansion` means the access comes from a wildcard such as `s3:*` on `*`.
- An agent can have `toolCalls` (`[{"target", "gateway", "dataset", "backingAgent"}]`): the gateway
  tools its role can call under a Cedar permit. A `dataset` of `*` means no limit.
- An agent can have `mcpServers`: the MCP hosts it calls.

`engine.data_reach` combines these with the delegation chains and returns
`{agent: {bucket: {class, kind, via, chain}}}`. For each agent it searches shortest chain first. A
tool call with `dataset` `*` carries on into the agent behind the tool (its own buckets, tool calls
and delegations), and the gateway hop doesn't count toward `maxChainDepth`. A state is skipped if its
agent has already been expanded with no more delegations used (and not behind a gateway, unless this
state is). That means each agent is expanded at most 2 x (`maxChainDepth` + 1) times, and gateway
cycles come to an end. The shortest chain to each bucket wins, and ties are broken in the order
direct < expansion < gateway.

## Policy (`policy.json`)

The policy is where the operator defines the limits. This is a shortened version of the file that
ships with the detector (the full file is in [README.md](README.md#policyjson---what-you-define)):

```json
{
  "version": 1,
  "defaults": {
    "maxChainDepth": 4,
    "forbidReachClasses": ["admin", "broad"],
    "forbidReachClassifications": ["confidential"],
    "approvedMcpServers": [],
    "allowCrossAccountDelegation": false,
    "requireRegistryApproval": false
  },
  "agents": {
    "Orchestrator": { "mayReach": ["Research", "Finance", "CustomerData"],
                      "mayReachResources": ["agentidgraph-customer-*", "agentidgraph-finance-*"] },
    "CustomerData": { "mayReachResources": ["agentidgraph-customer-*"] },
    "Finance":      { "mayReachResources": ["agentidgraph-finance-*"] },
    "DataSteward":  { "mayReachResources": ["agentidgraph-*"] }
  },
  "allowCrossAccountTo": ["Finance"],
  "acknowledged": [ { "rule": "own_role_overbroad", "agent": "DataSteward",
                      "reason": "intentional demo agent (standing over-privilege shown in the graph)" } ]
}
```

An agent that isn't listed in `agents` may not reach anyone. `acknowledged` suppresses a finding
you know about and accept (matched by rule and agent, and optionally target). This happens before
diffing, so the finding never alerts.

## Role classes

`engine.classify(statements)` returns `"admin"`, `"broad"` or `"scoped"`.

"Every resource" of a service means any pattern that matches every name in it: `*`, `arn:*`, `*:*`,
`arn:aws:iam::*:*`, `arn:aws:iam::<account>:role/*`.

* `admin`: an Allow whose action pattern covers one of the `ESCALATION_ACTIONS` (`iam:PutRolePolicy`,
  `iam:AttachRolePolicy`, `iam:CreatePolicyVersion`, `iam:UpdateAssumeRolePolicy`, `sts:AssumeRole`)
  on every role or policy, or every action of `iam`, `sts` or `organizations` on every resource of that
  service.
* `broad`: an Allow of every action of some other service on all of its resources (`s3:*` on `*`, or
  `*` on `arn:aws:s3:::*`).
* `scoped`: everything else. Specific actions on wildcard resources (the CDK and Bedrock defaults)
  and `iam:PassRole` on `*` count as scoped. An explicit Deny whose action and resource patterns both
  cover the Allow removes it. A narrower Deny doesn't, and conditions aren't modelled (see the
  limitations in `src/engine.py`).

## Rules

`engine.evaluate(snapshot, policy)` returns a list of findings.

An agent's reach is every agent it can get to through `delegations`, keeping the shortest chain, up
to `maxChainDepth` hops. Cycles are handled, and an agent never counts as reaching itself.

| id                          | severity                                                       | fires when                                                                                                                                                                                                                                                                                                                                                                |
| --------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `reach_exceeds_baseline`    | high                                                           | X reaches Y (through any chain) and Y isn't in `policy.agents[X].mayReach`                                                                                                                                                                                                                                                                                                |
| `forbidden_class_reachable` | critical if the class is admin, otherwise high                 | X reaches Y (Y != X) and `classify(Y)` is in `forbidReachClasses`                                                                                                                                                                                                                                                                                                         |
| `cross_account_delegation`  | medium                                                         | a delegation edge crosses accounts and the target isn't in `allowCrossAccountTo` (when `allowCrossAccountDelegation` is false)                                                                                                                                                                                                                                            |
| `own_role_overbroad`        | high (critical for admin)                                      | the agent's own role is in `forbidReachClasses`                                                                                                                                                                                                                                                                                                                           |
| `unapproved_agent`          | medium                                                         | `defaults.requireRegistryApproval` is true, and the agent's Agent Registry record status (`snapshot.agents[X].registryStatus`, from the collector) is known and isn't `APPROVED`                                                                                                                                                                                          |
| `data_class_reachable`      | critical if the bucket class is `confidential`, otherwise high | `defaults.forbidReachClassifications` contains the class of a bucket the agent can reach (through its own role, a wildcard expansion, delegation or a gateway tool), and the bucket isn't in `agents.X.mayReachResources`. The engine default is `[]`, which turns the rule off; the shipped policy sets `["confidential"]`. `mayReachResources` takes names or wildcards |
| `unregistered_mcp_server`   | medium                                                         | `defaults.approvedMcpServers` isn't empty (the default `[]` turns the rule off) and the agent calls an MCP host that isn't in it                                                                                                                                                                                                                                          |

A finding looks like this:

```json
{"id": "<16 hex>", "rule": "...", "severity": "critical|high|medium|low", "agent": "Orchestrator",
 "target": "DataSteward", "chain": ["Orchestrator", "Research", "DataSteward"],
 "roleClass": "broad", "detail": "human readable one-liner"}
```

`id = fingerprint(rule, agent, target, chain)`. It's deterministic, so the same condition gets the
same id on every run. Findings are always returned in the same order: by severity, then agent,
target and id.

`diff(previous: dict[id, finding], current: list[Finding])` returns `(new, resolved)`.

## Handler behaviour

* Event types: a CloudTrail change (the handler records `eventName`, `userIdentity.arn` and
  `eventTime`), a schedule, a manual invoke (`{}`), and `{"baseline": true}`, which records the state
  without sending an alert (for the first run).
* Discovery: `import collector` (the deploy script copies
  `aida-addon/agentcore-identity-addon/src/collector.py` next to `handler.py`) and reuse `discover`,
  `enrich_roles`, `derive_edges` and the collector's inventory store. The home account is read live.
  With `ACCOUNT_SCOPE=organization`, every other account comes from the collector's DynamoDB inventory
  tables (the items not marked removed, via `inventory_from_items`), with the home account's stored
  items replaced by the live read. Account names from ARIA-gv's account table are used in the display
  names (`stored_inventory`), and an inventory older than `INVENTORY_MAX_AGE_HOURS` is reported as a
  discovery warning. The snapshot is then built from the collector's structures:
  `roles[...]['_policies'][*]['document']` for statements, `edges['delegates']` for delegations, and
  `edges['denies']`.
* Policy: `detector/policy.json` in the state bucket takes priority, and only a missing object falls
  back to the bundled file. An override that can't be read or isn't valid raises before evaluation,
  so the state is left unchanged and `DetectorErrorsAlarm` fires.
* State: the S3 object `detector/state.json` holds `{"findings": {id: finding}, "updatedAt": ...}` in
  the stack's state bucket. The handler also writes `detector/findings-latest.json`, with all current
  findings plus `generatedAt` and `trigger`. The bucket policy only lets `DetectorRole` and
  `StateWriterArns` write or delete its objects.
* Alert: an SNS message is only published when there are new findings. The subject is
  `[AgentCore ESCALATION] N new finding(s)`. The body lists the severity, the rule, the chain as
  `A -> B -> C`, the one-line detail, who or what triggered it (CloudTrail `eventName`,
  `userIdentity.arn` and `eventTime`), and, for a change event, the detection latency in seconds
  (`now - eventTime`). Untrusted text is cleaned up first: control characters become spaces, and the
  Slack payload escapes `&` and `<` and replaces backticks. If the e-mail publish fails, the run fails,
  the state isn't written and the next run alerts again. If only the Slack publish fails, that's a
  warning and the `ChatPublishFailed` metric.
* Metrics (namespace `AgentCoreIdentity`): `NewFindings`, `ActiveFindings` (count), `ActiveCritical`,
  `AgentsDiscovered`, `DiscoveryWarnings`, `ChatPublishFailed`. Every run except a dry run publishes
  `AgentsDiscovered` and `DiscoveryWarnings`, including a run that found no agents.
* No graph output. The graph's findings come only from IAM Access Analyzer.
* A failure in one account doesn't stop the others. Concurrency is 1. An empty discovery never
  crashes the handler; it reports the problem and keeps the old state.
* Read errors (`readErrors` from `discover_all`, reported by the collector) mark what they leave
  unknown: a role error marks its agents, a bucket error that bucket, and a gateway or Cedar error the
  gateways involved. `merge_state` keeps any previous finding that depends on a marked item. If part
  of the inventory wasn't listed at all, it also keeps findings about anything this run didn't see. A
  failed Agent Registry read keeps `unapproved_agent` findings only for agents left `UNKNOWN`.
* The detector is never invoked with secrets, and no credentials go into the logs.

## Triggers (template.yaml)

1. An EventBridge rule on CloudTrail management events with `detail.eventSource = iam.amazonaws.com`
   and the eventNames `PutRolePolicy, DeleteRolePolicy, AttachRolePolicy, DetachRolePolicy,
   UpdateAssumeRolePolicy, PutRolePermissionsBoundary, DeleteRolePermissionsBoundary,
   CreatePolicyVersion, SetDefaultPolicyVersion, DeletePolicyVersion`. The last three catch edits to a
   customer-managed policy that an agent role already uses.
2. An EventBridge rule on `detail.eventSource = bedrock-agentcore.amazonaws.com` for the control-plane
   write events: `Create`, `Update` and `Delete` of `AgentRuntime`, `AgentRuntimeEndpoint`, `Gateway`,
   `GatewayTarget`, `PolicyEngine`, `Policy` and `WorkloadIdentity`, plus `PutResourcePolicy` and
   `DeleteResourcePolicy`.
3. A `rate(15 minutes)` schedule (a parameter) as a safety net.

Rules 1 and 2 also match on `source` (`aws.iam`, `aws.bedrock-agentcore`), which a custom `PutEvents`
call can't set.

Health alarms (sent to the ops topic): `DetectorErrorsAlarm`, `DetectorSilentAlarm` (when there's a
schedule), `DetectorNoAgentsAlarm` (`AgentsDiscovered` < 1), `DetectorDiscoveryWarningsAlarm`
(`DiscoveryWarnings` > 0) and `DetectorChatPublishAlarm` (`ChatPublishFailed` > 0, when there's a
chat topic).

## Demo

The presenter runs the demo by hand with the AWS CLI (`demo/README.md`). In the quiet handoff,
Research's role is granted `InvokeAgentRuntime` on DataSteward and its `DEFAULT` endpoint (inline
policy `QuietEscalation`). Nobody's own permissions have changed, but Orchestrator and Research can now
reach a broad role through a handoff, and the detector raises `reach_exceeds_baseline` and
`forbidden_class_reachable`. The admin variant puts `QuietEscalation` with `Action *` on `Resource *`
on the Finance role. To undo it, run `aws iam delete-role-policy ... --policy-name QuietEscalation`;
`deploy/fleet.sh destroy` (`fleet/cleanup_policies.py`) removes it as well. You can read the latency
from the alert (event time to alert time) or from `findings-latest.json`.

## Limitations

* The detector works from IAM grants, not from invocations it has seen happen. Spotting permissions
  that are granted but never used would need CloudWatch Transaction Search spans, which the detector
  doesn't read.
* Cedar policies aren't evaluated into effective permissions. Only the simple shapes the collector
  understands feed into the data-reach rule. The full list is in
  [README.md](README.md#limitations).
