# AgentCore escalation detector

*"If one of your agents quietly gained admin-level access, would you know?"*

The ARIA graph shows what your agents can reach. The detector watches that reach, checks it against the limits you set in `policy.json`, and raises an alert as soon as a delegation chain goes past them. A typical case is an agent that can suddenly reach a role with broad or admin permissions through a handoff. The alert usually arrives within seconds of the IAM or AgentCore change that caused it. Alerts go out through Amazon SNS, by e-mail, and also to the shared Slack channel if you've set up [Slack alerts](../../deploy/README.md#slack-alerts-and-the-notification-agent).

You can run it in one of two ways:

- as a nested stack of the observer stack (`aria-agentcore`), by setting `DETECTOR=true` for `deploy/fleet.sh apply` or `detector.deploy: true` for `aida-addon/deploy.sh`
- as the stand-alone stack `aria-agentcore-escalation-detector`, which `./deploy.sh` in this directory creates

Either way, it doesn't change anything in the fleet, the add-on or ARIA-gv.

## Architecture

```
CloudTrail (IAM + AgentCore control-plane changes) --> EventBridge --+
schedule (rate(15 minutes), safety net) ------------------------------+--> Lambda "detector"
manual invoke / {"baseline": true} -----------------------------------+        |
                                                                                v
   discover (reuses agentcore-identity-addon/src/collector.py) --> snapshot --> engine.evaluate(policy.json)
                                                                                |
              previous findings (S3 state) --> engine.diff <--------------------+
                                                  | new / resolved
        +----------------+------------------------+--------------------------+
        v                v                        v                          v
   SNS alert      CloudWatch metrics      S3 findings-latest.json     (nothing: no graph output)
 (who changed,   AgentCoreIdentity/       (for the demo + MCP)        
  what chain)    NewFindings, ...
```

* Detection reads the AWS APIs directly (the AgentCore control plane and IAM), not Neptune. So the detector never depends on the graph, and the graph reload delay never holds up an alert.
* `src/engine.py` is pure logic (standard library only, unit-tested offline). `src/handler.py` is the Lambda function: event parsing, discovery, S3 state, SNS and metrics.
* Discovery uses the add-on's `collector.py` as it is (the entry point to the add-on's `aida/` package). `deploy.sh` copies both into the deployment zip next to `handler.py`, along with the AWS SDK version pinned in `aida-addon/lambda-requirements.txt`. Display names are the same as in the graph (`Orchestrator`, or `Auditor-Prod` with the name of the agent's account).

### What gets created

| Resource | Notes |
| --- | --- |
| S3 state bucket | Private, SSE-S3, public access blocked, versioning on, TLS only. Holds `detector/state.json`, `detector/findings-latest.json` and the live `detector/policy.json`. Only the detector's role and the principals in `StateWriterArns` can write or delete objects, because a forged policy or state file would silence the alerts. The bucket is kept when the stack is deleted, so you have to delete it yourself |
| SNS alert topic (plus optional e-mail) | `AgentCore escalation alerts`: the findings. Encrypted with the AWS managed SNS key |
| SNS health topic (plus the same e-mail) | `AgentCore detector health`: the detector's own alarms, with no findings. Encrypted with `DetectorKey`, whose key policy lets this stack's alarms use it (CloudWatch alarms can't publish to a topic encrypted with the AWS managed key) |
| SQS dead-letter queue | SSE-KMS with `DetectorKey`, 14-day retention. Holds runs that still failed after the 2 asynchronous retries. Reading or redriving them needs `kms:Decrypt` on `DetectorKey` |
| Up to 5 CloudWatch alarms | `DetectorErrorsAlarm`: the function raised an error in a 15-minute period. `DetectorSilentAlarm` (only with a schedule): no run for an hour. `DetectorNoAgentsAlarm`: a run found no agents to watch. `DetectorDiscoveryWarningsAlarm`: a run couldn't read part of the inventory. `DetectorChatPublishAlarm` (only with `ChatTopicArn`): an alert couldn't be published to Slack. They all notify the health topic |
| Lambda `<stack>-detector` | python3.13, arm64, 120 s, 512 MB, reserved concurrency 1 (so runs never overlap). The environment and the log group (30-day retention) are encrypted with `DetectorKey` |
| IAM role | Least privilege, under the IAM path `/aria-agentcore/`. See [The detector's IAM role](#the-detectors-iam-role) below |
| KMS key `DetectorKey` | Customer managed, with rotation. It encrypts the log group, the function's environment, the health topic and the dead-letter queue. Its key policy grants it to this account's IAM, to CloudWatch Logs for the detector's log group only, and to this stack's CloudWatch alarms for the health topic. It's deleted with the stack, after a 7-day waiting period. The state bucket uses SSE-S3 and the alert topic uses the AWS managed key `aws/sns` |
| 3 EventBridge rules | The IAM change rule, the AgentCore control-plane rule and the schedule (see [Triggers](#triggers)) |

#### The detector's IAM role

The role sits under the IAM path `/aria-agentcore/`. That path is kept from earlier versions; the detector doesn't assume a role in any other account. The role can:

- read AgentCore, Agent Registry and IAM in this account (with `"*"` only on the List actions that have no resource type)
- list S3 buckets, and read the tags and policies of this account's buckets (the data inventory)
- `s3:GetObject` / `PutObject` on `detector/*` in the state bucket only
- `sns:Publish` on the alert topic only, plus the Slack topic when one is set
- `sqs:SendMessage` on the dead-letter queue only
- use `DetectorKey` through SQS only (`kms:GenerateDataKey`, `Decrypt`, for the queue) and through CloudWatch Logs only (`kms:Encrypt`, `Decrypt`, `GenerateDataKey`, for its log group)
- when `ChatTopicArn` is set, `kms:GenerateDataKey` and `kms:Decrypt` through SNS only, on any key in the Slack topic's account and region (in practice, the topic's key)
- `cloudwatch:PutMetricData` in the `AgentCoreIdentity` namespace only
- with `AccountScope` organization, `dynamodb:Scan` on ARIA-gv's account table and on the add-on's inventory tables (`InventoryTablePrefix*`), and their key through DynamoDB only

To read the detector's log, or to read or redrive the dead-letter queue, a principal needs `kms:Decrypt` on `DetectorKey` in its IAM policy (`ReadOnlyAccess` doesn't include it). The key policy of the Slack topic ([Slack](../../deploy/README.md#slack-alerts-and-the-notification-agent)) names accounts, not roles, so the detector's role gets the topic's key in its own IAM policy (`ChatTopicKeyThroughSns`), even when the topic is in the same account.

## Deploy

Prerequisites:

- The fleet is deployed ([deploy/README.md](../../deploy/README.md)). The detector watches the runtimes whose name starts with the name prefix. The stand-alone `deploy.sh` and `deploy/fleet.sh apply` set `NAME_PREFIX=AgentIdGraph`, which matches all three projects. `aida-addon/deploy.sh` on its own defaults to `""`, meaning every runtime in the account, including ARIA-gv's own MCP runtime, so set `collector.namePrefix: AgentIdGraph` in `aida-addon/deploy-config.yaml` there. Use a different prefix if your runtimes are named differently.
- Deploy it in the observer account and region, alongside the add-on. With `ACCOUNT_SCOPE=organization` (the default), each run reads the observer account through the AWS APIs, and every other account in the organization from the add-on collector's DynamoDB inventory tables (`INVENTORY_TABLE_PREFIX`, default `AriaAgentCore`), as the last `AidaStateMachine` run saw it ([Organization scope](../agentcore-identity-addon/README.md#organization-scope-which-accounts-the-collector-reads)). It doesn't assume a role in any other account, and a run stays short however many accounts the organization has. The catch is that a change in another account only reaches the detector after the next collector run, so schedule the collector to suit (hourly, for example). A run warns (`DiscoveryWarnings`) when the newest inventory item is older than `InventoryMaxAgeHours` (default 26). Agents in other accounts are labelled with the account names from ARIA-gv's account table. Give the detector the same scope as the add-on. `ACCOUNT_SCOPE=account` only watches the observer account.
- A CloudTrail trail that's logging in the observer account. EventBridge only receives `AWS API Call via CloudTrail` events while a trail is logging ([EventBridge documentation](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html)). For IAM changes the trail must cover `us-east-1`, so use a multi-Region trail or an organization trail. The stack doesn't create a trail. Without one the detector still runs, but only on its 15-minute schedule.
- The change-event rules only see the observer account's own CloudTrail events. Changes in other accounts are picked up once the collector has inventoried them, not within seconds. (In single-account mode, every change is in the observer account.)
- Use `us-east-1` if you want alerts within seconds. IAM is a global service and its CloudTrail events only reach EventBridge there. In any other region, IAM changes are only caught by the 15-minute schedule (the stand-alone `deploy.sh` warns you about this).
- A checkout of this repository. `deploy.sh` copies `aida-addon/agentcore-identity-addon/src/collector.py` and the `aida/` package next to it into the Lambda package. The stand-alone stack doesn't need ARIA-gv or the add-on to be deployed, because the detector reads AgentCore and IAM directly and writes nothing to the graph.
- AWS CLI v2, `zip`, `python3` 3.10 or newer with pip on your `PATH` and access to PyPI (the deploy scripts install the AWS SDK version pinned in `aida-addon/lambda-requirements.txt` into the zip), and credentials for the account whose agents you want to watch.

**In the observer stack.** Set `DETECTOR=true` (and `ALERT_EMAIL`) when you run `deploy/fleet.sh apply`, or set `detector.deploy: true` (and `detector.alertEmail`) in `aida-addon/deploy-config.yaml` for `aida-addon/deploy.sh` ([deploy/README.md](../../deploy/README.md#deploysh-the-observer)). `aida-addon/deploy.sh` doesn't read these settings back from the stack, so keep them in the file, or a re-run will remove the detector. `aida-addon/deploy.sh` has no `--baseline` flag, so record the baseline straight after the deploy by invoking the function (stack output `DetectorFunctionName`) once:

```bash
aws lambda invoke --function-name <DetectorFunctionName> --payload '{"baseline": true}' \
  --cli-binary-format raw-in-base64-out out.json && cat out.json
```

**Stand-alone.** From the repository root:

```bash
cd aida-addon/agentcore-identity-detector
./deploy.sh --help
DRY_RUN=1 AWS_PROFILE=<profile> AWS_REGION=<region> ./deploy.sh      # prints the plan, no AWS changes
ALERT_EMAIL=<your-email> AWS_PROFILE=<profile> AWS_REGION=<region> ./deploy.sh --baseline
```

The alert address goes in the environment variable `ALERT_EMAIL`; there's no flag for it. If you leave it out the stack still works, but nobody gets e-mail. You can add subscriptions to the SNS topics (stack outputs `AlertTopicArn` and `OpsTopicArn`) later. `deploy.sh` packages `handler.py`, `engine.py`, `policy.json`, the collector and the pinned AWS SDK, creates the source bucket `aria-agentcore-detector-src-<account-id>-<region>` if it doesn't exist, deploys the stack, refreshes the Lambda code, and prints the function name, topic and state bucket.

**Confirm both subscriptions.** With `ALERT_EMAIL` set, AWS sends two messages with a confirmation link: one from `AgentCore escalation alerts` (the alert topic) and one from `AgentCore detector health` (the health topic). Click both links. An unconfirmed subscription receives nothing, so you'd get no alerts from the alert topic, and no alarm from the health topic if the detector fails or stops running.

**Why `--baseline`.** On a new stack the detector has no recorded state, so its first normal run would alert on every finding that already exists. `--baseline` invokes it once with `{"baseline": true}`. That records today's findings as the starting state without sending an alert, so you only hear about changes from then on. `--invoke` runs a normal pass instead (new findings do alert). Re-running `deploy.sh` without `--baseline` keeps the recorded state. The other flags are `--help`, and `--debug` / `--debug-log-file <path>` to show (and save) the AWS CLI output that's normally hidden.

Environment variables for the stand-alone `deploy.sh` are all optional. Any you don't set keep their value from the deployed stack, except `SOURCE_BUCKET`, `COLLECTOR_SRC`, `POLICY_FILE` and `STATE_WRITER_ARNS`. Set one to `""` to clear it.

| Variable | CloudFormation parameter | Default | Meaning |
| --- | --- | --- | --- |
| `NAME_PREFIX` | `NamePrefix` | `AgentIdGraph` | only watch runtimes whose name starts with this (`""` means all) |
| `SCHEDULE` | `ScheduleExpression` | `rate(15 minutes)` | safety-net schedule (`""` means change events only) |
| `ALERT_EMAIL` | `AlertEmail` | none | subscribes this address to the alert and health topics (you need to confirm both e-mails) |
| `ACCOUNT_SCOPE` | `AccountScope` | `organization` | `organization`: this account live, the other accounts from the collector's inventory tables. `account`: this account only |
| `INVENTORY_TABLE_PREFIX` / `ACCOUNTS_TABLE` | `InventoryTablePrefix` / `AriaAccountsTable` | `AriaAgentCore` / `AriaIdCAccounts` | the collector's inventory tables, and ARIA-gv's account table, whose account names label the agents in `policy.json` |
| `STACK_NAME` | - | `aria-agentcore-escalation-detector` | |
| `SOURCE_BUCKET` | `SourceBucket` | `aria-agentcore-detector-src-<account>-<region>` | created if it doesn't exist |
| `COLLECTOR_SRC` | - | `../agentcore-identity-addon/src/collector.py` | the collector to package |
| `POLICY_FILE` | - | `policy.json` | the limits to package into the zip (see `policy.json` below) |
| `STATE_WRITER_ARNS` | `StateWriterArns` | the caller of `deploy.sh` | comma-separated principal ARNs (no spaces), besides the detector, that may write to the state bucket, for example to upload `detector/policy.json`. Name a role by its role ARN, including its path; for an assumed-role caller, `deploy.sh` looks that up with `iam:GetRole`. `""` means only the detector. This isn't reused from the stack; each deploy uses its own caller |

Stack outputs: `DetectorFunctionName`, `AlertTopicArn`, `OpsTopicArn` (the health topic), `DeadLetterQueueUrl`, `StateBucketName` and `DetectorRoleArn`. The role is under the IAM path `/aria-agentcore/`, which `cross-account-read-role.yaml` trusts, so there's nothing to pass to the read roles. Deploy them with `TrustedAccountId` set to this account.

Stack parameters you don't pass to `deploy.sh` keep their value from the existing stack, so re-running it to ship a new `policy.json` never drops your e-mail, accounts or export settings.

Re-running upgrades or reapplies the existing stack in place. The script also recovers a stack that can't be updated in its current state: it waits for a running operation to finish, continues an `UPDATE_ROLLBACK_FAILED` rollback, and deletes and re-creates a `ROLLBACK_COMPLETE` stack (a failed first create with no resources). `ROLLBACK_FAILED` and `DELETE_FAILED` stop with instructions, because they need fixing by hand.

### Triggers

1. **IAM changes.** An EventBridge rule on CloudTrail management events with `detail.eventSource = iam.amazonaws.com` and the eventNames `PutRolePolicy, DeleteRolePolicy, AttachRolePolicy, DetachRolePolicy, UpdateAssumeRolePolicy, PutRolePermissionsBoundary, DeleteRolePermissionsBoundary`, plus `CreatePolicyVersion, SetDefaultPolicyVersion, DeletePolicyVersion` (edits to a customer-managed policy that an agent role already uses). IAM is global, and its CloudTrail events only go to the default bus in us-east-1, so deploy in us-east-1. `deploy.sh` warns you if you don't, and elsewhere the schedule still catches IAM changes.
2. **AgentCore control plane.** `detail.eventSource = bedrock-agentcore.amazonaws.com`: `Create`, `Update` and `Delete` of `AgentRuntime`, `AgentRuntimeEndpoint`, `Gateway`, `GatewayTarget`, `PolicyEngine`, `Policy` and `WorkloadIdentity`, plus `PutResourcePolicy` / `DeleteResourcePolicy` (see [Limitations](#limitations)).
3. **Schedule.** A `rate(15 minutes)` safety net for anything the events miss.

Rules 1 and 2 need a CloudTrail trail that's logging, and they only see this account's own events (see the prerequisites under [Deploy](#deploy)). They also match on the event `source` (`aws.iam`, `aws.bedrock-agentcore`). `PutEvents` rejects a custom event with an `aws.` source, so nobody can invoke the detector with a forged event or put their own actor into an alert.

## `policy.json` - what you define

`policy.json` is where you say what's allowed. The deploy scripts package it into the Lambda zip. To package a different file, set `detector.policyFile` for `aida-addon/deploy.sh`, or the environment variable `POLICY_FILE` for `deploy/fleet.sh` and the stand-alone `deploy.sh`. A live copy in S3 overrides the packaged one without a redeploy (see [Change the limits without redeploying](#change-the-limits-without-redeploying)).

This is the file that ships with the detector:

```json
{
    "version": 1,
    "defaults": {
        "maxChainDepth": 4,
        "forbidReachClasses": [
            "admin",
            "broad"
        ],
        "forbidReachClassifications": [
            "confidential"
        ],
        "approvedMcpServers": [],
        "allowCrossAccountDelegation": false,
        "requireRegistryApproval": false
    },
    "agents": {
        "Orchestrator": {
            "mayReach": [
                "Research",
                "Finance",
                "CustomerData"
            ],
            "mayReachResources": [
                "agentidgraph-customer-*",
                "agentidgraph-finance-*"
            ]
        },
        "CustomerData": {
            "mayReachResources": [
                "agentidgraph-customer-*"
            ]
        },
        "Finance": {
            "mayReachResources": [
                "agentidgraph-finance-*"
            ]
        },
        "DataSteward": {
            "mayReachResources": [
                "agentidgraph-*"
            ]
        }
    },
    "allowCrossAccountTo": [
        "Finance"
    ],
    "acknowledged": [
        {
            "rule": "own_role_overbroad",
            "agent": "DataSteward",
            "reason": "intentional demo agent (standing over-privilege shown in the graph)"
        }
    ]
}
```

* `defaults.maxChainDepth`: the longest delegation chain to follow (cycles are handled).
* `defaults.forbidReachClasses`: role classes that no delegation chain, and no agent's own role, may reach: `admin` and `broad` (see [Role classes and rules](#role-classes-and-rules)).
* `defaults.forbidReachClassifications`: data classifications (the `data-classification` tag on an S3 bucket, for example `["confidential"]`) that no agent may reach, whether directly, through a wildcard grant such as `s3:*` on `*`, by delegation, or through a gateway tool that Cedar permits. The shipped policy sets `["confidential"]`; without the key, the data rule is off. While DataGW is open it flags Research (critical): `Research -> DataGW[dataset=*] -> DataSteward -> customer bucket`. After the Cedar fix, Research is limited to `research` (internal) and the finding resolves. A baseline taken while DataGW is open records this finding without an alert, so for the demo's live alert the order of baseline and reopen matters ([demo/README.md](../../demo/README.md#watching-the-detector)).
* `defaults.approvedMcpServers`: hosts (or URLs) of the MCP servers that agents may call directly (`AGENT_MCP_SERVERS`). The default is `[]`, which turns the rule off.
* `defaults.requireRegistryApproval`: `true` turns on the `unapproved_agent` rule, which alerts on an agent without an `APPROVED` AWS Agent Registry record. It's off by default (the Notification agent is deliberately left in `DRAFT`).
* `agents.<name>.mayReach`: the agents that `<name>` may reach through any chain. An agent that isn't listed in `agents` may not reach anyone.
* `agents.<name>.mayReachResources`: buckets that `<name>` may reach even though their class is forbidden (an allowlist). Use exact names or IAM-style wildcards (`*`, `?`), since bucket names include the account and region (`agentidgraph-customer-*`). The shipped policy allows each agent its own dataset (CustomerData `customer`, Finance `finance`), the steward everything (its broad role is the demo's standing over-privilege), and the Orchestrator whatever its specialists hold. Research gets nothing, so any path from Research to confidential data is a finding.
* `allowCrossAccountTo`: agents that a cross-account delegation may target. `defaults.allowCrossAccountDelegation: true` turns the `cross_account_delegation` rule off.
* `acknowledged`: findings you know about and accept (rule and agent, optionally `target`). They're removed before diffing, so they never alert and never show as active.

**Example: changing a limit.** To allow Research to hand off to DataSteward (a deliberate new workflow) and stop treating `broad` roles as forbidden:

```diff
   "defaults": {
     "maxChainDepth": 4,
-    "forbidReachClasses": ["admin", "broad"],
+    "forbidReachClasses": ["admin"],
     "allowCrossAccountDelegation": false
   },
   "agents": {
     "Orchestrator": {
-      "mayReach": ["Research", "Finance", "CustomerData"]
+      "mayReach": ["Research", "Finance", "CustomerData", "DataSteward"]
     },
+    "Research": {
+      "mayReach": ["DataSteward"]
+    },
     "Finance": {
```

Then upload the file as described below. Findings that no longer break the policy resolve on the next run. A stricter policy can create new findings, and those do alert (run a baseline if you want to accept them quietly). Undo this edit before you run the demo, or the handoff won't count as a violation any more.

### Change the limits without redeploying

On every run, the detector looks for its limits in two places, in this order:

1. the S3 object `detector/policy.json` in its state bucket (stack output `StateBucketName`). This is the live copy and it takes priority.
2. the `policy.json` bundled in the Lambda zip. This is the fallback, and it's only used when the S3 object doesn't exist.

If the S3 copy can't be read (access denied, throttling) or isn't a valid policy, the run fails before any finding is computed. The state stays as it was and `DetectorErrorsAlarm` fires. The result says which policy was used (`policySource`).

`aida-addon/deploy.sh` always packages `detector.policyFile` (default `aida-addon/agentcore-identity-detector/policy.json`) into the zip, and also uploads it to the S3 key if you set `detector.policyFile` explicitly (`POLICY_FILE` with `deploy/fleet.sh`). The stand-alone `./deploy.sh` only packages it, so while an S3 copy exists, redeploying the stand-alone stack doesn't change the limits in effect. To change the limits without redeploying, edit a copy and `aws s3 cp` it to that key. Delete the S3 object to go back to the bundled copy.

Only the detector's role and the principals in the stack parameter `StateWriterArns` can write or delete objects in the state bucket, so do the upload and the delete as one of them. Name a role by its role ARN with its path (`arn:aws:iam::<account-id>:role/<path>/<name>`), not by an assumed-role ARN. Both `aida-addon/deploy.sh` and the stand-alone `./deploy.sh` add their caller unless you list the writers yourself: `detector.stateWriterArns` in `aida-addon/deploy-config.yaml` for `aida-addon/deploy.sh` (a list; `[]` means only the detector), or `STATE_WRITER_ARNS` for `deploy/fleet.sh` and the stand-alone `./deploy.sh` (comma-separated, no spaces). Neither reuses the value from the stack; each deploy uses its own caller.

```bash
STACK=aria-agentcore    # the observer stack; aria-agentcore-escalation-detector for the stand-alone stack
STATE=$(aws cloudformation describe-stacks --stack-name "$STACK" \
  --query "Stacks[0].Outputs[?OutputKey=='StateBucketName'].OutputValue" --output text)
cp aida-addon/agentcore-identity-detector/policy.json policy.local.json       # git-ignored; keep your copy out of git
# edit policy.local.json
aws s3 cp policy.local.json "s3://$STATE/detector/policy.json"     # takes effect on the next run
aws s3 rm "s3://$STATE/detector/policy.json"                       # back to the bundled limits
```

### Role classes and rules

A resource pattern counts as every resource of a service if it matches any name in it: `*`, `arn:*`, `*:*`, `arn:aws:iam::*:*`, or `arn:aws:iam::<account-id>:role/*` (every role in one account). A pattern limited to some names (`role/agent-*`) doesn't.

* `admin`: an Allow whose action covers one of the escalation actions `iam:PutRolePolicy`, `iam:AttachRolePolicy`, `iam:CreatePolicyVersion`, `iam:UpdateAssumeRolePolicy` or `sts:AssumeRole` (for example `*`, `iam:*`, `iam:Put*` or `iam:Update*`) on every role or policy, or every action of `iam`, `sts` or `organizations` on every resource of that service.
* `broad`: an Allow of every action of some other service on all of its resources (`s3:*` on `*`, or `*` on `arn:aws:s3:::*`).
* `scoped`: everything else. That includes specific actions on `*` (the CDK and Bedrock defaults), wildcards on specific resources, and `iam:PassRole` on `*` by itself. (PassRole grants nothing without a service action that takes a role, and that combination isn't detected.)

| Rule | Severity | Fires when |
| --- | --- | --- |
| `reach_exceeds_baseline` | high | X reaches Y (through any chain) and Y isn't in `agents.X.mayReach` |
| `forbidden_class_reachable` | critical (admin) / high | X reaches Y and Y's role class is in `forbidReachClasses` |
| `cross_account_delegation` | medium | a delegation crosses accounts and the target isn't in `allowCrossAccountTo` |
| `own_role_overbroad` | critical (admin) / high | the agent's own role is in `forbidReachClasses` |
| `unapproved_agent` | medium | the agent's AWS Agent Registry record isn't `APPROVED`. Only when `defaults.requireRegistryApproval` is `true`; agents whose status is unknown are skipped |
| `data_class_reachable` | critical (`confidential`) / high | an agent can reach a bucket whose classification is in `forbidReachClassifications`, and the bucket isn't in `agents.<name>.mayReachResources` (see below). Off while `forbidReachClassifications` is empty |
| `unregistered_mcp_server` | medium | an agent calls an MCP server (`AGENT_MCP_SERVERS`) whose host isn't in `approvedMcpServers` (the target is the host). Off while the list is empty |

More on `data_class_reachable`:

- The finding's `target` is the bucket. Its `chain` is the agent chain, then (for a gateway tool) the hop such as `DataGW[dataset=research]`, then the bucket. The finding also has `dataClass`.
- The access can come from the agent's own role (a grant on the named bucket, or a wildcard such as `s3:*` on `*` expanded to every inventoried bucket), from delegation to an agent that has such a grant, or from gateway tools.
- A Cedar permit limited by `context.input.dataset` reaches the buckets holding that dataset. A permit with no limit reaches whatever the agent behind the tool reaches: its own grants, its tool calls, and the agents it delegates to, within the delegations left in `maxChainDepth`. The gateway hop itself doesn't count toward that limit.
- When several chains reach a bucket, the shortest one is shown.

### Data reach

The collector also inventories S3 buckets (tags and bucket policies, in every account it can read) and reads the gateways' Cedar policies. The handler adds these to the snapshot (`resources` maps bucket name to `{class, account, dataset}`, and each agent gets `buckets`, `toolCalls` and `mcpServers`; see `DESIGN.md`). It writes the computed `dataReach` (agent to bucket to class, kind and chain) to `detector/findings-latest.json`. The detector role needs `s3:ListAllMyBuckets`, `s3:GetBucketTagging` and `s3:GetBucketPolicy`, and so does the cross-account read role.

Agent names in `policy.json` can be either of these:

- the display name the collector shows (`Research-Prod`, including the name of the agent's account in ARIA-gv's account table). `DisplayStripPrefix` and `DisplayAccountSuffix` must match the add-on's settings.
- the plain name without the account label (`Research`), which stands for every agent with that name. A name that is exactly one agent's display name only means that agent, and an `agents` entry under an exact display name replaces the entries that plain names expand to.

The shipped `policy.json` uses plain names, so it works in single-account mode (no labels) and multi-account mode (labels).

Runtimes that share a display name (for example with `DisplayAccountSuffix=never` across accounts) are each named `<name> (<runtime id>)` and keep the plain name as their `baseName`, so a `policy.json` entry under the plain name still applies to them. They're also listed in a warning.

## What an alert looks like

The SNS subject is `[AgentCore ESCALATION] N new finding(s)`. Alerts are only sent for new findings: a condition that persists doesn't alert again, and a baseline run never alerts. The body looks like this:

```
AgentCore identity escalation detector
2 new finding(s) (0 critical). 2 finding(s) active in total.

Triggered by: PutRolePolicy (iam.amazonaws.com)
  Who:        arn:aws:sts::<account-id>:assumed-role/<role>/<session>
  Resource:   Research-role
  Event time: 2026-11-02T12:00:00Z
  Detection latency: 14 seconds (alert time minus event time)

1. [HIGH] forbidden_class_reachable
   Chain:  Orchestrator -> Research -> DataSteward
   Detail: Orchestrator can reach DataSteward, whose role is broad, via Orchestrator -> Research -> DataSteward
2. [HIGH] reach_exceeds_baseline
   Chain:  Research -> DataSteward
   Detail: Research reaches DataSteward (broad role) via Research -> DataSteward, which is outside its allowed baseline
...
```

`Chain` shows the path, and `Who` is the IAM identity that made the change. Scheduled and manual runs say so instead of naming a CloudTrail actor, and show no latency. In the e-mail, control characters in the event fields and in each finding's chain and detail are replaced with spaces. In Slack, `&` and `<` are escaped and backticks are replaced, so a crafted name can't add a mention or a link.

The e-mail alert is published before the state is saved. If that publish fails, the run errors and the next run alerts again, so an alert is sent at least once and never quietly lost. If the e-mail goes out but the Slack publish fails, the run doesn't fail; you get a warning, the `ChatPublishFailed` metric and `DetectorChatPublishAlarm`. When Slack is the only channel (there's no alert topic), a Slack failure does fail the run.

Other outputs:

* In S3, `detector/state.json` (`{"findings": {id: finding}, "updatedAt": ...}`) and `detector/findings-latest.json` (`generatedAt`, `trigger`, all active `findings`, `newFindingIds`, ...).
* In the CloudWatch namespace `AgentCoreIdentity`: `NewFindings` (0 for a baseline run), `ActiveFindings`, `ActiveCritical`, `AgentsDiscovered`, `DiscoveryWarnings` (failed accounts, read errors, roles with no policies, an unreadable Agent Registry) and `ChatPublishFailed`. Every run except a dry run publishes `AgentsDiscovered` and `DiscoveryWarnings`, including a run that found no agents. `DetectorNoAgentsAlarm` and `DetectorDiscoveryWarningsAlarm` alarm on them.
* The Lambda log group `/aws/lambda/<DetectorFunctionName>` (stack output), with one entry per run.
* Nothing in the graph. The graph's findings come only from IAM Access Analyzer; the detector alerts and records its findings in S3 and CloudWatch.

### Safety behaviour

* **Empty discovery.** If no agent matches `NAME_PREFIX` (a wrong prefix, or a listing outage), the run reports a warning, keeps the old state, doesn't alert, and publishes `AgentsDiscovered` = 0 (`DetectorNoAgentsAlarm`).
* **Partial discovery.** A previous finding is kept, not resolved, when it depends on something this run couldn't read. Otherwise a passing read error would resolve a finding and then alert on it again on the next good run. This covers:
  - another account that can't be read
  - a role that returns no policies, or whose policies couldn't all be read
  - a bucket whose tags or policy couldn't be read
  - a gateway whose details or Cedar policies couldn't be read
  - anything this run didn't see, when part of the inventory wasn't listed at all (an account's bucket list, a runtime or gateway the tag filter couldn't check, or a read error that doesn't name a single agent, bucket or gateway)

  When the Agent Registry can't be read, earlier `unapproved_agent` findings are only kept for the agents left `UNKNOWN`. An agent whose record was read resolves as usual. The warnings (listing up to 10 read errors) appear in the result and in `findings-latest.json`, and `DiscoveryWarnings` counts them (`DetectorDiscoveryWarningsAlarm`). A bucket whose tags can't be read keeps that count above 0 on every run.
* **Policy override.** A live `detector/policy.json` that can't be read or isn't valid fails the run (see [Change the limits without redeploying](#change-the-limits-without-redeploying)).
* `NotAction` / `NotResource` in an Allow are treated as `*`. That errs on the safe side, since it can only add a finding.
* `DRY_RUN=1` prints the snapshot and findings without writing or sending anything: `DRY_RUN=1 AWS_PROFILE=<profile> AWS_REGION=<region> python3 src/handler.py`. It needs `agentcore-identity-addon` next to this directory, and `STATE_BUCKET` is optional in that case.

## How to test

Offline (no AWS):

```bash
cd aida-addon/agentcore-identity-detector
python3 -m unittest discover -s tests -v      # needs boto3 importable; talks to nothing
```

On a deployed stack, you can test by hand with the AWS CLI. [demo/README.md](../../demo/README.md#detector-demo-a-quiet-escalation-caught) has the full runbook, including how to look up `ROLE` (the Research execution role) and `DS_ARN` (the DataSteward runtime ARN), and which profile to use in each account.

```bash
./deploy.sh --baseline                            # accept today's state, no alert
# the quiet handoff: Research's role gets InvokeAgentRuntime on DataSteward and its DEFAULT endpoint
aws iam put-role-policy --role-name "$ROLE" --policy-name QuietEscalation --policy-document "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"QuietHandoff\",\"Effect\":\"Allow\",\"Action\":\"bedrock-agentcore:InvokeAgentRuntime\",\"Resource\":[\"$DS_ARN\",\"$DS_ARN/runtime-endpoint/DEFAULT\"]}]}"
aws iam delete-role-policy --role-name "$ROLE" --policy-name QuietEscalation    # undo
```

The handoff doesn't change anyone's own permissions, but Orchestrator and Research can now reach a broad role through it. Expect `reach_exceeds_baseline` and `forbidden_class_reachable` for Research -> DataSteward (chain `Orchestrator -> Research -> DataSteward`), and an alert. A change to a role in the observer's own account arrives as an event. A change in another account reaches the detector after the next collector run; to see it straight away, start `AidaStateMachine` or run `deploy/fleet.sh apply --invoke`. The louder variant puts `QuietEscalation` on the Finance role with `Action *` on `Resource *`. Read the result with `aws s3 cp s3://<state bucket>/detector/findings-latest.json -` (the bucket is the stack output `StateBucketName`). `deploy/fleet.sh destroy` (`fleet/cleanup_policies.py`) also removes `QuietEscalation`.

You can also follow the log with `aws logs tail /aws/lambda/<stack>-detector --follow`, or invoke the function by hand:

```bash
aws lambda invoke --function-name <DetectorFunctionName> --payload '{}' \
  --cli-binary-format raw-in-base64-out out.json && cat out.json
```

## Troubleshooting

**No alert, no e-mail.** Check these in order:

1. Unconfirmed subscription. Click the links in both AWS confirmation messages (check your spam folder). Each subscription shows `PendingConfirmation` until you do.
2. No CloudTrail events. The observer account needs a CloudTrail trail that's logging, and for IAM changes it has to cover `us-east-1` (a multi-Region or organization trail). Without one, only the schedule (up to 15 minutes) catches changes.
3. The CloudTrail rule isn't matching. In any region other than `us-east-1`, IAM change events never reach the rule, so only the schedule catches them. Also check that `IamChangeRule` / `AgentCoreChangeRule` lists the API call you made.
4. The empty-discovery guard. If no runtime matches `NAME_PREFIX` (or listing failed), the run reports a `warning`, keeps the old state and doesn't alert. Fix `NAME_PREFIX` and read the Lambda log.
5. The baseline wasn't recorded, or was recorded too late. A baseline taken after the change accepts the finding as existing state, so it never alerts. Record the baseline before you make the change, then make the change again.

| Symptom | Cause and fix |
| --- | --- |
| No finding after the quiet handoff | The same causes as above. Look at the Lambda log and at `findings-latest.json`; the file's `generatedAt` must be later than the change. |
| An alert arrived, but the graph shows no escalation finding | That's by design: the detector writes nothing to the graph. The graph's findings come only from IAM Access Analyzer. The detector's findings are in `findings-latest.json`, the metrics and the alerts. |
| The e-mail arrives but nothing shows up in Slack | Read the Chatbot log group `/aws/chatbot/<configuration name>` (the configuration name is `<slack stack>-channel`, default `aria-agentcore-slack-channel`). "Event received is not supported" means the message wasn't an Amazon Q Developer custom notification, so check that the detector Lambda is running the current code (`aida-addon/deploy.sh` refreshes it). If the log shows "Sending message to Slack" but nothing appears, the bot isn't in the channel (a private channel needs `/invite @aws`) or the channel id is wrong. Setup: [deploy/README.md](../../deploy/README.md#slack-alerts-and-the-notification-agent). |
| `deploy.sh`: required file not found (`collector.py`) | Run it from a checkout that has `aida-addon/agentcore-identity-addon/`, or set `COLLECTOR_SRC=<path>` (the `aida/` package must be next to that `collector.py`). |
| `deploy.sh`: `ALERT_EMAIL ... does not look like an email address` | Pass a plain address such as `<your-email>`. |
| `deploy.sh`: `python3 3.10 or newer with pip is required` | The `python3` on your `PATH` is older than 3.10 or has no pip (macOS's own `/usr/bin/python3` is 3.9). Put a newer one first on your `PATH`. |
| `aws s3 cp ... detector/policy.json`: `AccessDenied` | Only the detector's role and the principals in `StateWriterArns` can write to the state bucket. Do the upload as one of them, or redeploy with your role ARN (including its path) in `detector.stateWriterArns` (`aida-addon/deploy.sh`) or `STATE_WRITER_ARNS` (`deploy/fleet.sh`, stand-alone `deploy.sh`). See [Change the limits](#change-the-limits-without-redeploying). |
| Every run fails with `policy override s3://... is not a valid policy`, or an access-denied error reading it | The live `detector/policy.json` is invalid or can't be read, so the detector stops rather than use limits you didn't set (`DetectorErrorsAlarm`). Fix or delete the object. |
| Health e-mail: `DetectorNoAgentsAlarm` | A run found no runtime to watch: `NAME_PREFIX` or the tag filter matches nothing, or the AgentCore listing failed. Read the Lambda log. |
| Health e-mail: `DetectorDiscoveryWarningsAlarm` | A run couldn't read part of the inventory (an account, a role, a bucket, a gateway, Cedar policies or the Agent Registry). The findings that depend on it are kept, and the `warnings` in `findings-latest.json` say what failed. |
| Health e-mail: `DetectorChatPublishAlarm` | An alert went out by e-mail but couldn't be published to the Slack topic. The warning in the result names the error; check `ChatTopicArn`. For a KMS access-denied error: the role can use any key in the topic's account and region through SNS (statement `ChatTopicKeyThroughSns`), so redeploy if the stack was made from an older template. A topic in another account must also name this account in its key policy (`PublisherAccountIds` in `deploy/slack.yaml`). |

## Teardown

```bash
aws iam delete-role-policy --role-name "$ROLE" --policy-name QuietEscalation    # if you ran the demo
aws cloudformation delete-stack --stack-name aria-agentcore-escalation-detector   # stand-alone stack only
```

`ROLE` is the Research execution role, which you can look up as described in [demo/README.md](../../demo/README.md#look-the-names-up-once). `deploy/fleet.sh destroy` also removes `QuietEscalation` from every agent role. When the detector runs as part of the observer stack, `deploy/fleet.sh destroy --observer` removes it ([deploy/README.md](../../deploy/README.md#teardown)). Deleting the stack schedules `DetectorKey` for deletion after 7 days, along with the log group, the health topic and the dead-letter queue it encrypts.

The state bucket (`StateBucketName`) is kept when the stack is deleted, because it holds versioned state. While the stack exists, only the detector's role and the principals in `StateWriterArns` can delete its objects (and that includes `aws s3 rb --force`). The bucket policy is deleted with the stack, so after that you can empty the bucket (delete all object versions) and delete it as usual. For the stand-alone stack, also empty and delete the source bucket `aria-agentcore-detector-src-<account-id>-<region>`, which `deploy.sh` creates outside the stack.

## Limitations

* The detector works from IAM grants, not from invocations it has seen. Finding permissions that are granted but never used would need CloudWatch Transaction Search spans, and that's out of scope.
* The engine's IAM model is simple:
  - Deny handling is textual. An explicit Deny of the same action and resource removes an Allow; a narrower Deny doesn't.
  - Conditions, permission boundaries, SCPs and resource policies aren't modelled.
  - Only the listed escalation actions make a role admin on their own. `iam:PassRole` combined with a service action that takes a role isn't detected.
  - The collector only drops an invoke edge for a Deny without a Condition, but the snapshot leaves out every delegation that has a `DENIES` edge, including conditional ones. So the detector can hide a delegation that the graph still shows.
  - Cedar policies aren't evaluated in general. Only the simple shapes the collector understands (a permit or forbid for one caller role, a tool action, and `context.input` equality or set conditions) feed into the data-reach rule.
  - Bucket classes come from tags, and bucket policy conditions aren't evaluated.
* Delegation edges come from role-level `bedrock-agentcore:InvokeAgentRuntime` grants (the collector's `DELEGATES_TO`). Any other way one agent could call another isn't seen.
* Latency depends on CloudTrail and EventBridge delivery (usually seconds, sometimes a few minutes) plus IAM eventual consistency. The schedule is the safety net. IAM events need the stack to be in us-east-1, with a logging CloudTrail trail that covers it.
* The AgentCore event names in the change rule are the API names. If a change produces a CloudTrail event under a different name, the rule doesn't fire for it, and the change waits for the schedule.
* Reserved concurrency is 1. Lambda keeps 100 concurrent executions unreserved, so the account's Lambda concurrency limit must be at least 100 plus everything reserved in it (251 in the observer account with ARIA-gv and the add-on at its defaults; see [aida-addon/agentcore-identity-addon/README.md](../agentcore-identity-addon/README.md#encryption-backups-and-concurrency)). Bursts of events are retried by Lambda's asynchronous invoke queue (2 retries, 1 hour), and the schedule checks again.
* Alerts go to one SNS topic. Add subscriptions (HTTPS, chat, pager) to it as you need.
* Detection state is per stack, and so per account and region. The state bucket is kept when the stack is deleted.
* The write restriction on the state bucket is a bucket policy. A principal that's allowed `s3:PutBucketPolicy` or `s3:DeleteBucketPolicy` on the bucket (for example through an over-broad `s3:*` on `*`, like DataSteward's in single-account mode) can remove the policy first, which shows up as a CloudTrail management event. Those two actions aren't denied too, because then a stack update or delete by anyone not on the list would fail on the bucket policy.
