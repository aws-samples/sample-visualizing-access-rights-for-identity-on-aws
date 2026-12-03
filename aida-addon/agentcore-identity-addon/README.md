# ARIA-gv AgentCore identity add-on

This is a CloudFormation add-on that adds Amazon Bedrock AgentCore agent identities to an existing [ARIA-gv](https://github.com/aws-samples/sample-visualizing-access-rights-for-identity-on-aws) Neptune Analytics graph. Your agents then show up in the same access-rights graph as your IAM identities, linked to them by delegation edges.

It doesn't change anything inside the ARIA-gv stacks. It finds the existing ARIA deployment from two values (the export bucket and the export state machine ARN), and adds its own pieces: a Step Functions workflow (`AidaStateMachine`), two Lambda functions with their own IAM roles, and the DynamoDB inventory tables where the workflow stores what it collects (`inventory.yaml`). `aida-addon/deploy.sh` deploys both templates as nested stacks of one parent stack (`aria-agentcore`). `deploy.sh` in this directory deploys them on their own, without the detector (see [Deploy](#deploy)). Deploy the add-on after ARIA-gv is up. You can delete it at any time without affecting ARIA.

## What it adds to the graph

| Node label | Source |
| --- | --- |
| `AgentRuntime` | each AgentCore runtime (id = runtime ARN; has a workload identity) |
| `RoleName` | each runtime's execution role, under ARIA's own label for IAM roles (id = role ARN). A role that ARIA also collects is therefore a single node, and ARIA's Access Analyzer findings attach to it by principal. Has `rolename` (the IAM role name, the same property and value ARIA writes), `displayname` (a friendly name: an execution role is named after its agent, e.g. `Orchestrator-role`, and a target Lambda's role `<function>-role`), `trustpolicy`, `policies`, `policycount` and `policiestruncated` (see [Node and edge properties](#node-and-edge-properties)) |
| `WorkloadIdentity` | the AgentCore workload identity of each runtime and gateway (id = workload identity ARN; `name`, `accountid`, `createdtime`, `allowedreturnurls`) |
| `Gateway` | each AgentCore gateway (`authorizertype`). A `CUSTOM_JWT` gateway such as `GitHubGW` also has its JWT authorizer's `allowedclients` (comma-separated) and `discoveryurl` |
| `GatewayTarget` | each gateway target. `targettype` is `lambda`, `runtime`, `mcp`, `openapi` (an OpenAPI schema target such as GitHubGW's `GitHub`) or `other`. `outboundauth` lists the target's credential provider types, e.g. `OAUTH`, `API_KEY`, `GATEWAY_IAM_ROLE` |
| `ExternalResource` | resources a role can reach, and the Lambda behind a target. Has `resourcetype` and `platformdefault` (see below). S3 buckets (id `arn:aws:s3:::<name>`) are inventoried per account and also have `dataclassification` (the bucket's `data-classification` tag, lower case), `owneraccount` and `dataset` (from the `dataset` tag, `DATASET_BUCKETS`, or a `<dataset>-data` name prefix) |
| `ExternalService` | an outbound SaaS service (`external-service:<vendor>`, `kind` = `saas`, e.g. `GitHub`, `Slack`), or an MCP server an agent calls (`external-service:mcp:<host>`, name = host, `kind` = `mcp`) |
| `CredentialProvider` | an AgentCore Identity credential provider (id = provider ARN; `name`, `vendor`, `authtype`, `accountid`, and for a `CustomOauth2` / `CognitoOauth2` provider the `clientid`, read with `GetOauth2CredentialProvider`). Only names, vendors and the public client id are read, never secrets |
| `UnusedAccessFinding` | an ACTIVE IAM Access Analyzer unused-access finding on an agent role (id = finding id). Same properties as ARIA's own `UnusedAccessFinding`, plus `lastaccessed`; see [Unused-access findings](#unused-access-findings) |
| `Registry` | an AWS Agent Registry (id = registry ARN; `authorizertype`, `status`, `autodetection`). There's one node per registry. Records link to it with `IN_REGISTRY`, and agents and gateways with `REGISTERED_IN` (which has the record `status`) |
| `RegistryRecord` | the AWS Agent Registry record of a tracked runtime or gateway (id = record ARN; `status`, `recordtype`, `registry`), linked by `REGISTERED_AS`. See note 9 below for how records are read |
| `PolicyEngine` / `CedarPolicy` | the Cedar policy engine attached to a gateway, and its policies (`CedarPolicy.statement` holds the Cedar text on a single line) |

| Edge label | From -> To | Derived from |
| --- | --- | --- |
| `HAS_ROLE` | AgentRuntime -> RoleName | `GetAgentRuntime.roleArn` |
| `HAS_IDENTITY` | AgentRuntime / Gateway -> WorkloadIdentity | `workloadIdentityDetails.workloadIdentityArn` on the runtime or gateway |
| `CAN_INVOKE` | RoleName -> AgentRuntime | a `bedrock-agentcore:InvokeAgentRuntime` grant on the role (note 1) |
| `CAN_INVOKE_GATEWAY` | RoleName -> Gateway, AgentRuntime -> Gateway | a `bedrock-agentcore:InvokeGateway` grant, or a token grant for a `CUSTOM_JWT` gateway (note 2) |
| `CAN_ACCESS` | RoleName -> ExternalResource | the role's other `Allow` statements (observability noise left out) |
| `DENIES` | RoleName -> AgentRuntime / Gateway | an explicit `Deny` on `InvokeAgentRuntime` (a blocked delegation) or on `InvokeGateway` (note 3) |
| `DELEGATES_TO` | AgentRuntime -> AgentRuntime | `HAS_ROLE` + `CAN_INVOKE` collapsed into one hop (copies `viapolicy` / `actions`). Every runtime that shares an execution role gets it |
| `HAS_UNUSED_ACCESS` | RoleName -> UnusedAccessFinding | an IAM Access Analyzer unused-access finding whose resource is the role ARN |
| `REGISTERED_AS` | AgentRuntime / Gateway -> RegistryRecord | an Agent Registry record whose provenance is this runtime or gateway (note 4) |
| `HAS_TARGET` | Gateway -> GatewayTarget | the gateway target config |
| `HAS_ROLE` (Lambda) | ExternalResource (Lambda) -> RoleName | the execution role of the Lambda behind a gateway target (`lambda:GetFunctionConfiguration`) |
| `CAN_CALL` | GatewayTarget -> ExternalResource / AgentRuntime | the gateway target's Lambda ARN, or the runtime behind a runtime target (`runtimearn`, read from the target's MCP endpoint) |
| `GRANTS_ACCESS_TO` | S3 bucket -> RoleName / AccountName | a bucket-policy `Allow` of an S3 data action whose principal is a role we collected or an account root. Cross-account grants show up here, and the direction is bucket -> grantee |
| `CALLS_MCP` | AgentRuntime -> ExternalService | the `AGENT_MCP_SERVERS` environment variable, a comma-separated list of MCP URLs the agent calls directly (properties `kind` = `mcp`, and `url` with no credentials or query) |
| `USES_CREDENTIAL` | AgentRuntime / GatewayTarget -> CredentialProvider | for a runtime, the role's `bedrock-agentcore:GetResourceOauth2Token` grant on the provider; for a target, its outbound auth (note 5) |
| `AUTHENTICATES_TO` | CredentialProvider -> ExternalService | the provider's vendor (the GitHub OAuth provider -> `GitHub`) |
| `DELIVERS_TO` | ExternalResource (SNS topic) -> ExternalService | a topic tagged `aria-integration=slack` -> the `Slack` service, so the graph shows where an alert or an agent message goes (note 6) |
| `PERMITS` / `FORBIDS` | CedarPolicy -> GatewayTarget | a `permit` / `forbid` for that target. Properties `action`, and `limit`: the `context.input` condition as text, such as `dataset = research`, or `only dataset in research, finance, customer` for a baseline `forbid ... unless` set |
| `APPLIES_TO` | CedarPolicy -> RoleName | the `AgentCore::IamEntity` the policy names, matched to a collected role by account and role name (property `effect`: `permit` / `forbid`). Only written when the policy names a caller |
| `CAN_CALL_TOOL` | RoleName -> GatewayTarget | derived from Cedar policy (note 7) |

Notes on the edges:

1. `CAN_INVOKE`: no edge is created if a Deny without a Condition covers the same runtime (see `DENIES`). A role invoking its own runtime isn't an edge when that's the only runtime the role runs. A role shared by several runtimes gets an edge to each of them it may invoke.
2. `CAN_INVOKE_GATEWAY`: there's no edge if a Deny without a Condition covers the gateway. The role grant is collapsed over `HAS_ROLE` into one edge per agent and gateway. That edge's `wired` property is `true` when the gateway address is in the runtime's environment. The AgentCore CLI injects every gateway's address into every runtime in its project, so `wired` usually over-reports; compare it with the fact that the call is permitted. (This fleet's CDK stacks remove those injected bindings.) A `CUSTOM_JWT` gateway (`GitHubGW`) checks a token, not IAM. The runtime gets the edge when its role can fetch a token (`USES_CREDENTIAL`) from a provider whose `clientid` is in the gateway's `allowedclients` (`viapolicy` = `jwt:<client id>`, `actions` = `bedrock-agentcore:InvokeGateway (JWT)`, `wired` as above, e.g. from `GITHUB_GATEWAY_URL`). This merges into the same single edge, and the role also gets the role-level edge with the same `viapolicy`. An IAM `InvokeGateway` grant or deny doesn't count for a `CUSTOM_JWT` gateway.
3. `DENIES`: a Deny on `InvokeGateway` is how the Research role is kept away from `DataGW`. A Deny without a Condition also removes that pair's `CAN_INVOKE` / `CAN_INVOKE_GATEWAY`, and everything that follows from it: `DELEGATES_TO`, the runtime's `CAN_INVOKE_GATEWAY`, and `CAN_CALL_TOOL` (even when a Cedar permit names the role). A Deny with a Condition isn't evaluated, so it might not apply. In that case both edges are kept, and the path is only flagged.
4. `REGISTERED_AS`: a record made by `fleet/apply_registry.py` can't set provenance, so it's matched on its name, which is the resource id. The runtime or gateway also gets `registrystatus`: `APPROVED`, `DRAFT`, ..., `NONE` (no record) or `UNKNOWN` (the registry couldn't be read).
5. `USES_CREDENTIAL`: every runtime that shares a role gets the runtime edge. For a target, the edge comes from `credentialProviderConfigurations` (the `OAUTH` or `API_KEY` provider; `viapolicy` = `outbound auth <type>`). The `grant` property is the OAuth `grantType`: `AUTHORIZATION_CODE` for GitHubGW's 3-legged GitHub target, `CLIENT_CREDENTIALS` and so on, `API_KEY` for an API key, or empty if the API leaves it out.
6. `DELIVERS_TO`: only exact topic ARNs that a role policy names, in the collector's own account and region, are read. A deleted topic is skipped.
7. `CAN_CALL_TOOL`: a Cedar `permit` for the role that no `forbid` for the same caller and action cancels. The `dataset` property is the dataset it's limited to, or `*` if it isn't limited. A permit that names no caller (the open demo policy) applies to every role that may invoke the gateway. A policy only counts on the gateways its engine is attached to (`ENFORCED_BY`), even when its `resource` names another gateway. An engine that isn't in `ENFORCE` mode blocks nothing (`LOG_ONLY` only logs, and an unknown mode is treated the same way). In that case every role that may invoke the gateway gets an edge to each of its targets (`dataset` `*`, `viapolicy` `policy engine LOG_ONLY`), and the engine's policies still produce `PERMITS` / `FORBIDS` / `APPLIES_TO`. A role denied the gateway by a Deny without a Condition gets none.
8. `CAN_ACCESS` for S3 is expanded per bucket; see [S3 data plane](#s3-data-plane).
9. `RegistryRecord`: records are read with signed REST calls (`https://` only, and no redirect is followed). A failure doesn't stop the run. Set `REGISTRY_INTEGRATION=false` to skip it. It needs `agent-registry:ListRegistries` / `ListRegistryRecords`.

### Planes: identity and infrastructure

Every edge CSV has a `plane:String` column. **identity** edges say who can do what: `HAS_ROLE`, `CAN_INVOKE`, `CAN_INVOKE_GATEWAY`, `CAN_ACCESS`, `DENIES`, `DELEGATES_TO`, `HAS_UNUSED_ACCESS`, `USES_CREDENTIAL`, `GRANTS_ACCESS_TO`, `PERMITS`, `FORBIDS`, `APPLIES_TO`, `CAN_CALL_TOOL`. **infra** edges say how things are wired: `HAS_TARGET`, `CAN_CALL`, `HAS_IDENTITY`, `CREATED_IN`, `REGISTERED_AS`, `REGISTERED_IN`, `IN_REGISTRY`, `AUTHENTICATES_TO`, `DELIVERS_TO`, `CALLS_MCP`, `ENFORCED_BY`, `HAS_POLICY`. The MCP server's `graph_view` tool shows either view. A unit test parses every CSV the collector writes (headers, row widths, duplicate ids, plane values), because a malformed file empties the graph on the next ARIA reload.

### S3 data plane

For each account in the run ([Organization scope](#organization-scope-which-accounts-the-collector-reads)), the collector lists the buckets (`s3:ListAllMyBuckets`) and reads their tags (`s3:GetBucketTagging`; an untagged bucket is normal) and bucket policy (`s3:GetBucketPolicy`). By default only buckets with a `data-classification` tag are inventoried. Set `BUCKET_SCOPE=all` to include every bucket, or `BUCKET_INVENTORY=false` to turn this off. CDK bootstrap buckets are always skipped. The collector never reads or lists objects.

A role statement that allows an S3 data action (`s3:*`, `s3:Get*`, `s3:ListBucket`, ...) on `*` or `arn:aws:s3:::*` keeps its wildcard `CAN_ACCESS` edge (`expanded='false'`), and also gets one `CAN_ACCESS` edge per inventoried bucket (`expanded='true'`, with the same `viapolicy` / `actions`). An explicit Deny without a Condition, matched as text, removes the expanded edge. A Deny with a Condition isn't evaluated and removes nothing. A bucket in another account is only expanded for a role if that bucket's policy grants the role (or its account).

The read roles can only read the tags and policies of buckets in their own account (the `s3:ResourceAccount` condition). Failures never stop the run, and a bucket whose tags or policy can't be read is reported as a read error ([The DynamoDB inventory](#the-dynamodb-inventory)).

### Node and edge properties

**RoleName policy details.** These are all `String`, as compact single-line JSON. Each value is clipped at 4000 characters, with a `...[truncated]` marker.

| Property | Content |
| --- | --- |
| `trustpolicy` | the role's `AssumeRolePolicyDocument` (`iam:GetRole`) |
| `policies` | a JSON list of `{name, kind: "inline"\|"managed", arn (managed only), document}` for every inline and attached managed policy |
| `policycount` | the number of policies on the role |
| `policiestruncated` | `"true"` if the trust policy or policies JSON was clipped, otherwise `"false"` |

**Where an edge came from.** `CAN_INVOKE`, `CAN_INVOKE_GATEWAY`, `DENIES` and `CAN_ACCESS` (and `DELEGATES_TO`, which copies its `CAN_INVOKE`) have `viapolicy` and `actions`. `viapolicy` is the policy name, plus ` (Sid: <sid>)` if the statement has one, with several policies joined by ` | `. `actions` holds the actions of the matching statements, comma-separated and in their original case.

**ExternalResource types.** `resourcetype` is one of `AllResources`, `PlatformDefaults`, `Lambda`, `S3`, `DynamoDB`, `SecretsManager` or `Other`. CDK and AgentCore add the same boilerplate grants to every agent role: Bedrock foundation models and inference profiles, AgentCore configuration bundles, the workload-identity directory, the token vault and the CDK assets bucket. These are merged into a single node, `platform-defaults:bedrock-agentcore` (`resourcetype` `PlatformDefaults`, `platformdefault` `"true"`, with the ARN patterns in `patterns`), so a visualization can hide it. Every other node has `platformdefault` `"false"`. This fleet's CDK stacks already remove the configuration-bundle grants and the CDK assets bucket read from the runtime roles ([What the fleet creates](../../deploy/README.md#what-the-fleet-creates)).

**Unused-access findings.** The node properties, and how they're collected, are described in [Unused-access findings](#unused-access-findings).

Agent-to-agent delegation is `AgentRuntime -HAS_ROLE-> RoleName -CAN_INVOKE-> AgentRuntime`.

**Which account things are in.** Every runtime, gateway, bucket, Lambda, credential provider and non-agent role gets a `CREATED_IN` edge to an `AccountName` node whose `~id` is the account id. That's the same node type and edge that ARIA uses for IAM Identity Center roles, so queries can go from the users and groups assigned to an account to the agents in it.

The collector doesn't add this edge for agent execution roles, because ARIA already places them itself, and its `CREATED_IN` edges have random ids, so ours would be a second, parallel edge. `AccountName` nodes are always written as bare reference nodes, without a `name`. ARIA names its own accounts, and a name from us would give the same node a second value. (The account names from ARIA-gv's account table are used in agent display names, not on account nodes.)

**Display names.** Display names drop the project prefix: `Orchestrator`, `Orchestrator-role`, `Orchestrator-identity` (the workload identity), `DataGW`. Agents in other accounts get their account name as a suffix (`Auditor-Prod`, `Auditor-Prod-role`, `Auditor-Prod-identity`). Inbound authentication is IAM, except on a `CUSTOM_JWT` gateway (`GitHubGW`), where the callers come from token grants as described for `CAN_INVOKE_GATEWAY`. The gateways' Cedar policies are collected as `CedarPolicy` nodes with the edges above.

## How it works

The collector is the `AidaStateMachine` Step Functions workflow. It works in two phases: an **inventory**, with one step per resource type, and an **export** of the nodes and edges as CSV files, which ARIA's `AriaExportGraphStateMachine` then imports.

```
AidaStateMachine
  Prepare                         picks the accounts to read (AccountScope: this account, or the organization),
                                  stores them in batches of 10 on the Runs table; run id = execution name;
                                  stops if another execution is running
  Accounts                        Distributed Map: one child execution per batch, AccountConcurrency at a time
  └─ LoadBatch                    loads the batch's accounts; then for each account in turn, in parallel:
       ├─ Runtimes                agent runtimes, execution roles, runtime workload identities
       ├─ Gateways -> Policies    gateways, targets and their outbound auth, gateway identities, gateway policy
       │                          (ENFORCED_BY) -> policy engines and Cedar policies
       ├─ Credentials             outbound auth: OAuth2 / API key credential providers and their services
       ├─ Buckets                 S3 data plane
       └─ Registry                AWS Agent Registry records from the account's registries
  Roles                           policy documents of every role; Lambda functions behind targets and their roles
                                  (only in the accounts that hold a role or a target Lambda)
  RoleFindings (parallel)         UnusedAccess (IAM Access Analyzer) | ExternalServices (Slack topic)
  Export                          derives the edges, writes CSVs --> s3://<ARIA export bucket>/  (Neptune bulk-load format)
  StartAriaExport                 (TriggerExport=true) --> ARIA AriaExportGraphStateMachine
                                     └─ ARIA s3export -> ResetGraph -> import whole bucket
```

| Step | Lambda function | Role | Writes |
| --- | --- | --- | --- |
| `Prepare`, and every inventory step | `aria-agentcore-identity-collector` (handler `aida.steps.inventory_handler`) | `CollectorRole` (see below) | the inventory tables only |
| `Export`, `StartAriaExport` | `aria-agentcore-identity-export` (handler `aida.steps.export_handler`) | `ExportRole`: reads the inventory tables (and marks resources that are no longer seen as removed), writes to the ARIA export bucket, starts ARIA's export | the export bucket, and the tables' `active` / `removedAt` |

`CollectorRole` is under the IAM path `/aria-agentcore/`, which the read roles trust. It has read-only access to AgentCore, IAM, Access Analyzer, Lambda, S3 bucket metadata, SNS tags and Agent Registry, scoped to this account's resources except for the List actions that have no resource type. It also has `states:ListExecutions` on `AidaStateMachine`. With `AccountScope` organization, it can `dynamodb:Scan` ARIA-gv's account table and `sts:AssumeRole` the `MemberRoleName` role in the accounts of this account's organization.

**One run at a time.** Each inventory item keeps a single run id, so two overlapping runs would take over each other's items, export a partial graph and mark live items as removed. To stop that, `Prepare` lists the running executions of `AidaStateMachine` (its input includes the state machine's ARN) and fails if another one is running. The check fails closed: if the ARN is missing or the listing fails, the step fails too. A local run (`python src/collector.py`) skips the check, so it isn't protected against a deployed execution.

### The DynamoDB inventory

Each inventory step saves what it collects in the **DynamoDB inventory tables** (`inventory.yaml`, named `<InventoryTablePrefix><table>`, with the default prefix `AriaAgentCore`) and returns only a small summary, because Step Functions passes at most 256 KB between states. The export step reads the run's items back, builds the graph from them, and writes the CSVs. The tables also give you a queryable inventory of your agents that doesn't depend on Neptune.

| Table | Holds | Written by |
|---|---|---|
| `Agents` | AgentCore agent runtimes (with their environment variables) | Runtimes |
| `Gateways` | gateways. The **gateway policy** is on each item (`policyenginearn`, `policyenginemode`) | Gateways |
| `GatewayTargets` | gateway targets with their **outbound auth** (`outboundauth`; the credential providers are in `data`) | Gateways |
| `Roles` | IAM roles (agent execution roles and Lambda roles), with their trust policy and policy documents | Runtimes, then Roles |
| `Identities` | **agent identities** (the AgentCore workload identities) of runtimes and gateways | Runtimes, Gateways |
| `CredentialProviders` | outbound auth: OAuth2 / API key credential providers (names, vendors and the public client id, never secrets) | Credentials |
| `PolicyEngines` | the policy engines that enforce the gateways (an engine that no tracked gateway uses isn't read) | Policies |
| `CedarPolicies` | Cedar policies (the text, and the parsed form in `data`) | Policies |
| `ExternalServices` | external services: SaaS behind credential providers, and a Slack topic | Credentials, ExternalServices |
| `RegistryRecords` | AWS Agent Registry records for the tracked agents and gateways | Registry |
| `Buckets` | S3 data plane: classified buckets with their tags and bucket policy | Buckets |
| `Lambdas` | Lambda functions behind gateway targets | Roles |
| `UnusedFindings` | IAM Access Analyzer unused-access findings for the roles | UnusedAccess |
| `Runs` | one item per execution (account count, status of the run-wide steps, summary), the run's account list in batches of 10, and one item per execution and account (that account's step status: errors, read errors, counts). This way no item grows with the number of accounts. The items expire after 90 days | every step |

Every resource item is keyed by the resource ARN (`id`) and has `account`, the graph's node properties as String attributes (for browsing and querying), `data` (the full record as JSON, gzipped into `datagz` when it's large), and a change history: `firstSeen`, `lastSeen`, `lastRunId`, `active` and `removedAt`. After a run writes the CSVs, every item the run didn't see is kept, with `active=false` and `removedAt` set. It becomes active again if it reappears. A run that writes nothing (no agents matched, or `DRY_RUN`) doesn't mark anything as removed.

A failure in another account (its read-only role can't be assumed, or a step can't read something) doesn't stop the run. The failed step is recorded as an error on the run (`inventoryErrors` in the export output), the run carries on, and that account's items keep their last state instead of being marked as removed. If reading runtimes or gateways fails in the home account, the execution fails and nothing is written to the graph. The state machine retries Lambda service errors.

A step that could only read part of what it needed is reported too. Each failed read is recorded as a read error `{kind, account, resource, error}`. That covers the tags of a runtime or gateway when `TagKey` is set, a gateway's details, the policy engines and their Cedar policies, a credential provider listing or client id, the bucket listing or a bucket's tags or policy, a role's policies, a Lambda function, unused-access findings, and a Slack topic's tags. Each step's status on the `Runs` item, and its result, list these as `readErrors` (up to 10 per account and step; all of them are also in the function log). The export adds them to `inventoryErrors` under `<account>/<step>`, including in an `EMPTY` or `DRY_RUN` result. That account's items are then not marked as removed, and while any account has an error, the shared services table isn't swept. The nodes that were read are still written. A failure that only leaves a display property empty (a workload identity's details, an Access Analyzer finding's details, or tags when no `TagKey` is set) is printed to the log but not reported.

The resource tables have `DeletionPolicy: Retain`, so the inventory history outlives the stack. The `Runs` table doesn't.

### Encryption, backups and concurrency

Two customer managed KMS keys, both with rotation turned on, encrypt what the add-on stores. The inventory tables have their own key, so each of the two templates can still be deployed on its own.

| Key | Template | Encrypts | When its stack is deleted |
|---|---|---|---|
| `InventoryKey` | `inventory.yaml` | the 14 inventory tables (including `Runs`) | **kept**, like the tables, because without it the retained tables and their backups can't be read ([Teardown](#teardown)) |
| `AddonKey` | `template.yaml` | the log groups and environments of the two functions (the logs name the agents, roles and accounts the inventory reads) | deleted, after a 7-day waiting period |

Every table, including `Runs`, has point-in-time recovery turned on.

**Who needs `kms:Decrypt`.** The key policies grant the key to this account's IAM, and `AddonKey` also to CloudWatch Logs for the two log groups. The collector and export roles get the key in their own IAM policies: `InventoryKey` through DynamoDB only, for the tables with the inventory prefix, and `AddonKey` through CloudWatch Logs only. Anyone who reads the tables (in the console, or with `aws dynamodb scan`) or the function logs needs `kms:Decrypt` on that key in their IAM policy. `ReadOnlyAccess` doesn't include it. The deployer also needs `kms:CreateGrant` and `DescribeKey` on the keys, because DynamoDB and Lambda create their grants on the keys with the deployer's permissions.

**Reserved concurrency.** The inventory function reserves 5 concurrent executions for each account it reads at once (`AccountConcurrency`, default 20), because each account runs 5 steps in parallel: Runtimes, Gateways then Policies, Credentials, Buckets and Registry. It reserves 2 more: one for the `Prepare` step of an execution started in the meantime, which has to run to report the clash, and one spare. That makes 27, 52, 102 or 202 for an `AccountConcurrency` of 5, 10, 20 or 40. A throttled step is retried. The export function reserves 1, because its steps run one after the other and only one execution runs at a time, so a retried step can't export twice at once. The detector, if you deploy it, reserves 1 more.

The add-on runs in the ARIA-gv account, where ARIA-gv's own Lambda functions already reserve 47, and Lambda always keeps 100 concurrent executions unreserved. So the account's Lambda concurrency limit has to be at least:

| `AccountConcurrency` | Add-on reserves | Account limit needed | With the detector |
| --- | --- | --- | --- |
| 5 | 28 | 175 | 176 |
| 10 | 53 | 200 | 201 |
| 20 (default) | 103 | 250 | 251 |
| 40 | 203 | 350 | 351 |

In a single-account fleet with Slack, `DataGWAlert` reserves 2 more. To check the account's limit, run `aws lambda get-account-settings --query AccountLimit.ConcurrentExecutions`. If it's too low, lower `AccountConcurrency` or ask for a higher quota.

**The first deploy with the keys.** The tables move to `InventoryKey` in the inventory stack, and the functions' roles get access to the key in the add-on stack. Until both updates have finished, a collector run can fail with a KMS access-denied error. Don't start a run until the deploy is done (`--invoke` waits for the deploy, but a manual start or a scheduled run doesn't). If a run fails this way, start it again afterwards.

Neptune Analytics `StartImportTask` needs an empty graph, so loading is a full reset and reimport (ARIA does the same). ARIA's export step regenerates its standard CSVs in the same run, so no IAM data is lost; the agent CSVs are just imported alongside them. Edge ids are deterministic, so repeated runs update the same edges instead of duplicating them.

## The observer account and ARIA-gv

ARIA-gv is a separate project ([aws-samples/sample-visualizing-access-rights-for-identity-on-aws](https://github.com/aws-samples/sample-visualizing-access-rights-for-identity-on-aws)). The add-on runs next to it, in the same account and region. We call that account the observer account. It's the account that **IAM Identity Center is delegated to**, because that's where ARIA-gv has to run. In a landing zone it's the Identity account. In single-account mode it's your one account, where ARIA-gv expects AWS Organizations and IAM Identity Center. (Without an Identity Center instance the graph has no Identity Center data: no users, groups or assignments.) The Security account isn't the observer account. If you have one, the only thing it holds for this demo is the Agent Registry delegated administrator, which nothing here uses.

Deploy ARIA-gv first, following that repository's instructions:

1. Deploy ARIA-gv with `DeployNeptune=true`. This creates the Step Functions state machine `AriaExportGraphStateMachine`, and its bootstrap creates the SSM parameter `aria-export-bucket` (the Neptune export bucket).
2. Run ARIA-gv's collection at least once, so its DynamoDB tables have IAM data to re-export.
3. Check the two values the add-on looks up (with the observer account's profile):

```bash
aws ssm get-parameter --name aria-export-bucket --query Parameter.Value --output text
aws stepfunctions list-state-machines \
  --query "stateMachines[?name=='AriaExportGraphStateMachine'].stateMachineArn" --output text
```

Both have to return a value. If either doesn't, `aida-addon/deploy.sh` stops with a message saying what's missing (with `aria.triggerExport: false` it skips the state machine check). `deploy/fleet.sh apply` only checks `aria-export-bucket` before it deploys anything (unless you pass `--skip-observer`). A missing state machine only stops it at the observer step, after the fleet is deployed (see [What `apply` does, in order](../../deploy/README.md#what-apply-does-in-order)).

**Multi-account: what to delegate to the observer account.** ARIA-gv assumes that one account holds Neptune, the organization listing and the Identity Center collection. For the services it reads, register the observer account as a delegated administrator from the management account. Check these delegations against ARIA-gv's own documentation:

| Service | What ARIA-gv reads | Delegation |
| --- | --- | --- |
| AWS Organizations | the account list and structure | a delegation policy (or run the collection in the management account) |
| IAM Access Analyzer | unused-access and external-access findings | an organization analyzer with the observer account as delegated administrator (`access-analyzer.amazonaws.com`) |
| IAM Identity Center | users, groups and assignments (the human side of the graph) | delegated administrator (`sso.amazonaws.com`); the observer account is the one that holds it |

The agent data doesn't need any of this. The collector reads each account in ARIA-gv's account table through a read-only role in that account ([Organization scope](#organization-scope-which-accounts-the-collector-reads)), and `deploy/fleet.sh` creates the role in the domain accounts.

## Prerequisites

- **ARIA-gv deployed and run once, in the same account and region** as the add-on, as described in [The observer account and ARIA-gv](#the-observer-account-and-aria-gv).
- **Tools:** AWS CLI v2, `zip`, `bash`, and `python3` 3.10 or newer with pip on your `PATH` and access to PyPI. Both deploy scripts read their settings file with `python3` (standard library only, no PyYAML), and install the AWS SDK version pinned with hashes in `aida-addon/lambda-requirements.txt` into the Lambda packages.
- **Credentials** for that account (`AWS_PROFILE=<profile>`, or `aws.profile` in the settings file) that can create IAM roles, Lambda functions, Step Functions state machines, DynamoDB tables, S3 buckets, CloudWatch log groups, KMS keys (`kms:CreateKey`, `PutKeyPolicy`, `EnableKeyRotation`, `TagResource`, `ScheduleKeyDeletion`, plus `CreateGrant` and `DescribeKey` for the grants DynamoDB and Lambda create; see [Encryption](#encryption-backups-and-concurrency)), CloudFormation stacks, and EventBridge Scheduler schedules (unless `collector.schedule` is `""`). They also need to read SSM (`ssm:GetParameter`) and the ARIA state machine (`states:DescribeStateMachine`; the stand-alone `deploy.sh` also needs `states:ListStateMachines` to find it).
- **A region:** set `aws.region` in the settings file, or `AWS_REGION` (or `AWS_DEFAULT_REGION`, or a region on your profile). It must be ARIA's region.
- **Agent scope:** by default every AgentCore runtime and gateway in the account is collected, and you don't need to tag anything. To narrow it down, set `collector.namePrefix` or `collector.tagKey` / `tagValue` (see [Config](#config-template-parameters)). If the filters match nothing, the collector finds nothing, logs a warning, writes nothing, and doesn't trigger the ARIA export. (Setting the environment variable `ALLOW_EMPTY=true` on the export function `aria-agentcore-identity-export` overrides this for a run; CloudFormation resets it on the next deploy.)

> **WARNING: every collector run resets and reloads the whole Neptune graph.** Neptune Analytics `StartImportTask` needs an empty graph, so each run starts ARIA's export state machine, which resets the graph and re-imports the full export bucket (ARIA's data plus the agent CSVs). The graph is empty or incomplete for about five minutes, and anything that reads it in that time (notebooks, scheduled queries, the ARIA MCP server) will see that. This applies to `--invoke`, to manual executions and to every scheduled run (`collector.schedule`). Set `aria.triggerExport: false` to write the CSVs without reloading.

> **One add-on deployment per account and region.** `template.yaml` uses fixed physical names: the Lambda functions and log groups `aria-agentcore-identity-collector` and `aria-agentcore-identity-export`, the state machine `AidaStateMachine`, and the schedule `aria-agentcore-identity-collector`. So an account and region can hold either the parent stack of `aida-addon/deploy.sh` or the stand-alone stack `aria-agentcore-identity-addon`, never both, and a second stack of either kind fails with `AlreadyExists`. Update the existing stack instead. `aida-addon/deploy.sh` stops if the stack `aria-agentcore-identity-addon` exists, and prints the commands to delete it. The stand-alone `deploy.sh` stops if the parent stack holds the add-on, and tells you how to switch. The inventory tables have fixed names too (`<prefix>Agents`, ...), and they're kept when their stack is deleted. `aida-addon/deploy.sh` stops if retained tables are in the way, and offers either a new prefix (`InventoryTablePrefix` under `parameters:`) or the delete commands. The stand-alone `deploy.sh` imports them into its inventory stack.

> **Start runs on the state machine.** Start a run on `AidaStateMachine`, not on the function. Invoking `aria-agentcore-identity-collector` directly with `{}` fails with "unknown step".

## Deploy

Deploy in the **observer account**. There are two ways to deploy the add-on, and you should only use one of them in each account and region:

| Script | Stacks | Detector | Settings file | A setting you leave out |
| --- | --- | --- | --- | --- |
| `aida-addon/deploy.sh` (recommended; `deploy/fleet.sh apply` runs it) | `aria-agentcore`, with the nested stacks `Inventory`, `Collector` and, optionally, `Detector` | optional (`detector.deploy`) | `aida-addon/deploy-config.yaml`, copied from `aida-addon/sample-deploy-config.yaml` | gets its default |
| `aida-addon/agentcore-identity-addon/deploy.sh` (the add-on alone) | `aria-agentcore-identity-inventory`, then `aria-agentcore-identity-addon` | none (`aida-addon/agentcore-identity-detector/deploy.sh` deploys it separately) | `aida-addon/agentcore-identity-addon/config.yaml`, copied from `sample-config.yaml` | keeps the deployed stack's value |

Both settings files are git-ignored, because they contain account ids and role ARNs, and both are read by `deploy_config.py`. Unknown keys and wrong types stop the script before it does anything. Neither script reads environment variables such as `DRY_RUN=1` or `NAME_PREFIX=...` any more; if one is set, the script tells you which key replaces it. AWS credentials and region still come from the usual AWS CLI places (`AWS_PROFILE`, `AWS_REGION`, the profile) unless `aws.profile` / `aws.region` are set.

### With aida-addon/deploy.sh

Run this from the repository root. `deploy/fleet.sh apply` already runs this script as its last step. Run it on its own to deploy or update just the observer, for example after `deploy/fleet.sh apply --skip-observer`.

```bash
cp aida-addon/sample-deploy-config.yaml aida-addon/deploy-config.yaml   # then uncomment and edit what you need
aida-addon/deploy.sh --help                     # all options
aida-addon/deploy.sh --dry-run                  # print the plan, make no AWS changes
aida-addon/deploy.sh --invoke                   # deploy, then run the collector once
aida-addon/deploy.sh --invoke --set detector.deploy=true --set detector.alertEmail=<you@example.com>   # with the detector
aida-addon/deploy.sh --debug                    # show the AWS CLI output that's normally hidden
```

`aida-addon/deploy.sh` does the following:

1. checks its tools and credentials, and that ARIA-gv is there (SSM `aria-export-bucket` and `AriaExportGraphStateMachine`)
2. prints the settings it's going to use
3. packages `src/collector.py`, `src/aida/` and the pinned AWS SDK (`aida-addon/lambda-requirements.txt`) into a source bucket
4. deploys the parent stack `aria-agentcore` (`aida-addon/aida-stack.yaml`), with `inventory.yaml` (nested stack `Inventory`), `template.yaml` (nested stack `Collector`) and, with `detector.deploy: true`, the escalation detector (nested stack `Detector`; see [aida-addon/agentcore-identity-detector/README.md](../agentcore-identity-detector/README.md#deploy))
5. forces a code refresh of the functions
6. with `--invoke`, starts `AidaStateMachine` once and waits for it, and fails if the execution doesn't succeed

The graph reloads in about 5 minutes. You can view it in ARIA's Neptune notebook or Graph Explorer ([Check the graph](#check-the-graph)).

You can safely re-run it; it upgrades or reapplies the existing stack in place. The settings that have their own key in the table below (`collector.namePrefix`, `collector.schedule`, `collector.accountScope`, ...) are **not** read back from the stack. If `deploy-config.yaml` leaves one out, it goes back to its default, so keep the ones you deployed with in the file. `--set section.key=value` overrides the file for one run. `deploy/fleet.sh` works out the name prefix again and reuses `DETECTOR`, `ALERT_EMAIL` and the Slack topic, but not `SCHEDULE`, `TRIGGER_EXPORT` or `TAG_KEY`/`TAG_VALUE` (set those in `deploy-config.yaml`). Parameters under `parameters:` keep their stack value if you leave them out. For the full list of keys, see [deploy/README.md, deploy.sh](../../deploy/README.md#deploysh-the-observer).

### Config (template parameters)

Template parameters that don't have their own key go under `parameters:` in `aida-addon/deploy-config.yaml`, using the parent stack's parameter name (from the Parameters section of `aida-addon/aida-stack.yaml`). For example:

```yaml
parameters:
  DisplayAccountSuffix: never
  CollectorMemoryMb: 512
```

| Parameter | Set with (`aida-addon/deploy-config.yaml`) | Default |
| --- | --- | --- |
| `ExportBucketName` | `parameters.AriaExportBucketParameter` (SSM name) | the bucket named by SSM `aria-export-bucket` |
| `ExportStateMachineArn` | `aria.exportStateMachineName` (name) | `AriaExportGraphStateMachine` in the same account and region |
| `NamePrefix` | `collector.namePrefix` | `""`, meaning every AgentCore runtime and gateway. In a shared or single-account setup that includes unrelated runtimes such as ARIA-gv's own MCP runtime, so set a prefix to narrow it down (`deploy/fleet.sh` sets `AgentIdGraph`) |
| `TagKey` / `TagValue` | `collector.tagKey` / `tagValue` | `""` (no tag filter). For example `aria:track` / `"true"`, which every fleet project sets, collects only tagged agents |
| `TriggerExport` | `aria.triggerExport` | `true` |
| `ScheduleExpression` | `collector.schedule` | `rate(6 hours)` (`""` means no schedule, so you run it by hand) |
| `AccountScope` / `MemberRoleName` / `AriaAccountsTable` | `collector.accountScope` / `memberRoleName` / `accountsTable` | `organization` / `AriaAgentGraphReadOnly` / `AriaIdCAccounts`: every ACTIVE account in ARIA-gv's account table, each read through the read-only role with that name. `account` only reads the observer account ([Organization scope](#organization-scope-which-accounts-the-collector-reads)) |
| `AccountConcurrency` | `parameters.CollectorAccountConcurrency` | `20` (how many accounts to read at once: `5`, `10`, `20` or `40`. The inventory function reserves 5 per account plus 2 of the Lambda concurrency) |
| `DisplayStripPrefix` | `parameters.DisplayStripPrefix` | `AgentIdGraph`, which strips the regex `^AgentIdGraph[A-Za-z]*[_-]` from runtime and gateway names (`AgentIdGraphAida_Orchestrator` becomes `Orchestrator`, `AgentIdGraphAida-AidaGW` becomes `AidaGW`) |
| `DisplayAccountSuffix` | `parameters.DisplayAccountSuffix` | `non-home`: agents outside the collector's own account get `-<account name or account id>` (the name from ARIA-gv's account table). `aliased`: only when the account has a name. `never`: plain names, which must then be unique across accounts |
| `BucketInventory` / `BucketScope` / `DatasetBuckets` | `parameters.BucketInventory` / ... | `true` / `classified` / `""` (see [S3 data plane](#s3-data-plane)) |
| `InventoryTablePrefix` | `parameters.InventoryTablePrefix` | `AriaAgentCore` (tables `<prefix>Agents`, `<prefix>Gateways`, ...) |
| `DeployDetector` | `detector.deploy` | `false` (`true` adds the nested stack `Detector`; its own settings are in [aida-addon/agentcore-identity-detector/README.md](../agentcore-identity-detector/README.md#deploy)) |
| (source bucket) | `stack.sourceBucket` | `aria-agentcore-addon-src-<account-id>-<region>` |
| (stack name) | `stack.name` | `aria-agentcore` |
| (plan only) | `deployment.dryRun` (or `--dry-run`) | `false` |

The parent stack also passes `DisplayStripPrefix`, `DisplayAccountSuffix`, the bucket settings, the filters and the extra accounts to the detector (when `detector.deploy: true`), so the graph and the detector's `policy.json` use the same names.

### The add-on alone: aida-addon/agentcore-identity-addon/deploy.sh

`deploy.sh` in this directory deploys the add-on without the detector, as two stand-alone stacks: first the inventory tables (`aria-agentcore-identity-inventory`), then the add-on (`aria-agentcore-identity-addon`). Use it instead of `aida-addon/deploy.sh`, not as well as it. Its settings go in `config.yaml` next to the script. Start from the sample, which documents every setting and has them all commented out:

```bash
cd aida-addon/agentcore-identity-addon
cp sample-config.yaml config.yaml   # then uncomment and edit what you need
./deploy.sh --help                  # all options
./deploy.sh --dry-run               # check what's installed and print the plan; no AWS changes
./deploy.sh                         # deploy or upgrade
./deploy.sh --invoke                # ... and run the collector once
./deploy.sh --config-file other.yaml --debug
```

A minimal `config.yaml`:

```yaml
aws:
  profile: <profile>
  region: <region>          # ARIA's region
collector:
  schedule: "rate(1 day)"
```

The flags override the file: `--dry-run` (`deployment.dryRun`), `--invoke` (`deployment.invoke`), `--debug` (`deployment.debug`), `--debug-log-file PATH` (`deployment.debugLogFile`), and `-c` / `--config-file PATH`. This script doesn't have `--set`. Without a `config.yaml` it uses the deployed stack's values and the defaults.

The script checks its tools and credentials, finds ARIA's export bucket (SSM `aria-export-bucket`) and the `AriaExportGraphStateMachine` ARN, prints the parameters it's going to use, packages `src/collector.py`, `src/aida/` and the pinned AWS SDK into a source bucket, deploys the inventory stack and then the add-on stack, and forces a code refresh of both functions. With `--invoke` it then starts `AidaStateMachine` once and waits for it, and fails if the execution doesn't succeed.

You can safely re-run it; it upgrades or reapplies the existing stacks in place. Unlike `aida-addon/deploy.sh`, a setting that `config.yaml` leaves out keeps its current value on the stack (the script prints `reused from stack` next to it), so a re-run never changes a setting you didn't write. Set one to `""` (or `[]` / `{}` for lists and maps) to clear it. The script also recovers a stack that can't be updated in its current state: it waits for a running operation to finish, continues an `UPDATE_ROLLBACK_FAILED` rollback, and deletes and re-creates a `ROLLBACK_COMPLETE` stack (a failed first create that has no resources; the inventory tables are kept either way). `ROLLBACK_FAILED` and `DELETE_FAILED` stop with instructions, because they need fixing by hand.

**Existing installations.** Before writing anything, the script checks what's installed (read-only) and prints the plan. `--dry-run` shows the plan without applying it. For each fixed name (Lambda functions, log groups, `AidaStateMachine`, the schedule and every inventory table), it asks CloudFormation which stack manages it. It doesn't rely on tags, because a retained table keeps the tag of the stack it outlived.

| Found | What `deploy.sh` does |
| --- | --- |
| nothing, or a failed first create (`REVIEW_IN_PROGRESS`) | creates the inventory stack, then the add-on stack |
| an earlier stand-alone add-on (the single-Lambda collector, or `AidaStateMachine` with an S3 staging bucket) | upgrades it in place: it waits for running executions, empties the staging bucket (which only held intermediate run data) so the update can remove it, and creates the inventory tables |
| this version | waits for running executions, then reapplies both stacks (adding any new tables) |
| inventory tables that no stack manages (kept after their stack was deleted) | **imports** them into the new inventory stack with an IMPORT change set, so their items, history and backups are kept, then adds the other tables (see the note below) |
| inventory tables in a stand-alone `inventory.yaml` stack with another name (same table prefix) | uses that stack as the inventory stack and updates it in place (set `stacks.inventory` to choose it explicitly) |
| the add-on deployed by `aida-addon/deploy.sh` (nested in its parent stack) | stops, because only one of the two deployments can exist. Upgrade it with `aida-addon/deploy.sh`, or delete the parent stack and re-run (its retained tables are then imported) |
| retained tables next to a live inventory stack, or a fixed name outside CloudFormation (for example a leftover log group) | stops and lists each resource with what to do about it |

An IMPORT change set can't create `InventoryKey`, so retained tables are imported without it, and the deploy that follows creates the key and switches them over to it in place. If the deleted stack had an `InventoryKey`, that key is still kept ([Teardown](#teardown)). With `inventory.importRetainedTables: false`, the script stops instead and offers either a new `inventory.tablePrefix` or the delete commands.

An older stack with an empty `InventoryTablePrefix` gets `AriaAgentCore`.

**Settings** (in `config.yaml`; `sample-config.yaml` documents each one). A setting you leave out keeps the deployed stack's value, or gets the default below for a new stack.

| `config.yaml` key | Template parameter | Default |
| --- | --- | --- |
| `deployment.dryRun` / `invoke` / `debug` / `debugLogFile` | | `false` / `false` / `false` / `""` (flags `--dry-run`, `--invoke`, `--debug`, `--debug-log-file`) |
| `aws.profile` / `aws.region` | | the usual AWS CLI resolution (`AWS_PROFILE`, `AWS_REGION`, the profile's region) |
| `stacks.addon` | | `aria-agentcore-identity-addon` |
| `stacks.inventory` | | `aria-agentcore-identity-inventory` (or the stand-alone stack that already holds the tables) |
| `stacks.sourceBucket` | `SourceBucket` | `aria-agentcore-addon-src-<account-id>-<region>` |
| `aria.exportBucket` | `ExportBucketName` | SSM `aria-export-bucket` |
| `aria.exportStateMachineArn` | `ExportStateMachineArn` | the `AriaExportGraphStateMachine` the script finds |
| `aria.triggerExport` | `TriggerExport` | `true` |
| `collector.namePrefix` | `NamePrefix` | `""` (every AgentCore runtime and gateway; set a prefix to narrow it down) |
| `collector.tagKey` / `tagValue` | `TagKey` / `TagValue` | `""` (no tag filter; for example `aria:track` / `"true"` collects only tagged agents) |
| `collector.schedule` | `ScheduleExpression` | `""` (no schedule; for example `"rate(1 day)"`) |
| `collector.accountScope` | `AccountScope` | `organization` (every ACTIVE account in ARIA-gv's account table) or `account` (this account only); see [Organization scope](#organization-scope-which-accounts-the-collector-reads) |
| `collector.memberRoleName` / `accountsTable` | `MemberRoleName` / `AriaAccountsTable` | `AriaAgentGraphReadOnly` / `AriaIdCAccounts` (for organization scope: the read-only role in every other account, and ARIA-gv's account table) |
| `collector.accountConcurrency` | `AccountConcurrency` | `20` (how many accounts to read at once: `5`, `10`, `20` or `40`; see [Organization scope](#organization-scope-which-accounts-the-collector-reads)) |
| `collector.displayStripPrefix` | `DisplayStripPrefix` | `AgentIdGraph` (see the table above) |
| `collector.displayAccountSuffix` | `DisplayAccountSuffix` | `non-home` (`non-home`, `aliased` or `never`; see the table above) |
| `collector.registryIntegration` | `RegistryIntegration` | `true` |
| `collector.bucketInventory` / `bucketScope` / `datasetBuckets` | `BucketInventory` / `BucketScope` / `DatasetBuckets` | `true` / `classified` / `{}` (see [S3 data plane](#s3-data-plane); `datasetBuckets` maps dataset to bucket) |
| `collector.logRetentionDays` / `functionTimeoutSeconds` / `functionMemoryMb` | `LogRetentionDays` / `FunctionTimeoutSeconds` / `FunctionMemoryMb` | `14` / `300` / `256` |
| `inventory.tablePrefix` | `InventoryTablePrefix` | `AriaAgentCore` (tables `<prefix>Agents`, `<prefix>Gateways`, ...) |
| `inventory.importRetainedTables` | | `true`: import tables that no stack manages into the inventory stack. `false`: stop instead |

## Organization scope: which accounts the collector reads

`collector.accountScope` (template parameter `AccountScope`) decides which accounts a run reads:

| Value | Accounts read |
| --- | --- |
| `organization` (default) | the add-on's own account, plus every account whose `Status` is `ACTIVE` in ARIA-gv's account table (`collector.accountsTable`, default `AriaIdCAccounts`, which ARIA-gv's ListAccounts step fills from AWS Organizations). Suspended accounts and accounts pending closure are skipped. Every other account is read through the read-only role `collector.memberRoleName` (default `AriaAgentGraphReadOnly`) in that account |
| `account` | only the account the add-on is deployed in |

How a run uses the list:

- `Prepare` reads the table at the start of every run, so an account that ARIA-gv adds gets read from the next run onwards.
- The list fails closed. If the table can't be read, or has no active accounts, `Prepare` fails and nothing is written. Otherwise a run with fewer accounts would mark everything in the missing accounts as removed.
- An account whose role can't be assumed (for example, because the role isn't deployed there yet) is recorded as an error on the run (`inventoryErrors`) and keeps its earlier items. The other accounts are read as usual.
- Agents in other accounts are labelled with their account's name from the table (`Planner-Prod`, `Planner-Prod-role`). An account without a name is shown by its account id (`DisplayAccountSuffix`).
- The escalation detector watches the same accounts, so give it the same `AccountScope`. It reads its own account through the AWS APIs on every run, and the other accounts as this inventory last saw them, so a change in another account reaches the detector after the next `AidaStateMachine` run.

In organization scope, `CollectorRole` can `dynamodb:Scan` the account table and `sts:AssumeRole` the role named `MemberRoleName` in any account in the add-on account's organization (with the condition that `aws:ResourceOrgID` equals `${aws:PrincipalOrgID}`). The detector's `DetectorRole` only reads the account table and the inventory tables.

**Size.** `Prepare` stores the account list on the `Runs` table in batches of 10 and only passes the batch numbers on (about 6 bytes per 10 accounts), so the list doesn't count against the 256 KiB that Step Functions passes between states. The `Accounts` map runs one child execution per batch, `AccountConcurrency` at a time (default 20; 5, 10, 20 or 40), and each child reads its accounts one after the other. Every child has its own execution history, so the number of accounts isn't limited by an execution's 25,000 history events. The Agent Registry is read in each account's child execution, and the export merges the records. `Roles` only reads the accounts that hold a role or a target Lambda, and `UnusedAccess` reads the home account and the accounts that hold a role, 8 at a time (`AIDA_MAX_WORKERS`).

These are estimates, not measurements, for 10,000 accounts with few agents each. At a few seconds per account, a run takes 30 to 60 minutes at the default concurrency (a run times out after 4 hours) and costs about 80,000 Step Functions state transitions, which is roughly $2 at $0.025 per 1,000. The inventory function reserves 5 times `AccountConcurrency` plus 2 of the account's Lambda concurrency (102 at 20), so the account's quota has to leave room for that. `Roles` and `UnusedAccess` grow with the number of agent roles rather than accounts, and the export grows with the number of resources (raise `FunctionMemoryMb` for very large inventories).

**Upgrading from `collector.extraAccountRoles`.** The settings `collector.extraAccountRoles` and `collector.accountAliases` have been removed. `deploy.sh` and `aida-addon/deploy.sh` stop with an error naming them if a settings file still has them, and the detector's `deploy.sh` warns about `EXTRA_ROLES` and `ACCOUNT_ALIASES`. A stack upgraded without `collector.accountScope` reads the whole organization. Until the read-only role exists in an account, every run records that account's `sts:AssumeRole` failure as an error and keeps its earlier items. Set `collector.accountScope: account` to read just one account.

### Deploy the read-only role to the organization

Create the role from `cross-account-read-role.yaml` in every account with a service-managed StackSet, from the management account (or a delegated administrator for StackSets). Automatic deployment also creates it in accounts that join the organization later. From the repository root:

```bash
aws cloudformation create-stack-set \
  --stack-set-name aria-agentcore-readonly-role \
  --template-body file://aida-addon/agentcore-identity-addon/cross-account-read-role.yaml \
  --parameters ParameterKey=TrustedAccountId,ParameterValue=<aria-gv-account-id> \
  --permission-model SERVICE_MANAGED \
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
  --capabilities CAPABILITY_NAMED_IAM
aws cloudformation create-stack-instances \
  --stack-set-name aria-agentcore-readonly-role \
  --regions <region> \
  --deployment-targets OrganizationalUnitIds=$(aws organizations list-roots --query 'Roots[0].Id' --output text)
```

- One region is enough, because IAM roles are global.
- A service-managed StackSet doesn't deploy to the management account. To read agents there, deploy the template in the management account as a stack:

  ```bash
  aws cloudformation deploy --stack-name aria-agentcore-readonly-role \
    --template-file aida-addon/agentcore-identity-addon/cross-account-read-role.yaml --capabilities CAPABILITY_NAMED_IAM \
    --parameter-overrides TrustedAccountId=<aria-gv-account-id>
  ```

- The ARIA-gv account doesn't need the role, because the collector reads it with its own role. If the StackSet creates one there, it isn't used.
- Use the same `RoleName` everywhere. If you change it, set `collector.memberRoleName` to match.
- `deploy/fleet.sh apply` deploys the role in each domain account itself (stack `aria-agentcore-readonly-role`, step 4), so the demo doesn't need a StackSet. The domain accounts must be in the observer account's organization. Only use one of the two methods in an account, because both create a role named `AriaAgentGraphReadOnly`.

The template's parameters:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `TrustedAccountId` (required) | | the account where the collector and the detector run (the ARIA-gv account). Only its roles under the IAM path `/aria-agentcore/` can assume the role |
| `RoleName` | `AriaAgentGraphReadOnly` | role name |

**Who can assume it.** The trust policy names the `TrustedAccountId` account root, with the condition `ArnLike aws:PrincipalArn arn:aws:iam::<TrustedAccountId>:role/aria-agentcore/*`. The add-on's `CollectorRole` and the detector's `DetectorRole` both have that path, so both can assume the role, and a replaced role (new ARN, same path) keeps working without any change here. Any other role that an administrator of that account creates under the same path, and allows `sts:AssumeRole`, could assume it too, so keep that path for these two roles only. There's no longer a `TrustedRoleArn` parameter; a stack deployed with it updates fine without it.

Update the read roles and the observer stack together. A read role from this template refuses a collector or detector role that doesn't have the path (an observer stack from an earlier version), and a read role from an earlier template that names the old `CollectorRole` ARN refuses the new one. Either way, that account's reads fail and are reported as errors, and its earlier items are kept. `deploy/fleet.sh apply` deploys the read roles (step 4) just before the observer (step 5).

The role is read-only. It has:

- AgentCore: `List/GetAgentRuntime`, `List/GetGateway`, `List/GetGatewayTarget`, `ListPolicyEngines`, `ListPolicies`, `GetPolicy`, `GetWorkloadIdentity`, `ListTagsForResource`, `ListOauth2CredentialProviders`, `GetOauth2CredentialProvider` (client id only), `ListApiKeyCredentialProviders`
- Agent Registry: `ListRegistries`, `ListRegistryRecords`
- S3: `ListAllMyBuckets`, `GetBucketTagging`, `GetBucketPolicy` (no object access)
- Lambda: `GetFunctionConfiguration`
- IAM: `GetRole`, `ListRolePolicies`, `GetRolePolicy`, `ListAttachedRolePolicies`, `GetPolicy`, `GetPolicyVersion`
- Access Analyzer: `ListAnalyzers`, `ListFindings`, `GetFinding`. The V2 API calls are authorized by the V1 action names, so granting `ListFindingsV2` / `GetFindingV2` does nothing and you'd silently get zero findings.

`Resource: "*"` is only used on the six List actions that have no resource type (`ListAgentRuntimes`, `ListGateways`, `ListPolicyEngines`, `ListRegistries`, `ListAllMyBuckets`, `ListAnalyzers`). Everything else names this account's resources (in any region, because the role is global): AgentCore resources, registries, Lambda functions, roles and customer managed policies, the AWS managed policies (`arn:aws:iam::aws:policy/*`), analyzers, and buckets with `s3:ResourceAccount` equal to this account. `lambda:GetFunctionConfiguration` also returns each function's environment variables (no Lambda read returns the role without them); the collector only keeps the name, role and runtime.

If an action is missing, the collection still carries on. The account's `WorkloadIdentity` nodes are still created from the runtime's ARN, but with an empty `createdtime`. `trustpolicy` is empty without `iam:GetRole`. Without the `access-analyzer:*` actions, the account's roles get no `UnusedAccessFinding` nodes (although an `ORGANIZATION_UNUSED_ACCESS` analyzer that the home account can see may still cover them). If the account can't be reached at all, the run continues without it.

## Refresh / schedule

Run it again whenever you want to pick up new agents or changed grants. Each run resets and reloads the graph (see the warning under [Prerequisites](#prerequisites)).

```bash
SM=$(aws cloudformation describe-stacks --stack-name aria-agentcore \
  --query "Stacks[0].Outputs[?OutputKey=='CollectorStateMachineArn'].OutputValue" --output text)
EXEC=$(aws stepfunctions start-execution --state-machine-arn "$SM" --query executionArn --output text)
aws stepfunctions describe-execution --execution-arn "$EXEC" --query '[status,output]'   # repeat until not RUNNING
```

`aida-addon/deploy.sh` also schedules it, every 6 hours by default (`collector.schedule`, for example `"rate(1 day)"`; `""` means no schedule). The stand-alone `deploy.sh` doesn't add a schedule unless you set `collector.schedule`, and its state machine is the `StateMachineArn` output of the stack `aria-agentcore-identity-addon`. The schedule starts `AidaStateMachine`. The Step Functions console shows each step with its input and output, and links to the step's log stream.

A run started while another one is running stops at `Prepare` ([One run at a time](#how-it-works)).

To run every step in a single local process, run `python src/collector.py`. You might do this with read-only credentials and `DRY_RUN=true`, which prints the graph instead of writing it. Without `INVENTORY_TABLE_PREFIX` it keeps the inventory in memory rather than in the DynamoDB tables. A local run doesn't check for a running execution, so don't point it at the deployed tables while the state machine is running.

To query the inventory, scan or get items from the tables. For example, to list the agents the last run saw:

```bash
aws dynamodb scan --table-name AriaAgentCoreAgents --filter-expression "active = :t" \
  --expression-attribute-values '{":t":{"BOOL":true}}' --projection-expression "id, #n, account, lastSeen" \
  --expression-attribute-names '{"#n":"name"}'
```

## Unused-access findings

The collector attaches IAM Access Analyzer **unused-access** findings to each agent role. You need to create an analyzer once, by hand, and unused-access analysis is a paid feature. The collector reads the analyzers in the accounts it collects (the observer account, and each workload account through its read-only role), in the deployment region. An account analyzer covers the roles in its own account, and an organization analyzer covers every account it analyzes.

**One account.** Create an account analyzer in that account:

```bash
aws accessanalyzer create-analyzer --analyzer-name UnusedAccess --type ACCOUNT_UNUSED_ACCESS \
  --configuration '{"unusedAccess":{"unusedAccessAge":1}}'
```

**Several accounts (an organization).** One organization analyzer in the observer account covers the roles in every workload account. The observer account has to be the IAM Access Analyzer delegated administrator, and only the management account can make it one ([Add a delegated administrator](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-delegated-administrator-add.html)):

```bash
# 1. In the management account (once): trusted access, then the delegation. In the IAM console,
#    Access Analyzer > Analyzer settings > Add delegated administrator does both.
aws organizations enable-aws-service-access --service-principal access-analyzer.amazonaws.com
aws organizations register-delegated-administrator --service-principal access-analyzer.amazonaws.com \
  --account-id <observer account id>

# 2. In the observer account, in the deployment region:
aws accessanalyzer create-analyzer --analyzer-name AgentIdGraph-OrgUnusedAccess --type ORGANIZATION_UNUSED_ACCESS \
  --configuration '{"unusedAccess":{"unusedAccessAge":2}}'
```

An organization analyzer in the **management** account (for example one created from the IAM console) shows its findings there, but the collector doesn't see it, because the management account isn't one of the accounts it reads. If you already have one, keep it and add the observer account's analyzer as well; each analyzer is billed separately. Alternatively, one account analyzer per workload account works without the delegation.

A permission only counts as unused once it has gone unused for `unusedAccessAge` days, and the role must be at least that old. So findings for a new role show up after that many days plus the analyzer's next scan, and the collector picks them up on its next run. This is what the steward's deliberately over-broad inline policy `OverBroadAccess` (`s3:*`, `dynamodb:*`, `secretsmanager:*`) is there to show.

How the collector reads them: it queries IAM Access Analyzer itself, without relying on ARIA's Access Analyzer poller. It lists the ACTIVE analyzers of type `ACCOUNT_UNUSED_ACCESS` / `ORGANIZATION_UNUSED_ACCESS`, then for each agent role calls `ListFindingsV2` (filter `resource = <role ARN>`, `status = ACTIVE`) and `GetFindingV2`. Each finding becomes an `UnusedAccessFinding` node (`~id` = finding id) with the String properties `resourcearn`, `findingtype`, `accesstype` (`UNUSED`), `resourcetype`, `status`, `numberofunusedactions`, `numberofunusedservices` and `lastaccessed`, linked by `RoleName -HAS_UNUSED_ACCESS-> UnusedAccessFinding`. The counts are 0 for `UnusedIAMRole` findings, which only have a last-accessed time. The output files are `AgentCoreUnusedFindings.csv` and `AgentCoreHasUnusedAccess_Edge.csv`; they're always written, with just the header when there are no findings. If the account has no unused-access analyzer, this step is skipped without an error, and a failure only affects that analyzer, role or finding. Edge ids are deterministic. If ARIA's own poller later ingests the same finding, the node merges on `~id`, but ARIA's edge (which has a random id) would sit parallel to ours.

## Check the graph

The Neptune graph is private to its VPC, so query it from ARIA's Neptune notebook (`%%oc`) or through the ARIA MCP server, not directly from your laptop. From a terminal, `python3 aida-addon/agentcore-identity-mcp-server/query_graph.py "<query>"` runs a read-only query through the deployed ARIA MCP server. It only opens `https://` endpoints and never follows a redirect, so the token can't be sent anywhere else. After a collector run, wait for the reload to finish (the `AriaExportGraphStateMachine` execution shows `SUCCEEDED`). To get a sign-in URL for the notebook:

```bash
aws sagemaker create-presigned-notebook-instance-url \
  --notebook-instance-name aws-neptune-analytics-Aria-Jupyter-Notebook \
  --query AuthorizedUrl --output text
```

```
MATCH (n) WHERE n:AgentRuntime OR (n:RoleName AND n.policycount IS NOT NULL) OR n:WorkloadIdentity OR n:Gateway OR n:GatewayTarget OR n:Registry
RETURN labels(n) AS label, count(*) AS n
```
```
MATCH (a:AgentRuntime)-[r]->(b)
RETURN a.name AS from, type(r) AS edge, r.plane AS plane, coalesce(b.name, b.`~id`) AS to ORDER BY from
```
```
MATCH (a:AgentRuntime)-[:DELEGATES_TO]->(b:AgentRuntime) RETURN a.name, b.name
```
```
MATCH (b:ExternalResource) WHERE b.resourcetype = 'S3' RETURN b.name, b.dataclassification, b.owneraccount
```
```
MATCH (r:RoleName)-[:HAS_UNUSED_ACCESS]->(f:UnusedAccessFinding) RETURN r.name, f.findingtype, f.numberofunusedactions
```

Rough counts for the fleet in single-account mode (only the fleet's own resources, whose physical names start with `AgentIdGraph`):

| Item | Expected |
| --- | --- |
| `AgentRuntime` / `RoleName` with `policycount` (the roles the add-on writes; ARIA's other roles have no `policycount`) | 6 / 6 (Orchestrator, Research, CustomerData, Notification, Finance, DataSteward) |
| `WorkloadIdentity` (one per runtime and gateway) | 8 (9 with `GITHUB_REPO`) |
| `Gateway` / `GatewayTarget` | 2 / 2 (`AidaGW` with `RefundTool`, and `DataGW` with the steward). 3 / 3 with `GITHUB_REPO` (`GitHubGW` with `GitHub`) |
| `PolicyEngine` / `CedarPolicy` | 2 / 2 in the starting state (`AidaGW`'s refund limit, and `DataGW`'s one open policy). 2 / 5 after the fix, when the four scoped `AgentIdGraphDataGov/policies/*.cedar.tmpl` policies replace the single `policies/open/` one |
| `CAN_INVOKE` / `DELEGATES_TO` / `DENIES` | 3 / 3 / 1 (Orchestrator to Research, Finance and CustomerData; CustomerData denied Notification). There's one more `DENIES`, to the `DataGW` gateway, while the [demo](../../demo/README.md)'s containment deny is in place, and Research then has no `CAN_INVOKE_GATEWAY` or `CAN_CALL_TOOL` to `DataGW` |
| S3 buckets (`ExternalResource`, `resourcetype` S3) | 3, classified `internal`, `confidential`, `confidential` |
| `Registry` | 1 hub per registry, if there is one |
| `CREATED_IN` | one per runtime, gateway, bucket and non-agent role (ARIA places the agent execution roles itself), and one `AccountName` reference node per distinct account |

There should be no duplicate nodes and no parallel edges (one `CAN_INVOKE_GATEWAY` edge per agent and gateway, and one edge per Cedar policy and target). The only node pairs with two edges between them are ARIA's own (`CREATED_IN` and `BELONGS_TO` on its role-to-account nodes).

In multi-account mode the counts are the same, spread over the domain accounts. The agents outside the observer account have the alias suffix `AIDA`, `Finance` or `DataGov` in their display names (the `AccountName` nodes themselves are bare reference nodes, named by ARIA). `UnusedAccessFinding` nodes only appear if an unused-access analyzer exists and the roles qualify, which can take a day or more (see [Unused-access findings](#unused-access-findings)).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| The collector finds 0 runtimes (the run's output has a `warning`) | `collector.namePrefix` or `collector.tagKey`/`tagValue` (`NAME_PREFIX`, `TAG_KEY`/`TAG_VALUE` for `deploy/fleet.sh`) matches nothing, so nothing is written and the ARIA export isn't started. Loosen the filters; empty values track every runtime and gateway |
| The collector tracks agents that aren't yours (more than the fleet's 6) | `collector.namePrefix` is empty by default, so every AgentCore runtime in the account is collected (for example ARIA-gv's own MCP runtime). When you run `aida-addon/deploy.sh` or the stand-alone `deploy.sh` on their own, set `collector.namePrefix: AgentIdGraph` in the settings file and re-run. (`deploy/fleet.sh` already passes it; with `fleet.sh`, check that your shell doesn't export a different `NAME_PREFIX`) |
| An account's agents are missing from the graph | One of these: the account isn't `ACTIVE` in ARIA-gv's account table (`collector.accountsTable`, which ARIA-gv's ListAccounts step fills), `collector.accountScope` is `account`, the read-only role is missing in that account or has a different name from `collector.memberRoleName`, the role doesn't trust the observer account, or the region is different. `inventoryErrors` names the account if its role couldn't be assumed |
| `inventoryErrors` shows `AccessDenied` on `sts:AssumeRole` for an account | The read role and the observer stack are from different versions: the role only trusts roles under `/aria-agentcore/`, or still names an older `CollectorRole` ARN. Redeploy both (`deploy/fleet.sh apply` does this, read roles first). See [Organization scope](#organization-scope-which-accounts-the-collector-reads) |
| An execution fails at `Prepare`: `execution ... of AidaStateMachine is still running` | Another run (the schedule, `--invoke` or a manual start) is still going. Wait for it to finish; only one run at a time can write the inventory |
| An execution fails at `Prepare`: `cannot read the account table` or `lists no ACTIVE account` | With `collector.accountScope: organization`, every run reads ARIA-gv's account table first and stops if it can't (otherwise the run would mark the other accounts' agents as removed). Check that ARIA-gv's ListAccounts step has run in this account and region, and that `collector.accountsTable` names its table. Or set `collector.accountScope: account` |
| `inventoryErrors` lists read errors (`<kind> <resource>: <error>`) | Part of an account couldn't be read, so that account's items keep their last state. Fix the permission or the resource it names, and run again |
| Buckets or data edges are missing from the graph | The read-only role needs `s3:ListAllMyBuckets`, `GetBucketTagging` and `GetBucketPolicy` on its own account's buckets. `cross-account-read-role.yaml` grants them, so redeploy any role stack made from an older template. Untagged buckets are skipped by default (`BucketScope`; see [S3 data plane](#s3-data-plane)) |
| The graph is empty or incomplete right after a collector run | That's expected: each run resets and reimports the whole graph, which takes about five minutes. Wait, and check that the `AriaExportGraphStateMachine` execution shows `SUCCEEDED`. Set `aria.triggerExport: false` to avoid reloads |
| No `UnusedAccessFinding` / `HAS_UNUSED_ACCESS` | The collector only reads findings from an ACTIVE unused-access analyzer. Create one ([Unused-access findings](#unused-access-findings)) and give it time to produce findings |
| `Could not connect to the endpoint ... neptune-graph` | The graph is private to its VPC. Query it from ARIA's notebook or through the ARIA MCP server ([Check the graph](#check-the-graph)) |
| Reading an inventory table or a function log fails with a KMS `AccessDenied` | The tables are encrypted with `InventoryKey` and the logs with `AddonKey`. Your IAM policy needs `kms:Decrypt` on that key, and `ReadOnlyAccess` doesn't include it ([Encryption](#encryption-backups-and-concurrency)) |
| A collector run during a deploy fails with a KMS access-denied error | The first deploy with the keys switches the tables to `InventoryKey` before the roles are allowed to use it. Wait for the deploy to finish and start the run again ([Encryption](#encryption-backups-and-concurrency)) |
| The deploy fails on `ReservedConcurrentExecutions` (unreserved concurrency below its minimum) | Lambda keeps 100 concurrent executions unreserved. At the defaults the add-on reserves 103 (104 with the detector) on top of the 47 that ARIA-gv's own functions reserve, so the account needs a limit of at least 250 (251). Lower `AccountConcurrency` (`parameters.CollectorAccountConcurrency` for `aida-addon/deploy.sh`, `collector.accountConcurrency` for the stand-alone `deploy.sh`), or ask for a higher Lambda concurrency quota in the account ([Encryption](#encryption-backups-and-concurrency)) |

## Files

| File | Purpose |
| --- | --- |
| `template.yaml` | the add-on: either the nested stack `Collector` of `aida-addon/aida-stack.yaml`, or the stand-alone stack `aria-agentcore-identity-addon` (`AidaStateMachine`, the inventory and export functions and their roles, and the optional schedule) |
| `inventory.yaml` | the DynamoDB inventory tables and their key `InventoryKey`: either the nested stack `Inventory` of `aida-addon/aida-stack.yaml`, or the stand-alone stack `aria-agentcore-identity-inventory` |
| `deploy.sh`, `sample-config.yaml` | deploy the add-on alone, without the detector ([The add-on alone](#the-add-on-alone-aida-addonagentcore-identity-addondeploysh)). Copy the sample to `config.yaml`, which git ignores |
| `deploy_config.py` | the settings-file reader for `deploy.sh` and `aida-addon/deploy.sh` (Python standard library only) |
| `cross-account-read-role.yaml` | the read-only role to create in every other account in the organization, with a StackSet ([Organization scope](#organization-scope-which-accounts-the-collector-reads)) |
| `src/aida/steps.py` | the state machine's task handlers (`inventory_handler`, `export_handler`) |
| `src/aida/inventory_*.py` | one module per inventory area: `agentcore` (runtimes, gateways, targets, identities, policy engines, Cedar policies), `iam` (roles, Lambda functions, unused access), `credentials` (outbound auth), `services` (external services), `registry`, `buckets` |
| `src/aida/cedar.py`, `graph.py`, `naming.py` | Cedar parsing, edge derivation, display names |
| `src/aida/csv_export.py` | the Neptune CSVs, and the check before starting the ARIA export |
| `src/aida/inventory_store.py` | the DynamoDB inventory: tables, item layout and change history (held in memory for local runs) |
| `src/collector.py` | the entry point the detector imports, and the local runner |

## Teardown

```bash
aws cloudformation delete-stack --stack-name aria-agentcore
aws cloudformation wait stack-delete-complete --stack-name aria-agentcore
```

This removes the add-on (the state machine, the Lambda functions with their roles and log groups, the schedule, and the detector if you deployed it) and the `Runs` table, and schedules `AddonKey` for deletion after 7 days. `deploy/fleet.sh destroy --observer` deletes the stack along with the fleet. For the stand-alone deployment, delete the stack `aria-agentcore-identity-addon` first, then `aria-agentcore-identity-inventory` (which has the `Runs` table) in the same way. The resource tables (`<prefix>Agents`, ...) are **kept**, with their history. Delete them yourself (`aws dynamodb delete-table --table-name <name>`) if you don't need them any more. Otherwise `aida-addon/deploy.sh` stops when it finds them, and the stand-alone `deploy.sh` imports them.

`InventoryKey` is kept along with the tables, and costs about 1 USD a month until it's deleted. Make a note of its ARN while a table still exists. Only schedule it for deletion once the tables are gone and you no longer need their backups, because without the key they can't be read:

```bash
aws dynamodb describe-table --table-name AriaAgentCoreAgents --query Table.SSEDescription.KMSMasterKeyArn --output text
aws kms schedule-key-deletion --key-id <key-arn> --pending-window-in-days 7   # after the tables and backups are gone
```

The deploy script creates the source bucket `aria-agentcore-addon-src-<account-id>-<region>` outside the stack, so empty and delete it yourself if you don't need it any more. Delete the read-only role's StackSet (or its stacks in the other accounts) too.

The agent CSVs stay in ARIA's export bucket and would be imported again on every ARIA export. To remove the agents from the graph, delete the CSVs first, then run ARIA's export state machine once more (it resets the graph and reimports the bucket):

```bash
BUCKET=$(aws ssm get-parameter --name aria-export-bucket --query Parameter.Value --output text)
aws s3 ls "s3://$BUCKET/" | grep AgentCore          # review
aws s3 rm "s3://$BUCKET/" --recursive --exclude "*" --include "AgentCore*.csv"
aws stepfunctions start-execution --state-machine-arn <AriaExportGraphStateMachine-arn>
```
