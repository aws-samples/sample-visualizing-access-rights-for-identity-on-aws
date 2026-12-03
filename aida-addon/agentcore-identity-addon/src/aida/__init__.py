"""AIDA: the ARIA-gv AgentCore identity add-on, which runs as the AidaStateMachine Step Functions workflow.

The state machine (see aida.steps) works in two phases:

  1. Inventory. There is one step per resource type, run per account where that makes sense. The steps
     cover agent runtimes, gateways and their targets, roles, workload identities, outbound auth
     (credential providers and target auth), gateway policy (ENFORCED_BY), policy engines and Cedar
     policies, gateway external services, AWS Agent Registry records, the S3 data plane, the Lambda
     functions behind targets, and IAM Access Analyzer unused-access findings. Each step saves what it
     finds to the DynamoDB inventory tables (aida.inventory_store), one table per resource type.
  2. Export. The run's inventory is read back from the tables, and the nodes and edges are written as
     Neptune Analytics bulk-load CSVs to the ARIA-gv export bucket. ARIA's AriaExportGraphStateMachine
     then imports them. The last step starts that import when TRIGGER_EXPORT is set.

The access graph:

  AgentRuntime  -HAS_ROLE->            RoleName
  RoleName       -CAN_INVOKE->          AgentRuntime        (InvokeAgentRuntime grant)
  RoleName       -CAN_INVOKE_GATEWAY->  Gateway             (InvokeGateway grant)
  AgentRuntime  -CAN_INVOKE_GATEWAY->  Gateway             (the role's grant carried over to the runtime via
                                                           HAS_ROLE, or for a CUSTOM_JWT gateway, a token the
                                                           runtime can fetch from a provider whose client the
                                                           gateway allows)
  AgentRuntime  -USES_CREDENTIAL->     CredentialProvider  (GetResourceOauth2Token / GetResourceApiKey grant)
  GatewayTarget -USES_CREDENTIAL->     CredentialProvider  (the target's outbound auth, property grant)
  RoleName       -CAN_ACCESS->          ExternalResource    (other role policy grants)
  Gateway       -HAS_TARGET->          GatewayTarget
  GatewayTarget -CAN_CALL->            ExternalResource    (backing Lambda)
  ExternalResource(Lambda) -HAS_ROLE-> RoleName             (the Lambda's execution role)
  AgentRuntime  -HAS_IDENTITY->        WorkloadIdentity    (AgentCore workload identity)
  Gateway       -HAS_IDENTITY->        WorkloadIdentity
  RoleName       -HAS_UNUSED_ACCESS->   UnusedAccessFinding (IAM Access Analyzer, ACTIVE)
  ExternalResource(S3 bucket) -GRANTS_ACCESS_TO-> RoleName | AccountName   (bucket policy Allow)
  RoleName       -CAN_ACCESS{expanded}-> ExternalResource  (an s3 grant on * gets one extra edge per
                                                           inventoried bucket; the wildcard edge is kept)
  AgentRuntime  -CALLS_MCP->           ExternalService     (AGENT_MCP_SERVERS environment variable)
  GatewayTarget -CAN_CALL->            AgentRuntime        (a runtime exposed as a gateway target)
  CedarPolicy   -APPLIES_TO{effect}->  RoleName
  CedarPolicy   -PERMITS|FORBIDS{action,limit}-> GatewayTarget   (limit: e.g. dataset = research)
  RoleName       -CAN_CALL_TOOL{dataset}-> GatewayTarget    (a permit that no forbid cancels, from an engine
                                                           attached to the gateway; if that engine is
                                                           LOG_ONLY, every role that can invoke the gateway)

Every edge CSV has a plane:String column, 'identity' (who can do what) or 'infra' (how things are
wired), so the graph can be viewed either way.

RoleName nodes hold the role's trust policy and policies as compact JSON strings, clipped at 4000
characters. CAN_INVOKE, CAN_INVOKE_GATEWAY, DENIES and CAN_ACCESS edges record the policy names and
the matched actions behind them. Node ids are ARNs, so the IAM Access Analyzer findings that ARIA
already ingests attach to the same RoleName nodes. Everything uses IAM authentication, and no LLM is
involved.

Config (environment variables):
  INVENTORY_TABLE_PREFIX   (required) prefix of the DynamoDB inventory tables (inventory.yaml). The
                           inventory steps write to them and the export step reads them back. See
                           aida/inventory_store.py for the tables and item layout.
  EXPORT_BUCKET            (required by the export function) ARIA-gv export bucket name
  EXPORT_PREFIX            S3 key prefix in the export bucket (default "")
  AGENTCORE_NAME_PREFIX    only collect resources whose name starts with this
                           (default "", meaning every runtime and gateway in the account)
  AGENTCORE_TAG_KEY        optional: only collect runtimes and gateways with this tag
  AGENTCORE_TAG_VALUE      optional: and only when the tag has this value (needs AGENTCORE_TAG_KEY)
  ACCOUNT_SCOPE            "organization" (default): the home account plus every ACTIVE account in
                           ARIA-gv's account table, each read through MEMBER_ROLE_NAME. "account": the
                           home account only. See aida/accounts.py.
  MEMBER_ROLE_NAME         read-only role (cross-account-read-role.yaml) in each of the organization's
                           other accounts (default "AriaAgentGraphReadOnly")
  ARIA_ACCOUNTS_TABLE      ARIA-gv's account table, which ARIA fills from AWS Organizations (default
                           "AriaIdCAccounts"). Its account names are used in the display names of agents
                           in other accounts.
  ACCOUNT_CONCURRENCY      how many accounts the state machine reads at once (child executions of the
                           Accounts map; template parameter AccountConcurrency, default 20)
  AIDA_MAX_WORKERS         how many accounts a multi-account step (Roles, UnusedAccess) reads at once
                           inside one function (default 8)
  REGISTRY_INTEGRATION     "false" to skip reading AWS Agent Registry record status (default "true")
  DISPLAY_STRIP_PREFIX     project prefix to remove from display names, using the regex
                           ^<prefix>[A-Za-z]*[_-]. Default "AgentIdGraph", which turns AgentIdGraph_Research
                           into Research, AgentIdGraphAida_Orchestrator into Orchestrator and
                           AgentIdGraphAida-AidaGW into AidaGW. A prefix that already ends in _ or - is
                           removed as-is.
  DISPLAY_ACCOUNT_SUFFIX   "non-home" (default): agents outside the collector's own account get a
                           "-<account name or account id>" suffix. "aliased": only when the account has a
                           name in ARIA_ACCOUNTS_TABLE. "never": no suffix, so names must be unique across
                           accounts.
  BUCKET_INVENTORY         "false" to skip the S3 bucket inventory (default "true")
  BUCKET_SCOPE             "classified" (default): only buckets with a data-classification tag. "all":
                           every bucket. CDK assets buckets are always skipped.
  BUCKET_MAX_READS         maximum number of buckets per account whose tags are read (default 300)
  DATASET_BUCKETS          optional dataset=bucket pairs, e.g. "research=research-data,finance=fin-data".
                           Without it, the bucket's "dataset" tag or a "<dataset>-data" name is used.
  EXPORT_STATE_MACHINE_ARN ARN of ARIA's AriaExportGraphStateMachine (optional, export function)
  TRIGGER_EXPORT           "true" to start the export state machine once the CSVs are written
                           (defaults to "true" when the ARN is set)
  UNUSED_MAX_DETAIL_CALLS  maximum GetFindingV2 calls per run (default 200)
  ALLOW_EMPTY              "true" to carry on (write the CSVs and trigger the ARIA export) even when no
                           runtime or gateway matches the discovery filters. By default such a run is
                           refused: the export resets the graph, so an empty run would delete every agent.
  DRY_RUN                  "true": the export step prints the graph instead of writing it
"""
