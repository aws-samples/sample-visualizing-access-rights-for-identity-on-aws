# AgentCore-aware ARIA-gv MCP server

This is an [MCP](https://modelcontextprotocol.io) server that exposes the ARIA-gv (Access Rights for Identity on AWS) Neptune Analytics access graph as tools. It also covers the Amazon Bedrock AgentCore agent identity data that [`agentcore-identity-addon`](../agentcore-identity-addon) loads into the same graph.

It's a superset of ARIA-gv's own MCP server (in the [ARIA-gv repository](https://github.com/aws-samples/sample-visualizing-access-rights-for-identity-on-aws)). All 11 ARIA tools are still here: `graph_client.py` and `queries.py` come from the base server, with one change, which is that `get_principal_access` applies its `account` filter to the rows (in the base server the filter only empties columns). On top of those, `agentcore_queries.py` adds 12 AgentCore tools that know about agents, registry status, outbound credentials, the data plane (`data_reach`) and the two graph planes (`graph_view`).

The Neptune graph is private and has no public endpoint, so this server is how an assistant queries it. An MCP client such as Kiro or Claude Desktop can use it to answer questions like:

- "Show me how Bob was able to update this critical resource." (ARIA)
- "Which roles have unused access?" (ARIA)
- "What can the Finance agent reach, including through delegation?"
- "Who can invoke CustomerData?"
- "Which agents can reach the process_refund Lambda?"
- "Which agent identities are over-privileged?"

The server turns each question into a read-only [openCypher](https://opencypher.org/) query, runs it against the graph through the `neptune-graph` data plane, and returns the rows once, as compact JSON text. If a query fails, the response also includes the generated `query` so you can run it in Neptune Graph Explorer.

## Tools

### ARIA-gv tools (from the base server)

| Tool                           | Purpose                                                                                                                        |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------ |
| `describe_graph_schema`        | Return the node and edge model and the property names: the ARIA model, followed by the AgentCore layer                         |
| `find_access_paths`            | How a user reaches a resource (permission set, direct role or role chaining; optional action filter)                           |
| `who_can_access`               | Every principal that can reach a resource (permission set, direct role or role chaining)                                       |
| `get_principal_access`         | Full access report for one user (permission set, direct role or role chaining). `account` drops the rows for other accounts    |
| `get_principal_access_summary` | Short summary of what a user can reach, grouped by route and grant                                                             |
| `find_unused_access`           | Roles with unused-access findings, most unused actions first                                                                   |
| `find_external_access`         | External principals (other accounts, federated or service principals, PUBLIC) that can reach internal resources                |
| `find_role_assumption_paths`   | Trace IAM role-assumption chains over CAN_ASSUME trust edges (backward: who can assume a role; forward: what a role can reach) |
| `list_entities`                | List users, groups, permission sets, accounts, roles, assumable roles, resources or external principals                        |
| `graph_summary`                | Node counts per label, including the AgentCore labels. Also works as a connectivity check                                      |
| `execute_cypher`               | Run any read-only openCypher query                                                                                             |

### AgentCore tools (new)

| Tool                          | Parameters                                                                         | Purpose                                                                                                                                                                                                                                                                                                                               |
| ----------------------------- | ---------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `list_agents`                 | `name?`, `account?`, `limit=100`                                                   | Agent runtimes with their execution role, workload identity, and one hop of `delegates_to` / `delegated_from`                                                                                                                                                                                                                         |
| `list_agentcore_entities`     | `entity`, `limit=100`                                                              | List one kind of node: `agents`, `agentroles`, `workloadidentities`, `gateways`, `gatewaytargets`, `externalresources`, `buckets` (inventoried S3 buckets with classification, owner account and dataset), `registries`, `registryrecords`, `credentialproviders`, `externalservices`, `mcpservers`, `policyengines`, `cedarpolicies` |
| `get_agent_details`           | `agent`                                                                            | Everything about one agent: runtime, execution role trust policy and permission policy JSON, workload identity and OAuth2 return URLs, ARIA role `source`, unused-access findings                                                                                                                                                     |
| `get_agent_access`            | `agent`, `include_platform_defaults=false`, `include_delegated=true`, `max_hops=5` | What an agent can reach. See [get_agent_access](#get_agent_access) below                                                                                                                                                                                                                                                              |
| `who_can_invoke_agent`        | `agent`, `max_hops=5`                                                              | Inbound paths to an agent. `access_via` is `agent_role`, `explicit_deny`, `permission_set`, `direct_role`, `role_chain` or `assume_execution_role`                                                                                                                                                                                    |
| `find_agent_delegation_paths` | `agent`, `direction=forward`, `max_hops=5`                                         | Agent-to-agent `DELEGATES_TO` chains (forward: who this agent reaches; backward: who reaches it), with the account and policy for each hop                                                                                                                                                                                            |
| `which_agents_can_access`     | `resource`, `include_delegated=true`, `include_wildcard=true`, `max_hops=5`        | The reverse of `get_agent_access`. `access_via` is `iam_policy`, `gateway_target`, `access_analyzer`, `wildcard_resource` (a grant on `*`), `delegated_iam_policy` or `delegated_gateway_target` (upstream agents)                                                                                                                    |
| `get_gateway_details`         | `gateway?`, `limit=50`                                                             | Gateways with their authorizer type, workload identity, policy engine and enforcement mode, Cedar policy names and text, targets and backing resources, invoking agents and roles, and `denied_roles`. See [get_gateway_details](#get_gateway_details) below                                                                          |
| `data_reach`                  | `agent`, `include_delegated=true`, `max_hops=5`, `bucket?`                         | What data an agent can reach and how. See [data_reach](#data_reach) below                                                                                                                                                                                                                                                             |
| `graph_view`                  | `mode` (`identity` or `infra`)                                                     | The graph in one of its two views. Returns the plane's `edge_labels` and edge counts per (edge label, from labels, to labels). `identity` shows who can do what; `infra` shows how things are wired                                                                                                                                   |
| `find_agent_mediated_access`  | `principal`, `resource?`, `include_platform_defaults=false`, `max_hops=5`          | End-to-end human -> agent -> resource paths (4 entry routes x 4 reach kinds). Empty unless a role a human can reach is also an execution role or can assume one (see [Schema gaps](#schema-gaps))                                                                                                                                     |
| `find_agent_risks`            | `risk?`, `max_hops=5`, `limit=100`                                                 | Risk findings, worst first. See [find_agent_risks](#find_agent_risks) below                                                                                                                                                                                                                                                           |

Agent names and ARNs are matched case-insensitively by substring. Resources are matched by case-sensitive ARN substring, the same as in the ARIA tools. `max_hops` is clamped to 1-10 and `limit` to 1-1000. An unknown `entity`, `risk` or `direction` value returns `{"error": "bad_argument", ...}`.

All the tools are read-only. Queries with mutating clauses (`CREATE`, `MERGE`, `SET`, `DELETE`, `REMOVE`, `DETACH`, `DROP`, `LOAD`) are rejected, and user values are passed as openCypher parameters, never pasted into the query text.

#### get_agent_access

`access_via` is one of `iam_policy`, `gateway_target` (with the Cedar `cedar_mode`), `invoke_agent`, `access_analyzer`, `delegated_iam_policy` and `delegated_gateway_target`. The `invoke_agent`, `gateway_target` and `delegated_gateway_target` rows have an `explicit_deny` column. It's true when a Deny with a Condition also covers that agent or gateway, which means the Deny might block the path.

#### get_gateway_details

`denied_roles` lists the roles with an explicit Deny on the gateway. If a role appears there and also in `invoking_roles`, its Deny has a Condition, which may or may not block it.

#### data_reach

Returns one row per (path, bucket), with the bucket's `classification`, `dataset` and `owner_account`. `reach_path` is one of:

- `direct`: a grant on the named bucket.
- `expansion`: a wildcard grant such as `s3:*` on `*`, expanded to the bucket.
- `gateway_tool`: a tool that Cedar permits through `CAN_CALL_TOOL`. It's either limited to a dataset or, when `cedar_dataset='*'`, reaches whatever the agent behind the tool reaches.
- `delegation`: reached by a downstream agent. `last_hop` names the final hop.

Call it with `agent=""` and `bucket="customer"` to find out who can reach the customer bucket.

#### find_agent_risks

| Severity | Checks                                                                                                                                                                                                            |
| -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| high     | `wildcard_resource`, `wildcard_action`, `gateway_policy_not_enforced`, `externally_exposed_resource`, `delegation_to_wildcard`                                                                                    |
| medium   | `gateway_without_policy_engine`, `unused_access`, `cross_account_delegation`, `wildcard_invoke_grant`, `unapproved_agent` (registry record not APPROVED)                                                          |
| low      | `policies_truncated`                                                                                                                                                                                              |
| info     | `outbound_credential` (the agent can fetch tokens for an external SaaS), `allow_and_explicit_deny` (the role is both allowed and denied an agent or gateway, and the Deny has a Condition, which isn't evaluated) |

## The AgentCore graph schema this server relies on

The add-on's `AidaStateMachine` export step writes this data (`aida-addon/agentcore-identity-addon/src/aida/csv_export.py`, `write_csvs`). All properties are strings.

### Nodes

| Label                | `~id`                                                                                                     | Properties                                                                                                                                                                                                                                                                   |
| -------------------- | --------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `AgentRuntime`       | runtime ARN                                                                                               | `name`, `runtimeid`, `executionrolearn`, `workloadidentityarn`, `accountid`                                                                                                                                                                                                  |
| `RoleName`           | role ARN (execution roles only)                                                                           | `rolename` (IAM role name, as ARIA writes it), `displayname` (friendly name), `accountid`, `trustpolicy` (JSON), `policies` (JSON list), `policycount`, `policiestruncated`                                                                                                  |
| `WorkloadIdentity`   | workload identity ARN                                                                                     | `name`, `accountid`, `createdtime`, `allowedreturnurls` (JSON list)                                                                                                                                                                                                          |
| `Gateway`            | `arn:aws:bedrock-agentcore:<region>:<acct>:gateway/<id>`                                                  | `name`, `gatewayid`, `authorizertype`. A `CUSTOM_JWT` gateway (such as `GitHubGW`) also has `allowedclients` (the client ids its JWT authorizer accepts, comma-separated) and `discoveryurl`                                                                                 |
| `Registry`           | Agent Registry ARN                                                                                        | `name`, `authorizertype`, `status`, `autodetection`. One node per registry                                                                                                                                                                                                   |
| `RegistryRecord`     | AWS Agent Registry record ARN                                                                             | `name`, `status` (`APPROVED`, `DRAFT`, ...), `recordtype`, `registry`. Listed by `list_agentcore_entities` (`registryrecords`)                                                                                                                                               |
| `GatewayTarget`      | `<gatewayArn>/target/<targetId>`                                                                          | `name`, `targettype` (`lambda` / `runtime` / `mcp` / `openapi` / `other`), `resourcearn`, `gatewayarn`, `runtimearn` (the runtime behind a runtime target), `outboundauth` (the target's credential provider types, comma-separated: `OAUTH`, `API_KEY`, `GATEWAY_IAM_ROLE`) |
| `ExternalResource`   | resource ARN or pattern, `*`, or `platform-defaults:bedrock-agentcore`. S3 buckets: `arn:aws:s3:::<name>` | `name`, `resourcetype`, `platformdefault` (`"true"` / `"false"`), `patterns`. Buckets also have `dataclassification` (the bucket tag, lower case), `owneraccount` and `dataset` (`research` / `finance` / `customer`, matching a Cedar `context.input.dataset` value)        |
| `ExternalService`    | `external-service:<vendor>` or `external-service:mcp:<host>`                                              | `name`, `kind` (`saas` / `mcp`)                                                                                                                                                                                                                                              |
| `CredentialProvider` | credential provider ARN                                                                                   | `name`, `vendor`, `authtype`, `accountid`, `clientid` (the public client id, for vendors that can issue a gateway JWT such as `CustomOauth2` / `CognitoOauth2`; empty otherwise). Never secrets                                                                              |
| `PolicyEngine`       | policy engine ARN                                                                                         | `name`, `engineid`                                                                                                                                                                                                                                                           |
| `CedarPolicy`        | policy ARN                                                                                                | `name`, `statement` (Cedar on a single line)                                                                                                                                                                                                                                 |

`resourcetype` is one of `AllResources`, `PlatformDefaults`, `Lambda`, `S3`, `DynamoDB`, `SecretsManager` or `Other`. The platform-default grants (Bedrock models and inference profiles, configuration bundles, the workload-identity directory, the token vault and the CDK assets bucket) are merged into a single `PlatformDefaults` node, which the tools hide unless you pass `include_platform_defaults=true`.

### Edges

| Edge                 | From -> To                                                                                                                                                       | Properties                                                                                                                                                                                                                    | Plane    |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| `HAS_ROLE`           | AgentRuntime (or Lambda) -> RoleName                                                                                                                             |                                                                                                                                                                                                                               | identity |
| `CAN_INVOKE`         | RoleName -> AgentRuntime (see note 1)                                                                                                                            | `viapolicy`, `actions`                                                                                                                                                                                                        | identity |
| `CAN_INVOKE_GATEWAY` | RoleName -> Gateway, and AgentRuntime -> Gateway (see note 2)                                                                                                    | `viapolicy` (`jwt:<client id>` for a JWT gateway), `actions` (`bedrock-agentcore:InvokeGateway (JWT)` for a JWT gateway). The runtime edge also has `wired` (`true` when the gateway address is in the runtime's environment) | identity |
| `CAN_ACCESS`         | RoleName -> ExternalResource                                                                                                                                     | `viapolicy`, `actions`, `expanded` (`true` on the per-bucket edges derived from a wildcard grant, `false` otherwise)                                                                                                          | identity |
| `DENIES`             | RoleName -> AgentRuntime or Gateway: an explicit Deny on `InvokeAgentRuntime` / `InvokeGateway` (see note 3)                                                     | `viapolicy`, `actions`                                                                                                                                                                                                        | identity |
| `DELEGATES_TO`       | AgentRuntime -> AgentRuntime                                                                                                                                     | `viapolicy`, `actions`                                                                                                                                                                                                        | identity |
| `USES_CREDENTIAL`    | AgentRuntime -> CredentialProvider (the role can fetch its tokens), GatewayTarget -> CredentialProvider (the target's outbound auth)                             | `viapolicy`, `actions`, `grant` (on target edges, the OAuth grant type, e.g. `AUTHORIZATION_CODE` for GitHubGW's 3-legged target, or `API_KEY`)                                                                               | identity |
| `GRANTS_ACCESS_TO`   | S3 bucket (ExternalResource) -> RoleName or AccountName: a bucket policy Allow. The direction is bucket -> grantee, the opposite of ARIA's role -> resource edge | `viapolicy`, `actions`                                                                                                                                                                                                        | identity |
| `PERMITS`            | CedarPolicy -> GatewayTarget                                                                                                                                     | `action`, `limit` (e.g. `dataset = research`)                                                                                                                                                                                 | identity |
| `FORBIDS`            | CedarPolicy -> GatewayTarget                                                                                                                                     | `action`, `limit` (e.g. `only dataset in research, finance, customer`)                                                                                                                                                        | identity |
| `APPLIES_TO`         | CedarPolicy -> RoleName                                                                                                                                          | `effect` (`permit` / `forbid`)                                                                                                                                                                                                | identity |
| `CAN_CALL_TOOL`      | RoleName -> GatewayTarget (see note 4)                                                                                                                           | `dataset` (`*` means not limited), `viapolicy`, `actions`                                                                                                                                                                     | identity |
| `HAS_UNUSED_ACCESS`  | RoleName -> UnusedAccessFinding                                                                                                                                  |                                                                                                                                                                                                                               | identity |
| `HAS_IDENTITY`       | AgentRuntime / Gateway -> WorkloadIdentity                                                                                                                       |                                                                                                                                                                                                                               | infra    |
| `HAS_TARGET`         | Gateway -> GatewayTarget                                                                                                                                         |                                                                                                                                                                                                                               | infra    |
| `CAN_CALL`           | GatewayTarget -> ExternalResource (Lambda) or AgentRuntime (runtime target)                                                                                      |                                                                                                                                                                                                                               | infra    |
| `ENFORCED_BY`        | Gateway -> PolicyEngine                                                                                                                                          | `mode`                                                                                                                                                                                                                        | infra    |
| `HAS_POLICY`         | PolicyEngine -> CedarPolicy                                                                                                                                      |                                                                                                                                                                                                                               | infra    |
| `CALLS_MCP`          | AgentRuntime -> ExternalService (from `AGENT_MCP_SERVERS`)                                                                                                       | `kind` (`mcp`), `url`                                                                                                                                                                                                         | infra    |
| `REGISTERED_AS`      | AgentRuntime / Gateway -> RegistryRecord                                                                                                                         | the agents also have `registrystatus`                                                                                                                                                                                         | infra    |
| `REGISTERED_IN`      | AgentRuntime / Gateway -> Registry                                                                                                                               | `status`, `recordid`                                                                                                                                                                                                          | infra    |
| `IN_REGISTRY`        | RegistryRecord -> Registry                                                                                                                                       |                                                                                                                                                                                                                               | infra    |
| `AUTHENTICATES_TO`   | CredentialProvider -> ExternalService                                                                                                                            |                                                                                                                                                                                                                               | infra    |
| `DELIVERS_TO`        | ExternalResource (SNS topic tagged `aria-integration=slack`) -> ExternalService (`Slack`)                                                                        |                                                                                                                                                                                                                               | infra    |
| `CREATED_IN`         | AgentRuntime / RoleName / Gateway / bucket ... -> AccountName                                                                                                    |                                                                                                                                                                                                                               | infra    |

Notes on the edges:

1. `CAN_INVOKE`: a role doesn't get an edge to its own runtime when that's the only runtime it runs. A role that several runtimes share gets an edge to each of them it may invoke, so `get_agent_access` can list a sibling runtime as reachable.
2. `CAN_INVOKE_GATEWAY`: the role grant and the runtime edge are the same grant, with one edge per agent and gateway. A `CUSTOM_JWT` gateway checks a token rather than IAM, so `InvokeGateway` grants don't count for it. Instead, both edges come from a token grant: the role can fetch a token (`USES_CREDENTIAL`) from a provider whose `clientid` is in the gateway's `allowedclients`.
3. `DENIES`: the collector removes the Allow edges covered by a Deny without a Condition, along with the `DELEGATES_TO`, `CAN_INVOKE_GATEWAY` and `CAN_CALL_TOOL` edges that follow from them. So a `DENIES` edge next to an Allow comes from a Deny with a Condition. Conditions aren't evaluated, so the tools keep the path and flag it.
4. `CAN_CALL_TOOL`: a Cedar permit that no forbid cancels, from the engine attached to the gateway. If that engine isn't in `ENFORCE` mode, every role that can invoke the gateway gets the edge to every target.

Every add-on edge has a string property `plane` (`identity` or `infra`). ARIA's own edges don't have it. `graph_view` reads this property. The edge labels for each plane are listed in `agentcore_queries.PLANE_EDGE_LABELS`, and a test checks them against the collector.

Wildcard expansion: a role grant of `s3:*` (or `s3:Get*`, `s3:List*`, ...) on `*` or `arn:aws:s3:::*` keeps its wildcard `CAN_ACCESS` edge and also gets a `CAN_ACCESS` edge (`expanded='true'`) to each inventoried bucket. That way a broadly scoped role is visibly linked to the named buckets it can reach. A bucket in another account is only expanded for a role that its bucket policy grants, either directly or through the account root.

Cedar edges are only derived for simple policies: a permit or forbid for one `AgentCore::IamEntity`, an action or action list, a gateway, and `context.input` equality or set-membership conditions, with or without a `has` guard. A numeric comparison such as `amount <= 100` shows up in the `limit` property but isn't evaluated. Any other policy is kept as text and produces no edges.

### Joins to the ARIA model

The two models join on shared node ids. ARIA and the add-on both write an IAM role as `RoleName` with its ARN as the id, so a role that both collect is a single node. The tools reach the execution role as `(rt:AgentRuntime)-[:HAS_ROLE]->(role)`, with no label, and then follow ARIA edges from it: `CREATED_AS`, `ASSIGNED_ROLE`, `CAN_ASSUME`, `GRANTS_ACCESS_TO`, `HAS_UNUSED_ACCESS`, and `LINKED_TO` from `InternalAccessFinding`. Both write the IAM role name as `rolename`, and the add-on also writes a friendly `displayname` (such as `Orchestrator-role`); the tools show `coalesce(role.displayname, role.rolename)`. An `ExternalResource` with an exact ARN that Access Analyzer also flags is the same node as the `CriticalResources` node, which gives the `HAS_EXTERNAL_ACCESS_TO` join that `externally_exposed_resource` uses. The queries still work when a role only has the `RoleName` label; the routes that join to ARIA just come back empty.

## Schema gaps

The current data doesn't support the following, and the server doesn't pretend it does.

1. Outbound credential providers are collected as names and vendors, plus the public client id for vendors that can issue a gateway JWT. Secrets are never collected. `get_agent_details` returns `WorkloadIdentity.allowedreturnurls`. Whether a user has completed an OAuth consent isn't collected.
2. The gateway's own IAM role isn't exported, so `Gateway` has no `HAS_ROLE` edge. Target credentials are covered by `GatewayTarget.outboundauth` and `GatewayTarget -USES_CREDENTIAL-> CredentialProvider`.
3. Human -> agent invoke grants: the collector only parses policies for runtime execution roles, so a human's SSO or directly assigned role with `bedrock-agentcore:InvokeAgentRuntime` produces no `CAN_INVOKE` edge. The human routes of `who_can_invoke_agent`, and all of `find_agent_mediated_access`, are correct joins, but they stay empty unless a role a human can reach is also an execution role or can `CAN_ASSUME` one. Runtime resource-based policies aren't collected either.
4. Inbound JWT authorizers: a `CUSTOM_JWT` gateway has `allowedclients` and `discoveryurl`. Allowed audiences and scopes, runtime inbound authorizers and IdP links aren't collected.
5. Management-plane access (who can call `UpdateAgentRuntime`, `DeleteGateway`, `CreatePolicy` and so on) isn't derived. Only invoke grants are.
6. Cedar policies are stored as text, plus the `PERMITS` / `FORBIDS` / `APPLIES_TO` / `CAN_CALL_TOOL` edges for the simple shapes described above. There's no general Cedar evaluation and no combined IAM-and-Cedar evaluation, and `CedarPolicy` has no engine ARN property (use `HAS_POLICY`).
7. Observed invocations, traces and user-delegated (on-behalf-of) token flows aren't collected. Every edge is potential access derived from IAM policy.
8. `Gateway` has no `accountid`. Read the account from the gateway ARN.
9. `ExternalResource` ids are often ARN patterns (`arn:...:bucket/*`), so joins to ARIA's `CriticalResources` (exact ARNs) only match when a policy names an exact ARN. `which_agents_can_access` matches by substring on the stored id, so a query for an object ARN won't match a `bucket/*` pattern. The `wildcard_resource` route covers grants on `*`.
10. The `access_analyzer` route reads ARIA's `InternalAccessFinding` nodes, so it only returns rows when ARIA's poller tracks the execution role (through its role-name include patterns). Unused-access findings (`unused_access` in `find_agent_risks`, and `get_agent_details`) are collected by the add-on itself and need an active unused-access analyzer ([Unused-access findings](../agentcore-identity-addon/README.md#unused-access-findings)).
11. Condition keys, SCPs and RCPs, permission boundaries and session policies aren't modelled.

## Requirements

- ARIA-gv deployed with Neptune (`--deploy-neptune true`), with the AgentCore MCP stack (`templates/agentcore-mcp.yaml`) available.
- `agentcore-identity-addon` deployed and run, so the AgentCore CSVs are exported and loaded into the same graph. Without it the ARIA tools still work, but the AgentCore tools return nothing.
- A running container engine (Docker Desktop, Colima, Rancher Desktop, or Finch through a `docker` shim) and the AWS CLI, to build and push the ARM64 image. `build-and-push.sh` passes `--platform linux/arm64`. The Dockerfile doesn't set the platform, so if you build by hand you have to pass it too (`docker build --platform linux/arm64 ...`). Otherwise an x86 host builds an x86 image, which AgentCore Runtime won't run.
- AWS credentials that can push to ECR and deploy CloudFormation, and that can read the Cognito app client when you connect (`cognito-idp:DescribeUserPoolClient`).

The runtime's execution role from `agentcore-mcp.yaml` is read-only (`neptune-graph:ReadDataViaQuery` on the graph ARN), and that also covers the AgentCore labels. If the graph can't be reached, every tool still returns the generated `query` so you can run it in Neptune Graph Explorer.

## Configuration

| Variable                | Meaning                                                                                                                                                            |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ARIA_GRAPH_ID`         | Graph id (e.g. `g-abc123`). If it isn't set, the server looks for a graph named like `aria` / `identitycenter`, or uses the only graph if there's just one.        |
| `AWS_REGION`            | Region of the graph.                                                                                                                                               |
| `ARIA_QUERY_TIMEOUT_MS` | Server-side limit for a single query, in milliseconds (default `60000`). Neptune cancels a query that runs longer, and the tool returns a `graph_error` saying so. |

The Kiro launcher (`connect-kiro.sh`) uses the same settings as the base server: `ARIA_TOKEN_ENDPOINT`, `ARIA_CLIENT_ID`, `ARIA_RUNTIME_ARN`, `ARIA_USER_POOL_ID` (recommended) or `ARIA_CLIENT_SECRET` (fallback), `AWS_REGION`, and `ARIA_MCP_SCOPE` (default `aria-gv-mcp/invoke`).

## Local development and tests

Python 3.12 is recommended. The Docker image uses `python:3.12.15-slim-trixie`, and `pyproject.toml` needs 3.10 or newer.

The Dockerfile pins that base image by the digest of its multi-arch index as well as by its tag, so a re-pushed tag can't change the build. To move to a newer image, replace both the tag and the digest (the `Docker-Content-Digest` of `registry-1.docker.io/v2/library/python/manifests/<tag>`). The direct dependencies are pinned exactly in `pyproject.toml` (`mcp==2.3.0`, `boto3` and `botocore` 1.43.124). The image installs every package in `requirements.txt` with hashes (`pip install --require-hashes`), then installs this package with `--no-deps`. If you change a pin in `pyproject.toml`, regenerate `requirements.txt` with the `uv pip compile` command in its header.

```bash
cd aida-addon/agentcore-identity-mcp-server
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -e '.[test]'
.venv/bin/python -m pytest -q tests
.venv/bin/python -m unittest discover -s tests
.venv/bin/python -c 'import agentcore_aria_mcp_server.server'
```

Without `uv`: `python3 -m venv .venv && .venv/bin/pip install -e '.[test]'`.

- `tests/test_queries.py` is the base ARIA test suite, renamed for this package.
- `tests/test_agentcore_queries.py` covers the new query builders. It checks a schema allowlist (every label, edge type and property used must be one that the add-on or ARIA writes), parameterization with hostile inputs, the read-only guard, hop limits, UNION column consistency and result shapes. It also checks the tools themselves: all 23 tools are registered, `bad_argument` is handled, and `max_hops` is passed through. No test calls AWS.

`.venv` is excluded by the repository's `.gitignore` and by `.dockerignore`.

## Deploy

You don't need any new CloudFormation. The image runs on ARIA-gv's existing `templates/agentcore-mcp.yaml`.

1. Build and push the ARM64 image (the account id comes from your credentials at run time):

   ```bash
   cd aida-addon/agentcore-identity-mcp-server
   IMAGE_URI=$(./build-and-push.sh -r <region>)    # the repository defaults to agentcore-aria-gv-mcp
   echo "$IMAGE_URI"
   ```

2. Run the image in one of two ways:

   - Replace the base server. Deploy ARIA-gv with `mcpServer.deploy: true` and `mcpServer.containerImageUri: <IMAGE_URI>` in its `config.yaml` (the main stack parameters `DeployMcpServer = true` and `McpContainerImageUri = <IMAGE_URI>`). Because this server is a superset of the base one, existing clients keep working.
   - Run it side by side. This is the better option when ARIA-gv's stack is already in the same VPC. Deploy `side-by-side.yaml` from this directory. It adds a second runtime with its own execution role and reuses ARIA's subnets, security group and Cognito app client, so ARIA's stacks aren't touched and the original runtime keeps working. (ARIA's standalone `templates/agentcore-mcp.yaml` is meant for a new VPC. It creates ECR and Logs interface endpoints with private DNS, and a VPC only allows one of those per service, so it fails next to ARIA's own stack.)

     ```bash
     aws cloudformation deploy --stack-name agentcore-aria-gv-mcp-side --template-file side-by-side.yaml \
       --capabilities CAPABILITY_IAM --parameter-overrides ContainerImageUri="$IMAGE_URI" \
       NeptuneGraphId=<g-...> NeptuneGraphArn=<graph ARN> RuntimeSubnetIds=<subnet-a>,<subnet-b> \
       RuntimeSecurityGroupId=<sg-...> UserPoolId=<McpCognitoUserPoolId> AllowedClientId=<McpCognitoAppClientId>
     ```

     The runtime's role can only pull from the ECR repository named in `RepositoryName` (default `agentcore-aria-gv-mcp`, which is also the default in `build-and-push.sh`). If you pushed with `build-and-push.sh -n <name>`, add `RepositoryName=<name>`, or the runtime won't be able to pull the image. The template always sets `ARIA_GRAPH_ID`, so the role has no `neptune-graph:ListGraphs` / `GetGraph`. Its log and workload-identity grants only name this runtime (`<AgentRuntimeName>-*`). `"*"` is only used where the action has no resource type (`ecr:GetAuthorizationToken`, X-Ray, and `cloudwatch:PutMetricData` with a namespace condition).

     You can read the subnets, security group, user pool and client from ARIA's runtime (`networkConfiguration` and `authorizerConfiguration`):

     ```bash
     ARIA_ID=$(aws bedrock-agentcore-control list-agent-runtimes \
       --query "agentRuntimes[?agentRuntimeName=='aria_gv_mcp'].agentRuntimeId" --output text)
     aws bedrock-agentcore-control get-agent-runtime --agent-runtime-id "$ARIA_ID"
     ```

     Use this stack's `McpRuntimeArn` output as `ARIA_RUNTIME_ARN`. The token endpoint, client id and user pool are still ARIA's.

3. Read the outputs of ARIA-gv's `aria-gv-setup` stack: `McpRuntimeArn`, `McpCognitoAppClientId`, `McpCognitoTokenEndpoint`, `McpCognitoUserPoolId` and `McpScope`.

   ```bash
   aws cloudformation describe-stacks --stack-name aria-gv-setup --query 'Stacks[0].Outputs'
   ```

### Updating the server

Pushing a new image doesn't update a runtime that's already running. After `./build-and-push.sh`, open Amazon Bedrock AgentCore -> Runtime, select the runtime from `McpRuntimeArn`, choose Update Runtime with the latest image, and confirm. You need to do this even if the tag hasn't changed. Then reconnect from Kiro's MCP Server view. See [Version and endpoint management for AgentCore Runtime](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/agent-runtime-versioning.html).

## Connect Kiro

Kiro (or any stdio MCP client) runs `connect-kiro.sh`. It's a stdio launcher that gets a new Cognito token each time it connects and proxies through `npx -y mcp-remote@0.16.6`. The version is pinned because that package receives the bearer token. The launcher needs `curl`, `python3` and Node.js. Add this entry to `.kiro/settings/mcp.json` (workspace) or `~/.kiro/settings/mcp.json` (global):

```json
{
  "mcpServers": {
    "agentcore-aria-gv-remote": {
      "command": "/absolute/path/to/agentcore-identity-mcp-server/connect-kiro.sh",
      "env": {
        "ARIA_TOKEN_ENDPOINT": "<McpCognitoTokenEndpoint>",
        "ARIA_CLIENT_ID": "<McpCognitoAppClientId>",
        "ARIA_USER_POOL_ID": "<McpCognitoUserPoolId>",
        "ARIA_RUNTIME_ARN": "<McpRuntimeArn>",
        "AWS_REGION": "us-east-1"
      },
      "disabled": false,
      "autoApprove": [
        "describe_graph_schema", "find_access_paths", "who_can_access", "get_principal_access",
        "get_principal_access_summary", "find_unused_access", "find_external_access", "list_entities",
        "graph_summary", "find_role_assumption_paths", "list_agents", "list_agentcore_entities",
        "get_agent_details", "get_agent_access", "who_can_invoke_agent", "find_agent_delegation_paths",
        "which_agents_can_access", "get_gateway_details", "data_reach", "graph_view",
        "find_agent_mediated_access", "find_agent_risks"
      ]
    }
  }
}
```

The values are the stack outputs from step 3 above. If you run this server side by side, `ARIA_RUNTIME_ARN` is the side-by-side stack's `McpRuntimeArn`; otherwise it's the `McpRuntimeArn` of `aria-gv-setup`. The token endpoint, client id and user pool always come from `aria-gv-setup`.

For clients that read `.mcp.json`, the repository's [`.mcp.json.example`](../../.mcp.json.example) is a template for the same entry. From the repository root:

```bash
cp .mcp.json.example .mcp.json      # .mcp.json is git-ignored
```

Replace every `<placeholder>`: the `ARIA_*` values as above, and `AWS_PROFILE` / `AWS_REGION` with the profile and region of the ARIA-gv account.

- No secret is stored. With `ARIA_USER_POOL_ID` set, the launcher fetches the client secret from Cognito when it connects, using your AWS credentials. Only as a fallback, put a literal `ARIA_CLIENT_SECRET` in the user-level `~/.kiro/settings/mcp.json`, and never in a workspace file that gets committed. Don't use `${ARIA_CLIENT_SECRET}`, because Kiro doesn't inherit shell exports.
- The `autoApprove` list above has every tool except `execute_cypher`, so free-form queries still ask for approval.
- If you already use the base server's Kiro entry and have replaced its image, only the tools change and the entry keeps working. To use this checkout's launcher, point `command` at this directory's `connect-kiro.sh`.
- "connection closed: initialize response" means the launcher exited before the handshake. That's usually missing AWS credentials, an empty `${...}` secret, or no Node.js. Run `./connect-kiro.sh </dev/null` with the same environment to see the error on stderr.

## Notes and limits

- The graph is a snapshot taken at one point in time. It shows potential access based on policy text, not proof that an action actually happened.
- `wildcard_action` flags any action that contains `*` (for example `s3:Get*`), not only full wildcards.
- A query is only retried when it can't have run: either Neptune throttled it or the connection never opened (up to 3 attempts). A read timeout or a server error isn't retried, because the query may still be running on the graph.
- The user-based tools (`find_access_paths`, `get_principal_access`, `get_principal_access_summary`, `find_agent_mediated_access`) match the user once and follow each of the user's groups once. The agent-based tools (`get_agent_access`, `who_can_invoke_agent`, `data_reach`, `find_agent_risks`) match the agent once. A route's row limit applies per group or per agent, and an overall limit caps the total (for example 200 rows for `find_access_paths`), so a broad name match can fill that total from a single route.

## License

MIT-0.
