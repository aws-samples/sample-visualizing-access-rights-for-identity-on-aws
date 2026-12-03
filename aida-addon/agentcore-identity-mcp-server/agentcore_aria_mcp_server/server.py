"""MCP server exposing the ARIA-gv identity access graph, extended with Amazon
Bedrock AgentCore agent identities, as tools.

The graph is a point-in-time Neptune Analytics snapshot of identity/access
relationships collected from IAM Identity Center, IAM, and IAM Access Analyzer,
plus the AgentCore layer (agent runtimes, execution roles, workload identities,
gateways, Cedar policy engines) loaded by the agentcore-identity-addon. All
tools are read-only. See queries.py for the ARIA model and agentcore_queries.py
for the AgentCore model. The ARIA tools are the same as the base aria-gv
server's, except that get_principal_access applies its `account` filter to the
rows (in the base server the filter does nothing). The AgentCore tools are new.

Built on the mcp 2.x SDK. The 2.0 release replaced ``mcp.server.fastmcp.FastMCP``
with ``mcp.server.mcpserver.MCPServer``, and the transport settings
(host/port/path/stateless) moved from the constructor onto ``run()``.
"""

from __future__ import annotations

import functools
import json
from typing import Any, Callable

from mcp.server.mcpserver import MCPServer

from . import agentcore_queries, queries
from .graph_client import AriaGraphClient, GraphError, ReadOnlyViolation

# The transport settings that satisfy the AgentCore Runtime MCP contract
# (0.0.0.0:8000, /mcp, stateless) are applied when run() is called (see main_http()).
mcp = MCPServer("agentcore-aria-gv")

# One client for the process. Nothing is resolved at import time, so the server
# starts cleanly even without credentials configured; main_http() creates the
# boto3 client before serving, and graph-id resolution happens on first query.
_client = AriaGraphClient()


def _run(query: str, parameters: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run a query and turn the result or the error into a dict for the model.

    A successful result carries the rows only. An error result also carries the
    generated `query`, so the caller can paste it into Graph Explorer if the
    private endpoint is unreachable.
    """
    try:
        return _client.execute(query, parameters)
    except ReadOnlyViolation as exc:
        return {"error": "read_only_violation", "message": str(exc), "query": query}
    except GraphError as exc:
        return {"error": "graph_error", "message": str(exc), "query": query}


def _compact_json(result: Any) -> str:
    return json.dumps(result, separators=(",", ":"), ensure_ascii=False, default=str)


def _tool(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Register `fn` as an MCP tool whose result is sent once, as compact JSON text.

    The SDK would otherwise send a dict result twice: as indented JSON text and
    again as structuredContent. The tool keeps fn's name, docstring and
    signature. `fn` itself is returned unchanged, so calling it directly still
    returns its dict.
    """

    @functools.wraps(fn)
    def as_text(*args: Any, **kwargs: Any) -> str:
        result = fn(*args, **kwargs)
        return result if isinstance(result, str) else _compact_json(result)

    mcp.tool(structured_output=False)(as_text)
    return fn


SCHEMA_DOC = """\
ARIA-gv graph model (Neptune Analytics, openCypher).

Nodes (node id `~id` in parentheses):
- UserName (UserId): username
- GroupName (GroupId): groupname
- PermissionSet (PermissionSetArn): name, description
- AccountName (AccountId): name
- RoleName (IamRoleArn): rolename, accountid, roleid, attachedpolicies, source
    `source` records provenance. It is set to AccountAccessManager for roles a
    principal is entitled to DIRECTLY (a direct role assignment), as opposed to
    roles reached via an IAM Identity Center permission set. A role reached by
    both routes is a single node carrying the union of properties.
- CriticalResources (ResourceARN): resourcetype
- InternalAccessFinding (FindingId): action, principal, resourcearn, findingtype, accesstype, status, ...
- UnusedAccessFinding (FindingId): resourcearn, findingtype (UnusedIAMRole | UnusedPermission),
    numberofunusedactions, numberofunusedservices, unusedservices and unusedactions
    (", "-separated; unusedactions is cut at 100,000 characters when
    unusedactionstruncated = "true"), lastaccessed (latest last use in the
    finding; empty if never used), status, ... The add-on collector writes
    lastaccessed too, but not unusedservices, unusedactions or
    unusedactionstruncated, so those are empty on findings that only the add-on
    collected, and such findings have no HAS_UNUSED_ACTION edges.
- AwsAction ("awsaction:<service>:<Action>"): action ("s3:GetObject"),
    servicenamespace. Access Analyzer lists actions only for services with
    action-level last-accessed data.
- ExternalAccessFinding (FindingId): action, principal, principaltype, resourcearn, resourceaccount, condition, ispublic, status, ...
- ExternalPrincipal (Principal): principalname, principaltype - an entity OUTSIDE the
    zone of trust (another AWS account, a federated/service principal, or the
    special node "PUBLIC" for anonymous access)

Edges (from -> to):
- (GroupName)-[:HAS_MEMBERS]->(UserName)
- (UserName|GroupName)-[:ASSIGNED_PERMISSIONSET]->(PermissionSet)
- (UserName|GroupName)-[:ASSIGNED_ROLE]->(RoleName)     # direct role assignment (no permission set)
- (UserName|GroupName)-[:ASSIGNED_ACCOUNT]->(AccountName)
- (PermissionSet)-[:PROVISIONED_INTO]->(AccountName)
- (PermissionSet)-[:CREATED_AS]->(RoleName)
- (RoleName)-[:CREATED_IN]->(AccountName)
- (RoleName)-[:EXISTS_IN]->(AccountName)                # direct-role placement in an account
- (InternalAccessFinding)-[:LINKED_TO]->(RoleName | CriticalResources)
- (RoleName)-[:GRANTS_ACCESS_TO]->(CriticalResources)
- (CriticalResources)-[:BELONGS_TO]->(AccountName)
- (RoleName)-[:HAS_UNUSED_ACCESS]->(UnusedAccessFinding)
- (UnusedAccessFinding)-[:HAS_UNUSED_ACTION]->(AwsAction)   # only actions stored before any truncation
- (ExternalAccessFinding)-[:LINKED_TO]->(ExternalPrincipal | CriticalResources)
- (ExternalPrincipal)-[:HAS_EXTERNAL_ACCESS_TO]->(CriticalResources)
- (UserName|RoleName)-[:CAN_ASSUME]->(RoleName)   # trust policy: source principal may assume target role

CAN_ASSUME encodes IAM trust policies: `~from` is a principal ARN and `~to` is
the trusted (target) role ARN. RoleName nodes are keyed on the IAM role ARN, so
role-to-role CAN_ASSUME edges connect to EXISTING RoleName nodes and can chain
multiple hops (multi-hop role chaining). A trusting-USER ARN does NOT line up
with an existing UserName node (those are keyed on UserId) and instead attaches
to a standalone ARN-keyed node. CAN_ASSUME covers IAM role and IAM user
principals only - service, account-root, wildcard, and federated (SAML/OIDC)
principals are excluded. STS assumed-role ARNs were normalized to their
underlying IAM role ARN so they match the RoleName node `~id`.

External access is the inverse direction of the internal model: an
ExternalPrincipal (outside the zone of trust) reaches an internal
CriticalResources node. CriticalResources is shared with internal findings, so a
resource flagged by both analyzers is a single node keyed on its ARN. What the
external principal can DO lives on ExternalAccessFinding.action.

There are TWO independent ways a human principal reaches an IAM role, and either
can lead on to a critical resource. Do NOT assume access is only via permission
sets:

1. Permission-set route (IAM Identity Center):
   (User)<-[:HAS_MEMBERS]-(Group)-[:ASSIGNED_PERMISSIONSET]->(PermissionSet)
         -[:CREATED_AS]->(Role)-[:GRANTS_ACCESS_TO]->(CriticalResources)
2. Direct role assignment (e.g. Account Access Manager entitlement):
   (User)<-[:HAS_MEMBERS]-(Group)-[:ASSIGNED_ROLE]->(Role)
         -[:GRANTS_ACCESS_TO]->(CriticalResources)

In both routes the group hop is optional - a user can be assigned directly. When
answering "who can access" / "how can X access", cover BOTH routes (UNION them)
unless asked about one specifically.

Role chaining is now part of the resource-access answers: find_access_paths,
who_can_access, get_principal_access, and get_principal_access_summary each
UNION in a third route, tagged access_via = "role_chain", that reaches the
granting role by assuming onward one or more CAN_ASSUME hops from a role the
principal already reaches directly or via a permission set. Use the dedicated
find_role_assumption_paths tool instead when the question is specifically about
role-to-role assumption chains between two role endpoints, independent of any
critical resource.

What a principal can DO to a resource lives on InternalAccessFinding.action, not
on the edge. Filter on that property for verbs like update / write / delete.

Notes: names are case-sensitive in the data; resources are matched by ARN
substring. The graph shows POTENTIAL access at snapshot time - it does not model
IdP context, IAM trust-policy conditions, SCPs/RCPs, or session policies, and is
not proof an action occurred.
"""


AGENTCORE_SCHEMA_DOC = """\
AgentCore agent identity layer (written by the agentcore-identity-addon
collector into the same graph). All properties are strings.

Nodes (node id `~id` in parentheses):
- AgentRuntime (runtime ARN): name, runtimeid, executionrolearn,
    workloadidentityarn, accountid, owner / environment / dataclassification
    (from tags), registrystatus (AWS Agent Registry record status: APPROVED,
    DRAFT, ..., NONE = no record, UNKNOWN = registry unreadable). `name` is a display name (deployment prefix
    stripped; non-home accounts get a "-<alias>" suffix, e.g. Auditor-AccountB).
- RoleName, as written by the add-on (role ARN): rolename (IAM role name, as ARIA writes it),
    displayname (friendly name, e.g. "Orchestrator-role"), accountid, trustpolicy (JSON),
    policies (JSON list of {name, kind, arn?, document}), policycount, policiestruncated
    ("true" when the policy JSON was clipped). The add-on writes the agent and gateway-target
    Lambda EXECUTION roles; a role ARIA also collects carries both sets of properties.
- WorkloadIdentity (workload identity ARN): name, accountid, createdtime,
    allowedreturnurls (JSON list of OAuth2 return URLs)
- Gateway (arn:aws:bedrock-agentcore:<region>:<acct>:gateway/<id>): name,
    gatewayid, authorizertype (e.g. AWS_IAM | CUSTOM_JWT). A CUSTOM_JWT gateway
    (e.g. GitHubGW) also has allowedclients (comma-joined client ids its JWT
    authorizer accepts) and discoveryurl (OIDC discovery URL); "" otherwise.
    No accountid - read it from the ARN.
- GatewayTarget (<gatewayArn>/target/<targetId>): name, targettype
    (lambda | runtime | mcp | openapi | other), resourcearn (Lambda ARN or ""), gatewayarn,
    runtimearn (the AgentRuntime a runtime target fronts, or ""), outboundauth
    (comma-joined credential provider types of the target: OAUTH, API_KEY, GATEWAY_IAM_ROLE)
- ExternalResource (resource ARN or ARN pattern, "*" for all resources, or
    "platform-defaults:bedrock-agentcore"): name, resourcetype (AllResources,
    BedrockModel, BedrockInferenceProfile, AgentCoreConfigBundle,
    PlatformDefaults, Lambda, S3, DynamoDB, SecretsManager, Other),
    platformdefault ("true" for Bedrock model / inference-profile / config
    bundle boilerplate, collapsed into one node), patterns.
    S3 BUCKETS (id arn:aws:s3:::<name>) are the data plane and also carry:
    dataclassification (the bucket's data-classification tag, lower case, e.g.
    internal | confidential; "" if untagged), owneraccount (account that owns
    the bucket), dataset (which dataset it holds, e.g. research | finance |
    customer; matches a Cedar context.input.dataset value). Wildcard grants such
    as arn:aws:s3:::* are S3 nodes with owneraccount "" - not buckets.
- PolicyEngine (policy engine ARN): name, engineid
- CedarPolicy (policy ARN): name, statement (single-line Cedar text)
- Registry (Agent Registry ARN): name, authorizertype, status, autodetection (scope). ONE node per registry; every
    registered agent and its record connect to it.
- RegistryRecord (Agent Registry record ARN): name, status, recordtype, registry
- CredentialProvider (AgentCore Identity credential provider ARN): name, vendor
    (e.g. GithubOauth2, CustomOauth2), authtype (oauth2 | apikey), accountid, clientid
    (the public OAuth client id, for vendors that can issue a gateway JWT such as
    CustomOauth2 | CognitoOauth2; "" otherwise). Never holds secrets.
- ExternalService (external-service:<vendor> or external-service:mcp:<host>): name
    (e.g. GitHub, or the MCP server's host), kind (saas | mcp)

Edges (from -> to):
- (AgentRuntime)-[:HAS_ROLE]->(RoleName)                 # execution role
- (AgentRuntime|Gateway)-[:HAS_IDENTITY]->(WorkloadIdentity)
- (RoleName)-[:CAN_INVOKE]->(AgentRuntime)               # never to its own runtime
- (RoleName)-[:CAN_INVOKE_GATEWAY]->(Gateway)
- (RoleName)-[:CAN_ACCESS]->(ExternalResource)
- (RoleName)-[:DENIES]->(AgentRuntime|Gateway)           # explicit Deny on InvokeAgentRuntime / InvokeGateway.
    A Deny without a Condition removes the Allow edges in the collector (and the DELEGATES_TO, CAN_INVOKE_GATEWAY
    and CAN_CALL_TOOL edges that follow from them). A DENIES edge next to an Allow comes from a Deny with a
    Condition, which is not evaluated: the path is kept and marked.
- (AgentRuntime)-[:DELEGATES_TO]->(AgentRuntime)        # HAS_ROLE + CAN_INVOKE collapsed
- (Gateway)-[:ENFORCED_BY]->(PolicyEngine)              # property: mode (e.g. ENFORCE)
- (PolicyEngine)-[:HAS_POLICY]->(CedarPolicy)
- (Gateway)-[:HAS_TARGET]->(GatewayTarget)
- (GatewayTarget)-[:CAN_CALL]->(ExternalResource)       # Lambda behind the target
- (GatewayTarget)-[:CAN_CALL]->(AgentRuntime)           # runtime fronted as a gateway target
- (ExternalResource)-[:HAS_ROLE]->(RoleName)             # the Lambda's execution role
- (AgentRuntime|Gateway)-[:REGISTERED_AS]->(RegistryRecord)
- (RegistryRecord)-[:IN_REGISTRY]->(Registry)
- (AgentRuntime|Gateway)-[:REGISTERED_IN {status, recordid}]->(Registry)   # readable view: agent straight to its registry
- (AgentRuntime)-[:USES_CREDENTIAL]->(CredentialProvider)   # role may fetch its tokens
- (GatewayTarget)-[:USES_CREDENTIAL]->(CredentialProvider)  # the target's outbound auth; property grant (the OAuth
    grant type, e.g. AUTHORIZATION_CODE for a 3-legged target such as GitHubGW's GitHub; API_KEY for an API key)
- (CredentialProvider)-[:AUTHENTICATES_TO]->(ExternalService)
- (ExternalResource)-[:GRANTS_ACCESS_TO]->(RoleName | AccountName)   # S3 bucket policy Allow, bucket -> grantee
    (viapolicy, actions). NOTE the direction: ARIA's (RoleName)-[:GRANTS_ACCESS_TO]->(CriticalResources) is role -> resource.
- (AgentRuntime)-[:CAN_INVOKE_GATEWAY]->(Gateway)       # properties: viapolicy, actions, wired ('true' when the CLI injected the
    gateway address into the runtime). ONE edge per agent and gateway: permitted by IAM, with the wiring as a property.
    A CUSTOM_JWT gateway checks a token, not IAM, so InvokeGateway grants and denies do not count for it: the runtime
    and its role get the edge when the role may fetch a token (USES_CREDENTIAL) from a provider whose clientid is in
    the gateway's allowedclients (viapolicy 'jwt:<client id>', actions 'bedrock-agentcore:InvokeGateway (JWT)').
- (ExternalResource)-[:DELIVERS_TO]->(ExternalService)   # an SNS topic tagged aria-integration=slack -> the Slack service node
- (AgentRuntime)-[:CALLS_MCP]->(ExternalService)        # properties: kind='mcp', url. From the AGENT_MCP_SERVERS env var:
    an MCP server the agent calls directly (not through a gateway).
- (CedarPolicy)-[:PERMITS]->(GatewayTarget)             # properties: action, limit (e.g. 'dataset = research': the
    policy only matches requests whose context.input.dataset equals it). FORBIDS is the same shape for a forbid
    (limit e.g. 'only dataset in research, finance, customer').
- (CedarPolicy)-[:APPLIES_TO]->(RoleName)                # property: effect (permit | forbid); the caller the policy names
- (RoleName)-[:CAN_CALL_TOOL]->(GatewayTarget)           # derived: a Cedar permit for the role not cancelled by a forbid.
    properties: dataset (the context.input.dataset the permit is limited to; '*' = not limited), viapolicy, actions.

Policy-derived edges (CAN_INVOKE, CAN_INVOKE_GATEWAY, CAN_ACCESS, DENIES,
DELEGATES_TO, GRANTS_ACCESS_TO, CAN_CALL_TOOL) carry `viapolicy` (policy name plus
" (Sid: x)", several joined with " | ") and `actions` (comma-joined IAM actions).

Wildcard expansion: a role grant of s3:* (or s3:Get*, s3:List*, ...) on "*" or
arn:aws:s3:::* keeps its wildcard CAN_ACCESS edge AND gets one CAN_ACCESS edge per
inventoried bucket. CAN_ACCESS has the property expanded: 'true' on the per-bucket
edges derived from a wildcard, 'false' on every other edge. A bucket in ANOTHER
account is only expanded when its bucket policy grants the role or the role's
account (GRANTS_ACCESS_TO).

Planes: EVERY add-on edge has the property plane = 'identity' or 'infra'. identity =
who can do what (HAS_ROLE, CAN_INVOKE, CAN_INVOKE_GATEWAY, CAN_ACCESS, DENIES,
DELEGATES_TO, HAS_UNUSED_ACCESS, USES_CREDENTIAL, GRANTS_ACCESS_TO, PERMITS,
FORBIDS, APPLIES_TO, CAN_CALL_TOOL); infra = how it is wired (HAS_TARGET,
CAN_CALL, HAS_IDENTITY, CREATED_IN, REGISTERED_AS, REGISTERED_IN, IN_REGISTRY,
AUTHENTICATES_TO, DELIVERS_TO, CALLS_MCP, ENFORCED_BY, HAS_POLICY). ARIA's own edges
have no plane. Use the graph_view tool to see each plane; use data_reach(agent) for
"what data can this agent reach, and how".

Joins to the ARIA model are by shared node id. ARIA and the add-on both write an
IAM role as RoleName with its ARN as id, so a role both collect is ONE node; reach it with an
unlabeled variable, e.g. (rt:AgentRuntime)-[:HAS_ROLE]->(role), and then use
ARIA edges on it (CREATED_AS, ASSIGNED_ROLE, CAN_ASSUME, GRANTS_ACCESS_TO,
HAS_UNUSED_ACCESS). role.rolename is the IAM role name (both write it); the add-on
also writes role.displayname, a friendly name such as "Orchestrator-role". Use
coalesce(role.displayname, role.rolename) to show a role. An
ExternalResource with an exact ARN that Access Analyzer also flags is the same
node as the CriticalResources node.

Caveats: all AgentCore edges are POTENTIAL access derived from IAM policy text
(no conditions, SCPs/RCPs, boundaries, or session policies; no observed
invocations). Human -> agent CAN_INVOKE edges exist only when the human-held
role is also a collected RoleName, because the collector parses execution roles
only. Cedar statements are kept as text; only simple shapes (permit/forbid on a
named IamEntity, an action or action list, a gateway resource, and context.input
equality / set-membership conditions, and numeric comparisons such as amount <= 100, which are shown but not evaluated) are turned into the PERMITS / FORBIDS /
APPLIES_TO / CAN_CALL_TOOL edges, others yield no edges. Bucket data classes come
from tags and bucket policies are read as written (conditions are not evaluated). Secrets,
the gateway's own IAM role, JWT audiences and scopes, runtime inbound authorizers,
whether a user completed an OAuth consent, and management-plane (Update/Delete)
permissions are not collected.
"""


@_tool
def describe_graph_schema() -> str:
    """Return the ARIA-gv graph node/edge model, followed by the AgentCore agent
    identity layer, and the property names.

    Call this first when composing a custom query so you use the correct labels,
    relationship names, and property keys.
    """
    return SCHEMA_DOC + "\n" + AGENTCORE_SCHEMA_DOC


@_tool
def find_access_paths(
    principal: str,
    resource: str,
    actions: list[str] | None = None,
    max_hops: int = 5,
) -> dict[str, Any]:
    """Show how a user can reach a critical resource. Use it for questions like
    "how was Bob able to update this resource".

    Returns every distinct path from the user to the resource across both access
    routes: IAM Identity Center permission sets and direct role assignments
    (Account Access Manager entitlements). Each row includes the group (if any),
    an `access_via` tag (permission_set or direct_role), the permission set (null
    for direct-role access), the IAM role, the role's `source`, and the finding
    actions that permit it.

    It also covers a third route, role_chain: reaching the granting role through
    one or more CAN_ASSUME hops from a role the principal already reaches,
    either directly or through a permission set.

    Args:
        principal: user name or a substring of it (case-insensitive match).
        resource: resource ARN or a substring of it (e.g. a bucket name).
        actions: optional list of action substrings to require, e.g.
            ["put", "delete", "update"] to answer "how could they UPDATE it".
            Omit for any access. Use WRITE_ACTION_HINTS-style verbs.
        max_hops: max CAN_ASSUME chain length for the role_chain route
            (default 5, capped at 10). Ignored by the other two routes.
    """
    query, params = queries.find_access_paths(principal, resource, actions, max_hops)
    return _run(query, params)


@_tool
def who_can_access(
    resource: str, actions: list[str] | None = None, max_hops: int = 5
) -> dict[str, Any]:
    """List every human principal (users, directly or via groups) that can reach
    a resource, across both access routes: IAM Identity Center permission sets
    and direct role assignments (Account Access Manager entitlements).

    Returns one row per (principal, role, route); the `access_via` field tags
    each as permission_set or direct_role.

    It also covers a third route, role_chain: reaching the granting role through
    one or more CAN_ASSUME hops from a role the principal already reaches,
    either directly or through a permission set.

    Args:
        resource: resource ARN or substring.
        actions: optional action-substring filter, e.g. ["delete"] for "who can
            delete this". Omit for any access.
        max_hops: max CAN_ASSUME chain length for the role_chain route
            (default 5, capped at 10). Ignored by the other two routes.
    """
    query, params = queries.who_can_access(resource, actions, max_hops)
    return _run(query, params)


@_tool
def get_principal_access(
    principal: str, account: str | None = None, max_hops: int = 5
) -> dict[str, Any]:
    """Report everything a user can access across both routes (IAM Identity
    Center permission sets, and direct role assignments from Account Access
    Manager entitlements), one row per reachable resource, or per account-level
    grant when no critical resource is attached.

    Each row carries an `access_via` tag (permission_set or direct_role); the
    `permission_set` is null for the direct-role route. `account` is where the
    access lands (the account the permission set is provisioned into, or the
    account the direct role sits in); `resource` / `resource_account` describe the
    reachable critical resource and its owning account.

    It also covers a third route, role_chain: reaching the granting role through
    one or more CAN_ASSUME hops from a role the principal already reaches,
    either directly or through a permission set.

    Args:
        principal: user name or substring.
        account: optional account-name substring to scope the report (matched
            against the account the access lands in or the resource's owner).
        max_hops: max CAN_ASSUME chain length for the role_chain route
            (default 5, capped at 10). Ignored by the other two routes.
    """
    query, params = queries.principal_access_report(principal, account, max_hops)
    return _run(query, params)


@_tool
def get_principal_access_summary(
    principal: str, account: str | None = None, max_hops: int = 5
) -> dict[str, Any]:
    """Compact roll-up of what a user can reach, grouped by route and grant.

    Same two-route coverage as get_principal_access, but returns one row per
    (access_via, grant, iam_role) with a `resource_count` and the deduplicated
    `resources` list instead of one row per resource. Prefer this for
    wide-access principals (e.g. admins) where the per-resource report runs to
    hundreds of rows. `grant` is the permission-set name on the permission_set
    route and the role's source (e.g. AccountAccessManager) on the direct_role
    route. Only grants that reach at least one critical resource are returned.

    It also covers a third route, role_chain: reaching the granting role through
    one or more CAN_ASSUME hops from a role the principal already reaches,
    either directly or through a permission set.

    Args:
        principal: user name or substring.
        account: optional account-name substring, matched against the resource's
            owning account.
        max_hops: max CAN_ASSUME chain length for the role_chain route
            (default 5, capped at 10). Ignored by the other two routes.
    """
    query, params = queries.principal_access_summary(principal, account, max_hops)
    return _run(query, params)


@_tool
def find_unused_access(limit: int = 50) -> dict[str, Any]:
    """List IAM roles flagged with IAM Access Analyzer unused-access findings
    (least-privilege violations), most unused actions first, with the
    finding type, the unused service names and the users/groups that hold
    them. Wholly unused roles (UnusedIAMRole) have 0 counts. To see a role's
    unused actions, read f.unusedactions with execute_cypher.

    Args:
        limit: max roles to return (default 50).
    """
    query, params = queries.unused_access(limit)
    return _run(query, params)


@_tool
def find_external_access(
    resource: str | None = None, actions: list[str] | None = None, limit: int = 100
) -> dict[str, Any]:
    """List external-access exposures: which external principals (other AWS
    accounts, federated/service principals, or PUBLIC) can reach which internal
    resources, per IAM Access Analyzer external-access findings.

    Returns one row per (external principal, resource) with the granted actions,
    principal type, whether the access is public, and the resource's account.

    Args:
        resource: optional resource ARN substring to scope the report (e.g. a
            bucket name). Omit to list all external exposures.
        actions: optional action-substring filter, e.g. ["get", "put"]. Omit for
            any access.
        limit: max rows (default 100).
    """
    query, params = queries.external_access(resource, actions, limit)
    return _run(query, params)


@_tool
def list_entities(entity: str, limit: int = 100) -> dict[str, Any]:
    """List nodes of one kind. Useful for checking exact names or ARNs before a
    targeted query.

    Args:
        entity: one of users, groups, permissionsets, accounts, roles, resources,
            externalprincipals.
        limit: max rows (default 100).
    """
    try:
        query, params = queries.list_entities(entity, limit)
    except ValueError as exc:
        return {"error": "bad_argument", "message": str(exc)}
    return _run(query, params)


@_tool
def graph_summary() -> dict[str, Any]:
    """Return a count of nodes per label. It's a quick health and inventory check
    that also confirms the server can reach the graph.
    """
    query, params = queries.node_label_counts()
    return _run(query, params)


@_tool
def find_role_assumption_paths(
    role: str, direction: str = "backward", max_hops: int = 5
) -> dict[str, Any]:
    """Trace IAM role-assumption chains over CAN_ASSUME trust edges.

    Centers on role-to-role trust: which roles can assume which, transitively,
    up to max_hops hops.

    Args:
        role: target/source role ARN or a substring of it (case-insensitive).
        direction: 'backward' (default) lists the roles that can ultimately
            assume the target role (who can reach it); 'forward' lists the roles
            the source role can reach by assuming onward.
        max_hops: max chain length to traverse (default 5, capped at 10).
    """
    normalized = direction.strip().lower() if isinstance(direction, str) else ""
    if normalized not in ("backward", "forward"):
        return {
            "error": "bad_argument",
            "message": (
                f"Unknown direction '{direction}'. Choose 'backward' or 'forward'."
            ),
        }
    query, params = queries.role_assumption_paths(role, normalized, max_hops)
    return _run(query, params)


# --- AgentCore agent identity tools ------------------------------------------


@_tool
def list_agents(
    name: str | None = None, account: str | None = None, limit: int = 100
) -> dict[str, Any]:
    """Inventory of Bedrock AgentCore agent runtimes with their execution role,
    workload identity, and the agents each one delegates to / is delegated from
    (one DELEGATES_TO hop each way).

    Args:
        name: optional agent name or runtime ARN substring (case-insensitive).
        account: optional AWS account id substring.
        limit: max rows (default 100, capped at 1000).
    """
    query, params = agentcore_queries.list_agents(name, account, limit)
    return _run(query, params)


@_tool
def list_agentcore_entities(entity: str, limit: int = 100) -> dict[str, Any]:
    """List AgentCore nodes of one kind. Useful for checking exact agent, gateway
    or resource names and ARNs before a targeted query.

    Args:
        entity: one of agents, agentroles, workloadidentities, gateways,
            gatewaytargets, externalresources, buckets (inventoried S3 buckets with
            classification / owner account / dataset), registries, registryrecords,
            credentialproviders, externalservices, mcpservers (MCP servers agents call),
            policyengines, cedarpolicies.
        limit: max rows (default 100, capped at 1000).
    """
    try:
        query, params = agentcore_queries.list_agentcore_entities(entity, limit)
    except ValueError as exc:
        return {"error": "bad_argument", "message": str(exc)}
    return _run(query, params)


@_tool
def get_agent_details(agent: str) -> dict[str, Any]:
    """Show everything about one agent: runtime ids, execution role with its trust
    policy and permission policy JSON (the raw evidence behind the edges), the
    workload identity and its OAuth2 allowed return URLs, the role's ARIA
    `source` when ARIA also tracks it, and any Access Analyzer unused-access
    findings on the execution role.

    Args:
        agent: agent name or runtime ARN substring (case-insensitive).
    """
    query, params = agentcore_queries.agent_details(agent)
    return _run(query, params)


@_tool
def get_agent_access(
    agent: str,
    include_platform_defaults: bool = False,
    include_delegated: bool = True,
    max_hops: int = 5,
) -> dict[str, Any]:
    """Report what an agent can reach, one row per (route, resource).

    `access_via` tags each row: iam_policy (CAN_ACCESS grant on the execution
    role), gateway_target (a target behind a gateway the role can invoke, with
    the gateway's Cedar enforcement mode), invoke_agent (another agent the role
    can invoke), access_analyzer (critical resources Access Analyzer says the
    execution role reaches) and, with include_delegated, delegated_iam_policy /
    delegated_gateway_target for resources reachable by agents downstream over
    DELEGATES_TO (`acting_agent`, `chain_hops`, `chain_agents` show the chain).

    On invoke_agent and gateway rows `explicit_deny` is true when a Deny with a
    Condition also covers that agent or gateway; it may block the path.

    Args:
        agent: agent name or runtime ARN substring (case-insensitive).
        include_platform_defaults: include the shared Bedrock model /
            inference-profile boilerplate node (default False).
        include_delegated: include resources reachable via delegation
            (default True).
        max_hops: max DELEGATES_TO chain length (default 5, capped at 10).
    """
    query, params = agentcore_queries.agent_access(
        agent,
        include_platform_defaults=include_platform_defaults,
        include_delegated=include_delegated,
        max_hops=max_hops,
    )
    return _run(query, params)


@_tool
def who_can_invoke_agent(agent: str, max_hops: int = 5) -> dict[str, Any]:
    """List every principal with an inbound path to an agent.

    `access_via` tags each row: agent_role (another agent's execution role, or
    any collected RoleName, holds CAN_INVOKE), explicit_deny (that role is
    explicitly denied; the deny wins), permission_set / direct_role (a human who
    holds an invoking role through IAM Identity Center or a direct assignment),
    role_chain (a human reaching an invoking role over CAN_ASSUME), and
    assume_execution_role (a principal that can assume the agent's own
    execution role, i.e. act as the agent).

    The human routes are empty unless a human-held role is also a collected
    execution role or can assume one, because the add-on only parses execution
    role policies.

    Args:
        agent: agent name or runtime ARN substring (case-insensitive).
        max_hops: max CAN_ASSUME chain length for the role_chain and
            assume_execution_role routes (default 5, capped at 10).
    """
    query, params = agentcore_queries.who_can_invoke_agent(agent, max_hops=max_hops)
    return _run(query, params)


@_tool
def find_agent_delegation_paths(
    agent: str, direction: str = "forward", max_hops: int = 5
) -> dict[str, Any]:
    """Trace agent-to-agent delegation chains over DELEGATES_TO edges.

    Args:
        agent: agent name or runtime ARN substring (case-insensitive).
        direction: 'forward' (default) lists the agents this agent can reach by
            invoking onward; 'backward' lists the agents that can ultimately
            reach this agent.
        max_hops: max chain length to traverse (default 5, capped at 10).
    """
    normalized = direction.strip().lower() if isinstance(direction, str) else ""
    if normalized not in ("backward", "forward"):
        return {
            "error": "bad_argument",
            "message": (
                f"Unknown direction '{direction}'. Choose 'forward' or 'backward'."
            ),
        }
    query, params = agentcore_queries.agent_delegation_paths(
        agent, normalized, max_hops=max_hops
    )
    return _run(query, params)


@_tool
def which_agents_can_access(
    resource: str,
    include_delegated: bool = True,
    include_wildcard: bool = True,
    max_hops: int = 5,
) -> dict[str, Any]:
    """List the agents that can reach a resource (the inverse of
    get_agent_access).

    `access_via` tags each row: iam_policy, gateway_target, access_analyzer,
    wildcard_resource (the agent holds a grant on "*"; the `resource` column is
    "*", not the requested ARN) and, with include_delegated,
    delegated_iam_policy / delegated_gateway_target for upstream agents that
    reach it by delegating (the `agent` column is the upstream agent).

    Args:
        resource: resource ARN or substring (case-sensitive), e.g. a Lambda or
            bucket name.
        include_delegated: include upstream agents reaching it via delegation
            (default True).
        include_wildcard: include agents with a grant on all resources
            (default True).
        max_hops: max DELEGATES_TO chain length (default 5, capped at 10).
    """
    query, params = agentcore_queries.agents_with_access(
        resource,
        include_delegated=include_delegated,
        include_wildcard=include_wildcard,
        max_hops=max_hops,
    )
    return _run(query, params)


@_tool
def get_gateway_details(gateway: str | None = None, limit: int = 50) -> dict[str, Any]:
    """Describe AgentCore gateways: authorizer type, workload identity, the Cedar
    policy engine and its enforcement mode, the Cedar policy names and statement
    text, the targets and their backing resources, and the agents / roles that
    can invoke the gateway. `denied_roles` are the roles with an explicit Deny on
    the gateway; a role there that is also in `invoking_roles` has a Deny with a
    Condition, which may block it. Cedar statements are returned as text, not
    evaluated.

    Args:
        gateway: optional gateway name or ARN substring (case-insensitive).
        limit: max gateways (default 50, capped at 1000).
    """
    query, params = agentcore_queries.gateway_details(gateway, limit)
    return _run(query, params)


@_tool
def data_reach(
    agent: str,
    include_delegated: bool = True,
    max_hops: int = 5,
    bucket: str | None = None,
) -> dict[str, Any]:
    """Report what data an agent can reach and by which path, one row per (path, bucket).

    Buckets are the inventoried S3 buckets (name, classification tag, dataset, owner
    account). `reach_path` says how: direct (a grant on the bucket in the agent's own
    role), expansion (a wildcard such as s3:* on * expanded to the bucket), gateway_tool
    (a Cedar-permitted gateway tool: limited to the dataset the bucket holds, or, when
    `cedar_dataset` is '*', whatever the agent behind the tool reaches), or delegation
    (the same, by an agent downstream over DELEGATES_TO; `last_hop` names the final hop
    and `chain_agents` the agents on the way). `via_policy` / `actions` are the evidence.

    Args:
        agent: agent name or runtime ARN substring (case-insensitive), e.g. Research.
            Use "" to match every agent (with `bucket`: who can reach this bucket).
        include_delegated: include data reachable by downstream agents (default True).
        max_hops: max DELEGATES_TO chain length (default 5, capped at 10).
        bucket: optional bucket name or ARN substring, e.g. customer-data.
    """
    query, params = agentcore_queries.data_reach(
        agent, include_delegated=include_delegated, max_hops=max_hops, bucket=bucket
    )
    return _run(query, params)


@_tool
def graph_view(mode: str) -> dict[str, Any]:
    """Return the identity view or the infrastructure view of the graph.

    mode 'identity' shows who can do what (roles, grants, delegation, Cedar permits,
    data reach), and 'infra' shows how things are wired (targets, gateways, registry,
    MCP servers, placement). Returns `edge_labels` (the labels that make up the view) and, from the
    graph, `rows` of edge_count per (edge_label, from_labels, to_labels), so a UI can
    draw exactly that view.

    Args:
        mode: 'identity' or 'infra'.
    """
    try:
        query, params = agentcore_queries.graph_view(mode)
    except ValueError as exc:
        return {"error": "bad_argument", "message": str(exc)}
    result = _run(query, params)
    result["mode"] = params["mode"]
    result["edge_labels"] = agentcore_queries.PLANE_EDGE_LABELS[params["mode"]]
    return result


@_tool
def find_agent_mediated_access(
    principal: str,
    resource: str | None = None,
    include_platform_defaults: bool = False,
    max_hops: int = 5,
) -> dict[str, Any]:
    """Show end-to-end human -> agent -> resource paths: a user who can invoke
    an agent (or assume its execution role), and what that agent, or the agents
    it delegates to, can reach on the user's behalf.

    `entry_route` is permission_set_invoke, direct_role_invoke,
    permission_set_assume_execution_role, or direct_role_assume_execution_role;
    `reach_via` is own_iam_policy, own_gateway_target, delegated_iam_policy, or
    delegated_gateway_target.

    Expect empty results on most graphs for now: the add-on only parses execution
    role policies, so a human's SSO / direct role produces no CAN_INVOKE edge
    unless it is itself a collected execution role or can CAN_ASSUME one.

    Args:
        principal: user name or substring (case-insensitive).
        resource: optional resource ARN substring (case-sensitive).
        include_platform_defaults: include the shared Bedrock boilerplate node
            (default False).
        max_hops: max CAN_ASSUME and DELEGATES_TO chain length (default 5,
            capped at 10).
    """
    query, params = agentcore_queries.agent_mediated_access(
        principal,
        resource,
        include_platform_defaults=include_platform_defaults,
        max_hops=max_hops,
    )
    return _run(query, params)


@_tool
def find_agent_risks(
    risk: str | None = None, max_hops: int = 5, limit: int = 100
) -> dict[str, Any]:
    """Report agent identity risks, worst first (severity high, medium, low,
    info), with a `detail` and the `evidence` (policy, node id) behind each.

    Checks: wildcard_resource, wildcard_action, gateway_policy_not_enforced,
    externally_exposed_resource, delegation_to_wildcard,
    gateway_without_policy_engine, unused_access, cross_account_delegation,
    wildcard_invoke_grant, unapproved_agent (Agent Registry record not APPROVED),
    policies_truncated, outbound_credential (agent can fetch tokens for an external
    SaaS such as GitHub), allow_and_explicit_deny (an agent or gateway the role is
    allowed and also denied by a Deny with a Condition).

    Args:
        risk: optional single check name from the list above. Omit to run all.
        max_hops: max DELEGATES_TO chain length for delegation_to_wildcard
            (default 5, capped at 10).
        limit: max rows (default 100, capped at 1000).
    """
    try:
        query, params = agentcore_queries.agent_risks(risk, max_hops=max_hops, limit=limit)
    except ValueError as exc:
        return {"error": "bad_argument", "message": str(exc)}
    return _run(query, params)


@_tool
def execute_cypher(query: str, parameters: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run any read-only openCypher query against the graph.

    Use the higher-level tools when they fit; use this for questions they do not
    cover. Mutating queries (CREATE/MERGE/SET/DELETE/REMOVE/DETACH/DROP/LOAD) are
    rejected. Prefer passing user values via `parameters` ($name placeholders)
    rather than string interpolation. Always include a LIMIT for exploration.

    Args:
        query: the openCypher query. Call describe_graph_schema first for the model.
        parameters: optional map of openCypher parameters referenced as $name.
    """
    return _run(query, parameters)


def main_http() -> None:
    """Console-script entrypoint: run over streamable-HTTP on 0.0.0.0:8000 /mcp.

    This is the only transport the server exposes. It hosts the MCP protocol on
    Amazon Bedrock AgentCore Runtime, which speaks streamable-HTTP and provides
    session isolation. Stateless mode is required because AgentCore injects its
    own Mcp-Session-Id header.

    The boto3 client is created (and credentials resolved) before serving, so
    the first tool call of a session does not pay for it.
    """
    _client.warm()
    mcp.run(
        transport="streamable-http",
        host="0.0.0.0",  # nosec B104 - required by the AgentCore Runtime contract
        port=8000,
        streamable_http_path="/mcp",
        stateless_http=True,
    )


if __name__ == "__main__":
    main_http()
