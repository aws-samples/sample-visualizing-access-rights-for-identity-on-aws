"""openCypher query builders for the Amazon Bedrock AgentCore layer of the graph.

These builders cover the nodes and edges written by the agentcore-identity-addon
collector (aida-addon/agentcore-identity-addon/src/aida/csv_export.py, write_csvs)
and join them to the base ARIA-gv model (see queries.py). As in queries.py, every
builder returns a (query_string, parameters) pair. User-supplied values are only
ever passed as openCypher parameters ($name) and never pasted into the query text.
The only values written into the query text are constants from this module and
the clamped hop bound from queries.effective_hops, since variable-length bounds
can't be parameters.

AgentCore model (all properties are strings):

  Nodes:  AgentRuntime{name,runtimeid,executionrolearn,workloadidentityarn,accountid}
          RoleName{name,accountid,trustpolicy,policies,policycount,policiestruncated}
          WorkloadIdentity{name,accountid,createdtime,allowedreturnurls}
          Gateway{name,gatewayid,authorizertype}
          GatewayTarget{name,targettype,resourcearn,gatewayarn}
          ExternalResource{name,resourcetype,platformdefault,patterns,
                           dataclassification,owneraccount,dataset}   # S3 buckets carry the last three
          ExternalService{name,kind}            # kind: saas | mcp
          PolicyEngine{name,engineid}
          CedarPolicy{name,statement}

  Edges:  (AgentRuntime)-[:HAS_ROLE]->(RoleName)
          (AgentRuntime|Gateway)-[:HAS_IDENTITY]->(WorkloadIdentity)
          (RoleName)-[:CAN_INVOKE{viapolicy,actions}]->(AgentRuntime)
          (RoleName)-[:CAN_INVOKE_GATEWAY{viapolicy,actions}]->(Gateway)
          (RoleName)-[:CAN_ACCESS{viapolicy,actions}]->(ExternalResource)
          (RoleName)-[:DENIES{viapolicy,actions}]->(AgentRuntime | Gateway)
          (AgentRuntime)-[:DELEGATES_TO{viapolicy,actions}]->(AgentRuntime)
          (Gateway)-[:ENFORCED_BY{mode}]->(PolicyEngine)
          (PolicyEngine)-[:HAS_POLICY]->(CedarPolicy)
          (Gateway)-[:HAS_TARGET]->(GatewayTarget)
          (GatewayTarget)-[:CAN_CALL]->(ExternalResource | AgentRuntime)
          (ExternalResource)-[:GRANTS_ACCESS_TO{viapolicy,actions}]->(RoleName | AccountName)  # bucket policy
          (AgentRuntime)-[:CAN_INVOKE_GATEWAY{viapolicy,actions,wired}]->(Gateway)  # one edge per agent and gateway
          (AgentRuntime)-[:CALLS_MCP{kind,url}]->(ExternalService)     # AGENT_MCP_SERVERS
          (CedarPolicy)-[:PERMITS{action,limit}]->(GatewayTarget)      # limit: e.g. 'dataset = research'
          (CedarPolicy)-[:FORBIDS{action,limit}]->(GatewayTarget)
          (CedarPolicy)-[:APPLIES_TO{effect}]->(RoleName)
          (RoleName)-[:CAN_CALL_TOOL{dataset,viapolicy,actions}]->(GatewayTarget)

Every add-on edge carries plane = 'identity' (who can do what) or 'infra' (how it is wired);
CAN_ACCESS also carries expanded = 'true' on the per-bucket edges derived from a wildcard grant.

A Deny without a Condition removes the Allow edges in the collector (and the DELEGATES_TO,
CAN_INVOKE_GATEWAY and CAN_CALL_TOOL edges that follow from them). A DENIES edge alongside an Allow
comes from a Deny with a Condition. Conditions aren't evaluated, so the path is kept and flagged
(agent_access explicit_deny, gateway_details denied_roles, the allow_and_explicit_deny risk).

How the two models join: Neptune node ids are unique, and ARIA and the add-on both write an IAM
role as RoleName with the role ARN as its id, so an execution role that ARIA also collects is a
single node. Queries reach the execution role through HAS_ROLE with an unlabeled variable, then
follow ARIA edges (CREATED_AS, ASSIGNED_ROLE, CAN_ASSUME, GRANTS_ACCESS_TO, HAS_UNUSED_ACCESS)
from that same node. Both write the IAM role name as `rolename`; the add-on also writes its
friendly `displayname`. The role display name is _role_name(): displayname, then rolename.

Variable-length patterns are always *1..N with N = effective_hops(max_hops).
"Own" and "delegated" reach are separate UNION arms rather than one *0..N pattern.
"""

from __future__ import annotations

from typing import Any

from .queries import (
    DEFAULT_HOPS,
    USER_HOLDERS,
    correlated_union,
    effective_hops,
    via_group_rows,
)

DEFAULT_LIMIT = 100
MAX_LIMIT = 1000


def effective_limit(limit: Any, default: int = DEFAULT_LIMIT, cap: int = MAX_LIMIT) -> int:
    """Clamp a caller-supplied row limit to an integer in [1, cap].

    Casts to int (falling back to `default` on TypeError/ValueError), raises
    anything below 1 to 1, and caps at `cap`. The result is passed as the $limit parameter.
    """
    try:
        n = int(limit)
    except (TypeError, ValueError):
        n = default
    if n < 1:
        n = 1
    if n > cap:
        n = cap
    return n


# --- shared constant fragments (no user input) ------------------------------


def _agent_pred(var: str) -> str:
    """Case-insensitive match of $agent against an AgentRuntime name or ARN."""
    return (
        f"(toLower({var}.name) CONTAINS toLower($agent) "
        f"OR toLower({var}.`~id`) CONTAINS toLower($agent))"
    )


def _role_name(var: str) -> str:
    """Display name of a role node.

    The add-on writes `displayname` (its friendly name, e.g. "Orchestrator-role") and `rolename`
    (the IAM role name, which is also what ARIA writes). `name` is what add-on versions before
    `rolename` / `displayname` wrote, so graphs they exported still show a name.
    """
    return f"coalesce({var}.displayname, {var}.rolename, {var}.name)"


_NOT_PLATFORM = "res.platformdefault <> 'true'"


def _project(columns: list[str], values: dict[str, str]) -> str:
    """Build a RETURN DISTINCT projection in the fixed `columns` order.

    Columns missing from `values` are projected as null, which keeps every
    UNION arm column-compatible (same names, same order).
    """
    unknown = set(values) - set(columns)
    if unknown:  # pragma: no cover - programming error guard
        raise KeyError(f"unknown columns: {sorted(unknown)}")
    body = ",\n       ".join(f"{values.get(c, 'null')} AS {c}" for c in columns)
    return f"RETURN DISTINCT {body}\n"


def _union(arms: list[str]) -> str:
    return "\nUNION\n".join(arms)


# --- 2.1 list_agents ---------------------------------------------------------


def list_agents(
    name: str | None = None, account: str | None = None, limit: Any = DEFAULT_LIMIT
) -> tuple[str, dict[str, Any]]:
    """List agent runtimes with their execution role, workload identity, and
    one-hop delegation (DELEGATES_TO) in both directions."""
    params: dict[str, Any] = {"limit": effective_limit(limit)}
    conds: list[str] = []
    if name:
        params["name"] = name
        conds.append(
            "(toLower(rt.name) CONTAINS toLower($name) "
            "OR toLower(rt.`~id`) CONTAINS toLower($name))"
        )
    if account:
        params["account"] = account
        conds.append("rt.accountid CONTAINS $account")
    where = f"WHERE {' AND '.join(conds)}\n" if conds else ""
    # Each delegation list is collected before the next OPTIONAL MATCH, so the
    # downstream and upstream agents never multiply into one row per pair.
    query = (
        "MATCH (rt:AgentRuntime)\n"
        f"{where}"
        "OPTIONAL MATCH (rt)-[:HAS_ROLE]->(role)\n"
        "OPTIONAL MATCH (rt)-[:HAS_IDENTITY]->(wi:WorkloadIdentity)\n"
        "OPTIONAL MATCH (rt)-[:DELEGATES_TO]->(down:AgentRuntime)\n"
        "WITH rt, role, wi, collect(DISTINCT down.name) AS delegates_to\n"
        "OPTIONAL MATCH (up:AgentRuntime)-[:DELEGATES_TO]->(rt)\n"
        "WITH rt, role, wi, delegates_to, collect(DISTINCT up.name) AS delegated_from\n"
        "RETURN DISTINCT rt.name AS agent, rt.`~id` AS runtime_arn,\n"
        "       rt.runtimeid AS runtime_id, rt.accountid AS account,\n"
        "       rt.executionrolearn AS execution_role_arn,\n"
        f"       {_role_name('role')} AS execution_role,\n"
        "       wi.`~id` AS workload_identity_arn, wi.name AS workload_identity,\n"
        "       delegates_to, delegated_from\n"
        "ORDER BY agent\n"
        "LIMIT $limit"
    )
    return query, params


# --- 2.2 list_agentcore_entities ---------------------------------------------

# entity keyword -> (label, extra projected columns). All constants.
_AGENTCORE_ENTITY_MAP: dict[str, tuple[str, list[tuple[str, str]]]] = {
    "agents": ("AgentRuntime", [("accountid", "account"), ("runtimeid", "runtime_id")]),
    "agentroles": (
        "RoleName",
        [
            ("rolename", "role_name"),
            ("accountid", "account"),
            ("policycount", "policy_count"),
            ("policiestruncated", "policies_truncated"),
        ],
    ),
    "workloadidentities": (
        "WorkloadIdentity",
        [
            ("accountid", "account"),
            ("createdtime", "created"),
            ("allowedreturnurls", "allowed_return_urls"),
        ],
    ),
    "gateways": (
        "Gateway",
        [("gatewayid", "gateway_id"), ("authorizertype", "authorizer_type")],
    ),
    "gatewaytargets": (
        "GatewayTarget",
        [
            ("targettype", "target_type"),
            ("resourcearn", "resource_arn"),
            ("gatewayarn", "gateway_arn"),
        ],
    ),
    "externalresources": (
        "ExternalResource",
        [("resourcetype", "resource_type"), ("platformdefault", "platform_default")],
    ),
    "registries": (
        "Registry",
        [("authorizertype", "authorizer_type"), ("status", "status"), ("autodetection", "auto_detection")],
    ),
    "registryrecords": (
        "RegistryRecord",
        [("status", "status"), ("recordtype", "record_type"), ("registry", "registry")],
    ),
    "credentialproviders": (
        "CredentialProvider",
        [("vendor", "vendor"), ("authtype", "auth_type"), ("accountid", "account")],
    ),
    "externalservices": ("ExternalService", [("kind", "kind")]),
    "buckets": (
        "ExternalResource",
        [
            ("dataclassification", "classification"),
            ("owneraccount", "owner_account"),
            ("dataset", "dataset"),
        ],
    ),
    "mcpservers": ("ExternalService", [("kind", "kind")]),
    "policyengines": ("PolicyEngine", [("engineid", "engine_id")]),
    "cedarpolicies": ("CedarPolicy", []),
}


# Entities that are a filtered view of a label (no new node label).
_AGENTCORE_ENTITY_FILTERS = {
    "buckets": "WHERE n.resourcetype = 'S3' AND n.owneraccount <> ''\n",
    # RoleName is ARIA's label for every IAM role. The add-on's roles (execution roles of agents and of
    # gateway-target Lambdas) are the ones that have its policy properties.
    "agentroles": "WHERE n.policycount IS NOT NULL\n",
    "mcpservers": "WHERE n.kind = 'mcp'\n",
}

# The `value` column of an entity listing: `name` unless the node uses another property for it.
# Role nodes have rolename (the IAM role name) and displayname rather than name.
_AGENTCORE_ENTITY_VALUE = {
    "agentroles": _role_name("n"),
}


def list_agentcore_entities(entity: str, limit: Any = DEFAULT_LIMIT) -> tuple[str, dict[str, Any]]:
    """List AgentCore nodes of one kind. `entity` is a key of _AGENTCORE_ENTITY_MAP.

    Raises ValueError for an unknown entity keyword.
    """
    key = entity.lower().strip() if isinstance(entity, str) else ""
    if key not in _AGENTCORE_ENTITY_MAP:
        raise ValueError(
            f"Unknown entity '{entity}'. Choose one of: "
            f"{', '.join(sorted(_AGENTCORE_ENTITY_MAP))}."
        )
    label, extra_cols = _AGENTCORE_ENTITY_MAP[key]
    extra = "".join(f", n.{prop} AS {alias}" for prop, alias in extra_cols)
    query = (
        f"MATCH (n:{label})\n"
        f"{_AGENTCORE_ENTITY_FILTERS.get(key, '')}"
        f"RETURN {_AGENTCORE_ENTITY_VALUE.get(key, 'n.name')} AS value, n.`~id` AS id{extra}\n"
        "ORDER BY value\n"
        "LIMIT $limit"
    )
    return query, {"limit": effective_limit(limit)}


# --- 2.3 agent_details -------------------------------------------------------


def agent_details(agent: str) -> tuple[str, dict[str, Any]]:
    """Full details for matching agents: runtime, execution role with trust and
    permission policy JSON, workload identity (incl. OAuth2 return URLs), and
    any Access Analyzer unused-access findings on the execution role."""
    query = (
        "MATCH (rt:AgentRuntime)\n"
        f"WHERE {_agent_pred('rt')}\n"
        "OPTIONAL MATCH (rt)-[:HAS_ROLE]->(role)\n"
        "OPTIONAL MATCH (rt)-[:HAS_IDENTITY]->(wi:WorkloadIdentity)\n"
        "OPTIONAL MATCH (role)-[:HAS_UNUSED_ACCESS]->(uf:UnusedAccessFinding)\n"
        "RETURN rt.name AS agent, rt.`~id` AS runtime_arn, rt.runtimeid AS runtime_id,\n"
        "       rt.accountid AS account, role.`~id` AS execution_role_arn,\n"
        f"       {_role_name('role')} AS execution_role,\n"
        "       role.trustpolicy AS trust_policy, role.policies AS policies,\n"
        "       role.policycount AS policy_count,\n"
        "       role.policiestruncated AS policies_truncated,\n"
        "       role.source AS aria_role_source,\n"
        "       wi.`~id` AS workload_identity_arn, wi.name AS workload_identity,\n"
        "       wi.createdtime AS workload_identity_created_time,\n"
        "       wi.allowedreturnurls AS oauth_allowed_return_urls,\n"
        "       collect(DISTINCT uf.`~id`) AS unused_access_findings\n"
        "LIMIT 20"
    )
    return query, {"agent": agent}


# --- 2.4 agent_access --------------------------------------------------------

_AGENT_ACCESS_COLUMNS = [
    "agent",
    "access_via",
    "acting_agent",
    "chain_hops",
    "chain_agents",
    "execution_role",
    "gateway",
    "gateway_target",
    "cedar_mode",
    "resource",
    "resource_name",
    "resource_type",
    "via_policy",
    "actions",
    "explicit_deny",
]

_ANCHOR_RT = "MATCH (rt:AgentRuntime)\n" f"WHERE {_agent_pred('rt')}\n"


def _per_agent(arms: list[str], columns: list[str], arm_limit: int) -> str:
    """Match the $agent runtimes once, then run every arm per matched agent.

    Each arm reads the imported `rt` and has its own LIMIT `arm_limit`, applied per agent. The
    outer LIMIT (arm_limit per arm) bounds the total, and the outer DISTINCT drops duplicate rows
    that two agents with the same name would both produce.
    """
    return (
        _ANCHOR_RT
        + correlated_union("rt", arms)
        + f"RETURN DISTINCT {', '.join(columns)}\n"
        + f"LIMIT {arm_limit * len(arms)}"
    )


def _delegation_prefix(eff: int, src: str = "rt", dst: str = "d") -> str:
    """Pattern for a DELEGATES_TO chain, up to the hop limit, from `src` to a different agent `dst`."""
    return (
        f"MATCH chain = ({src})-[:DELEGATES_TO*1..{eff}]->({dst}:AgentRuntime)\n"
        f"WHERE {dst} <> {src}\n"
    )


def _chain_values(acting: str) -> dict[str, str]:
    return {
        "acting_agent": f"{acting}.name",
        "chain_hops": "length(chain)",
        "chain_agents": "[n IN nodes(chain) | n.name]",
    }


def agent_access(
    agent: str,
    include_platform_defaults: bool = False,
    include_delegated: bool = True,
    max_hops: Any = DEFAULT_HOPS,
) -> tuple[str, dict[str, Any]]:
    """Report what an agent can reach: IAM policy grants, gateway targets, other agents
    it can invoke, Access Analyzer-confirmed critical resources, and (optionally)
    everything reachable by agents downstream of it via DELEGATES_TO."""
    eff = effective_hops(max_hops)
    cols = _AGENT_ACCESS_COLUMNS
    platform_where = "" if include_platform_defaults else f"WHERE {_NOT_PLATFORM}\n"

    def iam_tail(actor: str) -> str:
        return (
            f"MATCH ({actor})-[:HAS_ROLE]->(role)-[e:CAN_ACCESS]->(res:ExternalResource)\n"
            f"{platform_where}"
        )

    def gateway_tail(actor: str) -> str:
        return (
            f"MATCH ({actor})-[:HAS_ROLE]->(role)-[e:CAN_INVOKE_GATEWAY]->(gw:Gateway)"
            "-[:HAS_TARGET]->(t:GatewayTarget)\n"
            "OPTIONAL MATCH (t)-[:CAN_CALL]->(res:ExternalResource)\n"
            "OPTIONAL MATCH (gw)-[enf:ENFORCED_BY]->(:PolicyEngine)\n"
            "OPTIONAL MATCH (role)-[dn:DENIES]->(gw)\n"
        )

    iam_values = {
        "agent": "rt.name",
        "access_via": "'iam_policy'",
        "acting_agent": "rt.name",
        "execution_role": _role_name("role"),
        "resource": "res.`~id`",
        "resource_name": "res.name",
        "resource_type": "res.resourcetype",
        "via_policy": "e.viapolicy",
        "actions": "e.actions",
    }
    gateway_values = {
        "agent": "rt.name",
        "access_via": "'gateway_target'",
        "acting_agent": "rt.name",
        "execution_role": _role_name("role"),
        "gateway": "gw.name",
        "gateway_target": "t.name",
        "cedar_mode": "enf.mode",
        "resource": "coalesce(res.`~id`, t.resourcearn)",
        "resource_name": "res.name",
        "resource_type": "res.resourcetype",
        "via_policy": "e.viapolicy",
        "actions": "e.actions",
        "explicit_deny": "dn IS NOT NULL",
    }

    arms = [
        iam_tail("rt") + _project(cols, iam_values) + "LIMIT 200",
        gateway_tail("rt") + _project(cols, gateway_values) + "LIMIT 200",
        "MATCH (rt)-[:HAS_ROLE]->(role)-[e:CAN_INVOKE]->(other:AgentRuntime)\n"
        + "OPTIONAL MATCH (role)-[dn:DENIES]->(other)\n"
        + _project(
            cols,
            {
                "agent": "rt.name",
                "access_via": "'invoke_agent'",
                "acting_agent": "rt.name",
                "execution_role": _role_name("role"),
                "resource": "other.`~id`",
                "resource_name": "other.name",
                "resource_type": "'AgentRuntime'",
                "via_policy": "e.viapolicy",
                "actions": "e.actions",
                "explicit_deny": "dn IS NOT NULL",
            },
        )
        + "LIMIT 200",
        "MATCH (rt)-[:HAS_ROLE]->(role)-[:GRANTS_ACCESS_TO]->(cr:CriticalResources)\n"
        + "OPTIONAL MATCH (f:InternalAccessFinding)-[:LINKED_TO]->(role)\n"
        + "WHERE (f)-[:LINKED_TO]->(cr)\n"
        + _project(
            cols,
            {
                "agent": "rt.name",
                "access_via": "'access_analyzer'",
                "acting_agent": "rt.name",
                "execution_role": _role_name("role"),
                "resource": "cr.`~id`",
                "resource_type": "cr.resourcetype",
                "actions": "f.action",
            },
        )
        + "LIMIT 200",
    ]

    if include_delegated:
        d_iam = dict(iam_values, access_via="'delegated_iam_policy'", **_chain_values("d"))
        d_gw = dict(
            gateway_values, access_via="'delegated_gateway_target'", **_chain_values("d")
        )
        arms.append(
            _delegation_prefix(eff) + iam_tail("d") + _project(cols, d_iam)
            + "LIMIT 200"
        )
        arms.append(
            _delegation_prefix(eff) + gateway_tail("d") + _project(cols, d_gw)
            + "LIMIT 200"
        )

    return _per_agent(arms, cols, 200), {"agent": agent}


# --- 2.5 who_can_invoke_agent ------------------------------------------------

_INVOKER_COLUMNS = [
    "agent",
    "access_via",
    "principal",
    "principal_arn",
    "principal_type",
    "via_group",
    "permission_set",
    "via_role",
    "via_policy",
    "actions",
    "chain_hops",
    "chain_arns",
]

_PS_PRINCIPAL = (
    "MATCH (u:UserName)-[:ASSIGNED_PERMISSIONSET|HAS_MEMBERS*1..2]-(ps)\n"
    "OPTIONAL MATCH (g:GroupName)-[:HAS_MEMBERS]->(u)\n"
    "WHERE (g)-[:ASSIGNED_PERMISSIONSET]->(ps)\n"
)


def _direct_principal(role_var: str) -> str:
    return (
        f"MATCH (u:UserName)-[:ASSIGNED_ROLE|HAS_MEMBERS*1..2]-({role_var})\n"
        "OPTIONAL MATCH (g:GroupName)-[:HAS_MEMBERS]->(u)\n"
        f"WHERE (g)-[:ASSIGNED_ROLE]->({role_var})\n"
    )


def who_can_invoke_agent(agent: str, max_hops: Any = DEFAULT_HOPS) -> tuple[str, dict[str, Any]]:
    """Find every principal with an inbound path to an agent: other agents' roles
    (CAN_INVOKE), explicit denies, humans holding an invoking role via a
    permission set or direct assignment (optionally via a CAN_ASSUME chain),
    and principals that can assume the agent's own execution role."""
    eff = effective_hops(max_hops)
    cols = _INVOKER_COLUMNS
    invoke = "MATCH (role)-[e:CAN_INVOKE]->(rt)\n"

    human_values = {
        "agent": "rt.name",
        "principal": "u.username",
        "principal_arn": "u.`~id`",
        "principal_type": "'UserName'",
        "via_group": "g.groupname",
        "via_role": "role.`~id`",
        "via_policy": "e.viapolicy",
        "actions": "e.actions",
    }
    chain_values = {
        "chain_hops": "length(chain)",
        "chain_arns": "[n IN nodes(chain) | n.`~id`]",
    }

    def role_arm(edge: str, tag: str) -> str:
        return (
            f"MATCH (role)-[e:{edge}]->(rt)\n"
            "OPTIONAL MATCH (src:AgentRuntime)-[:HAS_ROLE]->(role)\n"
            + _project(
                cols,
                {
                    "agent": "rt.name",
                    "access_via": f"'{tag}'",
                    "principal": f"coalesce(src.name, {_role_name('role')})",
                    "principal_arn": "coalesce(src.`~id`, role.`~id`)",
                    "principal_type": (
                        "CASE WHEN src IS NULL THEN 'RoleName' ELSE 'AgentRuntime' END"
                    ),
                    "via_role": "role.`~id`",
                    "via_policy": "e.viapolicy",
                    "actions": "e.actions",
                },
            )
            + "LIMIT 100"
        )

    chain_match = f"MATCH chain = (entry:RoleName)-[:CAN_ASSUME*1..{eff}]->(role)\n"

    arms = [
        role_arm("CAN_INVOKE", "agent_role"),
        role_arm("DENIES", "explicit_deny"),
        invoke
        + "MATCH (ps:PermissionSet)-[:CREATED_AS]->(role)\n"
        + _PS_PRINCIPAL
        + _project(
            cols, dict(human_values, access_via="'permission_set'", permission_set="ps.name")
        )
        + "LIMIT 100",
        invoke
        + _direct_principal("role")
        + _project(cols, dict(human_values, access_via="'direct_role'"))
        + "LIMIT 100",
        invoke
        + chain_match
        + "MATCH (ps:PermissionSet)-[:CREATED_AS]->(entry)\n"
        + _PS_PRINCIPAL
        + _project(
            cols,
            dict(
                human_values,
                access_via="'role_chain'",
                permission_set="ps.name",
                **chain_values,
            ),
        )
        + "LIMIT 100",
        invoke
        + chain_match
        + _direct_principal("entry")
        + _project(cols, dict(human_values, access_via="'role_chain'", **chain_values))
        + "LIMIT 100",
        "MATCH (rt)-[:HAS_ROLE]->(xrole)\n"
        + f"MATCH chain = (p)-[:CAN_ASSUME*1..{eff}]->(xrole)\n"
        + _project(
            cols,
            dict(
                {
                    "agent": "rt.name",
                    "access_via": "'assume_execution_role'",
                    "principal": "coalesce(p.rolename, p.username, p.`~id`)",
                    "principal_arn": "p.`~id`",
                    "principal_type": "head(labels(p))",
                    "via_role": "xrole.`~id`",
                },
                **chain_values,
            ),
        )
        + "LIMIT 100",
    ]
    return _per_agent(arms, cols, 100), {"agent": agent}


# --- 2.6 agent_delegation_paths ----------------------------------------------


def agent_delegation_paths(
    agent: str, direction: str = "forward", max_hops: Any = DEFAULT_HOPS
) -> tuple[str, dict[str, Any]]:
    """Follow agent-to-agent DELEGATES_TO edges, up to a hop limit.

    forward (default): anchors the source agent and lists the agents it can
    reach by invoking onward. backward: anchors the target agent and lists the
    agents that can ultimately reach it. The caller validates `direction`.

    The anchored agent is matched on its own first, so the traversal always
    starts from it rather than from whichever end the planner picks.
    """
    eff = effective_hops(max_hops)
    if direction == "backward":
        start, end = "start", "target"
        anchor = "MATCH (target:AgentRuntime)\n" f"WHERE {_agent_pred('target')}\n"
        path = f"MATCH path = (start:AgentRuntime)-[:DELEGATES_TO*1..{eff}]->(target)\n"
    else:
        start, end = "source", "reached"
        anchor = "MATCH (source:AgentRuntime)\n" f"WHERE {_agent_pred('source')}\n"
        path = f"MATCH path = (source)-[:DELEGATES_TO*1..{eff}]->(reached:AgentRuntime)\n"
    query = (
        anchor
        + path
        + "RETURN DISTINCT\n"
        f"       {start}.name AS from_agent, {start}.`~id` AS from_arn,\n"
        f"       {end}.name AS to_agent, {end}.`~id` AS to_arn,\n"
        "       length(path) AS hops,\n"
        "       [n IN nodes(path) | n.name] AS chain_agents,\n"
        "       [n IN nodes(path) | n.accountid] AS chain_accounts,\n"
        "       [r IN relationships(path) | r.viapolicy] AS chain_policies\n"
        "ORDER BY hops\n"
        "LIMIT 100"
    )
    return query, {"agent": agent}


# --- 2.7 agents_with_access --------------------------------------------------

_AGENTS_WITH_ACCESS_COLUMNS = [
    "resource",
    "resource_type",
    "access_via",
    "agent",
    "agent_arn",
    "account",
    "execution_role",
    "gateway",
    "gateway_target",
    "via_policy",
    "actions",
    "chain_hops",
    "chain_agents",
]


def agents_with_access(
    resource: str,
    include_delegated: bool = True,
    include_wildcard: bool = True,
    max_hops: Any = DEFAULT_HOPS,
) -> tuple[str, dict[str, Any]]:
    """Find the agents that can reach a resource (ARN substring, case-sensitive), through an
    IAM grant, a gateway target, an Access Analyzer finding, a grant on all
    resources ('*'), or by delegating to an agent that can."""
    eff = effective_hops(max_hops)
    cols = _AGENTS_WITH_ACCESS_COLUMNS
    res_anchor = "MATCH (res:ExternalResource)\nWHERE res.`~id` CONTAINS $resource\n"
    iam = "MATCH (rt:AgentRuntime)-[:HAS_ROLE]->(role)-[e:CAN_ACCESS]->(res)\n"
    gateway = (
        "MATCH (rt:AgentRuntime)-[:HAS_ROLE]->(role)-[e:CAN_INVOKE_GATEWAY]->(gw:Gateway)"
        "-[:HAS_TARGET]->(t:GatewayTarget)-[:CAN_CALL]->(res)\n"
    )
    upstream = (
        f"MATCH chain = (up:AgentRuntime)-[:DELEGATES_TO*1..{eff}]->(rt)\n"
        "WHERE up <> rt\n"
    )

    base = {
        "resource": "res.`~id`",
        "resource_type": "res.resourcetype",
        "agent": "rt.name",
        "agent_arn": "rt.`~id`",
        "account": "rt.accountid",
        "execution_role": _role_name("role"),
        "via_policy": "e.viapolicy",
        "actions": "e.actions",
    }
    gw_values = dict(base, gateway="gw.name", gateway_target="t.name")
    up_values = {
        "agent": "up.name",
        "agent_arn": "up.`~id`",
        "account": "up.accountid",
        "chain_hops": "length(chain)",
        "chain_agents": "[n IN nodes(chain) | n.name]",
    }

    arms = [
        res_anchor + iam + _project(cols, dict(base, access_via="'iam_policy'")) + "LIMIT 100",
        res_anchor
        + gateway
        + _project(cols, dict(gw_values, access_via="'gateway_target'"))
        + "LIMIT 100",
        "MATCH (cr:CriticalResources)\n"
        + "WHERE cr.`~id` CONTAINS $resource\n"
        + "MATCH (rt:AgentRuntime)-[:HAS_ROLE]->(role)-[:GRANTS_ACCESS_TO]->(cr)\n"
        + "OPTIONAL MATCH (f:InternalAccessFinding)-[:LINKED_TO]->(role)\n"
        + "WHERE (f)-[:LINKED_TO]->(cr)\n"
        + _project(
            cols,
            dict(
                base,
                resource="cr.`~id`",
                resource_type="cr.resourcetype",
                access_via="'access_analyzer'",
                via_policy="null",
                actions="f.action",
            ),
        )
        + "LIMIT 100",
    ]
    if include_wildcard:
        arms.append(
            "MATCH (rt:AgentRuntime)-[:HAS_ROLE]->(role)-[e:CAN_ACCESS]->(res:ExternalResource)\n"
            "WHERE res.resourcetype = 'AllResources'\n"
            + _project(cols, dict(base, access_via="'wildcard_resource'"))
            + "LIMIT 100"
        )
    if include_delegated:
        arms.append(
            res_anchor
            + iam
            + upstream
            + _project(cols, dict(base, access_via="'delegated_iam_policy'", **up_values))
            + "LIMIT 100"
        )
        arms.append(
            res_anchor
            + gateway
            + upstream
            + _project(
                cols, dict(gw_values, access_via="'delegated_gateway_target'", **up_values)
            )
            + "LIMIT 100"
        )
    return _union(arms), {"resource": resource}


# --- 2.8 gateway_details -----------------------------------------------------


def gateway_details(gateway: str | None = None, limit: Any = 50) -> tuple[str, dict[str, Any]]:
    """Describe gateways with their workload identity, Cedar policy engine (mode and
    policy text), targets and backing resources, and the agents/roles that can
    invoke them."""
    params: dict[str, Any] = {"limit": effective_limit(limit, default=50)}
    where = ""
    if gateway:
        params["gateway"] = gateway
        where = (
            "WHERE (toLower(gw.name) CONTAINS toLower($gateway) "
            "OR toLower(gw.`~id`) CONTAINS toLower($gateway))\n"
        )
    # The first $limit gateways by name are picked before anything else is
    # matched, and each list is collected before the next OPTIONAL MATCH, so
    # policies, targets, invokers and denied roles never multiply into one row
    # per combination.
    query = (
        "MATCH (gw:Gateway)\n"
        f"{where}"
        "WITH gw\n"
        "ORDER BY gw.name\n"
        "LIMIT $limit\n"
        "OPTIONAL MATCH (gw)-[:HAS_IDENTITY]->(wi:WorkloadIdentity)\n"
        "OPTIONAL MATCH (gw)-[enf:ENFORCED_BY]->(pe:PolicyEngine)\n"
        "OPTIONAL MATCH (pe)-[:HAS_POLICY]->(cp:CedarPolicy)\n"
        "WITH gw, wi, enf, pe,\n"
        "     collect(DISTINCT cp.name) AS cedar_policy_names,\n"
        "     collect(DISTINCT cp.statement) AS cedar_statements\n"
        "OPTIONAL MATCH (gw)-[:HAS_TARGET]->(t:GatewayTarget)\n"
        "OPTIONAL MATCH (t)-[:CAN_CALL]->(res:ExternalResource)\n"
        "WITH gw, wi, enf, pe, cedar_policy_names, cedar_statements,\n"
        "     collect(DISTINCT t.name) AS targets,\n"
        "     collect(DISTINCT coalesce(res.`~id`, t.resourcearn)) AS target_resources\n"
        "OPTIONAL MATCH (inv)-[:CAN_INVOKE_GATEWAY]->(gw)\n"
        "OPTIONAL MATCH (caller:AgentRuntime)-[:HAS_ROLE]->(inv)\n"
        "WITH gw, wi, enf, pe, cedar_policy_names, cedar_statements, targets,\n"
        "     target_resources,\n"
        "     collect(DISTINCT caller.name) AS invoking_agents,\n"
        "     collect(DISTINCT inv.`~id`) AS invoking_roles\n"
        "OPTIONAL MATCH (denied)-[:DENIES]->(gw)\n"
        "WITH gw, wi, enf, pe, cedar_policy_names, cedar_statements, targets,\n"
        "     target_resources, invoking_agents, invoking_roles,\n"
        "     collect(DISTINCT denied.`~id`) AS denied_roles\n"
        "RETURN gw.name AS gateway, gw.`~id` AS gateway_arn, gw.gatewayid AS gateway_id,\n"
        "       gw.authorizertype AS authorizer_type, wi.`~id` AS workload_identity_arn,\n"
        "       pe.name AS policy_engine, enf.mode AS enforcement_mode,\n"
        "       cedar_policy_names, cedar_statements, targets, target_resources,\n"
        "       invoking_agents, invoking_roles, denied_roles\n"
        "ORDER BY gateway\n"
        "LIMIT $limit"
    )
    return query, params


# --- data_reach: which buckets can an agent reach, and how -------------------

_DATA_REACH_COLUMNS = [
    "agent",
    "reach_path",
    "last_hop",
    "acting_agent",
    "chain_hops",
    "chain_agents",
    "execution_role",
    "bucket",
    "bucket_name",
    "classification",
    "dataset",
    "owner_account",
    "gateway",
    "gateway_target",
    "cedar_dataset",
    "via_policy",
    "actions",
]

# reach_path says how the agent gets there:
#   direct        a grant on the named bucket in the agent's own role
#   expansion     a wildcard grant (s3:* on *) expanded to the bucket
#   gateway_tool  a gateway tool that Cedar permits (CAN_CALL_TOOL), either limited to the dataset the
#                 bucket holds, or unlimited and so reaching whatever the agent behind the tool reaches
#   delegation    any of the above, by an agent downstream over DELEGATES_TO (`last_hop` then says
#                 which one: direct | expansion | gateway_tool)
_BUCKET = "b.resourcetype = 'S3' AND b.owneraccount <> ''"


def data_reach(
    agent: str,
    include_delegated: bool = True,
    max_hops: Any = DEFAULT_HOPS,
    bucket: str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Find the inventoried S3 buckets an agent can reach (name, classification, dataset, owner account) and the
    path: own grant, wildcard expansion, Cedar-permitted gateway tool, or delegation chain.

    `agent` "" matches every agent. `bucket` (a substring of the bucket name or ARN) narrows it to one
    bucket, so data_reach("", bucket="customer") answers "who can reach the customer bucket"."""
    eff = effective_hops(max_hops)
    cols = _DATA_REACH_COLUMNS
    params: dict[str, Any] = {"agent": agent}
    bucket_where = _BUCKET
    if bucket:
        params["bucket"] = bucket
        bucket_where += (
            " AND (toLower(b.name) CONTAINS toLower($bucket)"
            " OR toLower(b.`~id`) CONTAINS toLower($bucket))"
        )
    expanded_case = "CASE WHEN e.expanded = 'true' THEN 'expansion' ELSE 'direct' END"

    def arms_for(actor: str, delegated: bool) -> list[str]:
        prefix = _delegation_prefix(eff) if delegated else ""
        chain = _chain_values(actor) if delegated else {}
        bucket = {
            "agent": "rt.name",
            "acting_agent": f"{actor}.name",
            "bucket": "b.`~id`",
            "bucket_name": "b.name",
            "classification": "b.dataclassification",
            "dataset": "b.dataset",
            "owner_account": "b.owneraccount",
            **chain,
        }

        def path(kind: str) -> str:
            return "'delegation'" if delegated else kind

        iam = dict(
            bucket,
            reach_path=path(expanded_case),
            last_hop=expanded_case,
            execution_role=_role_name("role"),
            via_policy="e.viapolicy",
            actions="e.actions",
        )
        limited = dict(
            bucket,
            reach_path=path("'gateway_tool'"),
            last_hop="'gateway_tool'",
            execution_role=_role_name("role"),
            gateway="gw.name",
            gateway_target="t.name",
            cedar_dataset="c.dataset",
            via_policy="c.viapolicy",
            actions="c.actions",
        )
        unlimited = dict(
            limited,
            via_policy="e.viapolicy",
            actions="e.actions",
        )
        return [
            prefix
            + f"MATCH ({actor})-[:HAS_ROLE]->(role)-[e:CAN_ACCESS]->(b:ExternalResource)\n"
            + f"WHERE {bucket_where}\n"
            + _project(cols, iam)
            + "LIMIT 200",
            prefix
            + f"MATCH ({actor})-[:HAS_ROLE]->(role)-[c:CAN_CALL_TOOL]->(t:GatewayTarget)\n"
            + "MATCH (b:ExternalResource)\n"
            + f"WHERE c.dataset <> '*' AND {bucket_where} AND b.dataset = c.dataset\n"
            # the agent behind the target must itself be able to read that bucket
            + "MATCH (t)-[:CAN_CALL]->(:AgentRuntime)-[:HAS_ROLE]->()-[:CAN_ACCESS]->(b)\n"
            + "OPTIONAL MATCH (gw:Gateway)-[:HAS_TARGET]->(t)\n"
            + _project(cols, limited)
            + "LIMIT 200",
            prefix
            + f"MATCH ({actor})-[:HAS_ROLE]->(role)-[c:CAN_CALL_TOOL]->(t:GatewayTarget)"
            + "-[:CAN_CALL]->(steward:AgentRuntime)-[:HAS_ROLE]->(srole)"
            + "-[e:CAN_ACCESS]->(b:ExternalResource)\n"
            + f"WHERE c.dataset = '*' AND {bucket_where}\n"
            + "OPTIONAL MATCH (gw:Gateway)-[:HAS_TARGET]->(t)\n"
            + _project(cols, unlimited)
            + "LIMIT 200",
        ]

    arms = arms_for("rt", False)
    if include_delegated:
        arms += arms_for("d", True)
    return _per_agent(arms, cols, 200), params


# --- graph_view: identity vs infra plane ---------------------------------------

# Edge labels of each plane. Mirrors the add-on collector's EDGE_PLANES (a test compares them).
PLANE_EDGE_LABELS: dict[str, list[str]] = {
    "identity": [
        "CAN_ACCESS",
        "CAN_CALL_TOOL",
        "CAN_INVOKE",
        "CAN_INVOKE_GATEWAY",
        "DELEGATES_TO",
        "DENIES",
        "GRANTS_ACCESS_TO",
        "HAS_ROLE",
        "HAS_UNUSED_ACCESS",
        "APPLIES_TO",
        "FORBIDS",
        "PERMITS",
        "USES_CREDENTIAL",
    ],
    "infra": [
        "AUTHENTICATES_TO",
        "CALLS_MCP",
        "CAN_CALL",
        "CREATED_IN",
        "DELIVERS_TO",
        "ENFORCED_BY",
        "HAS_IDENTITY",
        "HAS_POLICY",
        "HAS_TARGET",
        "IN_REGISTRY",
        "REGISTERED_AS",
        "REGISTERED_IN",
    ],
}
GRAPH_VIEW_MODES = ("identity", "infra")


def graph_view(mode: str) -> tuple[str, dict[str, Any]]:
    """Edge counts of one plane, grouped by edge label and by the node labels at both ends.

    mode is 'identity' or 'infra' (ValueError otherwise). The result tells a UI which edge labels
    and node labels make up that view of the same graph.

    The match is limited to the plane's edge types (constants from PLANE_EDGE_LABELS), so it doesn't
    read every edge in the graph. The plane filter is still needed, because ARIA writes some of the
    same edge types (GRANTS_ACCESS_TO, HAS_UNUSED_ACCESS, CREATED_IN) without a plane property.
    """
    key = mode.lower().strip() if isinstance(mode, str) else ""
    if key not in GRAPH_VIEW_MODES:
        raise ValueError(f"Unknown mode '{mode}'. Choose one of: {', '.join(GRAPH_VIEW_MODES)}.")
    edge_types = "|".join(PLANE_EDGE_LABELS[key])
    query = (
        f"MATCH (a)-[r:{edge_types}]->(b)\n"
        "WHERE r.plane = $mode\n"
        "RETURN r.plane AS plane, type(r) AS edge_label, labels(a) AS from_labels,\n"
        "       labels(b) AS to_labels, count(r) AS edge_count\n"
        "ORDER BY edge_label\n"
        "LIMIT $limit"
    )
    return query, {"mode": key, "limit": MAX_LIMIT}


# --- 2.9 agent_mediated_access -----------------------------------------------

_MEDIATED_COLUMNS = [
    "user",
    "via_group",
    "entry_route",
    "permission_set",
    "human_role",
    "entry_agent",
    "acting_agent",
    "chain_hops",
    "chain_agents",
    "reach_via",
    "gateway",
    "gateway_target",
    "resource",
    "resource_type",
    "via_policy",
    "actions",
]

# Stage 1 of agent_mediated_access: how a holder (the user or one of its groups, see
# queries.USER_HOLDERS) enters an agent. Columns: entry_route, permission_set, human_role, entry.
_ENTRY_COLUMNS = ["entry_route", "permission_set", "human_role", "entry"]

# Stage 2: what an entry agent reaches, itself or through agents it delegates to.
_REACH_COLUMNS = [
    "reach_via",
    "acting_agent",
    "chain_hops",
    "chain_agents",
    "gateway",
    "gateway_target",
    "resource",
    "resource_type",
    "via_policy",
    "actions",
]


def _mediated_entries(eff: int) -> list[str]:
    """Build the four human entry routes as CALL arms over an imported `holder`: a permission set or
    a direct role, each either invoking an agent or assuming its execution role."""
    assume_tail = (
        f"MATCH (hrole)-[:CAN_ASSUME*1..{eff}]->(xrole)<-[:HAS_ROLE]-(entry:AgentRuntime)\n"
    )
    human_role = "coalesce(hrole.rolename, hrole.name)"
    via_ps = "MATCH (holder)-[:ASSIGNED_PERMISSIONSET]->(ps:PermissionSet)\n"
    via_direct = "MATCH (holder)-[:ASSIGNED_ROLE]->(hrole:RoleName)\n"
    routes = [
        (
            "permission_set_invoke",
            via_ps + "MATCH (ps)-[:CREATED_AS]->(hrole)-[:CAN_INVOKE]->(entry:AgentRuntime)\n",
            True,
        ),
        (
            "direct_role_invoke",
            via_direct + "MATCH (hrole)-[:CAN_INVOKE]->(entry:AgentRuntime)\n",
            False,
        ),
        (
            "permission_set_assume_execution_role",
            via_ps + "MATCH (ps)-[:CREATED_AS]->(hrole:RoleName)\n" + assume_tail,
            True,
        ),
        ("direct_role_assume_execution_role", via_direct + assume_tail, False),
    ]
    return [
        match
        + _project(
            _ENTRY_COLUMNS,
            {
                "entry_route": f"'{tag}'",
                "permission_set": "ps.name" if ps else "null",
                "human_role": human_role,
                "entry": "entry",
            },
        ).rstrip("\n")
        for tag, match, ps in routes
    ]


def _mediated_reaches(eff: int, res_where: str) -> list[str]:
    """Build the four reach kinds as CALL arms over an imported `entry` agent: own or delegated, via an
    IAM grant or a gateway target."""
    iam = "MATCH ({a})-[:HAS_ROLE]->(arole)-[e:CAN_ACCESS]->(res:ExternalResource)\n"
    gw = (
        "MATCH ({a})-[:HAS_ROLE]->(arole)-[e:CAN_INVOKE_GATEWAY]->(gw:Gateway)"
        "-[:HAS_TARGET]->(t:GatewayTarget)-[:CAN_CALL]->(res:ExternalResource)\n"
    )
    chain = _delegation_prefix(eff, src="entry", dst="acting")
    kinds = [
        ("own_iam_policy", iam.format(a="entry"), False, False),
        ("own_gateway_target", gw.format(a="entry"), False, True),
        ("delegated_iam_policy", chain + iam.format(a="acting"), True, False),
        ("delegated_gateway_target", chain + gw.format(a="acting"), True, True),
    ]
    arms = []
    for tag, match, delegated, via_gw in kinds:
        values = {
            "reach_via": f"'{tag}'",
            "acting_agent": "acting.name" if delegated else "entry.name",
            "resource": "res.`~id`",
            "resource_type": "res.resourcetype",
            "via_policy": "e.viapolicy",
            "actions": "e.actions",
        }
        if delegated:
            values["chain_hops"] = "length(chain)"
            values["chain_agents"] = "[n IN nodes(chain) | n.name]"
        if via_gw:
            values["gateway"] = "gw.name"
            values["gateway_target"] = "t.name"
        arms.append(match + res_where + _project(_REACH_COLUMNS, values) + "LIMIT 50")
    return arms


def agent_mediated_access(
    principal: str,
    resource: str | None = None,
    include_platform_defaults: bool = False,
    max_hops: Any = DEFAULT_HOPS,
) -> tuple[str, dict[str, Any]]:
    """Find end-to-end human -> agent -> resource paths (what an agent can reach on a user's behalf).

    There are four human entry routes (permission set or direct role, each either
    invoking an agent or assuming its execution role) and four reach kinds (own or
    delegated, via an IAM grant or a gateway target). The users are matched once
    (USER_HOLDERS). One CALL subquery finds the entry agents for each holder, and a
    second finds what each entry agent reaches. Each reach kind has LIMIT 50 per
    entry agent, and the result is capped at 800 rows (16 x 50).
    """
    eff = effective_hops(max_hops)
    params: dict[str, Any] = {"principal": principal}
    conds: list[str] = []
    if resource:
        params["resource"] = resource
        conds.append("res.`~id` CONTAINS $resource")
    if not include_platform_defaults:
        conds.append(_NOT_PLATFORM)
    res_where = f"WHERE {' AND '.join(conds)}\n" if conds else ""

    # Columns the two CALL subqueries emit are returned as they are.
    outer = {"user": "u.username", "entry_agent": "entry_name"}
    columns = ",\n       ".join(
        f"{outer[c]} AS {c}" if c in outer else c for c in _MEDIATED_COLUMNS
    )
    grouped = [c for c in _ENTRY_COLUMNS + _REACH_COLUMNS if c != "entry"]
    query = (
        USER_HOLDERS
        + correlated_union("holder", _mediated_entries(eff))
        + correlated_union("entry", _mediated_reaches(eff, res_where))
        + "UNWIND members AS u\n"
        + via_group_rows(", ".join(["u", "entry.name AS entry_name", *grouped]))
        + f"RETURN DISTINCT {columns}\n"
        + "LIMIT 800"
    )
    return query, params


# --- 2.10 agent_risks --------------------------------------------------------

_RISK_COLUMNS = [
    "agent",
    "agent_arn",
    "account",
    "execution_role",
    "risk",
    "severity",
    "severity_rank",
    "detail",
    "evidence",
]


def _risk_arm(name: str, severity: str, rank: int, match: str, detail: str, evidence: str) -> str:
    return match + _project(
        _RISK_COLUMNS,
        {
            "agent": "rt.name",
            "agent_arn": "rt.`~id`",
            "account": "rt.accountid",
            "execution_role": _role_name("role"),
            "risk": f"'{name}'",
            "severity": f"'{severity}'",
            "severity_rank": str(rank),
            "detail": detail,
            "evidence": evidence,
        },
    ).rstrip("\n")


# Every check reads an `rt` matched before it (see agent_risks), so none starts with its own
# AgentRuntime scan.
_HAS_ROLE = "MATCH (rt)-[:HAS_ROLE]->(role)"

# risk name -> (severity, rank, builder(eff) -> (match, detail, evidence)).
# The order matters: the default report of all risks lists them in this order within each rank.
AGENT_RISK_CHECKS: dict[str, tuple[str, int, Any]] = {
    "wildcard_resource": (
        "high",
        1,
        lambda eff: (
            f"{_HAS_ROLE}-[e:CAN_ACCESS]->(res:ExternalResource)\n"
            "WHERE res.resourcetype = 'AllResources'\n",
            "e.actions",
            "e.viapolicy",
        ),
    ),
    "wildcard_action": (
        "high",
        1,
        lambda eff: (
            f"{_HAS_ROLE}-[e:CAN_ACCESS]->(res:ExternalResource)\n"
            "WHERE e.actions CONTAINS '*' AND res.platformdefault <> 'true'\n"
            "  AND res.resourcetype <> 'AllResources'\n",
            "res.`~id` + ' : ' + coalesce(e.actions, '')",
            "e.viapolicy",
        ),
    ),
    "gateway_policy_not_enforced": (
        "high",
        1,
        lambda eff: (
            f"{_HAS_ROLE}-[:CAN_INVOKE_GATEWAY]->(gw:Gateway)"
            "-[enf:ENFORCED_BY]->(:PolicyEngine)\n"
            "WHERE coalesce(enf.mode, '') <> 'ENFORCE'\n",
            "coalesce(gw.name, '') + ' mode=' + coalesce(enf.mode, '')",
            "gw.`~id`",
        ),
    ),
    "externally_exposed_resource": (
        "high",
        1,
        lambda eff: (
            f"{_HAS_ROLE}-[:CAN_ACCESS]->(res:ExternalResource)"
            "<-[:HAS_EXTERNAL_ACCESS_TO]-(ep:ExternalPrincipal)\n",
            "res.`~id`",
            "ep.`~id`",
        ),
    ),
    "delegation_to_wildcard": (
        "high",
        1,
        lambda eff: (
            f"MATCH (rt)-[:DELEGATES_TO*1..{eff}]->(d:AgentRuntime)"
            "-[:HAS_ROLE]->()-[:CAN_ACCESS]->(res:ExternalResource)\n"
            "WHERE d <> rt AND res.resourcetype = 'AllResources'\n"
            "OPTIONAL MATCH (rt)-[:HAS_ROLE]->(role)\n",
            "d.name",
            "d.`~id`",
        ),
    ),
    "gateway_without_policy_engine": (
        "medium",
        2,
        lambda eff: (
            f"{_HAS_ROLE}-[:CAN_INVOKE_GATEWAY]->(gw:Gateway)\n"
            "WHERE NOT (gw)-[:ENFORCED_BY]->(:PolicyEngine)\n",
            "gw.name",
            "gw.`~id`",
        ),
    ),
    "unused_access": (
        "medium",
        2,
        lambda eff: (
            f"{_HAS_ROLE}-[:HAS_UNUSED_ACCESS]->(f:UnusedAccessFinding)\n",
            "'unused actions ' + coalesce(f.numberofunusedactions, '?')"
            " + ', unused services ' + coalesce(f.numberofunusedservices, '?')",
            "f.`~id`",
        ),
    ),
    "cross_account_delegation": (
        "medium",
        2,
        lambda eff: (
            "MATCH (rt)-[e:DELEGATES_TO]->(b:AgentRuntime)\n"
            "WHERE rt.accountid <> b.accountid\n"
            "OPTIONAL MATCH (rt)-[:HAS_ROLE]->(role)\n",
            "coalesce(b.name, '') + ' (' + coalesce(b.accountid, '') + ')'",
            "e.viapolicy",
        ),
    ),
    "wildcard_invoke_grant": (
        "medium",
        2,
        lambda eff: (
            f"{_HAS_ROLE}-[e:CAN_INVOKE|CAN_INVOKE_GATEWAY]->(x)\n"
            "WHERE e.actions CONTAINS '*'\n",
            "x.name",
            "e.viapolicy",
        ),
    ),
    "unapproved_agent": (
        "medium",
        2,
        lambda eff: (
            "OPTIONAL MATCH (rt)-[:HAS_ROLE]->(role)\n"
            "WITH rt, role\n"
            "WHERE rt.registrystatus IS NOT NULL AND rt.registrystatus <> 'APPROVED'\n"
            "  AND rt.registrystatus <> 'UNKNOWN'\n",
            "'Agent Registry status: ' + rt.registrystatus",
            "rt.`~id`",
        ),
    ),
    "policies_truncated": (
        "low",
        3,
        lambda eff: (
            f"{_HAS_ROLE}\nWHERE role.policiestruncated = 'true'\n",
            "'policy JSON clipped at 4000 chars; edges may be incomplete'",
            "role.`~id`",
        ),
    ),
    "outbound_credential": (
        "info",
        4,
        lambda eff: (
            "MATCH (rt)-[u:USES_CREDENTIAL]->(p:CredentialProvider)"
            "-[:AUTHENTICATES_TO]->(s:ExternalService)\n"
            "OPTIONAL MATCH (rt)-[:HAS_ROLE]->(role)\n",
            "coalesce(s.name, '') + ' via ' + coalesce(p.name, '')",
            "u.viapolicy",
        ),
    ),
    "allow_and_explicit_deny": (
        "info",
        4,
        lambda eff: (
            f"{_HAS_ROLE}-[e:CAN_INVOKE|CAN_INVOKE_GATEWAY]->(b)\n"
            "MATCH (role)-[dn:DENIES]->(b)\n",
            "coalesce(b.name, '') + ': ' + type(e) + ' and a Deny with a Condition (not evaluated)'",
            "dn.viapolicy",
        ),
    ),
}


def agent_risks(
    risk: str | None = None, max_hops: Any = DEFAULT_HOPS, limit: Any = DEFAULT_LIMIT
) -> tuple[str, dict[str, Any]]:
    """Report agent identity risks, worst first.

    When `risk` is None, every check in AGENT_RISK_CHECKS is UNIONed inside a CALL
    subquery and ordered by severity; otherwise only the named check runs.
    Either way the agent runtimes are matched once, before the checks.
    Raises ValueError for an unknown risk name.
    """
    eff = effective_hops(max_hops)
    params = {"limit": effective_limit(limit)}
    order = "ORDER BY severity_rank, risk, agent\nLIMIT $limit"
    anchor = "MATCH (rt:AgentRuntime)\n"

    def arm(name: str) -> str:
        severity, rank, build = AGENT_RISK_CHECKS[name]
        match, detail, evidence = build(eff)
        return _risk_arm(name, severity, rank, match, detail, evidence)

    if risk is None:
        query = (
            anchor
            + correlated_union("rt", [arm(name) for name in AGENT_RISK_CHECKS])
            + f"RETURN {', '.join(_RISK_COLUMNS)}\n"
            + order
        )
        return query, params

    key = risk.strip().lower() if isinstance(risk, str) else ""
    if key not in AGENT_RISK_CHECKS:
        raise ValueError(
            f"Unknown risk '{risk}'. Choose one of: {', '.join(AGENT_RISK_CHECKS)}."
        )
    return f"{anchor}{arm(key)}\n{order}", params
