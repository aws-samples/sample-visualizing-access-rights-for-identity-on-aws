"""Build the access graph from the inventory: edges from role policies, resource nodes, gateway wiring and
CALLS_MCP from runtime environments, Cedar edges, and which account each node is in."""

import re
import urllib.parse

from aida.cedar import derive_cedar_edges
from aida.inventory_buckets import _CDK_ASSETS_BUCKET, _s3_data_actions, bucket_policy_grants
from aida.inventory_iam import _statements_from_policies
from aida.util import _add_edge, _finalize_edges, _glob_match

INVOKE_RUNTIME_ACTIONS = {'bedrock-agentcore:invokeagentruntime'}
INVOKE_GATEWAY_ACTIONS = {'bedrock-agentcore:invokegateway'}
CREDENTIAL_ACTIONS = {'bedrock-agentcore:getresourceoauth2token', 'bedrock-agentcore:getresourceapikey'}
WILDCARD_ACTIONS = {'*', 'bedrock-agentcore:*'}
# Observability-only statements are just noise when you want to know what an agent
# can reach, so they're left out of CAN_ACCESS.
OBS_ACTION_PREFIXES = ('logs:', 'xray:', 'cloudwatch:')


def _resource_matches(statement_resource, target_arn):
    r = statement_resource[:-2] if statement_resource.endswith('/*') else statement_resource
    if r == target_arn:
        return True
    if statement_resource.endswith('*'):
        return target_arn.startswith(statement_resource[:-1])
    return False


def _resource_name(arn):
    if arn == '*':
        return '* (all resources)'
    tail = arn.split(':')[-1]
    leaf = tail.split('/')[-1]
    if leaf in ('', '*') and arn.count(':') >= 5:  # "file-system/*" reads better than "*"
        service, resource = arn.split(':')[2], arn.split(':', 5)[5]
        return f"{service}:{resource}"
    return leaf or arn


# Resource types that CDK or AgentCore add to every agent role as boilerplate. The
# visualization can hide them with platformdefault == "true".
PLATFORM_DEFAULT_TYPES = {'BedrockModel', 'BedrockInferenceProfile', 'AgentCoreConfigBundle',
                          'AgentCoreIdentityDirectory', 'AgentCoreTokenVault', 'CdkAssets'}


def _normalize_resource(arn):
    """Fold object ARNs into their bucket, so arn:aws:s3:::b/* and arn:aws:s3:::b become one node."""
    if arn.startswith('arn:') and arn.split(':')[2] == 's3' and '/' in arn.split(':', 5)[5]:
        return arn.split('/', 1)[0]
    return arn


def _resource_type(arn):
    if arn == '*':
        return 'AllResources'
    if ':foundation-model/' in arn:
        return 'BedrockModel'
    if ':inference-profile/' in arn:
        return 'BedrockInferenceProfile'
    if ':configuration-bundle/' in arn:
        return 'AgentCoreConfigBundle'
    if ':workload-identity-directory/' in arn:
        return 'AgentCoreIdentityDirectory'
    if arn.endswith(':token-vault/default'):
        return 'AgentCoreTokenVault'
    if _CDK_ASSETS_BUCKET.match(arn):
        return 'CdkAssets'
    parts = arn.split(':')
    service = parts[2] if arn.startswith('arn:') and len(parts) > 2 else ''
    if ':function:' in arn or service == 'lambda':
        return 'Lambda'
    if service == 's3':
        return 'S3'
    if service == 'dynamodb':
        return 'DynamoDB'
    if service == 'secretsmanager':
        return 'SecretsManager'
    return 'Other'


def _resource_node(arn):
    rtype = _resource_type(arn)
    return {'id': arn, 'name': _resource_name(arn), 'resourcetype': rtype,
            'platformdefault': 'true' if rtype in PLATFORM_DEFAULT_TYPES else 'false',
            'patterns': '', 'dataclassification': '', 'owneraccount': '', 'dataset': ''}


# Platform-default grants (Bedrock models, inference profiles and config bundles, the AgentCore
# workload-identity directory, and the CDK assets bucket) are the same boilerplate that CDK and
# AgentCore add to every agent role. They're merged into a single shared node rather than one node
# per ARN pattern. Other resources (Lambda, '*', S3, ...) keep their own nodes, so questions like
# "who can reach this Lambda?" still work.
PLATFORM_DEFAULTS_ID = 'platform-defaults:bedrock-agentcore'


def _platform_defaults_node():
    return {'id': PLATFORM_DEFAULTS_ID, 'name': 'AgentCore platform defaults',
            'resourcetype': 'PlatformDefaults', 'platformdefault': 'true', 'patterns': '',
            'dataclassification': '', 'owneraccount': '', 'dataset': ''}


def _bucket_denied(deny_s3, bucket_arn, data_actions):
    """Return True if the Deny statements without a Condition (matched as text) cover every data action on this bucket."""
    remaining = set(data_actions)
    for acts, resources in deny_s3:
        if any(_glob_match(r, bucket_arn) or _glob_match(r, bucket_arn + '/x') for r in resources):
            remaining = {a for a in remaining if not any(_glob_match(p, a, ci=True) for p in acts)}
    return not remaining


JWT_INVOKE_ACTION = 'bedrock-agentcore:InvokeGateway (JWT)'


def _jwt_callers(uses_cred, providers, gateways, runtime_arns):
    """Return [(runtime, gateway, client id)] for CUSTOM_JWT gateways where the runtime can fetch a token
    (USES_CREDENTIAL) from a provider whose client id is in the gateway's allowedclients. These gateways
    check the token rather than IAM, so there's no InvokeGateway grant to derive the edge from."""
    out = []
    for rt, pv in uses_cred:
        client = (providers.get(pv) or {}).get('clientid', '')
        if rt not in runtime_arns or not client:
            continue
        for g, gw in gateways.items():
            if gw.get('authorizertype') == 'CUSTOM_JWT' and client in (gw.get('allowedclients') or '').split(','):
                out.append((rt, g, client))
    return out


def derive_edges(runtimes, roles, gateways, targets, lambdas=None, providers=None, buckets=None, cedar=None):
    """Build every edge, and the set of ExternalResource nodes, from the role policies.

    Each role's policy documents come from enrich_roles (role['_policies']), which reads them in the
    role's own account. A role without them adds no policy edges. Edges derived from a policy carry
    viapolicy (the policy name, plus the Sid if there is one) and actions.

    buckets ({ARN: node} from collect_buckets) adds the S3 data plane: bucket nodes, GRANTS_ACCESS_TO
    edges from bucket policies, and CAN_ACCESS edges (expanded='true') for wildcard s3 grants. A bucket
    in another account is only expanded for a role if its bucket policy grants that role or the role's
    account, because IAM needs both sides to allow it. cedar adds the PERMITS, FORBIDS, APPLIES_TO and
    CAN_CALL_TOOL edges (derive_cedar_edges).

    An explicit Deny without a Condition wins over the Allow. The denied (role, runtime or gateway) pair
    keeps its DENIES edge but gets no CAN_INVOKE or CAN_INVOKE_GATEWAY edge, so no DELEGATES_TO, runtime
    CAN_INVOKE_GATEWAY or CAN_CALL_TOOL edge comes from it either (not even from a Cedar permit that names
    the role). A bucket the Deny covers gets no expanded CAN_ACCESS edge. A Deny with a Condition removes
    nothing. Runtimes that share an execution role each get the role's edges, and the role invoking a
    runtime counts as a delegation unless that is the only runtime the role runs.
    """
    lambdas = lambdas or {}
    providers = providers or {}
    buckets = buckets or {}
    uses_cred = {}
    runtime_arns, gateway_arns = set(runtimes), set(gateways)
    # A CUSTOM_JWT gateway checks the caller's token, not IAM, so an InvokeGateway grant or deny doesn't apply to it.
    iam_gateways = {g for g, gw in gateways.items() if gw.get('authorizertype') != 'CUSTOM_JWT'}
    resource_patterns = {}  # normalised node id -> original ARN patterns folded into it
    platform_patterns = set()  # ARN patterns folded into the single platform-defaults node
    has_role, invoke, can_access, denies = [], {}, {}, {}
    blocked = set()   # (role, runtime or gateway) pairs covered by a Deny without a Condition
    resources = {}
    for arn, b in buckets.items():  # every inventoried bucket is a node, reachable or not
        resources[arn] = {k: v for k, v in b.items() if not k.startswith('_')}
    bucket_grants = bucket_policy_grants(buckets, roles) if buckets else []
    granted = {(g['from'], g['to']) for g in bucket_grants}
    expanded = {}
    # The runtimes each role runs (several runtimes may share one execution role).
    own_runtimes = {}
    for rt in runtimes.values():
        if rt['executionrolearn']:
            own_runtimes.setdefault(rt['executionrolearn'], []).append(rt['id'])

    def self_only(role, t):   # a role invoking t isn't a delegation if t is the only runtime it runs
        return own_runtimes.get(role) == [t]

    # Backing resources from gateway targets (the Lambda a target calls).
    # The Lambda is an ExternalResource (resourcetype Lambda) so existing queries still work.
    # If the collector could describe it, it also gets a HAS_ROLE edge below.
    for t in targets:
        if t['resourcearn']:
            resources.setdefault(t['resourcearn'], _resource_node(t['resourcearn']))

    # AgentRuntime -HAS_ROLE-> RoleName
    for rt in runtimes.values():
        if rt['executionrolearn']:
            has_role.append({'from': rt['id'], 'to': rt['executionrolearn'], 'label': 'HAS_ROLE'})

    # Edges from each role, derived from its policy statements.
    for role_arn, role in roles.items():
        stmts = _statements_from_policies(role.get('_policies') or [])
        deny_s3 = [(s_['actions'], s_['resources']) for s_ in stmts
                   if s_['effect'] == 'Deny' and not s_['conditional']]
        for stmt in stmts:
            actions = stmt['actions']
            inv_rt = bool(actions & (INVOKE_RUNTIME_ACTIONS | WILDCARD_ACTIONS))
            inv_gw = bool(actions & (INVOKE_GATEWAY_ACTIONS | WILDCARD_ACTIONS))
            get_cred = bool(actions & (CREDENTIAL_ACTIONS | WILDCARD_ACTIONS))
            obs_only = actions and all(
                any(a.startswith(p) for p in OBS_ACTION_PREFIXES) for a in actions)
            pol, sid = stmt['policy'], stmt['sid']
            rt_actions = [a for a in stmt['orig_actions'] if a.lower() in INVOKE_RUNTIME_ACTIONS | WILDCARD_ACTIONS]
            gw_actions = [a for a in stmt['orig_actions'] if a.lower() in INVOKE_GATEWAY_ACTIONS | WILDCARD_ACTIONS]

            # An explicit Deny on InvokeAgentRuntime becomes a DENIES edge (a blocked delegation).
            if stmt['effect'] == 'Deny':
                if inv_rt:
                    for res in stmt['resources']:
                        for t in runtime_arns:
                            if not self_only(role_arn, t) and _resource_matches(res, t):
                                _add_edge(denies, (role_arn, t),
                                          {'from': role_arn, 'to': t, 'label': 'DENIES'},
                                          pol, sid, rt_actions)
                                if not stmt['conditional']:
                                    blocked.add((role_arn, t))
                if inv_gw:   # a Deny on InvokeGateway becomes a DENIES edge to the gateway
                    for res in stmt['resources']:
                        for g in iam_gateways:
                            if _resource_matches(res, g):
                                _add_edge(denies, (role_arn, g),
                                          {'from': role_arn, 'to': g, 'label': 'DENIES'},
                                          pol, sid, gw_actions)
                                if not stmt['conditional']:
                                    blocked.add((role_arn, g))
                continue

            for res in stmt['resources']:
                if inv_rt:
                    for t in runtime_arns:
                        if not self_only(role_arn, t) and _resource_matches(res, t):
                            _add_edge(invoke, (role_arn, t),
                                      {'from': role_arn, 'to': t, 'label': 'CAN_INVOKE'},
                                      pol, sid, rt_actions)
                if get_cred:
                    cred_actions = [a for a in stmt['orig_actions'] if a.lower() in CREDENTIAL_ACTIONS | WILDCARD_ACTIONS]
                    for pv in providers:
                        if _resource_matches(res, pv):
                            for rt_id in own_runtimes.get(role_arn, []):
                                _add_edge(uses_cred, (rt_id, pv), {'from': rt_id, 'to': pv, 'label': 'USES_CREDENTIAL'},
                                          pol, sid, cred_actions)
                if inv_gw:
                    for g in iam_gateways:
                        if _resource_matches(res, g):
                            _add_edge(invoke, (role_arn, g),
                                      {'from': role_arn, 'to': g, 'label': 'CAN_INVOKE_GATEWAY'},
                                      pol, sid, gw_actions)

                # CAN_ACCESS: specific resources this role can reach, apart from
                # the agentcore invoke targets (handled above) and
                # observability-only grants.
                if obs_only:
                    continue
                if res in runtime_arns or res in gateway_arns or res in providers:
                    continue  # drawn as INVOKE / USES_CREDENTIAL edges instead
                if res.startswith('arn:aws:bedrock-agentcore:') and (':runtime/' in res or ':gateway/' in res):
                    continue
                node_id = _normalize_resource(res)
                target = node_id
                if _resource_type(node_id) in PLATFORM_DEFAULT_TYPES:
                    target = PLATFORM_DEFAULTS_ID
                    resources.setdefault(target, _platform_defaults_node())
                    platform_patterns.add(res)
                else:
                    resources.setdefault(node_id, _resource_node(node_id))
                    resource_patterns.setdefault(node_id, set()).add(res)
                _add_edge(can_access, (role_arn, target),
                          {'from': role_arn, 'to': target, 'label': 'CAN_ACCESS', 'expanded': 'false'},
                          pol, sid, stmt['orig_actions'])

                # A wildcard s3 grant (s3:* or s3:Get* on * or arn:aws:s3:::*) reaches every bucket we know
                # about, so add an edge per bucket alongside the wildcard edge above.
                wildcard = node_id == '*' or '*' in node_id or '?' in node_id
                data_actions = _s3_data_actions(stmt['actions']) if wildcard and buckets else set()
                if data_actions and (node_id == '*' or node_id.startswith('arn:aws:s3:::')):
                    for b_arn, b in buckets.items():
                        if not _glob_match(node_id, b_arn) or _bucket_denied(deny_s3, b_arn, data_actions):
                            continue
                        role_acct = role_arn.split(':')[4]
                        if (b['owneraccount'] != role_acct and (b_arn, role_arn) not in granted
                                and (b_arn, role_acct) not in granted):
                            continue  # a bucket in another account: its policy must also grant this role or account
                        _add_edge(expanded, (role_arn, b_arn),
                                  {'from': role_arn, 'to': b_arn, 'label': 'CAN_ACCESS', 'expanded': 'true'},
                                  pol, sid, stmt['orig_actions'])

    # An explicit Deny without a Condition wins over any Allow, so only the DENIES edge is kept. The edges built
    # from invoke grants below (DELEGATES_TO, runtime CAN_INVOKE_GATEWAY, the invokers a Cedar open permit covers)
    # follow from that.
    for key in blocked:
        invoke.pop(key, None)

    # The gateway's own outbound auth: GatewayTarget -USES_CREDENTIAL{grant}-> CredentialProvider.
    for t in targets:
        for cred in t.get('_credentials') or []:
            if cred['provider'] in providers:
                _add_edge(uses_cred, (t['id'], cred['provider']),
                          {'from': t['id'], 'to': cred['provider'], 'label': 'USES_CREDENTIAL', 'grant': cred['grant']},
                          f"outbound auth {cred['type']}", '', [])

    for key, e in expanded.items():
        if key in can_access:  # there's already a direct grant: keep that edge and add this as extra evidence
            base = can_access[key]
            base['viapolicy'] += [v for v in e['viapolicy'] if v not in base['viapolicy']]
            base['actions'] += [a for a in e['actions'] if a not in base['actions']]
        else:
            can_access[key] = e

    if PLATFORM_DEFAULTS_ID in resources:
        resources[PLATFORM_DEFAULTS_ID]['patterns'] = ' | '.join(sorted(platform_patterns))
    for node_id, pats in resource_patterns.items():
        if node_id in resources and pats != {node_id}:
            resources[node_id]['patterns'] = ' | '.join(sorted(pats))

    # A JWT caller also gets the role-level edge (role -CAN_INVOKE_GATEWAY-> gateway), as an IAM grant would, so
    # queries that follow agent roles find it. The runtime-level edge is added when the edges are collapsed below.
    runtime_role = {rt['id']: rt['executionrolearn'] for rt in runtimes.values() if rt.get('executionrolearn')}
    for rt, g, client in _jwt_callers(uses_cred, providers or {}, gateways, runtime_arns):
        if rt in runtime_role:
            _add_edge(invoke, (runtime_role[rt], g), {'from': runtime_role[rt], 'to': g, 'label': 'CAN_INVOKE_GATEWAY'},
                      f"jwt:{client}", None, [JWT_INVOKE_ACTION])

    invoke_edges = _finalize_edges(invoke)

    # DELEGATES_TO: a direct agent -> agent edge that makes the graph easier to read. It comes
    # from the same grants (runtime -HAS_ROLE-> role -CAN_INVOKE-> runtime, collapsed to one hop)
    # and copies viapolicy/actions from the underlying CAN_INVOKE edge.
    delegates = [
        {'from': rt_id, 'to': e['to'], 'label': 'DELEGATES_TO',
         'viapolicy': e['viapolicy'], 'actions': e['actions']}
        for e in invoke_edges if e['label'] == 'CAN_INVOKE'
        for rt_id in own_runtimes.get(e['from'], []) if rt_id != e['to']
    ]

    links = derive_runtime_links(runtimes, gateways)
    # The same collapse for gateways: runtime -HAS_ROLE-> role -CAN_INVOKE_GATEWAY-> gateway becomes a single
    # runtime -CAN_INVOKE_GATEWAY-> gateway edge (permitted). wired is set when the gateway address is in the
    # runtime's environment. JWT callers (below) merge into the same edge, so there's one edge per agent and gateway.
    wired = {(e['from'], e['to']) for e in links['uses_gateway']}
    gw_store = {}

    def to_gateway(rt, g, vias, acts):
        e = gw_store.setdefault((rt, g), {'from': rt, 'to': g, 'label': 'CAN_INVOKE_GATEWAY', 'viapolicy': [],
                                          'actions': [], 'wired': 'true' if (rt, g) in wired else 'false'})
        e['viapolicy'] += [v for v in vias if v not in e['viapolicy']]
        e['actions'] += [a for a in acts if a not in e['actions']]

    for (role, g), e in invoke.items():
        if e['label'] == 'CAN_INVOKE_GATEWAY':
            for rt_id in own_runtimes.get(role, []):
                to_gateway(rt_id, g, e['viapolicy'], e['actions'])
    for rt, g, client in _jwt_callers(uses_cred, providers, gateways, runtime_arns):
        to_gateway(rt, g, [f"jwt:{client}"], [JWT_INVOKE_ACTION])
    gateway_invoke = _finalize_edges(gw_store)

    invokers = {}
    for e in invoke_edges:
        if e['label'] == 'CAN_INVOKE_GATEWAY':
            invokers.setdefault(e['to'], []).append(e['from'])
    cedar_edges = derive_cedar_edges(cedar, roles, targets, invokers) if cedar else {
        'permits': [], 'forbids': [], 'applies_to': [], 'can_call_tool': []}
    # A permit naming the role doesn't get it past an IAM Deny without a Condition on the gateway either.
    gateway_of = {t['id']: t['gatewayarn'] for t in targets}
    cedar_edges['can_call_tool'] = [e for e in cedar_edges['can_call_tool']
                                    if (e['from'], gateway_of.get(e['to'])) not in blocked]
    return {
        'buckets': {arn: resources[arn] for arn in buckets},
        'grants_access_to': bucket_grants,
        'calls_mcp': links['calls_mcp'],
        'mcp_services': links['mcp_services'],
        'can_call_runtime': [{'from': t['id'], 'to': t['runtimearn']} for t in targets
                             if t.get('runtimearn') in runtime_arns],
        **cedar_edges,
        'has_role': has_role,
        'lambda_has_role': [{'from': l['id'], 'to': l['rolearn']} for l in lambdas.values() if l['rolearn']],
        'invoke': invoke_edges,
        'uses_credential': _finalize_edges(uses_cred),
        'delegates': delegates,
        'gateway_invoke': gateway_invoke,
        'denies': _finalize_edges(denies),
        'can_access': _finalize_edges(can_access),
        'resources': resources,
    }


# ---- Environment-derived wiring: gateway 'wired' flag and CALLS_MCP -----------------
# The AgentCore CLI injects AGENTCORE_GATEWAY_<NAME>_ARN (and _URL) into every runtime in a
# project, so 'wired' (a property of CAN_INVOKE_GATEWAY) doesn't mean the agent actually calls the
# gateway. It's over-inclusive by design; the edge itself only means "permitted". AGENT_MCP_SERVERS
# is a comma-separated list of MCP server URLs that an agent calls directly.

def _is_gateway_address(value, gateways):
    return isinstance(value, str) and value.startswith(('https://', 'arn:')) and bool(_match_gateway(value, gateways))


def _match_gateway(value, gateways):
    if value in gateways:
        return value
    for arn, gw in gateways.items():
        gid = gw.get('gatewayid') or arn.rsplit('/', 1)[-1]
        if len(gid) >= 8 and gid in value:
            return arn
    return ''


def _mcp_endpoint(url):
    """Return (host, cleaned url) for an MCP server URL with credentials and query removed, or ('', '') if it can't be used."""
    text = str(url).strip()
    if not text:
        return '', ''
    if '://' not in text:
        text = 'https://' + text
    try:
        parsed = urllib.parse.urlparse(text)
        host = (parsed.hostname or '').lower()
        port = parsed.port
    except ValueError:
        return '', ''
    if not re.fullmatch(r'[a-z0-9]([a-z0-9._-]*[a-z0-9])?', host):
        return '', ''
    netloc = host + (f":{port}" if port else '')
    return host, f"{parsed.scheme}://{netloc}{parsed.path}"


def mcp_service_id(host):
    return f"external-service:mcp:{host}"


def derive_runtime_links(runtimes, gateways):
    """Return {'uses_gateway': [...], 'calls_mcp': [...], 'mcp_services': {id: node}} from runtime environment variables."""
    uses_gateway, calls_mcp, services = {}, {}, {}
    for rt in runtimes.values():
        env = rt.get('_env') or {}
        for key in sorted(env):
            # the CLI's AGENTCORE_GATEWAY_* variables, plus any other variable (GATEWAY_URL, DATA_GATEWAY_URL, ...)
            # whose value is a known gateway's URL or ARN, since that's how gateways get wired across projects
            if key.upper().startswith('AGENTCORE_GATEWAY_') or _is_gateway_address(env[key], gateways):
                gw = _match_gateway(env[key], gateways)
                if gw:
                    uses_gateway.setdefault((rt['id'], gw), {'from': rt['id'], 'to': gw, 'envvar': key})
        for url in env.get('AGENT_MCP_SERVERS', '').split(','):
            host, clean = _mcp_endpoint(url)
            if not host:
                continue
            sid = mcp_service_id(host)
            services.setdefault(sid, {'id': sid, 'name': host, 'kind': 'mcp'})
            calls_mcp.setdefault((rt['id'], sid), {'from': rt['id'], 'to': sid, 'url': clean})
    return {'uses_gateway': list(uses_gateway.values()), 'calls_mcp': list(calls_mcp.values()),
            'mcp_services': services}


# ---- Account placement ----------------------------------------------------------------
# Uses ARIA's own format: (:AccountName {~id = account id}) nodes and CREATED_IN edges (ARIA uses
# CREATED_IN for role -> account). This links agents to ARIA's account nodes, and through them to the
# users and groups assigned to those accounts. ARIA already places agent execution roles itself, and its
# CREATED_IN edges have random ids, so adding ours would create a second, parallel edge. Every other node,
# including a Lambda's role, is placed here.

def derive_placement(runtimes, roles, gateways, lambdas, providers, edges):
    """Return ({account id: ''}, [CREATED_IN edges]).

    Only bare reference nodes are written. ARIA names its own accounts, and a name from us would give the
    same node a second value (account aliases are used in agent display names, not here). Accounts named
    in a bucket policy become nodes too (GRANTS_ACCESS_TO -> AccountName).
    """
    exec_roles = {rt['executionrolearn'] for rt in runtimes.values()}
    placed = {n['id']: n['accountid'] for n in
              list(runtimes.values()) + [r for r in roles.values() if r['id'] not in exec_roles]}
    placed.update({g['id']: g['id'].split(':')[4] for g in gateways.values()})
    placed.update({l['id']: l['accountid'] for l in lambdas.values()})
    placed.update({p['id']: p['accountid'] for p in providers.values()})
    placed.update({b_arn: b['owneraccount'] for b_arn, b in edges['buckets'].items()})
    granted_accounts = {g['to'] for g in edges['grants_access_to'] if re.fullmatch(r'\d{12}', g['to'])}
    accounts = {acct: '' for acct in set(placed.values()) | granted_accounts}
    created_in = [{'from': nid, 'to': acct} for nid, acct in placed.items()]
    return accounts, created_in
