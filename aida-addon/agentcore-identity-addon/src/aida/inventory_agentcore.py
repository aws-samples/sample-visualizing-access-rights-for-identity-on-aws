"""Amazon Bedrock AgentCore inventory: agent runtimes, their execution roles and workload identities,
gateways and their targets (with outbound auth), and the gateways' policy engines and Cedar policies."""

import json
import re
import threading
import urllib.parse

from aida import config
from aida.cedar import parse_cedar
from aida.util import _clip, _compact, _paginate, _tag_props, read_error

# Number of runtimes and gateways seen before the name-prefix filter, used to
# explain a run where nothing matched.
SEEN = {'runtimes': 0, 'gateways': 0}
_SEEN_LOCK = threading.Lock()   # the detector discovers several accounts at once


def _count_seen(kind):
    with _SEEN_LOCK:
        SEEN[kind] += 1


def _get_workload_identity(ac, wi_arn, account, ident):
    """Add a WorkloadIdentity node for wi_arn, with details from GetWorkloadIdentity when they can be read."""
    if not wi_arn or wi_arn in ident['nodes']:
        return
    name = wi_arn.split('/')[-1]
    node = {'id': wi_arn, 'name': name, 'accountid': wi_arn.split(':')[4] or account,
            'createdtime': '', 'allowedreturnurls': '[]'}
    try:
        d = ac.get_workload_identity(name=name)
        created = d.get('createdTime')
        node['createdtime'] = created.isoformat() if hasattr(created, 'isoformat') else (created or '')
        node['allowedreturnurls'] = _compact(d.get('allowedResourceOauth2ReturnUrls') or [])
    except Exception as e:  # the ARN on its own is enough for the node
        print(f"get_workload_identity {name} failed: {e}")
    ident['nodes'][wi_arn] = node


def _get_policy_with_statement(ac, policy_engine_id, policy_id):
    """Call GetPolicy and also return the Cedar statement text.

    Older SDKs parse the Cedar union member as SDK_UNKNOWN_MEMBER, so the raw response
    body is read with a before-parse hook (a kwargs handler, because before-parse passes
    response_dict rather than http_response). Returns (parsed_detail, statement).
    """
    cap = {}

    def _grab(response_dict=None, **kw):
        cap['body'] = (response_dict or {}).get('body')

    event = 'before-parse.bedrock-agentcore-control.GetPolicy'
    ac.meta.events.register(event, _grab)
    try:
        detail = ac.get_policy(policyEngineId=policy_engine_id, policyId=policy_id)
    finally:
        ac.meta.events.unregister(event, _grab)

    statement = ''
    try:
        body = cap.get('body')
        if body:
            raw = json.loads(body)
            rdef = raw.get('definition') or {}
            statement = ((rdef.get('policy') or {}).get('statement')
                         or (rdef.get('cedar') or {}).get('statement') or '')
    except Exception as e:
        print(f"raw cedar statement parse for {policy_id} failed: {e}")
    if not statement:  # newer SDKs expose it directly
        definition = detail.get('definition') or {}
        if isinstance(definition, dict):
            statement = ((definition.get('policy') or {}).get('statement')
                         or (definition.get('cedar') or {}).get('statement') or '')
    return detail, statement or ''


def _flatten_cedar(statement):
    """Neptune CSV values must fit on one line, so turn newlines into single spaces, then clip."""
    return _clip(re.sub(r'\s*[\r\n]+\s*', ' ', statement).strip())[0]


def _tags(ac, arn, account, errors):
    """Return the tags of a runtime or gateway: {} if it has none, None if they can't be read. Unreadable tags only
    count as a read error (appended to errors) when AGENTCORE_TAG_KEY filters on them, because the resource is
    then left out. Otherwise the owner, environment and data-classification properties are just left empty."""
    try:
        return ac.list_tags_for_resource(resourceArn=arn).get('tags') or {}
    except Exception as e:
        if config.TAG_KEY:
            errors.append(read_error('tags', account, arn, e))
        else:
            print(f"list_tags_for_resource {arn} failed: {e}")
        return None


def _selected(name, tags):
    """Discovery filter: the name prefix and, if set, the tag key and value. By default everything matches."""
    if config.NAME_PREFIX and not name.startswith(config.NAME_PREFIX):
        return False
    if config.TAG_KEY:
        if not tags or config.TAG_KEY not in tags:
            return False
        if config.TAG_VALUE and tags[config.TAG_KEY] != config.TAG_VALUE:
            return False
    return True


_RUNTIME_ARN_RE = re.compile(r'arn:aws[a-z-]*:bedrock-agentcore:[a-z0-9-]+:\d{12}:runtime/[A-Za-z0-9_-]+')


def _http_target_runtime_arn(target_configuration):
    """Return the ARN of the runtime behind an HTTP runtime target ({'http': {'agentcoreRuntime': {'arn': ...}}})."""
    http = (target_configuration or {}).get('http') or {}
    return (http.get('agentcoreRuntime') or {}).get('arn', '')


def _get_target(ac, gateway_id, target_id):
    """Return (parsed GetGatewayTarget response, raw targetConfiguration). The boto3 in Lambda may be older than
    the HTTP runtime target shape and would drop it while parsing, so the raw JSON body is read too. A problem
    with the raw read never causes a failure; the parsed response is used instead."""
    raw = {}
    event = 'before-parse.bedrock-agentcore-control.GetGatewayTarget'

    def grab(response_dict=None, **_kw):   # botocore passes keyword arguments only
        raw['body'] = (response_dict or {}).get('body')
    hooked = False
    try:
        ac.meta.events.register_first(event, grab)
        hooked = True
    except Exception as e:
        print(f"raw gateway target read unavailable: {e}")
    try:
        td = ac.get_gateway_target(gatewayIdentifier=gateway_id, targetId=target_id)
    finally:
        if hooked:
            try:
                ac.meta.events.unregister(event, grab)
            except ValueError:
                # The only error botocore's unregister raises (a unique-id mismatch, and no unique id is used here). A
                # leftover hook only records the next raw body, so a cleanup error mustn't override the result of the read.
                pass
    try:
        body = raw.get('body')
        parsed = json.loads(body.decode() if isinstance(body, bytes) else body)
        cfg = parsed.get('targetConfiguration') or {}
        # grantType (3-legged OAuth) is also newer than some Lambda SDKs, so the raw outbound auth is preferred here too.
        if parsed.get('credentialProviderConfigurations'):
            td = dict(td, credentialProviderConfigurations=parsed['credentialProviderConfigurations'])
    except Exception:  # fall back to what the parsed response holds
        cfg = td.get('targetConfiguration') or {}
    return td, cfg


def _target_credentials(configs):
    """Return a gateway target's outbound auth as [{'type', 'provider', 'grant'}], from credentialProviderConfigurations.

    OAUTH and API_KEY name a credential provider ARN. GATEWAY_IAM_ROLE has none (provider '').
    grant is the OAuth grantType (AUTHORIZATION_CODE, CLIENT_CREDENTIALS, ..., or '' when the API leaves
    it out), or API_KEY."""
    out = []
    for cp in configs or []:
        if not isinstance(cp, dict):
            continue
        prov = cp.get('credentialProvider') or {}
        oauth = prov.get('oauthCredentialProvider') or {}
        key = prov.get('apiKeyCredentialProvider') or {}
        if oauth.get('providerArn'):
            out.append({'type': cp.get('credentialProviderType') or 'OAUTH', 'provider': oauth['providerArn'],
                        'grant': oauth.get('grantType') or ''})
        elif key.get('providerArn'):
            out.append({'type': cp.get('credentialProviderType') or 'API_KEY', 'provider': key['providerArn'],
                        'grant': 'API_KEY'})
        elif cp.get('credentialProviderType'):
            out.append({'type': cp['credentialProviderType'], 'provider': '', 'grant': ''})
    return out


def _runtime_arn_from_endpoint(endpoint):
    """Return the runtime ARN embedded (URL-encoded) in a runtime invocation URL, or '' if there isn't one."""
    if not endpoint:
        return ''
    m = _RUNTIME_ARN_RE.search(urllib.parse.unquote(urllib.parse.unquote(str(endpoint))))
    return m.group(0) if m else ''


def _new_identities():
    return {'nodes': {}, 'edges': []}  # WorkloadIdentity nodes + HAS_IDENTITY edges


def discover_runtimes(ac, account, ident=None):
    """Collect one account's agent runtimes, their execution roles and their workload identities.

    Returns (runtimes, roles, ident, errors). ident is {'nodes': WorkloadIdentity nodes, 'edges': HAS_IDENTITY
    edges}. errors lists read failures (aida.util.read_error), here the tags the tag filter couldn't read.
    """
    ident = ident if ident is not None else _new_identities()
    runtimes, roles, errors = {}, {}, []
    for rt in _paginate(ac.list_agent_runtimes, 'agentRuntimes'):
        name = rt.get('agentRuntimeName', '')
        _count_seen('runtimes')
        if config.NAME_PREFIX and not name.startswith(config.NAME_PREFIX):
            continue
        d = ac.get_agent_runtime(agentRuntimeId=rt['agentRuntimeId'])
        arn = d['agentRuntimeArn']
        tags = _tags(ac, arn, account, errors)
        if not _selected(name, tags):
            continue
        role_arn = d.get('roleArn', '')
        wi_arn = d.get('workloadIdentityDetails', {}).get('workloadIdentityArn', '')
        runtimes[arn] = {
            'id': arn, 'name': name, 'runtimeid': d['agentRuntimeId'],
            'executionrolearn': role_arn,
            'workloadidentityarn': wi_arn,
            'accountid': account,
            # Environment variables the CLI injected (gateway ARNs, MCP servers). Not exported as a column.
            '_env': {str(k): str(v) for k, v in (d.get('environmentVariables') or {}).items()},
            **_tag_props(tags),
        }
        if wi_arn:
            _get_workload_identity(ac, wi_arn, account, ident)
            ident['edges'].append({'from': arn, 'to': wi_arn})
        if role_arn and role_arn not in roles:
            roles[role_arn] = {
                'id': role_arn, 'name': role_arn.split('/')[-1],
                'accountid': role_arn.split(':')[4] or account,
            }
    return runtimes, roles, ident, errors


def _gateway_targets(ac, gateway_id, gw_arn):
    """Return the GatewayTarget rows for one gateway, each with its outbound auth (_credentials)."""
    targets = []
    for tgt in _paginate(ac.list_gateway_targets, 'items', gatewayIdentifier=gateway_id):
        td, raw_cfg = _get_target(ac, gateway_id, tgt['targetId'])
        mcp_cfg = (td.get('targetConfiguration') or {}).get('mcp') or {}
        lambda_arn = (mcp_cfg.get('lambda') or {}).get('lambdaArn', '')
        # A runtime exposed as a gateway target is an MCP server target whose endpoint is the
        # runtime's invocation URL, which contains the URL-encoded runtime ARN.
        endpoint = (mcp_cfg.get('mcpServer') or {}).get('endpoint', '')
        runtime_arn = _runtime_arn_from_endpoint(endpoint) or _http_target_runtime_arn(raw_cfg)
        openapi = 'openApiSchema' in mcp_cfg or 'openApiSchema' in (raw_cfg.get('mcp') or {})
        creds = _target_credentials(td.get('credentialProviderConfigurations'))
        targets.append({
            'id': f"{gw_arn}/target/{tgt['targetId']}", 'name': tgt.get('name', ''),
            'targettype': ('lambda' if lambda_arn else 'runtime' if runtime_arn
                           else 'mcp' if endpoint else 'openapi' if openapi else 'other'),
            'resourcearn': lambda_arn, 'gatewayarn': gw_arn, 'runtimearn': runtime_arn,
            'outboundauth': ','.join(dict.fromkeys(c_['type'] for c_ in creds)),
            '_credentials': creds,   # -> GatewayTarget -USES_CREDENTIAL-> CredentialProvider
        })
    return targets


def discover_gateways(ac, region, account, ident=None):
    """Collect one account's gateways, their targets (with outbound auth), their workload identities and the
    policy engine that enforces each gateway (the gateway policy).

    Returns (gateways, targets, enforced_by, ident, errors). errors lists read failures
    (aida.util.read_error): gateways whose details (policy engine, JWT authorizer, workload identity)
    couldn't be read, and tags the tag filter couldn't read.
    """
    ident = ident if ident is not None else _new_identities()
    gateways, targets, enforced_by, errors = {}, [], [], []
    for gw in _paginate(ac.list_gateways, 'items'):
        name = gw.get('name', '')
        _count_seen('gateways')
        if config.NAME_PREFIX and not name.startswith(config.NAME_PREFIX):
            continue
        gw_arn = f"arn:aws:bedrock-agentcore:{region}:{account}:gateway/{gw['gatewayId']}"
        tags = _tags(ac, gw_arn, account, errors)
        if not _selected(name, tags):
            continue
        gateways[gw_arn] = {
            'id': gw_arn, 'name': name, 'gatewayid': gw['gatewayId'],
            'authorizertype': gw.get('authorizerType', ''),
            'allowedclients': '', 'discoveryurl': '',   # CUSTOM_JWT only
            **_tag_props(tags),
        }
        try:
            gd = ac.get_gateway(gatewayIdentifier=gw['gatewayId'])
        except Exception as e:  # keep the gateway without its policy engine and JWT authorizer (a partial read)
            errors.append(read_error('gateways', account, gw_arn, e))
            gd = {}
        if gateways[gw_arn]['authorizertype'] == 'CUSTOM_JWT':
            jwt = (gd.get('authorizerConfiguration') or {}).get('customJWTAuthorizer') or {}
            gateways[gw_arn]['allowedclients'] = ','.join(jwt.get('allowedClients') or [])
            gateways[gw_arn]['discoveryurl'] = jwt.get('discoveryUrl', '')
        gw_wi = (gd.get('workloadIdentityDetails') or {}).get('workloadIdentityArn', '')
        if gw_wi:
            _get_workload_identity(ac, gw_wi, account, ident)
            ident['edges'].append({'from': gw_arn, 'to': gw_wi})
        # Policy engine attached to this gateway (Cedar authorization layer).
        pec = gd.get('policyEngineConfiguration') or {}
        if pec.get('arn'):
            enforced_by.append({'from': gw_arn, 'to': pec['arn'],
                                'mode': pec.get('mode', '')})
        targets.extend(_gateway_targets(ac, gw['gatewayId'], gw_arn))
    return gateways, targets, enforced_by, ident, errors


def discover_policy_engines(ac, enforced_by, account):
    """Collect the policy engines that enforce our gateways, and their Cedar policies. Engines that no tracked
    gateway uses aren't read, since their policies don't affect these gateways.

    Returns (engines, policies, errors). errors lists failures (aida.util.read_error) to read the engine list,
    an engine's policy list or a policy's text. In the last case the policy node is kept, without its text or
    edges."""
    engines, policies, errors = {}, {}, []
    wanted_engines = {e['to'] for e in enforced_by}
    if not wanted_engines:
        return engines, policies, errors
    try:
        listed = _paginate(ac.list_policy_engines, 'policyEngines')
    except Exception as e:
        errors.append(read_error('cedar', account, 'ListPolicyEngines', e))
        return engines, policies, errors
    for pe in listed:
        pe_arn = pe.get('policyEngineArn', '')
        if pe_arn not in wanted_engines:
            continue
        pe_id = pe.get('policyEngineId', '')
        engines[pe_arn] = {'id': pe_arn, 'name': pe.get('name', ''), 'engineid': pe_id}
        try:
            engine_policies = _paginate(ac.list_policies, 'policies', policyEngineId=pe_id)
        except Exception as e:
            errors.append(read_error('cedar', account, pe_arn, e))
            continue
        for pol in engine_policies:
            pol_id = pol.get('policyId', '')
            try:
                detail, statement = _get_policy_with_statement(ac, pe_id, pol_id)
            except Exception as e:
                errors.append(read_error('cedar', account, f"{pe_arn}/policy/{pol_id}", e))
                detail, statement = {}, ''
            pol_arn = detail.get('policyArn') or f"{pe_arn}/policy/{pol_id}"
            policies[pol_arn] = {
                'id': pol_arn, 'name': detail.get('name', pol.get('name', '')),
                'enginearn': pe_arn, 'statement': _flatten_cedar(statement),
                # Parsed from the raw text, with comments and newlines intact. Not exported.
                '_parsed': parse_cedar(statement),
            }
    return engines, policies, errors


def discover(ac, region, account):
    """Collect all of one account's AgentCore resources in one call. (AidaStateMachine collects them in separate steps.)

    Returns (runtimes, roles, gateways, targets, cedar, identities, errors), where errors holds the read
    failures from every part (aida.util.read_error)."""
    runtimes, roles, ident, errors = discover_runtimes(ac, account)
    gateways, targets, enforced_by, ident, gw_errors = discover_gateways(ac, region, account, ident)
    engines, policies, pe_errors = discover_policy_engines(ac, enforced_by, account)
    cedar = {'engines': engines, 'policies': policies, 'enforced_by': enforced_by}
    return runtimes, roles, gateways, targets, cedar, ident, errors + gw_errors + pe_errors
