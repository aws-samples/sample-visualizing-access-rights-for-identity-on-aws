"""Write the Neptune Analytics bulk-load CSVs that AriaExportGraphStateMachine imports, and decide whether
it's safe to start the ARIA export. The DynamoDB inventory code is in aida.inventory_store."""

import csv
import hashlib
import io

from aida import clients


# ---- Neptune bulk-load CSVs ----------------------------------------------------

def _edge_id(label, src, dst):
    # a stable row id for the bulk load, not a security hash (the flag doesn't change the digest)
    return hashlib.md5(f"{label}|{src}|{dst}".encode(), usedforsecurity=False).hexdigest()


def _csv(headers, rows):
    buf = io.StringIO()
    w = csv.writer(buf)  # nosemgrep: use-defusedcsv  # Neptune bulk-loads these files; no spreadsheet opens them
    w.writerow(headers)
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def _put(bucket, prefix, key, body):
    full = f"{prefix}{key}"
    clients.s3.put_object(Bucket=bucket, Key=full, Body=body)
    print(f"wrote s3://{bucket}/{full} ({len(body)} bytes)")


# Two views of the same graph. identity: who can do what (grants, delegation, data reach).
# infra: how things are wired and registered (placement, targets, gateways, MCP, registry).
# Each edge row gets the plane for its label. A label missing from this map raises KeyError, so a
# new edge type can't be written until someone picks its plane.
EDGE_PLANES = {
    'HAS_ROLE': 'identity', 'CAN_INVOKE': 'identity', 'CAN_INVOKE_GATEWAY': 'identity',
    'CAN_ACCESS': 'identity', 'DENIES': 'identity', 'DELEGATES_TO': 'identity',
    'HAS_UNUSED_ACCESS': 'identity', 'USES_CREDENTIAL': 'identity', 'GRANTS_ACCESS_TO': 'identity',
    'PERMITS': 'identity', 'FORBIDS': 'identity', 'APPLIES_TO': 'identity',
    'CAN_CALL_TOOL': 'identity',
    'HAS_TARGET': 'infra', 'CAN_CALL': 'infra', 'HAS_IDENTITY': 'infra', 'CREATED_IN': 'infra',
    'REGISTERED_AS': 'infra', 'REGISTERED_IN': 'infra', 'IN_REGISTRY': 'infra',
    'AUTHENTICATES_TO': 'infra', 'DELIVERS_TO': 'infra', 'CALLS_MCP': 'infra',
    'ENFORCED_BY': 'infra', 'HAS_POLICY': 'infra',
}


def edge_plane(label):
    return EDGE_PLANES[label]


EDGE_BASE_HEADERS = ['~id', '~from', '~to', '~label']
PROV_EXTRA = ['viapolicy:String', 'actions:String']


def _edge_csv(extra_headers, rows):
    """Return the CSV text of one edge file. Each row is (label, from, to, extra values, optional id seed).

    Columns: ~id, ~from, ~to, ~label, <extra_headers>, plane:String. Rows with the same ~id in one file
    are written once, otherwise Neptune would load the same edge twice.
    """
    out, seen = [], set()
    for label, src, dst, extras, *seed in rows:
        eid = _edge_id(label, src, f"{dst}|{seed[0]}" if seed else dst)
        if eid in seen:
            continue
        seen.add(eid)
        out.append([eid, src, dst, label, *extras, edge_plane(label)])
    return _csv(EDGE_BASE_HEADERS + list(extra_headers) + ['plane:String'], out)


def _prov_rows(label, edge_list):
    return [(label, e['from'], e['to'], [e.get('viapolicy', ''), e.get('actions', '')]) for e in edge_list]


def _role_name_from_arn(role_arn):
    """IAM role name from a role ARN: arn:aws:iam::<acct>:role/<optional path/>Name -> Name.

    Role names can't contain '/', so the name is what follows the last one. This matches
    ARIA-gv's rolename for the same role."""
    return role_arn.split('/')[-1]


def write_csvs(bucket, prefix, runtimes, roles, gateways, targets, edges, cedar, identities=None, unused=None, lambdas=None, registry=None, creds=None):
    creds = creds or {'providers': {}, 'services': {}}
    registry = registry or {'nodes': {}, 'edges': [], 'registries': {}, 'in_registry': [], 'registered_in': []}
    identities = identities or {'nodes': {}, 'edges': []}
    unused = unused or {'nodes': {}, 'edges': []}
    lambdas = lambdas or {}
    # ---- node files ----
    _put(bucket, prefix, 'AgentCoreRuntimes.csv', _csv(
        ['~id', 'name:String', 'runtimeid:String', 'executionrolearn:String', 'workloadidentityarn:String', 'accountid:String',
         'owner:String', 'environment:String', 'dataclassification:String', 'registrystatus:String', '~label'],
        [[r['id'], r['name'], r['runtimeid'], r['executionrolearn'], r['workloadidentityarn'], r['accountid'],
          r.get('owner', ''), r.get('environment', ''), r.get('dataclassification', ''),
          r.get('registrystatus', ''), 'AgentRuntime']
         for r in runtimes.values()]))

    # Role nodes use ARIA's property names: rolename is the IAM role name (the last part of the
    # ARN, which is the node id), so a role both collect gets the same value from both. The
    # add-on's friendly name ("Orchestrator-role", aida.naming) is displayname.
    _put(bucket, prefix, 'AgentCoreRoles.csv', _csv(
        ['~id', 'rolename:String', 'displayname:String', 'accountid:String', 'trustpolicy:String', 'policies:String',
         'policycount:String', 'policiestruncated:String', '~label'],
        [[r['id'], _role_name_from_arn(r['id']), r['name'], r['accountid'], r.get('trustpolicy', ''),
          r.get('policies', ''), r.get('policycount', '0'), r.get('policiestruncated', 'false'), 'RoleName']
         for r in roles.values()]))

    _put(bucket, prefix, 'AgentCoreWorkloadIdentities.csv', _csv(
        ['~id', 'name:String', 'accountid:String', 'createdtime:String', 'allowedreturnurls:String', '~label'],
        [[w['id'], w['name'], w['accountid'], w['createdtime'], w['allowedreturnurls'], 'WorkloadIdentity']
         for w in identities['nodes'].values()]))

    _put(bucket, prefix, 'AgentCoreGateways.csv', _csv(
        ['~id', 'name:String', 'gatewayid:String', 'authorizertype:String', 'allowedclients:String', 'discoveryurl:String',
         'owner:String', 'environment:String', 'dataclassification:String', 'registrystatus:String', '~label'],
        [[g['id'], g['name'], g['gatewayid'], g['authorizertype'], g.get('allowedclients', ''), g.get('discoveryurl', ''),
          g.get('owner', ''), g.get('environment', ''), g.get('dataclassification', ''),
          g.get('registrystatus', ''), 'Gateway']
         for g in gateways.values()]))

    _put(bucket, prefix, 'AgentCoreGatewayTargets.csv', _csv(
        ['~id', 'name:String', 'targettype:String', 'resourcearn:String', 'gatewayarn:String', 'runtimearn:String',
         'outboundauth:String', '~label'],
        [[t['id'], t['name'], t['targettype'], t['resourcearn'], t['gatewayarn'], t.get('runtimearn', ''),
          t.get('outboundauth', ''), 'GatewayTarget']
         for t in targets]))

    _put(bucket, prefix, 'AgentCoreResources.csv', _csv(
        ['~id', 'name:String', 'resourcetype:String', 'platformdefault:String', 'patterns:String',
         'dataclassification:String', 'owneraccount:String', 'dataset:String', '~label'],
        [[r['id'], r['name'], r['resourcetype'], r['platformdefault'], r.get('patterns', ''),
          r.get('dataclassification', ''), r.get('owneraccount', ''), r.get('dataset', ''), 'ExternalResource']
         for r in edges['resources'].values()]))

    # ---- edge files ----
    _put(bucket, prefix, 'AgentCoreHasRole_Edge.csv', _edge_csv(
        [], [('HAS_ROLE', e['from'], e['to'], []) for e in edges['has_role'] + edges.get('lambda_has_role', [])]))

    _put(bucket, prefix, 'AgentCoreHasIdentity_Edge.csv', _edge_csv(
        [], [('HAS_IDENTITY', e['from'], e['to'], []) for e in identities['edges']]))

    # Access Analyzer unused-access findings, in ARIA's UnusedAccessFinding format. Always
    # written, with just the header when there are none.
    _put(bucket, prefix, 'AgentCoreUnusedFindings.csv', _csv(
        ['~id', 'resourcearn:String', 'findingtype:String', 'accesstype:String', 'resourcetype:String',
         'status:String', 'numberofunusedactions:String', 'numberofunusedservices:String',
         'lastaccessed:String', '~label'],
        [[u['id'], u['resourcearn'], u['findingtype'], u['accesstype'], u['resourcetype'], u['status'],
          u['numberofunusedactions'], u['numberofunusedservices'], u['lastaccessed'], 'UnusedAccessFinding']
         for u in unused['nodes'].values()]))
    _put(bucket, prefix, 'AgentCoreHasUnusedAccess_Edge.csv', _edge_csv(
        [], [('HAS_UNUSED_ACCESS', e['from'], e['to'], []) for e in unused['edges']]))

    # Which account each resource lives in (ARIA's format). Named accounts get a name property.
    # Accounts that ARIA already defines are written as bare references with no name column, so
    # nothing of ARIA's is overwritten when Neptune merges nodes with the same id.
    accounts = edges.get('accounts', {})
    _put(bucket, prefix, 'AgentCoreAccounts.csv', _csv(
        ['~id', 'name:String', '~label'],
        [[a, n, 'AccountName'] for a, n in accounts.items() if n]))
    _put(bucket, prefix, 'AgentCoreAccountRefs.csv', _csv(
        ['~id', '~label'],
        [[a, 'AccountName'] for a, n in accounts.items() if not n]))
    _put(bucket, prefix, 'AgentCoreCreatedIn_Edge.csv', _edge_csv(
        [], [('CREATED_IN', e['from'], e['to'], []) for e in edges.get('created_in', [])]))

    # CAN_INVOKE and CAN_INVOKE_GATEWAY share one file (label differs per row).
    _put(bucket, prefix, 'AgentCoreInvoke_Edge.csv', _edge_csv(
        PROV_EXTRA, [row for e in edges['invoke'] for row in _prov_rows(e['label'], [e])]))
    # Agent -> gateway: one edge per pair. wired means the gateway address is in the runtime's environment.
    _put(bucket, prefix, 'AgentCoreInvokeGateway_Edge.csv', _edge_csv(
        PROV_EXTRA + ['wired:String'],
        [('CAN_INVOKE_GATEWAY', e['from'], e['to'], [e['viapolicy'], e['actions'], e['wired']])
         for e in edges.get('gateway_invoke', [])]))

    # CAN_ACCESS: expanded='true' marks the per-bucket edges derived from a wildcard grant.
    _put(bucket, prefix, 'AgentCoreCanAccess_Edge.csv', _edge_csv(
        PROV_EXTRA + ['expanded:String'],
        [('CAN_ACCESS', e['from'], e['to'], [e.get('viapolicy', ''), e.get('actions', ''), e.get('expanded', 'false')])
         for e in edges['can_access']]))

    _put(bucket, prefix, 'AgentCoreDenies_Edge.csv', _edge_csv(PROV_EXTRA, _prov_rows('DENIES', edges['denies'])))

    _put(bucket, prefix, 'AgentCoreDelegatesTo_Edge.csv', _edge_csv(
        PROV_EXTRA, _prov_rows('DELEGATES_TO', edges['delegates'])))

    # Bucket policy grants: (bucket)-[:GRANTS_ACCESS_TO]->(RoleName | AccountName).
    _put(bucket, prefix, 'AgentCoreGrantsAccessTo_Edge.csv', _edge_csv(
        PROV_EXTRA, _prov_rows('GRANTS_ACCESS_TO', edges.get('grants_access_to', []))))

    # Cedar policy layer
    _put(bucket, prefix, 'AgentCorePolicyEngines.csv', _csv(
        ['~id', 'name:String', 'engineid:String', '~label'],
        [[p['id'], p['name'], p['engineid'], 'PolicyEngine'] for p in cedar['engines'].values()]))

    _put(bucket, prefix, 'AgentCoreCedarPolicies.csv', _csv(
        ['~id', 'name:String', 'statement:String', '~label'],
        [[p['id'], p['name'], p['statement'], 'CedarPolicy'] for p in cedar['policies'].values()]))

    _put(bucket, prefix, 'AgentCoreEnforcedBy_Edge.csv', _edge_csv(
        ['mode:String'], [('ENFORCED_BY', e['from'], e['to'], [e['mode']]) for e in cedar['enforced_by']]))

    _put(bucket, prefix, 'AgentCoreHasPolicy_Edge.csv', _edge_csv(
        [], [('HAS_POLICY', p['enginearn'], p['id'], []) for p in cedar['policies'].values()]))

    # Effective Cedar permissions. Always written, header only when no policy could be parsed.
    _put(bucket, prefix, 'AgentCorePermits_Edge.csv', _edge_csv(
        ['action:String', 'limit:String'],
        [('PERMITS', e['from'], e['to'], [e['action'], e['limit']]) for e in edges.get('permits', [])]))
    _put(bucket, prefix, 'AgentCoreForbids_Edge.csv', _edge_csv(
        ['action:String', 'limit:String'],
        [('FORBIDS', e['from'], e['to'], [e['action'], e['limit']]) for e in edges.get('forbids', [])]))
    _put(bucket, prefix, 'AgentCoreAppliesTo_Edge.csv', _edge_csv(
        ['effect:String'], [('APPLIES_TO', e['from'], e['to'], [e['effect']]) for e in edges.get('applies_to', [])]))
    _put(bucket, prefix, 'AgentCoreCanCallTool_Edge.csv', _edge_csv(
        ['dataset:String'] + PROV_EXTRA,
        [('CAN_CALL_TOOL', e['from'], e['to'], [e['dataset'], e['viapolicy'], e['actions']], e['dataset'])
         for e in edges.get('can_call_tool', [])]))

    _put(bucket, prefix, 'AgentCoreHasTarget_Edge.csv', _edge_csv(
        [], [('HAS_TARGET', t['gatewayarn'], t['id'], []) for t in targets]))

    # Outbound credential providers and the SaaS they authenticate to (always written).
    _put(bucket, prefix, 'AgentCoreCredentialProviders.csv', _csv(
        ['~id', 'name:String', 'vendor:String', 'authtype:String', 'accountid:String', 'clientid:String', '~label'],
        [[p['id'], p['name'], p['vendor'], p['authtype'], p['accountid'], p.get('clientid', ''), 'CredentialProvider']
         for p in creds['providers'].values()]))
    services = dict(creds['services'])
    services.update(edges.get('mcp_services', {}))
    _put(bucket, prefix, 'AgentCoreExternalServices.csv', _csv(
        ['~id', 'name:String', 'kind:String', '~label'],
        [[s_['id'], s_['name'], s_.get('kind', 'saas'), 'ExternalService'] for s_ in services.values()]))
    # runtime -> provider (role grant) and target -> provider (outbound auth, grant = the OAuth grant type).
    _put(bucket, prefix, 'AgentCoreUsesCredential_Edge.csv', _edge_csv(
        PROV_EXTRA + ['grant:String'],
        [('USES_CREDENTIAL', e['from'], e['to'], [e.get('viapolicy', ''), e.get('actions', ''), e.get('grant', '')])
         for e in edges.get('uses_credential', [])]))
    _put(bucket, prefix, 'AgentCoreAuthenticatesTo_Edge.csv', _edge_csv(
        [], [('AUTHENTICATES_TO', p['id'], p['service'], []) for p in creds['providers'].values()]))

    # Runtime wiring from the injected environment variables. Always written, header only when empty.
    _put(bucket, prefix, 'AgentCoreDeliversTo_Edge.csv', _edge_csv(
        [], [('DELIVERS_TO', e['from'], e['to'], []) for e in edges.get('delivers_to', [])]))
    _put(bucket, prefix, 'AgentCoreCallsMcp_Edge.csv', _edge_csv(
        ['kind:String', 'url:String'],
        [('CALLS_MCP', e['from'], e['to'], ['mcp', e['url']]) for e in edges.get('calls_mcp', [])]))

    # AWS Agent Registry records for the tracked agents. Always written, header only when empty.
    _put(bucket, prefix, 'AgentCoreRegistryRecords.csv', _csv(
        ['~id', 'name:String', 'status:String', 'recordtype:String', 'registry:String', '~label'],
        [[r['recordarn'], r['name'], r['status'], r['recordtype'], r['registry'], 'RegistryRecord']
         for r in registry['nodes'].values()]))
    _put(bucket, prefix, 'AgentCoreRegistries.csv', _csv(
        ['~id', 'name:String', 'authorizertype:String', 'status:String', 'autodetection:String', '~label'],
        [[r['id'], r['name'], r['authorizertype'], r['status'], r['autodetection'], 'Registry']
         for r in registry.get('registries', {}).values()]))
    _put(bucket, prefix, 'AgentCoreInRegistry_Edge.csv', _edge_csv(
        [], [('IN_REGISTRY', e['from'], e['to'], []) for e in registry.get('in_registry', [])]))
    _put(bucket, prefix, 'AgentCoreRegisteredIn_Edge.csv', _edge_csv(
        ['status:String', 'recordid:String'],
        [('REGISTERED_IN', e['from'], e['to'], [e['status'], e['recordid']]) for e in registry.get('registered_in', [])]))
    _put(bucket, prefix, 'AgentCoreRegisteredAs_Edge.csv', _edge_csv(
        [], [('REGISTERED_AS', e['from'], e['to'], []) for e in registry['edges']]))

    can_call = [('CAN_CALL', t['id'], t['resourcearn'], []) for t in targets if t['resourcearn']]
    can_call += [('CAN_CALL', e['from'], e['to'], []) for e in edges.get('can_call_runtime', [])]
    _put(bucket, prefix, 'AgentCoreCanCall_Edge.csv', _edge_csv([], can_call))


def export_already_running(sm_arn):
    """Return '' if it's safe to start ARIA's export, or the reason to skip it. If the check itself hits an API
    error, the export goes ahead."""
    try:
        running = clients.sfn.list_executions(stateMachineArn=sm_arn, statusFilter='RUNNING', maxResults=1).get('executions', [])
        return 'an ARIA export is already running (it would fail with a reset conflict)' if running else ''
    except Exception as e:
        print(f"could not check running exports ({e}); starting anyway")
        return ''
