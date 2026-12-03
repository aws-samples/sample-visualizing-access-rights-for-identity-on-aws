"""AWS Agent Registry: check whether each agent has an approved registry record."""

import json
import urllib.request

import boto3

from aida import clients, config
from aida.util import parallel_map

# The registry (control plane, SigV4 service "agent-registry") picks up runtimes and gateways
# automatically as DRAFT records, and a curator approves them. The collector reads record status
# with plain signed REST calls, because the boto3 bundled in Lambda may not know the service yet.
# Each tracked agent gets a registrystatus of APPROVED, PENDING_APPROVAL, DRAFT, REJECTED or
# DEPRECATED, or "NONE" (the registry was read but has no record for it), or "UNKNOWN" (the
# registry couldn't be read).

_STATUS_RANK = {'APPROVED': 0, 'PENDING_APPROVAL': 1, 'DRAFT': 2, 'REJECTED': 3, 'DEPRECATED': 4}


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse redirects. urllib would follow a redirect to any http(s) URL and resend every header, including the
    SigV4 Authorization header and the session token of the collector's role. The registry endpoint never
    redirects, so a 3xx is treated as an error."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib then raises HTTPError for the 3xx


_OPENER = urllib.request.build_opener(_RefuseRedirects)


def _registry_post(path, body, region, session=None):
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    url = f"https://agent-registry-control.{region}.api.aws{path}"
    data = json.dumps(body).encode()
    creds = (session or boto3.Session()).get_credentials().get_frozen_credentials()
    req = AWSRequest(method='POST', url=url, data=data, headers={'Content-Type': 'application/json'})
    SigV4Auth(creds, 'agent-registry', region).add_auth(req)
    http = urllib.request.Request(url, data=data, headers=dict(req.headers), method='POST')
    # urllib also opens file:// and ftp:// URLs, so check the scheme before sending anything (http.type is the
    # scheme the opener dispatches on). The caller treats this ValueError, like the HTTPError from a refused 3xx,
    # as an unreadable registry, and collect_registry then marks the agents UNKNOWN.
    if http.type != 'https':
        raise ValueError(f"refusing to open a {http.type}:// URL for the Agent Registry: only https is allowed")
    with _OPENER.open(http, timeout=20) as resp:
        return json.loads(resp.read() or b'{}')


def _registry_pages(call, path, key, extra=None):
    token = None
    while True:
        body = dict(extra or {})
        if token:
            body['nextToken'] = token
        page = call(path, body)
        yield from page.get(key, [])
        token = page.get('nextToken')
        if not token:
            return


def _registry_calls(region, accounts):
    """Return one signed-call function per account in the run (aida.clients.AccountClients), so a registry in
    any of those accounts is found. A registry is a single node however many accounts can see it. Each
    account's role is assumed on its first call, so if a role can't be assumed, only that account's reads fail."""
    calls = []
    for acct in accounts:
        if not acct.role_arn:
            calls.append(lambda path, body: _registry_post(path, body, region))
        else:
            calls.append(lambda path, body, a=acct: _registry_post(path, body, region, a.session()))
    return calls


def _better(entry, best):
    return best is None or _STATUS_RANK.get(entry['status'], 9) < _STATUS_RANK.get(best['status'], 9)


def _read_registries(call, by_source):
    for reg in _registry_pages(call, '/registries-list', 'registries'):
        reg_id, reg_name = reg.get('registryId', ''), reg.get('name', '')
        auto = ((reg.get('autoDetection') or {}).get('configuration') or {})
        reg_meta = {'registryarn': reg.get('registryArn', reg_id),
                    'registryauth': (reg.get('discoveryConfiguration') or {}).get('authorizerType', ''),
                    'registrystate': reg.get('status', ''),
                    'autodetect': (auto.get('scope', '') if auto.get('enabled') else '')}
        for rec in _registry_pages(call, f"/registries/{reg_id}/records-list", 'registryRecords'):
            # Auto-detected records carry their source ARN (provenance). Records created by fleet/apply_registry.py
            # can't set provenance because the API reserves it, so they're named after the resource id and matched on that.
            sources = [p.get('sourceId') for p in rec.get('provenanceSummaryList') or [] if p.get('sourceId')]
            for src in sources or ['name:' + rec.get('name', '')]:
                entry = {'recordarn': rec.get('recordArn', ''), 'name': rec.get('name', ''),
                         'status': rec.get('status', 'UNKNOWN'), 'recordtype': rec.get('recordType', ''),
                         'registry': reg_name, **reg_meta}
                if _better(entry, by_source.get(src)):
                    by_source[src] = entry


def _read_one(call):
    """Return ({source: record}, error or None) for one account. Records read before an error are kept."""
    found = {}
    try:
        _read_registries(call, found)
        return found, None
    except Exception as e:  # one unreadable account must not hide the others
        print(f"registry read failed: {e}")
        return found, f"{type(e).__name__}: {e}"


def collect_registry(region, call=None, accounts=None):
    """Return ({source ARN: record}, error), where record = {recordarn, name, status, recordtype, registry}.

    accounts is the list of aida.clients.AccountClients to read (by default only the home account). They're
    read in parallel (config.MAX_WORKERS) and the results are merged in list order, so the best status for a
    source wins and a tie goes to the earlier account, the same as with a plain loop.
    Errors don't raise. Any error (no permission, service unavailable, throttling) comes back as the error
    string along with whatever was read, and the agents are then marked UNKNOWN.
    """
    if not config.REGISTRY_INTEGRATION:
        return {}, 'disabled'
    by_source, errors = {}, []
    try:
        calls = [call] if call else list(_registry_calls(
            region, accounts if accounts is not None else [clients.AccountClients('', region)]))
        for found, error in parallel_map(_read_one, calls):
            for src, entry in found.items():
                if _better(entry, by_source.get(src)):
                    by_source[src] = entry
            if error:
                errors.append(error)
    except Exception as e:
        print(f"registry read failed: {e}")
        errors.append(f"{type(e).__name__}: {e}")
    return by_source, '; '.join(errors) or None


def registry_hubs(record_nodes, registered_edges):
    """Build one Registry node per registry, plus IN_REGISTRY (record -> registry) and REGISTERED_IN
    (agent -> registry, with the record status) edges. The graph then shows the registry as one hub instead
    of a separate record hanging off each agent."""
    hubs, in_registry, registered_in = {}, [], []
    for rec in record_nodes.values():
        arn = rec.get('registryarn')
        if not arn:
            continue
        hubs.setdefault(arn, {'id': arn, 'name': rec.get('registry', ''), 'authorizertype': rec.get('registryauth', ''),
                              'status': rec.get('registrystate', ''), 'autodetection': rec.get('autodetect', '')})
        in_registry.append({'from': rec['recordarn'], 'to': arn})
    by_record = {r['recordarn']: r for r in record_nodes.values()}
    for e in registered_edges:
        rec = by_record.get(e['to'])
        if rec and rec.get('registryarn'):
            registered_in.append({'from': e['from'], 'to': rec['registryarn'], 'status': rec['status'], 'recordid': rec['recordarn']})
    return {'registries': hubs, 'in_registry': in_registry, 'registered_in': registered_in}


def apply_registry(runtimes, gateways, records, error):
    """Set registrystatus on the runtimes and gateways, and return (RegistryRecord nodes, REGISTERED_AS edges)."""
    nodes, edges = {}, []
    for node in list(runtimes.values()) + list(gateways.values()):
        rec = records.get(node['id']) or records.get('name:' + node['id'].split('/')[-1])
        if rec:
            node['registrystatus'] = rec['status']
            nodes[rec['recordarn']] = rec
            edges.append({'from': node['id'], 'to': rec['recordarn']})
        else:
            node['registrystatus'] = 'UNKNOWN' if error else 'NONE'
    return nodes, edges
