"""Task handlers for AidaStateMachine.

  Prepare                              sets the run id, picks the accounts to read (aida.accounts: the home
                                       account, or every ACTIVE account in ARIA-gv's account table), stores
                                       them in batches of ACCOUNT_BATCH_SIZE on the Runs table, and writes the
                                       Runs item
  Accounts                             Distributed Map over the batch numbers (ACCOUNT_CONCURRENCY at a time), one
                                       child execution per batch:
    LoadBatch                          loads the batch's accounts
    for each account in turn, in parallel:
      Runtimes                         agent runtimes, execution roles, runtime workload (agent) identities
      Gateways -> Policies             gateways, targets, outbound auth of the targets, gateway workload
                                       identities, gateway policy -> policy engines + Cedar policies
      Credentials                      outbound auth: OAuth2 / API key credential providers, their SaaS services
      Buckets                          S3 data plane (tags, bucket policies)
      Registry                         AWS Agent Registry records of the account's registries
  Roles                                policy documents of every role, Lambda functions behind targets and their roles
                                       (only the accounts that hold a role or a target Lambda are read)
  RoleFindings (parallel)
    UnusedAccess                       IAM Access Analyzer unused-access findings of the roles (the analyzers of
                                       the home account and of the accounts that hold a role)
    ExternalServices                   gateway / agent external services outside AgentCore Identity (Slack topic)
  Export                               read this run's inventory, derive the edges, write the Neptune CSVs, mark
                                       resources no longer seen as removed
  StartAriaExport (when written and TRIGGER_EXPORT)   start AriaExportGraphStateMachine, which imports the CSVs

State is kept in the DynamoDB inventory tables (aida.inventory_store, inventory.yaml). Each inventory step writes
what it collected there, tagged with the run id (the execution name). It records its status (counts, error, and
readErrors, the reads that failed; see aida.util.read_error) on the run's Runs items, one for the run and one per
account, and returns only a small summary.
Prepare won't start while another execution of the state machine is running, because each item holds a single
run id. Two Lambda functions run the steps: the inventory function, which has read-only access to the inventoried
accounts and writes the tables, and the export function, which reads the tables, writes to the ARIA export bucket
and starts the ARIA export. See inventory_handler and export_handler.

Every task gets the event {"step": "<name>", "run": {runId, region, homeAccount, ...}}. The run-wide steps get
Prepare's output (accountCount, concurrency, and batches, the list of batch numbers). LoadBatch also gets batch,
and the per-account steps get account and roleArn. The account list itself ([{account, roleArn, name}], from
aida.accounts.account_list) is kept on the Runs table, so the run object passed between states stays small
however many accounts there are.
Prepare's event is {"step": "prepare", "runId": <execution name>, "stateMachineArn": <state machine ARN>}.
"""

import json
import os
import time

from aida import clients, config
from aida import inventory_agentcore as agentcore_inv
from aida import inventory_store
from aida.accounts import account_list, account_names
from aida.csv_export import export_already_running, write_csvs
from aida.graph import derive_edges, derive_placement
from aida.inventory_buckets import collect_buckets
from aida.inventory_credentials import collect_credential_providers
from aida.inventory_iam import collect_lambdas, collect_unused_findings, enrich_roles
from aida.inventory_registry import _better, apply_registry, collect_registry, registry_hubs
from aida.inventory_services import collect_slack_topics, topics_in_role_policies
from aida.naming import apply_display_names
from aida.util import parallel_map, read_error

PER_ACCOUNT_STEPS = ('runtimes', 'gateways', 'policies', 'credentials', 'buckets', 'registry')
RUN_STEPS = ('roles', 'unused', 'services')
# Accounts per batch item, and per child execution of the Accounts map. Kept small so that even a small
# organization is read ACCOUNT_CONCURRENCY accounts at a time.
ACCOUNT_BATCH_SIZE = 10


def _run(event):
    return dict((event or {}).get('run') or {})


def _store():
    return inventory_store.get_store()


def _step_key(account, step):
    return f"{account}#{step}" if account else step


def _summary(step, counts, error='', read_errors=(), **extra):
    return {'step': step, 'counts': counts, 'error': error, 'readErrors': list(read_errors), **extra}


# How many read errors to keep per account in a step's status and result. Runs items (400 KB) and state machine
# step results (256 KB) have size limits, and every error is in the function log anyway.
MAX_READ_ERRORS_PER_ACCOUNT = 10


def _reported(errors):
    """Return the read errors (aida.util.read_error) a step should record: the first MAX_READ_ERRORS_PER_ACCOUNT per account."""
    kept, per_account = [], {}
    for r in errors:
        per_account[r['account']] = per_account.get(r['account'], 0) + 1
        if per_account[r['account']] <= MAX_READ_ERRORS_PER_ACCOUNT:
            kept.append(r)
    return kept


# ---- Prepare -----------------------------------------------------------------------

# The run is the input to every state of AidaStateMachine, and Step Functions passes at most 256 KiB between
# states. So it carries the batch numbers rather than the accounts, which costs about 6 bytes per 10 accounts.
MAX_RUN_BYTES = 220_000


def _other_running_execution(state_machine_arn, run_id):
    """Return the name of a RUNNING execution of the state machine other than run_id, or ''."""
    # Two results are enough: this execution plus at most one other.
    running = clients.sfn.list_executions(stateMachineArn=state_machine_arn, statusFilter='RUNNING',
                                          maxResults=2).get('executions', [])
    return next((x['name'] for x in running if x['name'] != run_id), '')


def prepare(event):
    """Set up the run: run id, region, home account and the accounts to inventory (aida.accounts.account_list).

    event is {'runId': the execution name, 'stateMachineArn': the state machine's ARN, or '' for a local run}.
    Refuses to start while another execution of the state machine is running. Each item keeps a single
    lastRunId, so two overlapping runs would take over each other's items, export a partial graph and mark
    live items as removed. The check fails closed: a missing stateMachineArn or a failed ListExecutions call
    fails the step. So does an account list that can't be read (ACCOUNT_SCOPE organization) or is too large
    for one run."""
    import boto3
    import botocore
    print(f"boto3 {boto3.__version__} botocore {botocore.__version__}")
    event = event or {}
    if 'stateMachineArn' not in event:
        raise ValueError("prepare needs stateMachineArn (AidaStateMachine passes $$.StateMachine.Id; '' for a local run)")
    region = clients.agentcore.meta.region_name
    home = clients.sts.get_caller_identity()['Account']
    run_id = str(event.get('runId') or f"run-{int(time.time())}")
    if event['stateMachineArn']:
        other = _other_running_execution(event['stateMachineArn'], run_id)
        if other:
            raise RuntimeError(f"execution {other} of AidaStateMachine is still running; this run ({run_id}) stops "
                               "so the two do not overwrite each other's inventory")
    accounts = account_list(home)
    batches = inventory_store.batches_of(accounts, ACCOUNT_BATCH_SIZE)
    run = {'runId': run_id, 'region': region, 'homeAccount': home, 'accountCount': len(accounts),
           'concurrency': config.ACCOUNT_CONCURRENCY, 'batches': list(range(len(batches)))}
    size = len(json.dumps(run))
    if size > MAX_RUN_BYTES:
        raise RuntimeError(f"{len(accounts)} accounts are too many for one run ({size} bytes; at most "
                           f"{MAX_RUN_BYTES}, as Step Functions passes at most 256 KiB between states)")
    print(f"run {run_id}: {len(accounts)} accounts in {len(batches)} batches (ACCOUNT_SCOPE {config.account_scope()})")
    store = _store()
    store.put_accounts(run_id, batches)   # write these before the run item, which records how many batches there are
    store.start_run(run_id, dict({k: v for k, v in run.items() if k != 'batches'}, batchCount=len(batches)))
    return run


def load_batch(event):
    """Return the accounts in one batch of the run. This is the first state of each child execution of the Accounts map."""
    run = _run(event)
    batch = (event or {}).get('batch', run.get('batch'))
    accounts = _store().get_batch(run['runId'], int(batch))
    return {'runId': run['runId'], 'region': run['region'], 'homeAccount': run['homeAccount'], 'batch': int(batch),
            'accounts': accounts}


# ---- per-account inventory -----------------------------------------------------------
# Each collector returns ([(kind, nodes, scalars)], status, read errors): what to write, any extra status (such
# as seen counts) and the reads that failed (aida.util.read_error).

def _account_step(event, name, collect, required=False):
    """Run one inventory step for one account and store the result.

    If it fails in another account, the failure is recorded on the run, nothing is written, and the run carries
    on; that account's earlier items aren't marked removed. If a required step fails in the home account, the
    step fails and so does the run, and nothing is written to the graph. Read errors (where only part of the data
    could be read) are recorded on the step's status and result as readErrors. They also stop the account's
    earlier items from being marked removed.
    """
    run = _run(event)
    account, role_arn = run['account'], run.get('roleArn') or ''
    store = _store()
    try:
        writes, status, errors = collect(clients.AccountClients(role_arn, run['region']), run)
    except Exception as e:
        if required and not role_arn:
            raise
        print(f"{name} for account {account} failed: {e}")
        status = {'error': f"{type(e).__name__}: {e}", 'counts': {}, 'readErrors': []}
        store.record_step(run['runId'], _step_key(account, name), status)
        return _summary(name, {}, status['error'], account=account)
    counts = {}
    for kind, nodes, scalars in writes:
        counts[kind] = counts.get(kind, 0) + store.put(kind, run['runId'], nodes, account=account, scalars=scalars)
    status = dict(status, error='', counts=counts, readErrors=_reported(errors))
    store.record_step(run['runId'], _step_key(account, name), status)
    return _summary(name, counts, '', status['readErrors'], account=account)


def _identity_nodes(ident):
    """Return WorkloadIdentity nodes with their HAS_IDENTITY owners attached (_owners), so one item holds both."""
    owners = {}
    for e in ident['edges']:
        owners.setdefault(e['to'], []).append(e['from'])
    return [dict(node, _owners=owners.get(wi, [])) for wi, node in ident['nodes'].items()]


def _collect_runtimes(acct, run):
    agentcore_inv.SEEN['runtimes'] = 0   # module state persists across warm invocations
    runtimes, roles, ident, errors = agentcore_inv.discover_runtimes(acct.client('bedrock-agentcore-control'),
                                                                     run['account'])
    return ([('agents', runtimes, None), ('roles', roles, None), ('identities', _identity_nodes(ident), None)],
            {'seen': agentcore_inv.SEEN['runtimes']}, errors)


def _collect_gateways(acct, run):
    agentcore_inv.SEEN['gateways'] = 0
    gateways, targets, enforced_by, ident, errors = agentcore_inv.discover_gateways(
        acct.client('bedrock-agentcore-control'), run['region'], run['account'])
    nodes, scalars = [], {}
    by_gateway = {}
    for e in enforced_by:
        by_gateway.setdefault(e['from'], []).append({'arn': e['to'], 'mode': e['mode']})
    for gw_arn, gw in gateways.items():
        engines = by_gateway.get(gw_arn, [])
        nodes.append(dict(gw, _policyengines=engines))   # the gateway policy, on the gateway's item
        scalars[gw_arn] = {'policyenginearn': ','.join(e['arn'] for e in engines),
                           'policyenginemode': ','.join(e['mode'] for e in engines)}
    return ([('gateways', nodes, scalars), ('targets', targets, None), ('identities', _identity_nodes(ident), None)],
            {'seen': agentcore_inv.SEEN['gateways']}, errors)


def _collect_policies(acct, run):
    store = _store()
    gw_status = store.get_step(run['runId'], _step_key(run['account'], 'gateways'))
    if gw_status.get('error'):   # without the gateways we can't tell which engines matter
        return [], {'skipped': 'gateways failed'}, []
    enforced_by = [{'from': g['id'], 'to': e['arn'], 'mode': e['mode']}
                   for g in store.items('gateways', run['runId'], run['account']) for e in g.get('_policyengines', [])]
    engines, policies, errors = agentcore_inv.discover_policy_engines(acct.client('bedrock-agentcore-control'),
                                                                      enforced_by, run['account'])
    return [('engines', engines, None), ('policies', policies, None)], {}, errors


def _collect_credentials(acct, run):
    providers, services, errors = collect_credential_providers(acct.client('bedrock-agentcore-control'),
                                                               run['account'])
    return [('providers', providers, None), ('services', services, None)], {}, errors


def _collect_buckets(acct, run):
    buckets, errors = collect_buckets(acct.client('s3'), run['account'])
    return [('buckets', buckets, None)], {}, errors


def inventory_runtimes(event):
    return _account_step(event, 'runtimes', _collect_runtimes, required=True)


def inventory_gateways(event):
    return _account_step(event, 'gateways', _collect_gateways, required=True)


def inventory_policies(event):
    return _account_step(event, 'policies', _collect_policies)


def inventory_credentials(event):
    return _account_step(event, 'credentials', _collect_credentials)


def inventory_buckets(event):
    return _account_step(event, 'buckets', _collect_buckets)


def inventory_registry(event):
    """Collect the AWS Agent Registry records from one account's registries. An unreadable registry becomes the
    step's error rather than a failure, and agents without a record are then marked UNKNOWN. The export step
    merges the records from all accounts."""
    run = _run(event)
    account = run['account']
    store = _store()
    records, error = collect_registry(run['region'],
                                      accounts=[clients.AccountClients(run.get('roleArn') or '', run['region'])])
    counts = {'registry': store.put('registry', run['runId'], _registry_nodes(records, account), account=account)}
    store.record_step(run['runId'], _step_key(account, 'registry'), {'error': error or '', 'counts': counts,
                                                                     'readErrors': []})
    return _summary('registry', counts, error or '', account=account)


# ---- run-wide inventory ------------------------------------------------------------

def _arn_account(arn):
    parts = (arn or '').split(':')
    return parts[4] if len(parts) > 5 and parts[0] == 'arn' else ''


def _run_accounts(run, store=None):
    """Return the run's account list: run['accounts'] if the run has it, otherwise the batch items on the Runs table."""
    if 'accounts' in run:
        return run['accounts']
    return (store or _store()).run_accounts(run['runId'])


def _account_clients(run, service, kind, wanted, sessions=None, accounts=None):
    """Return ({account id: client}, errors) for the run's accounts that are in wanted. If an account's client
    can't be created (its role can't be assumed), the account is left out and reported as a read error of `kind`
    (aida.util.read_error). Roles are assumed in parallel (config.MAX_WORKERS). sessions ({account id:
    AccountClients}) is filled in and reused, so each role is only assumed once per step."""
    sessions = {} if sessions is None else sessions
    entries = [a for a in (accounts if accounts is not None else _run_accounts(run)) if a['account'] in wanted]
    for a in entries:
        sessions.setdefault(a['account'], clients.AccountClients(a.get('roleArn') or '', run['region']))

    def make(a):
        try:
            return sessions[a['account']].client(service), None
        except Exception as e:
            return None, read_error(kind, a['account'], a.get('roleArn') or service, e)

    out, errors = {}, []
    for a, (cli, error) in zip(entries, parallel_map(make, entries)):
        if error:
            errors.append(error)
        else:
            out[a['account']] = cli
    return out, errors


def _run_step(run, name, writes, error='', read_errors=()):
    store = _store()
    counts = {}
    for kind, nodes in writes:
        counts[kind] = counts.get(kind, 0) + store.put(kind, run['runId'], nodes)
    reported = _reported(read_errors)
    store.record_step(run['runId'], name, {'error': error or '', 'counts': counts, 'readErrors': reported})
    return _summary(name, counts, error or '', reported)


def _registry_nodes(by_source, account=''):
    """Return one RegistryRecords item per record. _sources lists the agents and gateways the record was chosen
    for, and _account is the account it was read in."""
    records = {}
    for src, rec in by_source.items():
        node = records.setdefault(rec['recordarn'] or f"source:{src}", dict(rec, id=rec['recordarn'] or f"source:{src}",
                                                                           _sources=[], _account=account))
        node['_sources'].append(src)
    return list(records.values())


def inventory_roles(event):
    """Build every RoleName node with its trust policy and policy documents. That covers the execution roles
    found with the runtimes, plus the execution roles of the Lambda functions behind gateway targets. Only
    accounts that hold a target Lambda (Lambda) or a role (IAM) are read."""
    run = _run(event)
    store = _store()
    roles = {r['id']: r for r in store.items('roles', run['runId'])}
    targets = store.items('targets', run['runId'])
    accounts, sessions = _run_accounts(run, store), {}
    lambda_accounts = {_arn_account(t.get('resourcearn')) for t in targets
                       if ':function:' in (t.get('resourcearn') or '')}
    lambda_clients, errors = _account_clients(run, 'lambda', 'lambdas', lambda_accounts, sessions, accounts)
    lambdas, lambda_errors = collect_lambdas(targets, lambda_clients)
    errors += lambda_errors
    for fn in lambdas.values():
        if fn['rolearn'] and fn['rolearn'] not in roles:
            roles[fn['rolearn']] = {'id': fn['rolearn'], 'name': fn['name'] + '-role',
                                    'accountid': fn['rolearn'].split(':')[4] or fn['accountid']}
    iam_clients, iam_client_errors = _account_clients(run, 'iam', 'roles', {_arn_account(r) for r in roles}, sessions,
                                                      accounts)
    errors += iam_client_errors + enrich_roles(roles, iam_clients)
    return _run_step(run, 'roles', [('roles', roles), ('lambdas', lambdas)], read_errors=errors)


def inventory_unused_access(event):
    """Collect IAM Access Analyzer unused-access findings for the roles. Read errors are recorded, not raised."""
    run = _run(event)
    role_arns = [r['id'] for r in _store().items('roles', run['runId'])]
    # Use the analyzers in the home account (an organization analyzer, if it's the delegated administrator) and in
    # the accounts that hold a role.
    wanted = {run['homeAccount']} | {_arn_account(r) for r in role_arns}
    aa_clients, errors = _account_clients(run, 'accessanalyzer', 'unused', wanted)
    found = collect_unused_findings(role_arns, aa_clients)
    role_of = {e['to']: e['from'] for e in found['edges']}
    nodes = [dict(n, _role=role_of.get(fid, ''), accountid=role_of.get(fid, '::::').split(':')[4])
             for fid, n in found['nodes'].items()]
    return _run_step(run, 'unused', [('unused', nodes)], read_errors=errors + found['errors'])


def inventory_external_services(event):
    """Find the SNS topics feeding Slack that the roles can publish to. Only home-account topics are read, and
    read errors are recorded, not raised."""
    run = _run(event)
    roles = {r['id']: r for r in _store().items('roles', run['runId'])}
    services, delivers_to, errors = collect_slack_topics(clients.sns, run['region'], run['homeAccount'],
                                                         topics_in_role_policies(roles))
    topics = {}
    for e in delivers_to:
        topics.setdefault(e['to'], []).append(e['from'])
    nodes = [dict(s, _topics=topics.get(sid, [])) for sid, s in services.items()]
    return _run_step(run, 'services', [('services', nodes)], read_errors=errors)


# ---- Export --------------------------------------------------------------------------

def _pop(node, key, default):
    value = node.pop(key, default)
    return default if value is None else value


def merge_inventory(run, store=None):
    """Load everything the inventory steps stored for this run, converted back into the shape the graph code
    expects (inventory_from_items)."""
    store = store or _store()
    rid = run['runId']
    steps = store.get_run(rid)['steps']
    items = {kind: store.items(kind, rid) for kind in inventory_store.RESOURCE_KINDS}
    return inventory_from_items(items, steps, run['homeAccount'])


# How many registry errors to spell out in inv['registry']['error'] (at most one per account; all of them are on
# the Runs items).
MAX_REGISTRY_ERRORS = 5


def _registry_error(steps):
    """Return the run's Agent Registry error, based on each account's registry step: '' if every account read its
    registries, 'disabled' if the integration is turned off, or 'not collected' if no account ran the step."""
    keyed = {k: s for k, s in steps.items() if k.rpartition('#')[2] == 'registry'}
    if not keyed:
        return 'not collected'
    errors = [s['error'] for s in keyed.values() if s.get('error')]
    if errors and all(e == 'disabled' for e in errors):
        return 'disabled'
    distinct = sorted(set(e for e in errors if e != 'disabled'))
    if not distinct:
        return ''
    more = f" (and {len(distinct) - MAX_REGISTRY_ERRORS} more)" if len(distinct) > MAX_REGISTRY_ERRORS else ''
    return f"{len(errors)} account(s): " + '; '.join(distinct[:MAX_REGISTRY_ERRORS]) + more


def inventory_from_items(items, steps=None, home_account=''):
    """Convert stored inventory items ({kind: [node]}) back into the shape the graph code expects. steps holds
    the run's step statuses ({'<account>#<step>' | '<step>': status}), or None for items that don't come from a
    single run, which is how the detector reads them.

    inv['errors'] is {'<account>/<step>' (or '<step>' for a failed run-wide step): text}. Each entry is either a
    failed step, or the read errors of a step that was only partly read ('<kind> <resource>: <error>; ...', up to
    MAX_READ_ERRORS_PER_ACCOUNT). Registry records from several accounts are merged per source: the best status
    wins, and a tie goes to the home account, then to the lower account id."""
    from_run, steps = steps is not None, steps or {}
    items = {kind: [dict(n) for n in items.get(kind) or []] for kind in inventory_store.RESOURCE_KINDS}
    inv = {'seen': {'runtimes': 0, 'gateways': 0}, 'errors': {}}
    for key, status in steps.items():
        acct, _, step = key.rpartition('#')
        if step in inv['seen']:
            inv['seen'][step] += status.get('seen', 0)
        if status.get('error') and step != 'registry':   # a registry error is reported as registryError
            inv['errors'][f"{acct}/{step}" if acct else step] = status['error']
        read = {}
        for r in status.get('readErrors') or []:
            read.setdefault(r['account'], []).append(f"{r['kind']} {r['resource']}: {r['error']}")
        for err_acct, texts in read.items():
            capped = len(texts) >= MAX_READ_ERRORS_PER_ACCOUNT
            inv['errors'][f"{err_acct}/{step}"] = '; '.join(texts) + (
                f" (the first {MAX_READ_ERRORS_PER_ACCOUNT} are kept; the function log has every one)" if capped else '')

    inv['runtimes'] = {n['id']: n for n in items['agents']}
    inv['roles'] = {n['id']: n for n in items['roles']}
    inv['targets'] = items['targets']
    inv['cedar'] = {'engines': {n['id']: n for n in items['engines']},
                    'policies': {n['id']: n for n in items['policies']}, 'enforced_by': []}
    inv['gateways'] = {}
    for g in items['gateways']:
        for e in _pop(g, '_policyengines', []):
            inv['cedar']['enforced_by'].append({'from': g['id'], 'to': e['arn'], 'mode': e['mode']})
        inv['gateways'][g['id']] = g
    inv['identities'] = {'nodes': {}, 'edges': []}
    for w in items['identities']:
        for owner in _pop(w, '_owners', []):
            inv['identities']['edges'].append({'from': owner, 'to': w['id']})
        inv['identities']['nodes'][w['id']] = w
    inv['providers'] = {n['id']: n for n in items['providers']}
    inv['services'], inv['external'] = {}, {'services': {}, 'delivers_to': []}
    for s in items['services']:
        topics = _pop(s, '_topics', None)
        if topics is None:   # from a credential provider
            inv['services'][s['id']] = s
        else:                # from the ExternalServices step (Slack topic)
            inv['external']['services'][s['id']] = s
            inv['external']['delivers_to'].extend({'from': t, 'to': s['id']} for t in topics)
    by_source = {}
    order = lambda r: (r.get('_account', '') != home_account, r.get('_account', ''), r.get('recordarn', ''))
    for rec in sorted(items['registry'], key=order):
        rec.pop('id', None)
        rec.pop('_account', None)
        for src in _pop(rec, '_sources', []):
            if _better(rec, by_source.get(src)):
                by_source[src] = dict(rec)
    inv['registry'] = {'records': by_source, 'error': _registry_error(steps) if from_run else ''}
    inv['buckets'] = {n['id']: n for n in items['buckets']}
    inv['lambdas'] = {n['id']: n for n in items['lambdas']}
    inv['unused'] = {'nodes': {}, 'edges': []}
    for f in items['unused']:
        role = _pop(f, '_role', '')
        f.pop('accountid', None)
        inv['unused']['nodes'][f['id']] = f
        if role:
            inv['unused']['edges'].append({'from': role, 'to': f['id']})
    return inv


def sweep_removed(run, inv, store=None):
    """Mark the resources this run didn't see as removed, with some exceptions. An account whose inventory failed
    or was only partly read (an '<account>/<step>' entry in inv['errors']) keeps its items. The registry table
    is left alone if the registry couldn't be read, and the shared services table if any account had an error."""
    store = store or _store()
    failed_accounts = {k.split('/', 1)[0] for k in inv['errors'] if '/' in k}
    summary = {}
    for kind in inventory_store.RESOURCE_KINDS:
        if kind == 'registry' and inv['registry'].get('error'):
            continue
        if kind == 'services' and failed_accounts:
            continue
        summary[kind] = store.sweep(kind, run['runId'], keep_accounts=failed_accounts)
    return summary


def _empty_warning(inv, region):
    filters = (f"NAME_PREFIX '{config.NAME_PREFIX}'" if config.NAME_PREFIX else 'the discovery filters') + (
        f" and tag {config.TAG_KEY}{'=' + config.TAG_VALUE if config.TAG_VALUE else ''}" if config.TAG_KEY else '')
    return (f"No AgentCore runtimes or gateways match {filters} "
            f"(saw {inv['seen']['runtimes']} runtimes and {inv['seen']['gateways']} gateways in total across "
            f"the accounts read, region {region}). Nothing was written and the ARIA export was NOT "
            f"triggered, because that would reset the graph and drop the agents. Loosen the "
            f"NamePrefix / TagKey / TagValue parameters (empty = every runtime and gateway), "
            f"or set ALLOW_EMPTY=true to proceed anyway.")


def _counts(inv, edges, registry):
    runtimes, roles, gateways, cedar, identities = (inv['runtimes'], inv['roles'], inv['gateways'], inv['cedar'],
                                                    inv['identities'])
    return {
        'runtimes': len(runtimes), 'roles': len(roles), 'gateways': len(gateways),
        'targets': len(inv['targets']), 'lambdas': len(inv['lambdas']), 'resources': len(edges['resources']),
        'hasRole': len(edges['has_role']), 'invokeEdges': len(edges['invoke']),
        'delegatesTo': len(edges['delegates']), 'runtimeInvokeGateway': len(edges.get('gateway_invoke', [])),
        'denies': len(edges['denies']), 'canAccess': len(edges['can_access']),
        'policyEngines': len(cedar['engines']), 'cedarPolicies': len(cedar['policies']),
        'enforcedBy': len(cedar['enforced_by']),
        'workloadIdentities': len(identities['nodes']), 'hasIdentity': len(identities['edges']),
        'unusedFindings': len(inv['unused']['nodes']),
        'accounts': len(edges['accounts']), 'createdIn': len(edges['created_in']),
        'registryRecords': len(registry['nodes']), 'registries': len(registry['registries']),
        'registryError': inv['registry'].get('error') or '',
        'credentialProviders': len(inv['providers']), 'usesCredential': len(edges['uses_credential']),
        'jwtInvokeGateway': sum(1 for e in edges['gateway_invoke'] if 'jwt:' in e['viapolicy']),
        'buckets': len(edges['buckets']), 'grantsAccessTo': len(edges['grants_access_to']),
        'expandedAccess': sum(1 for e in edges['can_access'] if e.get('expanded') == 'true'),
        'callsMcp': len(edges['calls_mcp']),
        'permits': len(edges['permits']), 'appliesTo': len(edges['applies_to']),
        'forbids': len(edges['forbids']), 'deliversTo': len(edges['delivers_to']),
        'canCallTool': len(edges['can_call_tool']),
    }


def build_graph(inv, home_account, names=None):
    """Work out display names, registry status, edges and account placement from the merged inventory. This
    changes inv's nodes in place. names maps the run's account ids to account names, for the display names.

    Returns (edges, registry, creds)."""
    runtimes, roles, gateways, targets = inv['runtimes'], inv['roles'], inv['gateways'], inv['targets']
    lambdas, providers = inv['lambdas'], inv['providers']
    apply_display_names(runtimes, roles, gateways, inv['identities'], home_account, names)

    reg = inv['registry']
    reg_nodes, reg_edges = apply_registry(runtimes, gateways, reg.get('records') or {}, reg.get('error') or None)
    registry = {'nodes': reg_nodes, 'edges': reg_edges, **registry_hubs(reg_nodes, reg_edges)}

    for t in targets:  # label a Lambda target after its function
        if t['resourcearn'] in lambdas and not t['name']:
            t['name'] = lambdas[t['resourcearn']]['name']

    # Every role carries its policy documents (_policies, from the Roles step).
    edges = derive_edges(runtimes, roles, gateways, targets, lambdas, providers, inv['buckets'], inv['cedar'])

    creds = {'providers': providers, 'services': dict(inv['services'])}
    edges['delivers_to'] = [e for e in inv['external'].get('delivers_to') or [] if e['from'] in edges['resources']]
    if edges['delivers_to']:
        creds['services'].update(inv['external'].get('services') or {})

    edges['accounts'], edges['created_in'] = derive_placement(runtimes, roles, gateways, lambdas, providers, edges)
    return edges, registry, creds


def _dry_run_dump(inv, edges, counts):
    roles, identities, unused, cedar = inv['roles'], inv['identities'], inv['unused'], inv['cedar']
    role_summary = [
        {'id': r['id'], 'name': r['name'], 'accountid': r['accountid'],
         'trustpolicy_chars': len(r.get('trustpolicy', '')), 'policies_chars': len(r.get('policies', '')),
         'policycount': r.get('policycount', '0'), 'policiestruncated': r.get('policiestruncated', 'false'),
         'policy_names': [p['name'] for p in r.get('_policies') or []]}
        for r in roles.values()]
    print(json.dumps({'dryRun': True, 'counts': counts,
                      'workload_identities': list(identities['nodes'].values()),
                      'has_identity': identities['edges'],
                      'unused_findings': list(unused['nodes'].values()),
                      'has_unused_access': [dict(e, role=roles.get(e['from'], {}).get('name', '')) for e in unused['edges']],
                      'roles': role_summary,
                      'resources': list(edges['resources'].values()),
                      'invoke': edges['invoke'], 'delegates': edges['delegates'],
                      'gateway_invoke': edges.get('gateway_invoke', []),
                      'uses_credential': edges['uses_credential'],
                      'denies': edges['denies'], 'can_access': edges['can_access'],
                      'has_role': edges['has_role'], 'lambda_has_role': edges['lambda_has_role'],
                      'lambdas': list(inv['lambdas'].values()),
                      'buckets': list(edges['buckets'].values()),
                      'grants_access_to': edges['grants_access_to'],
                      'calls_mcp': edges['calls_mcp'],
                      'permits': edges['permits'], 'applies_to': edges['applies_to'],
                      'forbids': edges['forbids'], 'delivers_to': edges['delivers_to'],
                      'can_call_tool': edges['can_call_tool'],
                      'cedar': {k: ({i: {kk: vv for kk, vv in p.items() if not kk.startswith('_')}
                                     for i, p in v.items()} if isinstance(v, dict) else v)
                                for k, v in cedar.items()}},
                     indent=2, default=str))


def export(event):
    """Read this run's inventory from the tables, derive the edges, write the node and edge CSVs into the ARIA
    export bucket, then mark resources that are no longer seen as removed. Returns written and triggerExport."""
    run = _run(event)
    store = _store()
    bucket = os.environ.get('EXPORT_BUCKET') or run.get('exportBucket', '')
    if not bucket:
        raise ValueError('EXPORT_BUCKET is required')
    prefix = os.environ.get('EXPORT_PREFIX', '')
    sm_arn = os.environ.get('EXPORT_STATE_MACHINE_ARN', '') or run.get('exportStateMachineArn', '')
    trigger = config.env_flag('TRIGGER_EXPORT', 'true') and bool(sm_arn)

    inv = merge_inventory(run, store)
    if inv['errors']:
        print(f"inventory errors (fail-soft): {json.dumps(inv['errors'])}")

    # Nothing matched the filters. Writing empty agent CSVs and triggering ARIA's export would reset the graph
    # and reload it with no agents at all, so refuse unless ALLOW_EMPTY=true. Nothing is marked removed.
    if not inv['runtimes'] and not inv['gateways'] and not config.env_flag('ALLOW_EMPTY'):
        warning = _empty_warning(inv, run['region'])
        print('*' * 78)
        print(f"WARNING: {warning}")
        print('*' * 78)
        result = {'warning': warning, 'namePrefix': config.NAME_PREFIX, 'tagKey': config.TAG_KEY,
                  'tagValue': config.TAG_VALUE, 'runtimesSeen': inv['seen']['runtimes'],
                  'gatewaysSeen': inv['seen']['gateways'], 'written': False, 'triggerExport': False,
                  'inventoryErrors': inv['errors']}   # e.g. unreadable tags leave every resource out
        store.finish_run(run['runId'], 'EMPTY', result)
        return result

    edges, registry, creds = build_graph(inv, run['homeAccount'], account_names(_run_accounts(run, store)))
    counts = _counts(inv, edges, registry)

    if config.env_flag('DRY_RUN'):
        _dry_run_dump(inv, edges, counts)
        result = {'dryRun': True, 'counts': counts, 'written': False, 'triggerExport': False,
                  'inventoryErrors': inv['errors']}
        store.finish_run(run['runId'], 'DRY_RUN', result)
        return result

    write_csvs(bucket, prefix, inv['runtimes'], inv['roles'], inv['gateways'], inv['targets'], edges, inv['cedar'],
               inv['identities'], inv['unused'], inv['lambdas'], registry, creds)

    removed = sweep_removed(run, inv, store)
    result = {'written': True, 'triggerExport': trigger, 'counts': counts, 'bucket': bucket, 'prefix': prefix,
              'markedRemoved': {k: v for k, v in removed.items() if v}, 'inventoryErrors': inv['errors']}
    store.finish_run(run['runId'], 'EXPORTED', result)
    return result


def start_aria_export(event):
    """Start AriaExportGraphStateMachine (it imports every CSV in the export bucket).

    ARIA's own schedules also run that state machine, and starting a second reset while an import is running
    fails with a 409 conflict. In that case we skip it: the CSVs are already in the bucket, and the next run (or
    ARIA's next export) will import them."""
    sm_arn = os.environ.get('EXPORT_STATE_MACHINE_ARN', '') or _run(event).get('exportStateMachineArn', '')
    if not sm_arn:
        return {'exportTriggered': False, 'exportSkipped': 'EXPORT_STATE_MACHINE_ARN is not set',
                'exportExecutionArn': None}
    skipped = export_already_running(sm_arn)
    if skipped:
        print(f"not starting the ARIA export: {skipped}")
        return {'exportTriggered': False, 'exportSkipped': skipped, 'exportExecutionArn': None}
    execution = clients.sfn.start_execution(stateMachineArn=sm_arn)['executionArn']
    print(f"started ARIA export state machine: {execution}")
    return {'exportTriggered': True, 'exportSkipped': '', 'exportExecutionArn': execution}


# ---- Lambda entry points ---------------------------------------------------------------

INVENTORY_STEPS = {
    'prepare': prepare,
    'batch': load_batch,
    'runtimes': inventory_runtimes,
    'gateways': inventory_gateways,
    'policies': inventory_policies,
    'credentials': inventory_credentials,
    'buckets': inventory_buckets,
    'registry': inventory_registry,
    'roles': inventory_roles,
    'unused': inventory_unused_access,
    'services': inventory_external_services,
}
EXPORT_STEPS = {
    'export': export,
    'start_aria_export': start_aria_export,
}


def _dispatch(table, event):
    step = (event or {}).get('step', '')
    fn = table.get(step)
    if fn is None:
        raise ValueError(f"unknown step {step!r}; this function runs {', '.join(sorted(table))}")
    result = fn(event or {})
    print(f"{step} complete: {json.dumps(result, default=str)}")
    return result


def inventory_handler(event, context):
    """Lambda entry point of the inventory function (read-only on the inventoried accounts)."""
    return _dispatch(INVENTORY_STEPS, event)


def export_handler(event, context):
    """Lambda entry point of the export function (writes the ARIA export bucket, starts the ARIA export)."""
    return _dispatch(EXPORT_STEPS, event)


def run_local(event=None):
    """Run every AidaStateMachine step in this process, in the state machine's order (for local runs and tests)."""
    event = event or {}
    # A local run is not a state machine execution, so there is no execution list to check.
    prep = prepare({'runId': event.get('runId') or f"local-{int(time.time())}", 'stateMachineArn': ''})
    base = {k: prep[k] for k in ('runId', 'region', 'homeAccount')}
    for n in prep['batches']:
        for a in load_batch({'step': 'batch', 'run': dict(base, batch=n)})['accounts']:
            account_run = dict(base, account=a['account'], roleArn=a['roleArn'])
            for step in PER_ACCOUNT_STEPS:
                INVENTORY_STEPS[step]({'step': step, 'run': account_run})
    for step in RUN_STEPS:
        INVENTORY_STEPS[step]({'step': step, 'run': prep})
    run = dict(prep, exportBucket=event.get('EXPORT_BUCKET', ''),
               exportStateMachineArn=event.get('EXPORT_STATE_MACHINE_ARN', ''))
    result = export({'step': 'export', 'run': run})
    if result.get('written') and result.get('triggerExport'):
        result.update(start_aria_export({'step': 'start_aria_export', 'run': run}))
    return result
