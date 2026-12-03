"""DynamoDB inventory. AidaStateMachine's inventory steps save what they collect here, and the export step
reads it back to build the graph.

There is one table per resource type, named <INVENTORY_TABLE_PREFIX><suffix> (see inventory.yaml):

  kind        table                 holds
  agents      Agents                agent runtimes (incl. their environment)
  gateways    Gateways              gateways; the gateway policy (policy engine + mode) of each one
  targets     GatewayTargets        gateway targets with their outbound auth
  roles       Roles                 IAM roles: execution roles, Lambda roles; trust policy and policy documents
  identities  Identities            agent (workload) identities of runtimes and gateways
  providers   CredentialProviders   outbound auth: OAuth2 / API key credential providers
  engines     PolicyEngines         policy engines the gateways are enforced by
  policies    CedarPolicies         Cedar policies (text and parsed form)
  services    ExternalServices      external services (SaaS behind credential providers, a Slack topic)
  registry    RegistryRecords       AWS Agent Registry records of the tracked agents
  buckets     Buckets               S3 data plane (tags, bucket policy)
  lambdas     Lambdas               Lambda functions behind gateway targets
  unused      UnusedFindings        IAM Access Analyzer unused-access findings of the roles
  runs        Runs                  one item per execution (id = run id) with the account count, the status
                                    of the run-wide steps and a summary; the run's account list, in batches
                                    of ACCOUNT_BATCH_SIZE (id = <run id>#batch#<n>); and one item per
                                    execution and account (id = <run id>#<account>) with the status of that
                                    account's steps. This way no item grows with the number of accounts
                                    (DynamoDB items are limited to 400 KB).

Every resource item has:
  id                          the resource ARN / id (partition key)
  account                     the account the resource lives in ('' for run-wide resources)
  <public node properties>    as String attributes (the graph property names), for browsing and querying
  data | datagz               the full node as JSON (gzipped binary when large). The export step reads this.
  firstSeen / lastSeen        ISO times; firstSeen is kept from the first run
  lastRunId                   the execution that last saw it (the export step reads only this run's items)
  active / removedAt          if a later complete run doesn't see the resource, it's kept with active=false

MemoryStore offers the same interface in memory, for local runs (collector.py without INVENTORY_TABLE_PREFIX).
"""

import base64
import gzip
import json
import os
import time

from aida import clients

TABLES = {
    'agents': 'Agents', 'gateways': 'Gateways', 'targets': 'GatewayTargets', 'roles': 'Roles',
    'identities': 'Identities', 'providers': 'CredentialProviders', 'engines': 'PolicyEngines',
    'policies': 'CedarPolicies', 'services': 'ExternalServices', 'registry': 'RegistryRecords',
    'buckets': 'Buckets', 'lambdas': 'Lambdas', 'unused': 'UnusedFindings', 'runs': 'Runs',
}
RESOURCE_KINDS = tuple(k for k in TABLES if k != 'runs')

# Bookkeeping attribute names. Node properties with these names aren't copied as attributes.
_BOOKKEEPING = {'id', 'account', 'data', 'datagz', 'firstSeen', 'lastSeen', 'lastRunId', 'active', 'removedAt'}
# DynamoDB items can be at most 400 KB. Above this size the JSON is stored gzipped.
_GZIP_ABOVE = 300_000
RUN_TTL_DAYS = 90

_override = None


def use(store):
    """Use this store from now on (a MemoryStore for local runs and tests). Pass None to go back to the store
    the environment selects."""
    global _override
    _override = store


def get_store():
    if _override is not None:
        return _override
    prefix = os.environ.get('INVENTORY_TABLE_PREFIX', '')
    if not prefix:
        raise ValueError('INVENTORY_TABLE_PREFIX is required (the DynamoDB inventory tables of inventory.yaml)')
    return DynamoStore(prefix)


def _now():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def _scalars(node):
    """Return the node's public plain-value properties as strings. Nested and private properties are only kept in data."""
    return {k: ('true' if v is True else 'false' if v is False else str(v)) for k, v in node.items()
            if not k.startswith('_') and k not in _BOOKKEEPING and isinstance(v, (str, int, float, bool))}


def _node_account(node, default):
    return str(node.get('accountid') or node.get('owneraccount') or default or '')


def _nodes(nodes):
    return list(nodes.values()) if isinstance(nodes, dict) else list(nodes)


# ---- run items ----
_STEP_ATTR = 'step_'   # attribute of an account's run item that holds one step's status: step_<step>


def _expires_at():
    return int(time.time()) + RUN_TTL_DAYS * 86400


def _split_key(key):
    """Split '<account>#<step>' into (account, step). A run-wide '<step>' gives ('', step)."""
    account, _, step = key.rpartition('#')
    return account, step


def _account_item(run_id, account):
    return f"{run_id}#{account}"   # '#' cannot occur in an execution name


def _account_ids(accounts):
    """Return the account ids from a list of account entries ({account, ...} dicts or plain ids)."""
    return [a['account'] if isinstance(a, dict) else str(a) for a in accounts or []]


def _batch_item(run_id, n):
    return f"{run_id}#batch#{n}"


def batches_of(accounts, size):
    """Split the account list, in order, into batches of at most `size` accounts."""
    return [accounts[i:i + size] for i in range(0, len(accounts), size)]


class _Base:
    """Logic shared by both stores. Subclasses implement _upsert, _scan_run, _scan_all, _mark_removed and the run-item calls."""

    def put(self, kind, run_id, nodes, now=None, account='', scalars=None):
        """Upsert nodes (a dict or a list, each with an 'id') as seen by this run. scalars is {node id: {attr: str}},
        extra String attributes for browsing that aren't part of the node."""
        now = now or _now()
        written = 0
        for node in _nodes(nodes):
            attrs = _scalars(node)
            attrs.update((scalars or {}).get(node['id'], {}))
            self._upsert(TABLES[kind], node['id'], _node_account(node, account), attrs,
                         json.dumps(node, default=str, separators=(',', ':')), run_id, now)
            written += 1
        return written

    def items(self, kind, run_id, account=None):
        """Return the nodes this run stored, as they were written, optionally for a single account."""
        return [json.loads(d) for d in self._scan_run(TABLES[kind], run_id, account)]

    def active(self, kind):
        """Return [(account, lastSeen, node)] for every item not marked removed. This is the current inventory,
        whichever run last saw each item. An account whose last read failed keeps its items from an earlier run."""
        return [(account, last_seen, json.loads(d)) for account, last_seen, d in self._scan_active(TABLES[kind])]

    def run_accounts(self, run_id):
        """Return the run's account list ([{account, roleArn, name}], in the order Prepare wrote it). It's read from
        the batch items, or from info['accounts'] when the run item holds the list itself."""
        info = self.get_run(run_id, accounts=False)['info']
        if 'accounts' in info:
            return info['accounts']
        return [a for batch in self._get_batches(run_id, int(info.get('batchCount') or 0)) for a in batch]

    def sweep(self, kind, run_id, now=None, keep_accounts=()):
        """Mark the items this run didn't see as removed (active=false, removedAt), except for items of the
        accounts in keep_accounts. An account whose inventory failed in this run keeps its items unchanged."""
        now = now or _now()
        removed = 0
        for item_id, account, last_run, active in self._scan_all(TABLES[kind]):
            if active and last_run != run_id and account not in keep_accounts:
                self._mark_removed(TABLES[kind], item_id, now)
                removed += 1
        return removed


class DynamoStore(_Base):
    def __init__(self, prefix, client=None):
        self.prefix, self._client = prefix, client

    @property
    def client(self):
        return self._client or clients.dynamodb

    def _table(self, suffix):
        return f"{self.prefix}{suffix}"

    # ---- resources ----

    def _upsert(self, suffix, item_id, account, attrs, data, run_id, now):
        names = {'#ac': 'account', '#ls': 'lastSeen', '#lr': 'lastRunId', '#act': 'active', '#fs': 'firstSeen',
                 '#rm': 'removedAt', '#d': 'data', '#dz': 'datagz'}
        values = {':acct': {'S': account}, ':now': {'S': now}, ':run': {'S': run_id}, ':t': {'BOOL': True}}
        sets = ['#ac = :acct', '#ls = :now', '#lr = :run', '#act = :t', '#fs = if_not_exists(#fs, :now)']
        if len(data) > _GZIP_ABOVE:
            values[':d'] = {'B': gzip.compress(data.encode())}
            sets.append('#dz = :d')
            removes = ['#rm', '#d']
        else:
            values[':d'] = {'S': data}
            sets.append('#d = :d')
            removes = ['#rm', '#dz']
        for i, (k, v) in enumerate(sorted(attrs.items())):
            names[f'#a{i}'] = k
            values[f':a{i}'] = {'S': v}
            sets.append(f'#a{i} = :a{i}')
        self.client.update_item(TableName=self._table(suffix), Key={'id': {'S': item_id}},
                                UpdateExpression='SET ' + ', '.join(sets) + ' REMOVE ' + ', '.join(removes),
                                ExpressionAttributeNames=names, ExpressionAttributeValues=values)

    def _scan(self, suffix, **kw):
        # Consistent reads: the export step must see what the inventory steps just wrote.
        for page in self.client.get_paginator('scan').paginate(TableName=self._table(suffix), ConsistentRead=True,
                                                               **kw):
            yield from page.get('Items', [])

    def _scan_run(self, suffix, run_id, account):
        names, values, flt = {'#lr': 'lastRunId', '#d': 'data', '#dz': 'datagz'}, {':run': {'S': run_id}}, '#lr = :run'
        if account is not None:
            names['#ac'] = 'account'
            values[':acct'] = {'S': account}
            flt += ' AND #ac = :acct'
        for it in self._scan(suffix, FilterExpression=flt, ProjectionExpression='#d, #dz',
                             ExpressionAttributeNames=names, ExpressionAttributeValues=values):
            if 'datagz' in it:
                raw = it['datagz']['B']
                raw = base64.b64decode(raw) if isinstance(raw, str) else raw
                yield gzip.decompress(raw).decode()
            elif 'data' in it:
                yield it['data']['S']

    def _scan_all(self, suffix):
        names = {'#i': 'id', '#ac': 'account', '#lr': 'lastRunId', '#act': 'active'}
        for it in self._scan(suffix, ProjectionExpression='#i, #ac, #lr, #act', ExpressionAttributeNames=names):
            yield (it['id']['S'], it.get('account', {}).get('S', ''), it.get('lastRunId', {}).get('S', ''),
                   it.get('active', {}).get('BOOL', True))

    def _scan_active(self, suffix):
        names, values = {'#act': 'active', '#ac': 'account', '#ls': 'lastSeen', '#d': 'data', '#dz': 'datagz'}, \
            {':t': {'BOOL': True}}
        for it in self._scan(suffix, FilterExpression='#act = :t', ProjectionExpression='#ac, #ls, #d, #dz',
                             ExpressionAttributeNames=names, ExpressionAttributeValues=values):
            if 'datagz' in it:
                raw = it['datagz']['B']
                raw = base64.b64decode(raw) if isinstance(raw, str) else raw
                data = gzip.decompress(raw).decode()
            elif 'data' in it:
                data = it['data']['S']
            else:
                continue
            yield it.get('account', {}).get('S', ''), it.get('lastSeen', {}).get('S', ''), data

    def _mark_removed(self, suffix, item_id, now):
        self.client.update_item(TableName=self._table(suffix), Key={'id': {'S': item_id}},
                                UpdateExpression='SET #act = :f, #rm = :now',
                                ExpressionAttributeNames={'#act': 'active', '#rm': 'removedAt'},
                                ExpressionAttributeValues={':f': {'BOOL': False}, ':now': {'S': now}})

    # ---- runs ----

    def start_run(self, run_id, info, now=None):
        now = now or _now()
        self.client.put_item(TableName=self._table(TABLES['runs']), Item={
            'id': {'S': run_id}, 'startedAt': {'S': now}, 'status': {'S': 'RUNNING'},
            'info': {'S': json.dumps(info, default=str)}, 'steps': {'M': {}},
            'expiresAt': {'N': str(_expires_at())}})

    def record_step(self, run_id, key, status):
        """Save the status of one step. A run-wide step ('<step>') goes on the run's item, and an account's step
        ('<account>#<step>') on the item for that run and account. Parallel steps update different attributes."""
        value = {':v': {'S': json.dumps(status, default=str)}}
        account, step = _split_key(key)
        if not account:
            self.client.update_item(TableName=self._table(TABLES['runs']), Key={'id': {'S': run_id}},
                                    UpdateExpression='SET #s.#k = :v',
                                    ExpressionAttributeNames={'#s': 'steps', '#k': key},
                                    ExpressionAttributeValues=value)
            return
        self.client.update_item(
            TableName=self._table(TABLES['runs']), Key={'id': {'S': _account_item(run_id, account)}},
            UpdateExpression='SET #k = :v, #r = :r, #ac = :ac, #exp = if_not_exists(#exp, :exp)',
            ExpressionAttributeNames={'#k': _STEP_ATTR + step, '#r': 'runId', '#ac': 'account', '#exp': 'expiresAt'},
            ExpressionAttributeValues=dict(value, **{':r': {'S': run_id}, ':ac': {'S': account},
                                                     ':exp': {'N': str(_expires_at())}}))

    def get_step(self, run_id, key):
        """Return the status of one step, or {} if it has none yet."""
        account, step = _split_key(key)
        if not account:
            return self.get_run(run_id, accounts=False)['steps'].get(key, {})
        it = self.client.get_item(TableName=self._table(TABLES['runs']),
                                  Key={'id': {'S': _account_item(run_id, account)}}, ConsistentRead=True).get('Item')
        value = (it or {}).get(_STEP_ATTR + step)
        return json.loads(value['S']) if value else {}

    def get_run(self, run_id, accounts=True):
        """Return {'info', 'steps': {'<step>' | '<account>#<step>': status}}. Account items are read for the accounts
        in info['accounts']. With accounts=False, only the run-wide steps are returned."""
        it = self.client.get_item(TableName=self._table(TABLES['runs']), Key={'id': {'S': run_id}},
                                  ConsistentRead=True).get('Item')
        if not it:
            raise ValueError(f"run {run_id} not found in {self._table(TABLES['runs'])}")
        info = json.loads(it['info']['S'])
        steps = {k: json.loads(v['S']) for k, v in it.get('steps', {}).get('M', {}).items()}
        if accounts:
            ids = (_account_ids(info['accounts']) if 'accounts' in info else
                   _account_ids(a for b in self._get_batches(run_id, int(info.get('batchCount') or 0)) for a in b))
            for item in self._batch_get([_account_item(run_id, a) for a in ids]):
                account = item['account']['S']
                for attr, v in sorted(item.items()):
                    if attr.startswith(_STEP_ATTR):
                        steps[f"{account}#{attr[len(_STEP_ATTR):]}"] = json.loads(v['S'])
        return {'info': info, 'steps': steps}

    # ---- the run's account list, in batches ----

    def put_accounts(self, run_id, batches):
        """Store the run's account list as batch items <run id>#batch#<n> (BatchWriteItem, 25 items per call,
        retrying unprocessed items)."""
        table = self._table(TABLES['runs'])
        expires = str(_expires_at())
        requests = [{'PutRequest': {'Item': {'id': {'S': _batch_item(run_id, n)}, 'runId': {'S': run_id},
                                             'batch': {'N': str(n)}, 'expiresAt': {'N': expires},
                                             'accounts': {'S': json.dumps(batch, separators=(',', ':'))}}}}
                    for n, batch in enumerate(batches)]
        for i in range(0, len(requests), 25):
            pending, tries = requests[i:i + 25], 0
            while pending:
                resp = self.client.batch_write_item(RequestItems={table: pending})
                pending = resp.get('UnprocessedItems', {}).get(table, [])
                if pending:
                    tries += 1
                    if tries > 8:
                        raise RuntimeError(f"{len(pending)} account batches of {table} stayed unprocessed")
                    time.sleep(min(2.0, 0.05 * 2 ** tries))

    def get_batch(self, run_id, n):
        it = self.client.get_item(TableName=self._table(TABLES['runs']), Key={'id': {'S': _batch_item(run_id, n)}},
                                  ConsistentRead=True).get('Item')
        if not it:
            raise ValueError(f"batch {n} of run {run_id} not found in {self._table(TABLES['runs'])}")
        return json.loads(it['accounts']['S'])

    def _get_batches(self, run_id, count):
        items = self._batch_get([_batch_item(run_id, n) for n in range(count)])
        if len(items) != count:
            raise ValueError(f"run {run_id}: {len(items)} of its {count} account batches found")
        return [json.loads(it['accounts']['S']) for it in sorted(items, key=lambda it: int(it['batch']['N']))]

    def _batch_get(self, ids):
        """Return the Runs items that exist for these ids, sorted by id (consistent BatchGetItem, 100 keys per
        call, retrying unprocessed keys)."""
        table = self._table(TABLES['runs'])
        keys = [{'id': {'S': i}} for i in ids]
        found = []
        for i in range(0, len(keys), 100):
            pending, tries = keys[i:i + 100], 0
            while pending:
                resp = self.client.batch_get_item(RequestItems={table: {'Keys': pending, 'ConsistentRead': True}})
                found.extend(resp.get('Responses', {}).get(table, []))
                pending = resp.get('UnprocessedKeys', {}).get(table, {}).get('Keys', [])
                if pending:
                    tries += 1
                    if tries > 8:
                        raise RuntimeError(f"{len(pending)} run items of {table} stayed unprocessed")
                    time.sleep(min(2.0, 0.05 * 2 ** tries))
        return sorted(found, key=lambda it: it['id']['S'])

    def finish_run(self, run_id, status, summary, now=None):
        self.client.update_item(TableName=self._table(TABLES['runs']), Key={'id': {'S': run_id}},
                                UpdateExpression='SET #st = :st, #fa = :now, #su = :su',
                                ExpressionAttributeNames={'#st': 'status', '#fa': 'finishedAt', '#su': 'summary'},
                                ExpressionAttributeValues={':st': {'S': status}, ':now': {'S': now or _now()},
                                                           ':su': {'S': json.dumps(summary, default=str)}})


class MemoryStore(_Base):
    """The same tables, held in memory. Values round-trip through JSON, as they do with DynamoStore."""

    def __init__(self):
        self.tables = {suffix: {} for suffix in TABLES.values()}
        self.runs = {}
        self.batches = {}

    def _upsert(self, suffix, item_id, account, attrs, data, run_id, now):
        row = self.tables[suffix].setdefault(item_id, {'id': item_id, 'firstSeen': now})
        row.pop('removedAt', None)
        row.update(attrs)
        row.update(account=account, lastSeen=now, lastRunId=run_id, active=True, data=data)

    def _scan_run(self, suffix, run_id, account):
        for row in self.tables[suffix].values():
            if row.get('lastRunId') == run_id and (account is None or row.get('account') == account):
                yield row['data']

    def _scan_all(self, suffix):
        for row in list(self.tables[suffix].values()):
            yield row['id'], row.get('account', ''), row.get('lastRunId', ''), row.get('active', True)

    def _scan_active(self, suffix):
        for row in list(self.tables[suffix].values()):
            if row.get('active', True):
                yield row.get('account', ''), row.get('lastSeen', ''), row['data']

    def put_accounts(self, run_id, batches):
        for n, batch in enumerate(batches):
            self.batches[(run_id, n)] = json.loads(json.dumps(batch))

    def get_batch(self, run_id, n):
        if (run_id, n) not in self.batches:
            raise ValueError(f"batch {n} of run {run_id} not found")
        return json.loads(json.dumps(self.batches[(run_id, n)]))

    def _get_batches(self, run_id, count):
        return [self.get_batch(run_id, n) for n in range(count)]

    def _mark_removed(self, suffix, item_id, now):
        self.tables[suffix][item_id].update(active=False, removedAt=now)

    def start_run(self, run_id, info, now=None):
        self.runs[run_id] = {'info': json.loads(json.dumps(info, default=str)), 'steps': {}, 'status': 'RUNNING'}

    def record_step(self, run_id, key, status):
        self.runs[run_id]['steps'][key] = json.loads(json.dumps(status, default=str))

    def get_step(self, run_id, key):
        return json.loads(json.dumps(self.runs[run_id]['steps'].get(key, {})))

    def get_run(self, run_id, accounts=True):
        run = self.runs.get(run_id)
        if run is None:
            raise ValueError(f"run {run_id} not found")
        steps = {k: v for k, v in run['steps'].items() if accounts or '#' not in k}
        return json.loads(json.dumps({'info': run['info'], 'steps': steps}))

    def finish_run(self, run_id, status, summary, now=None):
        self.runs[run_id].update(status=status, summary=json.loads(json.dumps(summary, default=str)))
