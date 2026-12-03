"""AgentCore escalation detector: the Lambda entry point.

It tells you when one of your agents has gained more access than you allowed, for example
admin-level access.

Each time it's triggered (by a CloudTrail IAM or AgentCore control-plane change, a schedule,
or a manual invoke) it:

  1. finds the agents, their execution roles and the delegation edges between them,
     using the ARIA add-on collector (collector.py, which deploy.sh copies next to this
     file). It reads the AWS APIs directly and never queries Neptune.
  2. builds a snapshot (see DESIGN.md) and checks it against the operator's limits
     (policy.json) using the engine (engine.py).
  3. compares the findings with the previous run (stored in S3) and, for new findings only,
     publishes an SNS alert describing the chain and who or what triggered it.
  4. writes CloudWatch metrics, even when it found no agents, so template.yaml can alarm when
     the detector can't see anything. It also writes the state and findings-latest.json to S3.
     Nothing is written to the graph; the graph's findings come only from IAM Access Analyzer.

When a read fails (another account, a role policy, a bucket, a gateway, Cedar policies, the registry),
earlier findings that depend on the missing data are kept rather than resolved (see merge_state).

Config (environment variables):
  STATE_BUCKET             (required unless DRY_RUN) S3 bucket for detector/state.json and
                           detector/findings-latest.json
  ALERT_TOPIC_ARN          SNS topic for e-mail alerts (without one no alert is sent, but findings are still recorded)
  CHAT_TOPIC_ARN           optional SNS topic of the shared Slack integration (deploy/slack.yaml)
  POLICY_FILE              path of the bundled policy (default: policy.json next to this file)
  POLICY_S3_KEY            key in the state bucket of a policy that overrides the bundled one. It's read on
                           every run, so limits can change without a redeploy (default detector/policy.json;
                           "" means bundled only). Only a missing override falls back to the bundled policy.
                           An override that can't be read or isn't valid fails the run, leaving the state as is.
  DISPLAY_STRIP_PREFIX / DISPLAY_ACCOUNT_SUFFIX / BUCKET_INVENTORY / BUCKET_SCOPE /
  DATASET_BUCKETS          display names and the S3 bucket inventory (collector settings; see collector.py).
                           policy.json can name an agent by its display name ("Research-Prod", including its
                           account name) or by its plain name ("Research", meaning every agent with that name).
  AGENTCORE_NAME_PREFIX    only watch agents whose runtime name starts with this (collector setting;
                           default "", meaning every runtime)
  ACCOUNT_SCOPE            "organization" (default): this account is read live and every other account comes
                           from the collector's inventory tables; "account": this account only, read live
  INVENTORY_TABLE_PREFIX   (organization) prefix of the collector's DynamoDB inventory tables (default
                           AriaAgentCore)
  INVENTORY_MAX_AGE_HOURS  (organization) warn when the newest inventory item is older than this (default 26)
  ARIA_ACCOUNTS_TABLE      (organization) ARIA-gv's account table (default AriaIdCAccounts). Its account names
                           are used in the display names of agents in other accounts.
  DRY_RUN                  "1": print the snapshot and findings without writing or sending anything
"""

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

import boto3
from botocore.config import Config

try:
    import collector
except ImportError:  # local runs from the repo: the add-on sits next to the detector
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    '..', '..', 'agentcore-identity-addon', 'src'))
    import collector
import engine

BOTO_CONFIG = Config(retries={'max_attempts': 10, 'mode': 'adaptive'})

STATE_KEY = 'detector/state.json'
LATEST_KEY = 'detector/findings-latest.json'
METRIC_NAMESPACE = 'AgentCoreIdentity'
MAX_ALERT_FINDINGS = 40          # keep the SNS body well under the 256 KB limit
MAX_LISTED_ERRORS = 10           # read errors listed in the warnings (all of them are in the log)

# AWS clients are created lazily and cached here, so tests can replace them
# (handler._CLIENTS['sns'] = FakeSns()) without touching boto3.
_CLIENTS = {}


def _client(name):
    if name not in _CLIENTS:
        _CLIENTS[name] = boto3.client(name, config=BOTO_CONFIG)
    return _CLIENTS[name]


def _env_true(name):
    return os.environ.get(name, '').strip().lower() in ('1', 'true', 'yes')


def _now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.strftime('%Y-%m-%dT%H:%M:%SZ')


# ---- trigger parsing ------------------------------------------------------------

def parse_time(value):
    """Parse a CloudTrail / EventBridge timestamp into an aware datetime (None if unparsable)."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    for fmt in ('%Y-%m-%dT%H:%M:%S%z', '%Y-%m-%dT%H:%M:%S.%f%z'):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            pass
    try:
        dt = datetime.fromisoformat(text)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def parse_trigger(event):
    """Classify the invocation.

    Returns {'type': 'baseline'|'change'|'schedule'|'manual', ...}. A 'change' trigger carries
    eventName, eventSource, actor (userIdentity.arn), eventTime and, when present, the changed
    resource name and errorCode of the CloudTrail event.
    """
    event = event if isinstance(event, dict) else {}
    baseline = event.get('baseline')
    if baseline is True or (isinstance(baseline, str) and baseline.lower() in ('1', 'true', 'yes')):
        return {'type': 'baseline'}
    detail = event.get('detail')
    if isinstance(detail, dict) and detail.get('eventName'):
        ident = detail.get('userIdentity') or {}
        params = detail.get('requestParameters') or {}
        trig = {
            'type': 'change',
            'eventName': str(detail['eventName']),
            'eventSource': str(detail.get('eventSource') or ''),
            'actor': str(ident.get('arn') or ident.get('principalId') or ident.get('invokedBy')
                         or ident.get('type') or 'unknown'),
            'eventTime': str(detail.get('eventTime') or event.get('time') or ''),
        }
        for key in ('roleName', 'policyArn', 'agentRuntimeId', 'gatewayIdentifier', 'name'):
            if isinstance(params.get(key), str):
                trig['resource'] = params[key]
                break
        if detail.get('errorCode'):
            trig['errorCode'] = str(detail['errorCode'])
        return trig
    if (event.get('source') == 'aws.events' or event.get('detail-type') == 'Scheduled Event'
            or event.get('trigger') == 'schedule'):
        return {'type': 'schedule'}
    return {'type': 'manual'}


def detection_latency(trigger, now=None):
    """Return the seconds between the CloudTrail eventTime and now, or None if this isn't a change event."""
    if trigger.get('type') != 'change':
        return None
    when = parse_time(trigger.get('eventTime'))
    if when is None:
        return None
    return max(0, int(((now or _now()) - when).total_seconds()))


# ---- discovery + snapshot -------------------------------------------------------

def _read_live(entry, region):
    """Read what one account holds through the AWS APIs (for the home account, with the function's own role)."""
    acct = entry['account']
    cli = collector.AccountClients(entry['roleArn'], region)
    ac, iam_cli = cli.client('bedrock-agentcore-control'), cli.client('iam')
    found = collector.discover(ac, region, acct)
    buckets, bucket_errors = collector.collect_buckets(cli.client('s3'), acct)
    return {'clients': cli, 'iam': iam_cli, 'found': found, 'buckets': buckets, 'bucketErrors': bucket_errors}


# The inventory tables the detector reads. The others hold data it doesn't use: identities, credential providers,
# external services, Lambda functions and unused-access findings.
STORED_KINDS = ('agents', 'roles', 'gateways', 'targets', 'engines', 'policies', 'buckets', 'registry')


def _parse_seen(value):
    when = parse_time(value)
    return when.astimezone(timezone.utc) if when else None


def stored_inventory(home, now=None):
    """Load the other accounts' share of the collector's inventory: every item in its DynamoDB tables
    (INVENTORY_TABLE_PREFIX) that isn't marked removed and isn't from the home account, in the shape of the
    merged inventory (collector.inventory_from_items). Returns (inv, warning), where warning describes an
    inventory that's empty or older than INVENTORY_MAX_AGE_HOURS, or is None. Raises if a table can't be read,
    because otherwise the other accounts' agents would look as if they had gone."""
    store = collector.get_store()
    items, newest = {}, None
    for kind in STORED_KINDS:
        items[kind] = []
        for account, last_seen, node in store.active(kind):
            seen = _parse_seen(last_seen)
            if seen and (newest is None or seen > newest):
                newest = seen
            if account != home:
                items[kind].append(node)
    inv = collector.inventory_from_items(items, None, home)
    max_age = float(os.environ.get('INVENTORY_MAX_AGE_HOURS', '26'))
    if newest is None:
        return inv, ("the collector's inventory tables hold no items, so only this account was watched; "
                     "run AidaStateMachine")
    age = ((now or _now()) - newest).total_seconds() / 3600
    if age > max_age:
        return inv, (f"the collector's inventory is {age:.0f} hours old (newest item {_iso(newest)}), so the "
                     "other accounts are watched as they were then; check the AidaStateMachine runs")
    return inv, None


def discover_all():
    """Discover the agents the detector watches.

    With ACCOUNT_SCOPE=account, only this account is read, through the AWS APIs. With ACCOUNT_SCOPE=organization,
    this account is read the same way (its own CloudTrail events trigger the detector, so its changes show up
    within seconds), plus every other account in the organization as the collector last saw it
    (stored_inventory). A change in another account shows up after the next AidaStateMachine run. Account names
    from ARIA-gv's account table are used in the display names of agents in other accounts.

    Returns {'runtimes', 'roles', 'edges', 'account', 'region', 'failedAccounts', 'gateways', 'targets',
    'cedar', 'readErrors', 'registryError', 'inventoryWarning'}. As well as the agents, it reads the gateways,
    their Cedar policies and the S3 buckets (tags and bucket policies), so the data-reach rules can see which
    agent can touch which classified bucket. This account, the account table and the inventory tables must be
    readable, or the run fails. readErrors lists the live reads the collector couldn't make ({kind, account,
    resource, error}, see aida.util.read_error). registryError is the Agent Registry read error (None if it was
    read or the integration is off). inventoryWarning is the warning from stored_inventory.
    """
    import botocore  # noqa: F401  (log versions like the collector does)
    print(f"boto3 {boto3.__version__} botocore {botocore.__version__}")
    collector.SEEN['runtimes'] = collector.SEEN['gateways'] = 0  # module state survives warm starts

    region = collector.agentcore.meta.region_name
    account = collector.sts.get_caller_identity()['Account']
    organization = collector.config.account_scope() == 'organization'
    names = collector.organization_accounts() if organization else {}

    live = _read_live({'account': account, 'roleArn': ''}, region)
    runtimes, roles, gateways, targets, cedar, _ident, errors = live['found']
    home_roles = dict(roles)
    buckets = dict(live['buckets'])
    errors = list(errors) + list(live['bucketErrors'])
    stored_records, inventory_warning = {}, None
    if organization:
        inv, inventory_warning = stored_inventory(account)
        runtimes.update(inv['runtimes'])
        roles.update(inv['roles'])            # with their policy documents, as the collector read them
        gateways.update(inv['gateways'])
        targets.extend(inv['targets'])
        cedar['engines'].update(inv['cedar']['engines'])
        cedar['policies'].update(inv['cedar']['policies'])
        cedar['enforced_by'].extend(inv['cedar']['enforced_by'])
        buckets.update(inv['buckets'])
        stored_records = inv['registry']['records']
        print(f"from the inventory tables: {len(inv['runtimes'])} runtimes and {len(inv['gateways'])} gateways of "
              "other accounts")

    # Use the same display names as the collector, and so the graph.
    for row in runtimes.values():
        row['basename'] = collector._strip_project_prefix(row['name'])   # policy.json can use this (no account suffix)
        row['name'] = collector._display_name(row['name'], row['accountid'], account, names)
    for g in gateways.values():
        g['name'] = collector._gateway_display_name(g['name'])

    errors.extend(collector.enrich_roles(home_roles, {account: live['iam']}))   # the stored roles carry theirs
    roles.update(home_roles)
    edges = collector.derive_edges(runtimes, roles, gateways, targets, None, None, buckets, cedar)
    # Registry status needs every account's nodes, so it runs after the merge. This account's registries are read
    # live, and the other accounts' records come from the inventory (the best status wins; a tie goes to this account).
    records, reg_error = collector.collect_registry(region, accounts=[live['clients']])
    if reg_error != 'disabled':
        for src, rec in stored_records.items():
            if collector._better(rec, records.get(src)):
                records[src] = rec
    collector.apply_registry(runtimes, gateways, records, reg_error)
    return {'runtimes': runtimes, 'roles': roles, 'edges': edges, 'account': account,
            'region': region, 'failedAccounts': [], 'gateways': gateways, 'targets': targets,
            'cedar': cedar, 'readErrors': errors,
            'registryError': None if reg_error == 'disabled' else reg_error,
            'inventoryWarning': inventory_warning}


def _as_list(value):
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple, set)) else [value]


def normalise_statements(policies):
    """Flatten collector policy entries ({name, kind, document}) into engine statements.

    actions and resources are always lists. The engine doesn't model NotAction/NotResource, so an
    Allow that uses them is widened to '*'. That errs on the safe side, since it can only add a
    finding, never hide one. A Deny that uses them is dropped, since it could only have removed
    access. Conditions aren't modelled either.
    """
    out = []
    for pol in policies or []:
        doc = (pol or {}).get('document') or {}
        for stmt in _as_list(doc.get('Statement')):
            if not isinstance(stmt, dict):
                continue
            effect = stmt.get('Effect')
            if effect not in ('Allow', 'Deny'):
                continue
            if effect == 'Deny' and ('NotAction' in stmt or 'NotResource' in stmt):
                continue
            actions = ['*'] if 'NotAction' in stmt else [str(a) for a in _as_list(stmt.get('Action'))]
            resources = ['*'] if 'NotResource' in stmt else [str(r) for r in _as_list(stmt.get('Resource'))]
            out.append({'effect': effect, 'actions': actions, 'resources': resources})
    return out


def build_snapshot(runtimes, roles, edges, gateways=None, targets=None):
    """Build the engine snapshot (DESIGN.md) from the collector structures.

    Returns (snapshot, name_by_arn, unreadable). name_by_arn maps runtime ARN to agent name.
    unreadable lists agents whose role came back with no policies. An agent role always has some,
    so a role like that is treated as unread rather than harmless.

    Agents are keyed by display name. Display names aren't always unique (DisplayAccountSuffix never or
    aliased, or two projects whose names reduce to the same thing), so any runtime that shares its display
    name with another is named "<display name> (<runtime id>)" instead. Otherwise the last one would replace
    the others and hide their roles. Its plain name is kept as baseName, so a policy.json entry under the
    plain name still applies to it.

    Data plane (all optional, built from edges, gateways and targets): snapshot['resources'] lists each
    inventoried bucket with its class, account and dataset. Each agent gets 'buckets' (its own role's
    data-access edges, with expanded wildcards marked), 'toolCalls' (gateway tools that Cedar permits,
    with their dataset limit and the agent behind the tool) and 'mcpServers'.
    """
    gateways, targets = gateways or {}, targets or {}
    sharing = {}
    for rt in runtimes.values():
        sharing.setdefault(rt['name'], []).append(rt['id'])
    name_by_arn = {rt['id']: (f"{rt['name']} ({rt.get('runtimeid') or rt['id']})" if len(sharing[rt['name']]) > 1
                              else rt['name']) for rt in runtimes.values()}
    agents, unreadable = {}, []
    names_by_role = {}
    for rt in runtimes.values():
        name = name_by_arn[rt['id']]
        role = roles.get(rt.get('executionrolearn') or '') or {}
        policies = role.get('_policies') or []
        if not policies:
            unreadable.append(name)
        agents[name] = {'account': rt.get('accountid', ''),
                        'statements': normalise_statements(policies),
                        'registryStatus': rt.get('registrystatus', '')}
        base = rt.get('basename') or rt['name']
        if base != name:
            agents[name]['baseName'] = base
        if rt.get('executionrolearn'):
            names_by_role.setdefault(rt['executionrolearn'], []).append(name)

    delegations, seen = [], set()
    for e in edges.get('delegates', []):
        src, dst = name_by_arn.get(e.get('from')), name_by_arn.get(e.get('to'))
        if not src or not dst or src == dst or (src, dst) in seen:
            continue
        seen.add((src, dst))
        delegations.append({'from': src, 'to': dst, 'via': e.get('viapolicy', '') or ''})

    denied, seen = [], set()
    for e in edges.get('denies', []):
        dst = name_by_arn.get(e.get('to'))
        for src in names_by_role.get(e.get('from'), []):
            if dst and src != dst and (src, dst) not in seen:
                seen.add((src, dst))
                denied.append({'from': src, 'to': dst})

    # In IAM an explicit Deny wins over an Allow. The collector derives the two edges separately, so a
    # delegation that also has a DENIES edge isn't an effective grant. Drop it, or the engine (which
    # treats every delegation as effective) would report a chain that can't actually happen.
    blocked = {(d['from'], d['to']) for d in denied}
    delegations = [d for d in delegations if (d['from'], d['to']) not in blocked]

    snapshot = {'agents': agents, 'delegations': delegations, 'denied': denied}

    # ---- data plane ----
    bucket_nodes = edges.get('buckets') or {}
    if bucket_nodes:
        snapshot['resources'] = {
            b['name']: {'class': str(b.get('dataclassification') or '').strip().lower(),
                        'account': b.get('owneraccount', ''), 'dataset': str(b.get('dataset') or '')}
            for b in bucket_nodes.values()}
    seen_buckets = {}
    for e in edges.get('can_access', []):
        b = bucket_nodes.get(e.get('to'))
        if not b or not collector.covers_s3_data(e.get('actions', '')):
            continue
        for agent in names_by_role.get(e.get('from'), []):
            via = 'expansion' if e.get('expanded') == 'true' else 'direct'
            seen_buckets.setdefault(agent, {})[b['name']] = via
    for agent, found in seen_buckets.items():
        agents[agent]['buckets'] = [{'bucket': n, 'via': v} for n, v in sorted(found.items())]
    target_by_id = {t['id']: t for t in targets}
    for e in edges.get('can_call_tool', []):
        t = target_by_id.get(e.get('to')) or {}
        gw = gateways.get(t.get('gatewayarn')) or {}
        backing = name_by_arn.get(t.get('runtimearn') or '', '')
        call = {'target': t.get('name') or e.get('to', ''), 'gateway': gw.get('name') or t.get('gatewayarn', ''),
                'dataset': e.get('dataset', '*'), 'backingAgent': backing}
        for agent in names_by_role.get(e.get('from'), []):
            agents[agent].setdefault('toolCalls', []).append(call)
    prefix = 'external-service:mcp:'
    for e in edges.get('calls_mcp', []):
        agent, to = name_by_arn.get(e.get('from')), str(e.get('to', ''))
        if agent and to.startswith(prefix):
            hosts = agents[agent].setdefault('mcpServers', [])
            if to[len(prefix):] not in hosts:
                hosts.append(to[len(prefix):])
    return snapshot, name_by_arn, sorted(set(unreadable))


# ---- state in S3 ----------------------------------------------------------------

def read_state(bucket):
    """Return the previous {finding_id: finding} dict, or None when no state exists yet."""
    s3 = _client('s3')
    try:
        body = s3.get_object(Bucket=bucket, Key=STATE_KEY)['Body'].read()
    except Exception as e:
        code = (getattr(e, 'response', None) or {}).get('Error', {}).get('Code', '')
        if code in ('NoSuchKey', '404', 'NotFound'):
            return None
        raise
    try:
        findings = json.loads(body).get('findings')
        return findings if isinstance(findings, dict) else None
    except (ValueError, AttributeError):
        # Treat an unreadable state as empty, so findings alert again rather than going quiet.
        print('WARNING: state.json is not valid JSON; treating the previous state as empty')
        return None


def _put_json(bucket, key, obj):
    _client('s3').put_object(Bucket=bucket, Key=key, ContentType='application/json',
                             Body=json.dumps(obj, indent=2, sort_keys=True, default=str).encode('utf-8'))
    print(f"wrote s3://{bucket}/{key}")


def write_state(bucket, findings_by_id, now):
    _put_json(bucket, STATE_KEY, {'findings': findings_by_id, 'updatedAt': _iso(now)})


def write_latest(bucket, findings, trigger, now, extra=None):
    doc = {'generatedAt': _iso(now), 'trigger': trigger, 'findings': findings}
    doc.update(extra or {})
    _put_json(bucket, LATEST_KEY, doc)


def _depends_on(finding):
    """Return the inventory items a finding was computed from: the agents on its chain, the gateway of each
    gateway hop and, for a data finding, its bucket. MCP hosts aren't read from AWS, so they're not included."""
    chain = list(finding.get('chain') or [finding.get('agent')])
    if finding.get('rule') == 'unregistered_mcp_server':
        chain = chain[:-1]
    return {engine.hop_gateway(c) or c for c in chain if c}


def unread_items(disc, name_by_arn):
    """Work out what this run's failed reads leave unknown. Returns (names, partial).

    names   : agents whose execution role wasn't fully read, buckets whose tags or policy weren't read,
              and gateways whose details (the policy engine) or Cedar policies weren't read.
    partial : set when part of the inventory wasn't listed at all: another account, an account's bucket
              list, a runtime or gateway left out because the tag filter couldn't read its tags, or a read
              error that doesn't name a single agent, bucket or gateway.
    disc is the discover_all result, and name_by_arn maps runtime ARN to agent name (from build_snapshot).
    """
    agents_of_role = {}
    for rt in disc['runtimes'].values():
        agents_of_role.setdefault(rt.get('executionrolearn') or '', []).append(name_by_arn[rt['id']])
    gateways = disc.get('gateways') or {}
    enforced_by = (disc.get('cedar') or {}).get('enforced_by') or []
    names, partial = set(), bool(disc['failedAccounts'])
    for err in disc.get('readErrors') or []:
        kind, resource, account = err.get('kind'), str(err.get('resource') or ''), err.get('account')
        pinned = set()
        if kind == 'roles':
            # the role ARN, optionally followed by the policy being read. A managed policy ARN doesn't name a role,
            # so in that case it's every agent whose role is in that account
            pinned = set(agents_of_role.get(resource.split(' ')[0]) or
                         [n for role, ns in agents_of_role.items() if role.split(':')[4:5] == [account] for n in ns])
        elif kind == 'buckets' and ':::' in resource:
            pinned = {resource.split(':::', 1)[1]}
        elif kind == 'gateways' and resource in gateways:
            pinned = {gateways[resource]['name']}
        elif kind == 'cedar':
            # the gateways enforced by the engine that wasn't read (or one of its policies, <engine>/policy/<id>),
            # or by every engine in the account if the engine list itself couldn't be read
            for e in enforced_by:
                engine_list = resource == 'ListPolicyEngines' and e['from'].split(':')[4] == account
                if e['from'] in gateways and (engine_list or resource == e['to']
                                              or resource.startswith(e['to'] + '/policy/')):
                    pinned.add(gateways[e['from']]['name'])
        if pinned:
            names |= pinned
        else:
            partial = True
    return names, partial


def merge_state(previous, current, uncertain=(), seen=None, registry_unknown=()):
    """Return the findings to remember after this run, as {id: finding}.

    Usually that's just the current findings. When this run couldn't read everything, a previous finding that
    might still hold is kept rather than resolved. That way a read problem doesn't resolve the finding now and
    then make it alert as new on the next good run:
      uncertain       : agents, buckets and gateways that weren't fully read (unread_items). A previous
                        finding that depends on one of them is kept.
      seen            : None when the whole inventory was listed. Otherwise (unread_items partial) it's the
                        agents, buckets and gateways this run did see, and a previous finding that depends on
                        anything else is kept.
      registry_unknown: agents whose registry status is UNKNOWN because the Agent Registry couldn't be read
                        (unapproved_agent skips them). A previous unapproved_agent finding for one of them is
                        kept. An agent whose record was read this run isn't in this set, so its finding
                        resolves normally.
    """
    merged = {f['id']: f for f in current}
    for fid, f in (previous or {}).items():
        if fid in merged:
            continue
        parts = _depends_on(f)
        if (parts & set(uncertain) or (seen is not None and parts - set(seen))
                or (f.get('rule') == 'unapproved_agent' and f.get('agent') in registry_unknown)):
            merged[fid] = f
    return merged


# ---- alert ----------------------------------------------------------------------
# The trigger fields come from the event, and the finding text from resource names and runtime environments, so
# neither is trusted when building the alert text.

_CONTROL_CHARS = re.compile(r'[\x00-\x1f\x7f]')


def _plain(value):
    """Put untrusted text on one line by turning control characters into spaces. A newline could start a line
    that looks as if the detector wrote it."""
    return _CONTROL_CHARS.sub(' ', str(value))


def _md(value):
    """Make untrusted text safe for Slack markdown: apply _plain, escape & and <, and replace backticks. Slack reads <...> as a
    mention or a link (<!channel>, <https://...|text>) and &...; as an entity, and a backtick would end a code span.
    A > without a matching < is plain text, so the chain arrows (->) still read correctly."""
    return _plain(value).replace('&', '&amp;').replace('<', '&lt;').replace('`', "'")


def _chain_text(finding):
    chain = finding.get('chain') or [finding.get('agent', '?')]
    return ' -> '.join(str(c) for c in chain)


def alert_subject(new):
    return f"[AgentCore ESCALATION] {len(new)} new finding(s)"


def describe_trigger(trigger, latency):
    kind = trigger.get('type')
    if kind == 'change':
        source = _plain(trigger.get('eventSource') or 'unknown source')
        lines = [f"Triggered by: {_plain(trigger.get('eventName'))} ({source})",
                 f"  Who:        {_plain(trigger.get('actor'))}"]
        if trigger.get('resource'):
            lines.append(f"  Resource:   {_plain(trigger['resource'])}")
        lines.append(f"  Event time: {_plain(trigger.get('eventTime') or 'unknown')}")
        if latency is not None:
            lines.append(f"  Detection latency: {latency} seconds (alert time minus event time)")
        if trigger.get('errorCode'):
            lines.append(f"  Note: the change event reported error {_plain(trigger['errorCode'])}")
        return lines
    if kind == 'schedule':
        return ['Triggered by: scheduled safety-net scan (no change event; the change was found by polling)']
    if kind == 'baseline':
        return ['Triggered by: baseline run']
    return ['Triggered by: manual invocation']


def alert_body(new, active, trigger, latency, account='', region=''):
    crit = sum(1 for f in new if f.get('severity') == 'critical')
    ordered = sorted(new, key=engine._sort_key)
    lines = ['AgentCore identity escalation detector',
             f"{len(new)} new finding(s) ({crit} critical). {len(active)} finding(s) active in total.",
             '']
    lines += describe_trigger(trigger, latency)
    lines.append('')
    for i, f in enumerate(ordered[:MAX_ALERT_FINDINGS], 1):
        lines += [f"{i}. [{str(f.get('severity', '')).upper()}] {f.get('rule')}",
                  f"   Chain:  {_plain(_chain_text(f))}",
                  f"   Detail: {_plain(f.get('detail', ''))}"]
    if len(ordered) > MAX_ALERT_FINDINGS:
        lines.append(f"... and {len(ordered) - MAX_ALERT_FINDINGS} more (see detector/findings-latest.json)")
    lines += ['',
              'These findings exceed the limits in the detector policy (policy.json). If a finding is',
              'intended, add it to "acknowledged" in the policy and redeploy; otherwise remove the grant.']
    if account or region:
        lines.append(f"Account {account or '?'}, region {region or '?'}.")
    return '\n'.join(lines)


# Amazon Q Developer in chat applications (Slack / Teams) drops SNS messages that aren't an AWS
# service event or in its custom-notification format ("Event received is not supported"). The limits
# below are the documented ones for that format.
CHAT_TITLE_MAX, CHAT_DESCRIPTION_MAX, CHAT_STEP_MAX, CHAT_KEYWORD_MAX = 250, 8000, 350, 75
_SEVERITY_MARK = {'critical': ':rotating_light:', 'high': ':warning:', 'medium': ':bell:', 'low': ':information_source:'}


def _clip(text, limit):
    text = str(text)
    return text if len(text) <= limit else text[:limit - 3] + '...'


def alert_chat_payload(new, active, trigger, latency, account='', region=''):
    """Build the alert as an Amazon Q Developer custom notification (Slack markdown)."""
    ordered = sorted(new, key=engine._sort_key)
    crit = sum(1 for f in new if f.get('severity') == 'critical')
    title = f":rotating_light: AgentCore escalation: {len(new)} new finding(s)" + (f" ({crit} critical)" if crit else '')
    kind = trigger.get('type')
    if kind == 'change':
        who = f" by `{_md(trigger['actor'])}`" if trigger.get('actor') else ''
        when = f"{_md(trigger.get('eventName'))}{who} at {_md(trigger.get('eventTime') or 'unknown time')}"
        if latency is not None:
            when += f" (detected in {latency}s)"
        trig_line = f"*Triggered by:* {when}"
        if trigger.get('resource'):
            trig_line += f"\n*Resource:* `{_md(trigger['resource'])}`"
    elif kind == 'schedule':
        trig_line = '*Triggered by:* scheduled safety-net scan'
    elif kind == 'baseline':
        trig_line = '*Triggered by:* baseline run'
    else:
        trig_line = '*Triggered by:* manual invocation'
    lines = [trig_line, f"{len(active)} finding(s) active in total.", '']
    for f in ordered[:MAX_ALERT_FINDINGS]:
        mark = _SEVERITY_MARK.get(f.get('severity'), ':bell:')
        lines += [f"{mark} *{str(f.get('severity', '')).upper()}* `{f.get('rule')}`",
                  f"Chain: `{_md(_chain_text(f))}`", _md(f.get('detail', '')), '']
    if len(ordered) > MAX_ALERT_FINDINGS:
        lines.append(f"... and {len(ordered) - MAX_ALERT_FINDINGS} more (see detector/findings-latest.json)")
    keywords = ['escalation'] + sorted({str(f.get('severity')) for f in new if f.get('severity')}) \
        + sorted({str(f.get('rule')) for f in new if f.get('rule')})
    where = f"account {account or '?'}, {region or '?'}"
    return {
        'version': '1.0', 'source': 'custom',
        'id': hashlib.sha256('|'.join(sorted(f.get('id', '') for f in new)).encode()).hexdigest()[:32],
        'content': {
            'textType': 'client-markdown',
            'title': _clip(title, CHAT_TITLE_MAX),
            'description': _clip('\n'.join(lines).strip(), CHAT_DESCRIPTION_MAX),
            'nextSteps': [_clip(s, CHAT_STEP_MAX) for s in (
                'Intended? Add it to `acknowledged` in policy.json and redeploy.',
                'Not intended? Remove the grant (inline or attached IAM policy, or the delegation).',
                'Full list: detector/findings-latest.json in the detector state bucket.')],
            'keywords': [_clip(k, CHAT_KEYWORD_MAX) for k in keywords[:10]]},
        'metadata': {'threadId': f"agentcore-escalation-{account or 'acct'}-{region or 'region'}",
                     'summary': _clip(f"AgentCore escalation alerts ({where})", CHAT_TITLE_MAX),
                     'additionalContext': {'account': str(account or ''), 'region': str(region or ''),
                                           'newFindings': str(len(new)), 'activeFindings': str(len(active))}}}


def send_alert(subject, body, chat=None):
    """Publish the alert: plain text to the alert topic (e-mail) and, when CHAT_TOPIC_ARN is set, the
    Amazon Q Developer custom-notification JSON to the shared Slack topic (deploy/slack.yaml).

    Returns (alerted, chat_error). If the e-mail publish fails it raises, so the state isn't written and the
    next run alerts again. If the e-mail goes out but the chat publish fails, the error is only returned
    (chat_error, '' on success). The optional channel mustn't hold back the state, or every run would send the
    same e-mail again. Without an e-mail topic the chat topic is the only channel, so a failure there raises.
    """
    topic, chat_topic = os.environ.get('ALERT_TOPIC_ARN', ''), os.environ.get('CHAT_TOPIC_ARN', '')
    if not topic and not (chat and chat_topic):
        print('no alert topic set; alert not sent')
        return False, ''
    if topic:
        _client('sns').publish(TopicArn=topic, Subject=subject[:100], Message=body)
    chat_error = ''
    if chat and chat_topic:
        try:
            _client('sns').publish(TopicArn=chat_topic, Subject=subject[:100], MessageStructure='json',
                                   Message=json.dumps({'default': body, 'https': json.dumps(chat)}))
        except Exception as e:  # reported as a warning and through the ChatPublishFailed metric (which alarms), not swallowed
            if not topic:
                raise
            chat_error = f"chat alert to {chat_topic} failed ({type(e).__name__}: {e})"
            print(f"WARNING: {chat_error}")
    print(f"alert published: {subject}")
    return True, chat_error


# ---- metrics --------------------------------------------------------------------

def put_metrics(values):
    """Publish {metric name: count} to the AgentCoreIdentity namespace. Every run except a dry run publishes
    AgentsDiscovered and DiscoveryWarnings, which template.yaml alarms on, so someone notices if the detector
    can't see anything."""
    _client('cloudwatch').put_metric_data(Namespace=METRIC_NAMESPACE, MetricData=[
        {'MetricName': name, 'Value': float(value), 'Unit': 'Count'} for name, value in values.items()])


# ---- handler ----------------------------------------------------------------------

def _counts(findings):
    out = {}
    for f in findings:
        out[f.get('severity', '?')] = out.get(f.get('severity', '?'), 0) + 1
    return out


def discovery_warnings(disc, unreadable=(), shared=()):
    """Return (warnings, count): this run's discovery problems as summary lines, and how many there are (the
    DiscoveryWarnings metric). These are accounts not read, read errors, roles that came back with no policies,
    an unreadable Agent Registry, and an old or empty collector inventory (ACCOUNT_SCOPE organization). Display
    names shared by several runtimes (build_snapshot tells them apart) are listed but not counted, because they
    come from a naming setting rather than from something the detector couldn't see."""
    warnings, count = [], 0
    if disc['failedAccounts']:
        warnings.append('accounts not readable this run (previous findings for their agents kept): '
                        + ', '.join(disc['failedAccounts']))
        count += len(disc['failedAccounts'])
    errors = disc.get('readErrors') or []
    if errors:
        listed = '; '.join(f"{e.get('kind')} {e.get('resource')}: {e.get('error')}" for e in errors[:MAX_LISTED_ERRORS])
        more = f"; and {len(errors) - MAX_LISTED_ERRORS} more (see the log)" if len(errors) > MAX_LISTED_ERRORS else ''
        warnings.append(f"{len(errors)} read error(s) (previous findings that depend on what was not read are kept): "
                        f"{listed}{more}")
        count += len(errors)
    if unreadable:
        warnings.append('execution role returned no policies for: ' + ', '.join(unreadable)
                        + ' (previous findings for them kept)')
        count += len(unreadable)
    if disc.get('registryError'):
        warnings.append(f"Agent Registry not readable ({disc['registryError']}); previous unapproved_agent findings "
                        "kept for the agents without a record read this run")
        count += 1
    if disc.get('inventoryWarning'):
        warnings.append(disc['inventoryWarning'])
        count += 1
    if shared:
        warnings.append('display name shared by several runtimes, so each is named "<name> (<runtime id>)": '
                        + ', '.join(shared))
    return warnings, count


def data_reach_report(snapshot, policy):
    """Return {agent: {bucket: {class, kind, via, chain}}} for agents that reach any inventoried bucket
    (empty if no bucket was inventoried). Written to findings-latest.json for people to read."""
    if not snapshot.get('resources'):
        return {}
    depth = (policy.get('defaults') or {}).get('maxChainDepth', engine.DEFAULT_MAX_DEPTH)
    return {a: b for a, b in engine.data_reach(snapshot, depth).items() if b}


def load_effective_policy(bucket):
    """Return (policy, source). The S3 override is used if it exists, otherwise the bundled file.

    Only a missing override falls back to the bundled policy. An override that can't be read (access denied,
    throttling) or isn't a valid policy raises before any finding is computed. The state stays as it is and
    DetectorErrorsAlarm fires, rather than findings being resolved or raised under limits the operator never set.
    """
    key = os.environ.get('POLICY_S3_KEY', 'detector/policy.json')
    if bucket and key:
        try:
            body = _client('s3').get_object(Bucket=bucket, Key=key)['Body'].read()
        except Exception as e:
            code = (getattr(e, 'response', None) or {}).get('Error', {}).get('Code', '')
            if code not in ('NoSuchKey', '404', 'NotFound'):
                raise
        else:
            try:
                return engine.load_policy(json.loads(body)), f"s3://{bucket}/{key}"
            except ValueError as e:   # invalid JSON or engine.PolicyError
                raise engine.PolicyError(f"policy override s3://{bucket}/{key} is not a valid policy: {e}") from e
    return engine.load_policy(_policy_path()), 'bundled'


def _policy_path():
    """Return POLICY_FILE, or else policy.json next to this file (in the deployment zip), or else one level up
    (in a repo checkout, where policy.json sits beside src/)."""
    if os.environ.get('POLICY_FILE'):
        return os.environ['POLICY_FILE']
    here = os.path.dirname(os.path.abspath(__file__))
    packaged = os.path.join(here, 'policy.json')
    return packaged if os.path.exists(packaged) else os.path.join(here, '..', 'policy.json')


def lambda_handler(event, context):
    trigger = parse_trigger(event)
    dry_run = _env_true('DRY_RUN')
    bucket = os.environ.get('STATE_BUCKET', '')
    if not bucket and not dry_run:
        raise ValueError('STATE_BUCKET is required (set DRY_RUN=1 to run without it)')
    print(f"trigger: {json.dumps(trigger)}")

    disc = discover_all()
    runtimes = disc['runtimes']

    # Finding no agents (wrong NamePrefix, a listing outage, ...) mustn't look like every finding
    # was resolved. Keep the old state, report the problem, and don't alert.
    if not runtimes:
        warning = (f"No AgentCore runtimes match AGENTCORE_NAME_PREFIX '{collector.NAME_PREFIX}' "
                   f"(saw {collector.SEEN['runtimes']} runtimes in total, region {disc['region']}). "
                   f"State was NOT changed and no alert was sent. Set the NamePrefix parameter to "
                   f"match your agent names (empty string = every runtime).")
        print('*' * 78)
        print(f"WARNING: {warning}")
        print('*' * 78)
        problems, problem_count = discovery_warnings(disc)
        if not dry_run:
            # This is the only trace of the run outside the log (no state is written), so it isn't best effort.
            # AgentsDiscovered < 1 is what raises the alarm.
            put_metrics({'AgentsDiscovered': 0, 'DiscoveryWarnings': problem_count})
        return {'statusCode': 200, 'body': json.dumps({
            'warning': warning, 'trigger': trigger['type'], 'agents': 0, 'written': False, 'alerted': False,
            'failedAccounts': disc['failedAccounts'], 'warnings': problems})}

    snapshot, name_by_arn, unreadable = build_snapshot(runtimes, disc['roles'], disc['edges'],
                                                       disc.get('gateways'), disc.get('targets'))
    policy, policy_source = load_effective_policy(bucket)
    findings = engine.evaluate(snapshot, policy)

    now = _now()
    previous = read_state(bucket) if bucket else None
    new, _ = engine.diff(previous or {}, findings)
    unread, partial = unread_items(disc, name_by_arn)
    seen = (set(snapshot['agents']) | set(snapshot.get('resources') or {})
            | {g['name'] for g in (disc.get('gateways') or {}).values()}) if partial else None
    # UNKNOWN only means uncertain when the registry read failed. With the integration off, every agent is UNKNOWN.
    registry_unknown = {n for n, a in snapshot['agents'].items()
                        if a.get('registryStatus') == 'UNKNOWN'} if disc.get('registryError') else set()
    state_findings = merge_state(previous, findings, unread | set(unreadable), seen, registry_unknown)
    # Findings kept because this run couldn't see what they depend on don't count as resolved.
    resolved = [f for fid, f in (previous or {}).items() if fid not in state_findings]
    active = sorted(state_findings.values(), key=engine._sort_key)
    baseline = trigger['type'] == 'baseline'
    shared = sorted({rt['name'] for rt in runtimes.values() if name_by_arn[rt['id']] != rt['name']})
    warnings, problem_count = discovery_warnings(disc, unreadable, shared)

    reach_report = data_reach_report(snapshot, policy)
    summary = {'trigger': trigger['type'], 'agents': len(snapshot['agents']),
               'delegations': len(snapshot['delegations']), 'activeFindings': len(active),
               'newFindings': len(new), 'resolvedFindings': len(resolved), 'baseline': baseline,
               'bySeverity': _counts(active), 'warnings': warnings, 'policySource': policy_source,
               'buckets': len(snapshot.get('resources') or {})}
    if trigger['type'] == 'change':
        summary['eventName'] = trigger.get('eventName')

    if dry_run:
        print(json.dumps({'dryRun': True, 'snapshot': snapshot, 'dataReach': reach_report, 'findings': findings,
                          'new': new, 'resolved': resolved, 'summary': summary}, indent=2, default=str))
        summary.update({'dryRun': True, 'written': False, 'alerted': False})
        return {'statusCode': 200, 'body': json.dumps(summary)}

    alerted, chat_error = False, ''
    latency = detection_latency(trigger, now)
    if new and not baseline:
        # Publish before saving state. If the e-mail publish fails, the run errors, the state is left
        # unchanged and the next run alerts again, so an alert goes out at least once and is never lost.
        alerted, chat_error = send_alert(
            alert_subject(new), alert_body(new, active, trigger, latency, disc['account'], disc['region']),
            alert_chat_payload(new, active, trigger, latency, disc['account'], disc['region']))
    if chat_error:
        warnings.append(chat_error)
    if latency is not None:
        summary['detectionLatencySeconds'] = latency

    write_state(bucket, state_findings, now)
    write_latest(bucket, active, trigger, now, {
        'baseline': baseline, 'agents': len(snapshot['agents']), 'newFindingIds': [f['id'] for f in new],
        'resolvedFindingIds': [f['id'] for f in resolved], 'warnings': warnings, 'dataReach': reach_report})

    # Everything below is best effort: the alert and the state are already safe.
    try:
        put_metrics({'NewFindings': 0 if baseline else len(new), 'ActiveFindings': len(active),
                     'ActiveCritical': sum(1 for f in active if f.get('severity') == 'critical'),
                     'AgentsDiscovered': len(snapshot['agents']), 'DiscoveryWarnings': problem_count,
                     'ChatPublishFailed': 1 if chat_error else 0})
    except Exception as e:
        warnings.append(f"metrics failed: {e}")
        print(f"put_metric_data failed: {e}")

    summary.update({'written': True, 'alerted': alerted})
    print(f"detector complete: {json.dumps(summary, default=str)}")
    return {'statusCode': 200, 'body': json.dumps(summary, default=str)}


if __name__ == '__main__':
    print(json.dumps(lambda_handler({}, None), indent=2))
