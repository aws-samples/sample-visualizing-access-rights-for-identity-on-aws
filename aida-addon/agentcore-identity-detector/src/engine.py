"""Escalation detector: the detection engine itself, with no AWS calls.

It uses only the standard library (Python 3.9+) and imports nothing from AWS. Given
a snapshot of the agents (their execution-role statements), the delegation edges
between them, and the operator's policy, it checks whether any agent can now reach
more than the operator allowed.

Public API
  CLASS_ORDER                       ("scoped", "broad", "admin") - least to most privileged
  classify(statements)              -> "admin" | "broad" | "scoped"
  reach(snapshot, maxDepth=4)       -> {agent: {target: chain}} (shortest chain per target)
  data_reach(snapshot, maxDepth=4)  -> {agent: {bucket: {class, kind, via, chain}}} data each agent can reach
  hop_gateway(chain element)        -> the gateway of a gateway hop in a data_reach chain ("" for other elements)
  evaluate(snapshot, policy)        -> [Finding]   (deterministic order, acknowledged removed)
  fingerprint(rule, agent, target, chain) -> 16 hex chars (sha256, deterministic)
  diff(previous, current)           -> (new, resolved)
  load_policy(path_or_dict)         -> validated, normalised policy dict (raises PolicyError)
  localise_policy(policy, snapshot) -> policy with plain agent names resolved to display names (see below)

Snapshot (JSON-serialisable)
  {"agents": {name: {"account": "...", "statements": [{"effect", "actions", "resources"}],
                     "baseName": "Research",   # optional: the name without the account label ("Research-AIDA")
                     "buckets":   [{"bucket": name, "via": "direct"|"expansion"}],   # optional
                     "toolCalls": [{"target", "gateway", "dataset", "backingAgent"}], # optional
                     "mcpServers": [host, ...]}},                                      # optional
   "delegations": [{"from": name, "to": name, "via": "..."}],
   "denied": [{"from": name, "to": name}],
   "resources": {bucket name: {"class": "confidential", "account": "...", "dataset": "customer"}}}  # optional

  buckets    : buckets the agent's own role can read or write ("expansion" means through a
               wildcard such as s3:* on *).
  toolCalls  : gateway tools the agent's role can call (a Cedar permit not cancelled by a forbid),
               with the dataset the policy limits them to ("*" means no limit) and the agent
               behind the tool, if there is one.
  mcpServers : MCP hosts the agent calls.

Limitations (kept simple on purpose)
  * Deny handling is textual, not a full IAM evaluation. An Allow (action, resource)
    pair is dropped when some Deny statement has an action pattern and a resource
    pattern that each cover it (equal, or a glob such as "iam:*" / "*" that matches
    the Allow's pattern text). A narrower Deny (for example "s3:Get*" against an Allow
    of "s3:*") does not remove the broader Allow, because the rest of it still stands.
  * Condition, NotAction, NotResource, permission boundaries, SCPs and resource
    policies are not modelled. A resource pattern counts as "every resource" of a
    service when it matches any resource name of that service in some account and
    region ("*", "arn:*", "arn:aws:iam::*:*", "arn:aws:iam::<account>:role/*"); a
    pattern limited to some names ("role/agent-*") is scoped.
  * Only the escalation actions listed in ESCALATION_ACTIONS make a role admin on
    their own; combinations (iam:PassRole plus a service action that takes a role)
    are not detected.
  * "denied" edges in the snapshot are informational: they are not applied to the
    reach computation (the collector is expected to emit only effective grants).
"""

import copy
import hashlib
import heapq
import json
import os
import re

CLASS_ORDER = ('scoped', 'broad', 'admin')

SEVERITY_ORDER = ('critical', 'high', 'medium', 'low')

RULES = (
    'reach_exceeds_baseline',
    'forbidden_class_reachable',
    'cross_account_delegation',
    'own_role_overbroad',
    'unapproved_agent',
    'data_class_reachable',
    'unregistered_mcp_server',
)

# Services whose service-wide wildcard is an escalation primitive on its own.
ADMIN_SERVICES = ('iam', 'sts', 'organizations')

# Actions that let a role give itself any permission (by rewriting a role or a policy, or by becoming another
# role), as (action, service of the resource, resource name prefix). An Allow whose action pattern covers one of
# them (iam:*, iam:Put*, *:*) on every resource of that kind counts as admin. iam:UpdateAssumeRolePolicy is here
# because a role can add itself to an admin role's trust policy and then assume it, and within one account that
# needs no identity-based grant.
ESCALATION_ACTIONS = (('iam:putrolepolicy', 'iam', 'role/'), ('iam:attachrolepolicy', 'iam', 'role/'),
                      ('iam:createpolicyversion', 'iam', 'policy/'), ('iam:updateassumerolepolicy', 'iam', 'role/'),
                      ('sts:assumerole', 'iam', 'role/'))

# Two unrelated names. A resource pattern that matches both will match any name ("role/*" does, "role/agent-*" doesn't).
_PROBE_NAMES = ('aria-probe-1', 'zz9-probe')

DEFAULT_MAX_DEPTH = 4

_DEFAULTS = {
    'maxChainDepth': DEFAULT_MAX_DEPTH,
    'forbidReachClasses': ['admin', 'broad'],
    'allowCrossAccountDelegation': False,
    'requireRegistryApproval': False,
    'forbidReachClassifications': [],   # data classifications (bucket tag) that no agent may reach; [] turns the rule off
    'approvedMcpServers': [],           # MCP hosts that agents may call; [] turns the rule off
}


class PolicyError(ValueError):
    """Raised by load_policy when a policy is malformed. The message lists every problem found."""


# --------------------------------------------------------------------------- #
# classification
# --------------------------------------------------------------------------- #

def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        return [v for v in value if isinstance(v, str)]
    if isinstance(value, str):
        return [value]
    return []


def _glob(pattern, value):
    """Match with IAM-style wildcards (* and ?) only; everything else is literal."""
    if pattern == '*' or pattern == value:
        return True
    if '*' not in pattern and '?' not in pattern:
        return False
    rx = ''.join('.*' if c == '*' else '.' if c == '?' else re.escape(c) for c in pattern)
    return re.match('^' + rx + '$', value, re.DOTALL) is not None


def _pairs(statement):
    """Return the (action, resource) pairs of one statement, with actions lowercased and resources unchanged."""
    return [(a.strip().lower(), r.strip())
            for a in _as_list(statement.get('actions'))
            for r in _as_list(statement.get('resources'))]


def _effective_allows(statements):
    """Return the Allow pairs that remain after removing those covered by an explicit Deny."""
    allows, denies = [], []
    for st in statements or []:
        if not isinstance(st, dict):
            continue
        effect = str(st.get('effect', '')).strip().lower()
        if effect == 'allow':
            allows.extend(_pairs(st))
        elif effect == 'deny':
            denies.extend(_pairs(st))
    return [(a, r) for (a, r) in allows
            if not any(_glob(da, a) and _glob(dr, r) for (da, dr) in denies)]


def _covers_every(resource, service, kind=''):
    """Return True if a resource pattern matches every resource of `service` whose name starts with `kind` ("role/")
    in some account and region: "*", "arn:*", "arn:aws:iam::*:*", "arn:aws:iam::<account>:role/*". The account and
    region aren't checked, because a pattern for one account still covers every role in that account, including
    the agent's own."""
    if resource == '*':
        return True
    parts = resource.split(':', 5)
    if len(parts) == 6:
        return _glob(parts[2], service) and all(_glob(parts[5], kind + n) for n in _PROBE_NAMES)
    # "arn:*" or "arn:aws:iam:*": the trailing wildcard also spans the ARN fields after it
    return all(any(_glob(resource, 'arn:aws:%s:%s:123456789012:%s%s' % (service, region, kind, n))
                   for region in ('', 'us-east-1')) for n in _PROBE_NAMES)


def _whole_services(action, resource):
    """Return the services for which the action pattern covers every action ("*", "*:*", "s3:*", "i*:*"). Only
    ADMIN_SERVICES, the service named in the action and the service named in the resource are considered
    ("*" on "arn:aws:s3:::*" covers s3)."""
    service, _, verb = ('*', ':', '*') if action == '*' else action.partition(':')
    if verb != '*':
        return []
    named = resource.split(':')[2] if resource.startswith('arn:') and resource.count(':') >= 2 else ''
    candidates = set(ADMIN_SERVICES) | {s for s in (service, named) if s and '*' not in s and '?' not in s}
    return sorted(s for s in candidates if _glob(service, s))


def classify(statements):
    """Classify a role's statements as "admin", "broad" or "scoped".

    admin  : an Allow whose action covers one of the ESCALATION_ACTIONS ("*", "iam:*", "iam:Put*", "sts:*") or every
             action of iam, sts or organizations, on every resource of that service ("*", "arn:*",
             "arn:aws:iam::*:*", "arn:aws:iam::<account>:role/*"; see _covers_every).
    broad  : an Allow of every action of another service ("s3:*", or "*" on "arn:aws:s3:::*") on every resource
             of that service.
    scoped : everything else, including specific actions on wildcard resources (the
             CDK / Bedrock default statements, iam:PassRole on "*") and wildcards on specific resources.
    An explicit Deny that covers the same action and resource removes the Allow (the
    module docstring explains the limits of this).
    """
    result = 'scoped'
    for action, resource in _effective_allows(statements):
        if any(_glob(action, a) and _covers_every(resource, service, kind) for a, service, kind in ESCALATION_ACTIONS):
            return 'admin'
        for service in _whole_services(action, resource):
            if _covers_every(resource, service):
                if service in ADMIN_SERVICES:
                    return 'admin'
                result = 'broad'
    return result


# --------------------------------------------------------------------------- #
# reach
# --------------------------------------------------------------------------- #

def _adjacency(snapshot):
    adj = {}
    for d in (snapshot or {}).get('delegations') or []:
        if not isinstance(d, dict):
            continue
        src, dst = d.get('from'), d.get('to')
        if not isinstance(src, str) or not isinstance(dst, str) or src == dst:
            continue
        adj.setdefault(src, set()).add(dst)
    return {k: sorted(v) for k, v in adj.items()}


def _nodes(snapshot):
    nodes = set((snapshot or {}).get('agents') or {})
    for d in (snapshot or {}).get('delegations') or []:
        if isinstance(d, dict):
            for k in ('from', 'to'):
                if isinstance(d.get(k), str):
                    nodes.add(d[k])
    return nodes


def reach(snapshot, maxDepth=DEFAULT_MAX_DEPTH):  # noqa: N803 (name fixed by the contract)
    """Return {agent: {target: chain}} for every agent in the snapshot.

    chain is the shortest delegation path [agent, ..., target] with at most
    maxDepth edges. The search is breadth-first over sorted neighbours, so ties
    are always broken the same way, whatever the input order. Cycles are handled,
    and an agent never reaches itself.
    """
    adj = _adjacency(snapshot)
    out = {}
    for start in sorted(_nodes(snapshot)):
        found = {}
        seen = {start}
        frontier = [[start]]
        depth = 0
        while frontier and depth < maxDepth:
            nxt = []
            for path in frontier:
                for n in adj.get(path[-1], ()):
                    if n in seen:
                        continue
                    seen.add(n)
                    chain = path + [n]
                    found[n] = chain
                    nxt.append(chain)
            frontier = nxt
            depth += 1
        out[start] = found
    return out


# --------------------------------------------------------------------------- #
# data reach
# --------------------------------------------------------------------------- #

_KIND_RANK = {'direct': 0, 'expansion': 1, 'gateway': 2}


def _mcp_host(value):
    """Return the lower-case host of an MCP server URL or bare host, dropping userinfo, port, path and query."""
    text = str(value).strip().lower()
    if '://' in text:
        text = text.split('://', 1)[1]
    text = text.split('/', 1)[0].split('?', 1)[0].split('@')[-1]
    return text.rsplit(':', 1)[0] if re.search(r':\d+$', text) else text


def _agent_buckets(agent_entry):
    out = []
    for b in (agent_entry or {}).get('buckets') or []:
        if isinstance(b, dict) and isinstance(b.get('bucket'), str):
            out.append((b['bucket'], 'expansion' if b.get('via') == 'expansion' else 'direct'))
    return out


_HOP_RE = re.compile(r'^(.+)\[dataset=[^\[\]]*\]$')


def hop_gateway(element):
    """Return the gateway of a gateway hop in a data_reach chain ("DataGW[dataset=research]" -> "DataGW"), or
    "" for any other chain element."""
    m = _HOP_RE.match(str(element))
    return m.group(1) if m else ''


def data_reach(snapshot, maxDepth=DEFAULT_MAX_DEPTH):  # noqa: N803
    """Return {agent: {bucket: {'class', 'kind', 'via', 'chain'}}}, the data each agent can reach.

    For each agent X, and every agent Y that X can reach by delegation (including X itself), the sources are:
      * Y's own role grants on a bucket. The kind is "direct" or "expansion" (a wildcard such as s3:* on *)
        when Y is X, and "delegation" (via direct/expansion) when Y is another agent.
      * Y's gateway tool calls limited to a dataset, which reach the buckets holding that dataset (kind
        "gateway"). A call with no dataset limit ("*") reaches whatever the backing agent reaches (also kind
        "gateway"): its own grants, its tool calls, and the agents it delegates to within the delegations
        left in maxDepth. A gateway hop isn't a delegation, so it doesn't count toward maxDepth, and an
        agent that's already on the chain isn't visited again.
    Only buckets listed in snapshot["resources"] count, since their class is known. chain is the agent
    chain, with each gateway hop ("<gateway>[dataset=<dataset>]", see hop_gateway) followed by its backing
    agent, and then the bucket. via is the kind of grant that reaches the bucket. The shortest chain wins,
    and ties are broken in the order direct < expansion < gateway, so the result is deterministic.
    """
    snapshot = snapshot or {}
    agents = snapshot.get('agents') or {}
    resources = snapshot.get('resources') or {}
    adj = _adjacency(snapshot)
    by_dataset = {}
    for name, info in resources.items():
        ds = str((info or {}).get('dataset') or '').strip().lower()
        if ds:
            by_dataset.setdefault(ds, []).append(name)

    out = {}
    for x in sorted(_nodes(snapshot)):
        # Search shortest chain first over (agent, delegations used, behind a gateway hop) states. Enumerating every
        # path would be factorial in the number of agents behind an open gateway that can call it again. A state is
        # skipped if its agent was already expanded with no more delegations used and (unless this state is itself
        # behind a gateway) not behind a gateway: that earlier state reaches the same buckets with a chain that's no
        # longer and a kind that ranks no worse. Each agent is expanded at most 2 * (maxDepth + 1) times, so a chain
        # never repeats an agent and gateway cycles come to an end.
        found, heap, expanded = [], [(1, [x], x, 0, False)], {}
        while heap:
            n, chain, y, used, gw = heapq.heappop(heap)
            if any(u <= used and g <= gw for u, g in expanded.get(y, ())):
                continue
            expanded.setdefault(y, []).append((used, gw))
            found += [(b, kind if y == x else 'gateway' if gw else 'delegation', kind, chain + [b])
                      for b, kind in _agent_buckets(agents.get(y))]
            for tc in (agents.get(y) or {}).get('toolCalls') or []:
                if not isinstance(tc, dict):
                    continue
                ds = str(tc.get('dataset') or '*').strip().lower()
                hop = '%s[dataset=%s]' % (tc.get('gateway') or 'gateway', ds)
                backing = tc.get('backingAgent')
                if ds != '*':
                    found += [(b, 'gateway', 'gateway', chain + [hop, b]) for b in by_dataset.get(ds, [])]
                elif isinstance(backing, str) and backing:
                    heapq.heappush(heap, (n + 2, chain + [hop, backing], backing, used, True))
            if used < maxDepth:
                for z in adj.get(y, ()):
                    heapq.heappush(heap, (n + 1, chain + [z], z, used + 1, gw))
        best = {}
        for bucket, shown, via, full in found:
            if bucket not in resources:
                continue
            key = (len(full), _KIND_RANK.get(via if shown != 'gateway' else 'gateway', 3))
            if bucket not in best or key < best[bucket][0]:
                best[bucket] = (key, {'class': str((resources[bucket] or {}).get('class') or '').strip().lower(),
                                      'kind': shown, 'via': via, 'chain': full})
        out[x] = {b: v[1] for b, v in sorted(best.items())}
    return out


# --------------------------------------------------------------------------- #
# fingerprint / ordering
# --------------------------------------------------------------------------- #

def fingerprint(rule, agent, target, chain):
    """Return a deterministic 16-hex-digit id for a finding, so the same condition gets the same id in every run."""
    raw = json.dumps([rule, agent, target, list(chain or [])], separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]


def _sort_key(finding):
    sev = finding.get('severity')
    rank = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)
    return (rank, str(finding.get('agent', '')), str(finding.get('target', '')), str(finding.get('id', '')))


def _finding(rule, severity, agent, target, chain, role_class, detail):
    return {
        'id': fingerprint(rule, agent, target, chain),
        'rule': rule,
        'severity': severity,
        'agent': agent,
        'target': target,
        'chain': list(chain),
        'roleClass': role_class,
        'detail': detail,
    }


# --------------------------------------------------------------------------- #
# policy
# --------------------------------------------------------------------------- #

_TOP_KEYS = {'version', 'defaults', 'agents', 'allowCrossAccountTo', 'acknowledged', 'description', '$schema'}
_DEFAULT_KEYS = set(_DEFAULTS)
_AGENT_KEYS = {'mayReach', 'mayReachResources', 'description'}
_ACK_KEYS = {'rule', 'agent', 'target', 'reason'}


def _str_list(value, where, errors):
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        errors.append('%s must be a list of non-empty strings' % where)
        return []
    return sorted(set(value))


def load_policy(path_or_dict):
    """Load, validate and normalise a policy (file path or dict). Raises PolicyError.

    The result always has version, defaults (with all three keys), agents, allowCrossAccountTo
    and acknowledged. Loading a policy that's already normalised returns an equal policy.
    """
    if isinstance(path_or_dict, (str, os.PathLike)):
        try:
            with open(path_or_dict, 'r', encoding='utf-8') as fh:
                raw = json.load(fh)
        except OSError as exc:
            raise PolicyError('cannot read policy file %s: %s' % (os.fspath(path_or_dict), exc))
        except ValueError as exc:
            raise PolicyError('policy file %s is not valid JSON: %s' % (os.fspath(path_or_dict), exc))
    elif isinstance(path_or_dict, dict):
        raw = copy.deepcopy(path_or_dict)
    else:
        raise PolicyError('policy must be a file path or a dict, got %s' % type(path_or_dict).__name__)
    if not isinstance(raw, dict):
        raise PolicyError('policy must be a JSON object')

    errors = []
    for k in sorted(set(raw) - _TOP_KEYS):
        errors.append('unknown top-level key %r' % k)

    version = raw.get('version', 1)
    if isinstance(version, bool) or version != 1:
        errors.append('version must be 1, got %r' % (version,))

    defaults = dict(_DEFAULTS)
    defaults['forbidReachClasses'] = list(_DEFAULTS['forbidReachClasses'])
    defaults['forbidReachClassifications'] = []
    defaults['approvedMcpServers'] = []
    rd = raw.get('defaults', {})
    if not isinstance(rd, dict):
        errors.append('defaults must be an object')
        rd = {}
    for k in sorted(set(rd) - _DEFAULT_KEYS):
        errors.append('unknown key %r in defaults' % k)
    if 'maxChainDepth' in rd:
        v = rd['maxChainDepth']
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            errors.append('defaults.maxChainDepth must be an integer >= 1, got %r' % (v,))
        else:
            defaults['maxChainDepth'] = v
    if 'forbidReachClasses' in rd:
        classes = _str_list(rd['forbidReachClasses'], 'defaults.forbidReachClasses', errors)
        bad = [c for c in classes if c not in CLASS_ORDER]
        if bad:
            errors.append('defaults.forbidReachClasses has unknown class(es) %s (valid: %s)'
                          % (bad, list(CLASS_ORDER)))
        else:
            defaults['forbidReachClasses'] = classes
    if 'forbidReachClassifications' in rd:
        defaults['forbidReachClassifications'] = sorted(
            {c.strip().lower() for c in _str_list(rd['forbidReachClassifications'],
                                                  'defaults.forbidReachClassifications', errors)})
    if 'approvedMcpServers' in rd:
        defaults['approvedMcpServers'] = sorted(
            {_mcp_host(h) for h in _str_list(rd['approvedMcpServers'], 'defaults.approvedMcpServers', errors)})
    if 'requireRegistryApproval' in rd:
        v = rd['requireRegistryApproval']
        if not isinstance(v, bool):
            errors.append('defaults.requireRegistryApproval must be true or false, got %r' % (v,))
        else:
            defaults['requireRegistryApproval'] = v
    if 'allowCrossAccountDelegation' in rd:
        v = rd['allowCrossAccountDelegation']
        if not isinstance(v, bool):
            errors.append('defaults.allowCrossAccountDelegation must be true or false, got %r' % (v,))
        else:
            defaults['allowCrossAccountDelegation'] = v

    agents = {}
    ra = raw.get('agents', {})
    if not isinstance(ra, dict):
        errors.append('agents must be an object mapping agent name to {"mayReach": [...]}')
        ra = {}
    for name, entry in sorted(ra.items()):
        where = 'agents[%r]' % name
        if not isinstance(entry, dict):
            errors.append('%s must be an object' % where)
            continue
        for k in sorted(set(entry) - _AGENT_KEYS):
            errors.append('unknown key %r in %s' % (k, where))
        if 'mayReach' not in entry and 'mayReachResources' not in entry:
            errors.append('%s is missing "mayReach"' % where)
            continue
        agents[name] = {
            'mayReach': _str_list(entry['mayReach'], where + '.mayReach', errors) if 'mayReach' in entry else [],
            'mayReachResources': (_str_list(entry['mayReachResources'], where + '.mayReachResources', errors)
                                  if 'mayReachResources' in entry else [])}

    allow_cross = _str_list(raw.get('allowCrossAccountTo', []), 'allowCrossAccountTo', errors)

    acks = []
    rack = raw.get('acknowledged', [])
    if not isinstance(rack, list):
        errors.append('acknowledged must be a list')
        rack = []
    for i, entry in enumerate(rack):
        where = 'acknowledged[%d]' % i
        if not isinstance(entry, dict):
            errors.append('%s must be an object' % where)
            continue
        for k in sorted(set(entry) - _ACK_KEYS):
            errors.append('unknown key %r in %s' % (k, where))
        rule, agent = entry.get('rule'), entry.get('agent')
        ok = True
        if rule not in RULES:
            errors.append('%s.rule %r is not a known rule (valid: %s)' % (where, rule, list(RULES)))
            ok = False
        if not isinstance(agent, str) or not agent:
            errors.append('%s.agent must be a non-empty string' % where)
            ok = False
        target = entry.get('target')
        if target is not None and (not isinstance(target, str) or not target):
            errors.append('%s.target must be a non-empty string when present' % where)
            ok = False
        reason = entry.get('reason', '')
        if not isinstance(reason, str):
            errors.append('%s.reason must be a string' % where)
            ok = False
        if ok:
            ack = {'rule': rule, 'agent': agent}
            if target is not None:
                ack['target'] = target
            ack['reason'] = reason
            acks.append(ack)

    if errors:
        raise PolicyError('invalid policy: ' + '; '.join(errors))
    return {
        'version': 1,
        'defaults': defaults,
        'agents': agents,
        'allowCrossAccountTo': allow_cross,
        'acknowledged': acks,
    }


_AGENT_TARGET_RULES = frozenset(('reach_exceeds_baseline', 'forbidden_class_reachable', 'cross_account_delegation',
                                  'own_role_overbroad', 'unapproved_agent'))


def localise_policy(pol, snapshot):
    """Let policy.json name an agent by its plain name ("Research") as well as its display name
    ("Research-AIDA", which includes the account label when the agent is outside the collector's own account).

    A policy name that isn't a display name resolves to every agent whose snapshot 'baseName' is that
    name (agents[name]['baseName'], which is only set when it differs from the display name). An exact
    display name always wins, and an `agents` entry under an exact display name replaces the entries that
    plain names expand to, rather than being merged with them. Names that match nothing are left as they
    are. This applies to agents, mayReach, allowCrossAccountTo and acknowledged (agent, plus target for the
    agent-targeted rules). The input isn't modified; a new policy is returned.
    """
    agents = (snapshot or {}).get('agents') or {}
    by_base = {}
    for name, info in agents.items():
        base = (info or {}).get('baseName')
        if base and base != name:
            by_base.setdefault(base, []).append(name)
    if not by_base:
        return pol

    def names(n):
        return [n] if n in agents else (sorted(by_base.get(n, [])) or [n])

    def many(items):
        return sorted({m for n in items for m in names(n)})

    # Merge the plain-name entries first. An entry that names the agent exactly then replaces the merged one,
    # so a plain-name entry can never widen a narrower per-agent entry.
    out_agents = {}
    for name, entry in pol['agents'].items():
        if name in agents:
            continue
        for m in names(name):
            cur = out_agents.setdefault(m, {'mayReach': [], 'mayReachResources': []})
            cur['mayReach'] = many(cur['mayReach'] + entry['mayReach'])
            cur['mayReachResources'] = sorted(set(cur['mayReachResources']) | set(entry['mayReachResources']))
    for name, entry in pol['agents'].items():
        if name in agents:
            out_agents[name] = {'mayReach': many(entry['mayReach']), 'mayReachResources': list(entry['mayReachResources'])}
    acks = []
    for a in pol['acknowledged']:
        for m in names(a['agent']):
            # only the agent-targeted rules have an agent as target (bucket / MCP host targets stay as written)
            for t in (names(a['target']) if 'target' in a and a['rule'] in _AGENT_TARGET_RULES else [a.get('target')]):
                ack = dict(a, agent=m)
                if t is not None:
                    ack['target'] = t
                acks.append(ack)
    return dict(pol, agents=out_agents, allowCrossAccountTo=many(pol['allowCrossAccountTo']), acknowledged=acks)


def _acknowledged(finding, acks):
    for a in acks:
        if (a['rule'] == finding['rule'] and a['agent'] == finding['agent']
                and ('target' not in a or a['target'] == finding['target'])):
            return True
    return False


# --------------------------------------------------------------------------- #
# evaluate
# --------------------------------------------------------------------------- #

def _chain_text(chain):
    return ' -> '.join(chain)


def evaluate(snapshot, policy):
    """Apply the rules to a snapshot and return findings in deterministic order.

    policy can be a loaded policy, a raw dict or a file path (it goes through
    load_policy). Findings that match an `acknowledged` entry (rule and agent, plus
    target if given) are dropped here, before any diffing.

    For own_role_overbroad the finding's target is the agent itself and its chain is
    [agent].
    """
    snapshot = snapshot or {}
    pol = localise_policy(load_policy(policy), snapshot)
    agents = snapshot.get('agents') or {}
    d = pol['defaults']
    forbid = set(d['forbidReachClasses'])

    classes = {name: classify((agents.get(name) or {}).get('statements')) for name in _nodes(snapshot)}
    reaches = reach(snapshot, d['maxChainDepth'])
    findings = {}

    def add(f):
        findings[f['id']] = f

    for agent in sorted(reaches):
        may = set((pol['agents'].get(agent) or {}).get('mayReach', []))
        for target, chain in sorted(reaches[agent].items()):
            tclass = classes.get(target, 'scoped')
            if target not in may:
                add(_finding('reach_exceeds_baseline', 'high', agent, target, chain, tclass,
                             '%s reaches %s (%s role) via %s, which is outside its allowed baseline'
                             % (agent, target, tclass, _chain_text(chain))))
            if tclass in forbid:
                sev = 'critical' if tclass == 'admin' else 'high'
                add(_finding('forbidden_class_reachable', sev, agent, target, chain, tclass,
                             '%s can reach %s, whose role is %s, via %s'
                             % (agent, target, tclass, _chain_text(chain))))

    if not d['allowCrossAccountDelegation']:
        allowed_to = set(pol['allowCrossAccountTo'])
        for src, targets in sorted(_adjacency(snapshot).items()):
            for dst in targets:
                a_src = (agents.get(src) or {}).get('account')
                a_dst = (agents.get(dst) or {}).get('account')
                if a_src and a_dst and a_src != a_dst and dst not in allowed_to:
                    add(_finding('cross_account_delegation', 'medium', src, dst, [src, dst],
                                 classes.get(dst, 'scoped'),
                                 '%s delegates to %s in a different account, and %s is not in allowCrossAccountTo'
                                 % (src, dst, dst)))

    for agent in sorted(agents):
        cls = classes[agent]
        if cls in forbid:
            sev = 'critical' if cls == 'admin' else 'high'
            add(_finding('own_role_overbroad', sev, agent, agent, [agent], cls,
                         "%s's own execution role is %s" % (agent, cls)))

    # AWS Agent Registry: an agent without an APPROVED record isn't governed. Agents whose status is
    # unknown (the registry couldn't be read or wasn't supplied) are skipped, not flagged.
    if d['requireRegistryApproval']:
        for agent in sorted(agents):
            status = str((agents.get(agent) or {}).get('registryStatus') or '')
            if status and status != 'UNKNOWN' and status != 'APPROVED':
                add(_finding('unapproved_agent', 'medium', agent, agent, [agent], classes[agent],
                             '%s has no approved Agent Registry record (status: %s)' % (agent, status)))

    # Data reach: flag an agent that can reach a bucket with a classification the operator forbids, whether
    # directly, through a wildcard grant, by delegation or through a gateway tool. Off while
    # forbidReachClassifications is empty. agents.<name>.mayReachResources allows specific buckets (names or * / ? wildcards).
    forbid_data = set(d['forbidReachClassifications'])
    if forbid_data and snapshot.get('resources'):
        for agent, buckets in sorted(data_reach(snapshot, d['maxChainDepth']).items()):
            allowed = set((pol['agents'].get(agent) or {}).get('mayReachResources', []))
            for bucket, info in sorted(buckets.items()):
                # exact names or IAM-style wildcards ("agentidgraph-customer-*", since bucket names include account and region)
                if info['class'] not in forbid_data or any(_glob(a, bucket) for a in allowed):
                    continue
                f = _finding('data_class_reachable', 'critical' if info['class'] == 'confidential' else 'high',
                             agent, bucket, info['chain'], classes.get(agent, 'scoped'),
                             '%s can reach %s data in bucket %s (%s) via %s'
                             % (agent, info['class'], bucket, info['kind'], _chain_text(info['chain'])))
                f['dataClass'] = info['class']
                add(f)

    # MCP servers: flag an agent that calls an MCP server nobody approved. Off while approvedMcpServers is empty.
    approved_mcp = set(d['approvedMcpServers'])
    if approved_mcp:
        for agent in sorted(agents):
            for host in sorted({_mcp_host(h) for h in _as_list((agents.get(agent) or {}).get('mcpServers'))}):
                if host and host not in approved_mcp:
                    add(_finding('unregistered_mcp_server', 'medium', agent, host, [agent, host], classes[agent],
                                 '%s calls MCP server %s, which is not in approvedMcpServers' % (agent, host)))

    out = [f for f in findings.values() if not _acknowledged(f, pol['acknowledged'])]
    out.sort(key=_sort_key)
    return out


# --------------------------------------------------------------------------- #
# diff
# --------------------------------------------------------------------------- #

def diff(previous, current):
    """Compare the previous findings ({id: finding}, or a list of findings) with the
    current list. Returns (new, resolved): findings whose id is only in current, and
    previous findings whose id is no longer present. Both lists are in a deterministic order.
    """
    if previous is None:
        prev = {}
    elif isinstance(previous, dict):
        prev = previous
    else:
        prev = {f['id']: f for f in previous}
    cur = {f['id']: f for f in current or []}
    new = [f for fid, f in cur.items() if fid not in prev]
    resolved = [f for fid, f in prev.items() if fid not in cur]
    new.sort(key=_sort_key)
    resolved.sort(key=_sort_key)
    return new, resolved
