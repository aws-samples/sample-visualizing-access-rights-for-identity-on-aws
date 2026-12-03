"""Work out what gateway Cedar policies allow. Parses the simple statement shapes that gateway policies use
and derives the PERMITS, FORBIDS, APPLIES_TO and CAN_CALL_TOOL edges."""

import re


# ---- Effective Cedar permissions -------------------------------------------------
# Only the simple shapes that gateway policies use are understood:
#   permit(principal == AgentCore::IamEntity::"arn:aws:sts::<acct>:assumed-role/<role>",
#          action == AgentCore::Action::"<Target>___<tool>"   (or: action in [ ... ]; for an HTTP runtime target the
#          action is the target itself, an action group, written action in AgentCore::Action::"<Target>"),
#          resource == AgentCore::Gateway::"<gateway arn>")
#   when { context.input has <field> && context.input.<field> == "<value>" && ... };
#   when { ["a","b"].contains(context.input.<field>) }          (a set of values)
#   forbid(...) unless { context.input has <field> && ["a","b"].contains(context.input.<field>) };
# A forbid is read the same way as a permit, and a `has` guard is accepted and ignored. Anything else
# (unless on a permit, ||, in, like, other attributes) isn't interpreted: the policy node is kept, no
# edges are derived from it, and the reason is logged.

_STRING_OR_COMMENT = re.compile(r'"(?:[^"\\]|\\.)*"|//[^\n]*')
_CEDAR_POLICY = re.compile(r'(permit|forbid)\s*\(([^)]*)\)\s*((?:(?:when|unless)\s*\{[^}]*\}\s*)*);')
_CEDAR_SCOPE = re.compile(
    r'^\s*principal\s*(?:==\s*(?P<ptype>[\w:]+)::"(?P<pid>[^"]*)")?\s*,\s*'
    r'action\s*(?:(?:==|in)\s*[\w:]+::"(?P<aid>[^"]*)"|in\s*\[(?P<alist>[^\]]*)\])?\s*,\s*'
    r'resource\s*(?:==\s*[\w:]+::"(?P<rid>[^"]*)")?\s*$', re.DOTALL)
_CEDAR_HAS = re.compile(r'^\s*context(?:\.input)?\s+has\s+\w+\s*$')
_CEDAR_EQ = re.compile(r'^\s*context\.input\.(\w+)\s*==\s*"([^"]*)"\s*$')
_CEDAR_IN = re.compile(r'^\s*\[([^\]]*)\]\s*\.contains\(\s*context\.input\.(\w+)\s*\)\s*$')
_CEDAR_CMP = re.compile(r'^\s*context\.input\.(\w+)\s*(<=|>=|<|>)\s*(-?\d+)\s*$')   # e.g. amount <= 100


def _cedar_clauses(body):
    """Parse a when/unless body of &&-joined clauses into ({field: [values]}, {field: "<= 100"}).

    Equality and set membership narrow a dataset-style value. A numeric comparison is kept for display
    only and isn't evaluated. Anything else raises ValueError."""
    out, ranges = {}, {}
    for clause in body.split('&&'):
        clause = clause.strip()
        while clause.startswith('(') and clause.endswith(')'):
            clause = clause[1:-1].strip()
        if _CEDAR_HAS.match(clause):
            continue  # only a guard, it never widens access
        m = _CEDAR_EQ.match(clause)
        if m:
            out[m.group(1)] = [m.group(2)]
            continue
        m = _CEDAR_IN.match(clause)
        if m:
            out[m.group(2)] = re.findall(r'"([^"]*)"', m.group(1))
            continue
        m = _CEDAR_CMP.match(clause)
        if m:
            ranges[m.group(1)] = f"{m.group(2)} {m.group(3)}"
            continue
        raise ValueError(f"condition not interpreted: {clause[:60]}")
    return out, ranges


def _cedar_role(arn):
    """Return (account, role name) from an assumed-role or role ARN, or (None, None) for anything else."""
    m = re.match(r'^arn:aws[a-z-]*:sts::(\d{12}):assumed-role/([^/]+)(?:/.*)?$', arn or '')
    if m:
        return m.group(1), m.group(2)
    m = re.match(r'^arn:aws[a-z-]*:iam::(\d{12}):role/(?:.*/)?([^/]+)$', arn or '')
    return (m.group(1), m.group(2)) if m else (None, None)


def parse_cedar(statement):
    """Parse the Cedar text of one CedarPolicy into a list of simple statements, or [] if not understood.

    Each statement: {'effect': 'permit'|'forbid', 'principal': IamEntity string or None,
    'actions': [action ids] or None (any action), 'resource': gateway ARN or None,
    'conditions': {input field: [values]} (the `when` clause; the statement applies only to these),
    'unless': {input field: [values]} (a forbid's `unless` clause: it applies except for these)}.
    Never raises.
    """
    try:
        text = _STRING_OR_COMMENT.sub(lambda m: '' if m.group(0).startswith('//') else m.group(0), statement or '')
        text = re.sub(r'@\w+\s*\([^)]*\)', ' ', text)  # annotations such as @id("x")
        if not text.strip():
            return []
        out, last = [], 0
        for m in _CEDAR_POLICY.finditer(text):
            if text[last:m.start()].strip():
                raise ValueError('text outside a permit/forbid statement')
            last = m.end()
            scope = _CEDAR_SCOPE.match(m.group(2))
            if not scope:
                raise ValueError('scope not in the supported shape')
            if scope.group('ptype') and scope.group('ptype') != 'AgentCore::IamEntity':
                raise ValueError(f"principal type {scope.group('ptype')} is not interpreted")
            conditions, unless, ranges = {}, {}, {}
            for kind, body in re.findall(r'(when|unless)\s*\{([^}]*)\}', m.group(3)):
                if kind == 'unless' and m.group(1) == 'permit':
                    raise ValueError('unless on a permit is not interpreted')
                eq, cmp_ = _cedar_clauses(body)
                if cmp_ and kind == 'unless':
                    raise ValueError('a numeric comparison under unless is not interpreted')
                (conditions if kind == 'when' else unless).update(eq)
                ranges.update(cmp_)
            if scope.group('aid') is not None:
                actions = [scope.group('aid')]
            elif scope.group('alist') is not None:
                actions = re.findall(r'"([^"]*)"', scope.group('alist'))
            else:
                actions = None
            out.append({'effect': m.group(1), 'principal': scope.group('pid'), 'actions': actions,
                        'resource': scope.group('rid'), 'conditions': conditions, 'unless': unless,
                        'ranges': ranges})
        if text[last:].strip():
            raise ValueError('text outside a permit/forbid statement')
        return out
    except Exception as e:  # a policy we can't parse just produces no edges
        print(f"cedar policy not interpreted ({e}); no edges derived from it")
        return []


def _norm_name(text):
    return re.sub(r'[^a-z0-9]', '', (text or '').lower())


def _forbid_cancels(permit, action, forbids, dataset):
    """Return True if a forbid covers every case this permit slice allows (same caller, action and gateway).
    `dataset` is the slice's context.input.dataset value, where '*' means not limited."""
    def slice_value(field):
        if field == 'dataset':
            return dataset
        vals = permit['conditions'].get(field) or []
        return vals[0] if len(vals) == 1 else '*'

    for f in forbids:
        if f.get('ranges'):   # numeric limits aren't evaluated, so a forbid with one is never assumed to cancel a permit
            continue
        if f['principal'] is not None and f['principal'] != permit['principal']:
            continue
        if f['resource'] is not None and f['resource'] != permit['resource']:
            continue
        if f['actions'] is not None and action not in f['actions']:
            continue
        if all(slice_value(k) != '*' and slice_value(k) in v for k, v in f['conditions'].items()) and \
                all(slice_value(k) != '*' and slice_value(k) not in v for k, v in f['unless'].items()):
            return True
    return False


def derive_cedar_edges(cedar, roles, targets, invokers=None):
    """Build the PERMITS, FORBIDS (with a `limit` property) and APPLIES_TO edges, and derive RoleName -CAN_CALL_TOOL-> GatewayTarget.

    A permit matches the gateway targets whose name is the action prefix (<Target>___<tool>) or the whole
    action (<Target>, for an HTTP runtime target, which is an action group matched with `action in`).
    A permit that names no caller (the open starting state) applies to every role that can invoke the
    gateway (`invokers` maps gateway ARN to role ARNs). CAN_CALL_TOOL carries dataset, the
    context.input.dataset condition ('*' means no limit). The edge is dropped when a forbid for the same
    caller and action covers every case the permit allows.

    A policy only affects the gateways its engine is attached to (cedar['enforced_by']), even if its
    `resource` names a gateway. An engine that isn't in ENFORCE mode blocks nothing: LOG_ONLY just logs its
    decisions, and an unknown mode is treated the same way. Every role that can invoke such a gateway gets
    CAN_CALL_TOOL to each of its targets (dataset '*', actions '*', viapolicy 'policy engine <mode>'). The
    policies on that engine still produce PERMITS, FORBIDS and APPLIES_TO, but no CAN_CALL_TOOL edges of
    their own.
    """
    permits, forbids, applies, calls = {}, {}, {}, {}
    gateways_of_engine, not_enforced = {}, {}   # engine -> [gateway]; gateway -> mode of an engine that blocks nothing
    for e in cedar.get('enforced_by', []):
        gateways_of_engine.setdefault(e['to'], []).append(e['from'])
        if e.get('mode') != 'ENFORCE':
            not_enforced[e['from']] = e.get('mode') or 'mode unknown'
    targets_by_gateway = {}
    for t in targets:
        targets_by_gateway.setdefault(t['gatewayarn'], []).append(t)
    role_by_key = {}
    for arn in roles:
        role_by_key.setdefault((arn.split(':')[4], arn.split('/')[-1]), arn)

    def find_role(principal):
        acct, name = _cedar_role(principal)
        if not name:
            return ''
        if (acct, name) in role_by_key:
            return role_by_key[(acct, name)]
        same = [a for (_, n), a in role_by_key.items() if n == name]  # name only, any account
        return same[0] if len(same) == 1 else ''

    parsed = []  # (policy, statement)
    for pol in cedar.get('policies', {}).values():
        stmts = pol['_parsed'] if '_parsed' in pol else parse_cedar(pol.get('statement', ''))
        parsed.extend((pol, s) for s in stmts)
    forbids_by_engine = {}
    for pol, s in parsed:
        if s['effect'] == 'forbid':
            forbids_by_engine.setdefault(pol['enginearn'], []).append(s)

    for pol, s in parsed:
        cand = [g for g in gateways_of_engine.get(pol['enginearn'], []) if not s['resource'] or s['resource'] == g]
        role = find_role(s['principal']) if s['principal'] else ''
        if role:
            applies[(pol['id'], role)] = {'from': pol['id'], 'to': role, 'effect': s['effect']}
        matched = {}  # target id -> (target, [action ids])
        for t in [t for g in cand for t in targets_by_gateway.get(g, [])]:
            if s['actions'] is None:
                matched.setdefault(t['id'], (t, []))[1].append('*')
                continue
            for action in s['actions']:
                prefix = action.partition('___')[0]   # <Target>___<tool>, or just <Target> (an action group)
                if _norm_name(prefix) == _norm_name(t.get('name')):
                    matched.setdefault(t['id'], (t, []))[1].append(action)
        for tid, (t, acts) in matched.items():
            # The limit is a property on the single policy -> target edge, not a separate edge.
            limit = '; '.join([f"{f} = {' | '.join(v)}" for f, v in s['conditions'].items()]
                              + [f"{f} {c}" for f, c in s.get('ranges', {}).items()]
                              + [f"only {f} in {', '.join(v)}" for f, v in s['unless'].items()])
            if s['effect'] != 'permit':
                forbids[(pol['id'], tid)] = {'from': pol['id'], 'to': tid, 'action': ','.join(acts), 'limit': limit}
                continue
            permits[(pol['id'], tid)] = {'from': pol['id'], 'to': tid, 'action': ','.join(acts), 'limit': limit}
            if t['gatewayarn'] in not_enforced:
                continue   # every invoker reaches every target on this gateway (handled below)
            callers = [role] if role else (sorted((invokers or {}).get(t['gatewayarn'], [])) if not s['principal'] else [])
            engine_forbids = forbids_by_engine.get(pol['enginearn'], [])
            for caller in callers:
                for dataset in s['conditions'].get('dataset') or ['*']:
                    live = [a for a in acts if a == '*' or not _forbid_cancels(s, a, engine_forbids, dataset)]
                    if not live:
                        continue
                    e = calls.setdefault((caller, tid, dataset), {'from': caller, 'to': tid, 'dataset': dataset,
                                                                  'actions': [], 'policies': []})
                    e['actions'] += [a for a in live if a not in e['actions']]
                    if pol['name'] not in e['policies']:
                        e['policies'].append(pol['name'])
    for g, mode in not_enforced.items():
        for t in targets_by_gateway.get(g, []):
            for caller in sorted((invokers or {}).get(g, [])):
                calls[(caller, t['id'], '*')] = {'from': caller, 'to': t['id'], 'dataset': '*', 'actions': ['*'],
                                                 'policies': [f"policy engine {mode}"]}
    for e in calls.values():
        e['actions'] = ','.join(e['actions'])
        e['viapolicy'] = ' | '.join(e.pop('policies'))
    return {'permits': list(permits.values()), 'forbids': list(forbids.values()), 'applies_to': list(applies.values()),
            'can_call_tool': list(calls.values())}
