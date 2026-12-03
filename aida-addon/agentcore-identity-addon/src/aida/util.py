"""Small helpers shared by the inventory and export steps."""

import json
import re
from concurrent.futures import ThreadPoolExecutor

from aida import config


def parallel_map(fn, items, workers=None):
    """Run [fn(item) for item in items] on up to `workers` threads (default config.MAX_WORKERS) and return the
    results in item order. If fn raises, the exception from the earliest item is re-raised, as a plain loop
    would do."""
    items = list(items)
    workers = min(workers or config.MAX_WORKERS, len(items))
    if workers <= 1:
        return [fn(item) for item in items]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(fn, items))


def _paginate(method, item_key, **kwargs):
    items, token = [], None
    while True:
        if token:
            kwargs['nextToken'] = token
        resp = method(**kwargs)
        items.extend(resp.get(item_key, []))
        token = resp.get('nextToken')
        if not token:
            return items


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# Keep Neptune string properties well under the 1 MB limit. In practice a role's policy JSON
# is about 1-2 KB.
MAX_PROP_CHARS = 4000
TRUNC_MARK = '...[truncated]'


def _clip(text, limit=MAX_PROP_CHARS):
    """Return (text clipped to <= limit chars with a marker, was_clipped)."""
    if len(text) <= limit:
        return text, False
    return text[:limit - len(TRUNC_MARK)] + TRUNC_MARK, True


def _compact(obj):
    """Compact single-line JSON (ASCII-escaped, so no raw newlines or unicode)."""
    return json.dumps(obj, separators=(',', ':'), default=str)


def _iso(value):
    return value.isoformat() if hasattr(value, 'isoformat') else (value or '')


def _error_code(exc):
    return (getattr(exc, 'response', None) or {}).get('Error', {}).get('Code', '')


def read_error(kind, account, resource, exc):
    """Describe one read failure. Collection functions return these so a partial read isn't mistaken for a full one:

      {'kind':     what was being read: tags, gateways, cedar, providers, buckets, roles, lambdas, unused, services,
       'account':  the account read,
       'resource': the ARN or name read (the API operation when a whole listing failed),
       'error':    '<ErrorCode>: <message>' (the exception class name when there is no AWS error code)}

    It also logs the failure."""
    message = ((getattr(exc, 'response', None) or {}).get('Error') or {}).get('Message') or exc
    error = _clip(f"{_error_code(exc) or type(exc).__name__}: {message}", 500)[0]
    print(f"read failed ({kind}, account {account}): {resource}: {error}")
    return {'kind': kind, 'account': account, 'resource': resource, 'error': error}


def _glob_match(pattern, text, ci=False):
    """IAM-style * and ? wildcards; everything else is literal."""
    if ci:
        pattern, text = pattern.lower(), text.lower()
    if pattern == '*' or pattern == text:
        return True
    if '*' not in pattern and '?' not in pattern:
        return False
    rx = ''.join('.*' if ch == '*' else '.' if ch == '?' else re.escape(ch) for ch in pattern)
    return re.match('^' + rx + '$', text, re.DOTALL) is not None


def _tag_props(tags):
    """Owner / environment / data-classification tags copied onto the node (case-insensitive)."""
    lowered = {str(k).lower().replace('-', '').replace('_', ''): v for k, v in (tags or {}).items()}
    return {'owner': lowered.get('owner', ''), 'environment': lowered.get('environment', ''),
            'dataclassification': lowered.get('dataclassification', '')}


def _add_edge(store, key, base, policy, sid, actions):
    """Add an edge, or merge into the existing one, collecting the policies and actions behind it."""
    e = store.setdefault(key, dict(base, viapolicy=[], actions=[]))
    via = f"{policy} (Sid: {sid})" if policy and sid else policy
    if via and via not in e['viapolicy']:
        e['viapolicy'].append(via)
    for a in actions:
        if a not in e['actions']:
            e['actions'].append(a)


def _finalize_edges(store):
    out = []
    for e in store.values():
        e = dict(e)
        e['viapolicy'] = _clip(' | '.join(e['viapolicy']))[0]
        e['actions'] = _clip(','.join(e['actions']))[0]
        out.append(e)
    return out
