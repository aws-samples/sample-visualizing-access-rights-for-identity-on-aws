"""Friendly display names for agents, gateways, their roles and workload identities."""

import re

from aida import config


def _strip_project_prefix(name, sep_ok=('_', '-')):
    """Remove the project prefix, matched as ^<DISPLAY_STRIP_PREFIX>[A-Za-z]*[_-].

    AgentIdGraph_Research -> Research, AgentIdGraphAida_Orchestrator -> Orchestrator,
    AgentIdGraphAida-AidaGW -> AidaGW. A prefix that already ends in a separator is
    removed exactly as given. If no separator follows the prefix, the name is left alone.
    """
    prefix = config.DISPLAY_STRIP_PREFIX
    if not prefix or not name.startswith(prefix):
        return name
    if prefix[-1] in sep_ok:
        return name[len(prefix):] or name
    m = re.match(r'^' + re.escape(prefix) + r'[A-Za-z]*[_-]', name)
    return (name[m.end():] or name) if m else name


def _display_name(runtime_name, account, home_account, names=None):
    """Display name for a runtime, e.g. AgentIdGraphAida_Orchestrator -> Orchestrator.

    Agents in other accounts get a "-<account name>" suffix, depending on DISPLAY_ACCOUNT_SUFFIX (non-home,
    aliased or never). names maps account id to the account's name in ARIA-gv's account table
    (aida.accounts.account_names). An account with no name is shown by its id."""
    name = _strip_project_prefix(runtime_name)
    if account != home_account and config.DISPLAY_ACCOUNT_SUFFIX != 'never':
        label = (names or {}).get(account)
        if label or config.DISPLAY_ACCOUNT_SUFFIX != 'aliased':
            name += '-' + (label or account)
    return name


def _gateway_display_name(gateway_name):
    """Display name for a gateway, e.g. AgentIdGraphAida-AidaGW -> AidaGW. Same prefix rule as runtimes."""
    return _strip_project_prefix(gateway_name)


def apply_display_names(runtimes, roles, gateways, identities, home_account, names=None):
    """Set display names on the nodes, in place. names maps account id to account name (see _display_name).

    Runtimes: project prefix removed, plus the account name as a suffix outside the home account ("Auditor-Prod").
    Execution roles: named after their agent ("Orchestrator-role"). Other roles keep their own name.
    Gateways: project prefix removed ("AidaGW").
    Workload identities: "<agent or gateway>-identity".
    """
    for row in runtimes.values():
        row['name'] = _display_name(row['name'], row['accountid'], home_account, names)
    for rt in runtimes.values():
        role = roles.get(rt['executionrolearn'])
        if role:
            role['name'] = rt['name'] + '-role'
    for g in gateways.values():
        g['name'] = _gateway_display_name(g['name'])
    owner_name = {r['id']: r['name'] for r in runtimes.values()}
    owner_name.update({g['id']: g['name'] for g in gateways.values()})
    for e in identities['edges']:
        wi = identities['nodes'].get(e['to'])
        if wi and e['from'] in owner_name:
            wi['name'] = owner_name[e['from']] + '-identity'
