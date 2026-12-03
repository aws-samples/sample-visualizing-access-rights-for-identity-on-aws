"""Which accounts a run reads (ACCOUNT_SCOPE).

  organization (default)  the home account, then every ACTIVE account in ARIA-gv's account table
                          (ARIA_ACCOUNTS_TABLE, default AriaIdCAccounts, which ARIA-gv fills from AWS
                          Organizations). Each one is read through MEMBER_ROLE_NAME (cross-account-read-role.yaml).
  account                 only the home account, where the add-on is deployed

The organization list fails closed. If the table can't be read or has no active accounts, account_list
raises. Carrying on with fewer accounts would mark everything in the missing accounts as removed, and the
export would then reload the graph without their agents.
"""

import re

from aida import clients, config

_ACCOUNT_ID = re.compile(r'^\d{12}$')
# AWS Organizations account names are printable ASCII, up to 50 characters. Anything else is dropped.
_NAME_CHARS = re.compile(r'[^\x20-\x7e]')
MAX_NAME_CHARS = 50


def _clean_name(value):
    return _NAME_CHARS.sub('', value if isinstance(value, str) else '').strip()[:MAX_NAME_CHARS]


def _partition():
    return getattr(getattr(clients.dynamodb, 'meta', None), 'partition', None) or 'aws'


def organization_accounts():
    """Return {account id: name} for every ACTIVE account in ARIA-gv's account table, reading all pages.
    Rows whose id isn't a 12-digit account id are skipped. Raises if the table can't be read or has no
    active accounts."""
    table = config.accounts_table()
    found = {}
    try:
        pages = clients.dynamodb.get_paginator('scan').paginate(
            TableName=table, ConsistentRead=True, ProjectionExpression='#i, #n, #s',
            ExpressionAttributeNames={'#i': 'AccountId', '#n': 'Name', '#s': 'Status'})
        for page in pages:
            for item in page.get('Items', []):
                acct = (item.get('AccountId') or {}).get('S', '')
                status = (item.get('Status') or {}).get('S', '')
                if not _ACCOUNT_ID.match(acct):
                    print(f"skipping account table row {acct!r}: not a 12-digit account id")
                    continue
                if status == 'ACTIVE':
                    found[acct] = _clean_name((item.get('Name') or {}).get('S', ''))
    except Exception as e:
        raise RuntimeError(f"cannot read the account table {table} (ACCOUNT_SCOPE organization): "
                           f"{type(e).__name__}: {e}") from e
    if not found:
        raise RuntimeError(f"the account table {table} lists no ACTIVE account (ACCOUNT_SCOPE organization); "
                           "check that ARIA-gv's ListAccounts step has run, or set ACCOUNT_SCOPE=account")
    return found


def account_list(home):
    """Return the run's accounts as [{account, roleArn, name}].

    The home account comes first, with roleArn ''. With ACCOUNT_SCOPE=organization, every other ACTIVE
    account in the account table follows in account id order, with roleArn set to that account's
    MEMBER_ROLE_NAME role. name is the account's name in the table, or '' if it has none (always '' with
    ACCOUNT_SCOPE=account). The detector calls this too."""
    if config.account_scope() == 'account':
        return [{'account': home, 'roleArn': '', 'name': ''}]
    names = organization_accounts()
    role, partition = config.member_role_name(), _partition()
    accounts = [{'account': home, 'roleArn': '', 'name': names.get(home, '')}]
    for acct in sorted(names):
        if acct != home:
            accounts.append({'account': acct, 'roleArn': f"arn:{partition}:iam::{acct}:role/{role}",
                             'name': names[acct]})
    return accounts


def account_names(accounts):
    """Return {account id: name} for the run's accounts that have a name, for use in display names."""
    return {a['account']: a['name'] for a in accounts or [] if a.get('name')}
