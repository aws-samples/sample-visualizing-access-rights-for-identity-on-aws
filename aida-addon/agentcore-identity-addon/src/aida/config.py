"""Settings read from environment variables and shared by all the AidaStateMachine steps.

Other modules read these as config.<NAME> when they need them, never with `from config import NAME`.
That way a test or a local run can change a value here and every step sees the change.
"""

import os
import re


def env_flag(name, default='false'):
    """Return True if the variable is 1, true or yes, in any case."""
    return os.environ.get(name, default).lower() in ('1', 'true', 'yes')


# ---- accounts ----
# These are read on every call, so a test or local run can change them between runs.
ACCOUNT_SCOPES = ('organization', 'account')
_ROLE_NAME = re.compile(r'^[\w+=,.@-]{1,64}$')         # an IAM role name (no path)
_TABLE_NAME = re.compile(r'^[A-Za-z0-9_.-]{3,255}$')   # a DynamoDB table name


def account_scope():
    """ACCOUNT_SCOPE: "organization" (the default) reads every ACTIVE account in the ARIA-gv account table.
    "account" reads only the account the add-on is deployed in."""
    scope = os.environ.get('ACCOUNT_SCOPE', 'organization').strip().lower() or 'organization'
    if scope not in ACCOUNT_SCOPES:
        raise ValueError(f"ACCOUNT_SCOPE must be one of {', '.join(ACCOUNT_SCOPES)}, not {scope!r}")
    return scope


def member_role_name():
    """MEMBER_ROLE_NAME: the read-only role (cross-account-read-role.yaml) in each of the organization's
    other accounts. Defaults to AriaAgentGraphReadOnly."""
    name = os.environ.get('MEMBER_ROLE_NAME', 'AriaAgentGraphReadOnly').strip() or 'AriaAgentGraphReadOnly'
    if not _ROLE_NAME.match(name):
        raise ValueError(f"MEMBER_ROLE_NAME is not an IAM role name: {name!r}")
    return name


def accounts_table():
    """ARIA_ACCOUNTS_TABLE: ARIA-gv's account table in this account and region (default AriaIdCAccounts)."""
    name = os.environ.get('ARIA_ACCOUNTS_TABLE', 'AriaIdCAccounts').strip() or 'AriaIdCAccounts'
    if not _TABLE_NAME.match(name):
        raise ValueError(f"ARIA_ACCOUNTS_TABLE is not a DynamoDB table name: {name!r}")
    return name


# ---- discovery filters ----
NAME_PREFIX = os.environ.get('AGENTCORE_NAME_PREFIX', '')
TAG_KEY = os.environ.get('AGENTCORE_TAG_KEY', '')
TAG_VALUE = os.environ.get('AGENTCORE_TAG_VALUE', '')

# ---- display names ----
DISPLAY_STRIP_PREFIX = os.environ.get('DISPLAY_STRIP_PREFIX', 'AgentIdGraph')
DISPLAY_ACCOUNT_SUFFIX = os.environ.get('DISPLAY_ACCOUNT_SUFFIX', 'non-home').strip().lower()

# ---- AWS Agent Registry ----
REGISTRY_INTEGRATION = env_flag('REGISTRY_INTEGRATION', 'true')

# ---- S3 data plane ----
BUCKET_INVENTORY = env_flag('BUCKET_INVENTORY', 'true')
BUCKET_SCOPE = os.environ.get('BUCKET_SCOPE', 'classified').strip().lower()
BUCKET_MAX_READS = int(os.environ.get('BUCKET_MAX_READS', '300'))
DATASET_BUCKETS = dict(
    pair.strip().split('=', 1) for pair in os.environ.get('DATASET_BUCKETS', '').split(',') if '=' in pair)

# ---- IAM Access Analyzer ----
UNUSED_MAX_DETAIL_CALLS = int(os.environ.get('UNUSED_MAX_DETAIL_CALLS', '200'))

# ---- concurrency ----
# How many accounts a multi-account step (Roles, UnusedAccess) reads at once inside one function.
# 1 means one account at a time.
MAX_WORKERS = max(1, int(os.environ.get('AIDA_MAX_WORKERS', '8')))
# How many child executions of the Accounts map run at once. Each one reads a single account (template
# parameter AccountConcurrency). The Prepare step passes this to the map as MaxConcurrencyPath.
ACCOUNT_CONCURRENCY = max(1, int(os.environ.get('ACCOUNT_CONCURRENCY', '20')))
