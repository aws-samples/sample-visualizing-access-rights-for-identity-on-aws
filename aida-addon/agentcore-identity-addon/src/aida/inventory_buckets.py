"""S3 data plane: the bucket inventory (tags and bucket policies) and the GRANTS_ACCESS_TO edges that
bucket policies produce."""

import json
import re

from aida import config
from aida.util import _add_edge, _as_list, _error_code, _finalize_edges, _glob_match, _tag_props, read_error


# ---- Data plane: S3 bucket inventory ---------------------------------------------
# Each account's buckets become ExternalResource nodes (resourcetype S3, id arn:aws:s3:::name)
# with the properties dataclassification, owneraccount and dataset. By default only buckets with a
# data-classification tag are included. Bucket policies become
# (bucket)-[:GRANTS_ACCESS_TO]->(RoleName | AccountName) edges, and a role's wildcard s3 grant is
# expanded into a CAN_ACCESS edge to each bucket (see derive_edges). A failed read is recorded and
# skipped rather than stopping the run.

# S3 actions that read or change data. A grant has to cover at least one of them to count as access.
S3_DATA_ACTIONS = ('s3:getobject', 's3:putobject', 's3:deleteobject', 's3:listbucket', 's3:getobjectversion')

# CDK bootstrap assets bucket (cdk-<qualifier>-assets-<account>-<region>), with or without /objects.
_CDK_ASSETS_BUCKET = re.compile(r'^arn:aws[a-z-]*:s3:::cdk-[a-z0-9]+-assets-[0-9]+-[a-z0-9-]+(/.*)?$')


def _s3_data_actions(action_patterns):
    """Return the S3 data actions matched by the given action patterns (s3:*, s3:Get*, *, ...)."""
    pats = [str(a) for a in action_patterns]
    return {a for a in S3_DATA_ACTIONS if any(_glob_match(p, a, ci=True) for p in pats)}


def covers_s3_data(actions):
    """Return True if the actions value (a list or a comma-joined string) covers at least one S3 data action."""
    if isinstance(actions, str):
        actions = [a for a in actions.split(',') if a]
    return bool(_s3_data_actions(actions))


def _bucket_arn(name):
    return f"arn:aws:s3:::{name}"


def bucket_dataset(name, tags):
    """Work out which dataset a bucket holds: its 'dataset' tag, else DATASET_BUCKETS, else a '<dataset>-data' name."""
    lowered = {str(k).lower().replace('-', '').replace('_', ''): str(v) for k, v in (tags or {}).items()}
    if lowered.get('dataset'):
        return lowered['dataset'].strip().lower()
    for dataset, bucket in config.DATASET_BUCKETS.items():
        if bucket.strip() == name:
            return dataset.strip().lower()
    m = re.match(r'^([a-z0-9]+)-data(?:-|$)', name)
    return m.group(1) if m else ''


def collect_buckets(s3_cli, account):
    """Return ({bucket ARN: node}, errors) for one account. A failed call only affects that bucket or call.

    Each node is an ExternalResource row (id, name, resourcetype, platformdefault, patterns,
    dataclassification, owneraccount, dataset) plus a private _policy key holding the bucket policy
    document, or None. Buckets without a data-classification tag are skipped unless BUCKET_SCOPE=all,
    and CDK bootstrap buckets are always skipped.

    errors lists read failures (aida.util.read_error) for the bucket list, a bucket's tags (the bucket
    is then treated as untagged) or a bucket's policy (the node is kept but gets no GRANTS_ACCESS_TO
    edges). A bucket with no tags or no policy isn't an error.
    """
    out, errors = {}, []
    if not config.BUCKET_INVENTORY or s3_cli is None:
        return out, errors
    try:
        names = [b['Name'] for b in s3_cli.list_buckets().get('Buckets', [])]
    except Exception as e:
        errors.append(read_error('buckets', account, 'ListBuckets', e))
        return out, errors
    for name in sorted(names)[:config.BUCKET_MAX_READS]:
        arn = _bucket_arn(name)
        if _CDK_ASSETS_BUCKET.match(arn):
            continue
        tags = {}
        try:
            tags = {t['Key']: t['Value'] for t in s3_cli.get_bucket_tagging(Bucket=name).get('TagSet', [])}
        except Exception as e:
            if _error_code(e) != 'NoSuchTagSet':
                errors.append(read_error('buckets', account, arn, e))
        classification = _tag_props(tags)['dataclassification'].strip().lower()
        if not classification and config.BUCKET_SCOPE != 'all':
            continue
        policy = None
        try:
            policy = json.loads(s3_cli.get_bucket_policy(Bucket=name)['Policy'])
        except Exception as e:
            if _error_code(e) != 'NoSuchBucketPolicy':
                errors.append(read_error('buckets', account, arn, e))
        out[arn] = {'id': arn, 'name': name, 'resourcetype': 'S3', 'platformdefault': 'false', 'patterns': '',
                    'dataclassification': classification, 'owneraccount': account,
                    'dataset': bucket_dataset(name, tags), '_policy': policy}
    return out, errors


def _principal_arns(principal):
    if isinstance(principal, dict):
        return [p for p in _as_list(principal.get('AWS')) if isinstance(p, str)]
    return []  # '*' (public) can't be tied to a known role or account


def bucket_policy_grants(buckets, roles):
    """Build GRANTS_ACCESS_TO edges (bucket -> known RoleName, or bucket -> account id) from bucket-policy Allow statements.

    Only statements that allow at least one S3 data action count. Principals other than a role we
    collected or an account root are ignored. Conditions aren't evaluated, so a statement with a
    Condition is marked "[conditional]" in viapolicy.
    """
    store = {}
    for arn, b in buckets.items():
        doc = b.get('_policy') or {}
        for stmt in _as_list(doc.get('Statement')):
            if not isinstance(stmt, dict) or stmt.get('Effect') != 'Allow':
                continue
            actions = ['*'] if 'NotAction' in stmt else [str(a) for a in _as_list(stmt.get('Action'))]
            if not _s3_data_actions(actions):
                continue
            label = 'bucket policy' + (' [conditional]' if stmt.get('Condition') else '')
            for principal in _principal_arns(stmt.get('Principal')):
                target = None
                if principal in roles:
                    target = principal
                else:
                    m = re.match(r'^arn:aws[a-z-]*:iam::(\d{12}):root$', principal) or re.match(r'^(\d{12})$', principal)
                    if m:
                        target = m.group(1)
                if target:
                    _add_edge(store, (arn, target), {'from': arn, 'to': target, 'label': 'GRANTS_ACCESS_TO'},
                              label, stmt.get('Sid', '') or '', actions)
    return _finalize_edges(store)
