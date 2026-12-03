"""IAM roles behind the agents: policy documents, the Lambda functions behind gateway targets and their
execution roles, and IAM Access Analyzer unused-access findings."""

from aida import config
from aida.util import _as_list, _clip, _compact, _iso, _paginate, read_error


def _load_role_policies(iam_cli, role_arn):
    """Return ({'trust': AssumeRolePolicyDocument, 'policies': [{name, kind, arn?, document}]}, errors).

    Anything that can't be read (the trust policy, a policy list, a single policy) is left out and reported
    in errors (aida.util.read_error). The other calls still run.
    """
    role_name, account = role_arn.split('/')[-1], role_arn.split(':')[4]
    out, errors = {'trust': {}, 'policies': []}, []
    try:
        out['trust'] = iam_cli.get_role(RoleName=role_name)['Role'].get('AssumeRolePolicyDocument') or {}
    except Exception as e:
        errors.append(read_error('roles', account, role_arn, e))
    try:
        for page in iam_cli.get_paginator('list_role_policies').paginate(RoleName=role_name):
            for name in page.get('PolicyNames', []):
                try:
                    doc = iam_cli.get_role_policy(RoleName=role_name, PolicyName=name)['PolicyDocument']
                    out['policies'].append({'name': name, 'kind': 'inline', 'document': doc})
                except Exception as e:
                    errors.append(read_error('roles', account, f"{role_arn} inline policy {name}", e))
    except Exception as e:
        errors.append(read_error('roles', account, f"{role_arn} inline policies", e))
    try:
        for page in iam_cli.get_paginator('list_attached_role_policies').paginate(RoleName=role_name):
            for pol in page.get('AttachedPolicies', []):
                try:
                    meta = iam_cli.get_policy(PolicyArn=pol['PolicyArn'])['Policy']
                    ver = iam_cli.get_policy_version(PolicyArn=pol['PolicyArn'],
                                                     VersionId=meta['DefaultVersionId'])
                    out['policies'].append({'name': pol.get('PolicyName', meta.get('PolicyName', '')),
                                            'kind': 'managed', 'arn': pol['PolicyArn'],
                                            'document': ver['PolicyVersion']['Document']})
                except Exception as e:
                    errors.append(read_error('roles', account, pol.get('PolicyArn', ''), e))
    except Exception as e:
        errors.append(read_error('roles', account, f"{role_arn} attached policies", e))
    return out, errors


def _statements_from_policies(policies):
    """Flatten policy documents into a list of statements, each tagged with the policy it came from."""
    statements = []
    for pol in policies:
        doc = pol.get('document') or {}
        for stmt in _as_list(doc.get('Statement')):
            effect = stmt.get('Effect')
            if effect not in ('Allow', 'Deny'):
                continue
            orig = [a for a in _as_list(stmt.get('Action'))]
            statements.append({
                'effect': effect, 'actions': {a.lower() for a in orig}, 'orig_actions': orig,
                'resources': _as_list(stmt.get('Resource')),
                'policy': pol.get('name', ''), 'sid': stmt.get('Sid', '') or '',
                # Conditions aren't evaluated. A Deny with a Condition might not apply, so it never removes an Allow edge.
                'conditional': bool(stmt.get('Condition')),
            })
    return statements


def enrich_roles(roles, iam_by_account):
    """Attach the trust policy and policy documents to each role, read in the role's own account. Returns the
    read errors (aida.util.read_error). Roles whose account has no client in iam_by_account aren't read; the
    caller reports why that account couldn't be read."""
    errors = []
    for role_arn, role in roles.items():
        iam_cli = iam_by_account.get(role_arn.split(':')[4])
        loaded = {'trust': {}, 'policies': []}
        if iam_cli is not None:
            loaded, role_errors = _load_role_policies(iam_cli, role_arn)
            errors += role_errors
        trust_json, t_clip = _clip(_compact(loaded['trust']) if loaded['trust'] else '')
        pols_json, p_clip = _clip(_compact(loaded['policies']))
        role['trustpolicy'] = trust_json
        role['policies'] = pols_json
        role['policycount'] = str(len(loaded['policies']))
        role['policiestruncated'] = 'true' if (t_clip or p_clip) else 'false'
        role['_policies'] = loaded['policies']  # full documents, used to derive edges (not exported)
    return errors


# ---- Lambda functions behind gateway targets -----------------------------------
# A gateway target's Lambda (an ExternalResource of type Lambda) is linked to its execution role with
# (Lambda)-[:HAS_ROLE]->(RoleName). That makes it possible to ask what the tool behind a target can reach.

def collect_lambdas(targets, lambda_by_account):
    """Return ({function ARN: node}, errors) with the execution role and its details for each gateway-target
    Lambda. A function that can't be read is left out and reported in errors (aida.util.read_error).
    Functions whose account has no client in lambda_by_account are skipped; the caller reports why that
    account couldn't be read."""
    out, errors = {}, []
    for t in targets:
        arn = t.get('resourcearn') or ''
        if not arn.startswith('arn:') or ':function:' not in arn or arn in out:
            continue
        cli = lambda_by_account.get(arn.split(':')[4])
        if cli is None:
            continue
        try:
            cfg = cli.get_function_configuration(FunctionName=arn)
        except Exception as e:
            errors.append(read_error('lambdas', arn.split(':')[4], arn, e))
            continue
        out[arn] = {'id': arn, 'name': cfg.get('FunctionName', arn.split(':')[-1]),
                    'accountid': arn.split(':')[4], 'rolearn': cfg.get('Role', ''),
                    'runtime': cfg.get('Runtime', '')}
    return out, errors


# ---- IAM Access Analyzer unused-access findings --------------------------------
# Read directly rather than through ARIA's Access Analyzer poller, but written in ARIA's format:
# (:UnusedAccessFinding {~id = finding id}) nodes with the same property names as ARIA's
# AriaIdCUnusedAAFindings export, and (RoleName)-[:HAS_UNUSED_ACCESS]->(UnusedAccessFinding) edges.

UNUSED_ANALYZER_TYPES = ('ACCOUNT_UNUSED_ACCESS', 'ORGANIZATION_UNUSED_ACCESS')


def _list_unused_analyzers(aa_cli, account, errors):
    """Return the ACTIVE unused-access analyzers this client can see, or [] if there are none. If the listing
    fails, the failure is appended to errors (aida.util.read_error)."""
    found = []
    for atype in UNUSED_ANALYZER_TYPES:
        try:
            for a in _paginate(aa_cli.list_analyzers, 'analyzers', type=atype):
                if a.get('status') == 'ACTIVE':
                    found.append({'arn': a['arn'], 'type': atype, 'account': a['arn'].split(':')[4]})
        except Exception as e:
            errors.append(read_error('unused', account, f"ListAnalyzers {atype}", e))
    return found


def _finding_counts(aa_cli, analyzer_arn, finding_id):
    """Return (numberofunusedactions, numberofunusedservices, lastaccessed) from GetFindingV2.

    UnusedPermission findings carry one unusedPermissionDetails entry per service
    (serviceNamespace + actions[]); UnusedIAMRole findings carry only
    unusedIamRoleDetails.lastAccessed. The counting matches ARIA's own poller.
    """
    details, token = [], None
    while True:
        kw = {'analyzerArn': analyzer_arn, 'id': finding_id, 'maxResults': 100}
        if token:
            kw['nextToken'] = token
        resp = aa_cli.get_finding_v2(**kw)
        details.extend(resp.get('findingDetails', []))
        token = resp.get('nextToken')
        if not token:
            break
    perms = [d['unusedPermissionDetails'] for d in details if 'unusedPermissionDetails' in d]
    actions = sum(len(p.get('actions', [])) for p in perms)
    services = len({p.get('serviceNamespace') for p in perms if p.get('serviceNamespace')})
    seen = [d['unusedIamRoleDetails'].get('lastAccessed') for d in details if 'unusedIamRoleDetails' in d]
    seen += [p.get('lastAccessed') for p in perms]
    seen = [_iso(v) for v in seen if v]
    return actions, services, max(seen) if seen else ''


def collect_unused_findings(role_arns, aa_by_account):
    """Return the ACTIVE unused-access findings for the given role ARNs.

    aa_by_account maps account id to an accessanalyzer client. Each role is checked against the analyzers
    in its own account, plus any ORGANIZATION_UNUSED_ACCESS analyzer that any client can see. Returns
    {'nodes': {finding_id: node}, 'edges': [{from,to}], 'errors': [...]}, which is empty when there are no
    analyzers. A failure only affects that analyzer, role or finding. errors lists failures
    (aida.util.read_error) to read an analyzer list or a role's findings. A finding whose details can't be
    read is kept with zero counts and only logged, since the counts are just for display.
    """
    out = {'nodes': {}, 'edges': [], 'errors': []}
    analyzers = []  # (client, analyzer dict)
    for acct, cli in aa_by_account.items():
        for a in _list_unused_analyzers(cli, acct, out['errors']):
            if not any(a['arn'] == x['arn'] for _, x in analyzers):
                analyzers.append((cli, a))
    if not analyzers:
        return out

    detail_calls = 0
    for role_arn in role_arns:
        role_acct = role_arn.split(':')[4]
        for cli, a in analyzers:
            if a['type'] == 'ACCOUNT_UNUSED_ACCESS' and a['account'] != role_acct:
                continue
            try:
                findings = _paginate(
                    cli.list_findings_v2, 'findings', analyzerArn=a['arn'], maxResults=100,
                    filter={'resource': {'eq': [role_arn]}, 'status': {'eq': ['ACTIVE']}})
            except Exception as e:
                out['errors'].append(read_error('unused', role_acct, role_arn, e))
                continue
            for f in findings:
                fid = f['id']
                if fid in out['nodes']:
                    continue
                actions, services, last = 0, 0, ''
                if detail_calls < config.UNUSED_MAX_DETAIL_CALLS:
                    detail_calls += 1
                    try:
                        actions, services, last = _finding_counts(cli, a['arn'], fid)
                    except Exception as e:  # keep the finding, just without counts
                        print(f"get_finding_v2 {fid} failed: {e}")
                out['nodes'][fid] = {
                    'id': fid, 'resourcearn': f.get('resource', role_arn),
                    'findingtype': f.get('findingType', ''), 'accesstype': 'UNUSED',
                    'resourcetype': f.get('resourceType', ''), 'status': f.get('status', ''),
                    'numberofunusedactions': str(actions), 'numberofunusedservices': str(services),
                    'lastaccessed': last,
                }
                out['edges'].append({'from': role_arn, 'to': fid})
    return out
