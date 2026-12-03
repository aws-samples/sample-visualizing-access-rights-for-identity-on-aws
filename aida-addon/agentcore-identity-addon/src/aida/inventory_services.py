"""External services reached outside AgentCore Identity: an SNS topic tagged for Slack.

SaaS services behind credential providers are handled in inventory_credentials. MCP servers that an agent
calls directly are worked out from the runtime environment (graph.derive_runtime_links).
"""

from aida.inventory_iam import _statements_from_policies
from aida.util import _error_code, read_error

# Observability-only statements don't count as reach (the same rule as graph.OBS_ACTION_PREFIXES).
_OBS_ACTION_PREFIXES = ('logs:', 'xray:', 'cloudwatch:')


# ---- Slack: a tagged SNS topic that feeds a Chatbot channel --------------------
# deploy/slack.yaml tags its topic aria-integration=slack. When a role can publish to a topic like that,
# the graph gets (ExternalResource topic) -[DELIVERS_TO]-> (ExternalService Slack), which shows where the
# Notification agent's messages end up. Only topics in the collector's own account and region are read,
# and a failed read doesn't stop the run.

def collect_slack_topics(sns, region, account, resources):
    """Return ({service id: node}, [DELIVERS_TO edges], errors) for the SNS topics in `resources` that are
    tagged for Slack. Only exact topic ARNs in the sns client's own region and account are read, because this
    client can't read another account's topic or an ARN pattern. Topics that no longer exist are skipped.
    errors lists any other read failures (aida.util.read_error)."""
    services, edges, errors = {}, [], []
    for arn in resources:
        parts = arn.split(':')
        if len(parts) != 6 or parts[2:5] != ['sns', region, account] or '*' in arn or '?' in arn:
            continue
        try:
            tags = {t['Key']: t['Value'] for t in sns.list_tags_for_resource(ResourceArn=arn).get('Tags', [])}
        except Exception as e:
            if _error_code(e) != 'ResourceNotFound':   # a role policy may still name a deleted topic
                errors.append(read_error('services', account, arn, e))
            continue
        if tags.get('aria-integration') == 'slack':
            services['external-service:slack'] = {'id': 'external-service:slack', 'name': 'Slack', 'kind': 'saas'}
            edges.append({'from': arn, 'to': 'external-service:slack'})
    return services, edges, errors


def topics_in_role_policies(roles):
    """Return the SNS topic ARNs named in the roles' Allow statements. These become ExternalResource nodes.

    Uses the policy documents that enrich_roles cached on each role (_policies), and skips
    observability-only statements as graph.derive_edges does."""
    topics = []
    for role in roles.values():
        for stmt in _statements_from_policies(role.get('_policies') or []):
            if stmt['effect'] != 'Allow':
                continue
            if stmt['actions'] and all(any(a.startswith(p) for p in _OBS_ACTION_PREFIXES) for a in stmt['actions']):
                continue
            for res in stmt['resources']:
                if isinstance(res, str) and ':sns:' in res and res not in topics:
                    topics.append(res)
    return topics
