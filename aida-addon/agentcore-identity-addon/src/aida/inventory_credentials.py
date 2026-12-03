"""Outbound auth: AgentCore Identity credential providers (OAuth2 / API key) and the SaaS services they
authenticate to."""

import re

from aida.util import _paginate, read_error


# ---- Outbound credential providers (AgentCore Identity) -------------------------
# (AgentRuntime)-[:USES_CREDENTIAL]->(CredentialProvider)-[:AUTHENTICATES_TO]->(ExternalService)
# USES_CREDENTIAL comes from a role grant of bedrock-agentcore:GetResourceOauth2Token or
# GetResourceApiKey on the provider ARN. Only names and vendors are read, never secrets.

_SERVICE_NAMES = {'github': 'GitHub', 'slack': 'Slack', 'google': 'Google', 'salesforce': 'Salesforce',
                  'atlassian': 'Atlassian', 'microsoft': 'Microsoft', 'zoom': 'Zoom', 'apikey': 'API key service'}


# Vendors that can issue a gateway's inbound JWT. Only providers for these vendors are read with
# GetOauth2CredentialProvider (one call each), to get the client id and match it against a CUSTOM_JWT
# gateway's allowedclients. The secret is never read.
JWT_CLIENT_VENDORS = ('CustomOauth2', 'CognitoOauth2', 'OktaOauth2', 'Auth0Oauth2', 'MicrosoftOauth2', 'OneLoginOauth2',
                      'PingOneOauth2', 'CyberArkOauth2', 'FusionAuthOauth2')


def _oauth2_client_id(ac, name):
    """Return the client id of an OAuth2 credential provider, or '' if it has none. The client id is public.
    The response also names the secret's ARN, which is thrown away."""
    out = ac.get_oauth2_credential_provider(name=name).get('oauth2ProviderConfigOutput') or {}
    for cfg in out.values():   # the config is a union: customOauth2ProviderConfig, includedOauth2ProviderConfig, ...
        if isinstance(cfg, dict) and cfg.get('clientId'):
            return str(cfg['clientId'])
    return ''


def collect_credential_providers(ac, account):
    """Return ({provider ARN: node}, {service id: node}, errors).

    List methods missing from this boto3 version are skipped. Providers from a JWT_CLIENT_VENDORS vendor also
    get clientid, which is matched against a CUSTOM_JWT gateway's allowedclients to build the JWT
    CAN_INVOKE_GATEWAY edges. errors lists failures (aida.util.read_error) to read a provider list or a client
    id. A provider whose client id can't be read is kept, with clientid ''."""
    providers, services, errors = {}, {}, []
    for kind, method, operation in (('oauth2', 'list_oauth2_credential_providers', 'ListOauth2CredentialProviders'),
                                    ('apikey', 'list_api_key_credential_providers', 'ListApiKeyCredentialProviders')):
        fn = getattr(ac, method, None)
        if fn is None:
            print(f"{method} not available in this boto3; skipping {kind} credential providers")
            continue
        try:
            listed = _paginate(fn, 'credentialProviders')
        except Exception as e:
            errors.append(read_error('providers', account, operation, e))
            continue
        for p in listed:
            vendor = p.get('credentialProviderVendor') or ('ApiKey' if kind == 'apikey' else 'Custom')
            service = re.sub(r'(?i)oauth2$', '', vendor) or vendor
            sid = f"external-service:{service.lower()}"
            services.setdefault(sid, {'id': sid, 'name': _SERVICE_NAMES.get(service.lower(), service)})
            client_id = ''
            if kind == 'oauth2' and vendor in JWT_CLIENT_VENDORS:
                try:
                    client_id = _oauth2_client_id(ac, p.get('name', ''))
                except Exception as e:
                    errors.append(read_error('providers', account, p['credentialProviderArn'], e))
            providers[p['credentialProviderArn']] = {
                'id': p['credentialProviderArn'], 'name': p.get('name', ''), 'vendor': vendor,
                'authtype': kind, 'accountid': account, 'service': sid, 'clientid': client_id}
    return providers, services, errors
