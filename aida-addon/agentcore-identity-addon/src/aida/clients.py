"""boto3 clients for the home account, and helpers that assume the read-only role in other accounts.

Steps look up the home clients on this module when they run (clients.s3, clients.sfn, ...), so a test
can swap one for a fake. All assumed-role sessions share the default session's service-model loader,
which saves loading the service models from disk again for every account. boto3 clients are thread safe
but creating them isn't, so client creation takes a lock.
"""

import threading

import boto3
import botocore.session
from botocore.config import Config

BOTO_CONFIG = Config(retries={'max_attempts': 10, 'mode': 'adaptive'}, max_pool_connections=50)

agentcore = boto3.client('bedrock-agentcore-control', config=BOTO_CONFIG)
iam = boto3.client('iam', config=BOTO_CONFIG)
sts = boto3.client('sts', config=BOTO_CONFIG)
accessanalyzer = boto3.client('accessanalyzer', config=BOTO_CONFIG)
s3 = boto3.client('s3', config=BOTO_CONFIG)
lambda_cli = boto3.client('lambda', config=BOTO_CONFIG)
dynamodb = boto3.client('dynamodb', config=BOTO_CONFIG)
sfn = boto3.client('stepfunctions', config=BOTO_CONFIG)
sns = boto3.client('sns', config=BOTO_CONFIG)

_CREATE_LOCK = threading.RLock()


def _home_clients():
    """Map each service name to its home-account client. The map is built on each call rather than at import,
    so it picks up a client that a test has replaced (clients.s3 = fake)."""
    return {'bedrock-agentcore-control': agentcore, 'iam': iam, 'sts': sts, 'accessanalyzer': accessanalyzer,
            's3': s3, 'lambda': lambda_cli, 'dynamodb': dynamodb, 'stepfunctions': sfn, 'sns': sns}


def _shared_loader():
    """Return the default session's service-model loader, which caches every model it loads."""
    with _CREATE_LOCK:
        return boto3._get_default_session()._session.get_component('data_loader')


def _assumed_session(role_arn, region):
    # AssumeRole runs outside the lock, so several accounts can assume their roles at the same time.
    creds = sts.assume_role(RoleArn=role_arn, RoleSessionName='AgentGraphCollector')['Credentials']
    with _CREATE_LOCK:
        core = botocore.session.get_session()
        core.register_component('data_loader', _shared_loader())
        return boto3.Session(aws_access_key_id=creds['AccessKeyId'],
                             aws_secret_access_key=creds['SecretAccessKey'],
                             aws_session_token=creds['SessionToken'],
                             region_name=region, botocore_session=core)


class AccountClients:
    """Clients for one account. With an empty role_arn these are the home clients. Otherwise they come from a
    session that assumes role_arn once, on first use. Instances are safe to share between threads."""

    def __init__(self, role_arn, region):
        self.role_arn, self.region, self._session = role_arn or '', region, None

    def session(self):
        """Return this account's boto3 session (the default session for the home account)."""
        if not self.role_arn:
            return boto3.Session()
        if self._session is None:
            session = _assumed_session(self.role_arn, self.region)
            with _CREATE_LOCK:
                if self._session is None:
                    self._session = session
        return self._session

    def client(self, service):
        if not self.role_arn:
            return _home_clients()[service]
        session = self.session()
        with _CREATE_LOCK:
            return session.client(service, config=BOTO_CONFIG)
