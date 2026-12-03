"""Collector entry point for the ARIA-gv AgentCore identity add-on.

The collection runs as the AidaStateMachine Step Functions workflow (see aida/steps.py and
template.yaml). It runs one inventory step per resource type and account, then an export step that
writes the Neptune CSVs for AriaExportGraphStateMachine to import. The code is in aida/:

  aida/inventory_agentcore.py    runtimes, gateways, targets, workload identities, policy engines, Cedar policies
  aida/inventory_iam.py          role policies, Lambda functions behind targets, unused-access findings
  aida/inventory_credentials.py  outbound auth: credential providers and their SaaS services
  aida/inventory_services.py     external services outside AgentCore Identity (Slack topic)
  aida/inventory_registry.py     AWS Agent Registry records
  aida/inventory_buckets.py      S3 data plane
  aida/accounts.py               the accounts a run reads (ACCOUNT_SCOPE: one account or the organization)
  aida/cedar.py, aida/graph.py   the derived edges
  aida/naming.py                 display names
  aida/csv_export.py             Neptune CSVs, DynamoDB inventory, ARIA export guard
  aida/steps.py                  the state machine's task handlers

This module re-exports the aida modules (collector.discover, collector.derive_edges, collector.sts, ...)
so other code that reuses the discovery, such as the escalation detector, can import it from here. Any
attribute not defined in this file is looked up in the aida modules. Settings live in aida.config, so set
them there: the aida code never sees a value assigned on this module.

To run locally, `python collector.py` runs every step in one process. The inventory is held in memory
unless INVENTORY_TABLE_PREFIX names the DynamoDB inventory tables. Accounts come from ARIA-gv's account
table unless ACCOUNT_SCOPE=account.
"""

import importlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

_MODULES = ('aida.clients', 'aida.config', 'aida.util', 'aida.accounts', 'aida.naming', 'aida.inventory_agentcore',
            'aida.inventory_iam', 'aida.inventory_credentials', 'aida.inventory_services',
            'aida.inventory_registry', 'aida.inventory_buckets', 'aida.cedar', 'aida.graph',
            'aida.csv_export', 'aida.inventory_store', 'aida.steps')
_LOADED = [importlib.import_module(m) for m in _MODULES]  # nosemgrep: non-literal-import  # the fixed list above


def __getattr__(name):
    """Look up collector.<name> in the aida modules, in _MODULES order. The lookup runs on every access, so it
    picks up values changed in those modules."""
    for module in _LOADED:
        if name in vars(module):
            return vars(module)[name]
    raise AttributeError(f"module 'collector' has no attribute {name!r}")


def lambda_handler(event, context):
    """Run every AidaStateMachine step in this process. This is for local runs; when deployed, the state
    machine runs the steps. Without INVENTORY_TABLE_PREFIX the inventory is kept in memory, not in DynamoDB."""
    from aida import inventory_store, steps
    if not os.environ.get('INVENTORY_TABLE_PREFIX'):
        inventory_store.use(inventory_store.MemoryStore())
    try:
        result = steps.run_local(event or {})
    finally:
        inventory_store.use(None)
    print(f"AgentCore identity add-on complete: {json.dumps(result, default=str)}")
    return {'statusCode': 200, 'body': json.dumps(result, default=str)}


if __name__ == '__main__':
    lambda_handler({}, None)
