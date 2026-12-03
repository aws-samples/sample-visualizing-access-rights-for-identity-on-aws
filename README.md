# ARIA-gv (Access Rights for Identity on AWS - graph visualization)

> This solution was initially shown at AWS re:Inforce 2025 in Code Talk session IAM341, presented by Meg
> Peddada and Alex Waddell. [Watch the recording](https://www.youtube.com/watch?v=JsPug0rh7BM).

ARIA-gv collects identity data from AWS IAM Identity Center, IAM, and IAM Access Analyzer, builds the relationships between users, groups, permission sets, roles, accounts, and resources, and loads it into an Amazon Neptune Analytics graph you can **visualize** and **query in plain English**.

It helps identity teams answer questions like:

- *"Who can access our cloud resources and what can they do to them?"*
- *"How was Bob able to update the customer data in our production account?"*
- *"Do access rights follow least privilege?"*
- *"What does Alice have access to in our production account?"*
- *"Which of our AI agents can reach confidential data, and through which delegation chain?"* (with the optional [AiDA add-on](#optional-aida-add-on))

An optional add-on, **AiDA** (the AgentCore identity add-on), adds your Amazon Bedrock AgentCore agents to the same graph: their runtimes, execution roles, gateways, credential providers and Cedar policies, linked to your IAM identities by delegation edges. It also has an optional escalation detector and an AgentCore-aware MCP server. See [Optional: AiDA add-on](#optional-aida-add-on).

![Example graph](img/graph-example.png)

## Documentation

| Guide                                                                            | What's in it                                                                      |
| -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| [Overview](docs/overview.md)                                                     | The problem, the approach, architecture, and how it works                         |
| [Deployment](docs/deployment.md)                                                 | Prerequisites, deploy options, what gets deployed, updating                       |
| [Scheduling](docs/scheduling.md)                                                 | Automatic data collection and graph export scheduling                             |
| [Troubleshooting](docs/troubleshooting.md)                                       | Common deployment and MCP/AgentCore issues                                        |
| [Scheduling Guide](SCHEDULING_GUIDE.md)                                          | Full scheduling configuration reference                                           |
| [MCP server README](mcp-server/README.md)                                        | MCP tools, hosting, and Kiro connection detail                                    |
| [AiDA add-on](aida-addon/agentcore-identity-addon/README.md)                     | Optional: AgentCore agent identities in the graph, settings, deployment, teardown |
| [AiDA escalation detector](aida-addon/agentcore-identity-detector/README.md)     | Optional: alerts when an agent's delegation chain goes past the limits you set    |
| [AgentCore-aware MCP server](aida-addon/agentcore-identity-mcp-server/README.md) | Optional: the ARIA-gv MCP tools plus tools for AgentCore agents                   |

## Quick start

1. **Prerequisites** - clone the repo, get credentials for your IAM Identity Center delegated admin account, and run `aria-bootstrap.sh`. You also need `python3` (3.10 or newer recommended) and access to PyPI: the deploy script sets up its own Python environment with PyYAML in `~/.venvs/aria` (see [The Python environment](docs/deployment.md#the-python-environment)).
2. **Cross-account roles** - deploy the roles described in [stack-set-creation.md](source/idciaminventoryrole/stack-set-creation.md), and the `AriaAccessAnalyzerPollerRole` described in [delegated-admin-role-setup.md](source/accessanalyzerpoller/delegated-admin-role-setup.md) (only needed if your IAM Access Analyzer delegated administrator account differs from your ARIA-gv account).
3. **Deploy:** pass your config file with `-c`. It's required: the script stops if you don't pass one, or if it can't read it (see [Deployment guide](docs/deployment.md#the-config-file-is-required)). The file supplies the three Access Analyzer ARNs, which have no defaults.
   ```bash
   ./deploy-nested-stacks.sh -c config.yaml --scheduling-preset daily-collection-and-export
   ```
4. **Optional: AiDA add-on** - to add your AgentCore agents to the graph, copy `aida-addon/sample-deploy-config.yaml` to `aida-addon/deploy-config.yaml`, edit it, and add `--deploy-aida-addon true` to the deploy command (or set `aidaAddon.deploy: true` in your config file). See [Optional: AiDA add-on](#optional-aida-add-on).
5. **Visualize** - open the Neptune notebook (if you chose to deploy it) and launch Graph Explorer, or **query in plain English** with the [MCP server](mcp-server/README.md).

Full instructions are in the [Deployment guide](docs/deployment.md).

## Optional: AiDA add-on

AiDA (the AgentCore identity add-on, in [`aida-addon/`](aida-addon/agentcore-identity-addon/README.md)) collects your Amazon Bedrock AgentCore agent runtimes, their execution roles and workload identities, gateways and their targets, credential providers, Cedar policies, AWS Agent Registry records and the S3 buckets the agents can reach. It writes them as extra CSV files into ARIA-gv's export bucket, so they're loaded into the same Neptune graph. Agent roles are the same `RoleName` nodes that ARIA-gv already has, so you can follow a path from a user, through a permission set or role, to an agent and on to what that agent can reach. The add-on is off by default and doesn't change anything in the ARIA-gv stacks.

It has two optional extras:

- the [escalation detector](aida-addon/agentcore-identity-detector/README.md), which alerts by e-mail (and optionally Slack) when an agent can reach more than you've allowed in its `policy.json`
- the [AgentCore-aware MCP server](aida-addon/agentcore-identity-mcp-server/README.md), a superset of the ARIA-gv MCP server with tools for agents, delegation and data reach

### Deploy it with ARIA-gv

1. Copy the add-on's settings file and edit it. Every setting is documented in the sample, and the defaults work for a first try.
   ```bash
   cp aida-addon/sample-deploy-config.yaml aida-addon/deploy-config.yaml
   ```
2. Turn it on, either in your config file:
   ```yaml
   aidaAddon:
     deploy: true
     configFile: aida-addon/deploy-config.yaml   # optional; this is the default when the file exists
   ```
   or on the command line:
   ```bash
   ./deploy-nested-stacks.sh -c config.yaml --deploy-aida-addon true
   ```

`deploy-nested-stacks.sh` checks the add-on's settings and tools before it touches anything. Once the ARIA-gv stack is up, it runs `aida-addon/deploy.sh`, which deploys the add-on as its own stack (`aria-agentcore`, from the template `aida-addon/aida-stack.yaml`, with nested stacks for the inventory tables, the collector and, if you turn it on, the detector). The add-on always goes into the same account and region as ARIA-gv, using the same credentials, so `aws.profile` and `aws.region` in its settings file are ignored here. If ARIA-gv has no changes, the script says the stack is up to date and still deploys or updates the add-on. You can also deploy or update the add-on on its own with `aida-addon/deploy.sh` (see the [AiDA add-on README](aida-addon/agentcore-identity-addon/README.md#deploy)).

What you need:

- `deployNeptune: true`. The add-on loads its data into the graph through `AriaExportGraphStateMachine`.
- `python3` 3.10 or newer with pip and access to PyPI, and `zip`. The add-on bundles a pinned AWS SDK into its Lambda packages. By default the deploy script's own Python environment provides `python3` and pip, so create it with Python 3.10 or newer.
- Lambda concurrency headroom. With the default `CollectorAccountConcurrency` of 20 (accounts read at once), the add-on reserves 103 concurrent executions, or 104 with the detector. ARIA-gv's own functions already reserve 47, and Lambda keeps 100 unreserved, so the account's Lambda concurrency limit must be at least 250 (251 with the detector). Setting `parameters.CollectorAccountConcurrency: 5` in the add-on's settings file brings the add-on's reservation down to 28, so a limit of 175 (176 with the detector) is enough. Check the limit with `aws lambda get-account-settings --query AccountLimit.ConcurrentExecutions`.

Before the first add-on run:

- Run ARIA-gv's data collection (`AriaStateMachine`) once. By default the add-on reads every ACTIVE account in ARIA-gv's account table, which that run fills, and a run with an empty table stops without writing anything.
- To read agents in other accounts, deploy the add-on's read-only role to the organization with a StackSet ([Organization scope](aida-addon/agentcore-identity-addon/README.md#organization-scope-which-accounts-the-collector-reads)), or set `collector.accountScope: account` to read only the ARIA-gv account.
- By default every AgentCore runtime and gateway in the account is collected, including ARIA-gv's own MCP runtime if you deployed it. Set `collector.namePrefix` or `collector.tagKey` to narrow that down.
- For unused-access findings on agent roles, create an IAM Access Analyzer unused-access analyzer ([Unused-access findings](aida-addon/agentcore-identity-addon/README.md#unused-access-findings)).

**Every add-on run resets and reloads the whole graph.** Each run starts ARIA-gv's `AriaExportGraphStateMachine`, which resets the graph and imports ARIA-gv's data plus the agent data again. The graph is empty or incomplete for about five minutes. The add-on runs every 6 hours by default (`collector.schedule`). See the [Scheduling Guide](SCHEDULING_GUIDE.md#aida-add-on-scheduling-aidastatemachine-optional) for how to line its schedule up with ARIA-gv's.

To remove the add-on, delete the `aria-agentcore` stack. The inventory tables and their KMS key are kept, so delete them yourself when you no longer need them ([Teardown](aida-addon/agentcore-identity-addon/README.md#teardown)). Security considerations are in [SECURITY.md](SECURITY.md#security-considerations-for-the-optional-aida-add-on).

## Recent updates
- **The deploy script sets up its own Python environment** - `deploy-nested-stacks.sh` creates a Python virtual environment with PyYAML in `~/.venvs/aria` on its first run and reuses it, so you no longer need to install PyYAML yourself (Homebrew's Python won't allow `pip3 install pyyaml`). Pass `--create-python-env false` to use your own `python3`. YAML errors in the config file now show their line and column. See [The Python environment](docs/deployment.md#the-python-environment).
- **The deployment config file is required** - `deploy-nested-stacks.sh` now stops before making any AWS calls if you don't pass `-c` / `--config-file`, or if the file can't be read. It also stops if the YAML reader fails or finds no settings, instead of quietly deploying with the built-in defaults. See [The config file is required](docs/deployment.md#the-config-file-is-required).
- **Optional AiDA add-on for AgentCore agent identities** - [AiDA](aida-addon/agentcore-identity-addon/README.md) adds Amazon Bedrock AgentCore agents to the graph, with an optional escalation detector and an AgentCore-aware MCP server. `deploy-nested-stacks.sh` can deploy it after the ARIA-gv stack with `--deploy-aida-addon true` (or `aidaAddon.deploy: true`). The script now also reports an ARIA-gv stack with no changes as up to date, instead of failing, so a re-run can add the add-on. See [Optional: AiDA add-on](#optional-aida-add-on).

- **YAML deployment configuration file** - `deploy-nested-stacks.sh` accepts `--config-file` (or `-c`) pointing at a YAML file that centralizes deployment settings, including Access Analyzer role names, queue recovery controls, dispatcher lease duration, and strict worker RPS. CLI flags still override YAML values. See the [Deployment guide](docs/deployment.md).
- **Access Analyzer polling is independently scheduled** - `AriaAccessAnalyzerStateMachine` runs independently of `AriaStateMachine` identity collection and can be scheduled more frequently through `accessAnalyzerScheduling` in `config.yaml`. Its unused-role dispatcher starts immediately instead of waiting for internal or external poll backfills. See the [Scheduling guide](docs/scheduling.md).
- **Access Analyzer findings are polled, not pushed via EventBridge** - the old `AccessAnalyzerFindingIngestion` Lambda and per-account EventBridge rules are retired. ARIA-gv queries only the three explicit analyzer ARNs you configure and never calls `ListAnalyzers`. See the [Deployment guide](docs/deployment.md).
- **No cross-account role needed for same-account delegated administrators** - the poller detects at runtime whether the account registered as the IAM Access Analyzer delegated administrator is the same account ARIA-gv is deployed into. When it is, it calls the Access Analyzer API directly using its own execution role instead of assuming `AriaAccessAnalyzerPollerRole`, so the standalone cross-account role setup ([delegated-admin-role-setup.md](source/accessanalyzerpoller/delegated-admin-role-setup.md)) becomes entirely unnecessary for that setup. This is automatic based on your `DelegatedAdminAccountId` setting - no additional configuration needed.
- **IAM trust policy ingestion (role chaining)** - added a collector that reads IAM role trust policies (`AssumeRolePolicyDocument`) and graphs which principals can assume which roles as `CAN_ASSUME` edges, enabling role-chaining and role-assumption-path queries. The shared `roleFiltering` configuration now selects the permission-set roles, AAM roles, and any role-name patterns to inventory, so this collector derives edges from the same scope as internal and unused Access Analyzer findings. Only IAM role and user principals are graphed (service, account-root, wildcard, and federated/SAML/OIDC principals are excluded), and STS assumed-role ARNs are normalized back to their IAM role. The edges attach to existing role nodes so chains connect end to end. This adds read actions (`iam:GetPolicy`, `iam:GetPolicyVersion`, `iam:ListRolePolicies`, `iam:GetRolePolicy`) to the cross-account inventory role, so redeploy the inventory-role StackSet to all member accounts before enabling it - see [stack-set-creation.md](source/idciaminventoryrole/stack-set-creation.md).
- **AWS Account Access Manager support** - added a collector that discovers the Account Access Manager application and gathers its entitlements per principal, mapping them to IAM roles and accounts so Account Access Manager-granted access shows up in the graph alongside IAM Identity Center assignments. The [MCP server](mcp-server/README.md) was also updated to surface this Account Access Manager data in natural-language queries.
- **MCP server on Python MCP SDK 2.0** - the [ARIA-gv MCP server](mcp-server/README.md) now targets the [v2 line](https://py.sdk.modelcontextprotocol.io/v2/whats-new/) of the Python MCP SDK, which brings:
  - a stateless protocol core (the 2026-07-28 MCP revision) that drops the connection handshake, session IDs, and server-initiated requests for better reliability and scalability;
  - a reworked SDK engine;
  - a first-class `Client` object that connects and negotiates the protocol version in one step.
- **Faster data collection** - the IAM role and account-assignment collectors now process accounts, users, and groups concurrently, write to DynamoDB in batches, and fully paginate the source APIs. Collection Lambdas also run with more memory (1024 MB) and a longer timeout (15 min).
- **Faster, more reliable graph refresh** - the graph export/import state machine now polls the graph reset and import-task status instead of waiting fixed time windows, so runs advance as soon as each step completes and surface a real failure if the import doesn't succeed.
- **Natural-language querying** - added the ARIA-gv MCP server for asking questions in plain English, hosted on Amazon Bedrock AgentCore Runtime. See the [MCP server README](mcp-server/README.md).
- **More accurate assignments** - user and group account-assignment tables use composite sort keys, so a principal with multiple permission sets in the same account is captured correctly.
- **Managed IAM policies for Lambda roles** - each data-collection Lambda role now attaches a standalone customer-managed policy instead of an embedded inline policy, making permissions easier to review, reuse, and audit. No change to the effective (least-privilege) permissions.
- **Optional Neptune notebook** - the graph and the notebook now deploy independently. The notebook (SageMaker + Graph Explorer) is still on by default, but you can deploy the graph alone with `DeployNeptuneNotebook=false` (or `--deploy-neptune-notebook false`) - handy when you only need the [MCP server](mcp-server/README.md). See the [Deployment guide](docs/deployment.md).
- **Fixes and cleanup** - bug fixes for Access Analyzer finding ingestion, Lambda execution-role updates for IAM Identity Center KMS, streamlined deployment scripts, and removal of redundant CloudFormation.

## Important notes

- ARIA-gv provides a **snapshot** of access rights at a moment in time, based on when data was acquired from IAM Identity Center, IAM, and IAM Access Analyzer.
- ARIA-gv now ingests IAM role **trust policy** statements to graph role-assumption relationships (see Recent updates), currently for IAM role and user principals. It does **not** yet factor in contextual data from third-party IdPs, or trust-policy conditions and non-IAM (service, federated/SAML/OIDC) principals, that may affect access to your critical resources.
- With the optional AiDA add-on, every add-on run resets and reloads the whole graph, and the graph is empty or incomplete for about five minutes while that happens. The add-on's graph data shows potential access worked out from IAM policies, gateway Cedar policies and bucket policies. It doesn't show calls that agents actually made.

## Contributing and security

- [Contributing](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security](SECURITY.md)
- [License](LICENSE)
