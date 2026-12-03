# Deployment

[← Back to README](../README.md)

This guide covers deploying ARIA-gv, and the optional [AiDA add-on](#optional-the-aida-add-on)
that adds Amazon Bedrock AgentCore agent identities to the same graph. For how the
solution works, see [Overview](overview.md). For scheduling, see [Scheduling](scheduling.md).

> **Migrating from a pre-July 9th 2025 deployment?** You must manually delete the
> old CloudFormation stacks in this order first: `aria-neptune-notebook`,
> `aria-neptune-analytics`, `aria-setup`. After deploying the updated solution,
> update the `aria-orglevel-iamlistroles` stack set and the CloudFormation stack
> in your Management account with the ARN of the `GetIamRoles` Lambda function
> (see step 2 below).

## Prerequisites

1. Clone this repository locally.
2. Obtain temporary credentials for the AWS account you designated as the delegated administration account for AWS IAM Identity Center.
3. Run `aria-bootstrap.sh` to create the required S3 buckets and upload the Lambda code.
4. `python3` (3.10 or newer recommended) and access to PyPI. `deploy-nested-stacks.sh` sets up its own Python environment with PyYAML the first time you run it (see [The Python environment](#the-python-environment)).
5. Only for the optional AiDA add-on: `zip`, and `python3` 3.10 or newer. The add-on bundles a pinned AWS SDK into its Lambda packages.

## Step 1 - Create cross-account IAM roles

Deploy the cross-account IAM roles across your AWS organization as described in [stack-set-creation.md](../source/idciaminventoryrole/stack-set-creation.md). This lets the solution collect IAM role information from all accounts.

## Step 2 - Deploy

### Recommended: the enhanced deployment script

The easiest way to deploy, with optional scheduling presets:

```bash
# Daily data collection and graph export
./deploy-nested-stacks.sh -c config.yaml --scheduling-preset daily-collection-and-export

# Business hours scheduling
./deploy-nested-stacks.sh -c config.yaml --scheduling-preset business-hours

# Frequent data collection (6 hours) and daily graph export
./deploy-nested-stacks.sh -c config.yaml --scheduling-preset frequent-collection-daily-export

# Basic setup without scheduling
./deploy-nested-stacks.sh -c config.yaml --deploy-neptune true
```

See [Scheduling](scheduling.md) for all presets and options.

#### The config file is required

Always pass your deployment config with `-c` (or `--config-file`), e.g.
`-c config.yaml`. The script stops straight away, before it makes any AWS
calls, if you don't pass one, if the path is missing, or if the file doesn't
exist or can't be read. Only `--help` works without it.

The script reads the file with `python3` and PyYAML. It also stops if that
reader reports a problem (invalid YAML, or PyYAML not installed), fails
(for example `python3` isn't installed, or a setting has the wrong shape),
or finds no settings it recognises in the file. Earlier versions carried on
with the built-in defaults when the reader failed or found nothing, so a run
could quietly ignore settings such as `mcpServer.deploy` or
`dataCollectionScheduling.enabled`.

#### The Python environment

The script reads the config file with `python3` and PyYAML. By default
(`--create-python-env true`) it sets that up itself, so you don't need to
install PyYAML:

- The first time, it creates a Python virtual environment in `~/.venvs/aria`
  with the `python3` on your `PATH`, and installs PyYAML into it from PyPI
  (a pinned version, as a pre-built wheel). That needs access to PyPI.
- Later runs reuse it. If its `python3` stops working, for example after a
  Homebrew Python upgrade, the script recreates it. If `~/.venvs/aria` exists
  but isn't a virtual environment, the script stops and leaves it alone.
- For the rest of the run, including the optional AiDA add-on step, `python3`
  means the environment's Python. The AiDA add-on needs that to be 3.10 or
  newer, so create the environment with a recent `python3` (for example
  Homebrew's, not Apple's 3.9).

Homebrew's Python won't let `pip3 install pyyaml` install into it directly,
which is why the script uses a virtual environment.

To use your own Python instead (for example a virtual environment you've
already activated), pass `--create-python-env false`. The `python3` on your
`PATH` must then have PyYAML. This setting can only be given on the command
line, because the config file can't be read until PyYAML is available:

```bash
./deploy-nested-stacks.sh -c config.yaml --create-python-env false
```

To start the environment again from scratch, delete `~/.venvs/aria`; the
next run creates it.

The three Access Analyzer ARNs
(`internalAccessAnalyzerArn`, `externalAccessAnalyzerArn`,
`unusedAccessAnalyzerArn` under `accessAnalyzerPoller`) have no built-in
defaults and are **only** read from the config file. The script checks
`unusedAccessAnalyzerArn`, but not the other two. If your config file leaves
either of them empty, they're passed to CloudFormation empty and the
deployment fails while creating the Access Analyzer IAM policies:

```
Embedded stack ... was not successfully created: The following resource(s)
failed to create: [AccessAnalyzerPollerManagedPolicy,
AccessAnalyzerUnusedDispatcherManagedPolicy,
AccessAnalyzerUnusedWorkerManagedPolicy].
```

with the underlying IAM error `Resource must be in ARN format or "*"`. Copy
`sample-config.yaml` to `config.yaml`, fill in your analyzer ARNs and account
ID, and pass it with `-c`. Individual CLI flags
(`--internal-access-analyzer-arn`, `--external-access-analyzer-arn`,
`--unused-access-analyzer-arn`) can override values from the file.

### Role filtering

Configure the shared `roleFiltering` block in `config.yaml` or a file passed to
`--config-file`. The same selectors scope internal and unused IAM Access
Analyzer findings and the IAM role inventory that produces trust-chain edges:

```yaml
roleFiltering:
  # Include or exclude every IAM Identity Center permission-set role.
  includePermissionSets: true
  # Include or exclude every Account Access Manager role.
  includeAamRoles: true
  # Shell-style role-name patterns add other IAM roles to both paths.
  includeRoleNamePatterns: ["App-*-Read", "AuditRole"]
  # Denylist that wins over every include selector above.
  excludeRoleNamePatterns: ["App-*-Read-Temp"]
```

`includePermissionSets` and `includeAamRoles` are binary category selectors.
Set either to `true` to include every role in that category, or `false` to
exclude every one. A false setting is a hard exclusion: another category or a
role-name pattern cannot re-include that role. Role-name patterns use
case-sensitive shell matching for roles outside those categories.
`excludeRoleNamePatterns` is a denylist that takes precedence over every
include selector: a role whose name matches an exclude pattern is dropped even
if it is a permission-set or AAM role, or matches an include pattern. An empty
exclude list excludes nothing. External Access Analyzer findings remain
unfiltered because they describe resource exposure rather than the selected
role principals.

### Optional: the AiDA add-on

AiDA (the AgentCore identity add-on, in [`aida-addon/`](../aida-addon/agentcore-identity-addon/README.md)) collects your Amazon Bedrock AgentCore agent runtimes, their execution roles and workload identities, gateways and targets, credential providers, Cedar policies, AWS Agent Registry records and the S3 buckets the agents can reach, and loads them into the ARIA-gv graph. It's off by default and doesn't change anything in the ARIA-gv stacks. It can also deploy an optional [escalation detector](../aida-addon/agentcore-identity-detector/README.md) that alerts when an agent can reach more than you've allowed.

To deploy it with ARIA-gv:

1. Copy the add-on's settings file and edit it. Every setting is documented in the sample.
   ```bash
   cp aida-addon/sample-deploy-config.yaml aida-addon/deploy-config.yaml
   ```
2. Turn the add-on on in `config.yaml`:
   ```yaml
   aidaAddon:
     deploy: true
     configFile: aida-addon/deploy-config.yaml   # optional; this is the default when the file exists
   ```
   or pass `--deploy-aida-addon true` (and optionally `--aida-addon-config-file PATH`):
   ```bash
   ./deploy-nested-stacks.sh -c config.yaml --deploy-aida-addon true
   ```

What the script does:

- Before deploying anything, it checks that `deployNeptune` is true, that `python3` 3.10+ with pip and `zip` are installed, and that the add-on's settings file is valid. A mistake stops the run before the ARIA-gv stack is touched.
- Once the ARIA-gv stack is up, it runs `aida-addon/deploy.sh`, which deploys the add-on as its own stack, `aria-agentcore`, from the template `aida-addon/aida-stack.yaml`. That stack has nested stacks for the inventory tables, the collector and, with `detector.deploy: true`, the detector.
- The add-on always goes into the same account and region as the ARIA-gv stack, with the same credentials. `aws.profile` and `aws.region` in its settings file are ignored here.
- If the ARIA-gv stack has no changes, the script reports it as up to date and still deploys or updates the add-on.
- If ARIA-gv deploys but the add-on fails, the script stops with an error. Fix the problem and re-run it, or run `aida-addon/deploy.sh` on its own.

The add-on's settings (its schedule, which runtimes and accounts to read, the detector) all live in its own settings file. They aren't read back from its deployed stack, so a setting you leave out of the file goes back to its default on the next deploy. The full list is in [`aida-addon/sample-deploy-config.yaml`](../aida-addon/sample-deploy-config.yaml) and the [AiDA add-on README](../aida-addon/agentcore-identity-addon/README.md#config-template-parameters).

Before the first add-on run:

- **Run ARIA-gv's data collection once.** By default the add-on reads every ACTIVE account in ARIA-gv's account table, which `AriaStateMachine` fills. A run with an empty table stops without writing anything.
- **Other accounts.** To read agents in other accounts, deploy the add-on's read-only role (`cross-account-read-role.yaml`) to the organization with a StackSet, as described in [Organization scope](../aida-addon/agentcore-identity-addon/README.md#organization-scope-which-accounts-the-collector-reads). Or set `collector.accountScope: account` to read only the ARIA-gv account.
- **Which agents.** By default every AgentCore runtime and gateway in the account is collected, including ARIA-gv's own MCP runtime if you deployed it. Set `collector.namePrefix` or `collector.tagKey` to narrow that down.
- **Unused-access findings.** For findings on agent roles, create an IAM Access Analyzer unused-access analyzer ([Unused-access findings](../aida-addon/agentcore-identity-addon/README.md#unused-access-findings)).
- **Lambda concurrency.** ARIA-gv's own functions reserve 47 concurrent executions. At its defaults the add-on reserves 103 more (104 with the detector), and Lambda always keeps 100 unreserved, so the account's Lambda concurrency limit must be at least 250 (251 with the detector). Check it with `aws lambda get-account-settings --query AccountLimit.ConcurrentExecutions`. To need less, set `parameters.CollectorAccountConcurrency` lower in the add-on's settings file; `5` brings the limit needed down to 175 (176). The [AiDA add-on README](../aida-addon/agentcore-identity-addon/README.md#encryption-backups-and-concurrency) has the figures for every setting.

> **Every add-on run resets and reloads the whole graph.** Each run starts ARIA-gv's `AriaExportGraphStateMachine`, which resets the graph and imports ARIA-gv's data and the agent data again, so the graph is empty or incomplete for about five minutes. The add-on runs every 6 hours by default. See [Scheduling](scheduling.md#aida-add-on-aidastatemachine-optional) for how to line it up with ARIA-gv's schedules.

The security considerations for the add-on are in [SECURITY.md](../SECURITY.md#security-considerations-for-the-optional-aida-add-on).

### Alternative: CloudFormation directly

```bash
aws cloudformation deploy \
  --template-file templates/main-stack.yaml \
  --stack-name aria-gv-setup \
  --parameter-overrides \
    EnableDataCollectionScheduling=true \
    DataCollectionScheduleExpression="rate(6 hours)" \
    EnableScheduling=true \
    ScheduleExpression="rate(1 day)" \
  --capabilities CAPABILITY_NAMED_IAM
```

To disable scheduling, set `EnableScheduling=false`.

The Neptune notebook (SageMaker instance + Graph Explorer) is deployed by
default alongside the graph. To deploy the graph without it, set
`DeployNeptuneNotebook=false` (or pass `--deploy-neptune-notebook false` to the
deployment script). The notebook requires the graph, so it is only deployed when
`DeployNeptune=true`.

To also host the natural-language MCP server, first build the image, then add
`DeployMcpServer=true` and `McpContainerImageUri=<image-uri>` to
`--parameter-overrides`. See
[Hosting on Amazon Bedrock AgentCore Runtime](../mcp-server/README.md#hosting-on-amazon-bedrock-agentcore-runtime).

If you deploy with CloudFormation directly, deploy the optional AiDA add-on afterwards with its own script,
in the same account and region:

```bash
aida-addon/deploy.sh                 # reads aida-addon/deploy-config.yaml if it exists
aida-addon/deploy.sh --dry-run       # print the plan without making any changes
```

### Manual deployment

If you prefer manual control:

1. **Deploy core infrastructure:**
   ```bash
   aws cloudformation deploy \
     --template-file templates/main-stack.yaml \
     --stack-name aria-gv-setup \
     --parameter-overrides DeployNeptune=true \
     --capabilities CAPABILITY_NAMED_IAM
   ```
2. **Deploy the main ARIA-gv stack** with the enhanced deployment script or CloudFormation.
3. **For a cross-account IAM Access Analyzer delegated administrator**, deploy the three matching Access Analyzer roles after the main stack exposes the Lambda execution-role ARNs. Follow [delegated-admin-role-setup.md](../source/accessanalyzerpoller/delegated-admin-role-setup.md). Same-account deployments do not need this step.
4. **Execute the state machines** in AWS Step Functions:
   1. `AriaStateMachine` (collects identity data)
   2. `AriaExportGraphStateMachine` (exports to Neptune)
   3. `AriaAccessAnalyzerStateMachine` (polls Access Analyzer findings, independent of the other two)

   Or enable automatic scheduling to run these for you.
5. **Optional: deploy the AiDA add-on** with `aida-addon/deploy.sh` once the main stack is up and `AriaStateMachine` has run once (see [Optional: the AiDA add-on](#optional-the-aida-add-on)).

## Step 3 - Visualize

> Requires the Neptune notebook (deployed by default; skipped if you set `DeployNeptuneNotebook=false`). If you deployed the graph only, use the MCP server (Step 4) or the Neptune Graph Explorer directly.

- Navigate to Amazon Neptune in the AWS Console.
- Open **Notebooks** and find your notebook (e.g. `aws-neptune-analytics-Aria-Neptune-Notebook`).
- Click **Actions > Open Graph Explorer**.
- Add all nodes and edges to explore your identity relationships.

## Step 4 (optional) - Ask questions in natural language

Beyond the visual Graph Explorer, you can query the graph in plain English using the included MCP server. See the [MCP server README](../mcp-server/README.md).

If you deployed the AiDA add-on, the [AgentCore-aware MCP server](../aida-addon/agentcore-identity-mcp-server/README.md) has every ARIA-gv tool plus tools for agents, delegation chains and the data agents can reach. It runs on the same AgentCore Runtime setup, either in place of the ARIA-gv MCP server or next to it.

## What gets deployed

- **Lambda functions** - data collection and processing
- **Step Functions** - orchestration workflows
- **DynamoDB tables** - identity data storage
- **Neptune Analytics** - graph database
- **Neptune notebook** (optional, on by default) - SageMaker notebook and Graph Explorer for visualization
- **EventBridge rules** - automatic scheduling (optional)
- **IAM roles** - least-privilege access controls
- **MCP server on Bedrock AgentCore Runtime** (optional) - a natural-language query interface to the graph, with Cognito JWT authentication
- **AiDA add-on** (optional, separate `aria-agentcore` stack) - the `AidaStateMachine` workflow with its two Lambda functions and roles, DynamoDB inventory tables, two customer managed KMS keys, an optional schedule and, if you turn it on, the escalation detector. See [What it adds to the graph](../aida-addon/agentcore-identity-addon/README.md#what-it-adds-to-the-graph)

## Deployment architecture

After `aria-bootstrap.sh` prepares your environment, the solution uses a **single-step deployment** built on:

- Nested CloudFormation stacks for a modular architecture
- Direct stack output references (no export dependencies)
- Automatic parameter passing between stacks
- Built-in validation and error handling

This design eliminates CloudFormation export conflicts, enables reliable and repeatable deployments, and simplifies updates and maintenance.

## Updating the solution

This solution is under active development. To keep your implementation current:

1. `git pull` to update your local copy.
2. Obtain credentials for the account you originally deployed into.
3. Run `aria-bootstrap.sh` - this uploads the latest code to your S3 bucket, then the `UpdateFunctionCode` Lambda function updates the code for all the solution's Lambda functions. It finds the functions for each zip in the SSM parameter `/aria/lambda/<zip name>`, which lists every function built from that zip (`accessanalyzerpoller.zip` is the Access Analyzer poller and the unused-access dispatcher and worker).
4. Re-run `deploy-nested-stacks.sh` with the same arguments you used previously. CloudFormation doesn't replace a function's code on a stack update, because the zip names don't change; step 3 is what updates the code.

> **Upgrading from a version where `/aria/lambda/accessanalyzerpoller` held only the poller's ARN:** before this change, `aria-bootstrap.sh` updated only the poller from that zip, so the unused-access dispatcher and worker kept the code they were created with. `GetTrustPolicies` had no `/aria/lambda/` parameter at all, so its code was never updated either. Do steps 3 and 4 in order, then run `aria-bootstrap.sh` once more. Step 3 installs the `UpdateFunctionCode` version that reads a list of ARNs, step 4 adds the missing functions to the parameters, and the last run updates all of them. If you run step 4 first, the older `UpdateFunctionCode` can't read the list, so step 3 updates none of the three Access Analyzer functions until you run `aria-bootstrap.sh` again.

If you use the AiDA add-on, step 4 also updates it (as long as `aidaAddon.deploy` is still `true`). `aria-bootstrap.sh` doesn't touch the add-on's code; `aida-addon/deploy.sh` packages and refreshes it on every deploy. Keep the settings you deployed it with in `aida-addon/deploy-config.yaml`, because anything you leave out goes back to its default.

To remove the add-on, delete the `aria-agentcore` stack. Its inventory tables and their KMS key are kept, so delete them yourself when you no longer need them ([Teardown](../aida-addon/agentcore-identity-addon/README.md#teardown)).

> **Note:** if you have made *any* changes to the solution, updating **will overwrite** them.

## Troubleshooting

Deployment or runtime issues? See [Troubleshooting](troubleshooting.md). For the AiDA add-on, see its [Troubleshooting](../aida-addon/agentcore-identity-addon/README.md#troubleshooting) section.
