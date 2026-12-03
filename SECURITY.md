## Security issue notifications
If you discover a potential security issue in this project we ask that you notify AWS/Amazon Security via our [vulnerability reporting page](http://aws.amazon.com/security/vulnerability-reporting/). Please do **not** create a public github issue.

This applies to the optional AiDA add-on in [`aida-addon/`](aida-addon/agentcore-identity-addon/README.md) as well.

## Security considerations for the optional AiDA add-on

The AiDA add-on (the AgentCore identity add-on) is off by default. When you turn it on (`aidaAddon.deploy: true` or `--deploy-aida-addon true`), it's deployed as its own stack next to ARIA-gv and doesn't change anything in the ARIA-gv stacks. These are the points to review before you deploy it.

### What it can access

- **Read-only collection.** The collector's role (`CollectorRole`) can only read AgentCore, IAM, IAM Access Analyzer, Lambda function configuration, S3 bucket metadata, SNS topic tags and AWS Agent Registry. Its permissions are scoped to resources in its own account, except for the few List actions that have no resource type. Apart from its own logs, its only write access is to the add-on's DynamoDB inventory tables. The export role (`ExportRole`) reads those tables, writes CSV files into ARIA-gv's export bucket and starts ARIA-gv's export state machine.
- **No object or secret reads.** The add-on never lists or reads S3 objects. For credential providers it reads only names, vendors and the public OAuth client id, never client secrets or API keys. `lambda:GetFunctionConfiguration` returns a function's environment variables, but the collector keeps only the function name, role and runtime.
- **Other accounts.** By default the add-on reads every ACTIVE account in ARIA-gv's account table, through a read-only role (`AriaAgentGraphReadOnly`, from `cross-account-read-role.yaml`) that you deploy to those accounts. `CollectorRole` may only assume that role in accounts in its own organization (`aws:ResourceOrgID`). Set `collector.accountScope: account` to read only the ARIA-gv account.
- **Who can assume the read-only role.** The role's trust policy names the ARIA-gv account and only accepts roles under the IAM path `/aria-agentcore/` (`aws:PrincipalArn` condition). The add-on's `CollectorRole` and the detector's `DetectorRole` use that path. Any other role that someone creates under the same path in the ARIA-gv account, and allows `sts:AssumeRole`, could assume the read-only roles too. Restrict who can create IAM roles under `/aria-agentcore/` in that account.

### What it stores

- **Inventory tables.** The DynamoDB inventory tables hold agent and role names, account ids, trust and permission policy documents, bucket tags and bucket policies, Cedar policy text and Access Analyzer findings. They also hold each AgentCore runtime's environment variables, which the add-on uses to work out gateway wiring and MCP servers. **Don't keep secrets in AgentCore runtime environment variables**; use AgentCore Identity or AWS Secrets Manager instead.
- **Encryption.** The tables are encrypted with a customer managed KMS key (`InventoryKey`), and the add-on's Lambda log groups and environments with another one (`AddonKey`). Both have rotation on. Reading the tables or the logs needs `kms:Decrypt` on the key, which `ReadOnlyAccess` doesn't include.
- **Retention.** The resource tables and `InventoryKey` are kept when you delete the stack, so the inventory history survives. Delete them yourself when you no longer need them ([Teardown](aida-addon/agentcore-identity-addon/README.md#teardown)). Point-in-time recovery is on for every table.
- **The graph.** Agent role nodes in the Neptune graph carry the role's trust policy and permission policy documents. Anyone who can query the graph (through the Neptune notebook, Graph Explorer or an MCP server) can read them, so treat graph access as access to that policy data.

### How it affects ARIA-gv

- **Graph reloads.** Every add-on run starts ARIA-gv's `AriaExportGraphStateMachine`, which resets the whole graph and imports it again. The graph is empty or incomplete for about five minutes, and anything that reads it in that time sees that. Set `aria.triggerExport: false` in the add-on's settings file to let ARIA-gv's own export pick up the agent data instead (see the [Scheduling Guide](SCHEDULING_GUIDE.md#aida-add-on-scheduling-aidastatemachine-optional)).
- **Lambda concurrency.** The add-on reserves Lambda concurrency in the ARIA-gv account: 103 concurrent executions at the default settings, or 104 with the detector, on top of the 47 that ARIA-gv reserves. That reduces what's left for other functions in the account.

### Detector and MCP server (optional)

- **Detector state.** The escalation detector trusts its state and `policy.json` in its S3 state bucket. The bucket policy only lets the detector's role and the principals in `StateWriterArns` write to it, because a forged policy or state file could silence alerts. Keep that list short.
- **Alert content.** Alerts include agent names, role ARNs and the ARN of the identity that made the change. Anyone subscribed to the alert topic or the Slack channel sees them. Untrusted text from resource names and events is cleaned before it goes into an alert.
- **Outbound calls.** The collector's AWS Agent Registry reads and the MCP query script (`query_graph.py`) only call `https://` endpoints and never follow redirects, so signed requests and bearer tokens aren't sent anywhere else. The Kiro launcher (`connect-kiro.sh`) reads the Cognito client secret at connect time with your AWS credentials and doesn't store it.

### Deploying it

- The deploying identity needs to create IAM roles, Lambda functions, Step Functions state machines, DynamoDB tables, KMS keys (including `kms:CreateGrant`), CloudWatch log groups, EventBridge Scheduler schedules and an S3 source bucket. Deploy it with a role that's meant for infrastructure changes, not a day-to-day one.
- The source bucket that holds the Lambda packages is private, with all public access blocked.
- The deploy scripts install a pinned AWS SDK, with hash checking, from PyPI into the Lambda packages (`aida-addon/lambda-requirements.txt`).
