# ARIA-gv Scheduling Guide

## Overview

The ARIA-gv solution now supports optional automatic scheduling for three components:

1. **Data Collection Scheduling**: Automatically runs the `AriaStateMachine` to collect fresh identity data from AWS IAM Identity Center
2. **Graph Export Scheduling**: Automatically runs the `AriaExportGraphStateMachine` to refresh your Neptune Analytics graph with the latest data
3. **Access Analyzer Scheduling**: Automatically runs the `AriaAccessAnalyzerStateMachine` to poll IAM Access Analyzer findings, on its own schedule independent of data collection

If you deploy the optional [AiDA add-on](aida-addon/agentcore-identity-addon/README.md), there's a fourth schedule:

4. **AiDA Add-on Scheduling (optional)**: Runs the add-on's `AidaStateMachine` to collect Amazon Bedrock AgentCore agent identities and load them into the same graph. It's set in the add-on's own settings file rather than as a `main-stack.yaml` parameter, and each run reloads the whole graph by default. See [AiDA Add-on Scheduling](#aida-add-on-scheduling-aidastatemachine-optional).

This scheduling approach allows you to optimize data freshness while managing costs effectively - Access Analyzer findings can be polled far more frequently (e.g. every 15 minutes) than the full identity data collection, since polling findings is much cheaper than re-collecting everything from IAM Identity Center.

## Scheduling Parameters

### Data Collection Scheduling (AriaStateMachine)

Configure automatic data collection from AWS IAM Identity Center:

#### EnableDataCollectionScheduling
- **Type**: String
- **Default**: `false`
- **Values**: `true` | `false`
- **Description**: Enable or disable automatic scheduling of identity data collection

#### DataCollectionScheduleExpression
- **Type**: String
- **Default**: `rate(6 hours)`
- **Description**: Schedule expression for data collection frequency
- **Examples**:
  - `rate(6 hours)` - Collect data every 6 hours
  - `rate(1 day)` - Collect data once per day
  - `cron(0 */4 * * ? *)` - Collect data every 4 hours

#### DataCollectionScheduleDescription
- **Type**: String
- **Default**: `Automated ARIA identity data collection every 6 hours`
- **Description**: Human-readable description for the scheduled data collection

#### DataCollectionScheduleTimezone
- **Type**: String
- **Default**: `UTC`
- **Description**: Timezone for cron-based schedules

### Graph Export Scheduling (AriaExportGraphStateMachine)

Configure automatic Neptune Analytics graph updates. The graph export now uses a **dual-trigger approach**:

1. **Event-Driven Trigger**: Automatically executes after data collection completes successfully
2. **Time-Based Schedule**: Independent execution based on your schedule (optional backup/additional runs)

### EnableScheduling
- **Type**: String
- **Default**: `false`
- **Values**: `true` | `false`
- **Description**: Enable or disable automatic scheduling of the graph export/import process

### ScheduleExpression
- **Type**: String
- **Default**: `rate(1 day)`
- **Description**: Schedule expression defining when to execute the state machine
- **Examples**:
  - `rate(1 day)` - Execute once per day
  - `rate(12 hours)` - Execute every 12 hours
  - `rate(1 week)` - Execute once per week
  - `cron(0 2 * * ? *)` - Execute daily at 2:00 AM UTC
  - `cron(0 9 ? * MON-FRI *)` - Execute weekdays at 9:00 AM UTC

### ScheduleDescription
- **Type**: String
- **Default**: `Daily execution of ARIA graph export and import`
- **Description**: Human-readable description for the scheduled execution

### ScheduleTimezone
- **Type**: String
- **Default**: `UTC`
- **Description**: Timezone for cron-based schedules
- **Examples**: `America/New_York`, `Europe/London`, `Asia/Tokyo`, `UTC`

### Access Analyzer Scheduling (AriaAccessAnalyzerStateMachine)

Configure automatic polling of IAM Access Analyzer findings. This state
machine is entirely independent of `AriaStateMachine`'s identity data
collection, so it can run on a much tighter schedule without paying the cost
of re-collecting IAM Identity Center data every time.

#### EnableAccessAnalyzerScheduling
- **Type**: String
- **Default**: `false`
- **Values**: `true` | `false`
- **Description**: Enable or disable automatic scheduling of Access Analyzer findings polling

#### AccessAnalyzerScheduleExpression
- **Type**: String
- **Default**: `rate(15 minutes)`
- **Description**: Schedule expression for Access Analyzer polling frequency
- **Examples**:
  - `rate(15 minutes)` - Poll findings every 15 minutes
  - `rate(1 hour)` - Poll findings once per hour
  - `cron(0/15 9-17 ? * MON-FRI *)` - Poll every 15 minutes during business hours

#### AccessAnalyzerScheduleDescription
- **Type**: String
- **Default**: `Automated ARIA Access Analyzer findings polling every 15 minutes`
- **Description**: Human-readable description for the scheduled Access Analyzer polling

#### AccessAnalyzerScheduleTimezone
- **Type**: String
- **Default**: `UTC`
- **Description**: Timezone for cron-based schedules

### Queued unused-access role processing

The unused-access branch has separate dispatcher and worker controls under
`accessAnalyzerPoller` in `config.yaml`. It lists active `UnusedIAMRole` and
`UnusedPermission` findings whose resource type is `AWS::IAM::Role`, preserves
the ARIA-gv Identity Center/AAM tracked-role restriction, and queues changed
summaries. The worker reads every page of a finding's details, so an
`UnusedPermission` finding for a role with many unused services can take
several `GetFindingV2` calls.

#### unusedRoleWorkerRequestsPerSecond
- **Type**: Number
- **Default**: `0.5`
- **Description**: Strict global `GetFindingV2` limit for queued unused-access role details. Each page of a paginated finding is one call.
- **Important**: Lambda reserved concurrency is fixed at one, so this is a strict global rate limit. No separate SQS event-source concurrency cap is configured because it conflicts with that Lambda reservation. Do not add Lambda concurrency to raise throughput; increase this rate cautiously only after monitoring throttling and queue age.

#### unusedRoleWorkerBatchSize
- **Type**: Number
- **Default**: `4`
- **Values**: `1` through `10`
- **Description**: SQS work messages handled in one worker invocation
- **Important**: Each `GetFindingV2` page waits one rate-limit slot (2 seconds at 0.5 RPS), so batch size times pages per finding must fit the 120-second worker timeout, about 40 calls. If the worker times out, the whole batch returns to the queue and counts as a receive toward `unusedRoleQueueMaxReceiveCount`. Lower the batch size if worker invocations approach the timeout.

#### unusedRoleQueueVisibilityTimeoutSeconds
- **Type**: Number
- **Default**: `600`
- **Description**: Visibility timeout for an in-progress finding work message

#### unusedRoleQueueMaxReceiveCount
- **Type**: Number
- **Default**: `5`
- **Description**: Receives before a failing finding message is sent to `UnusedRoleWorkDLQ`

#### unusedRoleDispatcherLeaseSeconds
- **Type**: Number
- **Default**: `900`
- **Description**: Lease that prevents overlapping scheduled dispatchers from queueing the same finding version

### AiDA Add-on Scheduling (AidaStateMachine, optional)

This only applies if you deploy the optional [AiDA add-on](aida-addon/agentcore-identity-addon/README.md). Its settings aren't `main-stack.yaml` parameters. They go in the add-on's own settings file, `aida-addon/deploy-config.yaml` (copy it from `aida-addon/sample-deploy-config.yaml`), which `deploy-nested-stacks.sh` passes to `aida-addon/deploy.sh` when `aidaAddon.deploy` is `true`.

Each `AidaStateMachine` run collects the agents in every account it covers, writes the agent CSV files into ARIA-gv's export bucket and then, by default, starts `AriaExportGraphStateMachine` to reload the graph with them.

#### collector.schedule
- **Type**: String
- **Default**: `rate(6 hours)`
- **Description**: Schedule expression for `AidaStateMachine` runs. `""` means no schedule, so you start runs by hand. Cron expressions run in UTC; there's no timezone setting.
- **Examples**:
  - `rate(1 day)` - Collect agent identities once per day
  - `cron(0 2 * * ? *)` - Collect agent identities daily at 2:00 AM UTC

#### aria.triggerExport
- **Type**: Boolean
- **Default**: `true`
- **Description**: When `true`, each run ends by starting `AriaExportGraphStateMachine`, which resets the graph and imports ARIA-gv's data and the agent data again. When `false`, the run only writes the CSV files, and the agent data reaches the graph the next time ARIA-gv's own export runs.

#### parameters.DetectorScheduleExpression (only with `detector.deploy: true`)
- **Type**: String
- **Default**: `rate(15 minutes)`
- **Description**: Safety-net schedule for the optional escalation detector. IAM and AgentCore changes already trigger the detector within seconds through CloudTrail and EventBridge; the schedule catches anything those events miss. `""` means change events only. The detector doesn't write to the graph, so it never causes a reload.

Settings in the add-on's file aren't read back from its deployed stack. If you leave one out, the next deploy sets it back to its default, so keep the values you want in the file.

## Schedule Expression Formats

### Rate Expressions
Rate expressions execute at regular intervals:
- `rate(value unit)`
- Units: `minute`, `minutes`, `hour`, `hours`, `day`, `days`
- Examples:
  - `rate(30 minutes)` - Every 30 minutes
  - `rate(2 hours)` - Every 2 hours
  - `rate(1 day)` - Every day

### Cron Expressions
Cron expressions provide more precise scheduling:
- Format: `cron(minute hour day-of-month month day-of-week year)`
- Examples:
  - `cron(0 2 * * ? *)` - Daily at 2:00 AM
  - `cron(0 9 ? * MON-FRI *)` - Weekdays at 9:00 AM
  - `cron(0 0 1 * ? *)` - First day of every month at midnight

## Deployment Examples

### Enable Both Data Collection and Graph Export Scheduling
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

### Enable Only Data Collection Scheduling
```bash
aws cloudformation deploy \
  --template-file templates/main-stack.yaml \
  --stack-name aria-gv-setup \
  --parameter-overrides \
    EnableDataCollectionScheduling=true \
    DataCollectionScheduleExpression="rate(4 hours)" \
    EnableScheduling=false \
  --capabilities CAPABILITY_NAMED_IAM
```

### Enable Daily Graph Export Scheduling
```bash
aws cloudformation deploy \
  --template-file templates/main-stack.yaml \
  --stack-name aria-gv-setup \
  --parameter-overrides \
    EnableScheduling=true \
    ScheduleExpression="rate(1 day)" \
    ScheduleDescription="Daily ARIA graph refresh" \
  --capabilities CAPABILITY_NAMED_IAM
```

### Enable Business Hours Data Collection
```bash
aws cloudformation deploy \
  --template-file templates/main-stack.yaml \
  --stack-name aria-gv-setup \
  --parameter-overrides \
    EnableDataCollectionScheduling=true \
    DataCollectionScheduleExpression="cron(0 9 ? * MON-FRI *)" \
    DataCollectionScheduleDescription="Business hours ARIA data collection" \
    DataCollectionScheduleTimezone="America/New_York" \
  --capabilities CAPABILITY_NAMED_IAM
```

### Enable Frequent Access Analyzer Polling
```bash
aws cloudformation deploy \
  --template-file templates/main-stack.yaml \
  --stack-name aria-gv-setup \
  --parameter-overrides \
    EnableAccessAnalyzerScheduling=true \
    AccessAnalyzerScheduleExpression="rate(15 minutes)" \
  --capabilities CAPABILITY_NAMED_IAM
```

### Deploy ARIA-gv with the AiDA Add-on
Set the add-on's schedule in `aida-addon/deploy-config.yaml`:
```yaml
collector:
  schedule: "rate(1 day)"
```
Then deploy ARIA-gv and the add-on together:
```bash
./deploy-nested-stacks.sh -c config.yaml \
  --scheduling-preset daily-collection-and-export \
  --deploy-aida-addon true
```
To change only the add-on's schedule later, edit `aida-addon/deploy-config.yaml` and run `aida-addon/deploy.sh`, or re-run `deploy-nested-stacks.sh` as above. To turn the add-on's schedule off, set `collector.schedule: ""`.

### Disable All Scheduling
```bash
aws cloudformation deploy \
  --template-file templates/main-stack.yaml \
  --stack-name aria-gv-setup \
  --parameter-overrides \
    EnableDataCollectionScheduling=false \
    EnableScheduling=false \
    EnableAccessAnalyzerScheduling=false \
  --capabilities CAPABILITY_NAMED_IAM
```

## Execution Flow

### Automatic Execution Chain (When Both Scheduling Options Enabled)

1. **Data Collection**: AriaStateMachine runs on schedule (e.g., every 6 hours)
2. **Automatic Trigger**: Upon successful completion, EventBridge automatically triggers AriaExportGraphStateMachine
3. **Graph Update**: Neptune Analytics graph is refreshed with the latest data
4. **Independent Schedule**: AriaExportGraphStateMachine also runs on its own schedule as a backup

### Independent Access Analyzer Polling

`AriaAccessAnalyzerStateMachine` is not part of the chain above - it runs
entirely on its own schedule (e.g., every 15 minutes) whenever
`EnableAccessAnalyzerScheduling` is `true`. It does not trigger, and is not
triggered by, `AriaStateMachine` or `AriaExportGraphStateMachine`. This lets
you keep Access Analyzer findings fresh at a much tighter interval than the
rest of the identity data collection, without paying the cost of re-running
the full `AriaStateMachine` on every cycle.

### AiDA Add-on Runs (optional)

1. **Agent Collection**: `AidaStateMachine` runs on its schedule (`collector.schedule`) or when you start it. If another `AidaStateMachine` run is still going, the new one stops at its first step (`Prepare`).
2. **Agent CSVs**: It collects the agents and writes their CSV files into ARIA-gv's export bucket. By default it reads every ACTIVE account in ARIA-gv's account table, which `AriaStateMachine` fills, so run ARIA-gv's data collection at least once before the first add-on run.
3. **Graph Reload**: With `aria.triggerExport: true` it then starts `AriaExportGraphStateMachine`. That resets the graph and imports everything in the export bucket, so the graph is empty or incomplete for about five minutes. If an ARIA-gv export is already running, the add-on doesn't start another one; the next export imports its files.
4. **Shared Export**: ARIA-gv's export always imports the whole bucket, so every ARIA-gv export also loads the latest agent data, whatever started it.

#### Lining up the schedules

There are two ways to combine the add-on with ARIA-gv's schedules:

- **Let the add-on reload the graph (the default).** Keep `aria.triggerExport: true` and schedule the add-on so it doesn't overlap ARIA-gv's data collection and export, for example a couple of hours after ARIA-gv's daily collection. Each add-on run adds one graph reload.
- **One reload per cycle.** Set `aria.triggerExport: false` and schedule the add-on to finish before ARIA-gv's export runs, either the export that follows data collection or the independent graph export schedule. ARIA-gv's export then loads the agent data along with everything else, and the graph is only reset once.

An example of the second approach:
```yaml
# config.yaml (deploy-nested-stacks.sh)
dataCollectionScheduling:
  enabled: true
  scheduleExpression: "cron(0 3 * * ? *)"   # 3:00 AM UTC; the graph export follows automatically
aidaAddon:
  deploy: true
```
```yaml
# aida-addon/deploy-config.yaml
aria:
  triggerExport: false
collector:
  schedule: "cron(0 2 * * ? *)"   # 2:00 AM UTC, an hour before ARIA-gv's collection and export
```
A large organization takes longer to collect (the [AiDA add-on README](aida-addon/agentcore-identity-addon/README.md#organization-scope-which-accounts-the-collector-reads) has estimates), so leave enough of a gap.

### Benefits of This Approach

✅ **Always Fresh Data**: Graph export always uses the most recently collected data  
✅ **Automatic Chaining**: No manual intervention required  
✅ **Fault Tolerance**: Independent schedule provides backup execution  
✅ **Cost Efficiency**: Graph export only runs when there's new data to process  
✅ **Flexible Timing**: Can still run graph export independently if needed  
✅ **Fast Findings Refresh**: Access Analyzer polling runs on its own tighter schedule, independent of the full identity data collection cadence  

## Architecture Components

When scheduling is enabled, the following resources are created:

### Data Collection Scheduling
- **AriaDataCollectionSchedule**: EventBridge Scheduler for data collection
- **AriaDataCollectionScheduleRole**: IAM role for the data collection scheduler

### Graph Export Triggering
- **AriaExportGraphTriggerRule**: EventBridge Rule that triggers after data collection completes
- **AriaExportGraphTriggerRole**: IAM role for the EventBridge trigger
- **AriaExportGraphSchedule**: Optional independent scheduler for graph export
- **AriaExportGraphScheduleRole**: IAM role for the independent scheduler

### Access Analyzer Scheduling
- **AriaAccessAnalyzerSchedule**: EventBridge Scheduler for Access Analyzer polling
- **AriaAccessAnalyzerScheduleRole**: IAM role for the Access Analyzer scheduler
- **AccessAnalyzerUnusedDispatcherFunction**: Lists active unused-access role summaries (`UnusedIAMRole` and `UnusedPermission`) and queues changed tracked roles
- **AccessAnalyzerUnusedWorkerFunction**: Single-concurrency strict-RPS SQS worker that retrieves full finding details
- **UnusedRoleWorkQueue**: Durable SQS backlog for detail work
- **UnusedRoleWorkDLQ**: Dead-letter queue for individual work messages that exhaust retries
- **UnusedRoleWorkStateTable**: DynamoDB dispatcher lease and enqueue checkpoint state

### AiDA Add-on Scheduling (optional)
- **CollectorSchedule** (`aria-agentcore-identity-collector`): EventBridge Scheduler schedule that starts `AidaStateMachine`, created only when `collector.schedule` isn't empty
- **CollectorScheduleRole**: IAM role for that schedule, allowed only `states:StartExecution` on `AidaStateMachine`
- **AidaStateMachine**: The add-on's Step Functions workflow (inventory steps, then the CSV export and the ARIA-gv export)
- **Escalation detector (with `detector.deploy: true`)**: EventBridge rules for IAM and AgentCore control-plane changes, a schedule rule, and a dead-letter queue for detector runs that still failed after retries

The add-on's collector schedule has no dead-letter queue. Check for failed runs in the Step Functions console under `AidaStateMachine`.

### Monitoring & Error Handling
- **AriaDataCollectionScheduleDLQ**: Dead Letter Queue for failed data collection executions
- **AriaExportGraphTriggerDLQ**: Dead Letter Queue for failed event-triggered executions
- **AriaExportGraphScheduleDLQ**: Dead Letter Queue for failed scheduled executions
- **AriaAccessAnalyzerScheduleDLQ**: Dead Letter Queue for failed Access Analyzer schedule deliveries
- **UnusedRoleWorkDLQ**: Dead Letter Queue for failed unused-access role detail messages
- **Multiple Log Groups**: CloudWatch logs for comprehensive monitoring

## Monitoring Scheduled Executions

### CloudWatch Metrics
Monitor your scheduled executions using CloudWatch:
- Navigate to CloudWatch → Metrics → AWS/Scheduler
- View metrics for successful/failed executions

### Step Functions Console
- Navigate to Step Functions console
- View execution history for `AriaExportGraphStateMachine`
- Monitor execution status and duration

### Dead Letter Queue
Failed executions are sent to the DLQ:
```bash
# Check for failed executions
aws sqs get-queue-attributes \
  --queue-url https://sqs.region.amazonaws.com/account/stack-name-AriaExportGraphSchedule-DLQ \
  --attribute-names ApproximateNumberOfMessages
```

## Cost Considerations

### Scheduling Costs
- EventBridge Scheduler: $1.00 per million invocations
- Step Functions: $0.025 per 1,000 state transitions
- Lambda: Based on execution time and memory
- AiDA add-on (optional): each run uses Step Functions state transitions and Lambda time that grow with the number of accounts, plus one ARIA-gv graph reload when `aria.triggerExport` is `true`

### Optimization Tips
1. **Choose appropriate frequency**: Don't schedule more frequently than your data changes
2. **Monitor execution duration**: Optimize Lambda functions for faster execution
3. **Use business hours scheduling**: Avoid unnecessary weekend/holiday executions

## Troubleshooting

### Common Issues

#### Schedule Not Triggering
1. Check if `EnableScheduling` (or `EnableDataCollectionScheduling`/`EnableAccessAnalyzerScheduling`, as relevant) is set to `true`
2. Verify the schedule expression syntax
3. Check IAM permissions for the scheduler role

#### State Machine Failures
1. Check Step Functions execution logs
2. Verify Lambda function permissions
3. Check DynamoDB table accessibility

#### AiDA Add-on Runs
1. A run that fails at `Prepare` saying another execution is still running: an earlier `AidaStateMachine` run hasn't finished. Only one run at a time can write the inventory, so space the schedule out further.
2. A run that fails at `Prepare` saying it can't read the account table, or that it lists no ACTIVE account: ARIA-gv's data collection hasn't run yet in this account and region. Run `AriaStateMachine` once, or set `collector.accountScope: account` in the add-on's settings file.
3. The graph is empty for a few minutes after each add-on run: that's the reload `aria.triggerExport: true` starts. Set it to `false` and line the schedules up as described in [Lining up the schedules](#lining-up-the-schedules).

#### Timezone Issues
1. Ensure timezone is valid (e.g., `America/New_York`)
2. Remember that rate expressions ignore timezone
3. Use cron expressions for timezone-specific scheduling

### Useful Commands

```bash
# List all schedules
aws scheduler list-schedules

# Get schedule details
aws scheduler get-schedule --name stack-name-AriaExportGraphSchedule

# Manually trigger the state machine
aws stepfunctions start-execution \
  --state-machine-arn arn:aws:states:region:account:stateMachine:AriaExportGraphStateMachine

# Check recent executions
aws stepfunctions list-executions \
  --state-machine-arn arn:aws:states:region:account:stateMachine:AriaExportGraphStateMachine \
  --max-items 10

# Manually trigger Access Analyzer polling
aws stepfunctions start-execution \
  --state-machine-arn arn:aws:states:region:account:stateMachine:AriaAccessAnalyzerStateMachine

# AiDA add-on (optional): start a run, check recent runs, and read its schedule
AIDA_SM=$(aws cloudformation describe-stacks --stack-name aria-agentcore \
  --query "Stacks[0].Outputs[?OutputKey=='CollectorStateMachineArn'].OutputValue" --output text)
aws stepfunctions start-execution --state-machine-arn "$AIDA_SM"
aws stepfunctions list-executions --state-machine-arn "$AIDA_SM" --max-items 10
aws scheduler get-schedule --name aria-agentcore-identity-collector
```

## Best Practices

1. **Start with manual execution**: Test the state machine manually before enabling scheduling
2. **Use appropriate frequency**: Match schedule frequency to your data change rate
3. **Monitor costs**: Track execution costs and optimize as needed
4. **Set up alerts**: Create CloudWatch alarms for failed executions
5. **Document your schedule**: Use descriptive schedule descriptions
6. **Test timezone settings**: Verify cron expressions work as expected in your timezone

## Security Considerations

- The scheduler role has minimal permissions (only `states:StartExecution`)
- The AiDA add-on's schedule role can only start `AidaStateMachine`. The add-on's other security considerations are in [SECURITY.md](SECURITY.md#security-considerations-for-the-optional-aida-add-on)
- Failed executions are logged but don't expose sensitive data
- All resources follow least-privilege access principles
- Dead letter queue messages are retained for 14 days maximum