#!/usr/bin/env bash
# Deploy the ARIA-gv AgentCore identity add-on as a standalone CloudFormation stack,
# alongside an existing ARIA-gv deployment in the current account and region.
#
# Settings are read from a YAML file, by default config.yaml next to this script:
#   cp sample-config.yaml config.yaml    # every setting is documented in there; change what you need
#   ./deploy.sh                          # reads ./config.yaml if it exists
#   ./deploy.sh --config-file my.yaml    # or use another file
#   ./deploy.sh --dry-run                # check what's installed, print the plan, change nothing
#
# Flags (these override the config file):
#   -c, --config-file PATH   the settings file (default: config.yaml next to this script)
#   --dry-run                print the plan without making any AWS changes   (deployment.dryRun)
#   --invoke                 run the collector (AidaStateMachine) once after deploying and wait for it
#                            (deployment.invoke)
#   --debug                  show the full AWS CLI stdout/stderr that's normally hidden (deployment.debug)
#   --debug-log-file PATH    also append debug output to PATH; implies --debug (deployment.debugLogFile)
#   -h, --help               show this help
#
# Any setting not in the file keeps its current value on the deployed stack, so re-running the
# script never quietly changes it. A new stack gets the default. Set a value to "" (or [] / {}) to
# clear it. Environment variables such as DRY_RUN=1 or NAME_PREFIX=... are no longer read; if one
# is set, the script tells you which config key replaces it. AWS credentials and region come from
# the usual places (AWS_PROFILE, AWS_REGION, ...) unless aws.profile / aws.region are set.
# Reading the file needs python3 (standard library only, no PyYAML).
#
# The collector is the AidaStateMachine Step Functions workflow: inventory steps
# (function aria-agentcore-identity-collector) followed by the CSV export
# (aria-agentcore-identity-export). Both functions run the same zip. The inventory
# steps save what they collect in DynamoDB tables (inventory.yaml), which this
# script deploys first, as a separate stack (stacks.inventory).
#
# WARNING: every collector run (including --invoke and every collector.schedule run)
# starts ARIA's export state machine, which resets and reloads the whole Neptune
# graph. The graph is empty or incomplete for about five minutes. Set
# aria.triggerExport: false to write the CSVs without triggering the reload.
#
# Prerequisites: AWS CLI v2, zip, python3 (for the config file), credentials for the account
# ARIA-gv is deployed in, and ARIA-gv itself in the same account and region. The script finds
# the export bucket (SSM parameter aria-export-bucket) and AriaExportGraphStateMachine on its own.
#
# Region: aws.region, then AWS_REGION, then AWS_DEFAULT_REGION, then 'aws configure get region'.
#
# Before writing anything, the script checks (read-only) what's already installed, and upgrades it:
#   single-Lambda collector, or AidaStateMachine with S3 staging   upgraded in place: the script
#                           waits for running executions, empties the old staging bucket so the
#                           update can remove it, and creates the inventory tables
#   retained inventory tables (their stack was deleted)   imported into the inventory stack
#   tables in a stand-alone inventory.yaml stack with another name   that stack is updated in place
#   the parent stack of aida-addon/deploy.sh   stops: upgrade it with aida-addon/deploy.sh instead
#
# Existing stack states are handled like this:
#   *_COMPLETE (healthy)    upgrade or reapply in place (with no changes, only the code is refreshed)
#   *_IN_PROGRESS           wait for the running operation to finish, then apply
#   UPDATE_ROLLBACK_FAILED  continue the rollback, then upgrade or reapply
#   ROLLBACK_COMPLETE       the first create failed and the stack has no
#                           resources; delete the empty stack and create it again
#   ROLLBACK_FAILED, DELETE_FAILED  stop with instructions (needs fixing by hand)
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

echo_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

echo_error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

die() {
    echo_error "$*"
    exit 1
}

# Emit a debug line to stderr (and the debug log file, if configured) but only
# when --debug is enabled. Normal runs stay quiet.
echo_debug() {
    if [[ "$DEBUG" == "true" ]]; then
        echo -e "${BLUE}[DEBUG]${NC} $1" >&2
        if [[ -n "$DEBUG_LOG_FILE" ]]; then
            echo "[DEBUG] $1" >> "$DEBUG_LOG_FILE"
        fi
    fi
}

# Run a command, suppressing its output on normal runs but surfacing full
# stdout/stderr when --debug is enabled. With --debug-log-file set, that output
# is also appended to the log file. The command's own exit status is always
# preserved, so `set -e` and `if` predicates behave as expected.
run_cmd() {
    if [[ "$DEBUG" == "true" ]]; then
        echo_debug "Running: $*"
        if [[ -n "$DEBUG_LOG_FILE" ]]; then
            "$@" 2>&1 | tee -a "$DEBUG_LOG_FILE"
            return "${PIPESTATUS[0]}"
        fi
        "$@"
        return $?
    fi
    local log rc=0
    log="$(mktemp)"
    "$@" > "$log" 2>&1 || rc=$?
    if [[ "$rc" != 0 ]]; then
        echo_error "Command failed (exit $rc): $*"
        tail -n 20 "$log" >&2
    fi
    rm -f "$log"
    return "$rc"
}

show_help() {
    sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
}

# Every setting deploy.sh reads from the config file, as "<shell variable> <config key>". Environment
# variables with these names are no longer read (load_settings reports and ignores them). AWS_PROFILE and
# AWS_REGION aren't listed because the AWS CLI's own variables still work (aws.profile / aws.region take priority).
SETTINGS="
DRY_RUN deployment.dryRun
INVOKE deployment.invoke
DEBUG deployment.debug
DEBUG_LOG_FILE deployment.debugLogFile
STACK_NAME stacks.addon
INVENTORY_STACK_NAME stacks.inventory
SOURCE_BUCKET stacks.sourceBucket
EXPORT_BUCKET aria.exportBucket
EXPORT_SM_ARN aria.exportStateMachineArn
TRIGGER_EXPORT aria.triggerExport
NAME_PREFIX collector.namePrefix
TAG_KEY collector.tagKey
TAG_VALUE collector.tagValue
SCHEDULE collector.schedule
ACCOUNT_SCOPE collector.accountScope
MEMBER_ROLE_NAME collector.memberRoleName
ACCOUNTS_TABLE collector.accountsTable
ACCOUNT_CONCURRENCY collector.accountConcurrency
DISPLAY_STRIP_PREFIX collector.displayStripPrefix
DISPLAY_ACCOUNT_SUFFIX collector.displayAccountSuffix
REGISTRY_INTEGRATION collector.registryIntegration
BUCKET_INVENTORY collector.bucketInventory
BUCKET_SCOPE collector.bucketScope
DATASET_BUCKETS collector.datasetBuckets
LOG_RETENTION_DAYS collector.logRetentionDays
FUNCTION_TIMEOUT_SECONDS collector.functionTimeoutSeconds
FUNCTION_MEMORY_MB collector.functionMemoryMb
TABLE_PREFIX inventory.tablePrefix
IMPORT_TABLES inventory.importRetainedTables
"

# Template parameters that are only passed when the config file sets them, as "<shell variable> <template
# parameter>". Otherwise a new stack gets the template default and an existing stack keeps its value.
OPTIONAL_TEMPLATE_PARAMS="
ACCOUNT_CONCURRENCY AccountConcurrency
DISPLAY_STRIP_PREFIX DisplayStripPrefix
DISPLAY_ACCOUNT_SUFFIX DisplayAccountSuffix
REGISTRY_INTEGRATION RegistryIntegration
BUCKET_INVENTORY BucketInventory
BUCKET_SCOPE BucketScope
DATASET_BUCKETS DatasetBuckets
LOG_RETENTION_DAYS LogRetentionDays
FUNCTION_TIMEOUT_SECONDS FunctionTimeoutSeconds
FUNCTION_MEMORY_MB FunctionMemoryMb
"

# Parse the command-line flags (settings come from the config file; see load_settings)
parse_args() {
    CONFIG_FILE="" CLI_DRY_RUN="" CLI_INVOKE="" CLI_DEBUG="" CLI_DEBUG_LOG_FILE=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -c|--config-file)
                [[ $# -ge 2 && -n "$2" ]] || die "$1 needs a PATH (try --help)"
                CONFIG_FILE="$2"
                shift 2
                ;;
            --config-file=*)
                CONFIG_FILE="${1#--config-file=}"
                [[ -n "$CONFIG_FILE" ]] || die "--config-file needs a PATH (try --help)"
                shift 1
                ;;
            --dry-run)
                CLI_DRY_RUN=true
                shift 1
                ;;
            --invoke)
                CLI_INVOKE=true
                shift 1
                ;;
            --debug)
                CLI_DEBUG=true
                shift 1
                ;;
            --debug-log-file)
                [[ $# -ge 2 && -n "$2" ]] || die "--debug-log-file needs a PATH (try --help)"
                CLI_DEBUG_LOG_FILE="$2"
                shift 2
                ;;
            --debug-log-file=*)
                CLI_DEBUG_LOG_FILE="${1#--debug-log-file=}"
                shift 1
                ;;
            -h|--help)
                show_help
                exit 0
                ;;
            *)
                echo_error "Unknown option: $1"
                case "$1" in
                    *=*) echo "Settings such as $1 now go in config.yaml (see sample-config.yaml)." ;;
                esac
                echo "Use --help for usage information"
                exit 2
                ;;
        esac
    done
}

# Print the config key for a setting's shell variable
config_key_of() {
    printf '%s\n' "$SETTINGS" | awk -v v="$1" '$1 == v {print $2}'
}

# Load the settings: ignore the old environment variables, read the config file, apply the
# command-line flags, then normalise the deployment switches.
load_settings() {
    local var key output env_profile env_region
    local -a ignored=()

    # 1. The old environment variables are no longer read; config.yaml replaces them.
    for var in $(printf '%s\n' "$SETTINGS" | awk 'NF {print $1}'); do
        if [[ -n "${!var+x}" ]]; then
            ignored+=("$var")
            unset "$var"
        fi
    done

    # 2. The config file: --config-file, else config.yaml next to this script, else none (use the defaults).
    CONFIG_NOTE="none (stack values and defaults; copy sample-config.yaml to config.yaml to configure)"
    if [[ -z "$CONFIG_FILE" && -f "$HERE/config.yaml" ]]; then
        CONFIG_FILE="$HERE/config.yaml"
    fi
    if [[ -n "$CONFIG_FILE" ]]; then
        [[ -f "$CONFIG_FILE" && -r "$CONFIG_FILE" ]] || die "Config file not found or not readable: $CONFIG_FILE"
        command -v python3 >/dev/null 2>&1 \
            || die "python3 is required to read the config file $CONFIG_FILE (standard library only; no PyYAML needed)."
        env_profile="${AWS_PROFILE-}" env_region="${AWS_REGION-}"
        output="$(python3 "$HERE/deploy_config.py" "$CONFIG_FILE")" || true
        if grep -q '^ERROR=' <<< "$output"; then
            local ERROR=""
            eval "$(grep '^ERROR=' <<< "$output")"
            die "Invalid config file: $ERROR"
        fi
        eval "$output"
        # An empty aws.profile / aws.region means "the usual AWS CLI resolution", not "none".
        if [[ -z "${AWS_PROFILE-}" ]]; then
            if [[ -n "$env_profile" ]]; then AWS_PROFILE="$env_profile"; else unset AWS_PROFILE; fi
        fi
        if [[ -z "${AWS_REGION-}" ]]; then
            if [[ -n "$env_region" ]]; then AWS_REGION="$env_region"; else unset AWS_REGION; fi
        fi
        if [[ -n "${AWS_PROFILE-}" ]]; then export AWS_PROFILE; fi
        if [[ -n "${AWS_REGION-}" ]]; then export AWS_REGION; fi
        CONFIG_NOTE="$CONFIG_FILE"
    fi

    # 3. Command-line flags override the file.
    if [[ -n "$CLI_DRY_RUN" ]]; then DRY_RUN=true; fi
    if [[ -n "$CLI_INVOKE" ]]; then INVOKE=true; fi
    if [[ -n "$CLI_DEBUG" ]]; then DEBUG=true; fi
    if [[ -n "$CLI_DEBUG_LOG_FILE" ]]; then DEBUG_LOG_FILE="$CLI_DEBUG_LOG_FILE"; fi

    # 4. The deployment switches (true/false in the file; DRY_RUN is "1" or "" below).
    INVOKE="${INVOKE:-false}"
    DEBUG="${DEBUG:-false}"
    DEBUG_LOG_FILE="${DEBUG_LOG_FILE:-}"
    if [[ "${DRY_RUN:-false}" == "true" ]]; then DRY_RUN=1; else DRY_RUN=""; fi
    # A debug log file implies debug output. Check now that the file is writable, so the tee in
    # run_cmd doesn't fail halfway through the deployment.
    if [[ -n "$DEBUG_LOG_FILE" ]]; then
        DEBUG="true"
        touch "$DEBUG_LOG_FILE" 2>/dev/null || die "Debug log file is not writable: $DEBUG_LOG_FILE"
    fi

    if [[ ${#ignored[@]} -gt 0 ]]; then
        echo_warn "Ignored environment variables (settings now come from the config file):"
        for var in "${ignored[@]}"; do
            key="$(config_key_of "$var")"
            echo_warn "  $var  ->  set ${key%%.*}: ${key#*.}: in config.yaml (or use the command-line flag)"
        done
    fi
}

# Check the local tools, region and AWS credentials
check_prerequisites() {
    command -v aws >/dev/null 2>&1 \
        || die "aws CLI not found. Install AWS CLI v2: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"
    local aws_ver
    aws_ver="$(aws --version 2>&1 || true)"
    [[ "$aws_ver" == aws-cli/2.* ]] || die "AWS CLI v2 is required (found: ${aws_ver:-unknown}). Install v2 and retry."
    command -v zip >/dev/null 2>&1 || die "'zip' not found. Install it (e.g. 'apt install zip' / 'brew install zip') and retry."

    REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
    if [[ -z "$REGION" ]]; then
        REGION="$(aws configure get region 2>/dev/null || true)"
    fi
    [[ -n "$REGION" ]] || die "Could not determine the AWS region. Set aws.region in the config file (or AWS_REGION, or a region for your profile). It must be the region where ARIA-gv is deployed."
    export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"

    ACCOUNT="$(aws sts get-caller-identity --query Account --output text 2>"$ERR")" \
        || die "Could not get AWS credentials (aws sts get-caller-identity failed): $(cat "$ERR"). Set aws.profile in the config file (or AWS_PROFILE) or export credentials for the account where ARIA-gv is deployed."
}

# Read the current stack status ("" if the stack doesn't exist)
get_stack_status() {
    local status
    status="$(aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
        --query 'Stacks[0].StackStatus' --output text 2>/dev/null || true)"
    [[ "$status" == "None" ]] && status=""
    printf '%s' "$status"
}

# Wait until the stack is no longer in an *_IN_PROGRESS state.
# REVIEW_IN_PROGRESS is a stable state (a changeset was created but never
# executed) that `aws cloudformation deploy` handles itself.
wait_for_stable_stack() {
    local waited=0 timeout=3600 interval=15
    while [[ "$STACK_STATUS" == *_IN_PROGRESS && "$STACK_STATUS" != "REVIEW_IN_PROGRESS" ]]; do
        if (( waited >= timeout )); then
            die "Stack $STACK_NAME is still $STACK_STATUS after $((timeout / 60)) minutes. Check the CloudFormation console and re-run."
        fi
        echo_info "Stack $STACK_NAME is $STACK_STATUS; waiting for it to finish (${waited}s elapsed)..."
        sleep "$interval"
        waited=$((waited + interval))
        STACK_STATUS="$(get_stack_status)"
    done
}

# Decide how to apply the template, based on the stack's current state:
#   create    - no stack (or only an unexecuted changeset)
#   update    - stack is healthy: upgrade/reapply it in place
#   continue  - UPDATE_ROLLBACK_FAILED: finish the rollback, then update
#   recreate  - ROLLBACK_COMPLETE: the first create failed and holds no resources,
#               so it cannot be updated; delete the empty stack, then create
#   wait      - an operation is still running (dry run only; real runs wait first)
classify_stack() {
    case "$STACK_STATUS" in
        ""|REVIEW_IN_PROGRESS)
            STACK_ACTION="create" ;;
        CREATE_COMPLETE|UPDATE_COMPLETE|UPDATE_ROLLBACK_COMPLETE|IMPORT_COMPLETE|IMPORT_ROLLBACK_COMPLETE)
            STACK_ACTION="update" ;;
        UPDATE_ROLLBACK_FAILED)
            STACK_ACTION="continue" ;;
        ROLLBACK_COMPLETE)
            STACK_ACTION="recreate" ;;
        *_IN_PROGRESS)
            STACK_ACTION="wait" ;;
        ROLLBACK_FAILED|IMPORT_ROLLBACK_FAILED)
            die "Stack $STACK_NAME is in state $STACK_STATUS: its first create failed and the rollback could not clean up. Fix the resource named in the stack events, delete the stack (aws cloudformation delete-stack --stack-name $STACK_NAME) and re-run." ;;
        DELETE_FAILED)
            die "Stack $STACK_NAME is in state DELETE_FAILED. Finish the delete first (aws cloudformation delete-stack --stack-name $STACK_NAME, optionally with --retain-resources for the resources that block it) and re-run." ;;
        *)
            die "Stack $STACK_NAME is in unexpected state $STACK_STATUS. Check the CloudFormation console and re-run." ;;
    esac
}

# Check the existing stack, waiting for any running operation to finish
check_stack_state() {
    STACK_NAME="${STACK_NAME:-aria-agentcore-identity-addon}"
    STACK_STATUS="$(get_stack_status)"
    if [[ -z "$DRY_RUN" ]]; then
        wait_for_stable_stack
    fi
    classify_stack

    case "$STACK_ACTION" in
        create)   echo_info "Stack $STACK_NAME does not exist; it will be created" ;;
        update)   echo_info "Stack $STACK_NAME exists ($STACK_STATUS); it will be upgraded/reapplied in place" ;;
        continue) echo_warn "Stack $STACK_NAME is UPDATE_ROLLBACK_FAILED; the rollback will be continued, then the stack updated" ;;
        recreate) echo_warn "Stack $STACK_NAME is ROLLBACK_COMPLETE (its first create failed, it holds no resources); it will be deleted and created again" ;;
        wait)     echo_warn "Stack $STACK_NAME is $STACK_STATUS; a real run waits for it to finish first" ;;
    esac
}

# Read the current value of a stack parameter ("" if there isn't one)
prev_param() {
    [[ -n "$STACK_STATUS" ]] || return 0
    aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
        --query "Stacks[0].Parameters[?ParameterKey=='$1'].ParameterValue | [0]" --output text 2>/dev/null \
        | sed 's/^None$//' || true
}

# Resolve one setting: the config file wins (even when it's set to ""), then the
# value on the deployed stack, then the default. Sets <VAR> and <VAR>_NOTE.
resolve_param() {
    local var=$1 key=$2 default=$3 value
    if [[ -n "${!var+x}" ]]; then
        printf -v "${var}_NOTE" '%s' "from config"
        return 0
    fi
    if [[ -n "$STACK_STATUS" ]]; then
        value="$(prev_param "$key")"
        # An empty value on the stack is kept unless the setting needs a value.
        if [[ -n "$value" || -z "$default" ]]; then
            printf -v "$var" '%s' "$value"
            printf -v "${var}_NOTE" '%s' "reused from stack"
            return 0
        fi
    fi
    printf -v "$var" '%s' "$default"
    printf -v "${var}_NOTE" '%s' "default"
}

# Resolve every setting. On an upgrade or reapply, any setting not in the
# config file keeps its value from the deployed stack, so re-running the
# script never quietly changes the configuration.
resolve_settings() {
    resolve_param NAME_PREFIX     NamePrefix         ""
    resolve_param TAG_KEY         TagKey             ""
    resolve_param TAG_VALUE       TagValue           ""
    resolve_param TRIGGER_EXPORT  TriggerExport      "true"
    resolve_param SCHEDULE        ScheduleExpression ""
    resolve_param ACCOUNT_SCOPE   AccountScope       "organization"
    resolve_param MEMBER_ROLE_NAME MemberRoleName    "AriaAgentGraphReadOnly"
    resolve_param ACCOUNTS_TABLE  AriaAccountsTable  "AriaIdCAccounts"
    resolve_param SOURCE_BUCKET   SourceBucket       "aria-agentcore-addon-src-${ACCOUNT}-${REGION}"
    # Older stacks have InventoryTablePrefix "" (the tables used to be optional), so use the default then.
    resolve_param TABLE_PREFIX    InventoryTablePrefix "AriaAgentCore"
    [[ "$TABLE_PREFIX" =~ ^[A-Za-z0-9_.-]{1,200}$ ]] || die "Invalid inventory.tablePrefix: '$TABLE_PREFIX' (letters, digits, _ . - only)"
    INVENTORY_STACK_NAME_SET="${INVENTORY_STACK_NAME:+set}"   # given explicitly: never adopt another stack
    INVENTORY_STACK_NAME="${INVENTORY_STACK_NAME:-aria-agentcore-identity-inventory}"
    IMPORT_TABLES="$(printf '%s' "${IMPORT_TABLES:-true}" | tr '[:upper:]' '[:lower:]')"
    case "$IMPORT_TABLES" in
        true|false) ;;
        *) die "Invalid inventory.importRetainedTables: $IMPORT_TABLES (must be true or false)" ;;
    esac
    [[ -n "$SOURCE_BUCKET" ]] || SOURCE_BUCKET="aria-agentcore-addon-src-${ACCOUNT}-${REGION}"
    SOURCE_KEY="agentcore-identity-collector.zip"

    case "$TRIGGER_EXPORT" in
        true|false) ;;
        *) die "Invalid aria.triggerExport: $TRIGGER_EXPORT (must be true or false)" ;;
    esac

    case "$ACCOUNT_SCOPE" in
        organization|account) ;;
        *) die "Invalid collector.accountScope: $ACCOUNT_SCOPE (must be organization or account)" ;;
    esac
    [[ "$MEMBER_ROLE_NAME" =~ ^[A-Za-z0-9_+=,.@-]{1,64}$ ]] || die "Invalid collector.memberRoleName: '$MEMBER_ROLE_NAME' (an IAM role name, no path)"
    [[ "$ACCOUNTS_TABLE" =~ ^[A-Za-z0-9_.-]{3,255}$ ]] || die "Invalid collector.accountsTable: '$ACCOUNTS_TABLE'"
}
# With collector.accountScope organization, check (read-only) that ARIA-gv's account table lists active
# accounts. The collector fails closed without them, but this only warns: the deployment may run before
# ARIA-gv's first ListAccounts run, or this caller may not have permission to read the table.
check_accounts_table() {
    ACCOUNTS_NOTE=""
    if [[ -n "$STACK_STATUS" && -n "$(prev_param ExtraAccountRoles)" ]]; then
        echo_warn "The deployed stack's ExtraAccountRoles is no longer used: with collector.accountScope organization every ACTIVE account of $ACCOUNTS_TABLE is read through the role $MEMBER_ROLE_NAME. Deploy cross-account-read-role.yaml to the organization (README, 'Organization scope')."
    fi
    [[ "$ACCOUNT_SCOPE" == "organization" ]] || return 0
    local count
    if count="$(aws dynamodb scan --table-name "$ACCOUNTS_TABLE" --select COUNT --filter-expression '#s = :a' \
            --expression-attribute-names '{"#s":"Status"}' --expression-attribute-values '{":a":{"S":"ACTIVE"}}' \
            --query Count --output text 2>"$ERR")"; then
        if [[ "$count" =~ ^[0-9]+$ && "$count" -gt 0 ]]; then
            ACCOUNTS_NOTE="$count ACTIVE accounts"
        else
            echo_warn "$ACCOUNTS_TABLE lists no ACTIVE account: every collector run fails until ARIA-gv's ListAccounts step fills it (or set collector.accountScope: account)."
        fi
    else
        echo_warn "Could not read $ACCOUNTS_TABLE: $(tail -n 1 "$ERR"). With collector.accountScope organization the collector reads it on every run and fails while it cannot."
    fi
}

# Get the stack into a state that `aws cloudformation deploy` can apply
prepare_stack() {
    case "$STACK_ACTION" in
        continue)
            echo_info "Continuing the failed rollback of $STACK_NAME..."
            run_cmd aws cloudformation continue-update-rollback --stack-name "$STACK_NAME" \
                || die "continue-update-rollback failed for $STACK_NAME. Re-run with --debug for details; resources that cannot roll back can be skipped with: aws cloudformation continue-update-rollback --stack-name $STACK_NAME --resources-to-skip <LogicalId>"
            run_cmd aws cloudformation wait stack-rollback-complete --stack-name "$STACK_NAME" || true
            STACK_STATUS="$(get_stack_status)"
            [[ "$STACK_STATUS" == "UPDATE_ROLLBACK_COMPLETE" ]] \
                || die "Stack $STACK_NAME is $STACK_STATUS after continuing the rollback (expected UPDATE_ROLLBACK_COMPLETE). Check the stack events and re-run."
            echo_info "Rollback completed; the stack will now be updated"
            STACK_ACTION="update"
            ;;
        recreate)
            echo_info "Deleting the empty ROLLBACK_COMPLETE stack $STACK_NAME..."
            run_cmd aws cloudformation delete-stack --stack-name "$STACK_NAME"
            run_cmd aws cloudformation wait stack-delete-complete --stack-name "$STACK_NAME" \
                || die "Could not delete stack $STACK_NAME (now $(get_stack_status)). Check the stack events and re-run."
            echo_info "Stack deleted; it will now be created again"
            STACK_STATUS=""
            STACK_ACTION="create"
            ;;
    esac
}

# Find ARIA's export bucket and export state machine
discover_aria() {
    echo_info "Discovering ARIA-gv in $REGION..."

    if [[ -z "${EXPORT_BUCKET:-}" ]]; then
        if EXPORT_BUCKET="$(aws ssm get-parameter --name aria-export-bucket \
                --query Parameter.Value --output text 2>"$ERR")"; then
            :
        elif grep -q "ParameterNotFound" "$ERR"; then
            die "Export bucket parameter not found: SSM parameter 'aria-export-bucket' does not exist in $REGION (account $ACCOUNT). Deploy ARIA-gv (run its aria-bootstrap.sh) in this account and region first, or set aria.exportBucket in the config file."
        else
            die "Could not read SSM parameter 'aria-export-bucket' in $REGION: $(cat "$ERR"). Check credentials/permissions (ssm:GetParameter) and the region, or set aria.exportBucket in the config file."
        fi
    fi
    [[ -n "$EXPORT_BUCKET" && "$EXPORT_BUCKET" != "None" ]] || die "ARIA export bucket resolved to an empty value. Set aria.exportBucket in the config file."
    echo_info "ARIA export bucket: $EXPORT_BUCKET"

    if [[ -z "${EXPORT_SM_ARN:-}" ]]; then
        if ! EXPORT_SM_ARN="$(aws stepfunctions list-state-machines \
                --query "stateMachines[?name=='AriaExportGraphStateMachine'].stateMachineArn | [0]" \
                --output text 2>"$ERR")"; then
            die "Could not list Step Functions state machines in $REGION: $(cat "$ERR"). Check permissions (states:ListStateMachines) or set aria.exportStateMachineArn in the config file."
        fi
        [[ "$EXPORT_SM_ARN" == "None" ]] && EXPORT_SM_ARN=""
        if [[ -z "$EXPORT_SM_ARN" && "$TRIGGER_EXPORT" != "false" ]]; then
            die "Export state machine 'AriaExportGraphStateMachine' not found in region $REGION (account $ACCOUNT). Deploy ARIA-gv with DeployNeptune=true in this region first, or set aria.triggerExport: false in the config file to write the CSVs without reloading the graph."
        fi
    fi
    [[ "$EXPORT_SM_ARN" == "None" ]] && EXPORT_SM_ARN=""
    if [[ -n "$EXPORT_SM_ARN" ]]; then
        echo_info "ARIA export state machine: $EXPORT_SM_ARN"
    else
        echo_warn "ARIA export state machine not found; the graph will not be reloaded"
    fi
}

# Show the deployment configuration
show_configuration() {
    local action_label
    case "$STACK_ACTION" in
        create)   action_label="create" ;;
        update)   action_label="upgrade/reapply in place" ;;
        continue) action_label="continue failed rollback, then upgrade/reapply" ;;
        recreate) action_label="delete empty failed stack, then create" ;;
        wait)     action_label="wait for the running operation, then apply" ;;
    esac

    echo_info "Config File: $CONFIG_NOTE"
    echo_info "Account: $ACCOUNT"
    echo_info "Region: $REGION${AWS_PROFILE:+ (profile $AWS_PROFILE)}"
    echo_info "Stack Name: $STACK_NAME"
    echo_info "Stack Status: ${STACK_STATUS:-(not deployed)}"
    echo_info "Stack Action: $action_label"
    echo_info "Installed Version: $(installed_label "$INSTALLED")"
    echo_info "Source Bucket: $SOURCE_BUCKET ($SOURCE_BUCKET_NOTE)"
    echo ""
    echo_info "Effective Parameters:"
    echo_info "  ExportBucketName: $EXPORT_BUCKET"
    echo_info "  ExportStateMachineArn: ${EXPORT_SM_ARN:-(none)}"
    echo_info "  NamePrefix: '$NAME_PREFIX' ($NAME_PREFIX_NOTE)"
    echo_info "  TagKey / TagValue: '$TAG_KEY' / '$TAG_VALUE' ($TAG_KEY_NOTE / $TAG_VALUE_NOTE)"
    echo_info "  TriggerExport: $TRIGGER_EXPORT ($TRIGGER_EXPORT_NOTE)"
    echo_info "  ScheduleExpression: '$SCHEDULE' ($SCHEDULE_NOTE)"
    echo_info "  AccountScope: '$ACCOUNT_SCOPE' ($ACCOUNT_SCOPE_NOTE)"
    if [[ "$ACCOUNT_SCOPE" == "organization" ]]; then
        echo_info "  MemberRoleName: '$MEMBER_ROLE_NAME' ($MEMBER_ROLE_NAME_NOTE)"
        echo_info "  AriaAccountsTable: '$ACCOUNTS_TABLE' ($ACCOUNTS_TABLE_NOTE)${ACCOUNTS_NOTE:+, $ACCOUNTS_NOTE}"
    fi
    echo_info "  InventoryTablePrefix: '$TABLE_PREFIX' ($TABLE_PREFIX_NOTE), tables stack $INVENTORY_STACK_NAME"
    local var param
    while read -r var param; do
        [[ -n "$var" && -n "${!var+x}" ]] || continue
        echo_info "  $param: '${!var}' (from config)"
    done <<< "$OPTIONAL_TEMPLATE_PARAMS"
    echo ""
}

# Show a summary of what the deployment will do
show_component_summary() {
    echo_info "Component Summary:"

    if [[ -n "$SCHEDULE" ]]; then
        echo_info "  ✅ Collector Scheduling: ENABLED"
        echo_info "     Expression: $SCHEDULE"
    else
        echo_info "  ❌ Collector Scheduling: DISABLED"
    fi

    if [[ "$TRIGGER_EXPORT" == "true" ]]; then
        echo_info "  ✅ ARIA Graph Reload After Collection: ENABLED"
    else
        echo_info "  ❌ ARIA Graph Reload After Collection: DISABLED"
    fi

    if [[ "$ACCOUNT_SCOPE" == "organization" ]]; then
        echo_info "  ✅ Organization-Wide Collection: ENABLED (every ACTIVE account of $ACCOUNTS_TABLE, role $MEMBER_ROLE_NAME)"
    else
        echo_info "  ❌ Organization-Wide Collection: DISABLED (this account only)"
    fi

    if [[ "$INVOKE" == "true" ]]; then
        echo_info "  ✅ Invoke Collector After Deploy: ENABLED"
    else
        echo_info "  ❌ Invoke Collector After Deploy: DISABLED"
    fi

    if [[ "$TRIGGER_EXPORT" == "true" ]]; then
        echo_warn "Each collector run resets and reloads the Neptune graph (~5 min)."
    fi
    if [[ -z "$SCHEDULE" && "$INVOKE" == "false" ]]; then
        echo_warn "No schedule and no --invoke. You will need to start AidaStateMachine by hand."
    fi

    echo ""
}

# Check whether the source bucket exists and belongs to us
check_bucket() {
    BUCKET_EXISTS=true
    if aws s3api head-bucket --bucket "$SOURCE_BUCKET" >/dev/null 2>"$ERR"; then
        echo_info "S3 bucket $SOURCE_BUCKET exists"
    elif grep -qE "404|Not Found|NoSuchBucket" "$ERR"; then
        BUCKET_EXISTS=false
        echo_info "S3 bucket $SOURCE_BUCKET does not exist"
    elif grep -qE "403|Forbidden" "$ERR"; then
        die "Source bucket $SOURCE_BUCKET exists but is not accessible (403); it may belong to another account. Set stacks.sourceBucket in the config file to your own bucket."
    else
        die "Could not check source bucket $SOURCE_BUCKET: $(cat "$ERR")"
    fi
}

# Print the dry-run plan
show_dry_run_plan() {
    echo_warn "DRY RUN plan (nothing was written):"
    case "$STACK_ACTION" in
        wait)     echo_info "  - Wait for the running $STACK_STATUS operation on $STACK_NAME to finish" ;;
        continue) echo_info "  - Continue the failed rollback of $STACK_NAME (continue-update-rollback)" ;;
        recreate) echo_info "  - Delete the empty ROLLBACK_COMPLETE stack $STACK_NAME" ;;
    esac
    if [[ "$BUCKET_EXISTS" == "false" ]]; then
        echo_info "  - Create S3 bucket $SOURCE_BUCKET"
    fi
    echo_info "  - Zip src/collector.py + src/aida/ and upload to s3://$SOURCE_BUCKET/$SOURCE_KEY"
    if [[ "$INSTALLED" == "v2-staging" || "$INSTALLED" == "current" ]]; then
        echo_info "  - Wait for running AidaStateMachine executions to finish"
    fi
    if [[ "$INSTALLED" == "v2-staging" && -n "$STAGING_BUCKET_NAME" ]]; then
        echo_info "  - Empty the retired staging bucket $STAGING_BUCKET_NAME (the upgrade removes it)"
    fi
    if [[ ${#TABLES_TO_IMPORT[@]} -gt 0 ]]; then
        echo_info "  - Import the retained tables into a new stack $INVENTORY_STACK_NAME: $(printf "${TABLE_PREFIX}%s " "${TABLES_TO_IMPORT[@]}")"
    fi
    if [[ ${#TABLES_TO_IMPORT[@]} -gt 0 ]] || [[ -n "$INVENTORY_STATUS" && "$INVENTORY_STATUS" != "REVIEW_IN_PROGRESS" ]]; then
        echo_info "  - Update stack $INVENTORY_STACK_NAME (DynamoDB inventory tables ${TABLE_PREFIX}*; new tables are added)"
    else
        echo_info "  - Create stack $INVENTORY_STACK_NAME (DynamoDB inventory tables ${TABLE_PREFIX}*)"
    fi
    if [[ "$STACK_ACTION" == "update" || "$STACK_ACTION" == "continue" ]]; then
        echo_info "  - Upgrade/reapply stack $STACK_NAME in place with the parameters above ($(installed_label "$INSTALLED"))"
    else
        echo_info "  - Create stack $STACK_NAME with the parameters above"
    fi
    echo_info "  - Force Lambda code refresh of the inventory and export functions (update-function-code)"
    if [[ "$INVOKE" == "true" ]]; then
        echo_info "  - Start AidaStateMachine once and wait for it"
    fi
}

# Create the source bucket
create_bucket() {
    echo_info "Creating S3 bucket: $SOURCE_BUCKET"
    if [[ "$REGION" == "us-east-1" ]]; then
        run_cmd aws s3api create-bucket --bucket "$SOURCE_BUCKET"
    else
        run_cmd aws s3api create-bucket --bucket "$SOURCE_BUCKET" \
            --create-bucket-configuration LocationConstraint="$REGION"
    fi
    # Block all public access (the bucket only holds the Lambda deployment zip)
    run_cmd aws s3api put-public-access-block --bucket "$SOURCE_BUCKET" --public-access-block-configuration \
        BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
    echo_info "S3 bucket $SOURCE_BUCKET created successfully"
}

# Package and upload the collector code
upload_code() {
    # The zip includes the SDK version pinned (with hashes) in aida-addon/lambda-requirements.txt, which
    # aida-addon/deploy.sh also uses. Lambda loads the bundled package ahead of the runtime's own boto3, so what
    # the functions collect doesn't change when AWS updates the runtime. --python-version matches the functions'
    # runtime (python3.13), not this machine.
    echo_info "Installing the pinned AWS SDK (aida-addon/lambda-requirements.txt)..."
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1 && python3 -m pip --version >/dev/null 2>&1 \
        || die "python3 3.10 or newer with pip is required (it bundles the AWS SDK of aida-addon/lambda-requirements.txt)"
    run_cmd python3 -m pip install --disable-pip-version-check --no-compile --require-hashes --no-deps \
        --only-binary=:all: --python-version 3.13 -r "$HERE/../lambda-requirements.txt" -t "$TMP/sdk"
    echo_info "Packaging collector code..."
    # collector.py (the entry point) and the aida package. Both Lambda functions use this one zip.
    ( cd "$HERE/src" && zip -q -r -X "$TMP/$SOURCE_KEY" collector.py aida -x '*/__pycache__/*' '*.pyc' )
    ( cd "$TMP/sdk" && zip -q -r -X "$TMP/$SOURCE_KEY" . )
    run_cmd aws s3 cp "$TMP/$SOURCE_KEY" "s3://$SOURCE_BUCKET/$SOURCE_KEY"
    echo_info "Collector package uploaded to s3://$SOURCE_BUCKET/$SOURCE_KEY"
}

# Deploy the CloudFormation stack
deploy_stack() {
    echo_info "Deploying CloudFormation stack: $STACK_NAME"
    if [[ "$STACK_ACTION" == "update" ]]; then
        echo_info "Stack exists, upgrading/reapplying..."
    else
        echo_info "Stack does not exist, creating..."
    fi

    # Keep the deploy output so an empty changeset ("No changes to deploy")
    # can be reported, while still honoring --debug / --debug-log-file.
    local log="$TMP/deploy.log"
    : > "$log"
    deploy_cmd() {
        if [[ "$DEBUG" == "true" ]]; then
            echo_debug "Running: aws cloudformation deploy --stack-name $STACK_NAME ..."
            local -a tee_files=("$log")   # and the --debug-log-file, when one is given
            if [[ -n "$DEBUG_LOG_FILE" ]]; then tee_files+=("$DEBUG_LOG_FILE"); fi
            "$@" 2>&1 | tee -a "${tee_files[@]}"
            return "${PIPESTATUS[0]}"
        fi
        "$@" > "$log" 2>&1
    }

    # Template parameters the config file sets. The rest keep the stack's values (or the template defaults).
    local var param
    local -a optional=()
    while read -r var param; do
        [[ -n "$var" && -n "${!var+x}" ]] || continue
        optional+=("$param=${!var}")
    done <<< "$OPTIONAL_TEMPLATE_PARAMS"

    echo_info "Stack deployment initiated. Waiting for completion..."
    if ! deploy_cmd aws cloudformation deploy \
        --stack-name "$STACK_NAME" \
        --template-file "$HERE/template.yaml" \
        --capabilities CAPABILITY_IAM \
        --no-fail-on-empty-changeset \
        --parameter-overrides \
            ExportBucketName="$EXPORT_BUCKET" \
            ExportStateMachineArn="$EXPORT_SM_ARN" \
            NamePrefix="$NAME_PREFIX" \
            TagKey="$TAG_KEY" \
            TagValue="$TAG_VALUE" \
            TriggerExport="$TRIGGER_EXPORT" \
            SourceBucket="$SOURCE_BUCKET" \
            SourceKey="$SOURCE_KEY" \
            ScheduleExpression="$SCHEDULE" \
            AccountScope="$ACCOUNT_SCOPE" \
            MemberRoleName="$MEMBER_ROLE_NAME" \
            AriaAccountsTable="$ACCOUNTS_TABLE" \
            InventoryTablePrefix="$TABLE_PREFIX" \
            ${optional[@]+"${optional[@]}"}; then
        echo_error "Stack deployment failed: $STACK_NAME"
        if [[ "$DEBUG" != "true" ]]; then
            tail -n 5 "$log" | sed '/^[[:space:]]*$/d' >&2 || true
        fi
        show_change_set_failure
        echo_error "Recent failure events (re-run with --debug for the full CLI output):"
        aws cloudformation describe-stack-events --stack-name "$STACK_NAME" \
            --query "StackEvents[?contains(ResourceStatus, 'FAILED')] | [0:10].[LogicalResourceId,ResourceStatus,ResourceStatusReason]" \
            --output table >&2 || true
        exit 1
    fi

    if grep -q "No changes to deploy" "$log"; then
        echo_info "Stack is already up to date (no template or parameter changes); the collector code is still refreshed below"
    else
        echo_info "Stack deployment completed successfully"
    fi
}

# Deploy the DynamoDB inventory tables (inventory.yaml) as their own stack. The add-on stack needs them,
# because the inventory steps save what they collect there. The stack is first put into a state that
# `aws cloudformation deploy` can apply. Its tables are retained on delete, so deleting a failed first
# create loses nothing.
deploy_inventory_stack() {
    local status waited=0
    status="$(stack_status_of "$INVENTORY_STACK_NAME")"
    while [[ "$status" == *_IN_PROGRESS && "$status" != "REVIEW_IN_PROGRESS" ]]; do
        (( waited < 3600 )) || die "Stack $INVENTORY_STACK_NAME is still $status after an hour. Check the CloudFormation console and re-run."
        echo_info "Stack $INVENTORY_STACK_NAME is $status; waiting for it to finish (${waited}s elapsed)..."
        sleep 15
        waited=$((waited + 15))
        status="$(stack_status_of "$INVENTORY_STACK_NAME")"
    done
    case "$status" in
        ROLLBACK_COMPLETE)
            echo_info "Deleting the empty ROLLBACK_COMPLETE stack $INVENTORY_STACK_NAME (its tables, if any, are retained)..."
            run_cmd aws cloudformation delete-stack --stack-name "$INVENTORY_STACK_NAME"
            run_cmd aws cloudformation wait stack-delete-complete --stack-name "$INVENTORY_STACK_NAME" ;;
        UPDATE_ROLLBACK_FAILED)
            echo_info "Continuing the failed rollback of $INVENTORY_STACK_NAME..."
            run_cmd aws cloudformation continue-update-rollback --stack-name "$INVENTORY_STACK_NAME" \
                || die "continue-update-rollback failed for $INVENTORY_STACK_NAME; see its stack events."
            run_cmd aws cloudformation wait stack-rollback-complete --stack-name "$INVENTORY_STACK_NAME" || true ;;
        ROLLBACK_FAILED|IMPORT_ROLLBACK_FAILED|DELETE_FAILED)
            die "Stack $INVENTORY_STACK_NAME is $status and needs a manual fix (see its stack events). Its tables are retained if you delete it: aws cloudformation delete-stack --stack-name $INVENTORY_STACK_NAME" ;;
    esac
    echo_info "Deploying the inventory tables: stack $INVENTORY_STACK_NAME (tables ${TABLE_PREFIX}*)"
    if ! run_cmd aws cloudformation deploy --stack-name "$INVENTORY_STACK_NAME" \
            --template-file "$HERE/inventory.yaml" --no-fail-on-empty-changeset \
            --parameter-overrides TablePrefix="$TABLE_PREFIX"; then
        echo_error "Inventory stack deployment failed: $INVENTORY_STACK_NAME"
        show_change_set_failure "$INVENTORY_STACK_NAME"
        aws cloudformation describe-stack-events --stack-name "$INVENTORY_STACK_NAME" \
            --query "StackEvents[?contains(ResourceStatus, 'FAILED')] | [0:10].[LogicalResourceId,ResourceStatus,ResourceStatusReason]" \
            --output table >&2 || true
        exit 1
    fi
    echo_info "Inventory tables ready"
}

# ---- what is already installed (read-only check) --------------------------------------------
# Before writing anything, the script works out what's deployed and how to bring it up to this version:
#   - the add-on stack and the version it runs (INSTALLED):
#       none              not deployed (or only a failed change set: REVIEW_IN_PROGRESS)
#       v1-single-lambda  the single-Lambda collector (no AidaStateMachine)
#       v2-staging        AidaStateMachine with the S3 staging bucket
#       current           AidaStateMachine with the DynamoDB inventory
#   - for every fixed resource name, the stack that manages it. This comes from CloudFormation, not
#     from tags, because a retained table keeps the tag of the stack it outlived:
#       this stack / the inventory stack   an upgrade, which is fine
#       a stand-alone inventory.yaml stack (other name, same TablePrefix)  used as the inventory stack
#       no stack (a retained table)        imported into the new inventory stack (stop if importRetainedTables: false)
#       a nested stack of aida-addon/deploy.sh, any other stack, or a non-table outside CloudFormation  stop
# The upgrade itself (wait for running executions, empty the old staging bucket, import tables) happens
# in apply_upgrade, after the code is uploaded and before the stacks are deployed.

# Read a stack's status ("" if it doesn't exist)
stack_status_of() {
    local status
    status="$(aws cloudformation describe-stacks --stack-name "$1" --query 'Stacks[0].StackStatus' \
        --output text 2>/dev/null || true)"
    [[ "$status" == "None" || "$status" == "DELETE_COMPLETE" ]] && status=""
    printf '%s' "$status"
}

# Check whether a stack exists and hasn't been deleted
stack_is_live() {
    [[ -n "$(stack_status_of "$1")" ]]
}

# List a stack's live logical resource ids, one per line
stack_logical_ids() {
    aws cloudformation list-stack-resources --stack-name "$1" \
        --query "StackResourceSummaries[?ResourceStatus!='DELETE_COMPLETE'].LogicalResourceId" \
        --output text 2>/dev/null | tr '\t' '\n' || true
}

# Detect the installed version of the add-on stack (sets INSTALLED and, for v2, STAGING_BUCKET_NAME)
detect_installed_version() {
    INSTALLED="none" STAGING_BUCKET_NAME=""
    [[ -n "$STACK_STATUS" && "$STACK_STATUS" != "REVIEW_IN_PROGRESS" ]] || return 0
    local ids
    ids="$(stack_logical_ids "$STACK_NAME")"
    [[ -n "$ids" ]] || return 0   # e.g. ROLLBACK_COMPLETE: nothing left in it
    if grep -qx StagingBucket <<< "$ids"; then
        INSTALLED="v2-staging"
        STAGING_BUCKET_NAME="$(aws cloudformation describe-stack-resource --stack-name "$STACK_NAME" \
            --logical-resource-id StagingBucket --query 'StackResourceDetail.PhysicalResourceId' --output text 2>/dev/null || true)"
        if [[ "$STAGING_BUCKET_NAME" == "None" ]]; then STAGING_BUCKET_NAME=""; fi
    elif grep -qx AidaStateMachine <<< "$ids"; then
        INSTALLED="current"
    else
        INSTALLED="v1-single-lambda"
    fi
    return 0
}

# Describe an installed version in plain words
installed_label() {
    case "$1" in
        none)             printf 'not deployed' ;;
        v1-single-lambda) printf 'single-Lambda collector (upgrade to AidaStateMachine + DynamoDB inventory)' ;;
        v2-staging)       printf 'AidaStateMachine with S3 staging (upgrade to the DynamoDB inventory)' ;;
        current)          printf 'AidaStateMachine with DynamoDB inventory (this version: reapply)' ;;
    esac
}

# Check whether a resource exists: 0 yes, 1 no, 2 can't tell (no permission?)
resource_exists() {
    local kind=$1 name=$2
    case "$kind" in
        function)
            aws lambda get-function --function-name "$name" >/dev/null 2>"$ERR" && return 0
            grep -q ResourceNotFound "$ERR" && return 1 ;;
        loggroup)
            local n
            n="$(aws logs describe-log-groups --log-group-name-prefix "$name" \
                --query "logGroups[?logGroupName=='$name'] | length(@)" --output text 2>"$ERR")" || return 2
            [[ "$n" == "1" ]] && return 0 || return 1 ;;
        statemachine)
            aws stepfunctions describe-state-machine --state-machine-arn "$name" >/dev/null 2>"$ERR" && return 0
            grep -q StateMachineDoesNotExist "$ERR" && return 1 ;;
        table)
            aws dynamodb describe-table --table-name "$name" >/dev/null 2>"$ERR" && return 0
            grep -q ResourceNotFound "$ERR" && return 1 ;;
        schedule)
            aws scheduler get-schedule --name "$name" >/dev/null 2>"$ERR" && return 0
            grep -q ResourceNotFound "$ERR" && return 1 ;;
    esac
    return 2
}

# Print the name of the stack that manages a resource (by physical id), "" if no stack
# manages it, or "?" if CloudFormation can't be queried
managed_by() {
    local out
    if out="$(aws cloudformation describe-stack-resources --physical-resource-id "$1" \
            --query 'StackResources[0].StackName' --output text 2>"$ERR")"; then
        [[ "$out" == "None" ]] && out=""
        printf '%s' "$out"
    elif grep -q "does not exist" "$ERR"; then
        printf ''
    else
        printf '?'
    fi
}

# Print a stack's root stack (the stack itself if it isn't nested)
root_stack_of() {
    local root
    root="$(aws cloudformation describe-stacks --stack-name "$1" --query 'Stacks[0].RootId' --output text 2>/dev/null || true)"
    if [[ -n "$root" && "$root" != "None" ]]; then
        aws cloudformation describe-stacks --stack-name "$root" --query 'Stacks[0].StackName' --output text 2>/dev/null \
            || printf '%s' "$root"
    else
        printf '%s' "$1"
    fi
}

# List the table suffixes defined in inventory.yaml (TableName: !Sub "${TablePrefix}<suffix>")
inventory_table_suffixes() {
    sed -n 's/.*TableName: !Sub "\${TablePrefix}\([A-Za-z]*\)".*/\1/p' "$HERE/inventory.yaml"
}

# Check every fixed resource name and decide what to do with what already exists. Sets TABLES_TO_IMPORT
# and, if a stand-alone inventory stack already holds the tables, INVENTORY_STACK_NAME. Stops (read-only,
# nothing written) on a conflict it can't resolve.
survey_installation() {
    local entry kind name physical owner root suffix param nested
    local conflicts=0 parent="" adopt="" other_inventory=0
    local -a fixed retained=()
    TABLES_TO_IMPORT=()
    fixed=("function aria-agentcore-identity-collector"
           "function aria-agentcore-identity-export"
           "loggroup /aws/lambda/aria-agentcore-identity-collector"
           "loggroup /aws/lambda/aria-agentcore-identity-export"
           "statemachine arn:aws:states:$REGION:$ACCOUNT:stateMachine:AidaStateMachine")
    [[ -n "$SCHEDULE" ]] && fixed+=("schedule aria-agentcore-identity-collector")
    for suffix in $(inventory_table_suffixes); do fixed+=("table ${TABLE_PREFIX}${suffix}"); done

    echo_info "Surveying the existing installation (read-only)..."
    INVENTORY_STATUS="$(stack_status_of "$INVENTORY_STACK_NAME")"
    for entry in "${fixed[@]}"; do
        kind="${entry%% *}"; physical="${entry#* }"; name="${physical##*:}"
        resource_exists "$kind" "$physical" && true
        case $? in
            1) continue ;;
            2) echo_warn "  could not check $kind $name ($(head -c 200 "$ERR")); CloudFormation will check it"; continue ;;
        esac
        owner="$(managed_by "$physical")"
        if [[ "$owner" == "?" ]]; then
            echo_warn "  could not tell which stack manages $kind $name ($(head -c 200 "$ERR")); CloudFormation will check it"
            continue
        fi
        if [[ "$kind" == "table" ]]; then
            suffix="${name#"$TABLE_PREFIX"}"
            if [[ "$owner" == "$INVENTORY_STACK_NAME" ]]; then
                continue                                            # an upgrade of the inventory stack
            elif [[ -z "$owner" ]]; then
                retained+=("$suffix")                               # outlived its stack (DeletionPolicy Retain)
                continue
            fi
            root="$(root_stack_of "$owner")"
            param="$(aws cloudformation describe-stacks --stack-name "$owner" \
                --query "Stacks[0].Parameters[?ParameterKey=='TablePrefix'].ParameterValue | [0]" --output text 2>/dev/null || true)"
            if [[ "$root" == "$owner" && "$owner" != "$STACK_NAME" && "$param" == "$TABLE_PREFIX" \
                    && -z "${INVENTORY_STACK_NAME_SET:-}" ]]; then
                # A stand-alone inventory.yaml stack under another name (deployed by hand): keep using it.
                if [[ -z "$adopt" || "$adopt" == "$owner" ]]; then adopt="$owner"; continue; fi
            fi
            nested=""
            [[ "$root" != "$owner" ]] && { parent="$root"; nested=" (nested in $root)"; }
            echo_error "  table $name is managed by stack $owner$nested"
            other_inventory=1
            conflicts=$((conflicts + 1))
            continue
        fi
        [[ "$owner" == "$STACK_NAME" ]] && continue                 # an upgrade of the add-on stack
        conflicts=$((conflicts + 1))
        if [[ -n "$owner" ]]; then
            root="$(root_stack_of "$owner")"
            nested=""
            [[ "$root" != "$owner" ]] && { parent="$root"; nested=" (nested in $root)"; }
            echo_error "  $kind $name already exists, managed by stack $owner$nested"
        else
            echo_error "  $kind $name already exists outside CloudFormation (left over or created by hand)"
        fi
    done

    # A stand-alone inventory stack with another name holds the tables, so deploy to that stack.
    if [[ -n "$adopt" && "$adopt" != "$INVENTORY_STACK_NAME" ]]; then
        if [[ -n "$INVENTORY_STATUS" ]]; then
            echo_error "  the tables are in stack $adopt, but stack $INVENTORY_STACK_NAME exists too"
            conflicts=$((conflicts + 1))
        else
            echo_info "  inventory tables found in the stand-alone stack $adopt: it is updated in place (stacks.inventory)"
            INVENTORY_STACK_NAME="$adopt"
            INVENTORY_STATUS="$(stack_status_of "$adopt")"
        fi
    fi

    # Retained tables are imported into a new inventory stack. (CloudFormation only imports into a stack whose
    # template it can extend, so an existing inventory stack isn't extended this way.)
    if [[ ${#retained[@]} -gt 0 ]]; then
        if [[ "$IMPORT_TABLES" != "true" ]]; then
            echo_error "  retained tables (no stack manages them): $(printf "${TABLE_PREFIX}%s " "${retained[@]}")(inventory.importRetainedTables: false)"
            conflicts=$((conflicts + 1))
        elif [[ -n "$INVENTORY_STATUS" && "$INVENTORY_STATUS" != "REVIEW_IN_PROGRESS" ]]; then
            echo_error "  retained tables $(printf "${TABLE_PREFIX}%s " "${retained[@]}")exist next to the live inventory stack $INVENTORY_STACK_NAME"
            conflicts=$((conflicts + 1))
        elif [[ "$other_inventory" == 0 ]]; then
            TABLES_TO_IMPORT=("${retained[@]}")
            echo_info "  retained tables found (their history is kept): $(printf "${TABLE_PREFIX}%s " "${retained[@]}")"
            echo_info "  they are imported into the new inventory stack $INVENTORY_STACK_NAME"
        fi
    fi

    if (( conflicts == 0 )); then
        echo_info "Installation survey: no conflicts"
        return 0
    fi

    if [[ -n "$parent" ]]; then
        echo_error "The add-on is already deployed by the parent stack '$parent' (aida-addon/deploy.sh), which nests this"
        echo_error "template and inventory.yaml with the same fixed names. Only one of the two can exist per account and region."
        echo "    To keep the parent stack (recommended): upgrade it with ../deploy.sh, passing the settings you deployed" >&2
        echo "      it with (in aida-addon/deploy-config.yaml: detector.deploy, collector.schedule, collector.namePrefix, ...; that script does not read them back from the stack)." >&2
        echo "    To switch to this stand-alone stack: delete the parent stack first (its inventory tables are retained" >&2
        echo "      and this script imports them on the next run):" >&2
        echo "      aws cloudformation delete-stack --stack-name $parent && aws cloudformation wait stack-delete-complete --stack-name $parent" >&2
    elif [[ ${#retained[@]} -gt 0 && ${#TABLES_TO_IMPORT[@]} -eq 0 ]]; then
        echo_error "Tables with these names exist outside the inventory stack. Choose one, then re-run:"
        echo "    a) Keep them under new table names (start a fresh inventory): set inventory.tablePrefix: ${TABLE_PREFIX}V2 in the config file" >&2
        echo "    b) Delete them (their history is lost; point-in-time recovery backups go with them):" >&2
        local s
        for s in "${retained[@]}"; do echo "         aws dynamodb delete-table --table-name ${TABLE_PREFIX}$s" >&2; done
        echo "       The tables' KMS key (InventoryKey) is retained with them. Read its ARN first, then schedule its deletion:" >&2
        echo "         aws dynamodb describe-table --table-name ${TABLE_PREFIX}${retained[0]} --query Table.SSEDescription.KMSMasterKeyArn --output text" >&2
        echo "         aws kms schedule-key-deletion --key-id <that ARN> --pending-window-in-days 7   # once the tables are deleted" >&2
        if [[ "$IMPORT_TABLES" != "true" ]]; then
            echo "    c) Import them into the inventory stack: remove inventory.importRetainedTables: false from the config file" >&2
        fi
    else
        echo_error "Remove the resources listed above (or delete the stack that manages them), then re-run. For a left-over"
        echo_error "log group: aws logs delete-log-group --log-group-name <name>  (its log events are deleted with it)."
    fi
    exit 1
}

# ---- applying the upgrade ---------------------------------------------------------------------

# Wait until AidaStateMachine has no running executions. Updating its functions mid-run would
# mix two code versions in one execution.
wait_for_running_executions() {
    [[ "$INSTALLED" == "v2-staging" || "$INSTALLED" == "current" ]] || return 0
    local arn="arn:aws:states:$REGION:$ACCOUNT:stateMachine:AidaStateMachine" running waited=0 timeout=1800 interval=15
    while :; do
        running="$(aws stepfunctions list-executions --state-machine-arn "$arn" --status-filter RUNNING \
            --query 'length(executions)' --output text 2>/dev/null || echo 0)"
        [[ "$running" == "0" || "$running" == "None" ]] && return 0
        (( waited < timeout )) || die "AidaStateMachine still has $running running execution(s) after $((timeout / 60)) minutes. Let it finish, or stop it (aws stepfunctions list-executions --state-machine-arn $arn --status-filter RUNNING; aws stepfunctions stop-execution --execution-arn <arn>), then re-run."
        echo_info "AidaStateMachine has $running running execution(s); waiting for them to finish before upgrading (${waited}s)..."
        sleep "$interval"
        waited=$((waited + interval))
    done
}

# Empty the staging bucket the v2 add-on used. This version removes it, and CloudFormation can't
# delete a bucket that still has objects in it. It only ever held the runs' intermediate inventory.
empty_staging_bucket() {
    [[ "$INSTALLED" == "v2-staging" && -n "$STAGING_BUCKET_NAME" ]] || return 0
    if ! aws s3api head-bucket --bucket "$STAGING_BUCKET_NAME" >/dev/null 2>&1; then
        return 0
    fi
    echo_info "Emptying the retired staging bucket $STAGING_BUCKET_NAME (intermediate run data only) so the upgrade can remove it..."
    run_cmd aws s3 rm "s3://$STAGING_BUCKET_NAME" --recursive \
        || die "Could not empty s3://$STAGING_BUCKET_NAME. Empty it yourself (aws s3 rm s3://$STAGING_BUCKET_NAME --recursive) and re-run."
}

# Print an import template: the Parameters of inventory.yaml plus the resource blocks of only the given
# tables. CloudFormation only imports resources that exist; the other tables are created by the update
# that follows.
import_template() {
    local wanted=" $* "
    awk -v wanted="$wanted" '
        /^Resources:/ { print; inres = 1; next }
        /^Outputs:/ { exit }
        !inres { print; next }
        /^  [A-Za-z]+:$/ { name = $1; sub(":", "", name); keep = index(wanted, " " name " ") > 0 }
        /^  #/ { next }
        # The tables reference InventoryKey, which an IMPORT change set cannot create. Import them with the default
        # encryption; the deploy that follows creates the key and switches the tables over to it in place.
        keep { sub(/, SSEType: KMS, KMSMasterKeyId: !GetAtt InventoryKey.Arn/, ""); print }
    ' "$HERE/inventory.yaml"
}

# Import the retained tables into a new inventory stack (IMPORT change set). Their items, history and
# point-in-time recovery backups are left as they are.
import_retained_tables() {
    [[ ${#TABLES_TO_IMPORT[@]} -gt 0 ]] || return 0
    local suffix logical ids=() json="" cs="import-tables-$(date +%Y%m%d%H%M%S)" template="$TMP/import.yaml"
    for suffix in "${TABLES_TO_IMPORT[@]}"; do
        logical="${suffix}Table"
        ids+=("$logical")
        json+="${json:+,}{\"ResourceType\":\"AWS::DynamoDB::Table\",\"LogicalResourceId\":\"$logical\",\"ResourceIdentifier\":{\"TableName\":\"${TABLE_PREFIX}${suffix}\"}}"
    done
    import_template "${ids[@]}" > "$template"
    echo_info "Importing ${#ids[@]} retained table(s) into the new stack $INVENTORY_STACK_NAME: ${ids[*]}"
    run_cmd aws cloudformation create-change-set --stack-name "$INVENTORY_STACK_NAME" --change-set-name "$cs" \
        --change-set-type IMPORT --template-body "file://$template" \
        --parameters "ParameterKey=TablePrefix,ParameterValue=$TABLE_PREFIX" \
        --resources-to-import "[$json]" \
        || die "Could not create the import change set for $INVENTORY_STACK_NAME (re-run with --debug for details)."
    if ! run_cmd aws cloudformation wait change-set-create-complete --stack-name "$INVENTORY_STACK_NAME" --change-set-name "$cs"; then
        echo_error "The import change set failed: $(aws cloudformation describe-change-set --stack-name "$INVENTORY_STACK_NAME" \
            --change-set-name "$cs" --query StatusReason --output text 2>/dev/null)"
        die "Tables were not imported; nothing else was changed. Fix the reason above, or use a new TABLE_PREFIX, and re-run."
    fi
    run_cmd aws cloudformation execute-change-set --stack-name "$INVENTORY_STACK_NAME" --change-set-name "$cs"
    run_cmd aws cloudformation wait stack-import-complete --stack-name "$INVENTORY_STACK_NAME" \
        || die "Import into $INVENTORY_STACK_NAME did not complete (now $(stack_status_of "$INVENTORY_STACK_NAME")). Check its stack events and re-run."
    INVENTORY_STATUS="$(stack_status_of "$INVENTORY_STACK_NAME")"
    echo_info "Retained tables imported; the inventory stack update below adds the other tables"
}

# Run the upgrade steps the check found necessary (before the stacks are deployed)
apply_upgrade() {
    wait_for_running_executions
    empty_staging_bucket
    import_retained_tables
}

# Print why the latest change set failed. Early validation failures (for example
# AWS::EarlyValidation::ResourceExistenceCheck, a fixed resource name that already exists) are
# only reported by the DescribeEvents API, not in the stack events.
show_change_set_failure() {
    local stack="${1:-$STACK_NAME}" cs
    cs="$(aws cloudformation list-change-sets --stack-name "$stack" \
        --query "sort_by(Summaries[?Status=='FAILED'], &CreationTime)[-1].ChangeSetName" --output text 2>/dev/null || true)"
    [[ -n "$cs" && "$cs" != "None" ]] || return 0
    echo_error "Change set $cs failed validation:"
    aws cloudformation describe-events --stack-name "$stack" --change-set-name "$cs" \
        --filters FailedEvents=true \
        --query "OperationEvents[].[LogicalResourceId,ResourceType,ValidationName,ValidationStatusReason,ValidationPath]" \
        --output table >&2 2>/dev/null \
        || echo "    (aws cloudformation describe-events needs a recent AWS CLI v2; see the change set in the console)" >&2
}

# Read one output value from the stack
stack_output() {
    aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
        --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue | [0]" --output text
}

# Refresh the Lambda code.
# CloudFormation won't refresh Lambda code when the S3 key is unchanged, so
# force the code update explicitly after every deploy.
refresh_lambda_code() {
    local func output
    # Both AidaStateMachine functions run the same zip (inventory steps and export steps).
    for output in CollectorFunctionName ExportFunctionName; do
        func="$(stack_output "$output")"
        echo_info "Refreshing code: $func"
        run_cmd aws lambda update-function-code --function-name "$func" \
            --s3-bucket "$SOURCE_BUCKET" --s3-key "$SOURCE_KEY"
        run_cmd aws lambda wait function-updated --function-name "$func"
    done
    SM_ARN="$(stack_output StateMachineArn)"
    echo_info "Collector code refreshed (state machine: $SM_ARN)"
}

# Run AidaStateMachine once and wait for it to finish
invoke_collector() {
    echo_info "Starting AidaStateMachine once (can take a few minutes)..."
    local out="$TMP/invoke.json" exec_arn status waited=0 timeout=3600 interval=10
    exec_arn="$(aws stepfunctions start-execution --state-machine-arn "$SM_ARN" --input '{}' \
            --query executionArn --output text 2>"$ERR")" \
        || die "Could not start AidaStateMachine: $(cat "$ERR")"
    echo_info "Execution: $exec_arn"

    while :; do
        status="$(aws stepfunctions describe-execution --execution-arn "$exec_arn" \
                --query status --output text 2>"$ERR")" \
            || die "Could not read the execution status: $(cat "$ERR")"
        [[ "$status" == "RUNNING" ]] || break
        if (( waited >= timeout )); then
            die "AidaStateMachine is still RUNNING after $((timeout / 60)) minutes: $exec_arn"
        fi
        sleep "$interval"
        waited=$((waited + interval))
    done

    aws stepfunctions describe-execution --execution-arn "$exec_arn" --query output --output text > "$out" 2>/dev/null || true
    echo_info "AidaStateMachine output:"
    cat "$out"; echo
    if [[ "$status" != "SUCCEEDED" ]]; then
        aws stepfunctions describe-execution --execution-arn "$exec_arn" --query '[error,cause]' --output text >&2 || true
        die "AidaStateMachine execution ended $status. See the execution in the Step Functions console and the log groups /aws/lambda/aria-agentcore-identity-collector and /aws/lambda/aria-agentcore-identity-export."
    fi
    if grep -q '"warning"' "$out" 2>/dev/null; then
        echo_warn "The collector reported a warning (see output above); nothing was written and the graph was NOT reloaded."
    elif grep -q '"exportTriggered": *true' "$out" 2>/dev/null; then
        echo_info "ARIA export started; the Neptune graph reloads in ~5 min."
    elif grep -q '"exportSkipped": *"[^"]' "$out" 2>/dev/null; then
        echo_warn "CSVs written, ARIA export NOT started (see exportSkipped above); the next ARIA export imports them."
    else
        echo_info "Collector run completed successfully"
    fi
}

# Show the stack outputs
show_outputs() {
    echo_info "Stack outputs:"
    aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
        --query 'Stacks[0].Outputs[*].[OutputKey,OutputValue]' --output table
}

# Main
main() {
    parse_args "$@"
    load_settings

    ERR="$(mktemp)"
    TMP="$(mktemp -d)"
    trap 'rm -rf "$ERR" "$TMP"' EXIT

    echo_info "Starting deployment of the AgentCore identity add-on (standalone stack)"
    if [[ "$DEBUG" == "true" ]]; then
        if [[ -n "$DEBUG_LOG_FILE" ]]; then
            echo_info "Debug output enabled (also appending to $DEBUG_LOG_FILE)"
            echo "=== AgentCore identity add-on deployment debug log - $(date) ===" >> "$DEBUG_LOG_FILE"
        else
            echo_info "Debug output enabled"
        fi
    fi
    if [[ -n "$DRY_RUN" ]]; then
        echo_warn "DRY RUN: no AWS writes will be made"
    fi

    check_prerequisites

    # Check the existing stack, then resolve settings (reusing its values on a reapply)
    check_stack_state
    resolve_settings
    detect_installed_version

    # Find ARIA
    discover_aria
    check_accounts_table
    echo ""

    show_configuration

    # Show component summary
    show_component_summary

    # Work out what's already installed under the fixed names, and how to upgrade it (read-only)
    survey_installation

    # Check whether the source bucket exists
    check_bucket

    if [[ -n "$DRY_RUN" ]]; then
        show_dry_run_plan
        exit 0
    fi

    # Create the source bucket if needed
    if [[ "$BUCKET_EXISTS" == "false" ]]; then
        create_bucket
    fi

    # Package and upload the collector code
    upload_code

    # Upgrade steps the check found necessary: running executions, the old staging bucket, retained tables
    apply_upgrade

    # The DynamoDB tables the state machine stores its inventory in
    deploy_inventory_stack

    # Recover a stack that can't be updated in its current state
    prepare_stack

    # Deploy the stack
    deploy_stack

    # Refresh Lambda code
    refresh_lambda_code

    # Optionally run the collector once
    if [[ "$INVOKE" == "true" ]]; then
        invoke_collector
    fi

    # Show outputs
    show_outputs

    echo_info "Deployment completed successfully!"
}

main "$@"
