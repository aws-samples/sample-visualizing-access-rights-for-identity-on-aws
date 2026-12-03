#!/usr/bin/env bash
# Deploy the AgentCore escalation detector as a standalone CloudFormation stack in the
# current account and region. The detector follows the agents' delegation chains, checks
# them against the limits in policy.json, and publishes an SNS alert when a chain goes over them.
#
# It reuses the ARIA add-on's discovery code: aida-addon/agentcore-identity-addon/src/collector.py
# and the aida/ package next to it are copied into the deployment zip alongside handler.py,
# engine.py and policy.json, together with the AWS SDK version pinned in
# aida-addon/lambda-requirements.txt. ARIA-gv itself is optional (it's only needed for the graph
# CSVs and reload).
#
# Usage:
#   AWS_PROFILE=<profile> AWS_REGION=<region> ./deploy.sh [--baseline] [--invoke] [--debug] [--debug-log-file PATH] [--help]
#   DRY_RUN=1 AWS_PROFILE=<profile> AWS_REGION=<region> ./deploy.sh   # print the plan, write nothing
#
#   --baseline               after deploying, invoke the detector once with {"baseline": true}. It records the
#                            current findings as the starting state and sends no alert (use this on the first run)
#   --invoke                 after deploying, invoke the detector once as normal (new findings do alert)
#   --debug                  show the full AWS CLI stdout/stderr that's normally hidden
#   --debug-log-file PATH    also append debug output to PATH (implies --debug)
#   -h, --help               show this help
#
# Prerequisites: AWS CLI v2, zip, python3 3.10+ with pip (to install the pinned SDK into the zip),
# and credentials for the account whose agents you want to watch.
# Deploy in us-east-1. IAM is a global service and its CloudTrail events only reach EventBridge
# there; in any other region only the AgentCore rule and the schedule fire.
#
# Region: AWS_REGION, then AWS_DEFAULT_REGION, then 'aws configure get region'.
#
# Optional environment overrides:
#   STACK_NAME        default: aria-agentcore-escalation-detector
#   SOURCE_BUCKET     default: aria-agentcore-detector-src-<account>-<region>
#   COLLECTOR_SRC     default: ../agentcore-identity-addon/src/collector.py
#   POLICY_FILE       default: policy.json (the detector limits to package)
#   NAME_PREFIX       default: AgentIdGraph (only watch agents whose runtime name starts with this; "" = all)
#   SCHEDULE          EventBridge expression, default "rate(15 minutes)"; "" = no schedule
#   ALERT_EMAIL       email address to subscribe to the alert topic (needs confirming); "" = none
#   ACCOUNT_SCOPE     organization (the default: this account is read live, and every other account in the
#                     organization comes from the add-on collector's inventory tables) or account (this
#                     account only). Must match the add-on collector.
#   INVENTORY_TABLE_PREFIX  the collector's inventory tables (organization), default AriaAgentCore
#   ACCOUNTS_TABLE    ARIA-gv's account table, default AriaIdCAccounts (its account names are used in the
#                     display names of agents in other accounts)
#   STATE_WRITER_ARNS comma-separated principal ARNs, besides the detector, that may write to the state
#                     bucket (to upload detector/policy.json). Defaults to the caller of this script (for a
#                     role session, the role ARN with the role's path, read with iam:GetRole).
#                     "" = only the detector. Not reused from the stack.
#   DRY_RUN           1 = print the plan and make no AWS write calls
#   DEBUG             true = same as --debug
#   DEBUG_LOG_FILE    same as --debug-log-file (implies DEBUG)
#
# This applies to every optional variable above except SOURCE_BUCKET, COLLECTOR_SRC, POLICY_FILE,
# STATE_WRITER_ARNS, DRY_RUN and the DEBUG settings: if it isn't set, the value currently on the
# deployed stack is reused, so a re-run never drops it. On a first deploy the default applies. Set it
# to an empty string (e.g. ALERT_EMAIL="") to clear it.
#
# Re-running against an existing stack upgrades or reapplies it in place. Existing stack
# states are handled like this:
#   *_COMPLETE (healthy)    upgrade or reapply in place (with no changes, only the code is refreshed)
#   *_IN_PROGRESS           wait for the running operation to finish, then apply
#   UPDATE_ROLLBACK_FAILED  continue the rollback, then upgrade or reapply
#   ROLLBACK_COMPLETE       the first create failed and the stack has no
#                           resources; delete the empty stack and create it again
#   ROLLBACK_FAILED, DELETE_FAILED  stop with instructions (needs fixing by hand)
#
# To change the limits, edit policy.json and run this script again (the policy is packaged with the code).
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
    "$@" > /dev/null 2>&1
}

show_help() {
    sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
}

# Parse the command-line flags (all other settings are environment variables)
parse_args() {
    INVOKE=false
    BASELINE=false
    DEBUG="$(printf '%s' "${DEBUG:-false}" | tr '[:upper:]' '[:lower:]')"
    case "$DEBUG" in 1|true|yes) DEBUG="true" ;; *) DEBUG="false" ;; esac
    DEBUG_LOG_FILE="${DEBUG_LOG_FILE:-}"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --invoke)
                INVOKE=true
                shift 1
                ;;
            --baseline)
                BASELINE=true
                shift 1
                ;;
            --debug)
                DEBUG="true"
                shift 1
                ;;
            --debug-log-file)
                [[ $# -ge 2 && -n "$2" ]] || die "--debug-log-file needs a PATH (try --help)"
                DEBUG_LOG_FILE="$2"
                shift 2
                ;;
            --debug-log-file=*)
                DEBUG_LOG_FILE="${1#--debug-log-file=}"
                shift 1
                ;;
            -h|--help)
                show_help
                exit 0
                ;;
            *)
                echo_error "Unknown option: $1"
                echo "Use --help for usage information"
                exit 2
                ;;
        esac
    done

    # A debug log file implies debug output. Check now that the file is
    # writable, so the tee in run_cmd doesn't fail halfway through the deployment.
    if [[ -n "$DEBUG_LOG_FILE" ]]; then
        DEBUG="true"
        touch "$DEBUG_LOG_FILE" 2>/dev/null || die "Debug log file is not writable: $DEBUG_LOG_FILE"
    fi

    case "$(printf '%s' "${DRY_RUN:-}" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes) DRY_RUN=1 ;;
        *) DRY_RUN="" ;;
    esac
}

# Check the local tools, source files, region and AWS credentials
check_prerequisites() {
    command -v aws >/dev/null 2>&1 \
        || die "aws CLI not found. Install AWS CLI v2: https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html"
    local aws_ver
    aws_ver="$(aws --version 2>&1 || true)"
    [[ "$aws_ver" == aws-cli/2.* ]] || die "AWS CLI v2 is required (found: ${aws_ver:-unknown}). Install v2 and retry."
    command -v zip >/dev/null 2>&1 || die "'zip' not found. Install it (e.g. 'apt install zip' / 'brew install zip') and retry."
    # 3.10 because the pinned boto3 needs it, and an older pip checks that against this interpreter, not --python-version.
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1 && python3 -m pip --version >/dev/null 2>&1 \
        || die "python3 3.10 or newer with pip is required (it bundles the AWS SDK of aida-addon/lambda-requirements.txt into the zip)"

    COLLECTOR_SRC="${COLLECTOR_SRC:-$HERE/../agentcore-identity-addon/src/collector.py}"
    POLICY_SRC="${POLICY_FILE:-$HERE/policy.json}"
    LAMBDA_REQUIREMENTS="$HERE/../lambda-requirements.txt"
    local f hint
    for f in "$HERE/src/handler.py" "$HERE/src/engine.py" "$POLICY_SRC" "$COLLECTOR_SRC" "$HERE/template.yaml" \
             "$LAMBDA_REQUIREMENTS"; do
        hint=""
        [[ "$f" == "$COLLECTOR_SRC" ]] && hint=" (the ARIA add-on's collector.py; set COLLECTOR_SRC=<path>)"
        [[ -f "$f" ]] || die "Required file not found: $f$hint"
    done
    # collector.py is the entry point to the aida package next to it, and both get packaged.
    COLLECTOR_PKG="$(dirname "$COLLECTOR_SRC")/aida"
    [[ -f "$COLLECTOR_PKG/__init__.py" ]] \
        || die "Required package not found: $COLLECTOR_PKG (the ARIA add-on's aida/ package, next to collector.py)"

    REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-}}"
    if [[ -z "$REGION" ]]; then
        REGION="$(aws configure get region 2>/dev/null || true)"
    fi
    [[ -n "$REGION" ]] || die "Could not determine the AWS region. Set AWS_REGION (or AWS_DEFAULT_REGION, or configure a region for your profile). It must be the region where your agents run."
    export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"

    ACCOUNT="$(aws sts get-caller-identity --query Account --output text 2>"$ERR")" \
        || die "Could not get AWS credentials (aws sts get-caller-identity failed): $(cat "$ERR"). Set AWS_PROFILE or export credentials for the account whose agents you want to watch."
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
    STACK_NAME="${STACK_NAME:-aria-agentcore-escalation-detector}"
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

# Read the current value of a stack parameter, or "None" if the stack
# doesn't have that parameter
prev_param() {
    aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
        --query "Stacks[0].Parameters[?ParameterKey=='$1'].ParameterValue | [0]" --output text 2>/dev/null || echo None
}

# Resolve one setting: the environment value if the variable is set, else the
# value on the deployed stack, else the default. Sets VAR and VAR_NOTE.
resolve_param() {
    local name="$1" param="$2" default="$3" value="" note="default"
    if [[ -n "${!name+x}" ]]; then
        value="${!name}"; note="from env"
    elif [[ -n "$STACK_STATUS" ]]; then
        value="$(prev_param "$param")"
        if [[ "$value" == "None" ]]; then value="$default"; else note="reused from stack"; fi
    else
        value="$default"
    fi
    printf -v "$name" '%s' "$value"
    printf -v "${name}_NOTE" '%s' "$note"
}

# Resolve and validate every setting
resolve_settings() {
    resolve_param NAME_PREFIX     NamePrefix            "AgentIdGraph"
    resolve_param SCHEDULE        ScheduleExpression    "rate(15 minutes)"
    resolve_param ALERT_EMAIL     AlertEmail            ""
    resolve_param ACCOUNT_SCOPE   AccountScope          "organization"
    resolve_param INVENTORY_TABLE_PREFIX InventoryTablePrefix "AriaAgentCore"
    resolve_param ACCOUNTS_TABLE  AriaAccountsTable     "AriaIdCAccounts"
    resolve_param CHAT_TOPIC_ARN  ChatTopicArn          ""

    case "$ACCOUNT_SCOPE" in
        organization|account) ;;
        *) die "Invalid ACCOUNT_SCOPE: $ACCOUNT_SCOPE (must be organization or account)" ;;
    esac
    [[ "$INVENTORY_TABLE_PREFIX" =~ ^[A-Za-z0-9_.-]{1,200}$ ]] || die "Invalid INVENTORY_TABLE_PREFIX: '$INVENTORY_TABLE_PREFIX'"
    [[ "$ACCOUNTS_TABLE" =~ ^[A-Za-z0-9_.-]{3,255}$ ]] || die "Invalid ACCOUNTS_TABLE: '$ACCOUNTS_TABLE'"
    if [[ -n "${EXTRA_ROLES+x}" || -n "${ACCOUNT_ALIASES+x}" || -n "${MEMBER_ROLE_NAME+x}" ]]; then
        echo_warn "EXTRA_ROLES, ACCOUNT_ALIASES and MEMBER_ROLE_NAME are no longer read: with ACCOUNT_SCOPE=organization the detector reads the other accounts from the collector's inventory tables ($INVENTORY_TABLE_PREFIX*) and labels their agents with the names in $ACCOUNTS_TABLE."
    fi
    ALERT_EMAIL="$(printf '%s' "$ALERT_EMAIL" | tr -d '[:space:]')"

    # Only the detector and these principals may write to the state bucket (StateWriterArns). The default is this
    # caller, so it can upload detector/policy.json later. It isn't reused from the stack; each deploy uses its own caller.
    if [[ -n "${STATE_WRITER_ARNS+x}" ]]; then
        STATE_WRITER_ARNS_NOTE="from env"
    else
        STATE_WRITER_ARNS="$(caller_principal_arn)"
        STATE_WRITER_ARNS_NOTE="the caller of this script"
    fi
    STATE_WRITER_ARNS="$(printf '%s' "$STATE_WRITER_ARNS" | tr -d '[:space:]')"

    SOURCE_BUCKET="${SOURCE_BUCKET:-aria-agentcore-detector-src-${ACCOUNT}-${REGION}}"
    SOURCE_KEY="agentcore-escalation-detector.zip"
}

# Print the caller's ARN as the bucket policy's aws:PrincipalArn sees it. For a role session that's the role's
# ARN including its path, which get-caller-identity doesn't show, so the role is read with iam:GetRole.
caller_principal_arn() {
    local arn role
    arn="$(aws sts get-caller-identity --query Arn --output text 2>"$ERR")" \
        || die "aws sts get-caller-identity failed: $(cat "$ERR")"
    case "$arn" in
        arn:aws*:sts::*:assumed-role/*)
            role="${arn#*:assumed-role/}"
            role="${role%%/*}"
            aws iam get-role --role-name "$role" --query Role.Arn --output text 2>"$ERR" \
                || die "Could not read role $role (iam:GetRole) to allow it to write the state bucket: $(cat "$ERR"). Set STATE_WRITER_ARNS to its role ARN (with the role's path), or to \"\", and retry."
            ;;
        *)
            printf '%s' "$arn"
            ;;
    esac
}

# Validate the parameters
validate_parameters() {
    [[ -z "$ALERT_EMAIL" || "$ALERT_EMAIL" == *@*.* ]] \
        || die "ALERT_EMAIL '$ALERT_EMAIL' does not look like an email address."

    echo_info "Parameters validated successfully"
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

    echo_info "Account: $ACCOUNT"
    echo_info "Region: $REGION"
    echo_info "Stack Name: $STACK_NAME"
    echo_info "Stack Status: ${STACK_STATUS:-(not deployed)}"
    echo_info "Stack Action: $action_label"
    echo_info "Source Bucket: $SOURCE_BUCKET"
    echo_info "Policy File: $POLICY_SRC"
    echo_info "Collector Source: $COLLECTOR_SRC"
    echo ""
    echo_info "Effective Parameters:"
    echo_info "  NamePrefix: '$NAME_PREFIX' ($NAME_PREFIX_NOTE)"
    echo_info "  ScheduleExpression: '$SCHEDULE' ($SCHEDULE_NOTE)"
    echo_info "  AlertEmail: '$ALERT_EMAIL' ($ALERT_EMAIL_NOTE)"
    echo_info "  AccountScope: '$ACCOUNT_SCOPE' ($ACCOUNT_SCOPE_NOTE)"
    if [[ "$ACCOUNT_SCOPE" == "organization" ]]; then
        echo_info "  InventoryTablePrefix: '$INVENTORY_TABLE_PREFIX' ($INVENTORY_TABLE_PREFIX_NOTE)"
        echo_info "  AriaAccountsTable: '$ACCOUNTS_TABLE' ($ACCOUNTS_TABLE_NOTE)"
    fi
    echo_info "  StateWriterArns: '$STATE_WRITER_ARNS' ($STATE_WRITER_ARNS_NOTE)"
    echo ""
}

# Show a summary of what the deployment will do
show_component_summary() {
    echo_info "Component Summary:"

    if [[ -n "$SCHEDULE" ]]; then
        echo_info "  ✅ Detector Scheduling: ENABLED"
        echo_info "     Expression: $SCHEDULE"
    else
        echo_info "  ❌ Detector Scheduling: DISABLED"
    fi

    if [[ -n "$ALERT_EMAIL" ]]; then
        echo_info "  ✅ Email Alerts: ENABLED ($ALERT_EMAIL)"
    else
        echo_info "  ❌ Email Alerts: DISABLED"
    fi

    if [[ "$ACCOUNT_SCOPE" == "organization" ]]; then
        echo_info "  ✅ Organization-Wide Detection: ENABLED (this account live, the others from the collector's tables $INVENTORY_TABLE_PREFIX*)"
    else
        echo_info "  ❌ Organization-Wide Detection: DISABLED (this account only)"
    fi

    if [[ "$BASELINE" == "true" ]]; then
        echo_info "  ✅ Baseline Run After Deploy: ENABLED"
    else
        echo_info "  ❌ Baseline Run After Deploy: DISABLED"
    fi

    if [[ "$INVOKE" == "true" ]]; then
        echo_info "  ✅ Invoke Detector After Deploy: ENABLED"
    else
        echo_info "  ❌ Invoke Detector After Deploy: DISABLED"
    fi

    if [[ "$REGION" != "us-east-1" ]]; then
        echo_warn "Region is $REGION. IAM change events are only delivered to EventBridge in us-east-1, so IAM changes will be caught by the schedule only."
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
        die "Source bucket $SOURCE_BUCKET exists but is not accessible (403); it may belong to another account. Set SOURCE_BUCKET=<your own bucket>."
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
        echo_info "  - Create S3 bucket $SOURCE_BUCKET (public access blocked)"
    fi
    echo_info "  - Install the AWS SDK pinned in aida-addon/lambda-requirements.txt (pip, hash-checked)"
    echo_info "  - Zip src/handler.py, src/engine.py, policy.json, the add-on collector.py + aida/ and the SDK, upload to s3://$SOURCE_BUCKET/$SOURCE_KEY"
    if [[ "$STACK_ACTION" == "update" || "$STACK_ACTION" == "continue" ]]; then
        echo_info "  - Upgrade/reapply stack $STACK_NAME in place with the parameters above"
    else
        echo_info "  - Create stack $STACK_NAME with the parameters above"
    fi
    echo_info "  - Force Lambda code refresh (update-function-code)"
    if [[ "$BASELINE" == "true" ]]; then
        echo_info "  - Invoke the detector once with {\"baseline\": true} (records state, sends no alert)"
    fi
    if [[ "$INVOKE" == "true" ]]; then
        echo_info "  - Invoke the detector once normally (new findings alert)"
    fi
}

# Create the source bucket (private, with public access blocked)
create_bucket() {
    echo_info "Creating S3 bucket: $SOURCE_BUCKET"
    if [[ "$REGION" == "us-east-1" ]]; then
        run_cmd aws s3api create-bucket --bucket "$SOURCE_BUCKET"
    else
        run_cmd aws s3api create-bucket --bucket "$SOURCE_BUCKET" \
            --create-bucket-configuration LocationConstraint="$REGION"
    fi

    # Block all public access
    run_cmd aws s3api put-public-access-block --bucket "$SOURCE_BUCKET" --public-access-block-configuration \
        BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

    echo_info "S3 bucket $SOURCE_BUCKET created successfully"
}

# Package and upload the detector code
upload_code() {
    # The zip includes the SDK version pinned (with hashes) in aida-addon/lambda-requirements.txt. Lambda puts the
    # bundled package ahead of the runtime's own boto3 on sys.path, so what the detector reads doesn't change when
    # AWS updates the runtime. The pinned packages are pure-Python wheels, and --python-version matches the
    # function's runtime (python3.13), not this machine.
    echo_info "Installing the pinned AWS SDK (aida-addon/lambda-requirements.txt)..."
    local sdk="$TMP/sdk"
    run_cmd python3 -m pip install --disable-pip-version-check --no-compile --require-hashes --no-deps \
        --only-binary=:all: --python-version 3.13 -r "$LAMBDA_REQUIREMENTS" -t "$sdk" \
        || die "pip could not install $LAMBDA_REQUIREMENTS (re-run with --debug for its output)"

    echo_info "Packaging detector code (handler, engine, policy, the add-on collector and the SDK)..."
    local pkg="$TMP/pkg"
    mkdir -p "$pkg"
    cp "$HERE/src/handler.py" "$HERE/src/engine.py" "$pkg/"
    cp "$POLICY_SRC" "$pkg/policy.json"
    cp "$COLLECTOR_SRC" "$pkg/collector.py"
    cp -R "$COLLECTOR_PKG" "$pkg/aida"
    ( cd "$pkg" && zip -q -X -r "$TMP/$SOURCE_KEY" handler.py engine.py policy.json collector.py aida \
        -x '*/__pycache__/*' '*.pyc' )
    ( cd "$sdk" && zip -q -X -r "$TMP/$SOURCE_KEY" . )
    run_cmd aws s3 cp "$TMP/$SOURCE_KEY" "s3://$SOURCE_BUCKET/$SOURCE_KEY"
    echo_info "Detector package uploaded to s3://$SOURCE_BUCKET/$SOURCE_KEY"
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

    echo_info "Stack deployment initiated. Waiting for completion..."
    if ! deploy_cmd aws cloudformation deploy \
        --stack-name "$STACK_NAME" \
        --template-file "$HERE/template.yaml" \
        --capabilities CAPABILITY_IAM \
        --no-fail-on-empty-changeset \
        --parameter-overrides \
            NamePrefix="$NAME_PREFIX" \
            ScheduleExpression="$SCHEDULE" \
            AlertEmail="$ALERT_EMAIL" \
            AccountScope="$ACCOUNT_SCOPE" \
            InventoryTablePrefix="$INVENTORY_TABLE_PREFIX" \
            AriaAccountsTable="$ACCOUNTS_TABLE" \
            ChatTopicArn="$CHAT_TOPIC_ARN" \
            StateWriterArns="$STATE_WRITER_ARNS" \
            SourceBucket="$SOURCE_BUCKET" \
            SourceKey="$SOURCE_KEY"; then
        echo_error "Stack deployment failed: $STACK_NAME"
        if [[ "$DEBUG" != "true" ]]; then
            tail -n 5 "$log" | sed '/^[[:space:]]*$/d' >&2 || true
        fi
        echo_error "Recent failure events (re-run with --debug for the full CLI output):"
        aws cloudformation describe-stack-events --stack-name "$STACK_NAME" \
            --query "StackEvents[?contains(ResourceStatus, 'FAILED')] | [0:10].[LogicalResourceId,ResourceStatus,ResourceStatusReason]" \
            --output table >&2 || true
        exit 1
    fi

    if grep -q "No changes to deploy" "$log"; then
        echo_info "Stack is already up to date (no template or parameter changes); the detector code is still refreshed below"
    else
        echo_info "Stack deployment completed successfully"
    fi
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
    FUNC="$(stack_output DetectorFunctionName)"
    echo_info "Refreshing detector code: $FUNC"
    run_cmd aws lambda update-function-code --function-name "$FUNC" \
        --s3-bucket "$SOURCE_BUCKET" --s3-key "$SOURCE_KEY"
    run_cmd aws lambda wait function-updated --function-name "$FUNC"
    echo_info "Detector code refreshed"
    if [[ -n "$ALERT_EMAIL" ]]; then
        echo_warn "$ALERT_EMAIL must confirm the SNS subscription email before alerts arrive."
    fi
}

# Invoke the detector once: invoke_detector <json payload> <label>
invoke_detector() {
    local payload="$1" label="$2" out="$TMP/invoke.json" result status ferr
    echo_info "Invoking detector ($label)..."
    # --cli-read-timeout, because the detector can run for up to its 120s Lambda timeout.
    result="$(aws lambda invoke --function-name "$FUNC" --payload "$payload" \
            --cli-binary-format raw-in-base64-out --cli-read-timeout 150 \
            --query '[StatusCode,FunctionError]' --output text "$out" 2>"$ERR")" \
        || die "Lambda invoke failed: $(cat "$ERR")"
    status="$(printf '%s' "$result" | awk '{print $1}')"
    ferr="$(printf '%s' "$result" | awk '{print $2}')"

    echo_info "Detector response:"
    cat "$out"; echo
    if [[ "$status" != "200" ]]; then
        die "Detector invoke returned StatusCode=$status"
    fi
    if [[ -n "$ferr" && "$ferr" != "None" ]]; then
        die "Detector failed (FunctionError=$ferr). See the output above and CloudWatch log group /aws/lambda/${FUNC}."
    fi
    if grep -q '\\"warning\\"' "$out" 2>/dev/null; then
        echo_warn "The detector reported a warning (see output above); state was NOT changed and nothing was alerted."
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

    ERR="$(mktemp)"
    TMP="$(mktemp -d)"
    trap 'rm -rf "$ERR" "$TMP"' EXIT

    echo_info "Starting deployment of the AgentCore escalation detector (standalone stack)"
    if [[ "$DEBUG" == "true" ]]; then
        if [[ -n "$DEBUG_LOG_FILE" ]]; then
            echo_info "Debug output enabled (also appending to $DEBUG_LOG_FILE)"
            echo "=== AgentCore escalation detector deployment debug log - $(date) ===" >> "$DEBUG_LOG_FILE"
        else
            echo_info "Debug output enabled"
        fi
    fi
    if [[ -n "$DRY_RUN" ]]; then
        echo_warn "DRY RUN: no AWS writes will be made"
    fi

    check_prerequisites

    # Check the existing stack, then resolve settings (reusing its values on a re-run)
    check_stack_state
    resolve_settings
    echo ""

    show_configuration

    # Show component summary
    show_component_summary

    # Validate parameters
    validate_parameters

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

    # Package and upload the detector code
    upload_code

    # Recover a stack that can't be updated in its current state
    prepare_stack

    # Deploy the stack
    deploy_stack

    # Refresh Lambda code
    refresh_lambda_code

    # Optionally run the detector once
    if [[ "$BASELINE" == "true" ]]; then
        invoke_detector '{"baseline": true}' "baseline: records the current state, no alert"
        echo_info "Baseline recorded. From now on only NEW findings alert."
    fi
    if [[ "$INVOKE" == "true" ]]; then
        invoke_detector '{}' "normal run: new findings alert"
    fi

    # Show outputs
    show_outputs

    if [[ -z "$STACK_STATUS" && "$BASELINE" == "false" && "$INVOKE" == "false" ]]; then
        echo_warn "This is a new stack with no recorded state, so the first run alerts on every existing finding."
        echo_warn "Run './deploy.sh --baseline' to adopt the current state silently."
    fi

    echo_info "Deployment completed successfully!"
}

main "$@"
