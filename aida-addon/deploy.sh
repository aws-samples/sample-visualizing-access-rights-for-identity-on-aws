#!/usr/bin/env bash
# Deploy the whole add-on as one stack (a parent stack with nested stacks) next to an existing ARIA-gv.
#
# Settings are read from a YAML file, by default deploy-config.yaml next to this script. The parent
# stack's CloudFormation template is aida-stack.yaml, also next to this script.
#   cp aida-addon/sample-deploy-config.yaml aida-addon/deploy-config.yaml   # every setting is documented in there
#   ./aida-addon/deploy.sh                          # reads aida-addon/deploy-config.yaml if it exists
#   ./aida-addon/deploy.sh --config-file my.yaml    # or use another file
#   ./aida-addon/deploy.sh --dry-run                # print the plan, change nothing
#
# Without a file, every setting takes its default: a rate(6 hours) schedule, a graph reload after each
# run, no detector, and every AgentCore runtime and gateway tracked. Settings are not read back from
# the deployed stack, so keep the ones you deployed with in the file (for example detector.deploy: true).
#
# Flags (these override the file):
#   -c, --config-file PATH   the settings file (default: deploy-config.yaml next to this script)
#   --set SECTION.KEY=VALUE  set one setting on top of the file (can be repeated), e.g.
#                            --set collector.namePrefix=AgentIdGraph --set parameters.CollectorMemoryMb=512
#   --dry-run                print the plan without making any AWS changes         (deployment.dryRun)
#   --invoke                 run the collector once after deploying                (deployment.invoke)
#   --debug                  show the full AWS CLI stdout/stderr that's normally hidden (deployment.debug)
#   --debug-log-file PATH    also append debug output to PATH; implies --debug    (deployment.debugLogFile)
#   -h, --help               show this help
#
# Environment variables such as DRY_RUN=1, DETECTOR=true or EXTRA_PARAMS=... are no longer read; if one
# is set, the script tells you which config key replaces it. AWS credentials and region come from the
# usual places (AWS_PROFILE, AWS_REGION, ...) unless aws.profile / aws.region are set. Reading the file
# needs python3 (standard library only, no PyYAML). The inventory tables are always deployed, because
# the collector stores its inventory there.
#
# ARIA-gv must already be deployed in the same account and region. Re-running upgrades or reapplies
# the stack in place. The only thing this script ever deletes is its own stack when it's in
# ROLLBACK_COMPLETE (a failed first create with no resources), so that it can create it again. It
# waits for a running operation to finish and continues an UPDATE_ROLLBACK_FAILED rollback. It stops
# and tells you what to do when:
#   - the earlier stand-alone stack (aria-agentcore-identity-addon) exists (same fixed resource names)
#   - inventory tables kept from an earlier deployment are in the way (same fixed table names)
#   - the stack is ROLLBACK_FAILED or DELETE_FAILED (needs fixing by hand)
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
# stdout/stderr when --debug is enabled (and appending it to --debug-log-file).
# On a normal run a failing command still prints its last lines, so an error is
# never silent. The command's own exit status is always preserved.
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

# Every setting deploy.sh reads from the settings file, as "<shell variable> <config key>". Environment
# variables with these names are no longer read (load_settings reports and ignores them). AWS_PROFILE and
# AWS_REGION still work (aws.profile / aws.region take priority). RERUN_COMMAND isn't a setting:
# deploy/fleet.sh sets it so that the "re-run with ..." hints mention fleet.sh.
SETTINGS="
DRY_RUN deployment.dryRun
INVOKE deployment.invoke
DEBUG deployment.debug
DEBUG_LOG_FILE deployment.debugLogFile
STACK_NAME stack.name
SOURCE_BUCKET stack.sourceBucket
ARIA_STATE_MACHINE aria.exportStateMachineName
TRIGGER_EXPORT aria.triggerExport
SCHEDULE collector.schedule
NAME_PREFIX collector.namePrefix
TAG_KEY collector.tagKey
TAG_VALUE collector.tagValue
ACCOUNT_SCOPE collector.accountScope
MEMBER_ROLE_NAME collector.memberRoleName
ACCOUNTS_TABLE collector.accountsTable
DETECTOR detector.deploy
ALERT_EMAIL detector.alertEmail
CHAT_TOPIC_ARN detector.chatTopicArn
POLICY_FILE detector.policyFile
STATE_WRITER_ARNS detector.stateWriterArns
EXTRA_PARAMS parameters
"

# Template parameters the script sets from named settings. `parameters:` can't set them again.
RESERVED_PARAMS="
SourceBucket stack.sourceBucket
CollectorSourceKey (set by the script)
DetectorSourceKey (set by the script)
ScheduleExpression collector.schedule
TriggerExport aria.triggerExport
AriaExportStateMachineName aria.exportStateMachineName
NamePrefix collector.namePrefix
TagKey collector.tagKey
TagValue collector.tagValue
AccountScope collector.accountScope
MemberRoleName collector.memberRoleName
AriaAccountsTable collector.accountsTable
DeployDetector detector.deploy
AlertEmail detector.alertEmail
ChatTopicArn detector.chatTopicArn
StateWriterArns detector.stateWriterArns
"

# The config reader shared with aida-addon/agentcore-identity-addon/deploy.sh (Python standard library only).
CONFIG_READER="$HERE/agentcore-identity-addon/deploy_config.py"

# Parse the command-line flags (settings come from the settings file; see load_settings)
parse_args() {
    CONFIG_FILE="" CLI_DRY_RUN="" CLI_INVOKE="" CLI_DEBUG="" CLI_DEBUG_LOG_FILE=""
    SET_ARGS=()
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
            --set)
                [[ $# -ge 2 && "$2" == *.*=* ]] || die "--set needs SECTION.KEY=VALUE (try --help)"
                SET_ARGS+=(--set "$2")
                shift 2
                ;;
            --set=*)
                [[ "${1#--set=}" == *.*=* ]] || die "--set needs SECTION.KEY=VALUE (try --help)"
                SET_ARGS+=(--set "${1#--set=}")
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
                    *=*) echo "Settings such as $1 now go in deploy-config.yaml (see sample-deploy-config.yaml), or use --set." ;;
                esac
                echo "Use --help for usage information"
                exit 1
                ;;
        esac
    done
}

# Print the config key for a setting's shell variable
config_key_of() {
    printf '%s\n' "$SETTINGS" | awk -v v="$1" '$1 == v {print $2}'
}

# Load the settings: ignore the old environment variables, read the settings file and the
# --set overrides, apply the command-line flags, then normalise the deployment switches.
load_settings() {
    local var key output env_profile env_region
    local -a ignored=()

    # 1. The old environment variables are no longer read; the settings file replaces them.
    for var in $(printf '%s\n' "$SETTINGS" | awk 'NF {print $1}') INVENTORY; do
        if [[ -n "${!var+x}" ]]; then
            ignored+=("$var")
            unset "$var"
        fi
    done

    # 2. The settings file (--config-file, else deploy-config.yaml next to this script) and --set.
    CONFIG_NOTE="none (defaults; copy sample-deploy-config.yaml to deploy-config.yaml to configure)"
    if [[ -z "$CONFIG_FILE" && -f "$HERE/deploy-config.yaml" ]]; then
        CONFIG_FILE="$HERE/deploy-config.yaml"
    fi
    if [[ -n "$CONFIG_FILE" ]]; then
        [[ -f "$CONFIG_FILE" && -r "$CONFIG_FILE" ]] || die "Config file not found or not readable: $CONFIG_FILE"
        CONFIG_NOTE="$CONFIG_FILE"
    fi
    if [[ -n "$CONFIG_FILE" || ${#SET_ARGS[@]} -gt 0 ]]; then
        command -v python3 >/dev/null 2>&1 \
            || die "python3 is required to read the settings (standard library only; no PyYAML needed)."
        [[ -f "$CONFIG_READER" ]] || die "The config reader is missing: $CONFIG_READER (run from a full checkout)"
        env_profile="${AWS_PROFILE-}" env_region="${AWS_REGION-}"
        local -a config_args=()   # the settings file is optional: only --set overrides may be given
        if [[ -n "$CONFIG_FILE" ]]; then config_args=("$CONFIG_FILE"); fi
        output="$(PYTHONDONTWRITEBYTECODE=1 python3 "$CONFIG_READER" --schema observer \
            ${config_args[@]+"${config_args[@]}"} ${SET_ARGS[@]+"${SET_ARGS[@]}"})" || true
        if grep -q '^ERROR=' <<< "$output"; then
            local ERROR=""
            eval "$(grep '^ERROR=' <<< "$output")"
            die "Invalid settings: $ERROR"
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
        if [[ ${#SET_ARGS[@]} -gt 0 ]]; then CONFIG_NOTE="$CONFIG_NOTE, with $(( ${#SET_ARGS[@]} / 2 )) --set override(s)"; fi
    fi

    # 3. Command-line flags take priority.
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
        echo_warn "Ignored environment variables (settings now come from the settings file):"
        for var in "${ignored[@]}"; do
            key="$(config_key_of "$var")"
            if [[ "$var" == "INVENTORY" ]]; then
                echo_warn "  INVENTORY  ->  no longer needed: the inventory tables are always deployed"
            elif [[ "$key" == "parameters" ]]; then
                echo_warn "  EXTRA_PARAMS  ->  list them under parameters: in deploy-config.yaml (or --set parameters.<Name>=<value>)"
            else
                echo_warn "  $var  ->  set ${key%%.*}: ${key#*.}: in deploy-config.yaml (or --set $key=...)"
            fi
        done
    fi
}

# Check the local tools, region and AWS credentials
check_prerequisites() {
    command -v aws >/dev/null 2>&1 || die "aws CLI v2 not found"
    [[ "$(aws --version 2>&1)" == aws-cli/2.* ]] || die "AWS CLI v2 is required"
    command -v zip >/dev/null 2>&1 || die "'zip' not found"
    # 3.10 because the pinned boto3 needs it, and an older pip checks that against this interpreter, not --python-version.
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1 && python3 -m pip --version >/dev/null 2>&1 \
        || die "python3 3.10 or newer with pip is required (it bundles the AWS SDK of aida-addon/lambda-requirements.txt into the Lambda packages)"

    REGION="${AWS_REGION:-${AWS_DEFAULT_REGION:-$(aws configure get region 2>/dev/null || true)}}"
    [[ -n "$REGION" ]] || die "Set aws.region in deploy-config.yaml (or AWS_REGION) to the region where ARIA-gv is deployed"
    export AWS_REGION="$REGION" AWS_DEFAULT_REGION="$REGION"

    ACCOUNT="$(aws sts get-caller-identity --query Account --output text 2>"$ERR")" \
        || die "No valid AWS credentials: $(cat "$ERR")"
}

# Resolve every setting from the settings file, applying defaults
resolve_settings() {
    STACK_NAME="${STACK_NAME:-aria-agentcore}"
    SCHEDULE="${SCHEDULE-rate(6 hours)}"
    TRIGGER_EXPORT="${TRIGGER_EXPORT:-true}"
    DETECTOR="${DETECTOR:-false}"
    SOURCE_BUCKET="${SOURCE_BUCKET:-aria-agentcore-addon-src-$ACCOUNT-$REGION}"
    SOURCE_KEY="agentcore-identity-collector.zip"
    DETECTOR_KEY="agentcore-escalation-detector.zip"
    ARIA_STATE_MACHINE="${ARIA_STATE_MACHINE:-AriaExportGraphStateMachine}"
    POLICY_SRC="${POLICY_FILE:-$HERE/agentcore-identity-detector/policy.json}"
    # Only the detector and these principals may write to the detector's state bucket. The default is this caller,
    # so it can upload detector/policy.json below. It isn't reused from the stack; each deploy uses its own caller.
    if [[ "$DETECTOR" == "true" && -z "${STATE_WRITER_ARNS+x}" ]]; then
        STATE_WRITER_ARNS="$(caller_principal_arn)"
    fi
    STATE_WRITER_ARNS="$(printf '%s' "${STATE_WRITER_ARNS-}" | tr -d '[:space:]')"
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
                || die "Could not read role $role (iam:GetRole) to allow it to write the detector state bucket: $(cat "$ERR"). Set detector.stateWriterArns to its role ARN (with the role's path), or to \"\", and retry."
            ;;
        *)
            printf '%s' "$arn"
            ;;
    esac
}

# Validate the parameters
validate_parameters() {
    local v
    for v in TRIGGER_EXPORT DETECTOR; do
        case "${!v}" in
            true|false) ;;
            *) die "Invalid value for $v: ${!v} (must be 'true' or 'false')" ;;
        esac
    done

    if [[ -n "$SCHEDULE" && ! "$SCHEDULE" =~ ^(rate\(|cron\() ]]; then
        echo_error "Invalid schedule expression: $SCHEDULE"
        die "Must start with 'rate(' or 'cron(', or be empty to run by hand"
    fi

    [[ -f "$POLICY_SRC" ]] || die "Policy file not found: $POLICY_SRC (detector.policyFile)"

    # parameters: must be names the parent template defines, and not ones the script sets from a named setting.
    local kv name known reserved
    known=" $(awk '/^Parameters:/{p=1;next} p && /^[A-Za-z]/{exit} p && /^  [A-Za-z0-9]+:/{n=$1; sub(":","",n); print n}' \
        "$HERE/aida-stack.yaml" | tr '\n' ' ') "
    while IFS= read -r kv; do
        [[ -n "$kv" ]] || continue
        name="${kv%%=*}"
        reserved="$(printf '%s\n' "$RESERVED_PARAMS" | awk -v n="$name" '$1 == n {$1=""; sub(/^ /,""); print}')"
        [[ -z "$reserved" ]] || die "parameters.$name is set by the script; use $reserved instead"
        [[ "$known" == *" $name "* ]] || die "parameters.$name is not a parameter of aida-addon/aida-stack.yaml (known:$known)"
    done <<< "${EXTRA_PARAMS-}"

    echo_info "Parameters validated successfully"
}

# Show the deployment configuration
show_configuration() {
    echo_info "Config File: $CONFIG_NOTE"
    echo_info "Account: $ACCOUNT"
    echo_info "Region: $REGION${AWS_PROFILE:+ (profile $AWS_PROFILE)}"
    echo_info "Stack Name: $STACK_NAME"
    echo_info "Source Bucket: $SOURCE_BUCKET"
    echo_info "ARIA Export State Machine: $ARIA_STATE_MACHINE"
    echo_info "Detector Policy File: $POLICY_SRC"
    echo ""
    echo_info "Collector Configuration:"
    echo_info "  Schedule Expression: ${SCHEDULE:-(none, run by hand)}"
    echo_info "  Trigger Graph Export: $TRIGGER_EXPORT"
    echo_info "  Invoke Collector After Deploy: $INVOKE"
    echo_info "  Name Prefix: ${NAME_PREFIX:-(any)}"
    echo_info "  Tag Filter: ${TAG_KEY:-(none)}${TAG_KEY:+=${TAG_VALUE-}}"
    echo_info "  Account Scope: ${ACCOUNT_SCOPE:-organization}"
    if [[ "${ACCOUNT_SCOPE:-organization}" == "organization" ]]; then
        echo_info "  Member Role Name: ${MEMBER_ROLE_NAME:-AriaAgentGraphReadOnly}"
        echo_info "  ARIA Accounts Table: ${ACCOUNTS_TABLE:-AriaIdCAccounts}"
    fi
    if [[ -n "${EXTRA_PARAMS-}" ]]; then
        echo_info "  Other Template Parameters: $(printf '%s' "$EXTRA_PARAMS" | tr '\n' ' ')"
    fi
    if [[ -z "$SCHEDULE" && "$INVOKE" == "false" ]]; then
        echo_warn "No schedule and no --invoke. You will need to invoke the collector by hand."
    fi
    echo ""
    echo_info "Detector Configuration:"
    echo_info "  Deploy Detector: $DETECTOR"
    if [[ "$DETECTOR" == "true" ]]; then
        echo_info "  Alert Email: ${ALERT_EMAIL:-(none)}"
        echo_info "  Slack topic: ${CHAT_TOPIC_ARN:-(none)}"
        echo_info "  State bucket writers besides the detector: ${STATE_WRITER_ARNS:-(none)}"
    fi
    echo ""
}

# Check that ARIA-gv is deployed in this account and region
check_aria() {
    echo_info "Checking for ARIA-gv in $REGION..."
    aws ssm get-parameter --name aria-export-bucket >/dev/null 2>"$ERR" \
        || die "ARIA-gv not found: SSM parameter 'aria-export-bucket' is missing in $REGION ($(head -c 200 "$ERR")). Deploy ARIA-gv in this account and region first."
    echo_info "ARIA-gv export bucket parameter found"

    if [[ "$TRIGGER_EXPORT" == "true" ]]; then
        aws stepfunctions describe-state-machine --state-machine-arn \
            "arn:aws:states:$REGION:$ACCOUNT:stateMachine:$ARIA_STATE_MACHINE" >/dev/null 2>"$ERR" \
            || die "ARIA's $ARIA_STATE_MACHINE not found (deploy ARIA with DeployNeptune=true, or set aria.triggerExport: false)"
        echo_info "ARIA state machine $ARIA_STATE_MACHINE found"
    fi
}

# Make sure the earlier stand-alone stacks aren't there
check_legacy_stacks() {
    local old_stacks="aria-agentcore-identity-addon"
    [[ "$DETECTOR" == "true" ]] && old_stacks="$old_stacks aria-agentcore-escalation-detector"

    local old
    for old in $old_stacks; do
        if aws cloudformation describe-stacks --stack-name "$old" >/dev/null 2>"$ERR"; then
            echo_error "The earlier stand-alone stack '$old' exists and uses the same fixed resource names. Retire it first:"
            echo "    aws cloudformation delete-stack --stack-name $old" >&2
            echo "    aws cloudformation wait stack-delete-complete --stack-name $old" >&2
            echo "  (its graph data in ARIA's bucket is untouched; the first run of this stack rewrites it). Then re-run this script." >&2
            exit 1
        fi
        # Only "does not exist" counts as absent. An expired session or a denied call must not pass the check.
        grep -q 'does not exist' "$ERR" || die "Could not check for the earlier stack '$old': $(head -c 300 "$ERR")"
    done
    echo_info "No conflicting stand-alone stacks found"
}

# ---- existing parent stack: upgrade or reapply, or recover from a state CloudFormation can't update ----
# Read the current stack status ("" if the stack doesn't exist)
get_stack_status() {
    local status
    status="$(aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
        --query 'Stacks[0].StackStatus' --output text 2>/dev/null || true)"
    [[ "$status" == "None" ]] && status=""
    printf '%s' "$status"
}

# Wait until the stack is no longer in an *_IN_PROGRESS state.
# REVIEW_IN_PROGRESS is stable (an unexecuted change set) and `aws cloudformation deploy` handles it.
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

# Check the existing stack and decide how to apply the template:
#   create    - no stack (or only an unexecuted change set)
#   update    - healthy stack: upgrade/reapply it in place
#   continue  - UPDATE_ROLLBACK_FAILED: finish the rollback, then update
#   recreate  - ROLLBACK_COMPLETE: the first create failed and the stack holds no resources, so it
#               cannot be updated; delete the empty stack, then create it again
#   wait      - an operation is still running (dry run only; real runs wait first)
check_stack_state() {
    STACK_STATUS="$(get_stack_status)"
    [[ -n "$DRY_RUN" ]] || wait_for_stable_stack
    case "$STACK_STATUS" in
        ""|REVIEW_IN_PROGRESS) STACK_ACTION="create" ;;
        CREATE_COMPLETE|UPDATE_COMPLETE|UPDATE_ROLLBACK_COMPLETE|IMPORT_COMPLETE|IMPORT_ROLLBACK_COMPLETE) STACK_ACTION="update" ;;
        UPDATE_ROLLBACK_FAILED) STACK_ACTION="continue" ;;
        ROLLBACK_COMPLETE) STACK_ACTION="recreate" ;;
        *_IN_PROGRESS) STACK_ACTION="wait" ;;
        ROLLBACK_FAILED|IMPORT_ROLLBACK_FAILED)
            die "Stack $STACK_NAME is in state $STACK_STATUS: its first create failed and the rollback could not clean up. Fix the resource named in the stack events, delete the stack (aws cloudformation delete-stack --stack-name $STACK_NAME) and re-run." ;;
        DELETE_FAILED)
            die "Stack $STACK_NAME is in state DELETE_FAILED. Finish the delete first (aws cloudformation delete-stack --stack-name $STACK_NAME, optionally with --retain-resources for the resources that block it) and re-run." ;;
        *)
            die "Stack $STACK_NAME is in unexpected state $STACK_STATUS. Check the CloudFormation console and re-run." ;;
    esac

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

# ---- inventory tables left behind by an earlier deployment ----------------------------------
# The inventory tables have fixed names (<prefix>Agents, <prefix>Gateways, ...; see inventory.yaml) and
# DeletionPolicy Retain, so they outlive a deleted stack. A new Inventory stack then fails CloudFormation's
# pre-deployment validation ("Validation failure detected") because the names are taken. This check
# catches that here, read-only, before anything is written.

# Resolve the inventory table prefix: parameters.InventoryTablePrefix, else the deployed stack,
# else the default
inventory_table_prefix() {
    local kv prefix=""
    while IFS= read -r kv; do
        if [[ "$kv" == InventoryTablePrefix=* ]]; then prefix="${kv#InventoryTablePrefix=}"; fi
    done <<< "${EXTRA_PARAMS-}"
    if [[ -z "$prefix" && -n "$STACK_STATUS" ]]; then
        prefix="$(aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
            --query "Stacks[0].Parameters[?ParameterKey=='InventoryTablePrefix'].ParameterValue | [0]" \
            --output text 2>/dev/null || true)"
        [[ "$prefix" == "None" ]] && prefix=""
    fi
    printf '%s' "${prefix:-AriaAgentCore}"
}

# Stop if an inventory table exists that this stack doesn't own
check_inventory_tables() {
    local prefix owned="" nested table suffix orphans=()
    prefix="$(inventory_table_prefix)"

    # Tables owned by this stack's live Inventory nested stack are fine (a normal re-apply).
    if [[ "$STACK_ACTION" == "update" || "$STACK_ACTION" == "continue" ]]; then
        nested="$(aws cloudformation describe-stack-resource --stack-name "$STACK_NAME" --logical-resource-id Inventory \
            --query 'StackResourceDetail.PhysicalResourceId' --output text 2>/dev/null || true)"
        if [[ -n "$nested" && "$nested" != "None" ]]; then
            owned="$(aws cloudformation list-stack-resources --stack-name "$nested" \
                --query "StackResourceSummaries[?ResourceType=='AWS::DynamoDB::Table' && !contains(ResourceStatus, 'DELETE')].PhysicalResourceId" \
                --output text 2>/dev/null | tr '\t\n' '  ' || true)"   # text output is tab-separated
        fi
    fi

    # Every table inventory.yaml defines (TableName: !Sub "${TablePrefix}<suffix>").
    for suffix in $(sed -n 's/.*TableName: !Sub "\${TablePrefix}\([A-Za-z]*\)".*/\1/p' \
            "$HERE/agentcore-identity-addon/inventory.yaml"); do
        table="${prefix}${suffix}"
        if aws dynamodb describe-table --table-name "$table" >/dev/null 2>&1; then
            [[ " $owned " == *" $table "* ]] || orphans+=("$table")
        fi
    done

    if [[ ${#orphans[@]} -eq 0 ]]; then
        echo_info "Inventory tables (${prefix}*): no conflicting tables found"
        return 0
    fi

    # fleet.sh sets RERUN_COMMAND, so the hint repeats the fleet.sh command (which passes NAME_PREFIX, ...).
    local rerun="${RERUN_COMMAND:-$0}"
    echo_error "These DynamoDB tables already exist but do not belong to stack $STACK_NAME: ${orphans[*]}"
    echo_error "They were retained (DeletionPolicy Retain) when an earlier add-on stack was deleted. CloudFormation"
    echo_error "cannot create tables with the same names, so the Inventory nested stack fails validation."
    {
        echo "  Choose one, then re-run this script:"
        echo "    a) Keep the old history and use new table names:"
        if [[ -n "${RERUN_COMMAND:-}" ]]; then
            echo "         EXTRA_PARAMS=\"InventoryTablePrefix=${prefix}V2\" $rerun"
        else
            echo "         set parameters: InventoryTablePrefix: ${prefix}V2 in deploy-config.yaml"
            echo "         (or $rerun --set parameters.InventoryTablePrefix=${prefix}V2)"
        fi
        echo "    b) Delete the old tables (their inventory history is lost; point-in-time recovery backups go with them):"
        local t
        for t in "${orphans[@]}"; do echo "         aws dynamodb delete-table --table-name $t"; done
        echo "       The tables' KMS key (InventoryKey) is retained with them. Read its ARN first, then schedule its deletion:"
        echo "         aws dynamodb describe-table --table-name ${orphans[0]} --query Table.SSEDescription.KMSMasterKeyArn --output text"
        echo "         aws kms schedule-key-deletion --key-id <that ARN> --pending-window-in-days 7   # once the tables are deleted"
    } >&2
    exit 1
}

# Print the failed events of the stack and of its failed nested stacks. The real reason is in the nested
# stack's own events; the parent only says "Embedded stack ... was not successfully created".
show_failure_events() {
    local stack="$1" depth="${2:-0}" nested
    aws cloudformation describe-stack-events --stack-name "$stack" \
        --query "StackEvents[?contains(ResourceStatus, 'FAILED')] | [0:10].[LogicalResourceId,ResourceStatus,ResourceStatusReason]" \
        --output table >&2 || true
    (( depth < 2 )) || return 0
    for nested in $(aws cloudformation describe-stack-events --stack-name "$stack" \
        --query "StackEvents[?ResourceType=='AWS::CloudFormation::Stack' && contains(ResourceStatus, 'FAILED') && PhysicalResourceId != '$stack'].PhysicalResourceId" \
        --output text 2>/dev/null | tr '\t' '\n' | sort -u); do
        [[ -n "$nested" && "$nested" != "None" ]] || continue
        echo_error "Failed events of nested stack $nested:"
        show_failure_events "$nested" $((depth + 1))
    done
}

# Print the dry-run plan
show_dry_run_plan() {
    local nested="collector, inventory"
    [[ "$DETECTOR" == "true" ]] && nested="$nested, detector"

    echo_warn "DRY RUN plan (nothing was written):"
    case "$STACK_ACTION" in
        wait)     echo_info "  - Wait for the running $STACK_STATUS operation on $STACK_NAME to finish" ;;
        continue) echo_info "  - Continue the failed rollback of $STACK_NAME (continue-update-rollback)" ;;
        recreate) echo_info "  - Delete the empty ROLLBACK_COMPLETE stack $STACK_NAME, then create it again" ;;
    esac
    echo_info "  - Ensure bucket s3://$SOURCE_BUCKET (private, public access blocked)"
    echo_info "  - Install the AWS SDK pinned in aida-addon/lambda-requirements.txt (pip, hash-checked) into both packages"
    echo_info "  - Zip aida-addon/agentcore-identity-addon/src/collector.py + aida/ + SDK -> s3://$SOURCE_BUCKET/$SOURCE_KEY"
    echo_info "  - Zip the detector package + SDK -> s3://$SOURCE_BUCKET/$DETECTOR_KEY"
    echo_info "  - Package nested templates ($nested) and deploy parent stack $STACK_NAME"
    echo_info "  - Parameters: ScheduleExpression='$SCHEDULE' TriggerExport=$TRIGGER_EXPORT InventoryTablePrefix=$(inventory_table_prefix)"
    echo_info "    NamePrefix='${NAME_PREFIX-}' TagKey='${TAG_KEY-}' TagValue='${TAG_VALUE-}' DeployDetector=$DETECTOR"
    if [[ "$INVOKE" == "true" ]]; then
        echo_info "  - Force Lambda code refresh and invoke the collector once"
    else
        echo_info "  - Force Lambda code refresh"
    fi
}

# Create the source bucket if it doesn't exist
ensure_bucket() {
    # Not found or not readable, so try to create it. create-bucket reports it if someone else owns the name.
    if aws s3api head-bucket --bucket "$SOURCE_BUCKET" >/dev/null 2>&1; then
        echo_info "S3 bucket $SOURCE_BUCKET exists"
        return 0
    fi

    echo_info "Creating S3 bucket: $SOURCE_BUCKET"
    if [[ "$REGION" == "us-east-1" ]]; then
        run_cmd aws s3api create-bucket --bucket "$SOURCE_BUCKET"
    else
        run_cmd aws s3api create-bucket --bucket "$SOURCE_BUCKET" \
            --create-bucket-configuration "LocationConstraint=$REGION"
    fi

    # Block all public access
    run_cmd aws s3api put-public-access-block --bucket "$SOURCE_BUCKET" --public-access-block-configuration \
        BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

    echo_info "S3 bucket $SOURCE_BUCKET created successfully"
}

# Build and upload the Lambda packages and nested templates
package_artifacts() {
    # Both zips include the SDK version pinned (with hashes) in lambda-requirements.txt. Lambda puts the bundled
    # package ahead of the runtime's own boto3 on sys.path, so what the functions collect doesn't change when AWS
    # updates the runtime. The pinned packages are pure-Python wheels, and --python-version matches the functions'
    # runtime (python3.13), not this machine.
    echo_info "Installing the pinned AWS SDK (aida-addon/lambda-requirements.txt)..."
    local sdk="$TMP/sdk"
    run_cmd python3 -m pip install --disable-pip-version-check --no-compile --require-hashes --no-deps \
        --only-binary=:all: --python-version 3.13 -r "$HERE/lambda-requirements.txt" -t "$sdk"

    echo_info "Packaging collector code..."
    # collector.py (the entry point) and the aida package. Both AidaStateMachine functions run this zip.
    ( cd "$HERE/agentcore-identity-addon/src" && zip -q -r -X "$TMP/collector.zip" collector.py aida \
        -x '*/__pycache__/*' '*.pyc' )
    ( cd "$sdk" && zip -q -r -X "$TMP/collector.zip" . )
    run_cmd aws s3 cp "$TMP/collector.zip" "s3://$SOURCE_BUCKET/$SOURCE_KEY" --only-show-errors
    echo_info "Collector package uploaded to s3://$SOURCE_BUCKET/$SOURCE_KEY"

    # The detector reuses the collector's discovery code, so collector.py and aida/ are packaged next to its own files.
    echo_info "Packaging detector code..."
    local pkg="$TMP/detector-pkg"
    mkdir -p "$pkg"
    cp "$HERE/agentcore-identity-detector/src/handler.py" "$HERE/agentcore-identity-detector/src/engine.py" \
       "$HERE/agentcore-identity-addon/src/collector.py" "$pkg/"
    cp -R "$HERE/agentcore-identity-addon/src/aida" "$pkg/aida"
    cp "$POLICY_SRC" "$pkg/policy.json"
    ( cd "$pkg" && zip -q -X -r "$TMP/detector.zip" handler.py engine.py policy.json collector.py aida \
        -x '*/__pycache__/*' '*.pyc' )
    ( cd "$sdk" && zip -q -r -X "$TMP/detector.zip" . )
    run_cmd aws s3 cp "$TMP/detector.zip" "s3://$SOURCE_BUCKET/$DETECTOR_KEY" --only-show-errors
    echo_info "Detector package uploaded to s3://$SOURCE_BUCKET/$DETECTOR_KEY"

    echo_info "Packaging CloudFormation templates..."
    run_cmd aws cloudformation package --template-file "$HERE/aida-stack.yaml" --s3-bucket "$SOURCE_BUCKET" \
        --s3-prefix templates --output-template-file "$TMP/packaged.yaml"
    echo_info "Templates packaged successfully"
}

# Deploy the CloudFormation stack
deploy_stack() {
    echo_info "Deploying CloudFormation stack: $STACK_NAME"

    if [[ "$STACK_ACTION" == "update" ]]; then
        echo_info "Stack exists, upgrading/reapplying..."
    else
        echo_info "Stack does not exist, creating..."
    fi

    # parameters: from the settings file, one Name=value per line (values can contain spaces).
    local kv
    local -a extra_params=()
    while IFS= read -r kv; do
        if [[ -n "$kv" ]]; then extra_params+=("$kv"); fi
    done <<< "${EXTRA_PARAMS-}"

    echo_info "Stack deployment initiated. Waiting for completion..."
    if ! run_cmd aws cloudformation deploy --stack-name "$STACK_NAME" --template-file "$TMP/packaged.yaml" \
        --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset --parameter-overrides \
            SourceBucket="$SOURCE_BUCKET" CollectorSourceKey="$SOURCE_KEY" \
            ScheduleExpression="$SCHEDULE" TriggerExport="$TRIGGER_EXPORT" \
            NamePrefix="${NAME_PREFIX-}" TagKey="${TAG_KEY-}" TagValue="${TAG_VALUE-}" \
            DeployDetector="$DETECTOR" DetectorSourceKey="$DETECTOR_KEY" AlertEmail="${ALERT_EMAIL-}" \
            ChatTopicArn="${CHAT_TOPIC_ARN-}" StateWriterArns="${STATE_WRITER_ARNS-}" \
            AriaExportStateMachineName="$ARIA_STATE_MACHINE" \
            ${extra_params[@]+"${extra_params[@]}"} \
            AccountScope="${ACCOUNT_SCOPE:-organization}" MemberRoleName="${MEMBER_ROLE_NAME:-AriaAgentGraphReadOnly}" \
            AriaAccountsTable="${ACCOUNTS_TABLE:-AriaIdCAccounts}"; then
        echo_error "Stack deployment failed: $STACK_NAME"
        echo_error "Recent failure events (re-run with --debug for the full CLI output):"
        show_failure_events "$STACK_NAME"
        exit 1
    fi

    echo_info "Stack deployment completed successfully"
}

# Read one output value from the stack
stack_output() {
    aws cloudformation describe-stacks --stack-name "$STACK_NAME" \
        --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue | [0]" --output text
}

# Push new code to a Lambda function.
# CloudFormation doesn't refresh Lambda code when the S3 key is unchanged.
refresh_function_code() {
    local function_name=$1 key=$2 label=$3
    echo_info "Refreshing $label code: $function_name"
    run_cmd aws lambda update-function-code --function-name "$function_name" \
        --s3-bucket "$SOURCE_BUCKET" --s3-key "$key"
    run_cmd aws lambda wait function-updated --function-name "$function_name"
    echo_info "$label code refreshed"
}

# Refresh the Lambda code and upload the detector limits
refresh_lambda_code() {
    # The two AidaStateMachine functions (inventory steps, export steps) run the same collector zip.
    refresh_function_code "$(stack_output CollectorFunctionName)" "$SOURCE_KEY" "Collector inventory"
    refresh_function_code "$(stack_output CollectorExportFunctionName)" "$SOURCE_KEY" "Collector export"
    SM_ARN="$(stack_output CollectorStateMachineArn)"

    if [[ "$DETECTOR" == "true" ]]; then
        local det
        det="$(stack_output DetectorFunctionName)"
        refresh_function_code "$det" "$DETECTOR_KEY" "Detector"

        # The limits are also kept in the state bucket, so they can be changed later with one `aws s3 cp` and no redeploy.
        if [[ -n "${POLICY_FILE:-}" ]]; then
            local state_bucket
            state_bucket="$(stack_output StateBucketName)"
            run_cmd aws s3 cp "$POLICY_FILE" "s3://$state_bucket/detector/policy.json" --only-show-errors
            echo_info "Detector limits uploaded to s3://$state_bucket/detector/policy.json (read on every run)"
        fi
    fi
}

# Invoke the collector once
invoke_collector() {
    echo_info "Running the collector (AidaStateMachine) once; a graph reload follows when aria.triggerExport is true..."
    local exec_arn status waited=0 timeout=3600 interval=10
    exec_arn="$(aws stepfunctions start-execution --state-machine-arn "$SM_ARN" --input '{}' \
            --query executionArn --output text 2>"$ERR")" \
        || die "Could not start AidaStateMachine: $(cat "$ERR")"
    echo_info "Execution: $exec_arn"
    while :; do
        status="$(aws stepfunctions describe-execution --execution-arn "$exec_arn" \
                --query status --output text 2>"$ERR")" \
            || die "Could not read the execution status: $(cat "$ERR")"
        [[ "$status" == "RUNNING" ]] || break
        (( waited < timeout )) || die "AidaStateMachine is still RUNNING after $((timeout / 60)) minutes: $exec_arn"
        sleep "$interval"
        waited=$((waited + interval))
    done

    aws stepfunctions describe-execution --execution-arn "$exec_arn" --query output --output text \
        > "$TMP/out.json" 2>/dev/null || true
    echo_info "Collector output:"
    cat "$TMP/out.json"; echo
    if [[ "$status" == "SUCCEEDED" ]]; then
        echo_info "Collector run completed successfully"
    else
        aws stepfunctions describe-execution --execution-arn "$exec_arn" --query '[error,cause]' --output text >&2 || true
        die "Collector execution ended $status (see the execution in the Step Functions console)"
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

    echo_info "Starting deployment of the AgentCore identity add-on (parent + nested stacks)"
    if [[ "$DEBUG" == "true" ]]; then
        if [[ -n "$DEBUG_LOG_FILE" ]]; then
            echo_info "Debug output enabled (also appending to $DEBUG_LOG_FILE)"
            echo "=== AgentCore add-on deployment debug log - $(date) ===" >> "$DEBUG_LOG_FILE"
        else
            echo_info "Debug output enabled"
        fi
    fi
    if [[ -n "$DRY_RUN" ]]; then
        echo_warn "DRY RUN: no AWS writes will be made"
    fi

    check_prerequisites
    resolve_settings
    show_configuration

    # Validate parameters
    validate_parameters

    # ARIA must be deployed, and the earlier stand-alone stacks must not be
    check_aria
    check_legacy_stacks

    # Existing parent stack (upgrade/reapply or recovery) and retained inventory tables (read-only checks)
    check_stack_state
    check_inventory_tables

    if [[ -n "$DRY_RUN" ]]; then
        show_dry_run_plan
        exit 0
    fi

    # Create the source bucket if it doesn't exist
    ensure_bucket

    # Build and upload the Lambda packages and nested templates
    package_artifacts

    # Recover a stack that can't be updated in its current state
    prepare_stack

    # Deploy the stack
    deploy_stack

    # Refresh Lambda code (and detector limits)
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
