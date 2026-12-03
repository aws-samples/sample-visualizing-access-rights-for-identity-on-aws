#!/usr/bin/env python3
"""Read a deploy script's settings file and print the settings as shell assignments (VAR='value', one per line).

Usage: python3 deploy_config.py [--schema addon|observer] [<settings.yaml>] [--set section.key=value ...]
       python3 deploy_config.py [--schema addon|observer] --keys   # config key -> shell variable, one per line

Schemas: addon    = aida-addon/agentcore-identity-addon/deploy.sh (config.yaml; the default)
         observer = aida-addon/deploy.sh (deploy-config.yaml)
--set overrides a setting from the file, or sets it when there's no file. The value is parsed as YAML, so
`--set collector.accountScope=account` and `--set deployment.dryRun=true` both work. An empty value (`key=`)
sets the setting to "".

Only keys that are in the file are printed. A key you leave out, or set to null (`key:` with no value), keeps
the deployed stack's value or the default. On error, a single line ERROR='<message>' is printed and the exit
status is 1.

The file is plain YAML, but it's read without PyYAML (standard library only), so only the subset a settings
file needs is supported: mappings nested by indentation (spaces), scalars (quoted or plain strings, integers,
true/false, null), comments, block lists (`- item`) and flow lists (`[a, b]`). Anchors, multi-line strings
and lists of mappings aren't supported and are reported as errors. Every key is checked against the schema
below, so a misspelled key causes an error rather than being silently ignored.
"""

import json
import re
import shlex
import sys

# section -> key -> (shell variable, type, extra). Types: bool, str, int, list (-> comma-joined),
# pairs (mapping or list of "a=b" -> "a=b,c=d"), enum (extra = allowed values), range (extra = (min, max)).
# A section defined as a single (variable, 'params', None) is a free-form mapping of CloudFormation template
# parameters, printed as "Name=value" lines. The deploy script checks the names against the template.
ADDON_SCHEMA = {
    'deployment': {
        'dryRun': ('DRY_RUN', 'bool', None),
        'invoke': ('INVOKE', 'bool', None),
        'debug': ('DEBUG', 'bool', None),
        'debugLogFile': ('DEBUG_LOG_FILE', 'str', None),
    },
    'aws': {
        'profile': ('AWS_PROFILE', 'str', None),
        'region': ('AWS_REGION', 'str', None),
    },
    'stacks': {
        'addon': ('STACK_NAME', 'str', None),
        'inventory': ('INVENTORY_STACK_NAME', 'str', None),
        'sourceBucket': ('SOURCE_BUCKET', 'str', None),
    },
    'aria': {
        'exportBucket': ('EXPORT_BUCKET', 'str', None),
        'exportStateMachineArn': ('EXPORT_SM_ARN', 'str', None),
        'triggerExport': ('TRIGGER_EXPORT', 'bool', None),
    },
    'collector': {
        'namePrefix': ('NAME_PREFIX', 'str', None),
        'tagKey': ('TAG_KEY', 'str', None),
        'tagValue': ('TAG_VALUE', 'str', None),
        'schedule': ('SCHEDULE', 'str', None),
        'accountScope': ('ACCOUNT_SCOPE', 'enum', ('organization', 'account')),
        'memberRoleName': ('MEMBER_ROLE_NAME', 'str', None),
        'accountsTable': ('ACCOUNTS_TABLE', 'str', None),
        'accountConcurrency': ('ACCOUNT_CONCURRENCY', 'enum', (5, 10, 20, 40)),
        'displayStripPrefix': ('DISPLAY_STRIP_PREFIX', 'str', None),
        'displayAccountSuffix': ('DISPLAY_ACCOUNT_SUFFIX', 'enum', ('non-home', 'aliased', 'never')),
        'registryIntegration': ('REGISTRY_INTEGRATION', 'bool', None),
        'bucketInventory': ('BUCKET_INVENTORY', 'bool', None),
        'bucketScope': ('BUCKET_SCOPE', 'enum', ('classified', 'all')),
        'datasetBuckets': ('DATASET_BUCKETS', 'pairs', None),
        'logRetentionDays': ('LOG_RETENTION_DAYS', 'enum',
                             (1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365)),
        'functionTimeoutSeconds': ('FUNCTION_TIMEOUT_SECONDS', 'range', (30, 900)),
        'functionMemoryMb': ('FUNCTION_MEMORY_MB', 'range', (128, 3008)),
    },
    'inventory': {
        'tablePrefix': ('TABLE_PREFIX', 'str', None),
        'importRetainedTables': ('IMPORT_TABLES', 'bool', None),
    },
}

# aida-addon/deploy.sh: the parent stack (aida-addon/aida-stack.yaml) with the collector, inventory and detector nested.
OBSERVER_SCHEMA = {
    'deployment': ADDON_SCHEMA['deployment'],
    'aws': ADDON_SCHEMA['aws'],
    'stack': {
        'name': ('STACK_NAME', 'str', None),
        'sourceBucket': ('SOURCE_BUCKET', 'str', None),
    },
    'aria': {
        'exportStateMachineName': ('ARIA_STATE_MACHINE', 'str', None),
        'triggerExport': ('TRIGGER_EXPORT', 'bool', None),
    },
    'collector': {
        'schedule': ('SCHEDULE', 'str', None),
        'namePrefix': ('NAME_PREFIX', 'str', None),
        'tagKey': ('TAG_KEY', 'str', None),
        'tagValue': ('TAG_VALUE', 'str', None),
        'accountScope': ('ACCOUNT_SCOPE', 'enum', ('organization', 'account')),
        'memberRoleName': ('MEMBER_ROLE_NAME', 'str', None),
        'accountsTable': ('ACCOUNTS_TABLE', 'str', None),
    },
    'detector': {
        'deploy': ('DETECTOR', 'bool', None),
        'alertEmail': ('ALERT_EMAIL', 'str', None),
        'chatTopicArn': ('CHAT_TOPIC_ARN', 'str', None),
        'policyFile': ('POLICY_FILE', 'str', None),
        'stateWriterArns': ('STATE_WRITER_ARNS', 'list', None),
    },
    'parameters': ('EXTRA_PARAMS', 'params', None),
}

SCHEMAS = {'addon': ADDON_SCHEMA, 'observer': OBSERVER_SCHEMA}

# Settings from earlier versions and what replaced them, so the error can name the replacement instead of
# just saying "unknown setting".
REMOVED = {
    'collector.extraAccountRoles': "collector.accountScope organization (the default) reads every ACTIVE account "
                                   "of ARIA-gv's account table through the role collector.memberRoleName",
    'collector.accountAliases': "agents of other accounts are labelled with their account's name in ARIA-gv's "
                                "account table",
}
SCHEMA = ADDON_SCHEMA   # the default, for older callers


class ConfigError(Exception):
    pass


# ---- a small YAML subset reader ----------------------------------------------------------

_BOOLS = {'true': True, 'yes': True, 'on': True, 'false': False, 'no': False, 'off': False}
_INT = re.compile(r'^[-+]?(0|[1-9][0-9]*)$')


def _strip_comment(line):
    """Strip a trailing comment from the line: a # outside quotes, at the start of the line or after whitespace."""
    quote = None
    for i, ch in enumerate(line):
        if quote:
            if ch == '\\' and quote == '"':
                continue
            if ch == quote:
                quote = None
        elif ch in '"\'':
            if i == 0 or line[i - 1] in ' \t[,:{':
                quote = ch
        elif ch == '#' and (i == 0 or line[i - 1] in ' \t'):
            return line[:i]
    return line


def _split_flow(text, lineno):
    """Split a flow list body (a, "b, c", d) into items, on commas outside quotes."""
    items, cur, quote = [], '', None
    for ch in text:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
        elif ch in '"\'':
            quote = ch
            cur += ch
        elif ch == ',':
            items.append(cur.strip())
            cur = ''
        elif ch in '[]{}':
            raise ConfigError(f"line {lineno}: nested flow collections are not supported")
        else:
            cur += ch
    if quote:
        raise ConfigError(f"line {lineno}: unterminated quote")
    if cur.strip():
        items.append(cur.strip())
    elif items:
        raise ConfigError(f"line {lineno}: empty item in a flow list")
    return items


def _scalar(text, lineno):
    text = text.strip()
    if text.startswith('"'):
        if len(text) < 2 or not text.endswith('"'):
            raise ConfigError(f"line {lineno}: unterminated double-quoted string")
        try:
            return json.loads(text)
        except ValueError as e:
            raise ConfigError(f"line {lineno}: invalid double-quoted string ({e})")
    if text.startswith("'"):
        if len(text) < 2 or not text.endswith("'"):
            raise ConfigError(f"line {lineno}: unterminated single-quoted string")
        return text[1:-1].replace("''", "'")
    if text.startswith('['):
        if not text.endswith(']'):
            raise ConfigError(f"line {lineno}: a flow list must end on the same line")
        return [_scalar(item, lineno) for item in _split_flow(text[1:-1], lineno)]
    if text.startswith('{'):
        if not text.endswith('}'):
            raise ConfigError(f"line {lineno}: a flow mapping must end on the same line")
        out = {}
        for item in _split_flow(text[1:-1], lineno):
            key, sep, value = item.partition(':')
            if not sep:
                raise ConfigError(f"line {lineno}: flow mapping item without ':': {item}")
            out[str(_scalar(key, lineno))] = _scalar(value, lineno)
        return out
    if text[:1] in ('&', '*', '!', '|', '>', '%', '@', '`'):
        raise ConfigError(f"line {lineno}: YAML feature not supported here: {text[:20]}")
    if text in ('', '~') or text.lower() == 'null':
        return None
    if text.lower() in _BOOLS:
        return _BOOLS[text.lower()]
    if _INT.match(text):
        return int(text)
    return text


def _key_value(content, lineno):
    """Split a `key: value` line into (key, rest). The key may be quoted."""
    if content[:1] in '"\'':
        q = content[0]
        end = content.find(q, 1)
        if end < 0 or content[end + 1:end + 2] != ':':
            raise ConfigError(f"line {lineno}: expected a quoted key followed by ':'")
        return content[1:end], content[end + 2:]
    m = re.match(r'^([^:\s][^:]*?)\s*:(\s+|$)(.*)$', content)
    if not m:
        raise ConfigError(f"line {lineno}: expected 'key: value', got: {content[:60]}")
    return m.group(1), m.group(3)


def _block(lines, i, indent):
    """Parse the mapping or list that starts at lines[i] (indentation `indent`). Returns (value, next index)."""
    if lines[i][2].startswith('- ') or lines[i][2] == '-':
        items = []
        while i < len(lines) and lines[i][1] == indent and (lines[i][2].startswith('- ') or lines[i][2] == '-'):
            lineno, _, content = lines[i]
            item = content[1:].strip()
            if not item:
                raise ConfigError(f"line {lineno}: empty list item (nested lists are not supported)")
            if re.match(r'^[^"\'\[{][^:]*:(\s|$)', item):
                raise ConfigError(f"line {lineno}: lists of mappings are not supported; use a mapping")
            items.append(_scalar(item, lineno))
            i += 1
        return items, i
    out = {}
    while i < len(lines) and lines[i][1] == indent:
        lineno, _, content = lines[i]
        if content.startswith('- '):
            raise ConfigError(f"line {lineno}: a list item where a 'key: value' was expected")
        key, rest = _key_value(content, lineno)
        if key in out:
            raise ConfigError(f"line {lineno}: duplicate key '{key}'")
        i += 1
        if rest.strip():
            out[key] = _scalar(rest, lineno)
        elif i < len(lines) and lines[i][1] > indent:
            out[key], i = _block(lines, i, lines[i][1])
        elif i < len(lines) and lines[i][1] == indent and (lines[i][2].startswith('- ') or lines[i][2] == '-'):
            out[key], i = _block(lines, i, indent)   # "key:" then "- item" at the same indentation
        else:
            out[key] = None
    if i < len(lines) and lines[i][1] > indent:
        raise ConfigError(f"line {lines[i][0]}: unexpected indentation")
    return out, i


def parse_yaml(text):
    lines = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if '\t' in raw[:len(raw) - len(raw.lstrip())]:
            raise ConfigError(f"line {lineno}: tabs are not allowed for indentation; use spaces")
        line = _strip_comment(raw).rstrip()
        if not line.strip() or line.strip() in ('---', '...'):
            continue
        lines.append((lineno, len(line) - len(line.lstrip(' ')), line.strip()))
    if not lines:
        return {}
    value, i = _block(lines, 0, lines[0][1])
    if i != len(lines):
        raise ConfigError(f"line {lines[i][0]}: unexpected indentation")
    if not isinstance(value, dict):
        raise ConfigError("the file must be a mapping of sections (deployment:, aws:, collector:, ...)")
    return value


# ---- schema ----------------------------------------------------------------------------------

def _shell_value(path, kind, extra, value):
    if kind == 'bool':
        if not isinstance(value, bool):
            raise ConfigError(f"{path} must be true or false, got {value!r}")
        return 'true' if value else 'false'
    if kind == 'str':
        if isinstance(value, (list, dict)):
            raise ConfigError(f"{path} must be a single value, got a {type(value).__name__}")
        return ('true' if value else 'false') if isinstance(value, bool) else str(value)
    if kind == 'enum':
        if value not in extra or isinstance(value, bool):
            raise ConfigError(f"{path} must be one of {', '.join(map(str, extra))}, got {value!r}")
        return str(value)
    if kind == 'range':
        if not isinstance(value, int) or isinstance(value, bool) or not extra[0] <= value <= extra[1]:
            raise ConfigError(f"{path} must be a whole number from {extra[0]} to {extra[1]}, got {value!r}")
        return str(value)
    if kind in ('list', 'pairs') and value in ('', [], {}):
        return ''   # an empty value clears the setting
    if kind == 'list':
        items = value if isinstance(value, list) else [v for v in str(value).split(',')]
        items = [str(v).strip() for v in items]
        if any(not v or isinstance(v, (list, dict)) for v in items):
            raise ConfigError(f"{path} must be a list of non-empty values")
        if any(' ' in v or ',' in v for v in items):
            raise ConfigError(f"{path}: items cannot contain spaces or commas")
        return ','.join(items)
    if kind == 'pairs':
        if isinstance(value, dict):
            pairs = [(str(k).strip(), '' if v is None else str(v).strip()) for k, v in value.items()]
        else:
            raw = value if isinstance(value, list) else str(value).split(',')
            pairs = []
            for p in (str(x).strip() for x in raw):
                k, sep, v = p.partition('=')
                if not sep:
                    raise ConfigError(f"{path}: '{p}' is not key=value")
                pairs.append((k.strip(), v.strip()))
        if any(not k or not v or any(c in k + v for c in ' ,=') for k, v in pairs):
            raise ConfigError(f"{path}: keys and values must be non-empty, without spaces, commas or '='")
        return ','.join(f"{k}={v}" for k, v in pairs)
    raise AssertionError(kind)


def _params_value(section, body):
    """Format a template-parameter mapping as "Name=value" lines, one per parameter, so values can contain spaces."""
    parts = []
    for name, value in body.items():
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9]*', str(name)):
            raise ConfigError(f"{section}: '{name}' is not a CloudFormation parameter name")
        if value is None:
            continue
        if isinstance(value, (list, dict)):
            raise ConfigError(f"{section}.{name} must be a single value")
        text = ('true' if value else 'false') if isinstance(value, bool) else str(value)
        if '\n' in text or '\r' in text:
            raise ConfigError(f"{section}.{name}: values cannot span lines")
        parts.append(f"{name}={text}")
    return '\n'.join(parts)


def settings(config, schema=None):
    """Return [(shell variable, value)] for the keys in config, checked against the schema."""
    schema = schema or SCHEMA
    out = []
    for section, body in config.items():
        if section not in schema:
            raise ConfigError(f"unknown section '{section}' (expected: {', '.join(schema)})")
        if body is None:
            continue
        if not isinstance(body, dict):
            raise ConfigError(f"section '{section}' must be a mapping of settings")
        if isinstance(schema[section], tuple):   # a free-form parameter mapping
            var, _, _ = schema[section]
            out.append((var, _params_value(section, body)))
            continue
        for key, value in body.items():
            if f"{section}.{key}" in REMOVED and key not in schema[section]:
                raise ConfigError(f"'{section}.{key}' was removed: {REMOVED[f'{section}.{key}']}; delete it")
            if key not in schema[section]:
                close = [k for k in schema[section] if k.lower() == key.lower()]
                hint = f" (did you mean '{close[0]}'?)" if close else f" (known: {', '.join(schema[section])})"
                raise ConfigError(f"unknown setting '{section}.{key}'{hint}")
            if value is None:
                continue   # `key:` with no value means not set
            var, kind, extra = schema[section][key]
            out.append((var, _shell_value(f"{section}.{key}", kind, extra, value)))
    for var, value in out:
        if var == 'MEMBER_ROLE_NAME' and value and not re.fullmatch(r'[\w+=,.@-]{1,64}', value):
            raise ConfigError(f"collector.memberRoleName: '{value}' is not an IAM role name (a name, no path)")
        if var == 'ACCOUNTS_TABLE' and value and not re.fullmatch(r'[A-Za-z0-9_.-]{3,255}', value):
            raise ConfigError(f"collector.accountsTable: '{value}' is not a DynamoDB table name")
    return out


def apply_overrides(config, overrides):
    """Merge `section.key=value` overrides into config, taking priority over the file. Returns config."""
    for item in overrides:
        path, sep, raw = item.partition('=')
        section, dot, key = path.partition('.')
        if not sep or not dot or not section or not key:
            raise ConfigError(f"--set {item}: expected section.key=value")
        try:
            value = '' if raw.strip() == '' else _scalar(raw, f"--set {path}")
        except ConfigError as e:
            raise ConfigError(str(e).replace('line --set', '--set'))
        body = config.get(section)
        if not isinstance(body, dict):
            body = config[section] = {}
        body[key] = value
    return config


def main(argv):
    args, schema_name, overrides, files = argv[1:], 'addon', [], []
    keys = False
    i = 0
    while i < len(args):
        if args[i] == '--keys':
            keys = True
        elif args[i] in ('--schema', '--set') and i + 1 < len(args):
            if args[i] == '--schema':
                schema_name = args[i + 1]
            else:
                overrides.append(args[i + 1])
            i += 1
        elif args[i].startswith('--'):
            print("ERROR=" + shlex.quote(f"unknown option {args[i]}"))
            return 1
        else:
            files.append(args[i])
        i += 1
    if schema_name not in SCHEMAS:
        print("ERROR=" + shlex.quote(f"unknown schema {schema_name} (expected: {', '.join(SCHEMAS)})"))
        return 1
    schema = SCHEMAS[schema_name]
    if keys:
        for section, spec in schema.items():
            if isinstance(spec, tuple):
                print(f"{section} {spec[0]}")
                continue
            for key, (var, _, _) in spec.items():
                print(f"{section}.{key} {var}")
        return 0
    if len(files) > 1:
        print("ERROR=" + shlex.quote("usage: deploy_config.py [--schema addon|observer] [<file>] [--set k=v ...] | --keys"))
        return 1
    where = files[0] if files else '--set'
    try:
        config = {}
        if files:
            where = files[0]
            with open(files[0], encoding='utf-8') as fh:
                config = parse_yaml(fh.read())
        if overrides:
            where = f"{files[0]} with --set" if files else '--set'
            apply_overrides(config, overrides)
        for var, value in settings(config, schema):
            print(f"{var}={shlex.quote(value)}")
    except (ConfigError, OSError, UnicodeDecodeError) as e:
        print("ERROR=" + shlex.quote(f"{where}: {e}"))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
