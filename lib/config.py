"""
Engagement configuration loader.

Each engagement (client, pentest, bug bounty program) gets its own
YAML config file in engagements/<name>/config.yaml. The config defines:

    - Company name variants to redact (and what to replace them with)
    - Domains and hostnames specific to this engagement
    - Any custom regex patterns unique to this engagement
    - Reversibility preferences
    - Default redaction mode

Per-engagement configs keep different clients' details isolated. If a
config file leaks, it only compromises that one engagement.
"""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class EngagementConfig:
    """Loaded configuration for a single engagement.

    Attributes:
        name: Engagement identifier (matches the directory name).
        company_names: Map of {real_name: replacement} for the client/target.
                       Case-insensitive matching. Multiple variants supported.
        domains: Map of {real_domain: replacement} for hostnames.
        custom_patterns: List of {pattern, replacement, name} for engagement-
                         specific patterns (e.g. internal service names).
        default_mode: One of "safe", "strict", "paranoid".
        reversible: Whether to keep a reversibility mapping by default.
        notes: Free-text field for engagement context (not used in redaction,
               just for the operator's reference).
    """
    name: str
    company_names: dict = field(default_factory=dict)
    domains: dict = field(default_factory=dict)
    custom_patterns: list = field(default_factory=list)
    default_mode: str = "safe"
    reversible: bool = True
    notes: str = ""


class ConfigError(Exception):
    """Raised when an engagement config is invalid or missing."""
    pass


def load_engagement(engagements_dir: Path, name: str) -> EngagementConfig:
    """Load an engagement config from disk.

    Args:
        engagements_dir: Path to the engagements/ directory.
        name: Engagement name (directory name).

    Returns:
        Parsed EngagementConfig.

    Raises:
        ConfigError: If the engagement doesn't exist or is malformed.
    """
    engagement_path = engagements_dir / name
    config_path = engagement_path / "config.yaml"

    if not engagement_path.exists():
        raise ConfigError(
            f"Engagement directory not found: {engagement_path}\n"
            f"Available engagements: {list_engagements(engagements_dir)}"
        )

    if not config_path.exists():
        raise ConfigError(
            f"Config file missing: {config_path}\n"
            f"Each engagement needs a config.yaml file."
        )

    raw = _load_yaml(config_path)

    # Validate top-level structure
    if not isinstance(raw, dict):
        raise ConfigError(f"{config_path}: config must be a YAML mapping (dict)")

    # Validate and load each section
    config = EngagementConfig(name=name)

    if "company_names" in raw:
        config.company_names = _validate_replacement_map(
            raw["company_names"], "company_names", config_path
        )

    if "domains" in raw:
        config.domains = _validate_replacement_map(
            raw["domains"], "domains", config_path
        )

    if "custom_patterns" in raw:
        config.custom_patterns = _validate_custom_patterns(
            raw["custom_patterns"], config_path
        )

    if "default_mode" in raw:
        mode = raw["default_mode"]
        if mode not in {"safe", "strict", "paranoid"}:
            raise ConfigError(
                f"{config_path}: default_mode must be safe/strict/paranoid, "
                f"got {mode!r}"
            )
        config.default_mode = mode

    if "reversible" in raw:
        if not isinstance(raw["reversible"], bool):
            raise ConfigError(
                f"{config_path}: reversible must be true/false"
            )
        config.reversible = raw["reversible"]

    if "notes" in raw:
        config.notes = str(raw["notes"])

    return config


def _validate_replacement_map(value, field_name: str, path: Path) -> dict:
    """Validate a YAML structure that should be a dict of {original: replacement}.

    Also accepts a list of strings (uses sensible default replacements).
    """
    if isinstance(value, dict):
        # Validate all keys and values are strings
        for k, v in value.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ConfigError(
                    f"{path}: {field_name} entries must be strings, "
                    f"got {type(k).__name__}: {type(v).__name__}"
                )
        return dict(value)

    if isinstance(value, list):
        # Convert list to dict with placeholder replacements
        result = {}
        for i, item in enumerate(value):
            if not isinstance(item, str):
                raise ConfigError(
                    f"{path}: {field_name}[{i}] must be a string, got {type(item).__name__}"
                )
            # Generate a generic placeholder
            placeholder = f"<{field_name.upper().rstrip('S')}_{i+1}>"
            result[item] = placeholder
        return result

    raise ConfigError(
        f"{path}: {field_name} must be a dict or list, got {type(value).__name__}"
    )


def _validate_custom_patterns(value, path: Path) -> list:
    """Validate the custom_patterns section.

    Expected format:
        custom_patterns:
          - name: internal_service
            pattern: 'auth-svc-[a-z0-9]+'
            replacement: '<INTERNAL_SVC>'
    """
    if not isinstance(value, list):
        raise ConfigError(
            f"{path}: custom_patterns must be a list, got {type(value).__name__}"
        )

    result = []
    for i, item in enumerate(value):
        if not isinstance(item, dict):
            raise ConfigError(
                f"{path}: custom_patterns[{i}] must be a dict"
            )

        required_fields = {"name", "pattern", "replacement"}
        missing = required_fields - set(item.keys())
        if missing:
            raise ConfigError(
                f"{path}: custom_patterns[{i}] missing fields: {missing}"
            )

        # Validate the regex compiles
        try:
            re.compile(item["pattern"])
        except re.error as e:
            raise ConfigError(
                f"{path}: custom_patterns[{i}] '{item['name']}' has invalid regex: {e}"
            )

        result.append({
            "name": item["name"],
            "pattern": item["pattern"],
            "replacement": item["replacement"],
            "case_insensitive": item.get("case_insensitive", True),
        })

    return result


def list_engagements(engagements_dir: Path) -> list:
    """Return the names of all engagements with valid configs."""
    if not engagements_dir.exists():
        return []

    found = []
    for item in engagements_dir.iterdir():
        if item.is_dir() and (item / "config.yaml").exists():
            found.append(item.name)
    return sorted(found)


def _load_yaml(path: Path) -> dict:
    """Load a YAML file.

    Uses the lightweight 'pyyaml' library if available, otherwise falls back
    to a minimal hand-rolled parser. The fallback only handles the subset of
    YAML we actually use (no anchors, no flow style, simple indentation).
    """
    try:
        import yaml
        with open(path, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f) or {}
    except ImportError:
        # Fallback parser - handles our limited YAML subset
        return _simple_yaml_parse(path)


def _simple_yaml_parse(path: Path) -> dict:
    """Minimal YAML parser as fallback when pyyaml not installed.

    Handles:
        key: value
        key:
          nested_key: value
        key:
          - item1
          - item2

    Does NOT handle: anchors, flow style, multiline strings, complex types.
    For full YAML support, install pyyaml: pip install pyyaml
    """
    with open(path, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    return _parse_yaml_block(lines, 0, 0)[0]


def _parse_yaml_block(lines, start_idx, base_indent):
    """Recursive YAML block parser. Returns (parsed_value, next_line_idx)."""
    result = {}
    list_result = []
    i = start_idx
    is_list = False

    while i < len(lines):
        line = lines[i]
        stripped = line.rstrip('\n').rstrip('\r')

        # Skip blank lines and comments
        if not stripped.strip() or stripped.strip().startswith('#'):
            i += 1
            continue

        # Determine indent
        indent = len(stripped) - len(stripped.lstrip(' '))

        # If we've dedented below where we started, we're done with this block
        if indent < base_indent:
            break

        content = stripped[indent:]

        # List item
        if content.startswith('- '):
            is_list = True
            item_content = content[2:].strip()

            # Inline dict item: "- name: foo"
            if ':' in item_content:
                # Parse as a nested dict starting at this indent + 2
                item_dict = {}
                # Handle the first key-value on this line
                key, _, val = item_content.partition(':')
                val = val.strip()
                if val:
                    item_dict[key.strip()] = _parse_scalar(val)
                else:
                    # Multi-line dict item, parse remainder
                    sub, next_i = _parse_yaml_block(lines, i+1, indent + 2)
                    item_dict.update(sub)
                    list_result.append(item_dict)
                    i = next_i
                    continue

                # Check if more keys follow at indent + 2
                if i+1 < len(lines):
                    next_stripped = lines[i+1].rstrip('\n').rstrip('\r')
                    next_indent = len(next_stripped) - len(next_stripped.lstrip(' '))
                    if next_indent > indent and not next_stripped.strip().startswith('-'):
                        sub, next_i = _parse_yaml_block(lines, i+1, indent + 2)
                        item_dict.update(sub)
                        i = next_i
                        list_result.append(item_dict)
                        continue

                list_result.append(item_dict)
                i += 1
            else:
                list_result.append(_parse_scalar(item_content))
                i += 1
            continue

        # Key: value or Key: (nested)
        if ':' in content:
            key, _, val = content.partition(':')
            key = key.strip()
            val = val.strip()

            if val:
                # Inline value
                result[key] = _parse_scalar(val)
                i += 1
            else:
                # Nested - recurse
                sub, next_i = _parse_yaml_block(lines, i+1, indent + 2)
                result[key] = sub
                i = next_i
            continue

        # Unknown line type - skip
        i += 1

    return (list_result if is_list else result), i


def _parse_scalar(value: str):
    """Parse a YAML scalar - string, bool, int, etc."""
    value = value.strip()

    # Strip surrounding quotes
    if (value.startswith('"') and value.endswith('"')) or \
       (value.startswith("'") and value.endswith("'")):
        return value[1:-1]

    # Bool
    if value.lower() in {'true', 'yes', 'on'}:
        return True
    if value.lower() in {'false', 'no', 'off'}:
        return False

    # Null
    if value.lower() in {'null', '~', ''}:
        return None

    # Int
    try:
        return int(value)
    except ValueError:
        pass

    # Float
    try:
        return float(value)
    except ValueError:
        pass

    return value


def create_template(engagements_dir: Path, name: str) -> Path:
    """Create a new engagement directory with a template config.

    Args:
        engagements_dir: Path to engagements/ directory.
        name: Name of the new engagement (becomes the directory name).

    Returns:
        Path to the created config file.

    Raises:
        ConfigError: If the engagement already exists.
    """
    engagement_path = engagements_dir / name

    if engagement_path.exists():
        raise ConfigError(f"Engagement already exists: {engagement_path}")

    engagement_path.mkdir(parents=True)

    template = f"""# Engagement config for: {name}
#
# This file defines what should be redacted from documents associated with
# this engagement. Each section is optional; leave it out if not needed.
#
# After editing, test with:
#   python3 redact.py --engagement {name} --input <file> --mode safe

# ---------------------------------------------------------------------------
# COMPANY NAMES
# ---------------------------------------------------------------------------
# Map every variant of the company name to its redacted form.
# Matching is case-insensitive.
#
# Use multiple entries for variants (with/without spaces, underscores, etc).
company_names:
  "Example Company": "Vendor X"
  "ExampleCompany": "VendorX"
  "example_company": "vendor_x"
  "examplecompany": "vendorx"

# ---------------------------------------------------------------------------
# DOMAINS
# ---------------------------------------------------------------------------
# Hostnames and domains specific to this engagement.
# Include both the production and any sub/staging domains.
domains:
  "example.com": "vendor-x.example"
  "api.example.com": "api.vendor-x.example"
  "app.example.com": "app.vendor-x.example"

# ---------------------------------------------------------------------------
# CUSTOM PATTERNS
# ---------------------------------------------------------------------------
# Regex patterns specific to this engagement. Use when the built-in patterns
# don't cover something (e.g. internal naming conventions, project codenames).
#
# Each pattern needs: name, pattern, replacement.
# Optional: case_insensitive (defaults to true).
custom_patterns:
  - name: internal_service_id
    pattern: 'svc-[a-z0-9]{{8}}'
    replacement: '<INTERNAL_SVC>'
    case_insensitive: true

# ---------------------------------------------------------------------------
# DEFAULT MODE
# ---------------------------------------------------------------------------
# Which redaction mode to use when --mode isn't specified on the CLI.
# safe:     basic PII + secrets only (most permissive)
# strict:   above + IPs, phone numbers, named entities
# paranoid: above + UUIDs + aggressive matching
default_mode: safe

# ---------------------------------------------------------------------------
# REVERSIBILITY
# ---------------------------------------------------------------------------
# When true, keeps an encrypted mapping so you can deanonymise your own copy.
# Set to false for one-way redaction (mapping never stored).
reversible: true

# ---------------------------------------------------------------------------
# NOTES
# ---------------------------------------------------------------------------
# Free-text notes about this engagement (not used in redaction).
notes: |
  Add any context about this engagement here.
  Examples: NDA terms, special handling notes, scope reminders.
"""

    config_path = engagement_path / "config.yaml"
    config_path.write_text(template)
    return config_path
