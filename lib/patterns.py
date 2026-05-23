"""
Built-in regex patterns for detecting sensitive data.

These patterns catch the things that show up reliably in pentest documents,
Burp exports, and API responses - the stuff you'd want to scrub before
sharing a deliverable with a client (or yourself, weeks later, when you've
forgotten what was in it).

Each pattern has three parts:
    - The regex itself
    - A replacement template (what to substitute when redacting)
    - A category (so the reversibility log can group them)

Patterns are intentionally narrow. False positives in redaction are worse
than false negatives in some ways - a document where every UUID is replaced
is much harder to analyse than one where genuine secrets are scrubbed and
the rest is preserved. When unsure, err toward NOT matching.
"""

import re
from dataclasses import dataclass
from typing import Pattern


@dataclass
class RedactionPattern:
    """A single pattern that detects something we want to redact.

    Attributes:
        name: Short identifier used in logs and reversibility mappings.
        category: Grouping for the audit log (e.g. "secrets", "pii").
        regex: Compiled regex pattern.
        replacement: What to substitute. Use <NAME> style placeholders.
        modes: Which redaction modes this pattern is active in.
                ("safe", "strict", "paranoid")
    """
    name: str
    category: str
    regex: Pattern
    replacement: str
    modes: tuple


# ============================================================================
# SECRETS - things that are unambiguously sensitive
# These run in ALL modes including safe mode. False positives here are rare
# because the patterns are specific to actual credential formats.
# ============================================================================

SECRETS = [
    RedactionPattern(
        name="jwt",
        category="secrets",
        # JWT format: three base64url segments separated by dots.
        # Minimum length filter (>20 chars per segment) avoids matching
        # version strings like "1.2.3" or "abc.def.ghi"
        regex=re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'),
        replacement='<JWT>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="bearer_token",
        category="secrets",
        # Authorization: Bearer <token>
        # Captures the whole header line so we replace the value, keeping the header structure
        regex=re.compile(r'(Bearer\s+)[A-Za-z0-9_\-\.~+/]{20,}=*', re.IGNORECASE),
        replacement=r'\1<TOKEN>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="basic_auth",
        category="secrets",
        # Authorization: Basic <base64>
        regex=re.compile(r'(Basic\s+)[A-Za-z0-9+/]{16,}=*', re.IGNORECASE),
        replacement=r'\1<BASIC_AUTH>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="api_key_generic",
        category="secrets",
        # Common API key patterns - "api_key=...", "apikey: ...", "X-API-Key: ..."
        # Captures the field name and replaces only the value.
        regex=re.compile(
            r'(api[_-]?key["\']?\s*[:=]\s*["\']?)([A-Za-z0-9_\-]{20,})',
            re.IGNORECASE
        ),
        replacement=r'\1<API_KEY>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="aws_access_key",
        category="secrets",
        # AWS access keys: AKIA followed by 16 chars, or ASIA for temporary
        regex=re.compile(r'(AKIA|ASIA)[A-Z0-9]{16}'),
        replacement='<AWS_ACCESS_KEY>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="aws_secret_key",
        category="secrets",
        # AWS secret keys - 40 char base64-ish strings near "aws_secret"
        # Only triggers when "secret" appears near it to avoid false positives
        regex=re.compile(
            r'(aws[_-]?secret[_-]?(?:access[_-]?)?key["\']?\s*[:=]\s*["\']?)([A-Za-z0-9/+=]{40})',
            re.IGNORECASE
        ),
        replacement=r'\1<AWS_SECRET>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="github_token",
        category="secrets",
        # GitHub personal access tokens (classic and fine-grained)
        regex=re.compile(r'gh[posu]_[A-Za-z0-9]{36,255}'),
        replacement='<GITHUB_TOKEN>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="slack_token",
        category="secrets",
        # Slack tokens (xoxb, xoxa, xoxp prefixes)
        regex=re.compile(r'xox[abprs]-[A-Za-z0-9-]{10,}'),
        replacement='<SLACK_TOKEN>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="private_key_block",
        category="secrets",
        # PEM-encoded private keys (RSA, EC, OpenSSH, generic)
        # DOTALL so . matches newlines - key bodies span multiple lines
        regex=re.compile(
            r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----',
            re.DOTALL
        ),
        replacement='<PRIVATE_KEY_REDACTED>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="session_cookie",
        category="secrets",
        # Session cookies in Cookie or Set-Cookie headers
        # Captures common session cookie names and replaces their values
        regex=re.compile(
            r'((?:session|sess|sessionid|sid|connect\.sid|PHPSESSID|JSESSIONID|laravel_session)=)([A-Za-z0-9%._\-+/]{16,})',
            re.IGNORECASE
        ),
        replacement=r'\1<SESSION_VALUE>',
        modes=("safe", "strict", "paranoid")
    ),
]


# ============================================================================
# PII - personal information
# These run in safe mode by default but can be tuned per-engagement.
# ============================================================================

PII = [
    RedactionPattern(
        name="email",
        category="pii",
        # Standard email pattern. Liberal but catches common cases.
        # We deliberately don't try to be RFC 5322 compliant - the goal is
        # to catch typical work/personal emails in HTTP traffic.
        regex=re.compile(
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
        ),
        replacement='<EMAIL>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="credit_card",
        category="pii",
        # Major card brands: Visa, MasterCard, Amex, Discover
        # 13-19 digits, optionally separated by spaces or dashes
        # This is intentionally simple - Luhn check would be done separately
        # if needed (we'd rather over-redact card-shaped numbers)
        regex=re.compile(
            r'\b(?:\d{4}[\s-]?){3}\d{1,4}\b'
        ),
        replacement='<CREDIT_CARD>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="au_phone",
        category="pii",
        # Australian phone numbers - mobile (04XX) and landline (0X)
        # Allows for spaces, +61 prefix, etc.
        regex=re.compile(
            r'(?:\+?61|0)[\s-]?\d(?:[\s-]?\d){8}'
        ),
        replacement='<AU_PHONE>',
        modes=("strict", "paranoid")  # Off in safe mode - many false positives in technical docs
    ),
    RedactionPattern(
        name="au_tfn",
        category="pii",
        # Australian Tax File Number - 8 or 9 digits
        # Only matches when "TFN" or "tax file" appears nearby to avoid false positives
        regex=re.compile(
            r'(?i:tfn|tax\s+file\s+number)[\s:]*(\d{3}[\s-]?\d{3}[\s-]?\d{2,3})'
        ),
        replacement='<TFN>',
        modes=("safe", "strict", "paranoid")
    ),
    RedactionPattern(
        name="au_medicare",
        category="pii",
        # Australian Medicare number - 10-11 digits, often with IRN
        # Same pattern: only with nearby context
        regex=re.compile(
            r'(?i:medicare)[\s:#]*(\d{4}[\s-]?\d{5}[\s-]?\d{1,2})'
        ),
        replacement='<MEDICARE>',
        modes=("safe", "strict", "paranoid")
    ),
]


# ============================================================================
# NETWORK - addresses, hostnames, infrastructure identifiers
# ============================================================================

NETWORK = [
    RedactionPattern(
        name="ipv4_public",
        category="network",
        # IPv4 addresses. We don't filter for public vs private in safe mode
        # because internal IPs leaking to clients is also sensitive.
        # The regex requires 1-3 digit segments separated by dots,
        # bounded by non-digits to avoid matching version strings.
        regex=re.compile(
            r'\b(?<!\d\.)(?<!\d)(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)(?!\d)(?!\.\d)\b'
        ),
        replacement='<IPV4>',
        modes=("strict", "paranoid")  # Off in safe mode - often useful technical context
    ),
    RedactionPattern(
        name="ipv6",
        category="network",
        # IPv6 - simplified pattern catching common forms
        regex=re.compile(
            r'\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|::1\b|fe80::[A-Fa-f0-9:]+\b'
        ),
        replacement='<IPV6>',
        modes=("strict", "paranoid")
    ),
    RedactionPattern(
        name="mac_address",
        category="network",
        # MAC addresses in standard formats
        regex=re.compile(
            r'\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b'
        ),
        replacement='<MAC>',
        modes=("strict", "paranoid")
    ),
]


# ============================================================================
# IDENTIFIERS - UUIDs and similar high-cardinality opaque IDs
# These are off in safe mode because they're usually wanted in technical docs.
# Turn on for strict/paranoid when sharing externally.
# ============================================================================

IDENTIFIERS = [
    RedactionPattern(
        name="uuid_v4",
        category="identifiers",
        # Standard UUID format with optional braces
        regex=re.compile(
            r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b',
            re.IGNORECASE
        ),
        replacement='<UUID>',
        modes=("paranoid",)  # Only paranoid - UUIDs are usually useful in docs
    ),
]


# ============================================================================
# COMPLETE PATTERN REGISTRY
# Combined list used by the redactor.
# ============================================================================

ALL_PATTERNS = SECRETS + PII + NETWORK + IDENTIFIERS


def patterns_for_mode(mode: str) -> list:
    """Return only patterns active in the given mode.

    Args:
        mode: One of "safe", "strict", "paranoid".

    Returns:
        List of RedactionPattern objects active in that mode.

    Raises:
        ValueError: If mode is not recognised.
    """
    valid_modes = {"safe", "strict", "paranoid"}
    if mode not in valid_modes:
        raise ValueError(f"Mode must be one of {valid_modes}, got {mode!r}")

    return [p for p in ALL_PATTERNS if mode in p.modes]
