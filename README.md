# Mockingjay Redactor

Self-hosted document redaction for security researchers and pentesters.

Strips sensitive information (client names, domains, credentials, PII)
from documents before sharing - Burp exports, HTTP captures, methodology
writeups, pentest deliverables, anything text-based.

**All processing is local.** No data ever leaves your machine. No cloud
APIs. No telemetry. Runs offline once installed.

## What it does

Takes a document, applies three layers of redaction:

1. **Engagement-specific patterns** - company names and domains you've
   configured per-client. Run first so they take precedence.
2. **Built-in secret detection** - JWTs, bearer tokens, API keys (AWS,
   GitHub, Slack), session cookies, PEM private keys.
3. **PII detection** - emails, credit cards, Australian phone numbers,
   TFN/Medicare with context, IP addresses, MAC addresses, UUIDs.

Outputs:

- The redacted document
- An audit log (JSON) of what was redacted (without leaking originals)
- An encrypted mapping file (optional) that lets you reverse the redaction
  with your password

Three redaction modes:

- `safe` - secrets + PII only. UUIDs, IPs, hostnames kept (often useful
  technical context).
- `strict` - above + IPs, phone numbers, MAC addresses.
- `paranoid` - above + UUIDs, aggressive matching.

## Installation

Requires Python 3.8+.

```bash
cd "/mnt/c/Users/nocal/desktop/mockingjay studio/redactor"
pip install -r requirements.txt
```

The only required dependency is `cryptography` for the reversibility
feature. `pyyaml` is optional (a lightweight built-in YAML parser handles
the subset of YAML used by configs).

## Quick start

```bash
# 1. Initialise a new engagement
python3 redact.py --init my-client

# 2. Edit engagements/my-client/config.yaml to add company names + domains

# 3. Redact a document
python3 redact.py -e my-client -i path/to/burp-export.xml

# 4. The redacted version lands in redacted/my-client/
```

To reverse a previous redaction (requires the mapping file + password):

```bash
python3 redact.py --reverse redacted/my-client/burp-export.xml
```

## Engagement configs

Each engagement gets a directory under `engagements/`:

```
engagements/
└── my-client/
    └── config.yaml
```

Example config:

```yaml
company_names:
  "Acme Corp": "Vendor X"
  "AcmeCorp": "VendorX"
  "acmecorp": "vendor-x"

domains:
  "acme.com": "vendor-x.example"
  "api.acme.com": "api.vendor-x.example"

custom_patterns:
  - name: internal_ticket
    pattern: 'ACME-\d{4,}'
    replacement: '<INTERNAL_TICKET>'

default_mode: safe
reversible: true

notes: |
  Acme penetration test - November 2026
  NDA in place, all engagement data must be scrubbed before storage.
```

## CLI reference

```
python3 redact.py [options]

Actions (one of):
  --init NAME              Create a new engagement template
  --list, -l               List configured engagements
  --reverse FILE, -r FILE  Reverse (deanonymise) a redacted file

Redaction options:
  --engagement NAME, -e    Engagement to use
  --input FILE, -i         Input file to redact
  --output FILE, -o        Output path (default: redacted/<engagement>/<name>)
  --mode MODE, -m          safe | strict | paranoid (overrides config)
  --no-reversibility       Skip the encrypted mapping (one-way redaction)
  --audit, -a              Save JSON audit log alongside output
  --password PW            Pre-supply password (less secure than the prompt)
  --verbose, -v            Verbose output
```

## What gets redacted by mode

| Pattern | Safe | Strict | Paranoid |
|---|:---:|:---:|:---:|
| Engagement company names | yes | yes | yes |
| Engagement domains | yes | yes | yes |
| Engagement custom patterns | yes | yes | yes |
| JWTs | yes | yes | yes |
| Bearer tokens | yes | yes | yes |
| Basic auth headers | yes | yes | yes |
| API keys (generic) | yes | yes | yes |
| AWS access keys | yes | yes | yes |
| AWS secret keys (with context) | yes | yes | yes |
| GitHub tokens | yes | yes | yes |
| Slack tokens | yes | yes | yes |
| PEM private keys | yes | yes | yes |
| Session cookies | yes | yes | yes |
| Email addresses | yes | yes | yes |
| Credit card numbers | yes | yes | yes |
| Australian TFN (with context) | yes | yes | yes |
| Australian Medicare (with context) | yes | yes | yes |
| Australian phone numbers | no | yes | yes |
| IPv4 addresses | no | yes | yes |
| IPv6 addresses | no | yes | yes |
| MAC addresses | no | yes | yes |
| UUIDs | no | no | yes |

## Reversibility - how the encrypted mapping works

When `reversible: true` (default) and a password is supplied, the tool:

1. Records every redaction event (original value, replacement, position)
2. Builds a `{replacement: [originals]}` mapping
3. Encrypts the mapping with Fernet (AES-128-CBC + HMAC-SHA256)
4. Derives the encryption key from your password using PBKDF2-HMAC-SHA256
   with 600,000 iterations (OWASP 2023 guidance)
5. Saves the encrypted mapping as `<output>.mapping`

**Security properties:**
- The mapping file contains no plaintext - even if it leaks, an attacker
  needs the password to read it.
- Different salts per save mean the same mapping encrypted twice produces
  different files.
- Brute-forcing a strong password against PBKDF2-600k is expensive
  (~0.5s per attempt, dramatically slower on attacker hardware).

**Important caveats:**
- Treat the mapping file as sensitive - it contains the info needed to
  deanonymise the document.
- Use a strong password. The tool warns on passwords under 12 characters
  but does not enforce.
- If you lose the password, the mapping is unrecoverable. There is
  intentionally no backdoor.

## Audit logs

`--audit` produces a JSON file alongside the output with:

- Summary counts by category and pattern
- Per-redaction events: pattern name, category, position, replacement
- SHA-256 hashes (truncated to 16 chars) of original values

The audit log deliberately does NOT contain original values or
identifying pattern names (company/domain names are stripped from pattern
identifiers). This means the audit log is safe to share alongside the
redacted document.

## Testing

```bash
# All tests
for f in tests/test_*.py; do python3 "$f"; done

# Individual suites
python3 tests/test_patterns.py
python3 tests/test_config.py
python3 tests/test_redactor.py
python3 tests/test_reversibility.py
python3 tests/test_integration.py
```

79 tests across:
- Pattern matching (built-in regex patterns)
- Config loading (YAML parsing, validation, error handling)
- Redactor core (mode selection, ordering, audit events)
- Reversibility (encryption, decryption, round-trip, security properties)
- Integration (CLI workflow end-to-end)

## Directory layout

```
redactor/
├── redact.py                    # CLI entry point
├── requirements.txt             # Python dependencies
├── README.md                    # This file
├── lib/
│   ├── __init__.py
│   ├── patterns.py              # Built-in regex patterns
│   ├── config.py                # YAML config loader
│   ├── redactor.py              # Core redaction engine
│   └── reversibility.py         # Encrypted mapping storage
├── engagements/
│   └── <engagement-name>/
│       └── config.yaml          # Per-engagement config
├── redacted/
│   └── <engagement-name>/       # Output goes here
│       ├── <document>           # Redacted document
│       ├── <document>.mapping   # Encrypted reversibility mapping
│       └── <document>.audit.json # Optional audit log
└── tests/                       # Test suites
```

## What this tool is not

- **Not a secrets scanner for your codebase.** Use detect-secrets,
  trufflehog, or gitleaks for that. Different problem, different tool.
- **Not a DLP solution.** This redacts documents you choose to redact.
  It does not scan everything that leaves your machine.
- **Not bulletproof against determined adversaries.** A targeted reader
  who knows the underlying product can sometimes reconstruct the
  original from patterns, structure, and timing. For NDA-sensitive
  sharing, prefer a methodology writeup over raw redacted captures.

## Caveats

- Only handles UTF-8 text formats. Binary documents (`.pdf`, `.docx`,
  `.xlsx`) are not supported.
- Regex-based redaction has limits. Patterns can both miss real secrets
  (false negatives) and corrupt valid data (false positives). The
  built-in patterns are conservative - prefer to under-redact than to
  over-redact - which means manual review is still valuable for
  high-stakes shares.
- The deanonymise function is best-effort. If multiple originals share a
  replacement (every JWT becomes `<JWT>`), restoration order is not
  guaranteed to match the original positions.

## Improving the tool

To add new built-in patterns: edit `lib/patterns.py`, add tests in
`tests/test_patterns.py`, verify the change doesn't break existing tests.

To add format-specific handling (XML structure preservation, JSON
value-only redaction, etc.): the current design treats everything as
plain text. Format-aware redaction is a future enhancement.
