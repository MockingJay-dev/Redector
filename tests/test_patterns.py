"""
Tests for the patterns library.

Run with:  python3 -m pytest tests/test_patterns.py -v
Or:        python3 tests/test_patterns.py

Each test focuses on one pattern. Tests verify:
    1. The pattern matches what it should (true positives)
    2. The pattern does NOT match what it shouldn't (no false positives)
    3. The replacement produces the expected output

False positives are the main risk in redaction tools - they make
documents unreadable. Tests should aggressively check both directions.
"""

import sys
import os
import re

# Add parent dir to path so we can import lib/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.patterns import (
    SECRETS, PII, NETWORK, IDENTIFIERS, ALL_PATTERNS,
    patterns_for_mode, RedactionPattern
)


def get_pattern(name: str) -> RedactionPattern:
    """Helper to find a pattern by name."""
    for p in ALL_PATTERNS:
        if p.name == name:
            return p
    raise KeyError(f"No pattern named {name!r}")


# ===========================================================================
# SECRETS TESTS
# ===========================================================================

def test_jwt_matches_valid_tokens():
    """JWT pattern should match real-looking JWTs."""
    p = get_pattern("jwt")

    # Real-looking JWTs (header.payload.signature, all base64url)
    valid_jwts = [
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhYmNkZWZnaCIsImlhdCI6MTUxNjIzOTAyMn0.abcDEFghijklmnopQRSTUVWXYZ1234567890",
    ]

    for jwt in valid_jwts:
        assert p.regex.search(jwt), f"Should match JWT: {jwt[:50]}..."


def test_jwt_does_not_match_version_strings():
    """JWT pattern should NOT match things that look like version strings or short identifiers."""
    p = get_pattern("jwt")

    non_jwts = [
        "1.2.3",
        "v1.2.3-alpha",
        "abc.def.ghi",  # too short
        "eyJhbGc.eyJzdWI.SflKxw",  # segments too short
        "some.regular.text",
    ]

    for text in non_jwts:
        assert not p.regex.search(text), f"Should NOT match: {text}"


def test_bearer_token_replacement():
    """Bearer token replacement should keep the 'Bearer' prefix and replace the value."""
    p = get_pattern("bearer_token")

    test_cases = [
        ("Authorization: Bearer abc123def456ghi789jkl012mno",
         "Authorization: Bearer <TOKEN>"),
        ("authorization: bearer ABCdefGHI123jklMNO456pqrSTU",
         "authorization: bearer <TOKEN>"),
        ("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGNvbjEifQ.signature_part_here_xx",
         "Bearer <TOKEN>"),
    ]

    for input_text, expected in test_cases:
        result = p.regex.sub(p.replacement, input_text)
        assert result == expected, f"Expected: {expected!r}, Got: {result!r}"


def test_bearer_token_does_not_match_word_bearer():
    """The word 'bearer' on its own shouldn't trigger a match."""
    p = get_pattern("bearer_token")

    no_match = [
        "The bearer of this note",  # No token after
        "Bearer ab",  # Too short
        "bearertoken=abc123",  # Different format
    ]

    for text in no_match:
        assert not p.regex.search(text), f"Should not match: {text}"


def test_aws_access_key_pattern():
    """AWS access keys have a specific AKIA/ASIA prefix and 16 char body."""
    p = get_pattern("aws_access_key")

    valid_keys = [
        "AKIAIOSFODNN7EXAMPLE",
        "ASIA1234567890ABCDEF",
    ]
    invalid_keys = [
        "AKIA-TOO-SHORT",
        "akiaiosfodnn7example",  # lowercase
        "BKIAIOSFODNN7EXAMPLE",  # wrong prefix
    ]

    for key in valid_keys:
        assert p.regex.search(key), f"Should match AWS key: {key}"
    for key in invalid_keys:
        assert not p.regex.search(key), f"Should not match: {key}"


def test_github_token_pattern():
    """GitHub tokens have specific prefixes."""
    p = get_pattern("github_token")

    valid_tokens = [
        "ghp_" + "a" * 36,
        "ghs_" + "x" * 40,
        "gho_" + "Z9" * 20,
    ]
    invalid_tokens = [
        "ghp_short",
        "xyz_" + "a" * 36,  # wrong prefix
    ]

    for token in valid_tokens:
        assert p.regex.search(token), f"Should match GitHub token: {token[:20]}..."
    for token in invalid_tokens:
        assert not p.regex.search(token), f"Should not match: {token}"


def test_private_key_block():
    """PEM private key blocks should be matched in full."""
    p = get_pattern("private_key_block")

    key_block = """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAvbCdef1234567890abcdefghijklmnop
qrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789
-----END RSA PRIVATE KEY-----"""

    text_with_key = f"Some context here\n{key_block}\nMore context"
    result = p.regex.sub(p.replacement, text_with_key)

    assert "MIIEpAI" not in result, "Key body should be redacted"
    assert "<PRIVATE_KEY_REDACTED>" in result, "Should have replacement marker"
    assert "Some context here" in result, "Surrounding context should remain"
    assert "More context" in result, "Surrounding context should remain"


def test_session_cookie_replacement():
    """Session cookies should have their values replaced, not the names."""
    p = get_pattern("session_cookie")

    test_cases = [
        ("Cookie: PHPSESSID=abc123def456ghi789jkl012",
         "Cookie: PHPSESSID=<SESSION_VALUE>"),
        ("Cookie: session=mysessiontokenvaluehere",
         "Cookie: session=<SESSION_VALUE>"),
        ("Set-Cookie: JSESSIONID=ABC123DEF456GHI789JKL",
         "Set-Cookie: JSESSIONID=<SESSION_VALUE>"),
    ]

    for input_text, expected in test_cases:
        result = p.regex.sub(p.replacement, input_text)
        assert result == expected, f"Expected: {expected!r}, Got: {result!r}"


# ===========================================================================
# PII TESTS
# ===========================================================================

def test_email_pattern():
    """Email pattern should catch standard emails."""
    p = get_pattern("email")

    valid_emails = [
        "user@example.com",
        "first.last@company.co.uk",
        "user+tag@domain.io",
        "admin@subdomain.example.org",
    ]
    invalid_emails = [
        "not an email",
        "@no-local-part.com",
        "no-at-sign.com",
        "trailing-dot@.com",
    ]

    for email in valid_emails:
        assert p.regex.search(email), f"Should match email: {email}"
    for text in invalid_emails:
        assert not p.regex.search(text), f"Should not match: {text}"


def test_credit_card_pattern():
    """Credit card pattern should match 13-19 digit number groups."""
    p = get_pattern("credit_card")

    valid = [
        "4532 1234 5678 9010",  # Visa style
        "4532-1234-5678-9010",
        "4532123456789010",
        "5500 0000 0000 0004",  # MasterCard style
    ]

    for card in valid:
        assert p.regex.search(card), f"Should match: {card}"


def test_au_tfn_requires_context():
    """TFN pattern only matches when 'tfn' or 'tax file' is nearby."""
    p = get_pattern("au_tfn")

    should_match = [
        "TFN: 123 456 789",
        "Tax File Number: 12345678",
        "tfn 123-456-789",
    ]
    should_not_match = [
        "123 456 789",  # Just a number, no context
        "Phone: 02 1234 5678",  # Numbers but no TFN context
    ]

    for text in should_match:
        assert p.regex.search(text), f"Should match: {text}"
    for text in should_not_match:
        assert not p.regex.search(text), f"Should not match: {text}"


# ===========================================================================
# MODE FILTERING TESTS
# ===========================================================================

def test_safe_mode_excludes_uuids():
    """Safe mode should not redact UUIDs (they're often useful technical context)."""
    safe_patterns = patterns_for_mode("safe")
    uuid_patterns = [p for p in safe_patterns if p.name == "uuid_v4"]
    assert len(uuid_patterns) == 0, "UUID should not be in safe mode"


def test_paranoid_mode_includes_uuids():
    """Paranoid mode includes UUID redaction."""
    paranoid_patterns = patterns_for_mode("paranoid")
    uuid_patterns = [p for p in paranoid_patterns if p.name == "uuid_v4"]
    assert len(uuid_patterns) == 1, "UUID should be in paranoid mode"


def test_all_modes_include_secrets():
    """Secrets should be redacted in every mode."""
    for mode in ["safe", "strict", "paranoid"]:
        mode_patterns = patterns_for_mode(mode)
        secret_names = {p.name for p in mode_patterns if p.category == "secrets"}
        all_secret_names = {p.name for p in SECRETS}
        assert secret_names == all_secret_names, \
            f"Mode {mode} missing secrets: {all_secret_names - secret_names}"


def test_invalid_mode_raises():
    """Unknown modes should raise ValueError."""
    try:
        patterns_for_mode("yolo")
        assert False, "Should have raised ValueError"
    except ValueError as e:
        assert "yolo" in str(e)


def test_strict_mode_includes_phone_but_not_uuid():
    """Strict mode is the middle ground - PII redacted, UUIDs preserved."""
    strict_patterns = patterns_for_mode("strict")
    names = {p.name for p in strict_patterns}

    assert "au_phone" in names, "Strict should include phone numbers"
    assert "ipv4_public" in names, "Strict should include IP addresses"
    assert "uuid_v4" not in names, "Strict should NOT include UUIDs"


# ===========================================================================
# INTEGRATION TEST - apply ALL safe-mode patterns to a realistic document
# ===========================================================================

def test_realistic_document_redaction():
    """Apply all safe-mode patterns to a realistic HTTP exchange."""

    document = """
    POST /api/v1/payments HTTP/1.1
    Host: api.example.com
    Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.signature_xxxxxxxxxx
    X-API-Key: ak_test_abc123def456ghi789jklmnopqrstuvwxyz
    Cookie: PHPSESSID=abcdef1234567890ghijklmnop
    Content-Type: application/json

    {
        "user_email": "jiae@mockingjay-studio.com",
        "card_number": "4532 1234 5678 9010",
        "amount": 5000,
        "currency": "AUD",
        "id": "f47ac10b-58cc-4372-a567-0e02b2c3d479"
    }
    """

    patterns = patterns_for_mode("safe")
    result = document
    for p in patterns:
        result = p.regex.sub(p.replacement, result)

    # Verify the things that SHOULD be redacted are gone
    assert "eyJhbGciOiJIUzI1NiJ9" not in result, "JWT not redacted"
    assert "ak_test_abc123" not in result, "API key not redacted"
    assert "abcdef1234567890" not in result, "Session not redacted"
    assert "jiae@mockingjay-studio.com" not in result, "Email not redacted"
    assert "4532 1234 5678 9010" not in result, "Credit card not redacted"

    # Verify the things that should NOT be redacted in safe mode are kept
    assert "f47ac10b-58cc-4372-a567-0e02b2c3d479" in result, \
        "UUID was redacted in safe mode (it shouldn't be)"
    assert "api.example.com" in result, \
        "Hostname was redacted (it should be kept for context)"
    assert "AUD" in result, "Currency code was redacted"

    # Verify the replacement markers are present
    assert "<JWT>" in result
    assert "<EMAIL>" in result


# ===========================================================================
# RUN ALL TESTS
# ===========================================================================

if __name__ == "__main__":
    test_functions = [v for k, v in globals().items()
                      if k.startswith("test_") and callable(v)]

    passed = 0
    failed = []

    for test in test_functions:
        try:
            test()
            print(f"  PASS  {test.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  FAIL  {test.__name__}: {e}")
            failed.append(test.__name__)
        except Exception as e:
            print(f"  ERROR {test.__name__}: {type(e).__name__}: {e}")
            failed.append(test.__name__)

    print(f"\n{passed}/{len(test_functions)} tests passed")
    if failed:
        print(f"Failed: {failed}")
        sys.exit(1)
    print("All pattern tests passed.")
