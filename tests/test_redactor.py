"""Tests for the core redactor."""

import sys
import os
import tempfile
import shutil
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.config import EngagementConfig, load_engagement
from lib.redactor import Redactor, redact_text, RedactionResult


def make_config(**kwargs) -> EngagementConfig:
    """Build a test config with overrides."""
    defaults = {
        "name": "test-engagement",
        "company_names": {},
        "domains": {},
        "custom_patterns": [],
        "default_mode": "safe",
        "reversible": True,
        "notes": "",
    }
    defaults.update(kwargs)
    return EngagementConfig(**defaults)


# ===========================================================================
# BASIC REDACTION TESTS
# ===========================================================================

def test_engagement_company_name_replacement():
    """Company names from config should be replaced."""
    config = make_config(company_names={
        "Modern Treasury": "Vendor X",
        "ModernTreasury": "VendorX",
    })
    text = "I am testing Modern Treasury's API. Their service ModernTreasury is fast."
    result = redact_text(text, config)

    assert "Modern Treasury" not in result.redacted_text
    assert "ModernTreasury" not in result.redacted_text
    assert "Vendor X" in result.redacted_text
    assert "VendorX" in result.redacted_text


def test_engagement_company_name_case_insensitive():
    """Company name matching should be case-insensitive."""
    config = make_config(company_names={"Acme": "Vendor"})
    text = "ACME and acme and Acme should all match."
    result = redact_text(text, config)

    # All variants should be replaced
    assert "ACME" not in result.redacted_text
    assert "acme" not in result.redacted_text.lower()  # the replacement isn't "acme"
    assert result.redacted_text.count("Vendor") == 3


def test_domain_replacement():
    """Domains should be replaced."""
    config = make_config(domains={
        "moderntreasury.com": "vendor-x.example",
        "api.moderntreasury.com": "api.vendor-x.example",
    })
    text = "Calling api.moderntreasury.com from moderntreasury.com app."
    result = redact_text(text, config)

    assert "moderntreasury.com" not in result.redacted_text
    assert "api.vendor-x.example" in result.redacted_text
    assert "vendor-x.example" in result.redacted_text


def test_longest_match_first():
    """When replacements overlap, longer should match first."""
    config = make_config(company_names={
        "Acme Corp": "VENDOR_FULL",
        "Acme": "VENDOR_SHORT",
    })
    text = "Acme Corp is a company. Acme alone too."
    result = redact_text(text, config)

    # "Acme Corp" should be replaced with VENDOR_FULL, not "VENDOR_SHORT Corp"
    assert "VENDOR_FULL" in result.redacted_text
    assert "VENDOR_SHORT" in result.redacted_text
    assert "Corp" not in result.redacted_text or result.redacted_text.count("Corp") == 0


def test_custom_pattern_application():
    """Custom regex patterns from config should be applied."""
    config = make_config(custom_patterns=[
        {
            "name": "internal_id",
            "pattern": r"INT-\d{4}",
            "replacement": "<INTERNAL_ID>",
            "case_insensitive": True,
        },
    ])
    text = "Reference INT-1234 and INT-5678 in our system."
    result = redact_text(text, config)

    assert "INT-1234" not in result.redacted_text
    assert "INT-5678" not in result.redacted_text
    assert result.redacted_text.count("<INTERNAL_ID>") == 2


# ===========================================================================
# MODE TESTS
# ===========================================================================

def test_safe_mode_keeps_uuids():
    """Safe mode should not redact UUIDs."""
    config = make_config()
    text = "Resource ID: f47ac10b-58cc-4372-a567-0e02b2c3d479"
    result = redact_text(text, config, mode="safe")

    assert "f47ac10b-58cc-4372-a567-0e02b2c3d479" in result.redacted_text


def test_paranoid_mode_redacts_uuids():
    """Paranoid mode should redact UUIDs."""
    config = make_config()
    text = "Resource ID: f47ac10b-58cc-4372-a567-0e02b2c3d479"
    result = redact_text(text, config, mode="paranoid")

    assert "f47ac10b-58cc-4372-a567-0e02b2c3d479" not in result.redacted_text
    assert "<UUID>" in result.redacted_text


def test_safe_mode_keeps_ips():
    """Safe mode should not redact IP addresses (often useful context)."""
    config = make_config()
    text = "Server at 192.168.1.100 responded"
    result = redact_text(text, config, mode="safe")

    assert "192.168.1.100" in result.redacted_text


def test_strict_mode_redacts_ips():
    """Strict mode should redact IPs."""
    config = make_config()
    text = "Server at 192.168.1.100 responded"
    result = redact_text(text, config, mode="strict")

    assert "192.168.1.100" not in result.redacted_text
    assert "<IPV4>" in result.redacted_text


def test_mode_override():
    """Mode parameter should override config's default_mode."""
    config = make_config(default_mode="safe")
    text = "Server at 10.0.0.1 sent f47ac10b-58cc-4372-a567-0e02b2c3d479"

    # With safe mode (config default), neither should be redacted
    result_safe = redact_text(text, config)
    assert "10.0.0.1" in result_safe.redacted_text
    assert "f47ac10b" in result_safe.redacted_text

    # With paranoid override, both should be redacted
    result_paranoid = redact_text(text, config, mode="paranoid")
    assert "10.0.0.1" not in result_paranoid.redacted_text
    assert "f47ac10b" not in result_paranoid.redacted_text


# ===========================================================================
# AUDIT LOG TESTS
# ===========================================================================

def test_events_logged():
    """Every redaction should be recorded in the events list."""
    config = make_config(company_names={"Acme": "Vendor"})
    text = "Hi Acme team, contact me at user@example.com"
    result = redact_text(text, config)

    assert len(result.events) >= 2  # company name + email

    # Check event details
    company_events = [e for e in result.events if "company" in e.pattern_name]
    email_events = [e for e in result.events if e.pattern_name == "email"]

    assert len(company_events) == 1
    assert company_events[0].original == "Acme"
    assert company_events[0].replacement == "Vendor"

    assert len(email_events) == 1
    assert email_events[0].original == "user@example.com"
    assert email_events[0].replacement == "<EMAIL>"


def test_keep_originals_false():
    """With keep_originals=False, original values should not be stored."""
    config = make_config(company_names={"Acme": "Vendor"})
    text = "Hi Acme team"
    redactor = Redactor(config, keep_originals=False)
    result = redactor.redact(text)

    for event in result.events:
        assert event.original is None
        # But hash should still be populated
        # (we hash before nulling)


def test_summary_grouping():
    """Result summary should group by category."""
    config = make_config(company_names={"Acme": "Vendor"})
    text = """
    Hi Acme team,
    Auth: Bearer abc123def456ghi789jkl012345
    Contact: user@example.com, admin@example.com
    """
    result = redact_text(text, config)
    summary = result.summary()

    assert "engagement" in summary  # company name
    assert "pii" in summary  # emails
    assert summary["pii"] == 2  # two emails
    assert "secrets" in summary  # bearer token


def test_length_tracking():
    """Result should track original and redacted lengths."""
    config = make_config(company_names={"Acme Corporation": "X"})
    text = "Acme Corporation is here."
    result = redact_text(text, config)

    assert result.original_length == len(text)
    assert result.redacted_length == len(result.redacted_text)
    assert result.redacted_length < result.original_length  # we made it shorter


# ===========================================================================
# REAL-WORLD INTEGRATION TESTS
# ===========================================================================

def test_burp_xml_style_input():
    """Test redaction against a Burp-style XML export."""
    config = make_config(
        company_names={"Modern Treasury": "Vendor X", "moderntreasury": "vendor-x"},
        domains={"api.moderntreasury.com": "api.vendor-x.example"},
    )

    burp_xml = """<?xml version="1.0"?>
<items>
  <item>
    <url><![CDATA[https://api.moderntreasury.com/v1/payment_orders]]></url>
    <host>api.moderntreasury.com</host>
    <request>
      POST /v1/payment_orders HTTP/1.1
      Host: api.moderntreasury.com
      Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.realsigxxxxxxxxxx
      X-API-Key: sk_test_abc123def456ghi789jklmnop
    </request>
    <response>
      HTTP/1.1 200 OK
      Content-Type: application/json
      {"id": "po_abc123", "organization": "Modern Treasury Test Org"}
    </response>
  </item>
</items>"""

    result = redact_text(burp_xml, config)

    # Should be cleaned of all sensitive details
    assert "moderntreasury" not in result.redacted_text
    assert "Modern Treasury" not in result.redacted_text
    assert "eyJhbGciOiJIUzI1NiJ9" not in result.redacted_text
    assert "sk_test_abc123" not in result.redacted_text

    # But the structure should be preserved
    assert "<?xml" in result.redacted_text
    assert "<items>" in result.redacted_text
    assert "POST /v1/payment_orders" in result.redacted_text
    assert "api.vendor-x.example" in result.redacted_text


def test_json_api_response():
    """Test redaction against a JSON API response."""
    config = make_config(
        company_names={"AcmeCorp": "VendorX"},
        domains={"acme.io": "vendor.example"},
    )

    json_body = '''{
  "user": {
    "email": "jane@acme.io",
    "name": "Jane Smith",
    "company": "AcmeCorp",
    "session_token": "ghs_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890aBcDeFg"
  },
  "credit_card": "4532 1234 5678 9010",
  "id": "f47ac10b-58cc-4372-a567-0e02b2c3d479"
}'''

    result = redact_text(json_body, config)

    # Sensitive things gone
    assert "jane@acme.io" not in result.redacted_text
    assert "AcmeCorp" not in result.redacted_text
    assert "ghs_AbCdEfGhIjKlMnOpQrStUvWxYz" not in result.redacted_text
    assert "4532 1234 5678 9010" not in result.redacted_text

    # JSON structure intact
    assert '"user"' in result.redacted_text
    assert '"email"' in result.redacted_text
    # The UUID stays in safe mode
    assert "f47ac10b" in result.redacted_text


def test_idempotent_redaction():
    """Redacting an already-redacted document should be safe (idempotent)."""
    config = make_config(company_names={"Acme": "Vendor"})
    text = "Hi Acme, email user@example.com"

    first = redact_text(text, config)
    second = redact_text(first.redacted_text, config)

    # Second pass should not find anything new to redact
    # (or at least produce identical output)
    assert first.redacted_text == second.redacted_text


# ===========================================================================
# RUN ALL TESTS
# ===========================================================================

if __name__ == "__main__":
    test_functions = [v for k, v in sorted(globals().items())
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
    print("All redactor tests passed.")
