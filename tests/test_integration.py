"""
End-to-end integration tests.

These tests exercise the entire workflow:
    1. Init a new engagement
    2. Redact a real-looking document
    3. Save the encrypted mapping
    4. Reverse the redaction with the password
    5. Verify round-trip integrity

These are the tests that catch CLI integration bugs and bugs at the
boundaries between modules. The unit tests are necessary but not
sufficient - these are where real-world bugs show up.
"""

import sys
import os
import json
import tempfile
import shutil
import subprocess
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.config import load_engagement, create_template
from lib.redactor import redact_text
from lib.reversibility import build_mapping, save_mapping, load_mapping, deanonymise


SCRIPT_DIR = Path(__file__).parent.parent
REDACT_SCRIPT = SCRIPT_DIR / "redact.py"


def setup_test_env():
    """Create a temporary copy of the redactor with isolated dirs."""
    tmpdir = Path(tempfile.mkdtemp(prefix="redactor_integration_"))
    (tmpdir / "engagements").mkdir()
    (tmpdir / "redacted").mkdir()
    return tmpdir


def teardown_test_env(tmpdir):
    shutil.rmtree(tmpdir, ignore_errors=True)


def run_cli(tmpdir: Path, *args) -> tuple:
    """Invoke the CLI in the temp environment.

    Returns (returncode, stdout, stderr).
    """
    # We can't easily redirect ENGAGEMENTS_DIR since it's resolved from __file__
    # Instead, run from the tmpdir by symlinking redact.py and lib/
    cli_path = tmpdir / "redact.py"
    if not cli_path.exists():
        # Copy the script and lib dir
        shutil.copy(REDACT_SCRIPT, cli_path)
        shutil.copytree(SCRIPT_DIR / "lib", tmpdir / "lib")

    env = os.environ.copy()
    env['PYTHONUNBUFFERED'] = '1'

    result = subprocess.run(
        ["python3", str(cli_path), *args],
        cwd=str(tmpdir),
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    return result.returncode, result.stdout, result.stderr


# ===========================================================================
# CLI WORKFLOW TESTS
# ===========================================================================

def test_init_creates_engagement():
    """--init should create a working engagement directory."""
    tmpdir = setup_test_env()
    try:
        rc, stdout, stderr = run_cli(tmpdir, "--init", "test-client")
        assert rc == 0, f"Init failed: {stderr}"
        assert (tmpdir / "engagements" / "test-client" / "config.yaml").exists()
        # The template should be loadable
        config = load_engagement(tmpdir / "engagements", "test-client")
        assert config.name == "test-client"
    finally:
        teardown_test_env(tmpdir)


def test_init_then_list():
    """--list should show engagements created with --init."""
    tmpdir = setup_test_env()
    try:
        run_cli(tmpdir, "--init", "alpha-client")
        run_cli(tmpdir, "--init", "beta-client")

        rc, stdout, stderr = run_cli(tmpdir, "--list")
        assert rc == 0
        assert "alpha-client" in stdout
        assert "beta-client" in stdout
    finally:
        teardown_test_env(tmpdir)


def test_list_when_empty():
    """--list with no engagements should not crash."""
    tmpdir = setup_test_env()
    try:
        rc, stdout, stderr = run_cli(tmpdir, "--list")
        assert rc == 0
        assert "No engagements" in stdout
    finally:
        teardown_test_env(tmpdir)


def test_redact_simple_document():
    """End-to-end: init engagement, configure it, redact a doc."""
    tmpdir = setup_test_env()
    try:
        # Init
        run_cli(tmpdir, "--init", "test-client")

        # Write a real config
        config_path = tmpdir / "engagements" / "test-client" / "config.yaml"
        config_path.write_text("""
company_names:
  "Test Corp": "Vendor X"
  "TestCorp": "VendorX"

domains:
  "testcorp.com": "vendor-x.example"

default_mode: safe
reversible: false
""")

        # Write input doc
        input_path = tmpdir / "input.txt"
        input_path.write_text("""
Working with Test Corp on their security review.
Contact: jane@testcorp.com
Token: Bearer abc123def456ghi789jklmnop012345xyz
""")

        # Redact (with --no-reversibility to skip password prompt)
        rc, stdout, stderr = run_cli(
            tmpdir, "-e", "test-client", "-i", str(input_path),
            "--no-reversibility"
        )
        assert rc == 0, f"Redaction failed: stdout={stdout!r}, stderr={stderr!r}"

        # Verify output
        output_path = tmpdir / "redacted" / "test-client" / "input.txt"
        assert output_path.exists()
        redacted = output_path.read_text()

        assert "Test Corp" not in redacted
        assert "testcorp.com" not in redacted, \
            "Domain still present"
        assert "jane@testcorp.com" not in redacted
        assert "abc123def456ghi789" not in redacted, \
            "Bearer token not redacted"
        assert "Vendor X" in redacted, "Company replacement missing"
        # Note: vendor-x.example won't appear because the email pattern
        # matches the whole email (including the already-replaced domain)
        # and replaces it with <EMAIL>. That's correct behaviour.
        assert "<EMAIL>" in redacted, "Email should have been redacted"
        assert "<TOKEN>" in redacted, "Bearer token should have been redacted"
    finally:
        teardown_test_env(tmpdir)


def test_redact_with_password_arg():
    """Redaction with reversibility using --password flag."""
    tmpdir = setup_test_env()
    try:
        run_cli(tmpdir, "--init", "test-client")

        config_path = tmpdir / "engagements" / "test-client" / "config.yaml"
        config_path.write_text("""
company_names:
  "Acme Inc": "VendorX"
default_mode: safe
reversible: true
""")

        input_path = tmpdir / "input.txt"
        input_path.write_text("Hello from Acme Inc - email: user@acme.com")

        rc, stdout, stderr = run_cli(
            tmpdir, "-e", "test-client", "-i", str(input_path),
            "--password", "test-password-123"
        )
        assert rc == 0, f"Failed: {stderr}"

        # Mapping file should exist
        mapping_path = tmpdir / "redacted" / "test-client" / "input.txt.mapping"
        assert mapping_path.exists(), "Mapping file not created"

        # Output should be redacted
        output = (tmpdir / "redacted" / "test-client" / "input.txt").read_text()
        assert "Acme Inc" not in output
        assert "user@acme.com" not in output
    finally:
        teardown_test_env(tmpdir)


def test_full_roundtrip():
    """Full workflow: redact, then reverse, verify originals recovered."""
    tmpdir = setup_test_env()
    try:
        run_cli(tmpdir, "--init", "test-client")

        config_path = tmpdir / "engagements" / "test-client" / "config.yaml"
        config_path.write_text("""
company_names:
  "Modern Treasury": "Vendor X"

domains:
  "moderntreasury.com": "vendor-x.example"

default_mode: safe
reversible: true
""")

        original_text = "Testing Modern Treasury at api.moderntreasury.com"
        input_path = tmpdir / "input.txt"
        input_path.write_text(original_text)

        # Redact with password
        rc, stdout, stderr = run_cli(
            tmpdir, "-e", "test-client", "-i", str(input_path),
            "--password", "round-trip-password"
        )
        assert rc == 0, f"Redact failed: {stderr}"

        # Reverse
        redacted_path = tmpdir / "redacted" / "test-client" / "input.txt"
        restored_path = tmpdir / "restored.txt"

        rc, stdout, stderr = run_cli(
            tmpdir, "--reverse", str(redacted_path),
            "--password", "round-trip-password",
            "--output", str(restored_path)
        )
        assert rc == 0, f"Reverse failed: {stderr}"

        restored = restored_path.read_text()
        assert restored == original_text, \
            f"Round-trip failed:\n  Original:  {original_text!r}\n  Restored:  {restored!r}"
    finally:
        teardown_test_env(tmpdir)


def test_reverse_wrong_password():
    """Reversing with wrong password should fail gracefully."""
    tmpdir = setup_test_env()
    try:
        run_cli(tmpdir, "--init", "test-client")
        config_path = tmpdir / "engagements" / "test-client" / "config.yaml"
        config_path.write_text("""
company_names:
  "Acme": "Vendor"
default_mode: safe
reversible: true
""")

        input_path = tmpdir / "input.txt"
        input_path.write_text("Hello Acme")

        run_cli(tmpdir, "-e", "test-client", "-i", str(input_path),
                "--password", "correct-password")

        rc, stdout, stderr = run_cli(
            tmpdir, "--reverse",
            str(tmpdir / "redacted" / "test-client" / "input.txt"),
            "--password", "WRONG-password"
        )
        assert rc != 0, "Should have failed with wrong password"
        assert "decrypt" in stderr.lower() or "wrong" in stderr.lower()
    finally:
        teardown_test_env(tmpdir)


def test_mode_override_on_cli():
    """--mode on CLI should override config default."""
    tmpdir = setup_test_env()
    try:
        run_cli(tmpdir, "--init", "test-client")
        config_path = tmpdir / "engagements" / "test-client" / "config.yaml"
        config_path.write_text("default_mode: safe")

        input_path = tmpdir / "input.txt"
        # UUID is only redacted in paranoid mode
        input_path.write_text("ID: f47ac10b-58cc-4372-a567-0e02b2c3d479")

        # Safe mode: UUID should remain
        rc, _, _ = run_cli(tmpdir, "-e", "test-client", "-i", str(input_path),
                           "-m", "safe", "--no-reversibility",
                           "-o", str(tmpdir / "safe-out.txt"))
        safe_output = (tmpdir / "safe-out.txt").read_text()
        assert "f47ac10b" in safe_output, "Safe mode should keep UUID"

        # Paranoid mode: UUID should be redacted
        rc, _, _ = run_cli(tmpdir, "-e", "test-client", "-i", str(input_path),
                           "-m", "paranoid", "--no-reversibility",
                           "-o", str(tmpdir / "paranoid-out.txt"))
        paranoid_output = (tmpdir / "paranoid-out.txt").read_text()
        assert "f47ac10b" not in paranoid_output, "Paranoid mode should redact UUID"
        assert "<UUID>" in paranoid_output
    finally:
        teardown_test_env(tmpdir)


def test_audit_log_creation():
    """--audit should create a JSON audit log."""
    tmpdir = setup_test_env()
    try:
        run_cli(tmpdir, "--init", "test-client")
        config_path = tmpdir / "engagements" / "test-client" / "config.yaml"
        config_path.write_text("""
company_names:
  "Acme": "Vendor"
default_mode: safe
reversible: false
""")

        input_path = tmpdir / "input.txt"
        input_path.write_text("Acme and user@example.com")

        rc, _, stderr = run_cli(
            tmpdir, "-e", "test-client", "-i", str(input_path),
            "--audit", "--no-reversibility"
        )
        assert rc == 0, f"Failed: {stderr}"

        audit_path = tmpdir / "redacted" / "test-client" / "input.txt.audit.json"
        assert audit_path.exists(), "Audit log not created"

        audit = json.loads(audit_path.read_text())
        assert "events" in audit
        assert len(audit["events"]) >= 2  # company + email
        assert audit["engagement"] == "test-client"
        # Audit should NOT contain original text
        audit_str = json.dumps(audit)
        assert "Acme" not in audit_str
        assert "user@example.com" not in audit_str
    finally:
        teardown_test_env(tmpdir)


def test_burp_xml_realistic():
    """Realistic test: redact a Burp-style XML export."""
    tmpdir = setup_test_env()
    try:
        run_cli(tmpdir, "--init", "burp-test")
        config_path = tmpdir / "engagements" / "burp-test" / "config.yaml"
        config_path.write_text("""
company_names:
  "Modern Treasury": "Vendor X"
  "ModernTreasury": "VendorX"
  "moderntreasury": "vendor-x"

domains:
  "moderntreasury.com": "vendor-x.example"
  "api.moderntreasury.com": "api.vendor-x.example"

default_mode: safe
reversible: false
""")

        burp_xml = """<?xml version="1.0"?>
<items burpVersion="2024.5.1" exportTime="Tue May 22 2026 10:00:00 GMT+0930">
  <item>
    <time>Tue May 22 2026 10:00:00 GMT+0930</time>
    <url><![CDATA[https://api.moderntreasury.com/v1/payment_orders]]></url>
    <host ip="52.84.124.99">api.moderntreasury.com</host>
    <port>443</port>
    <method><![CDATA[POST]]></method>
    <request base64="false"><![CDATA[POST /v1/payment_orders HTTP/1.1
Host: api.moderntreasury.com
Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.signatureXXXXXXXXXXXXXXX
Content-Type: application/json
X-API-Key: ak_test_abcdefghijklmnop12345678

{"organization":"Modern Treasury Sandbox","amount":1000}
]]></request>
    <response base64="false"><![CDATA[HTTP/1.1 200 OK
Set-Cookie: session=abc123def456ghi789jkl0123456; HttpOnly
Content-Type: application/json

{"id":"po_xyz","status":"pending","email":"test@moderntreasury.com"}
]]></response>
  </item>
</items>"""

        input_path = tmpdir / "burp-export.xml"
        input_path.write_text(burp_xml)

        rc, stdout, stderr = run_cli(
            tmpdir, "-e", "burp-test", "-i", str(input_path),
            "--no-reversibility", "-v"
        )
        assert rc == 0, f"Failed: stdout={stdout}, stderr={stderr}"

        output = (tmpdir / "redacted" / "burp-test" / "burp-export.xml").read_text()

        # Sensitive items should all be redacted
        assert "moderntreasury" not in output.lower(), \
            "Company name still present"
        assert "eyJhbGciOiJIUzI1NiJ9" not in output, "JWT not redacted"
        assert "ak_test_abcdefghij" not in output, "API key not redacted"
        assert "test@moderntreasury.com" not in output, "Email not redacted"
        assert "abc123def456ghi789jkl0123456" not in output, \
            "Session cookie not redacted"

        # XML structure should remain valid-ish
        assert "<?xml" in output
        assert "<items" in output
        assert "</items>" in output
        assert "POST" in output

        # Replacements should be present
        assert "vendor-x" in output.lower()
        assert "<JWT>" in output
        assert "<EMAIL>" in output
    finally:
        teardown_test_env(tmpdir)


def test_missing_engagement_error():
    """Referencing a non-existent engagement should fail clearly."""
    tmpdir = setup_test_env()
    try:
        input_path = tmpdir / "input.txt"
        input_path.write_text("Hello")

        rc, stdout, stderr = run_cli(
            tmpdir, "-e", "nonexistent", "-i", str(input_path),
            "--no-reversibility"
        )
        assert rc != 0
        assert "not found" in stderr.lower() or "not found" in stdout.lower()
    finally:
        teardown_test_env(tmpdir)


def test_missing_input_file():
    """Non-existent input file should fail clearly."""
    tmpdir = setup_test_env()
    try:
        run_cli(tmpdir, "--init", "test-client")
        rc, stdout, stderr = run_cli(
            tmpdir, "-e", "test-client", "-i", "/tmp/does-not-exist-xxxx.txt",
            "--no-reversibility"
        )
        assert rc != 0
        assert "not found" in stderr.lower()
    finally:
        teardown_test_env(tmpdir)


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
    print("All integration tests passed.")
