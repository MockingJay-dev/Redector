"""Tests for the reversibility module."""

import sys
import os
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.reversibility import (
    derive_key, build_mapping, save_mapping, load_mapping,
    deanonymise, ReversibilityError
)
from lib.redactor import RedactionEvent


# ===========================================================================
# KEY DERIVATION
# ===========================================================================

def test_derive_key_consistent():
    """Same password + salt should produce same key."""
    salt = b"\x00" * 16
    key1 = derive_key("hunter2", salt)
    key2 = derive_key("hunter2", salt)
    assert key1 == key2


def test_derive_key_different_passwords():
    """Different passwords should produce different keys."""
    salt = b"\x00" * 16
    key1 = derive_key("password1", salt)
    key2 = derive_key("password2", salt)
    assert key1 != key2


def test_derive_key_different_salts():
    """Different salts should produce different keys (same password)."""
    key1 = derive_key("hunter2", b"\x00" * 16)
    key2 = derive_key("hunter2", b"\x01" * 16)
    assert key1 != key2


def test_derive_key_empty_password_raises():
    """Empty password should raise."""
    try:
        derive_key("", b"\x00" * 16)
        assert False, "Should have raised"
    except ReversibilityError:
        pass


# ===========================================================================
# MAPPING BUILD
# ===========================================================================

def test_build_mapping_basic():
    """build_mapping should group originals by replacement, in event order, with duplicates preserved."""
    events = [
        RedactionEvent("company:Acme", "engagement", "Acme", "Vendor", 0),
        RedactionEvent("company:Acme", "engagement", "Acme", "Vendor", 50),
        RedactionEvent("email", "pii", "user@example.com", "<EMAIL>", 100),
    ]

    mapping = build_mapping(events)
    # Both "Acme" events should appear (not deduplicated, for round-trip correctness)
    assert mapping["Vendor"] == ["Acme", "Acme"]
    assert mapping["<EMAIL>"] == ["user@example.com"]


def test_build_mapping_multiple_originals():
    """Multiple distinct originals can share a replacement (e.g. JWTs)."""
    events = [
        RedactionEvent("jwt", "secrets", "eyJ1.aaa.bbb", "<JWT>", 0),
        RedactionEvent("jwt", "secrets", "eyJ2.ccc.ddd", "<JWT>", 100),
        RedactionEvent("email", "pii", "a@example.com", "<EMAIL>", 200),
        RedactionEvent("email", "pii", "b@example.com", "<EMAIL>", 300),
    ]

    mapping = build_mapping(events)
    assert len(mapping["<JWT>"]) == 2
    assert "eyJ1.aaa.bbb" in mapping["<JWT>"]
    assert "eyJ2.ccc.ddd" in mapping["<JWT>"]


def test_build_mapping_skips_null_originals():
    """Events with original=None (when keep_originals=False) should be skipped."""
    events = [
        RedactionEvent("company:Acme", "engagement", "Acme", "Vendor", 0),
        RedactionEvent("email", "pii", None, "<EMAIL>", 100),
    ]

    mapping = build_mapping(events)
    assert "Vendor" in mapping
    assert "<EMAIL>" not in mapping  # Was null


# ===========================================================================
# SAVE / LOAD CYCLE
# ===========================================================================

def test_save_load_cycle():
    """Saving and loading with the same password should round-trip."""
    mapping = {
        "Vendor X": ["Acme Corp", "AcmeCorp"],
        "<EMAIL>": ["user@example.com"],
        "<JWT>": ["eyJ.aaa.bbb"],
    }

    with tempfile.NamedTemporaryFile(suffix=".mapping", delete=False) as f:
        path = Path(f.name)

    try:
        save_mapping(mapping, path, "test-password-123")
        loaded = load_mapping(path, "test-password-123")
        assert loaded == mapping
    finally:
        path.unlink(missing_ok=True)


def test_wrong_password_fails():
    """Wrong password should raise ReversibilityError, not crash."""
    mapping = {"Vendor": ["Acme"]}

    with tempfile.NamedTemporaryFile(suffix=".mapping", delete=False) as f:
        path = Path(f.name)

    try:
        save_mapping(mapping, path, "correct-password")
        try:
            load_mapping(path, "wrong-password")
            assert False, "Should have raised"
        except ReversibilityError as e:
            assert "decrypt" in str(e).lower() or "wrong password" in str(e).lower()
    finally:
        path.unlink(missing_ok=True)


def test_missing_file_raises():
    """Loading a non-existent mapping file should raise."""
    try:
        load_mapping(Path("/tmp/does-not-exist-xxxxx.mapping"), "any-password")
        assert False, "Should have raised"
    except ReversibilityError as e:
        assert "not found" in str(e).lower()


def test_corrupt_file_raises():
    """Loading garbage data should raise gracefully."""
    with tempfile.NamedTemporaryFile(suffix=".mapping", delete=False) as f:
        f.write(b"this is not encrypted data" * 10)
        path = Path(f.name)

    try:
        try:
            load_mapping(path, "any-password")
            assert False, "Should have raised"
        except ReversibilityError:
            pass  # Expected
    finally:
        path.unlink(missing_ok=True)


def test_truncated_file_raises():
    """Truncated file (smaller than salt) should raise gracefully."""
    with tempfile.NamedTemporaryFile(suffix=".mapping", delete=False) as f:
        f.write(b"x")  # Way too small
        path = Path(f.name)

    try:
        try:
            load_mapping(path, "any-password")
            assert False, "Should have raised"
        except ReversibilityError:
            pass  # Expected
    finally:
        path.unlink(missing_ok=True)


# ===========================================================================
# DEANONYMISE
# ===========================================================================

def test_deanonymise_simple():
    """Basic round-trip restoration."""
    mapping = {
        "Vendor X": ["Acme Corp"],
        "<EMAIL>": ["user@example.com"],
    }
    redacted = "Hi Vendor X team, contact <EMAIL>"
    restored = deanonymise(redacted, mapping)
    assert restored == "Hi Acme Corp team, contact user@example.com"


def test_deanonymise_longer_replacements_first():
    """Longer replacements should be restored first to avoid corruption."""
    # If "<X>" and "<X_LONG>" both in mapping, the longer one must go first
    mapping = {
        "<X_LONG>": ["full_secret"],
        "<X>": ["short_secret"],
    }
    redacted = "Got <X> and <X_LONG> here"
    restored = deanonymise(redacted, mapping)
    assert "short_secret" in restored
    assert "full_secret" in restored
    # Critically: <X> in <X_LONG> shouldn't get replaced first and corrupt things


def test_deanonymise_multiple_originals():
    """When multiple originals share a replacement, best-effort restoration."""
    mapping = {
        "<JWT>": ["eyJ1.aaa.bbb", "eyJ2.ccc.ddd"],
    }
    redacted = "Token 1: <JWT> and token 2: <JWT>"
    restored = deanonymise(redacted, mapping)
    # Both originals should appear somewhere (best-effort, not perfect)
    assert "eyJ1.aaa.bbb" in restored
    assert "eyJ2.ccc.ddd" in restored


def test_deanonymise_repeated_same_original():
    """When the same original appears multiple times, all occurrences should be restored.

    This is the bug found in independent testing: an email appearing 3 times
    in a document was deduplicated in the mapping, so only 2 of 3 placeholders
    were restored. Build_mapping no longer deduplicates - originals appear once
    per event.
    """
    # Simulate the situation from independent testing: 3 placeholders, 2
    # distinct originals where one appears twice
    mapping = {
        "<EMAIL>": [
            "attacker@example.com",
            "attacker@example.com",
            "jiae@mockingjay-studio.com",
        ],
    }
    redacted = '<EMAIL> first, <EMAIL> second, <EMAIL> third'
    restored = deanonymise(redacted, mapping)
    expected = 'attacker@example.com first, attacker@example.com second, jiae@mockingjay-studio.com third'
    assert restored == expected, f"Expected {expected!r}, got {restored!r}"


def test_deanonymise_no_matches():
    """If nothing matches, output equals input."""
    mapping = {"Vendor": ["Acme"]}
    redacted = "Nothing to deanonymise here"
    restored = deanonymise(redacted, mapping)
    assert restored == redacted


def test_deanonymise_empty_mapping():
    """Empty mapping should leave text unchanged."""
    redacted = "Some text"
    restored = deanonymise(redacted, {})
    assert restored == redacted


# ===========================================================================
# SECURITY PROPERTIES
# ===========================================================================

def test_mapping_file_does_not_contain_plaintext():
    """The saved mapping file should not contain plaintext originals."""
    mapping = {
        "Vendor X": ["TopSecretCompanyName"],
    }

    with tempfile.NamedTemporaryFile(suffix=".mapping", delete=False) as f:
        path = Path(f.name)

    try:
        save_mapping(mapping, path, "strong-password")
        # Read raw file content
        content = path.read_bytes()
        # The plaintext should not appear in the encrypted file
        assert b"TopSecretCompanyName" not in content
        assert b"Vendor X" not in content
    finally:
        path.unlink(missing_ok=True)


def test_different_salts_per_save():
    """Saving the same mapping twice should produce different files."""
    mapping = {"Vendor": ["Acme"]}

    with tempfile.NamedTemporaryFile(suffix=".mapping", delete=False) as f1:
        path1 = Path(f1.name)
    with tempfile.NamedTemporaryFile(suffix=".mapping", delete=False) as f2:
        path2 = Path(f2.name)

    try:
        save_mapping(mapping, path1, "same-password")
        save_mapping(mapping, path2, "same-password")

        # Files should differ (different random salts)
        assert path1.read_bytes() != path2.read_bytes()

        # But both decrypt to same result
        assert load_mapping(path1, "same-password") == load_mapping(path2, "same-password")
    finally:
        path1.unlink(missing_ok=True)
        path2.unlink(missing_ok=True)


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
    print("All reversibility tests passed.")
