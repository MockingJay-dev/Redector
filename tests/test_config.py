"""Tests for the engagement config loader."""

import sys
import os
import shutil
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from lib.config import (
    load_engagement, list_engagements, create_template,
    ConfigError, EngagementConfig
)


def setup_temp_engagements():
    """Create a temp directory with sample engagements."""
    tmpdir = Path(tempfile.mkdtemp(prefix="redactor_test_"))
    engagements = tmpdir / "engagements"
    engagements.mkdir()
    return tmpdir, engagements


def teardown_temp(tmpdir):
    """Clean up temp directory."""
    shutil.rmtree(tmpdir, ignore_errors=True)


def write_config(engagements_dir: Path, name: str, content: str):
    """Helper to create a test engagement with given config content."""
    eng_dir = engagements_dir / name
    eng_dir.mkdir(exist_ok=True)
    (eng_dir / "config.yaml").write_text(content)


# ===========================================================================
# BASIC LOADING TESTS
# ===========================================================================

def test_load_minimal_config():
    """A config with just company_names should load."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        write_config(engagements, "test-eng", """
company_names:
  "Acme Corp": "Vendor X"
""")
        config = load_engagement(engagements, "test-eng")
        assert config.name == "test-eng"
        assert config.company_names == {"Acme Corp": "Vendor X"}
        assert config.default_mode == "safe"  # default
        assert config.reversible is True  # default
    finally:
        teardown_temp(tmpdir)


def test_load_full_config():
    """A complete config should populate all fields."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        write_config(engagements, "full-eng", """
company_names:
  "Acme Corp": "Vendor X"
  "AcmeCorp": "VendorX"

domains:
  "acme.com": "vendor-x.example"
  "api.acme.com": "api.vendor-x.example"

custom_patterns:
  - name: internal_id
    pattern: 'ACME-[0-9]+'
    replacement: '<INTERNAL_ID>'

default_mode: strict
reversible: false
notes: Test engagement notes here
""")
        config = load_engagement(engagements, "full-eng")
        assert config.name == "full-eng"
        assert len(config.company_names) == 2
        assert len(config.domains) == 2
        assert len(config.custom_patterns) == 1
        assert config.custom_patterns[0]["name"] == "internal_id"
        assert config.default_mode == "strict"
        assert config.reversible is False
        assert "Test engagement notes" in config.notes
    finally:
        teardown_temp(tmpdir)


def test_company_names_as_list():
    """company_names as a list should auto-generate placeholders."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        write_config(engagements, "list-eng", """
company_names:
  - Acme Corp
  - AcmeCorp
  - acme_corp
""")
        config = load_engagement(engagements, "list-eng")
        assert len(config.company_names) == 3
        # All values should be auto-generated placeholders
        for k, v in config.company_names.items():
            assert v.startswith("<COMPANY_NAME") and v.endswith(">")
    finally:
        teardown_temp(tmpdir)


# ===========================================================================
# ERROR HANDLING TESTS
# ===========================================================================

def test_missing_engagement_raises():
    """Loading a non-existent engagement should raise."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        try:
            load_engagement(engagements, "nonexistent")
            assert False, "Should have raised ConfigError"
        except ConfigError as e:
            assert "not found" in str(e).lower()
    finally:
        teardown_temp(tmpdir)


def test_missing_config_file_raises():
    """Engagement dir without config.yaml should raise."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        (engagements / "no-config").mkdir()
        try:
            load_engagement(engagements, "no-config")
            assert False, "Should have raised ConfigError"
        except ConfigError as e:
            assert "config" in str(e).lower()
    finally:
        teardown_temp(tmpdir)


def test_invalid_mode_raises():
    """Invalid default_mode should raise."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        write_config(engagements, "bad-mode", """
default_mode: ultra-paranoid
""")
        try:
            load_engagement(engagements, "bad-mode")
            assert False, "Should have raised ConfigError"
        except ConfigError as e:
            assert "mode" in str(e).lower()
    finally:
        teardown_temp(tmpdir)


def test_invalid_regex_raises():
    """Custom pattern with invalid regex should raise."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        write_config(engagements, "bad-regex", """
custom_patterns:
  - name: broken
    pattern: '[unclosed'
    replacement: '<X>'
""")
        try:
            load_engagement(engagements, "bad-regex")
            assert False, "Should have raised ConfigError"
        except ConfigError as e:
            assert "regex" in str(e).lower() or "invalid" in str(e).lower()
    finally:
        teardown_temp(tmpdir)


def test_missing_custom_pattern_fields():
    """Custom pattern missing required fields should raise."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        write_config(engagements, "incomplete", """
custom_patterns:
  - name: missing_pattern
""")
        try:
            load_engagement(engagements, "incomplete")
            assert False, "Should have raised ConfigError"
        except ConfigError as e:
            assert "missing" in str(e).lower()
    finally:
        teardown_temp(tmpdir)


# ===========================================================================
# LISTING & TEMPLATE TESTS
# ===========================================================================

def test_list_engagements():
    """list_engagements should return only directories with config.yaml."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        write_config(engagements, "engagement-a", "company_names:\n  X: Y")
        write_config(engagements, "engagement-b", "company_names:\n  X: Y")
        # Create a dir without config - should not appear
        (engagements / "no-config-dir").mkdir()

        found = list_engagements(engagements)
        assert "engagement-a" in found
        assert "engagement-b" in found
        assert "no-config-dir" not in found
    finally:
        teardown_temp(tmpdir)


def test_list_engagements_empty_dir():
    """list_engagements should handle missing/empty directory gracefully."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        found = list_engagements(engagements)
        assert found == []
    finally:
        teardown_temp(tmpdir)


def test_create_template():
    """create_template should produce a loadable config."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        path = create_template(engagements, "new-eng")
        assert path.exists()
        assert path.name == "config.yaml"
        # The template should be loadable (won't redact much, but valid)
        config = load_engagement(engagements, "new-eng")
        assert config.name == "new-eng"
    finally:
        teardown_temp(tmpdir)


def test_create_template_duplicate():
    """Creating a template for an existing engagement should fail."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        create_template(engagements, "dupe")
        try:
            create_template(engagements, "dupe")
            assert False, "Should have raised ConfigError"
        except ConfigError as e:
            assert "exists" in str(e).lower()
    finally:
        teardown_temp(tmpdir)


# ===========================================================================
# YAML PARSING EDGE CASES
# ===========================================================================

def test_comments_ignored():
    """Comments in YAML should not affect parsing."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        write_config(engagements, "with-comments", """
# This is a comment
company_names:
  # Comment between entries
  "Acme": "Vendor"  # Trailing comment
""")
        config = load_engagement(engagements, "with-comments")
        assert config.company_names == {"Acme": "Vendor"}
    finally:
        teardown_temp(tmpdir)


def test_quoted_strings():
    """Quoted strings should be parsed correctly."""
    tmpdir, engagements = setup_temp_engagements()
    try:
        write_config(engagements, "quoted", """
company_names:
  "Has Spaces": "Replacement"
  'Single Quotes': 'Another Replacement'
""")
        config = load_engagement(engagements, "quoted")
        assert config.company_names["Has Spaces"] == "Replacement"
        assert config.company_names["Single Quotes"] == "Another Replacement"
    finally:
        teardown_temp(tmpdir)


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
    print("All config tests passed.")
