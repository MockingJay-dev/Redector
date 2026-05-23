"""
Reversibility - encrypted storage of redaction mappings.

When the user wants to keep a way to deanonymise their own copies of
redacted documents (useful for analysis sessions where you need to map
a redacted finding back to the real endpoint, but you don't want the
original document sitting around in plaintext), the redactor stores a
password-encrypted mapping file.

The mapping file is JSON encrypted with Fernet (AES-128-CBC + HMAC-SHA256).
The encryption key is derived from a password using PBKDF2-HMAC-SHA256
with a high iteration count.

Security notes:
    - Even if the mapping file leaks, an attacker needs the password
    - Passwords should be strong (the tool warns on short passwords)
    - Mapping files contain enough info to deanonymise the document,
      so they're as sensitive as the original. Treat accordingly.
    - The PBKDF2 iteration count (600,000) is OWASP 2023 guidance.
      It costs ~0.5s per derivation - acceptable for interactive use,
      expensive for offline cracking.

Usage:
    # After redacting:
    save_mapping(mapping_dict, "doc_redacted.txt.mapping", password)

    # To deanonymise later:
    mapping = load_mapping("doc_redacted.txt.mapping", password)
    original_text = deanonymise(redacted_text, mapping)
"""

import base64
import json
import os
import getpass
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# PBKDF2 iteration count - OWASP 2023 minimum is 600k for PBKDF2-HMAC-SHA256
PBKDF2_ITERATIONS = 600_000

# Salt is stored alongside the encrypted data
SALT_LENGTH = 16


class ReversibilityError(Exception):
    """Raised when reversibility operations fail."""
    pass


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible key from a password and salt.

    Uses PBKDF2-HMAC-SHA256 with a high iteration count.

    Args:
        password: User-provided password.
        salt: Random salt (16 bytes recommended).

    Returns:
        URL-safe base64-encoded 32-byte key suitable for Fernet.
    """
    if not password:
        raise ReversibilityError("Password cannot be empty")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = kdf.derive(password.encode('utf-8'))
    return base64.urlsafe_b64encode(key)


def build_mapping(events: list) -> dict:
    """Build a mapping dict from redaction events.

    Args:
        events: List of RedactionEvent objects with originals populated.

    Returns:
        Dict mapping {replacement: [list of originals in event order]}.

    Important: We do NOT deduplicate originals. Each event becomes one
    entry in the list, in event order. This preserves position information
    so that round-trip restoration can replace placeholders in order.

    If the same email "user@example.com" appears 3 times in a document,
    the mapping will have ["user@example.com", "user@example.com",
    "user@example.com"] - three entries. This costs a few bytes per
    duplicate but enables perfect round-trip restoration when originals
    and placeholders are in the same order.
    """
    mapping = {}
    for event in events:
        if event.original is None:
            continue  # Skip events where original wasn't kept
        replacement = event.replacement
        if replacement not in mapping:
            mapping[replacement] = []
        mapping[replacement].append(event.original)
    return mapping


def save_mapping(mapping: dict, output_path: Path, password: str) -> None:
    """Encrypt and save a mapping to disk.

    Args:
        mapping: The mapping dict from build_mapping().
        output_path: Where to write the .mapping file.
        password: Password used to derive the encryption key.

    The file format is:
        [16 bytes salt][Fernet token containing JSON-encoded mapping]
    """
    if not password:
        raise ReversibilityError("Password required to save mapping")

    if len(password) < 8:
        # Just a warning, not an error - the user might have reasons
        print(f"  WARNING: password is only {len(password)} chars. "
              f"Recommended minimum: 12 chars.")

    salt = os.urandom(SALT_LENGTH)
    key = derive_key(password, salt)
    cipher = Fernet(key)

    mapping_json = json.dumps(mapping, ensure_ascii=False, indent=2)
    encrypted = cipher.encrypt(mapping_json.encode('utf-8'))

    # Write salt + encrypted blob
    with open(output_path, 'wb') as f:
        f.write(salt)
        f.write(encrypted)


def load_mapping(input_path: Path, password: str) -> dict:
    """Load and decrypt a mapping from disk.

    Args:
        input_path: Path to the .mapping file.
        password: Password used when the file was saved.

    Returns:
        The decrypted mapping dict.

    Raises:
        ReversibilityError: If password is wrong or file is corrupt.
    """
    if not input_path.exists():
        raise ReversibilityError(f"Mapping file not found: {input_path}")

    with open(input_path, 'rb') as f:
        data = f.read()

    if len(data) < SALT_LENGTH + 1:
        raise ReversibilityError(f"Mapping file too small: {input_path}")

    salt = data[:SALT_LENGTH]
    encrypted = data[SALT_LENGTH:]

    key = derive_key(password, salt)
    cipher = Fernet(key)

    try:
        mapping_json = cipher.decrypt(encrypted).decode('utf-8')
    except InvalidToken:
        raise ReversibilityError(
            "Could not decrypt mapping - wrong password or corrupt file"
        )

    return json.loads(mapping_json)


def deanonymise(redacted_text: str, mapping: dict) -> str:
    """Reverse a redaction using the mapping.

    Args:
        redacted_text: The redacted document.
        mapping: Mapping dict from build_mapping().

    Returns:
        Best-effort restoration of the original text.

    Algorithm:
        For each replacement in the mapping, iterate through the originals
        in event order. Replace the first remaining occurrence of the
        replacement with each original in turn. This preserves order: the
        first <EMAIL> placeholder gets the first original email, the
        second placeholder gets the second original, etc.

        Replacements are processed longest-first to handle the case where
        one replacement is a substring of another (e.g. <X> and <X_LONG>).

    Limitations (best-effort):
        - If the redacted text was edited after redaction (placeholders
          added or removed), restoration may misalign.
        - If patterns were applied in a way that changed document length
          dramatically, restoration positions may drift.
        - For perfect round-trip, keep the original document. This
          function is for analysis convenience.
    """
    result = redacted_text
    # Process longer replacements first to handle overlap.
    sorted_replacements = sorted(mapping.keys(), key=lambda x: -len(x))

    for replacement in sorted_replacements:
        originals = mapping[replacement]
        if not originals:
            continue

        # Replace each occurrence in order, one at a time.
        # Using count=1 ensures we replace the first remaining instance
        # with each original. This preserves the order of the document.
        for original in originals:
            result = result.replace(replacement, original, 1)

    return result


def prompt_password(prompt: str = "Mapping password: ") -> str:
    """Prompt the user for a password without echoing to terminal.

    Uses getpass when available. Falls back to input() on platforms
    where getpass doesn't work properly.
    """
    try:
        return getpass.getpass(prompt)
    except (KeyboardInterrupt, EOFError):
        raise ReversibilityError("Password entry cancelled")
    except Exception:
        # Some terminals don't support getpass - fall back with warning
        print("  WARNING: terminal doesn't support hidden input, "
              "password will be visible")
        return input(prompt)
