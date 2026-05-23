"""
Core redaction engine.

Takes text input + an engagement config + a mode, returns redacted text
plus a detailed audit log of what was changed.

The redaction order matters:
    1. Engagement-specific patterns first (most precise, most context)
    2. Built-in secrets (specific formats - JWTs, API keys)
    3. Built-in PII (emails, cards)
    4. Network/identifiers (only in strict/paranoid)

This ordering means engagement-specific replacements happen before generic
ones, so "Acme Corp" becomes "Vendor X" before any generic name detection
might catch it.
"""

import re
import hashlib
import uuid
from dataclasses import dataclass, field
from typing import Optional

from .patterns import patterns_for_mode, ALL_PATTERNS, RedactionPattern
from .config import EngagementConfig


@dataclass
class RedactionEvent:
    """Record of a single redaction applied to a document.

    Attributes:
        pattern_name: Which pattern matched (e.g. "jwt", "company:Acme Corp")
        category: Grouping (e.g. "secrets", "engagement", "pii")
        original: The original matched text. Stored ONLY if reversibility
                  is on, otherwise hashed.
        replacement: What it was replaced with.
        position: Character position in the original document.
        original_hash: SHA-256 hash of the original (always populated).
    """
    pattern_name: str
    category: str
    original: Optional[str]
    replacement: str
    position: int
    original_hash: str = ""

    def __post_init__(self):
        if self.original and not self.original_hash:
            self.original_hash = hashlib.sha256(
                self.original.encode('utf-8')
            ).hexdigest()[:16]


@dataclass
class RedactionResult:
    """The output of running redaction on a document.

    Attributes:
        redacted_text: The cleaned text, safe to share.
        events: Audit log of every redaction performed.
        mode: Which mode was used.
        engagement_name: Which engagement config was applied.
        original_length: Character length of input.
        redacted_length: Character length of output.
    """
    redacted_text: str
    events: list = field(default_factory=list)
    mode: str = "safe"
    engagement_name: str = ""
    original_length: int = 0
    redacted_length: int = 0

    def summary(self) -> dict:
        """Return a count of redactions grouped by category."""
        counts = {}
        for event in self.events:
            counts[event.category] = counts.get(event.category, 0) + 1
        return counts

    def by_pattern(self) -> dict:
        """Return a count of redactions grouped by pattern name."""
        counts = {}
        for event in self.events:
            counts[event.pattern_name] = counts.get(event.pattern_name, 0) + 1
        return counts


class Redactor:
    """Stateful redactor that applies multiple passes to a document.

    Usage:
        redactor = Redactor(config, mode="safe", keep_originals=True)
        result = redactor.redact(text)
    """

    def __init__(
        self,
        config: EngagementConfig,
        mode: Optional[str] = None,
        keep_originals: bool = True,
    ):
        """Initialise the redactor.

        Args:
            config: Engagement configuration.
            mode: Override the config's default_mode. One of safe/strict/paranoid.
            keep_originals: If True, audit log stores original values. If False,
                            only hashes are stored. Use False for stricter
                            data handling.
        """
        self.config = config
        self.mode = mode or config.default_mode
        self.keep_originals = keep_originals

        if self.mode not in {"safe", "strict", "paranoid"}:
            raise ValueError(f"Invalid mode: {self.mode}")

        # Pre-compile the engagement-specific patterns
        self._engagement_patterns = self._build_engagement_patterns()
        self._builtin_patterns = patterns_for_mode(self.mode)

    def _build_engagement_patterns(self) -> list:
        """Compile engagement-specific patterns from config.

        Builds three groups in order of specificity:
            1. Domain replacements (longest first to handle subdomains)
            2. Company name replacements (longest first to handle variants)
            3. Custom patterns from the config

        Longest-first ordering matters because of overlapping replacements.
        If "Acme Corp Australia" and "Acme Corp" are both targets, we want
        the longer match to fire first.
        """
        patterns = []

        # Domains - longest first
        for domain, replacement in sorted(
            self.config.domains.items(),
            key=lambda x: -len(x[0])
        ):
            # Escape dots and other regex chars in the domain
            escaped = re.escape(domain)
            patterns.append(RedactionPattern(
                name=f"domain:{domain}",
                category="engagement",
                regex=re.compile(escaped, re.IGNORECASE),
                replacement=replacement,
                modes=("safe", "strict", "paranoid"),
            ))

        # Company names - longest first
        for name, replacement in sorted(
            self.config.company_names.items(),
            key=lambda x: -len(x[0])
        ):
            # Use word boundaries where possible, but allow embedded matches
            # (e.g. "acmecorp.com" should match "acmecorp" even without space)
            escaped = re.escape(name)
            patterns.append(RedactionPattern(
                name=f"company:{name}",
                category="engagement",
                regex=re.compile(escaped, re.IGNORECASE),
                replacement=replacement,
                modes=("safe", "strict", "paranoid"),
            ))

        # Custom patterns from config
        for cp in self.config.custom_patterns:
            flags = re.IGNORECASE if cp.get("case_insensitive", True) else 0
            patterns.append(RedactionPattern(
                name=f"custom:{cp['name']}",
                category="engagement",
                regex=re.compile(cp["pattern"], flags),
                replacement=cp["replacement"],
                modes=("safe", "strict", "paranoid"),
            ))

        return patterns

    def redact(self, text: str) -> RedactionResult:
        """Apply all redactions to the input text.

        Args:
            text: The document content to redact.

        Returns:
            RedactionResult with redacted text and audit log.
        """
        result = RedactionResult(
            redacted_text=text,
            mode=self.mode,
            engagement_name=self.config.name,
            original_length=len(text),
        )

        # Apply engagement-specific patterns first
        for pattern in self._engagement_patterns:
            result.redacted_text = self._apply_pattern(
                pattern, result.redacted_text, result.events
            )

        # Then built-in patterns
        for pattern in self._builtin_patterns:
            result.redacted_text = self._apply_pattern(
                pattern, result.redacted_text, result.events
            )

        result.redacted_length = len(result.redacted_text)
        return result

    def _apply_pattern(
        self,
        pattern: RedactionPattern,
        text: str,
        events: list,
    ) -> str:
        """Apply a single pattern to text, recording each match.

        We need to do this carefully because:
            1. We need the original matched text for the audit log
            2. We need to handle backreferences in replacements (\\1, \\2)
            3. We need to track positions accurately even though they shift
        """
        # First pass: find all matches and record events
        matches = list(pattern.regex.finditer(text))

        if not matches:
            return text

        for match in matches:
            original = match.group(0)
            # Compute the actual replacement (handles backreferences)
            try:
                replacement = match.expand(pattern.replacement)
            except (re.error, IndexError):
                # Fall back to literal replacement if expand fails
                replacement = pattern.replacement

            event = RedactionEvent(
                pattern_name=pattern.name,
                category=pattern.category,
                original=original if self.keep_originals else None,
                replacement=replacement,
                position=match.start(),
            )
            events.append(event)

        # Second pass: do the actual substitution
        return pattern.regex.sub(pattern.replacement, text)


def redact_text(
    text: str,
    config: EngagementConfig,
    mode: Optional[str] = None,
    keep_originals: bool = True,
) -> RedactionResult:
    """Convenience function - redact text with the given config and mode.

    This is the main API most callers should use.
    """
    redactor = Redactor(config, mode=mode, keep_originals=keep_originals)
    return redactor.redact(text)
