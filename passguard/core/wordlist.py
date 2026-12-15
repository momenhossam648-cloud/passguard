"""Offline dictionary/common-password matching.

This module never performs network lookups. It checks passwords against a local
wordlist bundled with the project (and optionally user-supplied local files).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Set

from .patterns import normalize_leetspeak


DEFAULT_WORDLIST = Path(__file__).resolve().parents[2] / "data" / "sample_common_passwords.txt"


@dataclass(frozen=True)
class WordlistMatch:
    """Result of a dictionary/common-password check."""

    matched: bool
    match_type: Optional[str] = None  # exact | normalized | None
    matched_value: Optional[str] = None
    source: Optional[str] = None


class WordlistMatcher:
    """Fast offline matcher backed by an in-memory set.

    For the bundled sample list (hundreds to low thousands of entries), a Python
    set provides O(1) average lookups with minimal complexity. The interface is
    intentionally small so a Bloom filter can be swapped in for very large lists
    without changing callers.
    """

    def __init__(self, entries: Optional[Iterable[str]] = None, source: str = "memory"):
        self.source = source
        self._entries: Set[str] = set()
        if entries is not None:
            self._load_entries(entries)

    def _normalize_entry(self, value: str) -> str:
        return value.strip().lower()

    def _load_entries(self, entries: Iterable[str]) -> None:
        for line in entries:
            value = self._normalize_entry(line)
            if not value or value.startswith("#"):
                continue
            self._entries.add(value)

    @classmethod
    def from_file(cls, path: str | Path) -> "WordlistMatcher":
        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(f"Wordlist not found: {path}")
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            return cls(f, source=str(path))

    @classmethod
    def from_default(cls) -> "WordlistMatcher":
        if DEFAULT_WORDLIST.exists():
            return cls.from_file(DEFAULT_WORDLIST)
        # Safe fallback for minimal environments.
        return cls(
            [
                "password",
                "123456",
                "qwerty",
                "letmein",
                "welcome",
                "admin",
            ],
            source="builtin-fallback",
        )

    def __len__(self) -> int:
        return len(self._entries)

    def contains(self, value: str) -> bool:
        return self._normalize_entry(value) in self._entries

    def check(self, password: str) -> WordlistMatch:
        """Check a password against the dictionary.

        Performs two offline checks:
        - exact lowercased match
        - normalized l33t-speak match (e.g., "P@ssw0rd" -> "password")
        """
        if not password:
            return WordlistMatch(matched=False, source=self.source)

        raw = password.strip().lower()
        if raw in self._entries:
            return WordlistMatch(
                matched=True,
                match_type="exact",
                matched_value=raw,
                source=self.source,
            )

        normalized = normalize_leetspeak(password).strip()
        if normalized and normalized in self._entries:
            return WordlistMatch(
                matched=True,
                match_type="normalized",
                matched_value=normalized,
                source=self.source,
            )

        # Also catch common "word + digits/symbol" forms where the base word is common.
        # Use the raw lowercased form as well to catch cases where leet normalization
        # changes trailing punctuation (e.g., "password123!" -> "password123i").
        for candidate in (normalized, raw):
            base = candidate.strip("!@#$%^&*._-0123456789")
            if base and base != candidate and base in self._entries:
                return WordlistMatch(
                    matched=True,
                    match_type="normalized",
                    matched_value=base,
                    source=self.source,
                )

        return WordlistMatch(matched=False, source=self.source)
