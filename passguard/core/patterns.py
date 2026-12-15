"""Pattern detection for common password weaknesses.

Detects predictable structures such as keyboard walks, repetitions, sequences,
and date-like fragments. Also provides l33t-speak normalization used before
dictionary checks.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable, List


@dataclass(frozen=True)
class PatternFinding:
    """A detected weakness pattern."""

    name: str
    severity: str  # low | medium | high
    detail: str
    penalty: int


LEET_MAP = str.maketrans(
    {
        "4": "a",
        "@": "a",
        "8": "b",
        "3": "e",
        "6": "g",
        "9": "g",
        "1": "i",
        "!": "i",
        "|": "i",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
        "+": "t",
        "2": "z",
    }
)

KEYBOARD_ROWS = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
]

SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
]


def normalize_leetspeak(password: str) -> str:
    """Normalize common l33t substitutions to letters.

    Normalization is used for defensive detection only. It helps catch passwords
    like "P@ssw0rd" by comparing their normalized form against dictionaries.
    """
    return password.lower().translate(LEET_MAP)


def _has_repeated_chars(password: str, threshold: int = 3) -> PatternFinding | None:
    if len(password) < threshold:
        return None
    match = re.search(r"(.)\1{" + str(threshold - 1) + r",}", password, flags=re.DOTALL)
    if match:
        ch = match.group(1)
        display = repr(ch)[1:-1]
        count = len(match.group(0))
        return PatternFinding(
            name="repeated_characters",
            severity="medium",
            detail=f"Repeated character '{display}' appears {count} times in a row.",
            penalty=10,
        )
    return None


def _has_repeated_block(password: str) -> PatternFinding | None:
    lower = password.lower()
    if len(lower) < 4:
        return None
    # Detect repeated substring blocks like "abcabc" or "passpass".
    for size in range(2, len(lower) // 2 + 1):
        for start in range(0, len(lower) - (2 * size) + 1):
            block = lower[start : start + size]
            if not block.strip():
                continue
            if lower[start : start + 2 * size] == block + block:
                return PatternFinding(
                    name="repeated_pattern",
                    severity="medium",
                    detail=f"Repeated pattern '{block}' detected.",
                    penalty=10,
                )
    return None


def _sequence_findings(password: str, min_len: int = 4) -> List[PatternFinding]:
    findings: List[PatternFinding] = []
    lower = password.lower()
    for seq in SEQUENCES:
        rev = seq[::-1]
        for source, label in ((seq, "ascending"), (rev, "descending")):
            for i in range(len(source) - min_len + 1):
                chunk = source[i : i + min_len]
                if chunk in lower:
                    kind = "alphabetic" if seq.isalpha() else "numeric"
                    findings.append(
                        PatternFinding(
                            name=f"{kind}_sequence",
                            severity="medium",
                            detail=f"Contains {label} {kind} sequence '{chunk}'.",
                            penalty=10,
                        )
                    )
                    # One finding per sequence type is enough.
                    break
            else:
                continue
            break
    return findings


def _keyboard_walk_findings(password: str, min_len: int = 4) -> List[PatternFinding]:
    lower = password.lower()
    findings: List[PatternFinding] = []
    for row in KEYBOARD_ROWS:
        rev = row[::-1]
        for source, direction in ((row, "forward"), (rev, "reverse")):
            for i in range(len(source) - min_len + 1):
                chunk = source[i : i + min_len]
                if chunk in lower:
                    findings.append(
                        PatternFinding(
                            name="keyboard_walk",
                            severity="high",
                            detail=f"Contains keyboard walk '{chunk}' ({direction}).",
                            penalty=15,
                        )
                    )
                    break
            else:
                continue
            break
    # Limit to one finding to avoid noisy duplicates.
    return findings[:1]


def _date_findings(password: str) -> List[PatternFinding]:
    findings: List[PatternFinding] = []
    # Match years embedded in passwords (e.g., Summer2024!) as well as standalone.
    patterns = [
        (r"(?<!\d)(19[5-9]\d|20[0-3]\d)(?!\d)", "year"),
        (r"\b(0?[1-9]|1[0-2])[/-](0?[1-9]|[12]\d|3[01])([/-](19\d{2}|20\d{2}|\d{2}))?\b", "date"),
        (r"\b(0?[1-9]|[12]\d|3[01])[/-](0?[1-9]|1[0-2])([/-](19\d{2}|20\d{2}|\d{2}))?\b", "date"),
        (r"\b(19\d{2}|20\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b", "date"),
    ]
    for pattern, kind in patterns:
        m = re.search(pattern, password)
        if m:
            findings.append(
                PatternFinding(
                    name="date_pattern",
                    severity="medium",
                    detail=f"Contains {kind}-like pattern '{m.group(0)}'.",
                    penalty=10,
                )
            )
            break
    return findings


def _looks_like_word_with_suffix(normalized: str) -> bool:
    # e.g. "password123", "welcome!", "admin2024"
    return bool(re.fullmatch(r"[a-z]{4,}[0-9!@#$%^&*._-]{1,6}", normalized))


def analyze_patterns(password: str) -> List[PatternFinding]:
    """Return pattern findings for a password.

    The input is analyzed as-is for structural patterns. Use
    `normalize_leetspeak` before dictionary checks.
    """
    if not password:
        return [
            PatternFinding(
                name="empty_password",
                severity="high",
                detail="Password is empty.",
                penalty=100,
            )
        ]

    findings: List[PatternFinding] = []

    repeat = _has_repeated_chars(password)
    if repeat:
        findings.append(repeat)

    block = _has_repeated_block(password)
    if block:
        findings.append(block)

    findings.extend(_sequence_findings(password))
    findings.extend(_keyboard_walk_findings(password))
    findings.extend(_date_findings(password))

    # Character diversity signals.
    classes = {
        "lowercase": any(c.islower() for c in password),
        "uppercase": any(c.isupper() for c in password),
        "digit": any(c.isdigit() for c in password),
        "symbol": any((not c.isalnum()) and (not c.isspace()) for c in password),
    }
    class_count = sum(classes.values())
    if class_count <= 1 and len(password) < 16:
        findings.append(
            PatternFinding(
                name="low_character_diversity",
                severity="medium",
                detail="Uses only one character class; add variety or use a longer passphrase.",
                penalty=10,
            )
        )

    normalized = normalize_leetspeak(password)
    if normalized != password.lower() and any(ch.isalpha() for ch in normalized):
        # Not a penalty by itself; we record it as informational context for the scorer/report.
        findings.append(
            PatternFinding(
                name="leetspeak_detected",
                severity="low",
                detail="Contains l33t-speak substitutions; normalized before dictionary checks.",
                penalty=0,
            )
        )

    if _looks_like_word_with_suffix(normalized):
        findings.append(
            PatternFinding(
                name="word_with_suffix",
                severity="low",
                detail="Looks like a word/name with predictable numeric or symbol suffix.",
                penalty=5,
            )
        )

    # Deduplicate by (name, detail) while preserving order.
    seen = set()
    unique: List[PatternFinding] = []
    for f in findings:
        key = (f.name, f.detail)
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    return unique
