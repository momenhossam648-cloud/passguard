"""Entropy and crack-time estimation utilities.

All calculations are heuristic estimates intended for security awareness and
defensive auditing. Real-world crack time depends on attacker hardware,
hashing algorithm, rate limits, and breach context.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Dict


@dataclass(frozen=True)
class EntropyResult:
    """Summary of password entropy characteristics."""

    length: int
    pool_size: int
    shannon_bits: float
    pool_bits: float
    effective_bits: float
    crack_times: Dict[str, str]


# Conservative offline attacker guesses per second for common scenarios.
# These are illustrative tiers, not guarantees.
GUESS_RATES = {
    "online_throttled_10_per_sec": 10,
    "online_unthrottled_10k_per_sec": 10_000,
    "offline_fast_hash_1e10_per_sec": 10_000_000_000,
}


def _character_pool_size(password: str) -> int:
    """Estimate the character pool size based on observed character classes."""
    pool = 0
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_space = any(c.isspace() for c in password)
    has_ascii_symbol = any(
        (not c.isalnum()) and (not c.isspace()) and ord(c) < 128 for c in password
    )
    has_unicode = any(ord(c) >= 128 for c in password)

    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_ascii_symbol:
        # Common printable ASCII punctuation/symbols.
        pool += 33
    if has_space:
        pool += 1
    if has_unicode:
        # Conservative proxy for "beyond ASCII" rather than claiming full Unicode.
        pool += 100
    return pool


def shannon_entropy_bits(password: str) -> float:
    """Compute Shannon entropy in bits for the given string.

    This measures unpredictability based on character frequency distribution
    within the password itself. It does NOT prove the password is safe; a
    long but predictable pattern can still be weak.
    """
    if not password:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in password:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(password)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy * length


def pool_entropy_bits(password: str, pool_size: int | None = None) -> float:
    """Estimate entropy from length and character-pool size.

    Formula: length * log2(pool_size). This assumes random selection from the
    detected pool, which is often optimistic for human-chosen passwords.
    """
    if not password:
        return 0.0
    pool = _character_pool_size(password) if pool_size is None else pool_size
    if pool <= 1:
        return 0.0
    return len(password) * math.log2(pool)


def _format_duration(seconds: float) -> str:
    """Format a duration in seconds into a human-readable label."""
    if seconds < 1:
        return "< 1 second"
    units = [
        ("year", 60 * 60 * 24 * 365),
        ("day", 60 * 60 * 24),
        ("hour", 60 * 60),
        ("minute", 60),
        ("second", 1),
    ]
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if value >= 100:
                # Avoid absurdly precise huge numbers.
                return f"{value:,.0f} {name}s"
            if value >= 10:
                return f"{value:,.1f} {name}s"
            label = f"{value:,.2f}".rstrip("0").rstrip(".")
            return f"{label} {name}{'' if label == '1' else 's'}"
    return "< 1 second"


def estimate_crack_times(effective_bits: float) -> Dict[str, str]:
    """Estimate average crack times for several attack-speed tiers.

    Uses average-case assumption (half the keyspace): seconds = 2^(bits-1) / rate.
    """
    if effective_bits <= 0:
        return {name: "< 1 second" for name in GUESS_RATES}
    # Cap exponent to avoid overflow while preserving meaning.
    exponent = min(max(effective_bits - 1.0, 0.0), 1024.0)
    guesses = math.pow(2.0, exponent) if exponent < 1024.0 else float("inf")
    results: Dict[str, str] = {}
    for name, rate in GUESS_RATES.items():
        seconds = guesses / rate
        if math.isinf(seconds) or seconds > 1e18:
            results[name] = "centuries (effectively impractical to brute-force)"
        else:
            results[name] = _format_duration(seconds)
    return results


def analyze_entropy(password: str) -> EntropyResult:
    """Analyze entropy and return a structured result."""
    pool_size = _character_pool_size(password)
    shannon = shannon_entropy_bits(password)
    pool_bits = pool_entropy_bits(password, pool_size=pool_size)
    # Effective bits are conservative: take the lower signal, with a small
    # penalty for very short inputs to avoid overrating tiny random-looking strings.
    effective = min(shannon, pool_bits) if password else 0.0
    if len(password) < 8:
        effective = min(effective, len(password) * 4.0)
    return EntropyResult(
        length=len(password),
        pool_size=pool_size,
        shannon_bits=round(shannon, 2),
        pool_bits=round(pool_bits, 2),
        effective_bits=round(effective, 2),
        crack_times=estimate_crack_times(effective),
    )
