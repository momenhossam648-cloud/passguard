"""Scoring engine that combines entropy, patterns, dictionary, and policy.

Produces a 0-100 score, a risk level, and actionable remediation suggestions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .entropy import EntropyResult, analyze_entropy
from .patterns import PatternFinding, analyze_patterns
from .policy import PolicyResult, evaluate_policy, load_nist_policy
from .wordlist import WordlistMatch, WordlistMatcher


@dataclass(frozen=True)
class AuditResult:
    """Complete audit result for a password."""

    score: int
    risk_level: str
    entropy: EntropyResult
    patterns: List[PatternFinding]
    wordlist_match: WordlistMatch
    policy: PolicyResult
    weaknesses: List[str]
    suggestions: List[str]

    def to_dict(self) -> Dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return {
            "score": self.score,
            "risk_level": self.risk_level,
            "entropy": {
                "length": self.entropy.length,
                "pool_size": self.entropy.pool_size,
                "shannon_bits": self.entropy.shannon_bits,
                "pool_bits": self.entropy.pool_bits,
                "effective_bits": self.entropy.effective_bits,
                "crack_times": self.entropy.crack_times,
            },
            "patterns": [
                {
                    "name": p.name,
                    "severity": p.severity,
                    "detail": p.detail,
                    "penalty": p.penalty,
                }
                for p in self.patterns
            ],
            "wordlist_match": {
                "matched": self.wordlist_match.matched,
                "match_type": self.wordlist_match.match_type,
                "source": self.wordlist_match.source,
            },
            "policy": {
                "name": self.policy.name,
                "passed": self.policy.passed,
                "summary": self.policy.summary,
                "results": [
                    {
                        "rule_id": r.rule_id,
                        "description": r.description,
                        "passed": r.passed,
                        "severity": r.severity,
                        "detail": r.detail,
                    }
                    for r in self.policy.results
                ],
            },
            "weaknesses": list(self.weaknesses),
            "suggestions": list(self.suggestions),
        }


def _risk_level(score: int) -> str:
    if score >= 80:
        return "Strong"
    if score >= 60:
        return "Good"
    if score >= 40:
        return "Fair"
    if score >= 20:
        return "Weak"
    return "Very Weak"


def _entropy_base_score(entropy: EntropyResult) -> int:
    # Map effective bits to a 0-60 baseline.
    bits = entropy.effective_bits
    if bits <= 0:
        return 0
    return int(max(0, min(60, round((bits / 80.0) * 60))))


def _length_bonus(length: int) -> int:
    if length >= 20:
        return 15
    if length >= 16:
        return 12
    if length >= 12:
        return 8
    if length >= 10:
        return 4
    if length >= 8:
        return 2
    return 0


def _diversity_bonus(password: str) -> int:
    classes = [
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any((not c.isalnum()) and (not c.isspace()) for c in password),
    ]
    count = sum(classes)
    if count >= 4:
        return 10
    if count == 3:
        return 7
    if count == 2:
        return 4
    if count == 1:
        return 0
    return 0


def _dedupe(items: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for item in items:
        key = item.strip().lower()
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(item.strip())
    return out


def audit_password(
    password: str,
    *,
    policy: Optional[Dict[str, Any]] = None,
    username: Optional[str] = None,
    wordlist: Optional[WordlistMatcher] = None,
) -> AuditResult:
    """Run a full local audit on a password.

    The password is processed in memory only and never transmitted.
    """
    policy = policy or load_nist_policy()
    matcher = wordlist or WordlistMatcher.from_default()

    entropy = analyze_entropy(password)
    patterns = analyze_patterns(password)
    wordlist_match = matcher.check(password)
    policy_result = evaluate_policy(
        password,
        policy,
        username=username,
        is_common_password=wordlist_match.matched,
    )

    score = _entropy_base_score(entropy)
    score += _length_bonus(entropy.length)
    score += _diversity_bonus(password)

    weaknesses: List[str] = []
    suggestions: List[str] = []

    # Pattern penalties.
    for finding in patterns:
        score -= finding.penalty
        if finding.name != "leetspeak_detected":
            weaknesses.append(f"[{finding.severity}] {finding.detail}")

    # Dictionary penalty (major).
    if wordlist_match.matched:
        score -= 35
        if wordlist_match.match_type == "normalized":
            weaknesses.append(
                "Matches a common password after l33t-speak normalization (local wordlist)."
            )
            suggestions.append(
                "Avoid common words with predictable substitutions (e.g., @ for a, 0 for o)."
            )
        else:
            weaknesses.append("Matches a common password in the local wordlist.")
            suggestions.append("Do not use common or known-compromised passwords.")

    # Policy-driven adjustments and suggestions.
    for rule in policy_result.results:
        if not rule.passed:
            if rule.severity in {"high", "medium"}:
                weaknesses.append(f"Policy: {rule.description} {rule.detail}".strip())
            if rule.rule_id == "min_length":
                suggestions.append("Use at least 12-16 characters; a passphrase of several words works well.")
            elif rule.rule_id == "max_length":
                suggestions.append("Shorten the password to within the allowed maximum length.")
            elif rule.rule_id == "recommended_length":
                suggestions.append("Consider a longer passphrase (4+ random words or 12+ characters).")
            elif rule.rule_id == "not_common_password":
                suggestions.append("Choose a unique password that does not appear in common-password lists.")
            elif rule.rule_id == "no_username":
                suggestions.append("Avoid using your username, name, or other identifiers in the password.")
            elif rule.rule_id.startswith("require_"):
                suggestions.append(
                    "If required by your environment, add the missing character class; "
                    "prefer length/passphrases over complex hard-to-remember rules."
                )

    # Generic constructive suggestions.
    if entropy.length < 12:
        suggestions.append("Increase length; length is one of the strongest defenses.")
    if entropy.effective_bits < 40:
        suggestions.append("Increase unpredictability (long random passphrase or password manager-generated secret).")
    if any(c.isspace() for c in password) is False and entropy.length >= 12:
        suggestions.append("Consider a multi-word passphrase (spaces allowed) for memorability and strength.")
    if not weaknesses and not policy_result.passed:
        weaknesses.append("Policy requirements were not fully met.")
    if not weaknesses and policy_result.passed:
        suggestions.append("Keep this password unique per account and store it in a reputable password manager.")

    # Clamp and compute risk.
    score = max(0, min(100, score))
    # Hard floor for obvious critical failures.
    if wordlist_match.matched:
        score = min(score, 25)
    if entropy.length == 0:
        score = 0

    return AuditResult(
        score=score,
        risk_level=_risk_level(score),
        entropy=entropy,
        patterns=patterns,
        wordlist_match=wordlist_match,
        policy=policy_result,
        weaknesses=_dedupe(weaknesses),
        suggestions=_dedupe(suggestions),
    )
