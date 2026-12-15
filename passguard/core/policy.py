"""Configurable password policy engine.

Includes a preset aligned with NIST SP 800-63B guidance for memorized secrets:
- minimum length (8 for user-chosen secrets; longer is encouraged)
- support for long passphrases (up to at least 64 chars)
- check against common/breached-password lists
- avoid requiring arbitrary composition rules as the primary control
- no mandatory periodic rotation rule

The engine is configurable so organizations can layer local policy requirements.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class PolicyRuleResult:
    """Result for a single policy rule."""

    rule_id: str
    description: str
    passed: bool
    severity: str  # info | low | medium | high
    detail: str = ""


@dataclass(frozen=True)
class PolicyResult:
    """Aggregated policy evaluation result."""

    name: str
    passed: bool
    results: List[PolicyRuleResult] = field(default_factory=list)
    summary: str = ""


def load_nist_policy() -> Dict[str, Any]:
    """Return a policy preset aligned with NIST SP 800-63B principles.

    This is a practical local-auditing preset, not legal/compliance certification.
    """
    return {
        "name": "NIST SP 800-63B (aligned)",
        "min_length": 8,
        "max_length": 64,
        "recommend_length": 12,
        "require_uppercase": False,
        "require_lowercase": False,
        "require_digit": False,
        "require_symbol": False,
        "block_common_passwords": True,
        "block_identifier": True,
        "disallow_whitespace_only": True,
    }


def _rule(
    rule_id: str,
    description: str,
    passed: bool,
    severity: str,
    detail: str = "",
) -> PolicyRuleResult:
    return PolicyRuleResult(
        rule_id=rule_id,
        description=description,
        passed=passed,
        severity=severity,
        detail=detail,
    )


def evaluate_policy(
    password: str,
    policy: Optional[Dict[str, Any]] = None,
    *,
    username: Optional[str] = None,
    is_common_password: bool = False,
) -> PolicyResult:
    """Evaluate a password against a policy configuration."""
    policy = policy or load_nist_policy()
    name = str(policy.get("name", "Custom Policy"))
    results: List[PolicyRuleResult] = []

    min_length = int(policy.get("min_length", 8))
    max_length = int(policy.get("max_length", 128))
    recommend_length = int(policy.get("recommend_length", 12))
    disallow_whitespace_only = bool(policy.get("disallow_whitespace_only", True))

    # Core length rules (NIST-aligned).
    results.append(
        _rule(
            "min_length",
            f"Minimum length is {min_length} characters.",
            len(password) >= min_length,
            "high",
            f"Length: {len(password)}.",
        )
    )
    results.append(
        _rule(
            "max_length",
            f"Password must not exceed {max_length} characters.",
            len(password) <= max_length,
            "medium",
            f"Length: {len(password)}.",
        )
    )
    results.append(
        _rule(
            "recommended_length",
            f"Recommended length is at least {recommend_length} characters (passphrase-friendly).",
            len(password) >= recommend_length,
            "low",
            f"Length: {len(password)}.",
        )
    )

    if disallow_whitespace_only:
        results.append(
            _rule(
                "not_whitespace_only",
                "Password must not be empty or whitespace-only.",
                bool(password) and not password.isspace(),
                "high",
                "Whitespace-only input." if password.isspace() else "",
            )
        )

    # Optional composition rules (configurable; off by default in NIST preset).
    if policy.get("require_lowercase", False):
        results.append(
            _rule(
                "require_lowercase",
                "Must contain a lowercase letter.",
                any(c.islower() for c in password),
                "medium",
            )
        )
    if policy.get("require_uppercase", False):
        results.append(
            _rule(
                "require_uppercase",
                "Must contain an uppercase letter.",
                any(c.isupper() for c in password),
                "medium",
            )
        )
    if policy.get("require_digit", False):
        results.append(
            _rule(
                "require_digit",
                "Must contain a digit.",
                any(c.isdigit() for c in password),
                "medium",
            )
        )
    if policy.get("require_symbol", False):
        results.append(
            _rule(
                "require_symbol",
                "Must contain a symbol.",
                any((not c.isalnum()) and (not c.isspace()) for c in password),
                "medium",
            )
        )

    # Common-password block (NIST 800-63B: screen against known-compromised/common passwords).
    if policy.get("block_common_passwords", True):
        results.append(
            _rule(
                "not_common_password",
                "Must not be a known/common password.",
                not is_common_password,
                "high",
                "Matched local common-password list." if is_common_password else "",
            )
        )

    # Context-specific identifier check (local only).
    if policy.get("block_identifier", True) and username:
        ident = username.strip().lower()
        pwd = password.lower()
        contains_ident = bool(ident) and len(ident) >= 3 and ident in pwd
        results.append(
            _rule(
                "no_username",
                "Should not contain the username/identifier.",
                not contains_ident,
                "medium",
                f"Contains identifier '{username}'." if contains_ident else "",
            )
        )

    # Pass/fail is based on high/medium severity rules; low is advisory.
    hard_fail = [r for r in results if (not r.passed and r.severity in {"high", "medium"})]
    passed = len(hard_fail) == 0
    failed_count = len([r for r in results if not r.passed])
    summary = (
        f"{name}: {'PASS' if passed else 'FAIL'} "
        f"({len(results) - failed_count}/{len(results)} rules satisfied)."
    )
    return PolicyResult(name=name, passed=passed, results=results, summary=summary)
