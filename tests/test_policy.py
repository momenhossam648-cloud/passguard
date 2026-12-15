"""Tests for policy evaluation."""

from passguard.core.policy import evaluate_policy, load_nist_policy


def test_nist_policy_accepts_long_passphrase():
    policy = load_nist_policy()
    result = evaluate_policy("correct horse battery staple", policy)
    assert result.passed is True
    assert any(r.rule_id == "min_length" and r.passed for r in result.results)


def test_nist_policy_rejects_short_password():
    policy = load_nist_policy()
    result = evaluate_policy("short", policy)
    assert result.passed is False
    assert any(r.rule_id == "min_length" and not r.passed for r in result.results)


def test_nist_policy_rejects_common_password_flag():
    policy = load_nist_policy()
    result = evaluate_policy("password123", policy, is_common_password=True)
    assert result.passed is False
    assert any(r.rule_id == "not_common_password" and not r.passed for r in result.results)


def test_nist_policy_flags_username_in_password():
    policy = load_nist_policy()
    result = evaluate_policy("jsmith2024secure", policy, username="jsmith")
    assert any(r.rule_id == "no_username" and not r.passed for r in result.results)


def test_nist_policy_does_not_require_composition_rules():
    policy = load_nist_policy()
    # Lowercase-only long passphrase should pass NIST-aligned baseline.
    result = evaluate_policy("long lowercase passphrase example", policy)
    assert result.passed is True
    rule_ids = {r.rule_id for r in result.results}
    assert "require_uppercase" not in rule_ids
    assert "require_symbol" not in rule_ids


def test_strict_policy_requires_composition():
    policy = load_nist_policy()
    policy.update(
        {
            "name": "Strict",
            "min_length": 12,
            "require_uppercase": True,
            "require_lowercase": True,
            "require_digit": True,
            "require_symbol": True,
        }
    )
    result = evaluate_policy("alllowercasepassphrase", policy)
    assert result.passed is False
    failed = {r.rule_id for r in result.results if not r.passed}
    assert "require_uppercase" in failed
    assert "require_digit" in failed
    assert "require_symbol" in failed


def test_rejects_whitespace_only():
    policy = load_nist_policy()
    result = evaluate_policy("        ", policy)
    assert result.passed is False
    assert any(r.rule_id == "not_whitespace_only" and not r.passed for r in result.results)


def test_max_length_enforced():
    policy = load_nist_policy()
    policy["max_length"] = 16
    result = evaluate_policy("a" * 20, policy)
    assert result.passed is False
    assert any(r.rule_id == "max_length" and not r.passed for r in result.results)
