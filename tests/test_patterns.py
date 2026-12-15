"""Tests for pattern detection and l33t normalization."""

from passguard.core.patterns import analyze_patterns, normalize_leetspeak


def test_normalize_leetspeak_common_substitutions():
    assert normalize_leetspeak("P@ssw0rd!") == "passwordi"
    assert normalize_leetspeak("L3tM31n") == "letmein"
    assert normalize_leetspeak("Adm1n$") == "admins"


def test_detects_keyboard_walk():
    findings = analyze_patterns("myqwertyPASS")
    assert any(f.name == "keyboard_walk" for f in findings)


def test_detects_repeated_chars():
    findings = analyze_patterns("hellooooworld")
    assert any(f.name == "repeated_characters" for f in findings)


def test_detects_repeated_block():
    findings = analyze_patterns("abcabcabc")
    assert any(f.name == "repeated_pattern" for f in findings)


def test_detects_numeric_sequence():
    findings = analyze_patterns("pass1234word")
    assert any(f.name == "numeric_sequence" for f in findings)


def test_detects_alphabetic_sequence():
    findings = analyze_patterns("passabcdword")
    assert any(f.name == "alphabetic_sequence" for f in findings)


def test_detects_date_pattern():
    findings = analyze_patterns("Summer2024!")
    assert any(f.name == "date_pattern" for f in findings)


def test_detects_leetspeak_flag():
    findings = analyze_patterns("P@ssw0rd")
    assert any(f.name == "leetspeak_detected" for f in findings)


def test_empty_password_flagged():
    findings = analyze_patterns("")
    assert any(f.name == "empty_password" and f.severity == "high" for f in findings)


def test_low_diversity_flagged_for_short_simple_password():
    findings = analyze_patterns("abcdefgh")
    assert any(f.name == "low_character_diversity" for f in findings)


def test_unicode_password_does_not_crash():
    findings = analyze_patterns("pässwörd🔒長い")
    assert isinstance(findings, list)
