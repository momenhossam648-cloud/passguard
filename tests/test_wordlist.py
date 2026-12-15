"""Tests for offline wordlist matching."""

from passguard.core.wordlist import WordlistMatcher


def test_exact_match():
    matcher = WordlistMatcher(["password", "admin", "letmein"], source="test")
    result = matcher.check("password")
    assert result.matched is True
    assert result.match_type == "exact"
    assert result.matched_value == "password"


def test_normalized_leetspeak_match():
    matcher = WordlistMatcher(["password", "admin", "letmein"], source="test")
    result = matcher.check("P@ssw0rd")
    assert result.matched is True
    assert result.match_type == "normalized"
    assert result.matched_value == "password"


def test_common_word_with_suffix_detected():
    matcher = WordlistMatcher(["password", "admin", "letmein"], source="test")
    result = matcher.check("password123!")
    assert result.matched is True
    assert result.matched_value == "password"


def test_no_match_for_unique_passphrase():
    matcher = WordlistMatcher(["password", "admin", "letmein"], source="test")
    result = matcher.check("correct horse battery staple")
    assert result.matched is False


def test_empty_password_no_match():
    matcher = WordlistMatcher(["password"], source="test")
    result = matcher.check("")
    assert result.matched is False


def test_default_wordlist_loads():
    matcher = WordlistMatcher.from_default()
    assert len(matcher) > 50
    # A known entry from the bundled sample list.
    result = matcher.check("qwerty")
    assert result.matched is True


def test_case_insensitive_match():
    matcher = WordlistMatcher(["Welcome"], source="test")
    result = matcher.check("WELCOME")
    assert result.matched is True
