"""Tests for entropy calculations."""

from passguard.core.entropy import analyze_entropy, pool_entropy_bits, shannon_entropy_bits


def test_entropy_empty_string():
    result = analyze_entropy("")
    assert result.length == 0
    assert result.pool_size == 0
    assert result.shannon_bits == 0.0
    assert result.pool_bits == 0.0
    assert result.effective_bits == 0.0
    assert all("second" in v.lower() or v.startswith("<") for v in result.crack_times.values())


def test_entropy_simple_lowercase():
    result = analyze_entropy("aaaaaaaa")
    # Repeated chars => low shannon entropy
    assert result.length == 8
    assert result.pool_size == 26
    assert result.shannon_bits == 0.0
    assert result.pool_bits > 0
    assert result.effective_bits == 0.0


def test_entropy_mixed_password_has_higher_bits():
    weak = analyze_entropy("password")
    stronger = analyze_entropy("Tr0ub4dor&3-LongPass")
    assert stronger.effective_bits > weak.effective_bits
    assert stronger.pool_size > weak.pool_size


def test_shannon_entropy_known_value():
    # "abcd" has 4 equally likely chars: 4 * log2(4) = 8 bits
    assert abs(shannon_entropy_bits("abcd") - 8.0) < 0.001


def test_pool_entropy_known_value():
    # lowercase only, length 8 => 8 * log2(26)
    bits = pool_entropy_bits("abcdefgh")
    assert abs(bits - (8 * 4.700439718)) < 0.01


def test_entropy_handles_unicode():
    result = analyze_entropy("pässwörd🔒")
    assert result.length == 9
    assert result.pool_size >= 100  # unicode bucket included
    assert result.pool_bits > 0
    assert result.effective_bits >= 0


def test_crack_time_tiers_present():
    result = analyze_entropy("S0mething!LongEnough")
    keys = set(result.crack_times.keys())
    assert "online_throttled_10_per_sec" in keys
    assert "online_unthrottled_10k_per_sec" in keys
    assert "offline_fast_hash_1e10_per_sec" in keys
