"""Core analysis modules for PassGuard."""

from .entropy import EntropyResult, analyze_entropy
from .patterns import PatternFinding, analyze_patterns, normalize_leetspeak
from .policy import PolicyResult, evaluate_policy, load_nist_policy
from .scorer import AuditResult, audit_password
from .wordlist import WordlistMatch, WordlistMatcher

__all__ = [
    "EntropyResult",
    "PatternFinding",
    "PolicyResult",
    "AuditResult",
    "WordlistMatch",
    "WordlistMatcher",
    "analyze_entropy",
    "analyze_patterns",
    "normalize_leetspeak",
    "evaluate_policy",
    "load_nist_policy",
    "audit_password",
]
