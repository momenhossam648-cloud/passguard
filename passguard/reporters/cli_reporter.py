"""Rich terminal reporter for PassGuard.

Renders a human-readable audit report without echoing the password.
"""

from __future__ import annotations

from typing import Any

from passguard.core.scorer import AuditResult


RISK_COLORS = {
    "Very Weak": "bold red",
    "Weak": "red",
    "Fair": "yellow",
    "Good": "green",
    "Strong": "bold green",
}


def _badge(level: str) -> str:
    color = RISK_COLORS.get(level, "white")
    return f"[{color}]{level}[/{color}]"


def _bool_badge(value: bool) -> str:
    return "[green]PASS[/green]" if value else "[red]FAIL[/red]"


def render_cli_report(result: AuditResult, *, show_password: bool = False) -> str:
    """Render report as a string (used for testing and non-rich fallback)."""
    lines = []
    lines.append("PassGuard Audit Report (local/offline)")
    lines.append("=" * 40)
    lines.append(f"Score: {result.score}/100")
    lines.append(f"Risk Level: {result.risk_level}")
    lines.append(f"Length: {result.entropy.length}")
    lines.append(f"Pool Size: {result.entropy.pool_size}")
    lines.append(f"Shannon Entropy: {result.entropy.shannon_bits} bits")
    lines.append(f"Pool Entropy: {result.entropy.pool_bits} bits")
    lines.append(f"Effective Entropy: {result.entropy.effective_bits} bits")
    lines.append("")
    lines.append("Estimated crack times (average case):")
    for name, value in result.entropy.crack_times.items():
        lines.append(f"- {name}: {value}")
    lines.append("")
    lines.append("Policy:")
    lines.append(f"- {result.policy.summary}")
    for rule in result.policy.results:
        status = "PASS" if rule.passed else "FAIL"
        detail = f" ({rule.detail})" if rule.detail else ""
        lines.append(f"- [{status}] {rule.description}{detail}")
    lines.append("")
    lines.append("Dictionary check:")
    if result.wordlist_match.matched:
        lines.append(f"- MATCHED ({result.wordlist_match.match_type}) in local wordlist")
    else:
        lines.append("- No match found in local wordlist.")
    lines.append("")
    lines.append("Detected weaknesses:")
    if result.weaknesses:
        for w in result.weaknesses:
            lines.append(f"- {w}")
    else:
        lines.append("- None detected.")
    lines.append("")
    lines.append("Suggestions:")
    for s in result.suggestions:
        lines.append(f"- {s}")
    return "\n".join(lines)


def print_cli_report(result: AuditResult, console: Any = None) -> None:
    """Print a rich-formatted report to the terminal."""
    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table
        from rich.text import Text
    except Exception:
        # Fallback for minimal environments.
        print(render_cli_report(result))
        return

    console = console or Console()
    summary = Table(title="PassGuard Audit (Local / Offline)", show_header=False)
    summary.add_column("Field", style="bold")
    summary.add_column("Value")
    summary.add_row("Score", f"{result.score}/100")
    summary.add_row("Risk Level", _badge(result.risk_level))
    summary.add_row("Length", str(result.entropy.length))
    summary.add_row("Character Pool", str(result.entropy.pool_size))
    summary.add_row("Shannon Entropy", f"{result.entropy.shannon_bits} bits")
    summary.add_row("Pool Entropy", f"{result.entropy.pool_bits} bits")
    summary.add_row("Effective Entropy", f"{result.entropy.effective_bits} bits")
    summary.add_row("Policy", _bool_badge(result.policy.passed))
    summary.add_row(
        "Common Password",
        "[red]MATCHED[/red]" if result.wordlist_match.matched else "[green]Not found[/green]",
    )
    console.print(summary)

    crack = Table(title="Estimated Crack Time (Average Case)")
    crack.add_column("Attack Scenario")
    crack.add_column("Estimate")
    for name, value in result.entropy.crack_times.items():
        crack.add_row(name.replace("_", " "), value)
    console.print(crack)

    policy_table = Table(title="Policy Checks")
    policy_table.add_column("Status")
    policy_table.add_column("Rule")
    policy_table.add_column("Detail")
    for rule in result.policy.results:
        policy_table.add_row(_bool_badge(rule.passed), rule.description, rule.detail or "-")
    console.print(policy_table)

    if result.weaknesses:
        weak_table = Table(title="Detected Weaknesses")
        weak_table.add_column("Weakness")
        for w in result.weaknesses:
            weak_table.add_row(w)
        console.print(weak_table)
    else:
        console.print(Panel("No weaknesses detected by local checks.", title="Weaknesses"))

    sugg = Table(title="Actionable Suggestions")
    sugg.add_column("#", style="bold")
    sugg.add_column("Suggestion")
    for i, s in enumerate(result.suggestions, start=1):
        sugg.add_row(str(i), s)
    console.print(sugg)

    console.print(
        Text(
            "Privacy note: analysis ran locally. No passwords or hashes were transmitted.",
            style="dim",
        )
    )
