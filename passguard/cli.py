"""Command-line interface for PassGuard.

Supports:
- interactive masked password checks (getpass)
- batch audits from a local file (synthetic/dummy lists)
- policy selection and JSON/HTML report export

All analysis is performed locally. Passwords are never transmitted.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from passguard.core.policy import load_nist_policy
from passguard.core.scorer import AuditResult, audit_password
from passguard.core.wordlist import WordlistMatcher
from passguard.reporters.cli_reporter import print_cli_report, render_cli_report
from passguard.reporters.html_reporter import render_html_report
from passguard.reporters.json_reporter import render_json_report


def _load_policy(name: str) -> Dict[str, Any]:
    name_norm = name.strip().lower()
    if name_norm in {"nist", "nist800-63b", "nist-sp-800-63b", "default"}:
        return load_nist_policy()
    if name_norm in {"strict", "org-strict"}:
        # Example stricter local policy layered on top of NIST baseline.
        p = load_nist_policy()
        p.update(
            {
                "name": "Strict Local Policy",
                "min_length": 12,
                "recommend_length": 14,
                "require_lowercase": True,
                "require_uppercase": True,
                "require_digit": True,
                "require_symbol": True,
            }
        )
        return p
    raise ValueError(f"Unknown policy preset: {name}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passguard",
        description=(
            "PassGuard: local/offline password strength and policy compliance auditor. "
            "Passwords are processed in memory and never transmitted."
        ),
    )
    sub = parser.add_subparsers(dest="command")

    check = sub.add_parser("check", help="Check a password (masked interactive input by default).")
    check.add_argument(
        "--password",
        help="Password to check (NOT recommended; may leak via shell history). Prefer interactive prompt.",
    )
    check.add_argument("--username", help="Optional local username/identifier to check against.", default=None)
    check.add_argument(
        "--policy",
        default="nist",
        help="Policy preset: nist (default) or strict.",
    )
    check.add_argument("--wordlist", help="Path to a local wordlist file.", default=None)
    check.add_argument("--json", dest="json_out", help="Write JSON report to a local file.", default=None)
    check.add_argument("--html", dest="html_out", help="Write HTML report to a local file.", default=None)
    check.add_argument("--quiet", action="store_true", help="Suppress terminal report (useful with --json/--html).")

    batch = sub.add_parser("batch", help="Audit passwords from a local file (one per line).")
    batch.add_argument("file", help="Path to local text file containing passwords (synthetic/dummy only).")
    batch.add_argument("--username", help="Optional local username/identifier to check against.", default=None)
    batch.add_argument("--policy", default="nist", help="Policy preset: nist (default) or strict.")
    batch.add_argument("--wordlist", help="Path to a local wordlist file.", default=None)
    batch.add_argument("--json", dest="json_out", help="Write JSON report to a local file.", default=None)
    batch.add_argument("--html", dest="html_out", help="Write HTML report to a local file.", default=None)
    batch.add_argument("--quiet", action="store_true", help="Suppress terminal report.")

    web = sub.add_parser("web", help="Run local-only web dashboard (binds to 127.0.0.1).")
    web.add_argument("--host", default="127.0.0.1", help="Host to bind (must be localhost).")
    web.add_argument("--port", type=int, default=5000, help="Port to bind.")
    web.add_argument("--policy", default="nist", help="Default policy preset for the dashboard.")
    web.add_argument("--wordlist", help="Path to a local wordlist file.", default=None)

    sub.add_parser("policies", help="List available policy presets.")
    return parser


def _load_wordlist(path: Optional[str]) -> WordlistMatcher:
    if path:
        return WordlistMatcher.from_file(path)
    return WordlistMatcher.from_default()


def _write_output(path: str, content: str) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")


def _audit_one(password: str, *, policy_name: str, username: Optional[str], wordlist_path: Optional[str]) -> AuditResult:
    policy = _load_policy(policy_name)
    matcher = _load_wordlist(wordlist_path)
    return audit_password(password, policy=policy, username=username, wordlist=matcher)


def _emit_result(result: AuditResult, args: argparse.Namespace) -> None:
    if not args.quiet:
        print_cli_report(result)
    if args.json_out:
        _write_output(args.json_out, render_json_report(result))
        print(f"JSON report written to: {args.json_out}")
    if args.html_out:
        _write_output(args.html_out, render_html_report(result))
        print(f"HTML report written to: {args.html_out}")


def _cmd_check(args: argparse.Namespace) -> int:
    password = args.password
    if password is None:
        # Masked input: not echoed and not stored in shell history.
        password = getpass.getpass("Enter password to audit (input hidden): ")
    if password == "":
        print("No password provided.", file=sys.stderr)
        return 2
    result = _audit_one(
        password,
        policy_name=args.policy,
        username=args.username,
        wordlist_path=args.wordlist,
    )
    _emit_result(result, args)
    # Non-zero exit can be useful in scripts/CI for policy failures.
    return 0 if result.policy.passed else 1


def _cmd_batch(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.exists():
        print(f"File not found: {path}", file=sys.stderr)
        return 2
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    passwords = [line.rstrip("\n\r") for line in lines if line.strip()]
    if not passwords:
        print("No passwords found in file.", file=sys.stderr)
        return 2

    policy = _load_policy(args.policy)
    matcher = _load_wordlist(args.wordlist)
    results: List[AuditResult] = []
    for pwd in passwords:
        results.append(audit_password(pwd, policy=policy, username=args.username, wordlist=matcher))

    # Print per-item summary and aggregate.
    if not args.quiet:
        print(f"PassGuard batch audit (local/offline) - {len(results)} item(s)")
        print("=" * 60)
        for idx, res in enumerate(results, start=1):
            # Do not print the password itself.
            print(
                f"{idx:>3}. score={res.score:>3} risk={res.risk_level:<9} "
                f"policy={'PASS' if res.policy.passed else 'FAIL'} "
                f"common={'YES' if res.wordlist_match.matched else 'NO'} len={res.entropy.length}"
            )
        avg = round(sum(r.score for r in results) / len(results), 2)
        passed = sum(1 for r in results if r.policy.passed)
        print("-" * 60)
        print(f"Average score: {avg} | Policy pass: {passed}/{len(results)}")

    if args.json_out:
        payload = {
            "meta": {
                "tool": "PassGuard",
                "mode": "offline-local-batch",
                "count": len(results),
                "note": "No passwords or hashes were transmitted. Password values are not included.",
            },
            "results": [r.to_dict() for r in results],
        }
        import json

        _write_output(args.json_out, json.dumps(payload, indent=2, ensure_ascii=False))
        print(f"JSON report written to: {args.json_out}")
    if args.html_out:
        # For batch, export a simple HTML summary using the first/aggregate approach.
        # Render as a combined report page.
        html_parts = ["<html><head><meta charset='utf-8'><title>PassGuard Batch Report</title>",
                      "<style>body{font-family:Segoe UI,Arial,sans-serif;padding:20px;color:#1f2a2a;}"
                      "table{border-collapse:collapse;width:100%;}th,td{border-bottom:1px solid #d9e2df;padding:8px;text-align:left;}"
                      ".pass{color:#1f7a4d;font-weight:700}.fail{color:#b83a3a;font-weight:700}</style></head><body>",
                      "<h1>PassGuard Batch Audit (Local/Offline)</h1>",
                      "<p>No passwords were transmitted or included in this report.</p>",
                      "<table><thead><tr><th>#</th><th>Score</th><th>Risk</th><th>Policy</th><th>Common</th><th>Length</th><th>Effective Bits</th></tr></thead><tbody>"]
        for i, r in enumerate(results, start=1):
            pcls = "pass" if r.policy.passed else "fail"
            html_parts.append(
                f"<tr><td>{i}</td><td>{r.score}/100</td><td>{r.risk_level}</td>"
                f"<td class='{pcls}'>{'PASS' if r.policy.passed else 'FAIL'}</td>"
                f"<td>{'YES' if r.wordlist_match.matched else 'NO'}</td>"
                f"<td>{r.entropy.length}</td><td>{r.entropy.effective_bits}</td></tr>"
            )
        html_parts.append("</tbody></table></body></html>")
        _write_output(args.html_out, "\n".join(html_parts))
        print(f"HTML report written to: {args.html_out}")

    return 0 if all(r.policy.passed for r in results) else 1


def _cmd_web(args: argparse.Namespace) -> int:
    host = args.host
    if host not in {"127.0.0.1", "localhost", "::1"}:
        print(
            "Refusing to bind to a non-localhost address. "
            "PassGuard web dashboard must run locally (127.0.0.1) to protect privacy.",
            file=sys.stderr,
        )
        return 2
    # Import lazily so CLI works without web deps installed.
    from passguard.web.app import create_app

    policy = _load_policy(args.policy)
    matcher = _load_wordlist(args.wordlist)
    app = create_app(default_policy=policy, wordlist=matcher)
    print(f"Starting PassGuard local dashboard at http://{host}:{args.port} (offline, local-only)")
    print("Press Ctrl+C to stop.")
    app.run(host=host, port=args.port, debug=False)
    return 0


def _cmd_policies(_args: argparse.Namespace) -> int:
    print("Available policy presets:")
    print("- nist   : NIST SP 800-63B aligned (default, recommended baseline)")
    print("- strict : Stricter local policy example (min 12 + composition rules)")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as e:
        # argparse uses SystemExit for --help (0) and parse errors (2).
        code = e.code if isinstance(e.code, int) else 2
        return code

    if not args.command:
        parser.print_help()
        return 0
    try:
        if args.command == "check":
            return _cmd_check(args)
        if args.command == "batch":
            return _cmd_batch(args)
        if args.command == "web":
            return _cmd_web(args)
        if args.command == "policies":
            return _cmd_policies(args)
        parser.print_help()
        return 2
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nCancelled.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
