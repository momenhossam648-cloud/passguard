"""Self-contained HTML reporter for PassGuard.

The generated report contains no external assets and makes no network requests.
"""

from __future__ import annotations

import html
import json

from passguard.core.scorer import AuditResult


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_html_report(result: AuditResult) -> str:
    """Render a self-contained HTML audit report."""
    data = result.to_dict()
    score = result.score
    risk = result.risk_level
    risk_class = {
        "Very Weak": "very-weak",
        "Weak": "weak",
        "Fair": "fair",
        "Good": "good",
        "Strong": "strong",
    }.get(risk, "fair")

    weaknesses_html = "".join(f"<li>{_esc(w)}</li>" for w in result.weaknesses) or "<li>None detected.</li>"
    suggestions_html = "".join(f"<li>{_esc(s)}</li>" for s in result.suggestions) or "<li>No suggestions.</li>"

    policy_rows = []
    for rule in result.policy.results:
        status = "PASS" if rule.passed else "FAIL"
        cls = "pass" if rule.passed else "fail"
        policy_rows.append(
            "<tr>"
            f"<td class='{cls}'>{_esc(status)}</td>"
            f"<td>{_esc(rule.description)}</td>"
            f"<td>{_esc(rule.detail or '-')}</td>"
            "</tr>"
        )
    policy_rows_html = "".join(policy_rows)

    crack_rows = "".join(
        f"<tr><td>{_esc(k.replace('_', ' '))}</td><td>{_esc(v)}</td></tr>"
        for k, v in result.entropy.crack_times.items()
    )

    wordlist = result.wordlist_match
    wl_text = "No match found in local wordlist."
    wl_class = "pass"
    if wordlist.matched:
        wl_class = "fail"
        wl_text = f"MATCHED ({wordlist.match_type}) in local wordlist."

    # Embed JSON for machine readability, but do not include the password.
    embedded_json = html.escape(json.dumps(data, ensure_ascii=False))

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>PassGuard Audit Report</title>
  <style>
    :root {{
      --bg: #f6f8f7;
      --card: #ffffff;
      --ink: #1f2a2a;
      --muted: #5a6a6a;
      --line: #d9e2df;
      --good: #1f7a4d;
      --warn: #b36a00;
      --bad: #b83a3a;
      --accent: #0f6a5a;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; padding: 24px; background: linear-gradient(180deg, #eef4f2 0%, var(--bg) 100%);
      color: var(--ink); font-family: "Segoe UI", Tahoma, Arial, sans-serif; line-height: 1.4;
    }}
    .wrap {{ max-width: 980px; margin: 0 auto; }}
    .header {{
      background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 20px;
      box-shadow: 0 2px 10px rgba(0,0,0,0.04); margin-bottom: 16px;
    }}
    h1 {{ margin: 0 0 6px 0; font-size: 28px; color: #123f36; }}
    .sub {{ color: var(--muted); margin: 0; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin: 16px 0; }}
    .card {{
      background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 14px;
    }}
    .label {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }}
    .value {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
    .risk.very-weak, .risk.weak {{ color: var(--bad); }}
    .risk.fair {{ color: var(--warn); }}
    .risk.good, .risk.strong {{ color: var(--good); }}
    h2 {{ font-size: 18px; margin: 0 0 10px 0; color: #173d37; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    th, td {{ padding: 8px 10px; border-bottom: 1px solid var(--line); vertical-align: top; text-align: left; }}
    th {{ color: var(--muted); font-weight: 600; }}
    .pass {{ color: var(--good); font-weight: 700; }}
    .fail {{ color: var(--bad); font-weight: 700; }}
    ul {{ margin: 8px 0 0 18px; padding: 0; }}
    li {{ margin: 6px 0; }}
    .note {{
      margin-top: 16px; padding: 12px 14px; border-radius: 10px; background: #eef8f5; border: 1px solid #cfe5dd;
      color: #24584f; font-size: 14px;
    }}
    .meta {{ color: var(--muted); font-size: 12px; margin-top: 10px; }}
    code {{ background: #f1f4f3; padding: 1px 4px; border-radius: 4px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <h1>PassGuard Audit Report</h1>
      <p class="sub">Local/offline password strength and policy compliance audit. No password data was transmitted.</p>
      <div class="grid">
        <div class="card"><div class="label">Score</div><div class="value">{score}/100</div></div>
        <div class="card"><div class="label">Risk Level</div><div class="value risk {risk_class}">{_esc(risk)}</div></div>
        <div class="card"><div class="label">Effective Entropy</div><div class="value">{_esc(result.entropy.effective_bits)} bits</div></div>
        <div class="card"><div class="label">Length / Pool</div><div class="value">{_esc(result.entropy.length)} / {_esc(result.entropy.pool_size)}</div></div>
      </div>
    </div>

    <div class="card" style="margin-bottom:12px;">
      <h2>Policy Result</h2>
      <p><strong>{_esc(result.policy.summary)}</strong></p>
      <table>
        <thead><tr><th>Status</th><th>Rule</th><th>Detail</th></tr></thead>
        <tbody>{policy_rows_html}</tbody>
      </table>
    </div>

    <div class="grid">
      <div class="card">
        <h2>Dictionary Check (Local)</h2>
        <p class="{wl_class}">{_esc(wl_text)}</p>
        <p class="meta">Source: {_esc(wordlist.source or "unknown")}</p>
      </div>
      <div class="card">
        <h2>Crack-Time Estimates (Average Case)</h2>
        <table>
          <thead><tr><th>Scenario</th><th>Estimate</th></tr></thead>
          <tbody>{crack_rows}</tbody>
        </table>
      </div>
    </div>

    <div class="grid">
      <div class="card">
        <h2>Detected Weaknesses</h2>
        <ul>{weaknesses_html}</ul>
      </div>
      <div class="card">
        <h2>Actionable Suggestions</h2>
        <ul>{suggestions_html}</ul>
      </div>
    </div>

    <div class="note">
      <strong>Privacy & ethics:</strong> This report was generated locally. PassGuard does not send passwords,
      hashes, or audit results over the network. Use only for defensive auditing, security awareness, and authorized testing.
    </div>
    <p class="meta">Machine-readable data (no password included) is embedded below.</p>
    <template id="passguard-data">{embedded_json}</template>
  </div>
</body>
</html>
"""
