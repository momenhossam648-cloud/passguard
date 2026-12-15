"""Local-only Flask dashboard for PassGuard.

Security/privacy properties:
- Binds to 127.0.0.1 by default (enforced by CLI).
- No external assets, no CDN, no analytics.
- No network calls; all analysis is local.
- Passwords are processed in-memory for the request and not stored.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from flask import Flask, jsonify, render_template_string, request

from passguard.core.policy import load_nist_policy
from passguard.core.scorer import audit_password
from passguard.core.wordlist import WordlistMatcher


INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>PassGuard Local Dashboard</title>
  <style>
    :root { --bg:#f4f7f6; --card:#fff; --ink:#1f2a2a; --muted:#5a6a6a; --line:#d8e3df; --accent:#0f6a5a; --bad:#b83a3a; --warn:#b36a00; --good:#1f7a4d; }
    *{box-sizing:border-box} body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--ink);padding:20px}
    .wrap{max-width:980px;margin:0 auto}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:14px}
    h1{margin:0 0 6px;color:#123f36}.muted{color:var(--muted)} label{display:block;font-weight:600;margin:10px 0 6px}
    input[type=password],input[type=text],select{width:100%;padding:10px;border:1px solid #c8d8d3;border-radius:8px;font-size:15px}
    .row{display:grid;grid-template-columns:1fr 220px;gap:12px} .btn{margin-top:12px;background:var(--accent);color:#fff;border:none;padding:10px 14px;border-radius:8px;font-size:15px;cursor:pointer}
    .btn:hover{opacity:.92} .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}
    .metric{border:1px solid var(--line);border-radius:10px;padding:10px}.k{font-size:12px;color:var(--muted);text-transform:uppercase}.v{font-size:22px;font-weight:700;margin-top:4px}
    .risk-very-weak,.risk-weak{color:var(--bad)} .risk-fair{color:var(--warn)} .risk-good,.risk-strong{color:var(--good)}
    table{width:100%;border-collapse:collapse} th,td{padding:8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;font-size:14px}
    .pass{color:var(--good);font-weight:700}.fail{color:var(--bad);font-weight:700} ul{margin:8px 0 0 18px}
    .note{background:#eef8f5;border:1px solid #cfe5dd;color:#24584f;padding:10px 12px;border-radius:8px;font-size:14px}
    .hidden{display:none} .small{font-size:12px}
    @media (max-width:700px){.row{grid-template-columns:1fr}}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card">
      <h1>PassGuard Local Dashboard</h1>
      <p class="muted">Offline password strength & policy compliance audit. Runs on <code>127.0.0.1</code> only. No passwords are transmitted or stored.</p>
      <div class="note"><strong>Privacy:</strong> Analysis happens locally in this app process. Do not use real production passwords on shared machines; prefer testing with dummy/synthetic examples.</div>
    </div>

    <div class="card">
      <form id="audit-form">
        <label for="password">Password (input stays local)</label>
        <input id="password" name="password" type="password" autocomplete="off" required>
        <div class="row">
          <div>
            <label for="username">Optional username/identifier (local context check)</label>
            <input id="username" name="username" type="text" autocomplete="off" placeholder="e.g. jsmith">
          </div>
          <div>
            <label for="policy">Policy preset</label>
            <select id="policy" name="policy">
              <option value="nist" selected>NIST SP 800-63B (aligned)</option>
              <option value="strict">Strict Local Policy</option>
            </select>
          </div>
        </div>
        <button class="btn" type="submit">Audit locally</button>
        <p class="muted small">Tip: use a passphrase (several random words). This tool never sends data over the network.</p>
      </form>
    </div>

    <div id="results" class="hidden">
      <div class="card">
        <div class="grid">
          <div class="metric"><div class="k">Score</div><div id="m-score" class="v"></div></div>
          <div class="metric"><div class="k">Risk</div><div id="m-risk" class="v"></div></div>
          <div class="metric"><div class="k">Effective Entropy</div><div id="m-entropy" class="v"></div></div>
          <div class="metric"><div class="k">Policy</div><div id="m-policy" class="v"></div></div>
        </div>
      </div>

      <div class="card">
        <h3 style="margin-top:0">Policy Checks</h3>
        <table><thead><tr><th>Status</th><th>Rule</th><th>Detail</th></tr></thead><tbody id="policy-rows"></tbody></table>
      </div>

      <div class="card">
        <h3 style="margin-top:0">Estimated Crack Times (average case)</h3>
        <table><thead><tr><th>Scenario</th><th>Estimate</th></tr></thead><tbody id="crack-rows"></tbody></table>
      </div>

      <div class="card">
        <div class="row">
          <div>
            <h3 style="margin-top:0">Detected Weaknesses</h3>
            <ul id="weaknesses"></ul>
          </div>
          <div>
            <h3 style="margin-top:0">Suggestions</h3>
            <ul id="suggestions"></ul>
          </div>
        </div>
      </div>
    </div>
  </div>

<script>
(function() {
  const form = document.getElementById('audit-form');
  const results = document.getElementById('results');
  const policyRows = document.getElementById('policy-rows');
  const crackRows = document.getElementById('crack-rows');
  const weaknesses = document.getElementById('weaknesses');
  const suggestions = document.getElementById('suggestions');

  function esc(s) {
    return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }
  function riskClass(level) {
    return 'risk-' + String(level).toLowerCase().replace(/\\s+/g,'-');
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const password = document.getElementById('password').value;
    const username = document.getElementById('username').value;
    const policy = document.getElementById('policy').value;
    const resp = await fetch('/api/audit', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({password, username, policy})
    });
    const data = await resp.json();
    if (!resp.ok) { alert(data.error || 'Audit failed'); return; }

    document.getElementById('m-score').textContent = data.score + '/100';
    const riskEl = document.getElementById('m-risk');
    riskEl.textContent = data.risk_level;
    riskEl.className = 'v ' + riskClass(data.risk_level);
    document.getElementById('m-entropy').textContent = data.entropy.effective_bits + ' bits';
    const pol = document.getElementById('m-policy');
    pol.textContent = data.policy.passed ? 'PASS' : 'FAIL';
    pol.className = 'v ' + (data.policy.passed ? 'risk-strong' : 'risk-weak');

    policyRows.innerHTML = data.policy.results.map(r =>
      `<tr><td class="${r.passed ? 'pass':'fail'}">${r.passed ? 'PASS':'FAIL'}</td><td>${esc(r.description)}</td><td>${esc(r.detail || '-')}</td></tr>`
    ).join('');

    crackRows.innerHTML = Object.entries(data.entropy.crack_times).map(([k,v]) =>
      `<tr><td>${esc(k.replace(/_/g,' '))}</td><td>${esc(v)}</td></tr>`
    ).join('');

    weaknesses.innerHTML = (data.weaknesses.length ? data.weaknesses : ['None detected.']).map(w => `<li>${esc(w)}</li>`).join('');
    suggestions.innerHTML = (data.suggestions.length ? data.suggestions : ['No suggestions.']).map(s => `<li>${esc(s)}</li>`).join('');

    results.classList.remove('hidden');
  });
})();
</script>
</body>
</html>
"""


def _policy_from_name(name: str) -> Dict[str, Any]:
    n = (name or "nist").strip().lower()
    if n in {"nist", "default"}:
        return load_nist_policy()
    if n == "strict":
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
    return load_nist_policy()


def create_app(
    *,
    default_policy: Optional[Dict[str, Any]] = None,
    wordlist: Optional[WordlistMatcher] = None,
) -> Flask:
    """Create the local Flask app."""
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False
    matcher = wordlist or WordlistMatcher.from_default()
    base_policy = default_policy or load_nist_policy()

    @app.get("/")
    def index() -> str:
        return render_template_string(INDEX_HTML)

    @app.post("/api/audit")
    def api_audit():
        payload = request.get_json(silent=True) or {}
        password = payload.get("password", "")
        username = payload.get("username") or None
        policy_name = payload.get("policy") or base_policy.get("name", "nist")
        # Allow selecting by preset name from UI; fallback to configured default.
        if isinstance(policy_name, str) and policy_name.lower() in {"nist", "strict", "default"}:
            policy = _policy_from_name(policy_name)
        else:
            policy = base_policy

        if not isinstance(password, str):
            return jsonify({"error": "Password must be a string."}), 400
        if password == "":
            return jsonify({"error": "Password is required."}), 400
        if len(password) > 1024:
            return jsonify({"error": "Password is too long for interactive audit."}), 400

        result = audit_password(password, policy=policy, username=username, wordlist=matcher)
        # Password is not stored; result contains no password value.
        return jsonify(result.to_dict())

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "mode": "offline-local"})

    return app
