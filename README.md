# PassGuard — Local Password Strength & Policy Compliance Auditor

PassGuard is a **production-grade, modular, 100% offline** Python tool for password strength and policy compliance auditing. It is designed for **security awareness, defensive auditing, and academic/portfolio demonstration**.

> **Privacy-first by design:** PassGuard runs strictly on the local machine. It **never** transmits passwords, hashes, or audit results over the network.

---

## Why local/offline auditing matters (ethics & privacy)

Password auditing tools can be dangerous when they send secrets to third-party services. Even “just checking strength” on a remote site can expose:

- the password itself (or patterns that reveal it),
- metadata (timing, IP, user context),
- organizational credential policy weaknesses.

**PassGuard’s ethical model is defensive:**

- **No network calls** in the analysis path.
- **No telemetry/analytics**.
- **Masked interactive input** (`getpass`) so passwords are not echoed or stored in shell history.
- **No password values in batch JSON reports** (only scores/findings).
- Web dashboard binds to **`127.0.0.1` only** (localhost) and uses no external assets/CDNs.

Use PassGuard only for **authorized auditing**, education, and improving password hygiene.

---

## Features

- **Offline analysis engine** (no network required)
  - Shannon entropy (character distribution)
  - Character-pool size estimation and pool-based entropy
  - Estimated crack-time tiers (illustrative, average-case)
- **Pattern detection**
  - keyboard walks (e.g., `qwerty`, `asdf`)
  - repeated characters and repeated blocks
  - numeric/alphabetic sequences
  - date/year patterns
  - l33t-speak normalization (e.g., `@ -> a`, `0 -> o`, `3 -> e`, `$ -> s`) before dictionary checks
- **Local dictionary/common-password matching**
  - bundled sample list (`data/sample_common_passwords.txt`)
  - fast set-based lookup (O(1) average); interface supports swapping in a Bloom filter for very large lists
- **Configurable policy engine**
  - preset aligned with **NIST SP 800-63B** memorized-secret guidance
  - optional stricter local policy example (composition rules)
- **Scoring & remediation**
  - 0–100 score + risk level
  - detected weaknesses
  - actionable improvement suggestions
- **Interfaces**
  - CLI (interactive masked check, batch audit, policy selection)
  - JSON export
  - self-contained HTML report (no external assets)
  - local-only Flask dashboard (`127.0.0.1`)

---

## Architecture

```text
passguard/
├── passguard/
│   ├── __init__.py
│   ├── core/
│   │   ├── entropy.py        # Shannon entropy, pool-size entropy, crack-time tiers
│   │   ├── patterns.py       # Keyboard walks, repeats, sequences, dates, l33t normalization
│   │   ├── wordlist.py       # Offline dictionary/common-password matcher (set lookup)
│   │   ├── policy.py         # Configurable policy engine + NIST 800-63B-aligned preset
│   │   └── scorer.py         # Combines signals into score/risk/weaknesses/suggestions
│   ├── reporters/
│   │   ├── cli_reporter.py   # Rich terminal report
│   │   ├── json_reporter.py  # Structured JSON export
│   │   └── html_reporter.py  # Self-contained offline HTML report
│   ├── cli.py                # CLI (check/batch/web/policies)
│   └── web/
│       └── app.py            # Local-only Flask dashboard (127.0.0.1)
├── data/
│   └── sample_common_passwords.txt
├── tests/                    # Pytest unit tests
├── .github/workflows/ci.yml  # GitHub Actions (pytest + ruff)
├── pyproject.toml
├── requirements.txt
└── README.md
```

### Design decisions

- **Modular core**: entropy, patterns, dictionary, policy, and scoring are separated for clarity, testing, and extensibility.
- **Conservative scoring**: human-chosen passwords are often predictable; the scorer combines multiple signals and penalizes common patterns/dictionary hits.
- **Offline by default**: no HTTP clients, no remote wordlists, no CDN assets in HTML.
- **Safe CLI ergonomics**: interactive mode uses `getpass` to avoid echo/history leaks.
- **Explainable output**: reports show *why* a password is weak and *how* to improve it.

---

## Security concepts (explained)

### 1) Shannon entropy
Shannon entropy measures unpredictability based on symbol distribution. For a password, it estimates information content from character frequencies.

- Useful for spotting low-variation inputs (e.g., repeated characters).
- **Not sufficient alone**: a predictable but “varied-looking” password can still be weak if it’s common or patterned.

### 2) Character pool & pool entropy
Pool entropy estimates `length * log2(pool_size)`, where pool size is inferred from character classes (lower/upper/digit/symbol/unicode).

- Assumes random selection from the pool (often optimistic for human passwords).
- PassGuard uses this as one signal, not the only decision factor.

### 3) l33t-speak normalization
Users often substitute characters (`P@ssw0rd`, `adm1n`, `5ecret`). PassGuard normalizes common substitutions before dictionary checks so these variants are still detected.

This is a defensive technique to reduce false negatives in common-password detection.

### 4) NIST SP 800-63B principles (memorized secrets)
The default policy preset is aligned with key NIST SP 800-63B ideas:

- enforce a **minimum length** (8+; longer recommended)
- allow/passphrase-friendly lengths (supports long inputs)
- **screen against common/compromised passwords**
- avoid making arbitrary composition rules the primary defense
- no mandatory periodic rotation rule

*Note:* This project provides an aligned local preset for education/auditing, not formal compliance certification.

---

## Installation

### Requirements
- Python 3.10+

### Install (editable, recommended for development)

```bash
cd D:\passguard
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -e .
```

### Install with web dashboard dependencies only

```bash
pip install -e ".[web]"
```

---

## Usage

### 1) Interactive CLI check (recommended)
Uses masked input (`getpass`) so the password is not echoed:

```bash
passguard check
```

Options:

```bash
passguard check --policy nist
passguard check --policy strict --username jsmith
passguard check --json report.json --html report.html
```

> Avoid `--password "..."` on shared systems because command-line arguments may be captured by shell history/process listings.

### 2) Batch audit (synthetic/dummy lists only)
Audits a local text file (one password per line). The CLI prints only summary metrics per item (no password values).

```bash
passguard batch .\data\sample_common_passwords.txt
passguard batch .\tests\fixtures\dummy_passwords.txt --json batch-report.json
```

### 3) Local web dashboard (offline, localhost-only)
Starts a local Flask app bound to `127.0.0.1`:

```bash
passguard web
# then open http://127.0.0.1:5000
```

The app refuses non-localhost bind addresses.

### 4) List policy presets

```bash
passguard policies
```

---

## Example output (CLI)

```text
PassGuard Audit Report (local/offline)
========================================
Score: 24/100
Risk Level: Weak
...
Dictionary check:
- MATCHED (normalized) value='password'
...
Suggestions:
- Avoid common words with predictable substitutions (e.g., @ for a, 0 for o).
- Use at least 12-16 characters; a passphrase of several words works well.
```

(Actual output includes entropy details, crack-time estimates, and policy rule results.)

---

## Running tests

```bash
pytest
```

Run linter:

```bash
ruff check .
```

---

## Reports

### JSON
`passguard check --json report.json` writes a structured report containing:
- score/risk
- entropy metrics and crack-time estimates
- pattern findings
- dictionary match result
- policy rule pass/fail details
- weaknesses and suggestions

### HTML
`passguard check --html report.html` writes a **self-contained** report (inline CSS, no external JS/CSS/fonts). Safe to open offline.

---

## Limitations (important)

- Crack-time estimates are **heuristics** (assume average case and specific guess rates). Real attacks vary widely.
- The bundled wordlist is a **small sample** for demo/testing. For real defensive auditing, use a larger *local* authorized list.
- A strong score does **not** guarantee safety (phishing, malware, reuse, breaches, or poor storage can still compromise accounts).
- No network breach-lookup services are used by design (privacy). You can extend locally with authorized offline datasets.

---

## Future roadmap

- Optional local Bloom filter backend for very large wordlists
- Have I Been Pwned *k-anonymity* mode as an **explicit opt-in** (disabled by default; privacy tradeoffs documented)
- Password manager generator integration guidance (local only)
- Policy packs for organizational baselines (local config files)
- Additional reporters (SARIF/CSV) for internal audit pipelines
- Entropy/model improvements (zxcvbn-like heuristics, fully offline)
- Localization/i18n for reports and CLI

---

## License

MIT (see `pyproject.toml` license metadata). You may add a `LICENSE` file if you plan to publish.
