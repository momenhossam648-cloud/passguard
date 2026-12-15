"""Tests for CLI behavior."""

import json

from passguard.cli import main


def test_cli_help_returns_zero():
    assert main([]) == 0
    assert main(["--help"]) == 0


def test_cli_policies_command(capsys):
    code = main(["policies"])
    out = capsys.readouterr().out
    assert code == 0
    assert "nist" in out.lower()
    assert "strict" in out.lower()


def test_cli_check_with_password_outputs_report(capsys):
    code = main(["check", "--password", "Th1s-Is-A-Long-Passphrase!", "--policy", "nist"])
    out = capsys.readouterr().out
    assert "PassGuard Audit Report" in out
    assert "Score:" in out
    assert "Risk Level:" in out
    assert code in (0, 1)  # depends on policy outcome, but command should run


def test_cli_check_json_output(tmp_path, capsys):
    json_path = tmp_path / "report.json"
    code = main(
        [
            "check",
            "--password",
            "CorrectHorseBatteryStaple!2026",
            "--json",
            str(json_path),
            "--quiet",
        ]
    )
    assert code in (0, 1)
    assert json_path.exists()
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["meta"]["mode"] == "offline-local"
    assert "score" in data
    assert "policy" in data
    assert "weaknesses" in data


def test_cli_batch_audits_file(tmp_path, capsys):
    # Use synthetic/dummy values; test ensures they are not echoed into JSON report.
    secret1 = "dummy" + "123"
    secret2 = "CorrectHorse" + "BatteryStaple2026!"
    pw_file = tmp_path / "passwords.txt"
    pw_file.write_text(f"{secret1}\n{secret2}\n", encoding="utf-8")
    json_path = tmp_path / "batch.json"
    code = main(["batch", str(pw_file), "--json", str(json_path), "--quiet"])
    assert code in (0, 1)
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["meta"]["mode"] == "offline-local-batch"
    assert data["meta"]["count"] == 2
    assert len(data["results"]) == 2
    # Ensure password values are not included in batch JSON.
    serialized = json.dumps(data)
    assert secret1 not in serialized
    assert secret2 not in serialized


def test_cli_rejects_non_local_web_host(capsys):
    code = main(["web", "--host", "0.0.0.0"])
    err = capsys.readouterr().err
    assert code == 2
    assert "local" in err.lower()
