"""Tests for Ansible playbook/Jinja2 validator, CIS host compliance, and CLI."""

import json
from pathlib import Path

from ansible_audit.cli import main
from ansible_audit.host_compliance import evaluate_host_snapshot
from ansible_audit.playbook_checker import check_ansible_repo

ROOT = Path(__file__).resolve().parent.parent


def test_ansible_repo_passes_yaml_fqcn_and_jinja2_checks() -> None:
    report = check_ansible_repo(ROOT)
    assert report.passed is True
    assert report.yaml_files_checked >= 14
    assert report.templates_rendered == 4
    assert report.issues == []


def test_non_fqcn_and_plaintext_secret_detected(tmp_path: Path) -> None:
    tasks = tmp_path / "roles" / "bad" / "tasks"
    tasks.mkdir(parents=True)
    (tasks / "main.yml").write_text(
        "---\n- name: Install curl\n  apt:\n    name: curl\n",
        encoding="utf-8",
    )
    (tmp_path / "vars.yml").write_text("db_password: insecure-demo-literal\n", encoding="utf-8")

    rep = check_ansible_repo(tmp_path)
    rule_ids = {i.rule_id for i in rep.issues}
    assert rep.passed is False
    assert {"ANS-002", "ANS-003"}.issubset(rule_ids)


def test_host_compliance_snapshots() -> None:
    comp = json.loads(
        (ROOT / "examples" / "host_snapshot_compliant.json").read_text(encoding="utf-8")
    )
    noncomp = json.loads(
        (ROOT / "examples" / "host_snapshot_noncompliant.json").read_text(encoding="utf-8")
    )

    rep_ok = evaluate_host_snapshot(comp)
    rep_bad = evaluate_host_snapshot(noncomp)

    assert rep_ok.passed is True
    assert rep_ok.compliance_pct == 100.0
    assert rep_bad.passed is False
    assert rep_bad.compliance_pct == 0.0


def test_cli_exit_codes() -> None:
    comp_path = str(ROOT / "examples" / "host_snapshot_compliant.json")
    noncomp_path = str(ROOT / "examples" / "host_snapshot_noncompliant.json")
    assert main(["check-repo", str(ROOT), "--strict"]) == 0
    assert main(["audit-host", comp_path, "--strict"]) == 0
    assert main(["audit-host", noncomp_path, "--strict"]) == 1
    assert main(["audit-host", str(ROOT / "missing.json")]) == 2
