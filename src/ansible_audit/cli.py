"""CLI and formatters for ansible-linux-security-hardening."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ansible_audit.host_compliance import HostComplianceReport, evaluate_host_snapshot
from ansible_audit.playbook_checker import RepoCheckReport, check_ansible_repo


def _format_repo_markdown(report: RepoCheckReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"# Ansible Repository Security Validation: `{report.root}`",
        "",
        f"- **Status:** {status}",
        f"- **YAML Files Checked:** {report.yaml_files_checked}",
        f"- **Jinja2 Templates Rendered:** {report.templates_rendered}",
        f"- **Issues:** {len(report.issues)}",
        "",
    ]
    if not report.issues:
        lines.append("All Ansible YAML syntax, FQCN, secret hygiene, and Jinja2 checks passed.")
        return "\n".join(lines)

    lines.extend(["| Rule | Severity | File | Message |", "|---|---|---|---|"])
    for issue in report.issues:
        lines.append(
            f"| `{issue.rule_id}` | {issue.severity} | `{issue.file_path}` | {issue.message} |"
        )
    return "\n".join(lines)


def _format_host_markdown(report: HostComplianceReport) -> str:
    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"# Linux Host CIS Compliance Report: `{report.hostname}`",
        "",
        f"- **Status:** {status} ({report.passed_controls}/{report.total_controls} controls, "
        f"{report.compliance_pct:.1f}%)",
        "",
        "| Control | Category | Result | Expected | Actual |",
        "|---|---|---|---|---|",
    ]
    for r in report.results:
        res_text = "PASS" if r.passed else "FAIL"
        lines.append(
            f"| `{r.control_id}` | {r.category} | {res_text} | `{r.expected}` | `{r.actual}` |"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Create CLI parser."""
    parser = argparse.ArgumentParser(
        prog="ansible-audit",
        description="Validate Ansible hardening roles and evaluate host CIS compliance snapshots.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_repo = sub.add_parser("check-repo", help="Validate Ansible YAML, FQCN, and Jinja2 templates.")
    p_repo.add_argument("path", default=".", nargs="?", help="Ansible repository root.")
    p_repo.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_repo.add_argument("--strict", action="store_true")

    p_host = sub.add_parser("audit-host", help="Evaluate JSON host compliance snapshot.")
    p_host.add_argument("snapshot", help="Path to JSON host snapshot.")
    p_host.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_host.add_argument("--strict", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "check-repo":
        root = Path(args.path)
        if not root.is_dir():
            print(f"Error: directory not found: {root}", file=sys.stderr)
            return 2
        rep = check_ansible_repo(root)
        output = (
            json.dumps(rep.to_dict(), indent=2)
            if args.format == "json"
            else _format_repo_markdown(rep)
        )
        print(output)
        return 1 if (args.strict and not rep.passed) else 0

    snap_path = Path(args.snapshot)
    if not snap_path.is_file():
        print(f"Error: snapshot file not found: {snap_path}", file=sys.stderr)
        return 2
    snapshot = json.loads(snap_path.read_text(encoding="utf-8"))
    host_rep = evaluate_host_snapshot(snapshot)
    print(
        json.dumps(host_rep.to_dict(), indent=2)
        if args.format == "json"
        else _format_host_markdown(host_rep)
    )
    return 1 if (args.strict and not host_rep.passed) else 0
