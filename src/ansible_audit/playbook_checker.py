"""Static validator for Ansible playbooks, roles, FQCN compliance, and Jinja2 templates."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml
from jinja2 import Environment, StrictUndefined

_PLAIN_SECRET_RE = re.compile(
    r"(?im)^\s*[a-z0-9_]*(?:password|passphrase|private_key|secret_key|api_token)"
    r"\s*:\s*['\"]?(?!\{\{)(?!\$ANSIBLE_VAULT)([^\s'\"]{4,})['\"]?\s*$"
)
_LEGACY_MODULES = {
    "apt",
    "yum",
    "dnf",
    "package",
    "service",
    "template",
    "copy",
    "file",
    "command",
    "shell",
    "ufw",
    "lineinfile",
}


@dataclass
class RepoIssue:
    """Single validation issue in an Ansible repository."""

    rule_id: str
    severity: str
    file_path: str
    message: str


@dataclass
class RepoCheckReport:
    """Summary of Ansible repository structural and Jinja2 checks."""

    root: str
    yaml_files_checked: int
    templates_rendered: int
    passed: bool
    issues: list[RepoIssue]

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "yaml_files_checked": self.yaml_files_checked,
            "templates_rendered": self.templates_rendered,
            "passed": self.passed,
            "issues": [asdict(i) for i in self.issues],
        }


def _collect_role_defaults(repo_root: Path) -> dict:
    """Load merged defaults across all roles for Jinja2 template rendering verification."""
    merged: dict = {
        "distro_id": "Ubuntu",
        "distro_codename": "jammy",
        "ansible_os_family": "Debian",
    }
    roles_dir = repo_root / "roles"
    if not roles_dir.is_dir():
        return merged

    for defaults_file in sorted(roles_dir.glob("*/defaults/*.yml")):
        data = yaml.safe_load(defaults_file.read_text(encoding="utf-8")) or {}
        if isinstance(data, dict):
            merged.update(data)
    return merged


def _check_tasks_list(tasks: list, file_path: str, issues: list[RepoIssue]) -> None:
    """Ensure tasks are dictionaries using FQCN modules rather than legacy short names."""
    for task in tasks:
        if not isinstance(task, dict):
            continue
        for key in task:
            if key in _LEGACY_MODULES:
                issues.append(
                    RepoIssue(
                        rule_id="ANS-002",
                        severity="MEDIUM",
                        file_path=file_path,
                        message=(
                            f"Non-FQCN module '{key}' used; prefer 'ansible.builtin.{key}' "
                            "or collection FQCN."
                        ),
                    )
                )
        if "block" in task and isinstance(task["block"], list):
            _check_tasks_list(task["block"], file_path, issues)


def check_ansible_repo(repo_root: Path) -> RepoCheckReport:
    """Validate YAML syntax, FQCN compliance, secret hygiene, and Jinja2 templates."""
    if not repo_root.is_dir():
        raise FileNotFoundError(f"Ansible repository path not found: {repo_root}")

    issues: list[RepoIssue] = []
    yaml_files = sorted(
        p
        for p in list(repo_root.rglob("*.yml")) + list(repo_root.rglob("*.yaml"))
        if ".github" not in p.parts
    )
    templates = sorted(repo_root.rglob("*.j2"))

    for yf in yaml_files:
        rel = str(yf.relative_to(repo_root))
        text = yf.read_text(encoding="utf-8")
        try:
            loaded = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            issues.append(
                RepoIssue(
                    rule_id="ANS-001",
                    severity="CRITICAL",
                    file_path=rel,
                    message=f"Invalid YAML syntax: {exc}",
                )
            )
            continue

        if _PLAIN_SECRET_RE.search(text):
            issues.append(
                RepoIssue(
                    rule_id="ANS-003",
                    severity="CRITICAL",
                    file_path=rel,
                    message="Potential plaintext secret detected; encrypt via Ansible Vault.",
                )
            )

        if isinstance(loaded, list):
            if "tasks" in yf.parts or "handlers" in yf.parts:
                _check_tasks_list(loaded, rel, issues)
            else:
                for play in loaded:
                    if isinstance(play, dict) and isinstance(play.get("tasks"), list):
                        _check_tasks_list(play["tasks"], rel, issues)

    context = _collect_role_defaults(repo_root)
    jinja_env = Environment(undefined=StrictUndefined, keep_trailing_newline=True)
    rendered_count = 0

    for tpl in templates:
        rel = str(tpl.relative_to(repo_root))
        try:
            tmpl = jinja_env.from_string(tpl.read_text(encoding="utf-8"))
            tmpl.render(**context)
            rendered_count += 1
        except Exception as exc:
            issues.append(
                RepoIssue(
                    rule_id="ANS-004",
                    severity="HIGH",
                    file_path=rel,
                    message=f"Jinja2 template rendering error: {exc}",
                )
            )

    return RepoCheckReport(
        root=str(repo_root),
        yaml_files_checked=len(yaml_files),
        templates_rendered=rendered_count,
        passed=(len(issues) == 0),
        issues=issues,
    )
