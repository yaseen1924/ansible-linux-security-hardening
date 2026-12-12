"""CIS Linux host snapshot compliance evaluator."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass
class HostControlResult:
    """Single CIS Linux control evaluation result."""

    control_id: str
    category: str
    passed: bool
    expected: str
    actual: str


@dataclass
class HostComplianceReport:
    """Aggregated CIS Linux compliance score and failed controls."""

    hostname: str
    total_controls: int
    passed_controls: int
    compliance_pct: float
    passed: bool
    results: list[HostControlResult]

    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "total_controls": self.total_controls,
            "passed_controls": self.passed_controls,
            "compliance_pct": self.compliance_pct,
            "passed": self.passed,
            "results": [asdict(r) for r in self.results],
        }


def evaluate_host_snapshot(snapshot: dict) -> HostComplianceReport:
    """Evaluate a JSON host hardening snapshot against 10 CIS-aligned controls."""
    if not isinstance(snapshot, dict) or "hostname" not in snapshot:
        raise ValueError("Host snapshot must be a JSON object containing 'hostname'.")

    sshd = snapshot.get("sshd") or {}
    ufw = snapshot.get("ufw") or {}
    sysctl = snapshot.get("sysctl") or {}
    auditd = snapshot.get("auditd") or {}
    patching = snapshot.get("patching") or {}

    checks = [
        (
            "CIS-SSH-1",
            "SSH",
            str(sshd.get("PermitRootLogin", "")).lower() == "no",
            "no",
            str(sshd.get("PermitRootLogin", "unset")),
        ),
        (
            "CIS-SSH-2",
            "SSH",
            str(sshd.get("PasswordAuthentication", "")).lower() == "no",
            "no",
            str(sshd.get("PasswordAuthentication", "unset")),
        ),
        (
            "CIS-SSH-3",
            "SSH",
            int(sshd.get("MaxAuthTries", 99)) <= 4,
            "<= 4",
            str(sshd.get("MaxAuthTries", "unset")),
        ),
        (
            "CIS-FW-1",
            "Firewall",
            bool(ufw.get("enabled")) and str(ufw.get("default_incoming", "")).lower() == "deny",
            "enabled=true, default_incoming=deny",
            f"enabled={ufw.get('enabled')}, default_incoming={ufw.get('default_incoming')}",
        ),
        (
            "CIS-SYS-1",
            "Sysctl",
            int(sysctl.get("net.ipv4.ip_forward", 1)) == 0,
            "0",
            str(sysctl.get("net.ipv4.ip_forward", "unset")),
        ),
        (
            "CIS-SYS-2",
            "Sysctl",
            int(sysctl.get("net.ipv4.tcp_syncookies", 0)) == 1,
            "1",
            str(sysctl.get("net.ipv4.tcp_syncookies", "unset")),
        ),
        (
            "CIS-SYS-3",
            "Sysctl",
            int(sysctl.get("kernel.randomize_va_space", 0)) == 2,
            "2",
            str(sysctl.get("kernel.randomize_va_space", "unset")),
        ),
        (
            "CIS-AUD-1",
            "Auditd",
            bool(auditd.get("service_active")) and int(auditd.get("cis_rules_loaded", 0)) >= 6,
            "service_active=true, rules>=6",
            (
                f"service_active={auditd.get('service_active')}, "
                f"rules={auditd.get('cis_rules_loaded')}"
            ),
        ),
        (
            "CIS-PAT-1",
            "Patching",
            bool(patching.get("unattended_upgrades_enabled")),
            "true",
            str(patching.get("unattended_upgrades_enabled", False)),
        ),
        (
            "CIS-PAT-2",
            "Patching",
            int(patching.get("pending_security_updates", 999)) == 0,
            "0",
            str(patching.get("pending_security_updates", "unset")),
        ),
    ]

    results = [
        HostControlResult(
            control_id=cid,
            category=cat,
            passed=ok,
            expected=exp,
            actual=act,
        )
        for cid, cat, ok, exp, act in checks
    ]
    passed_count = sum(1 for r in results if r.passed)
    total = len(results)
    pct = round((passed_count / total) * 100.0, 1)

    return HostComplianceReport(
        hostname=str(snapshot["hostname"]),
        total_controls=total,
        passed_controls=passed_count,
        compliance_pct=pct,
        passed=(passed_count == total),
        results=results,
    )
