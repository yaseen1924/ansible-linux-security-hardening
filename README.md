# Ansible Linux Security Hardening

[![CI Validation](https://github.com/yaseen1924/ansible-linux-security-hardening/actions/workflows/ci.yml/badge.svg)](https://github.com/yaseen1924/ansible-linux-security-hardening/actions/workflows/ci.yml)
[![Ansible](https://img.shields.io/badge/Ansible-CIS_Roles-EE0000?logo=ansible&logoColor=white)](https://www.ansible.com/)
[![Linux Security](https://img.shields.io/badge/Linux-CIS_Baseline-FCC624?logo=linux&logoColor=black)](https://www.cisecurity.org/)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## 1. Professional Project Overview

**Ansible Linux Security Hardening** delivers modular, CIS-aligned **Ansible roles** for Linux server baseline hardening (`ssh_hardening`, `firewall_ufw`, `sysctl_hardening`, `auditd_logging`, `security_patching`) alongside a Python compliance validator (`ansible-audit`) that verifies YAML syntax, Fully Qualified Collection Names (FQCN), Jinja2 template rendering, secret hygiene, and host CIS compliance snapshots.

## 2. Project Objectives

- Automate repeatable CIS Linux security configuration across staging and production server inventories.
- Enforce FQCN module conventions (`ansible.builtin.*`, `community.general.ufw`), strict SSH settings, default-deny host firewalls, kernel sysctl protections, immutable auditd rules, and automated security patching.
- Provide pre-commit repository validation (`check-repo`) and post-hardening host compliance scoring (`audit-host`).

## 3. Key Features

- **Five Modular Ansible Roles**:
  - `ssh_hardening`: Disables root login and password authentication, limits `MaxAuthTries` to 3, enforces `Protocol 2`, disables X11/TCP forwarding, and validates `sshd -t -f %s` before restarting.
  - `firewall_ufw`: Sets default-deny incoming policy, allows explicitly approved TCP ports (`22`, `443`), and enables UFW logging.
  - `sysctl_hardening`: Disables IP forwarding and ICMP redirects while enabling reverse-path filtering, SYN cookies, ASLR (`kernel.randomize_va_space = 2`), and core dump restrictions.
  - `auditd_logging`: Monitors `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/var/log/auth.log`, and privileged `execve` syscalls with immutable `-e 2` locking.
  - `security_patching`: Configures unattended security updates with controlled reboot settings.
- **Python Repository & Host Compliance Validator**: Verifies YAML parsing, detects legacy non-FQCN modules (`ANS-002`) and plaintext secrets (`ANS-003`), renders every `.j2` template under `StrictUndefined`, and scores JSON host snapshots across 10 CIS controls.

## 4. Technologies and Tools Used

| Category | Technology / Tool | Role in Project |
|---|---|---|
| Configuration Management | Ansible (`ansible-core`, `community.general`) | Declarative Linux hardening roles, inventories, and playbooks |
| Templating | Jinja2 (`StrictUndefined` verified) | Parameterized `sshd_config`, `auditd`, `sysctl`, and `apt` configs |
| Compliance CLI | Python 3.11+, PyYAML, Jinja2 (`ansible-audit`) | Static role/template validation and 10-control CIS host scorer |
| Testing & CI | pytest, Ruff, GitHub Actions (`ansible-playbook --syntax-check`) | Automated validation across Python and Ansible syntax |

## 5. System Architecture / Workflow

1. **Pre-Flight Repository Validation**: `ansible_audit.playbook_checker` scans all YAML files for syntax/FQCN/secret hygiene and compiles every `.j2` template against merged role defaults.
2. **Playbook Execution**: `playbooks/site.yml` applies the five roles sequentially across `staging` or `production` inventories; `playbooks/audit.yml` runs read-only checks.
3. **Host Compliance Scoring**: `ansible_audit.host_compliance` evaluates exported host snapshots (`CIS-SSH-1..3`, `CIS-FW-1`, `CIS-SYS-1..3`, `CIS-AUD-1`, `CIS-PAT-1..2`) and generates a percentage compliance score.

## 6. Project Architecture Diagram

```mermaid
flowchart LR
    INV["Inventories (staging / production)"] --> SITE["playbooks/site.yml"]
    SITE --> R1["ssh_hardening"]
    SITE --> R2["firewall_ufw"]
    SITE --> R3["sysctl_hardening"]
    SITE --> R4["auditd_logging"]
    SITE --> R5["security_patching"]
    SITE --> CHECK["ansible-audit check-repo"]
    SNAP["Host JSON Snapshot"] --> HOST["ansible-audit audit-host"]
```

## 7. Repository Structure

```text
ansible-linux-security-hardening/
├── .github/
│   └── workflows/
│       └── ci.yml
├── examples/
│   ├── host_snapshot_compliant.json
│   └── host_snapshot_noncompliant.json
├── inventories/
│   ├── production/
│   │   ├── group_vars/
│   │   │   └── all.yml
│   │   └── hosts.ini
│   └── staging/
│       ├── group_vars/
│       │   └── all.yml
│       └── hosts.ini
├── playbooks/
│   ├── audit.yml
│   └── site.yml
├── roles/
│   ├── auditd_logging/
│   ├── firewall_ufw/
│   ├── security_patching/
│   ├── ssh_hardening/
│   └── sysctl_hardening/
├── src/
│   └── ansible_audit/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py
│       ├── host_compliance.py
│       └── playbook_checker.py
├── tests/
│   └── test_ansible_audit.py
├── .gitignore
├── LICENSE
├── ansible.cfg
├── pyproject.toml
└── requirements.txt
```

## 8. Prerequisites

- Python 3.10+ (verified locally on Python 3.13.0)
- `ansible-core` and `community.general` collection (verified in GitHub Actions CI via `ansible-playbook --syntax-check`)
- Target Ubuntu/Debian Linux nodes with SSH key access only when applying live changes

## 9. Installation and Setup

```bash
git clone https://github.com/yaseen1924/ansible-linux-security-hardening.git
cd ansible-linux-security-hardening
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

## 10. Configuration

- **`ansible.cfg`**: Enables strict `host_key_checking = True`, disables retry files, and points `roles_path` to `roles/`.
- **`inventories/<env>/group_vars/all.yml`**: Configures environment-specific `ssh_allowed_users`, `ufw_allowed_tcp_ports`, and patching policies.

## 11. Step-by-Step Execution Instructions

1. **Validate all YAML files, FQCN usage, and Jinja2 templates**:
   ```bash
   python -m ansible_audit check-repo . --strict
   ```
2. **Audit compliant and non-compliant host snapshots**:
   ```bash
   python -m ansible_audit audit-host examples/host_snapshot_compliant.json --strict
   python -m ansible_audit audit-host examples/host_snapshot_noncompliant.json
   ```
3. **Run Ansible syntax check and dry-run check mode** (on Linux control node with Ansible):
   ```bash
   ansible-playbook -i inventories/staging/hosts.ini playbooks/site.yml --syntax-check
   ansible-playbook -i inventories/staging/hosts.ini playbooks/site.yml --check --diff
   ```

## 12. Usage Examples

Export JSON compliance telemetry for SIEM or GRC ingestion:

```bash
python -m ansible_audit audit-host examples/host_snapshot_compliant.json --format json
```

## 13. Testing and Validation

### Local Verification (Executed)

```bash
ruff check src tests
python -m pytest -v
```

Observed results:
- `pytest -v`: `4 passed in 0.24s` verifying 16 YAML files, 4 Jinja2 templates rendered with `StrictUndefined`, non-FQCN/secret detection (`ANS-002`/`ANS-003`), compliant (`100.0%`) vs. non-compliant (`0.0%`) host compliance snapshots, and CLI exit codes.
- `ruff check src tests`: verified clean after formatting.

### GitHub Actions CI & Environment Scope

- `.github/workflows/ci.yml` runs `ruff check`, `pytest -v`, `ansible_audit check-repo --strict`, `ansible_audit audit-host --strict`, and `ansible-playbook --syntax-check` for both `playbooks/site.yml` and `playbooks/audit.yml` on `ubuntu-latest`.
- `ansible-playbook` cannot run directly on the local Windows authoring host and no live managed Linux target hosts are attached; live playbook execution requires SSH reachability to Ubuntu/Debian nodes.

## 14. Security Considerations

- **SSH Hardening Validation**: `ssh_hardening` passes `validate: "/usr/sbin/sshd -t -f %s"` before applying `sshd_config` to prevent SSH lockouts.
- **Zero Plaintext Secrets**: `ANS-003` blocks unencrypted secrets in Ansible YAML variables in favor of `$ANSIBLE_VAULT` or external secret lookups.
- **Host Key Checking**: `ansible.cfg` sets `host_key_checking = True` to mitigate MITM risk.

## 15. Expected Results

Verified output from `python -m ansible_audit check-repo . --strict`:

```markdown
# Ansible Repository Security Validation: `.`

- **Status:** PASS
- **YAML Files Checked:** 16
- **Jinja2 Templates Rendered:** 4
- **Issues:** 0

All Ansible YAML syntax, FQCN, secret hygiene, and Jinja2 checks passed.
```

## 16. Workflow & Output Examples

Verified output from `python -m ansible_audit audit-host examples/host_snapshot_compliant.json --strict`:

```markdown
# Linux Host CIS Compliance Report: `app-prd-01.example.internal`

- **Status:** PASS (10/10 controls, 100.0%)
```

Verified output from `python -m ansible_audit audit-host examples/host_snapshot_noncompliant.json`:

```markdown
# Linux Host CIS Compliance Report: `legacy-vm-09.example.internal`

- **Status:** FAIL (0/10 controls, 0.0%)
```

## 17. Troubleshooting

- **`community.general.ufw` not found during syntax check**: Install the collection with `ansible-galaxy collection install community.general`.
- **`ANS-002` failure**: Replace legacy short module names (e.g., `apt:`) with their FQCN (`ansible.builtin.apt:`).

## 18. Future Improvements

- Add Molecule test scenarios using Docker/systemd containers for live idempotency verification.
- Extend `security_patching` with RHEL/Rocky Linux `dnf-automatic` support.

## 19. License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for full details.
