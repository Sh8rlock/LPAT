# LPAT — Linux Purple Assessment Toolkit

**Attack Simulation & Defense Validation**

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red.svg)](https://attack.mitre.org/)

LPAT is a Python-based purple team toolkit that simulates real-world attack chains mapped to **MITRE ATT&CK**, then validates whether your detection rules catch them — generating a coverage gap report with prioritized remediation recommendations.

Built for cybersecurity professionals who need to **prove their defenses work**, not just assume they do.

---

## Why LPAT?

Most security teams deploy SIEM rules and EDR tools but never test whether they actually detect real attack patterns. LPAT closes that loop:

1. **🔴 Red Engine** — Simulates 28+ ATT&CK techniques across 10 tactics, generating realistic log artifacts
2. **🔵 Blue Engine** — Evaluates those logs against 25 Sigma-style detection rules
3. **🟣 Gap Report** — Shows exactly what was detected, what was missed, and how to fix it

The result: a quantified coverage score with actionable remediation — not a vague "you should improve your security."

---

## Key Features

- **28+ ATT&CK Techniques** across Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Lateral Movement, Collection, Exfiltration, and Impact
- **6 OT/ICS-Specific Techniques** — Modbus write, parameter manipulation, device restart, unauthorized commands, controller tasking modification, and operational data theft
- **25 Detection Rules** — Sigma-style pattern matching with regex, keyword analysis, and source correlation
- **3 Attack Scenarios** — Ransomware, APT lateral movement, and OT/ICS critical infrastructure intrusion
- **ATT&CK Coverage Heatmap** — Visual per-tactic coverage matrix in the HTML report
- **Prioritized Remediation** — Each gap comes with a recommendation and a quick-win action
- **Professional Reports** — Dark/light themed HTML reports + machine-readable JSON
- **Demo Mode** — Runs entirely self-contained with no external dependencies or live targets

---

## Architecture

```
┌─────────────────┐     ┌──────────────────┐     ┌─────────────────┐
│  🔴 RED ENGINE  │ ──► │  🔵 BLUE ENGINE  │ ──► │  🟣 GAP REPORT  │
│  Simulate ATT&CK│     │  Detect & Score  │     │  Coverage Gaps  │
│  Techniques     │     │  What Fired      │     │  Before / After │
└─────────────────┘     └──────────────────┘     └─────────────────┘
```

### Source Files

| File | Purpose |
|------|---------|
| `run_lpat.py` | CLI entry point with banner, argument parsing, orchestration |
| `attack_model.py` | Data classes — Technique, Tactic, AttackChain, DetectionRule, GapAnalysis |
| `red_engine.py` | Simulates 28+ ATT&CK techniques, generates realistic log artifacts |
| `blue_engine.py` | Sigma-style detection rules engine with regex/keyword matching |
| `demo_scenarios.py` | 3 pre-built attack chains + 25 detection rules |
| `gap_analyzer.py` | Per-tactic and overall coverage scoring, remediation recommendations |
| `report_generator.py` | Professional HTML (dark/light) and JSON report generation |

---

## Quick Start

### Install

```bash
git clone https://github.com/Sh8rlock/LPAT.git
cd LPAT
pip install -r requirements.txt   # matplotlib, pyyaml, Pillow
```

### Run

```bash
python run_lpat.py --demo                     # All 3 scenarios
python run_lpat.py --demo --scenario ot       # OT/ICS intrusion only
python run_lpat.py --demo --scenario ransomware
python run_lpat.py --demo --scenario apt
python run_lpat.py --demo --dark              # Dark mode HTML report
python run_lpat.py --demo --verbose           # Show detailed log output
```

### Output

Reports are saved to `output/`:
- `lpat_report.html` — Professional HTML report with ATT&CK heatmaps
- `lpat_report.json` — Machine-readable JSON for integration

---

## Demo Scenarios

### Scenario 1: Ransomware Operator

**Threat Actor:** FIN-CRYPT (Simulated Ransomware Group)

Simulates a full ransomware attack chain from initial phishing to file encryption:

```
Phishing → PowerShell → Create Account → Privilege Escalation →
LSASS Dump → RDP Lateral → Archive Data → Exfiltrate → Delete Backups → Encrypt Files
```

**10 techniques | 10 detected | 100% coverage**

### Scenario 2: APT Lateral Movement

**Threat Actor:** APT-SHADOW (Simulated Nation-State)

Simulates a patient, stealthy APT operation focused on credential theft and data exfiltration:

```
Valid Accounts → Reverse Shell → Cron Persistence → Sudo Abuse →
Disable Security → Dump /etc/shadow → SSH Lateral → Taint Shares → Clear Logs → Exfiltrate
```

**10 techniques | 10 detected | 100% coverage**

### Scenario 3: OT/ICS Critical Infrastructure Intrusion

**Threat Actor:** VOLT-FURNACE (Simulated ICS Threat Group)

Simulates a targeted attack crossing the IT/OT boundary — the scenario most organizations aren't prepared for:

```
Spearphish → PowerShell → Compromised Operator Creds → SSH to OT →
Disable Monitoring → Steal Process Data → Unauthorized Commands →
Modify Controller → Modbus Write to PLC → Modify Safety Parameters →
Force Device Shutdown → Clear Logs
```

**12 techniques | 7 detected | 5 missed | 58.3% coverage — CRITICAL GAPS**

The 5 OT/ICS gaps expose a realistic blind spot: strong IT detection but missing OT-specific protocol monitoring. This is the exact problem most industrial environments face.

---

## Sample Output

```
╔══════════════════════════════════════════════════════════╗
║    LPAT — Linux Purple Assessment Toolkit v1.0.0        ║
║    Attack Simulation & Defense Validation               ║
╚══════════════════════════════════════════════════════════╝

[*] Loading scenario: OT/ICS Critical Infrastructure Intrusion
[*] Threat actor: VOLT-FURNACE (Simulated ICS Threat Group)
[*] Simulating 12 ATT&CK techniques...

  🔴 T1566.002    Phishing: Spearphishing Link        → 🔵 ✅ DETECTED (Phishing URL Access)
  🔴 T1059.001    Command & Scripting: PowerShell     → 🔵 ✅ DETECTED (Encoded PowerShell Command)
  🔴 T1078        Valid Accounts                      → 🔵 ✅ DETECTED (Login from Unusual Source)
  🔴 T1021.004    Remote Services: SSH                → 🔵 ✅ DETECTED (SSH Lateral Movement)
  🔴 T1562.001    Impair Defenses: Disable or Modify  → 🔵 ✅ DETECTED (Security Tool Disabled)
  🔴 T0882        Theft of Operational Information    → 🔵 ❌ MISSED (no matching rule)
  🔴 T0855        Unauthorized Command Message        → 🔵 ❌ MISSED (no matching rule)
  🔴 T0821        Modify Controller Tasking           → 🔵 ❌ MISSED (no matching rule)
  🔴 T0831        Manipulation of Control (Modbus Wr) → 🔵 ✅ DETECTED (Unauthorized Modbus Write)
  🔴 T0836        Modify Parameter                    → 🔵 ❌ MISSED (no matching rule)
  🔴 T0816        Device Restart/Shutdown             → 🔵 ❌ MISSED (no matching rule)
  🔴 T1070.001    Indicator Removal: Clear Linux Logs → 🔵 ✅ DETECTED (Log Tampering Detection)

────────────────────────────────────────────────────────
  COVERAGE SUMMARY
────────────────────────────────────────────────────────
  Techniques Simulated:  12
  ✅ Detected:            7  (58%)
  ⚠️  Partial:             0  (0%)
  ❌ Missed:              5  (42%)
  🎯 Overall Score:      58.3% — CRITICAL GAPS
────────────────────────────────────────────────────────
```

---

## MITRE ATT&CK Coverage

### Enterprise Techniques (22)

| Tactic | Techniques | IDs |
|--------|-----------|-----|
| Initial Access | Spearphishing Attachment, Spearphishing Link, Valid Accounts | T1566.001, T1566.002, T1078 |
| Execution | PowerShell, Unix Shell, Scheduled Task/Cron | T1059.001, T1059.004, T1053.005 |
| Persistence | Create Local Account, Systemd Service | T1136.001, T1543.002 |
| Privilege Escalation | Kernel Exploit, Sudo Abuse | T1068, T1548.003 |
| Defense Evasion | Clear Logs, Disable Security Tools | T1070.001, T1562.001 |
| Credential Access | /etc/shadow Dump, Brute Force, LSASS Dump | T1003.008, T1110.001, T1003.001 |
| Lateral Movement | SSH, RDP, Taint Shared Content | T1021.004, T1021.001, T1080 |
| Collection | Archive via Utility | T1560.001 |
| Exfiltration | Over C2 Channel, Over Unencrypted Protocol | T1041, T1048.003 |
| Impact | Data Encrypted (Ransomware), Inhibit Recovery | T1486, T1490 |

### ICS/OT Techniques (6)

| Tactic | Techniques | IDs |
|--------|-----------|-----|
| ICS Execution | Unauthorized Command, Modify Controller Tasking | T0855, T0821 |
| ICS Impair Process | Modbus Write to PLC, Modify Parameter | T0831, T0836 |
| ICS Inhibit Response | Device Restart/Shutdown | T0816 |
| ICS Impact | Theft of Operational Information | T0882 |

---

## Detection Rules (25)

LPAT includes 25 Sigma-style detection rules covering:

- **Email/Phishing** — Suspicious attachments, Office spawning shells, phishing URLs
- **Authentication** — Brute force detection, login from unusual sources
- **Execution** — Encoded PowerShell, reverse shells, suspicious cron jobs
- **Persistence** — New accounts with sudo, suspicious systemd services
- **Privilege Escalation** — Kernel exploits, sudo abuse
- **Defense Evasion** — Log tampering, security tool disabled
- **Credential Access** — /etc/shadow access, LSASS process access
- **Lateral Movement** — Internal SSH, RDP (LogonType 10)
- **Exfiltration** — Large outbound data transfers
- **Impact** — Mass file encryption, recovery inhibition, shared content tampering
- **OT/ICS** — Unauthorized Modbus writes, safety system alerts

---

## Gap Analysis & Remediation

When techniques are missed, LPAT generates prioritized remediation recommendations:

| Priority | Tactic | Quick Win |
|----------|--------|-----------|
| CRITICAL | ICS Impair Process | Create Modbus function code whitelist on OT firewall |
| CRITICAL | ICS Inhibit Response | Set up SNMP trap alerts for PLC restart events |
| CRITICAL | ICS Execution | Alert on Modbus traffic from non-whitelisted IPs |
| HIGH | ICS Impact | Alert on large data transfers crossing IT/OT firewall |

Each recommendation includes a full remediation description and an actionable quick-win you can implement immediately.

---

## Part of the Sh8rlock Security Toolkit

LPAT is one tool in a complete security operations lifecycle:

| Tool | Purpose | Status |
|------|---------|--------|
| [LNPS](https://github.com/Sh8rlock/LNPS) | Network Packet Capture & Threat Detection | ✅ Complete |
| [LTHT](https://github.com/Sh8rlock/LTHT) | Linux Log Analysis & Threat Hunting | ✅ Complete |
| [OTSAT](https://github.com/Sh8rlock/OTSAT) | OT/ICS Security Assessment | ✅ Complete |
| [LNDG](https://github.com/Sh8rlock/LNDG) | Network Topology Mapping & Visualization | ✅ Complete |
| **LPAT** | **Attack Simulation & Defense Validation** | **✅ Complete** |
| [LAIS](https://github.com/Sh8rlock/LAIS) | AI Security Assessment & Red Teaming | 🔧 In Progress |

```
LNPS (Capture) → LTHT (Hunt) → LPAT (Validate) → OTSAT (Assess) → LNDG (Map) → LAIS (AI Security)
```

---

## Requirements

- Python 3.8+
- matplotlib
- pyyaml
- Pillow

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

## Author

**Larry Odeyemi**
Cybersecurity & OT/ICS Security Engineer

- GitHub: [github.com/Sh8rlock](https://github.com/Sh8rlock)
- LinkedIn: [linkedin.com/in/larryodeyemi](https://linkedin.com/in/larryodeyemi)
