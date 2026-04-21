"""
LPAT - Linux Purple Assessment Toolkit
Demo Scenarios: Pre-built attack chains and detection rules for demonstration.
Author: Larry Odeyemi

Three attack scenarios:
  1. Ransomware Operator — enterprise IT attack chain
  2. APT Lateral Movement — nation-state tradecraft
  3. OT/ICS Intrusion — crosses IT/OT boundary (Larry's differentiator)
"""

from typing import List, Optional

from attack_model import (
    Technique, TacticID, Severity, AttackChain, DetectionRule
)


# ═══════════════════════════════════════════════════════════════
# TECHNIQUE LIBRARY
# ═══════════════════════════════════════════════════════════════

TECHNIQUES = {
    # --- Initial Access ---
    "T1566.001": Technique(
        id="T1566.001", name="Phishing: Spearphishing Attachment",
        tactic=TacticID.INITIAL_ACCESS, severity=Severity.HIGH,
        description="Adversary sends spearphishing email with malicious attachment",
        data_sources=["email_gateway", "endpoint", "process_monitor"]
    ),
    "T1566.002": Technique(
        id="T1566.002", name="Phishing: Spearphishing Link",
        tactic=TacticID.INITIAL_ACCESS, severity=Severity.HIGH,
        description="Adversary sends spearphishing email with malicious link",
        data_sources=["proxy_log", "dns_log"]
    ),
    "T1078": Technique(
        id="T1078", name="Valid Accounts",
        tactic=TacticID.INITIAL_ACCESS, severity=Severity.HIGH,
        description="Adversary uses compromised legitimate credentials",
        data_sources=["auth.log", "windows_security"]
    ),

    # --- Execution ---
    "T1059.001": Technique(
        id="T1059.001", name="Command & Scripting: PowerShell",
        tactic=TacticID.EXECUTION, severity=Severity.HIGH,
        description="Adversary executes commands via PowerShell",
        data_sources=["process_monitor", "powershell_log"]
    ),
    "T1059.004": Technique(
        id="T1059.004", name="Command & Scripting: Unix Shell",
        tactic=TacticID.EXECUTION, severity=Severity.HIGH,
        description="Adversary executes commands via bash/sh reverse shell",
        data_sources=["syslog", "network_monitor"]
    ),
    "T1053.005": Technique(
        id="T1053.005", name="Scheduled Task/Job: Cron",
        tactic=TacticID.EXECUTION, severity=Severity.HIGH,
        description="Adversary creates cron job for persistence or execution",
        data_sources=["syslog"]
    ),

    # --- Persistence ---
    "T1136.001": Technique(
        id="T1136.001", name="Create Account: Local Account",
        tactic=TacticID.PERSISTENCE, severity=Severity.HIGH,
        description="Adversary creates local account for persistent access",
        data_sources=["auth.log"]
    ),
    "T1543.002": Technique(
        id="T1543.002", name="Create/Modify System Process: Systemd Service",
        tactic=TacticID.PERSISTENCE, severity=Severity.HIGH,
        description="Adversary creates systemd service for persistence",
        data_sources=["syslog"]
    ),

    # --- Privilege Escalation ---
    "T1068": Technique(
        id="T1068", name="Exploitation for Privilege Escalation",
        tactic=TacticID.PRIVILEGE_ESCALATION, severity=Severity.CRITICAL,
        description="Adversary exploits kernel vulnerability for root access",
        data_sources=["syslog", "auth.log"]
    ),
    "T1548.003": Technique(
        id="T1548.003", name="Abuse Elevation Control: Sudo/Sudo Caching",
        tactic=TacticID.PRIVILEGE_ESCALATION, severity=Severity.CRITICAL,
        description="Adversary abuses sudo misconfiguration for privilege escalation",
        data_sources=["auth.log"]
    ),

    # --- Defense Evasion ---
    "T1070.001": Technique(
        id="T1070.001", name="Indicator Removal: Clear Linux Logs",
        tactic=TacticID.DEFENSE_EVASION, severity=Severity.CRITICAL,
        description="Adversary clears system logs to cover tracks",
        data_sources=["syslog"]
    ),
    "T1562.001": Technique(
        id="T1562.001", name="Impair Defenses: Disable or Modify Tools",
        tactic=TacticID.DEFENSE_EVASION, severity=Severity.CRITICAL,
        description="Adversary disables security monitoring tools",
        data_sources=["syslog"]
    ),

    # --- Credential Access ---
    "T1003.008": Technique(
        id="T1003.008", name="OS Credential Dumping: /etc/shadow",
        tactic=TacticID.CREDENTIAL_ACCESS, severity=Severity.CRITICAL,
        description="Adversary dumps password hashes from /etc/shadow",
        data_sources=["syslog", "network_monitor"]
    ),
    "T1110.001": Technique(
        id="T1110.001", name="Brute Force: Password Guessing",
        tactic=TacticID.CREDENTIAL_ACCESS, severity=Severity.MEDIUM,
        description="Adversary attempts to brute force SSH credentials",
        data_sources=["auth.log"]
    ),
    "T1003.001": Technique(
        id="T1003.001", name="OS Credential Dumping: LSASS Memory",
        tactic=TacticID.CREDENTIAL_ACCESS, severity=Severity.CRITICAL,
        description="Adversary dumps LSASS process memory for credentials",
        data_sources=["process_monitor"]
    ),

    # --- Lateral Movement ---
    "T1021.004": Technique(
        id="T1021.004", name="Remote Services: SSH",
        tactic=TacticID.LATERAL_MOVEMENT, severity=Severity.HIGH,
        description="Adversary moves laterally via SSH with stolen credentials",
        data_sources=["auth.log"]
    ),
    "T1021.001": Technique(
        id="T1021.001", name="Remote Services: RDP",
        tactic=TacticID.LATERAL_MOVEMENT, severity=Severity.HIGH,
        description="Adversary moves laterally via Remote Desktop Protocol",
        data_sources=["windows_security"]
    ),
    "T1080": Technique(
        id="T1080", name="Taint Shared Content",
        tactic=TacticID.LATERAL_MOVEMENT, severity=Severity.HIGH,
        description="Adversary places malicious files on network shares",
        data_sources=["file_monitor"]
    ),

    # --- Collection ---
    "T1560.001": Technique(
        id="T1560.001", name="Archive Collected Data: Archive via Utility",
        tactic=TacticID.COLLECTION, severity=Severity.HIGH,
        description="Adversary archives data for exfiltration using tar/zip",
        data_sources=["process_monitor"]
    ),

    # --- Exfiltration ---
    "T1041": Technique(
        id="T1041", name="Exfiltration Over C2 Channel",
        tactic=TacticID.EXFILTRATION, severity=Severity.CRITICAL,
        description="Adversary exfiltrates data over existing C2 connection",
        data_sources=["network_monitor"]
    ),
    "T1048.003": Technique(
        id="T1048.003", name="Exfiltration Over Unencrypted Protocol",
        tactic=TacticID.EXFILTRATION, severity=Severity.CRITICAL,
        description="Adversary exfiltrates data via unencrypted FTP/HTTP",
        data_sources=["network_monitor"]
    ),

    # --- Impact ---
    "T1486": Technique(
        id="T1486", name="Data Encrypted for Impact",
        tactic=TacticID.IMPACT, severity=Severity.CRITICAL,
        description="Adversary encrypts files for ransomware",
        data_sources=["file_monitor"]
    ),
    "T1490": Technique(
        id="T1490", name="Inhibit System Recovery",
        tactic=TacticID.IMPACT, severity=Severity.CRITICAL,
        description="Adversary deletes backups and shadow copies",
        data_sources=["process_monitor"]
    ),

    # --- ICS/OT-Specific ---
    "T0831": Technique(
        id="T0831", name="Manipulation of Control (Modbus Write)",
        tactic=TacticID.ICS_IMPAIR_PROCESS, severity=Severity.CRITICAL,
        description="Adversary writes unauthorized values to PLC registers via Modbus",
        platforms=["ics"], is_ics=True,
        data_sources=["ot_network_monitor"]
    ),
    "T0836": Technique(
        id="T0836", name="Modify Parameter",
        tactic=TacticID.ICS_IMPAIR_PROCESS, severity=Severity.CRITICAL,
        description="Adversary modifies control system parameters beyond safe limits",
        platforms=["ics"], is_ics=True,
        data_sources=["ot_network_monitor", "historian"]
    ),
    "T0816": Technique(
        id="T0816", name="Device Restart/Shutdown",
        tactic=TacticID.ICS_INHIBIT_RESPONSE, severity=Severity.CRITICAL,
        description="Adversary forces restart/shutdown of industrial controllers",
        platforms=["ics"], is_ics=True,
        data_sources=["ot_network_monitor"]
    ),
    "T0855": Technique(
        id="T0855", name="Unauthorized Command Message",
        tactic=TacticID.ICS_EXECUTION, severity=Severity.CRITICAL,
        description="Adversary sends unauthorized commands to ICS devices",
        platforms=["ics"], is_ics=True,
        data_sources=["ot_network_monitor"]
    ),
    "T0821": Technique(
        id="T0821", name="Modify Controller Tasking",
        tactic=TacticID.ICS_EXECUTION, severity=Severity.CRITICAL,
        description="Adversary modifies PLC ladder logic or controller program",
        platforms=["ics"], is_ics=True,
        data_sources=["ot_network_monitor"]
    ),
    "T0882": Technique(
        id="T0882", name="Theft of Operational Information",
        tactic=TacticID.ICS_IMPACT, severity=Severity.HIGH,
        description="Adversary steals process data from historian or HMI",
        platforms=["ics"], is_ics=True,
        data_sources=["ot_network_monitor", "historian"]
    ),
}


# ═══════════════════════════════════════════════════════════════
# ATTACK CHAIN SCENARIOS
# ═══════════════════════════════════════════════════════════════

def _build_ransomware_scenario() -> AttackChain:
    """Scenario 1: Ransomware Operator targeting enterprise IT."""
    technique_ids = [
        "T1566.001",   # Phishing attachment
        "T1059.001",   # PowerShell execution
        "T1136.001",   # Create local account
        "T1068",       # Exploit for privilege escalation
        "T1003.001",   # LSASS memory dump
        "T1021.001",   # RDP lateral movement
        "T1560.001",   # Archive data
        "T1041",       # Exfiltrate over C2
        "T1490",       # Inhibit system recovery
        "T1486",       # Data encrypted (ransomware)
    ]

    return AttackChain(
        id="scenario_ransomware",
        name="Ransomware Operator",
        description="Simulates a ransomware attack chain: phishing entry, privilege escalation, credential theft, lateral movement, data exfiltration, and file encryption with recovery inhibition.",
        threat_actor="FIN-CRYPT (Simulated Ransomware Group)",
        target_environment="enterprise",
        techniques=[TECHNIQUES[tid] for tid in technique_ids],
        kill_chain_phases=["initial_access", "execution", "persistence", "privilege_escalation", "credential_access", "lateral_movement", "collection", "exfiltration", "impact"]
    )


def _build_apt_scenario() -> AttackChain:
    """Scenario 2: APT lateral movement and data theft."""
    technique_ids = [
        "T1078",       # Valid accounts
        "T1059.004",   # Unix shell (reverse shell)
        "T1053.005",   # Cron persistence
        "T1548.003",   # Sudo abuse
        "T1562.001",   # Disable security tools
        "T1003.008",   # Dump /etc/shadow
        "T1021.004",   # SSH lateral movement
        "T1080",       # Taint shared content
        "T1070.001",   # Clear logs
        "T1048.003",   # Exfil over unencrypted protocol
    ]

    return AttackChain(
        id="scenario_apt",
        name="APT Lateral Movement",
        description="Simulates a nation-state APT operation: compromised credentials, reverse shell, persistence via cron, privilege escalation, credential harvesting, lateral movement, and stealthy data exfiltration.",
        threat_actor="APT-SHADOW (Simulated Nation-State)",
        target_environment="enterprise",
        techniques=[TECHNIQUES[tid] for tid in technique_ids],
        kill_chain_phases=["initial_access", "execution", "persistence", "privilege_escalation", "defense_evasion", "credential_access", "lateral_movement", "exfiltration"]
    )


def _build_ot_ics_scenario() -> AttackChain:
    """Scenario 3: OT/ICS intrusion crossing IT/OT boundary."""
    technique_ids = [
        "T1566.002",   # Spearphishing link (initial access to IT)
        "T1059.001",   # PowerShell (establish foothold)
        "T1078",       # Valid accounts (IT/OT pivot with operator creds)
        "T1021.004",   # SSH to OT network
        "T1562.001",   # Disable OT monitoring
        "T0882",       # Theft of operational information
        "T0855",       # Unauthorized command message
        "T0821",       # Modify controller tasking
        "T0831",       # Modbus write to PLC
        "T0836",       # Modify parameter beyond safe limits
        "T0816",       # Device restart/shutdown
        "T1070.001",   # Clear logs to cover tracks
    ]

    return AttackChain(
        id="scenario_ot_ics",
        name="OT/ICS Critical Infrastructure Intrusion",
        description="Simulates a targeted attack crossing the IT/OT boundary: spearphishing into IT network, pivoting to OT via compromised operator credentials, disabling monitoring, stealing process data, manipulating PLC registers and safety parameters, and forcing device shutdown.",
        threat_actor="VOLT-FURNACE (Simulated ICS Threat Group)",
        target_environment="ot_ics",
        techniques=[TECHNIQUES[tid] for tid in technique_ids],
        kill_chain_phases=["initial_access", "execution", "lateral_movement", "defense_evasion", "collection", "ics_execution", "ics_impair_process", "ics_inhibit_response", "ics_impact"]
    )


def get_scenarios(scenario_filter: str = "all") -> List[AttackChain]:
    """Get attack chain scenarios based on filter."""
    builders = {
        "ransomware": _build_ransomware_scenario,
        "apt": _build_apt_scenario,
        "ot": _build_ot_ics_scenario,
    }

    if scenario_filter == "all":
        return [builder() for builder in builders.values()]
    elif scenario_filter in builders:
        return [builders[scenario_filter]()]
    else:
        raise ValueError(f"Unknown scenario: {scenario_filter}. Options: {list(builders.keys())}")


# ═══════════════════════════════════════════════════════════════
# DETECTION RULES
# ═══════════════════════════════════════════════════════════════

def get_detection_rules() -> List[DetectionRule]:
    """Return the full set of detection rules for the Blue Engine."""
    return [
        # --- Email / Phishing ---
        DetectionRule(
            id="DR-001", name="Suspicious Email Attachment",
            description="Detects macro-enabled or executable attachments from external senders",
            severity=Severity.HIGH,
            targets=["T1566.001"],
            log_sources=["email_gateway"],
            patterns=[r"attachment=.*\.(xlsm|docm|exe|scr|bat|ps1|hta|js|vbs)"],
            keywords=["attachment", "macro", "external"],
            mitigations=["Block macro-enabled attachments at email gateway", "Enable safe attachments policy"]
        ),
        DetectionRule(
            id="DR-002", name="Office Application Spawning Shell",
            description="Detects Office applications spawning command interpreters",
            severity=Severity.CRITICAL,
            targets=["T1566.001"],
            log_sources=["process_monitor"],
            patterns=[r"ParentImage=.*\\(WINWORD|EXCEL|POWERPNT)\.EXE.*Image=.*(cmd|powershell|wscript|cscript)"],
            keywords=["WINWORD", "cmd.exe", "ParentImage"],
            mitigations=["Enable Attack Surface Reduction rules", "Block Office child process creation"]
        ),
        DetectionRule(
            id="DR-003", name="Phishing URL Access",
            description="Detects access to known phishing or credential harvesting domains",
            severity=Severity.HIGH,
            targets=["T1566.002"],
            log_sources=["proxy_log", "dns_log"],
            patterns=[r"category=phishing", r"(login|verify|secure|update).*\.(com|net|org)"],
            keywords=["phishing", "credential", "harvesting"],
            mitigations=["Deploy URL filtering at proxy", "Enable browser phishing protection"]
        ),

        # --- Authentication ---
        DetectionRule(
            id="DR-004", name="Brute Force Detection",
            description="Detects multiple failed login attempts from the same source",
            severity=Severity.MEDIUM,
            targets=["T1110.001"],
            log_sources=["auth.log"],
            patterns=[r"Failed password.*from\s+\d+\.\d+\.\d+\.\d+"],
            keywords=["Failed password", "authentication_failure"],
            mitigations=["Implement account lockout policy", "Deploy fail2ban", "Require MFA"]
        ),
        DetectionRule(
            id="DR-005", name="Login from Unusual Source",
            description="Detects successful authentication from attacker-associated IP ranges",
            severity=Severity.HIGH,
            targets=["T1078"],
            log_sources=["auth.log", "windows_security"],
            patterns=[r"Accepted (password|publickey).*from\s+10\.0\.2\.\d+"],
            keywords=["Accepted password", "authentication_success", "session_open"],
            mitigations=["Implement conditional access policies", "Restrict login sources", "Enable MFA"]
        ),

        # --- Execution ---
        DetectionRule(
            id="DR-006", name="Encoded PowerShell Command",
            description="Detects PowerShell execution with encoded commands and bypass flags",
            severity=Severity.HIGH,
            targets=["T1059.001"],
            log_sources=["process_monitor", "powershell_log"],
            patterns=[r"powershell.*(-EncodedCommand|-ep bypass|-ExecutionPolicy Bypass)", r"DownloadString|Invoke-Expression|IEX"],
            keywords=["EncodedCommand", "Bypass", "powershell", "DownloadString"],
            mitigations=["Enable PowerShell constrained language mode", "Enable script block logging", "Block encoded commands via ASR"]
        ),
        DetectionRule(
            id="DR-007", name="Reverse Shell Detection",
            description="Detects bash reverse shell patterns and suspicious outbound connections",
            severity=Severity.CRITICAL,
            targets=["T1059.004"],
            log_sources=["syslog", "network_monitor"],
            patterns=[r"bash\s+-i\s+>&\s+/dev/tcp/", r"ESTABLISHED.*process=bash"],
            keywords=["reverse", "/dev/tcp/", "bash -i"],
            mitigations=["Monitor outbound connections from shell processes", "Restrict egress traffic", "Deploy EDR"]
        ),

        # --- Persistence ---
        DetectionRule(
            id="DR-008", name="Suspicious Cron Job Creation",
            description="Detects creation of cron jobs that execute from temporary or hidden paths",
            severity=Severity.HIGH,
            targets=["T1053.005"],
            log_sources=["syslog"],
            patterns=[r"CRON.*MODIFY.*(/tmp/|/var/tmp/|\.\w+/)"],
            keywords=["crontab", "MODIFY", "/tmp/"],
            mitigations=["Monitor cron job changes", "Restrict cron access to authorized users"]
        ),
        DetectionRule(
            id="DR-009", name="New Local Account with Sudo",
            description="Detects creation of new local accounts with administrative privileges",
            severity=Severity.HIGH,
            targets=["T1136.001"],
            log_sources=["auth.log"],
            patterns=[r"useradd.*new user:", r"usermod.*add.*sudo"],
            keywords=["useradd", "new user", "sudo", "account_create"],
            condition="any",
            mitigations=["Alert on new account creation", "Require change management for account provisioning"]
        ),
        DetectionRule(
            id="DR-010", name="Suspicious Systemd Service",
            description="Detects creation of systemd services executing from temporary paths",
            severity=Severity.HIGH,
            targets=["T1543.002"],
            log_sources=["syslog"],
            patterns=[r"Created service.*(/tmp/|/var/tmp/|\.\w+/)"],
            keywords=["systemd", "service_create", "ExecStart"],
            mitigations=["Monitor /etc/systemd/system/ for new service files", "Restrict service creation"]
        ),

        # --- Privilege Escalation ---
        DetectionRule(
            id="DR-011", name="Kernel Exploit Attempt",
            description="Detects privilege escalation via known kernel exploits",
            severity=Severity.CRITICAL,
            targets=["T1068"],
            log_sources=["syslog"],
            patterns=[r"audit.*exe=\"/tmp/", r"uid=0.*auid=\d{4}"],
            keywords=["privilege_escalation", "exploit", "uid=0", "res=success"],
            mitigations=["Keep kernel patched", "Enable ASLR and SMEP", "Use SELinux/AppArmor"]
        ),
        DetectionRule(
            id="DR-012", name="Sudo Abuse Detection",
            description="Detects suspicious sudo usage targeting sensitive files",
            severity=Severity.CRITICAL,
            targets=["T1548.003"],
            log_sources=["auth.log"],
            patterns=[r"sudo.*COMMAND=.*(vi|vim|nano|cat|less|cp|mv).*/etc/(shadow|passwd|sudoers)"],
            keywords=["sudo", "/etc/shadow", "NOPASSWD", "sudo_abuse"],
            mitigations=["Audit sudoers file", "Remove NOPASSWD entries", "Implement least privilege"]
        ),

        # --- Defense Evasion ---
        DetectionRule(
            id="DR-013", name="Log Tampering Detection",
            description="Detects truncation or deletion of system log files",
            severity=Severity.CRITICAL,
            targets=["T1070.001"],
            log_sources=["syslog"],
            patterns=[r"truncate.*(/var/log/|\.log)", r"rm\s+(-rf?\s+)?/var/log/"],
            keywords=["truncate", "log_cleared", "/var/log/"],
            mitigations=["Forward logs to remote SIEM", "Set immutable flag on log files", "Monitor log file integrity"]
        ),
        DetectionRule(
            id="DR-014", name="Security Tool Disabled",
            description="Detects stopping of security monitoring services",
            severity=Severity.CRITICAL,
            targets=["T1562.001"],
            log_sources=["syslog"],
            patterns=[r"Stopped.*(auditd|rsyslog|falcon|wazuh|ossec|snort|suricata|iptables)"],
            keywords=["security_disabled", "Stopped", "falcon-sensor", "wazuh-agent", "auditd"],
            mitigations=["Monitor security service status", "Alert on unexpected service stops", "Use tamper protection"]
        ),

        # --- Credential Access ---
        DetectionRule(
            id="DR-015", name="Shadow File Access",
            description="Detects unauthorized access to /etc/shadow password file",
            severity=Severity.CRITICAL,
            targets=["T1003.008"],
            log_sources=["syslog"],
            patterns=[r"(cat|less|head|tail|cp|scp).*(/etc/shadow|shadow_access)"],
            keywords=["/etc/shadow", "shadow_access", "credential_dump"],
            mitigations=["Monitor /etc/shadow access via auditd", "Restrict shadow file permissions"]
        ),
        DetectionRule(
            id="DR-016", name="LSASS Process Access",
            description="Detects tools accessing LSASS memory for credential dumping",
            severity=Severity.CRITICAL,
            targets=["T1003.001"],
            log_sources=["process_monitor"],
            patterns=[r"TargetImage=.*lsass\.exe.*GrantedAccess=0x1F"],
            keywords=["lsass.exe", "ProcessAccess", "procdump", "mimikatz"],
            mitigations=["Enable Credential Guard", "Monitor LSASS access", "Block known dump tools"]
        ),

        # --- Lateral Movement ---
        DetectionRule(
            id="DR-017", name="SSH Lateral Movement",
            description="Detects SSH connections between internal hosts indicating lateral movement",
            severity=Severity.HIGH,
            targets=["T1021.004"],
            log_sources=["auth.log"],
            patterns=[r"Accepted.*from\s+10\.\d+\.\d+\.\d+"],
            keywords=["lateral_ssh", "publickey", "Accepted"],
            mitigations=["Restrict SSH between workstations", "Require key-based auth with passphrase", "Monitor internal SSH"]
        ),
        DetectionRule(
            id="DR-018", name="RDP Lateral Movement",
            description="Detects RDP logins (LogonType 10) from internal hosts",
            severity=Severity.HIGH,
            targets=["T1021.001"],
            log_sources=["windows_security"],
            patterns=[r"EventID=4624.*LogonType=10"],
            keywords=["lateral_rdp", "LogonType=10", "EventID=4624"],
            mitigations=["Restrict RDP access via firewall", "Enable NLA", "Monitor for lateral RDP"]
        ),

        # --- Exfiltration ---
        DetectionRule(
            id="DR-019", name="Large Outbound Data Transfer",
            description="Detects large data transfers to external destinations",
            severity=Severity.CRITICAL,
            targets=["T1041", "T1048.003"],
            log_sources=["network_monitor"],
            patterns=[r"bytes_sent=\d{7,}", r"data_exfiltration"],
            keywords=["exfiltration", "bytes_sent", "data_transfer"],
            mitigations=["Implement DLP", "Monitor egress traffic volume", "Restrict outbound protocols"]
        ),

        # --- Impact ---
        DetectionRule(
            id="DR-020", name="Mass File Encryption (Ransomware)",
            description="Detects mass file rename/encryption indicative of ransomware",
            severity=Severity.CRITICAL,
            targets=["T1486"],
            log_sources=["file_monitor"],
            patterns=[r"MASS_RENAME.*\*\.(locked|encrypted|crypt|enc)", r"entropy_change=high"],
            keywords=["mass_file_encrypt", "MASS_RENAME", "ransomware", ".locked"],
            mitigations=["Deploy anti-ransomware canary files", "Maintain offline backups", "Enable controlled folder access"]
        ),
        DetectionRule(
            id="DR-021", name="Recovery Inhibition",
            description="Detects deletion of shadow copies and backup catalogs",
            severity=Severity.CRITICAL,
            targets=["T1490"],
            log_sources=["process_monitor"],
            patterns=[r"vssadmin.*delete.*shadows", r"wbadmin.*delete.*catalog", r"bcdedit.*recoveryenabled.*no"],
            keywords=["vssadmin", "delete shadows", "recovery_disabled", "wbadmin"],
            mitigations=["Monitor vssadmin/wbadmin execution", "Protect shadow copies", "Use immutable backups"]
        ),
        DetectionRule(
            id="DR-022", name="Shared Content Tampering",
            description="Detects suspicious file writes to network shares",
            severity=Severity.HIGH,
            targets=["T1080"],
            log_sources=["file_monitor"],
            patterns=[r"WRITE:.*\\\\.*\\shared\\", r"WRITE:.*(/mnt/nfs/|/srv/samba/)"],
            keywords=["file_modify", "shared", "taint"],
            mitigations=["Monitor network share writes", "Restrict write access", "Scan shared content"]
        ),
        DetectionRule(
            id="DR-023", name="Data Staging via Archive",
            description="Detects creation of archives in temporary directories for exfiltration",
            severity=Severity.HIGH,
            targets=["T1560.001"],
            log_sources=["process_monitor"],
            patterns=[r"tar\s+[a-z]*z[a-z]*\s+/tmp/", r"zip.*-r.*/tmp/"],
            keywords=["data_staging", "tar", "/tmp/", "archive"],
            mitigations=["Monitor archive creation in temp directories", "Restrict access to sensitive directories"]
        ),

        # ═══════════════════════════════════════════════════════
        # ICS/OT-SPECIFIC DETECTION RULES
        # ═══════════════════════════════════════════════════════

        # NOTE: Intentional gaps in OT detection coverage
        # This demonstrates realistic scenarios where IT security teams
        # often lack OT-specific detection rules — making the gap report
        # more impactful for demonstrations.

        DetectionRule(
            id="DR-OT-001", name="Unauthorized Modbus Write",
            description="Detects Modbus function code 0x06 (Write Single Register) from non-authorized sources",
            severity=Severity.CRITICAL,
            targets=["T0831"],
            log_sources=["ot_network_monitor"],
            patterns=[r"Modbus/TCP WRITE.*function=0x06", r"Write Single Register"],
            keywords=["modbus_write", "Modbus/TCP", "function=0x06"],
            is_ics=True,
            mitigations=["Whitelist authorized Modbus sources", "Deploy OT-aware IDS (e.g., Claroty, Nozomi)", "Segment OT from IT network"]
        ),
        DetectionRule(
            id="DR-OT-002", name="Safety System Alert",
            description="Detects parameters exceeding operational safety limits",
            severity=Severity.CRITICAL,
            targets=["T0836"],
            log_sources=["ot_network_monitor"],
            patterns=[r"ALARM.*OVER_LIMIT", r"exceeds operational limits"],
            keywords=["safety_alarm", "OVER_LIMIT", "threshold"],
            is_ics=True,
            mitigations=["Implement independent safety instrumented systems (SIS)", "Monitor parameter deviation trends"]
        ),

        # T0816 (Device Restart) — intentionally NO rule
        # T0855 (Unauthorized Command) — intentionally NO rule
        # T0821 (Modify Controller Tasking) — intentionally NO rule
        # These gaps demonstrate realistic OT detection blind spots
    ]
