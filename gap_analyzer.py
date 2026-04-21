"""
LPAT - Linux Purple Assessment Toolkit
Gap Analyzer: Compares attack results vs. detection results to identify coverage gaps.
Author: Larry Odeyemi

Calculates per-tactic and overall coverage scores, identifies gaps,
and generates prioritized remediation recommendations.
"""

from typing import List, Dict
from collections import defaultdict

from attack_model import (
    AttackChain, DetectionResult, DetectionStatus, GapAnalysis, Severity
)


class GapAnalyzer:
    """Analyzes detection coverage gaps and generates remediation recommendations."""

    # Remediation recommendations for common gap categories
    REMEDIATION_DB = {
        "ics-impair-process": {
            "priority": "CRITICAL",
            "recommendation": "Deploy OT-specific intrusion detection (Claroty, Nozomi, Dragos) with protocol-aware rules for Modbus, DNP3, and EtherNet/IP. Implement independent Safety Instrumented Systems (SIS) that operate outside the control network.",
            "quick_win": "Create Modbus function code whitelist rules on OT firewall — block all write operations from non-engineering workstations."
        },
        "ics-inhibit-response": {
            "priority": "CRITICAL",
            "recommendation": "Monitor PLC state changes and device restarts via historian data correlation. Implement out-of-band monitoring for critical controllers that doesn't rely on the same network the attacker controls.",
            "quick_win": "Set up SNMP trap alerts for PLC restart events and forward to SIEM."
        },
        "ics-execution": {
            "priority": "CRITICAL",
            "recommendation": "Deploy application whitelisting on engineering workstations. Monitor for unauthorized command messages by baselining normal Modbus/DNP3 traffic patterns and alerting on deviations.",
            "quick_win": "Create network rule to alert on any Modbus traffic from non-whitelisted source IPs."
        },
        "ics-impact": {
            "priority": "HIGH",
            "recommendation": "Implement read-only historian access from IT network. Monitor for bulk data downloads from SCADA/DCS systems. Deploy data loss prevention on IT/OT boundary.",
            "quick_win": "Alert on large data transfers crossing the IT/OT firewall."
        },
        "initial-access": {
            "priority": "HIGH",
            "recommendation": "Strengthen email security with attachment sandboxing and URL rewriting. Implement phishing-resistant MFA for all external-facing services. Deploy security awareness training.",
            "quick_win": "Block macro-enabled attachments at the email gateway."
        },
        "execution": {
            "priority": "HIGH",
            "recommendation": "Enable PowerShell constrained language mode and script block logging. Deploy application whitelisting. Monitor process creation events with parent-child relationship tracking.",
            "quick_win": "Enable PowerShell transcription logging and forward to SIEM."
        },
        "persistence": {
            "priority": "HIGH",
            "recommendation": "Monitor account creation, cron modifications, systemd service creation, and authorized_keys changes. Implement change detection on critical system files.",
            "quick_win": "Create SIEM alert for new user creation events and cron job modifications."
        },
        "privilege-escalation": {
            "priority": "CRITICAL",
            "recommendation": "Keep systems patched against known kernel exploits. Audit sudoers configuration for NOPASSWD entries. Enable SELinux or AppArmor in enforcing mode.",
            "quick_win": "Audit and remove unnecessary NOPASSWD entries from sudoers."
        },
        "defense-evasion": {
            "priority": "CRITICAL",
            "recommendation": "Forward all logs to a remote SIEM that attackers can't reach. Enable tamper protection on security tools. Monitor for security service stop events.",
            "quick_win": "Set up alerts for any security service (auditd, EDR, SIEM agent) stop events."
        },
        "credential-access": {
            "priority": "CRITICAL",
            "recommendation": "Monitor access to credential stores (/etc/shadow, LSASS). Enable Credential Guard on Windows. Implement privileged access workstations for admin tasks.",
            "quick_win": "Create auditd rule to monitor /etc/shadow access."
        },
        "lateral-movement": {
            "priority": "HIGH",
            "recommendation": "Segment network to restrict lateral movement. Monitor internal SSH and RDP connections. Implement jump servers for administrative access.",
            "quick_win": "Alert on RDP (LogonType 10) and SSH connections between workstations."
        },
        "collection": {
            "priority": "MEDIUM",
            "recommendation": "Monitor archive creation in temporary directories. Implement DLP to detect sensitive data staging. Restrict access to sensitive file shares.",
            "quick_win": "Alert on tar/zip commands executed in /tmp directories."
        },
        "exfiltration": {
            "priority": "CRITICAL",
            "recommendation": "Implement egress filtering and DLP. Monitor for large outbound transfers. Block unnecessary outbound protocols (FTP, raw TCP).",
            "quick_win": "Alert on outbound transfers exceeding 10MB to external IPs."
        },
        "impact": {
            "priority": "CRITICAL",
            "recommendation": "Deploy anti-ransomware canary files. Maintain offline/immutable backups. Enable controlled folder access. Monitor for mass file rename operations.",
            "quick_win": "Deploy canary files in critical directories and alert on modification."
        },
    }

    def analyze(self, scenario: AttackChain,
                detection_results: List[DetectionResult]) -> GapAnalysis:
        """Perform gap analysis for a scenario."""
        gap = GapAnalysis(scenario_name=scenario.name)
        gap.total_techniques = len(detection_results)
        gap.detection_results = detection_results

        # Count by status
        for det in detection_results:
            if det.status == DetectionStatus.DETECTED:
                gap.detected += 1
            elif det.status == DetectionStatus.PARTIAL:
                gap.partial += 1
            else:
                gap.missed += 1

        gap.calculate_score()

        # Per-tactic coverage
        gap.tactic_coverage = self._calculate_tactic_coverage(detection_results)

        # Identify gaps
        gap.gaps = self._identify_gaps(detection_results)

        # Generate recommendations
        gap.recommendations = self._generate_recommendations(detection_results)

        return gap

    def _calculate_tactic_coverage(self, results: List[DetectionResult]) -> Dict:
        """Calculate coverage percentage per ATT&CK tactic."""
        tactic_groups = defaultdict(list)
        for det in results:
            tactic_groups[det.tactic].append(det)

        coverage = {}
        for tactic, detections in tactic_groups.items():
            total = len(detections)
            detected = sum(1 for d in detections if d.status == DetectionStatus.DETECTED)
            partial = sum(1 for d in detections if d.status == DetectionStatus.PARTIAL)
            missed = sum(1 for d in detections if d.status == DetectionStatus.MISSED)

            score = round(((detected + partial * 0.5) / total) * 100, 1) if total > 0 else 0

            coverage[tactic] = {
                "total": total,
                "detected": detected,
                "partial": partial,
                "missed": missed,
                "score": score,
                "techniques": [
                    {
                        "id": d.technique_id,
                        "name": d.technique_name,
                        "status": d.status.value,
                        "severity": d.severity.value
                    }
                    for d in detections
                ]
            }

        return coverage

    def _identify_gaps(self, results: List[DetectionResult]) -> List[Dict]:
        """Identify and prioritize detection gaps."""
        gaps = []

        # Severity ranking for sorting
        severity_rank = {
            "critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4
        }

        for det in results:
            if det.status in (DetectionStatus.MISSED, DetectionStatus.PARTIAL):
                gaps.append({
                    "technique_id": det.technique_id,
                    "technique_name": det.technique_name,
                    "tactic": det.tactic,
                    "status": det.status.value,
                    "severity": det.severity.value,
                    "details": det.details,
                    "priority_rank": severity_rank.get(det.severity.value, 5)
                })

        # Sort by severity (critical first) then by status (missed before partial)
        status_rank = {"missed": 0, "partial": 1}
        gaps.sort(key=lambda g: (g["priority_rank"], status_rank.get(g["status"], 2)))

        return gaps

    def _generate_recommendations(self, results: List[DetectionResult]) -> List[Dict]:
        """Generate prioritized remediation recommendations based on gaps."""
        recommendations = []
        seen_tactics = set()

        # Severity ranking
        severity_rank = {
            "critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4
        }

        # Collect gaps grouped by tactic
        tactic_gaps = defaultdict(list)
        for det in results:
            if det.status in (DetectionStatus.MISSED, DetectionStatus.PARTIAL):
                tactic_gaps[det.tactic].append(det)

        # Generate per-tactic recommendations
        for tactic, gaps in tactic_gaps.items():
            if tactic in seen_tactics:
                continue
            seen_tactics.add(tactic)

            remediation = self.REMEDIATION_DB.get(tactic, {
                "priority": "MEDIUM",
                "recommendation": f"Develop detection rules for {tactic} techniques. Review MITRE ATT&CK documentation for detection guidance.",
                "quick_win": f"Create a SIEM correlation rule targeting {tactic} indicators."
            })

            worst_severity = min(
                (severity_rank.get(g.severity.value, 5) for g in gaps),
                default=5
            )
            severity_labels = {0: "critical", 1: "high", 2: "medium", 3: "low", 4: "informational"}

            recommendations.append({
                "tactic": tactic,
                "priority": remediation["priority"],
                "gap_count": len(gaps),
                "worst_severity": severity_labels.get(worst_severity, "medium"),
                "affected_techniques": [
                    {"id": g.technique_id, "name": g.technique_name, "status": g.status.value}
                    for g in gaps
                ],
                "recommendation": remediation["recommendation"],
                "quick_win": remediation["quick_win"]
            })

        # Sort by priority
        priority_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        recommendations.sort(key=lambda r: priority_rank.get(r["priority"], 5))

        return recommendations

    def compare_before_after(self, before: GapAnalysis, after: GapAnalysis) -> Dict:
        """Compare two gap analyses to show improvement."""
        return {
            "before": {
                "score": before.coverage_score,
                "grade": before.grade,
                "detected": before.detected,
                "partial": before.partial,
                "missed": before.missed
            },
            "after": {
                "score": after.coverage_score,
                "grade": after.grade,
                "detected": after.detected,
                "partial": after.partial,
                "missed": after.missed
            },
            "improvement": {
                "score_delta": round(after.coverage_score - before.coverage_score, 1),
                "new_detections": after.detected - before.detected,
                "gaps_closed": before.missed - after.missed,
                "grade_change": f"{before.grade} -> {after.grade}"
            }
        }
