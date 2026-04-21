"""
LPAT - Linux Purple Assessment Toolkit
Report Generator: Produces HTML and JSON assessment reports.
Author: Larry Odeyemi

Generates professional reports with MITRE ATT&CK coverage heatmaps,
per-scenario breakdowns, gap analysis, and remediation recommendations.
"""

import json
import os
from typing import List, Dict
from datetime import datetime

from attack_model import (
    GapAnalysis, AttackResult, DetectionResult, DetectionStatus, Severity
)


def _severity_color(severity: str, dark: bool = False) -> str:
    colors = {
        "critical": "#dc2626",
        "high": "#ea580c",
        "medium": "#ca8a04",
        "low": "#16a34a",
        "informational": "#6b7280"
    }
    return colors.get(severity, "#6b7280")


def _status_color(status: str) -> str:
    colors = {
        "detected": "#16a34a",
        "partial": "#ca8a04",
        "missed": "#dc2626"
    }
    return colors.get(status, "#6b7280")


def _status_icon(status: str) -> str:
    icons = {
        "detected": "&#x2705;",
        "partial": "&#x26A0;&#xFE0F;",
        "missed": "&#x274C;"
    }
    return icons.get(status, "?")


def _grade_color(grade: str) -> str:
    colors = {
        "A": "#16a34a",
        "B": "#22c55e",
        "C": "#ca8a04",
        "D": "#ea580c",
        "F": "#dc2626"
    }
    return colors.get(grade, "#6b7280")


def _build_css(dark_mode: bool = False) -> str:
    if dark_mode:
        bg = "#0f172a"
        card_bg = "#1e293b"
        text = "#e2e8f0"
        text_muted = "#94a3b8"
        border = "#334155"
        table_header = "#334155"
        table_stripe = "#1e293b"
    else:
        bg = "#f8fafc"
        card_bg = "#ffffff"
        text = "#1e293b"
        text_muted = "#64748b"
        border = "#e2e8f0"
        table_header = "#f1f5f9"
        table_stripe = "#f8fafc"

    return f"""
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{
        font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
        background: {bg};
        color: {text};
        line-height: 1.6;
        padding: 0;
    }}
    .container {{ max-width: 1100px; margin: 0 auto; padding: 32px 24px; }}
    .header {{
        background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
        color: #f1f5f9;
        padding: 48px 32px;
        text-align: center;
        border-bottom: 4px solid #3b82f6;
    }}
    .header h1 {{ font-size: 2.2em; font-weight: 700; margin-bottom: 8px; letter-spacing: -0.5px; }}
    .header .subtitle {{ font-size: 1.1em; color: #94a3b8; }}
    .header .meta {{ margin-top: 16px; font-size: 0.9em; color: #64748b; }}

    .score-banner {{
        display: flex;
        justify-content: center;
        align-items: center;
        gap: 48px;
        padding: 32px;
        margin: 24px 0;
        background: {card_bg};
        border: 1px solid {border};
        border-radius: 12px;
    }}
    .score-item {{ text-align: center; }}
    .score-item .value {{ font-size: 2.8em; font-weight: 800; line-height: 1; }}
    .score-item .label {{ font-size: 0.85em; color: {text_muted}; margin-top: 4px; text-transform: uppercase; letter-spacing: 1px; }}

    .card {{
        background: {card_bg};
        border: 1px solid {border};
        border-radius: 12px;
        padding: 24px;
        margin: 20px 0;
    }}
    .card h2 {{
        font-size: 1.3em;
        font-weight: 700;
        margin-bottom: 16px;
        padding-bottom: 8px;
        border-bottom: 2px solid {border};
    }}
    .card h3 {{
        font-size: 1.1em;
        font-weight: 600;
        margin: 16px 0 8px 0;
        color: {text};
    }}

    table {{
        width: 100%;
        border-collapse: collapse;
        font-size: 0.9em;
        margin: 12px 0;
    }}
    th {{
        background: {table_header};
        text-align: left;
        padding: 10px 12px;
        font-weight: 600;
        border-bottom: 2px solid {border};
        font-size: 0.85em;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        color: {text_muted};
    }}
    td {{
        padding: 10px 12px;
        border-bottom: 1px solid {border};
        vertical-align: top;
    }}
    tr:nth-child(even) td {{ background: {table_stripe}; }}

    .status-badge {{
        display: inline-block;
        padding: 2px 10px;
        border-radius: 12px;
        font-size: 0.8em;
        font-weight: 600;
        text-transform: uppercase;
    }}
    .status-detected {{ background: #dcfce7; color: #166534; }}
    .status-partial {{ background: #fef9c3; color: #854d0e; }}
    .status-missed {{ background: #fecaca; color: #991b1b; }}

    .severity-badge {{
        display: inline-block;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 0.75em;
        font-weight: 700;
        text-transform: uppercase;
        color: white;
    }}

    .tactic-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
        gap: 12px;
        margin: 16px 0;
    }}
    .tactic-cell {{
        padding: 12px;
        border-radius: 8px;
        text-align: center;
        border: 1px solid {border};
    }}
    .tactic-cell .tactic-name {{ font-size: 0.75em; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 4px; }}
    .tactic-cell .tactic-score {{ font-size: 1.8em; font-weight: 800; }}

    .rec-card {{
        padding: 16px;
        margin: 8px 0;
        border-radius: 8px;
        border-left: 4px solid;
    }}
    .rec-critical {{ border-color: #dc2626; background: {"#1a0505" if dark_mode else "#fef2f2"}; }}
    .rec-high {{ border-color: #ea580c; background: {"#1a0c05" if dark_mode else "#fff7ed"}; }}
    .rec-medium {{ border-color: #ca8a04; background: {"#1a1505" if dark_mode else "#fefce8"}; }}

    .footer {{
        text-align: center;
        padding: 32px;
        color: {text_muted};
        font-size: 0.85em;
        border-top: 1px solid {border};
        margin-top: 32px;
    }}
    """


def _build_score_banner(combined: GapAnalysis) -> str:
    grade_col = _grade_color(combined.grade)
    return f"""
    <div class="score-banner">
        <div class="score-item">
            <div class="value" style="color:{grade_col}">{combined.coverage_score}%</div>
            <div class="label">Overall Coverage</div>
        </div>
        <div class="score-item">
            <div class="value" style="color:{grade_col}">{combined.grade}</div>
            <div class="label">{combined.grade_label}</div>
        </div>
        <div class="score-item">
            <div class="value">{combined.total_techniques}</div>
            <div class="label">Techniques Tested</div>
        </div>
        <div class="score-item">
            <div class="value" style="color:#16a34a">{combined.detected}</div>
            <div class="label">Detected</div>
        </div>
        <div class="score-item">
            <div class="value" style="color:#ca8a04">{combined.partial}</div>
            <div class="label">Partial</div>
        </div>
        <div class="score-item">
            <div class="value" style="color:#dc2626">{combined.missed}</div>
            <div class="label">Missed</div>
        </div>
    </div>
    """


def _build_scenario_section(gap: GapAnalysis, dark_mode: bool = False) -> str:
    grade_col = _grade_color(gap.grade)

    # Detection results table
    rows = ""
    for det in gap.detection_results:
        status_cls = f"status-{det.status.value}"
        sev_col = _severity_color(det.severity.value)
        rules = ", ".join(det.matched_rules[:2]) if det.matched_rules else "-"

        rows += f"""
        <tr>
            <td><code>{det.technique_id}</code></td>
            <td>{det.technique_name}</td>
            <td>{det.tactic.replace('-', ' ').replace('ics ', 'ICS ').title()}</td>
            <td><span class="severity-badge" style="background:{sev_col}">{det.severity.value}</span></td>
            <td>{_status_icon(det.status.value)} <span class="status-badge {status_cls}">{det.status.value}</span></td>
            <td style="font-size:0.85em;color:#64748b">{rules}</td>
        </tr>
        """

    # Tactic coverage heatmap
    tactic_cells = ""
    for tactic, data in sorted(gap.tactic_coverage.items()):
        score = data["score"]
        if score >= 80:
            cell_bg = "#dcfce7" if not dark_mode else "#14532d"
            cell_col = "#166534" if not dark_mode else "#86efac"
        elif score >= 50:
            cell_bg = "#fef9c3" if not dark_mode else "#713f12"
            cell_col = "#854d0e" if not dark_mode else "#fde047"
        else:
            cell_bg = "#fecaca" if not dark_mode else "#7f1d1d"
            cell_col = "#991b1b" if not dark_mode else "#fca5a5"

        display_name = tactic.replace("-", " ").replace("ics ", "ICS ").title()
        tactic_cells += f"""
        <div class="tactic-cell" style="background:{cell_bg}">
            <div class="tactic-name" style="color:{cell_col}">{display_name}</div>
            <div class="tactic-score" style="color:{cell_col}">{score}%</div>
            <div style="font-size:0.75em;color:{cell_col}">{data['detected']}/{data['total']} detected</div>
        </div>
        """

    return f"""
    <div class="card">
        <h2>&#x1F534; {gap.scenario_name}</h2>
        <div style="display:flex;gap:24px;margin-bottom:16px;">
            <div><strong>Coverage:</strong> <span style="color:{grade_col};font-weight:700">{gap.coverage_score}% ({gap.grade})</span></div>
            <div><strong>Techniques:</strong> {gap.total_techniques}</div>
            <div>&#x2705; {gap.detected} Detected</div>
            <div>&#x26A0;&#xFE0F; {gap.partial} Partial</div>
            <div>&#x274C; {gap.missed} Missed</div>
        </div>

        <h3>ATT&amp;CK Tactic Coverage</h3>
        <div class="tactic-grid">
            {tactic_cells}
        </div>

        <h3>Technique-Level Results</h3>
        <table>
            <tr>
                <th>ID</th>
                <th>Technique</th>
                <th>Tactic</th>
                <th>Severity</th>
                <th>Detection</th>
                <th>Matched Rule</th>
            </tr>
            {rows}
        </table>
    </div>
    """


def _build_gaps_section(all_gaps: List[GapAnalysis], dark_mode: bool = False) -> str:
    all_gap_items = []
    for gap in all_gaps:
        all_gap_items.extend(gap.gaps)

    if not all_gap_items:
        return """<div class="card"><h2>&#x2705; No Detection Gaps</h2><p>All techniques were successfully detected. Excellent coverage!</p></div>"""

    rows = ""
    for g in all_gap_items:
        sev_col = _severity_color(g["severity"])
        status_cls = f"status-{g['status']}"
        tactic_display = g["tactic"].replace("-", " ").replace("ics ", "ICS ").title()

        rows += f"""
        <tr>
            <td><span class="severity-badge" style="background:{sev_col}">{g['severity']}</span></td>
            <td><code>{g['technique_id']}</code></td>
            <td>{g['technique_name']}</td>
            <td>{tactic_display}</td>
            <td>{_status_icon(g['status'])} <span class="status-badge {status_cls}">{g['status']}</span></td>
        </tr>
        """

    return f"""
    <div class="card">
        <h2>&#x274C; Detection Gaps ({len(all_gap_items)} gaps identified)</h2>
        <p style="color:#64748b;margin-bottom:12px">Sorted by severity (critical first), then by detection status (missed before partial).</p>
        <table>
            <tr>
                <th>Severity</th>
                <th>ID</th>
                <th>Technique</th>
                <th>Tactic</th>
                <th>Status</th>
            </tr>
            {rows}
        </table>
    </div>
    """


def _build_recommendations_section(all_gaps: List[GapAnalysis], dark_mode: bool = False) -> str:
    all_recs = []
    seen = set()
    for gap in all_gaps:
        for rec in gap.recommendations:
            key = rec["tactic"]
            if key not in seen:
                seen.add(key)
                all_recs.append(rec)

    if not all_recs:
        return ""

    cards = ""
    for rec in all_recs:
        priority_cls = f"rec-{rec['priority'].lower()}"
        tactic_display = rec["tactic"].replace("-", " ").replace("ics ", "ICS ").title()
        affected = ", ".join(f"{t['id']}" for t in rec["affected_techniques"])

        cards += f"""
        <div class="rec-card {priority_cls}">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
                <strong>{tactic_display}</strong>
                <span class="severity-badge" style="background:{_severity_color(rec['worst_severity'])}">{rec['priority']} PRIORITY</span>
            </div>
            <div style="font-size:0.85em;color:#64748b;margin-bottom:8px">Affected: {affected} ({rec['gap_count']} gaps)</div>
            <p style="margin-bottom:8px">{rec['recommendation']}</p>
            <div style="padding:8px 12px;background:rgba(59,130,246,0.1);border-radius:6px;font-size:0.9em">
                <strong>&#x26A1; Quick Win:</strong> {rec['quick_win']}
            </div>
        </div>
        """

    return f"""
    <div class="card">
        <h2>&#x1F4CB; Remediation Recommendations</h2>
        <p style="color:#64748b;margin-bottom:12px">Prioritized actions to close detection gaps, starting with the most critical.</p>
        {cards}
    </div>
    """


def generate_html_report(all_gaps: List[GapAnalysis],
                         all_attack_results: List[AttackResult],
                         all_detection_results: List[DetectionResult],
                         combined: GapAnalysis,
                         output_path: str,
                         dark_mode: bool = False):
    """Generate the full HTML assessment report."""
    css = _build_css(dark_mode)
    score_banner = _build_score_banner(combined)

    scenario_sections = ""
    for gap in all_gaps:
        scenario_sections += _build_scenario_section(gap, dark_mode)

    gaps_section = _build_gaps_section(all_gaps, dark_mode)
    recs_section = _build_recommendations_section(all_gaps, dark_mode)

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LPAT Assessment Report</title>
    <style>{css}</style>
</head>
<body>
    <div class="header">
        <h1>LPAT Assessment Report</h1>
        <div class="subtitle">Linux Purple Assessment Toolkit &mdash; Attack Simulation &amp; Defense Validation</div>
        <div class="meta">Generated: {now} | Author: Larry Odeyemi | github.com/Sh8rlock/LPAT</div>
    </div>

    <div class="container">
        {score_banner}

        <div class="card">
            <h2>&#x1F4CA; Executive Summary</h2>
            <p>This assessment simulated <strong>{combined.total_techniques} MITRE ATT&amp;CK techniques</strong> across
            <strong>{len(all_gaps)} attack scenario(s)</strong> and evaluated detection rule coverage against each technique.
            The overall detection coverage score is <strong style="color:{_grade_color(combined.grade)}">{combined.coverage_score}%
            (Grade: {combined.grade} &mdash; {combined.grade_label})</strong>.</p>
            <ul style="margin-top:12px;padding-left:20px;">
                <li><strong>{combined.detected}</strong> techniques were fully detected by existing rules</li>
                <li><strong>{combined.partial}</strong> techniques had partial detection (related activity flagged but incomplete coverage)</li>
                <li><strong>{combined.missed}</strong> techniques had no detection coverage (blind spots)</li>
            </ul>
            <p style="margin-top:12px">See the <strong>Remediation Recommendations</strong> section below for prioritized actions to close the identified gaps.</p>
        </div>

        {scenario_sections}
        {gaps_section}
        {recs_section}

        <div class="card">
            <h2>&#x1F6E0;&#xFE0F; Assessment Methodology</h2>
            <table>
                <tr><td style="width:180px"><strong>Tool</strong></td><td>LPAT - Linux Purple Assessment Toolkit v1.0.0</td></tr>
                <tr><td><strong>Framework</strong></td><td>MITRE ATT&amp;CK for Enterprise + ICS</td></tr>
                <tr><td><strong>Red Engine</strong></td><td>Simulated attack techniques generating realistic log artifacts (no live exploitation)</td></tr>
                <tr><td><strong>Blue Engine</strong></td><td>Sigma-style detection rules with regex pattern matching and keyword analysis</td></tr>
                <tr><td><strong>Gap Analysis</strong></td><td>Per-technique and per-tactic coverage scoring with severity-weighted prioritization</td></tr>
                <tr><td><strong>Scoring</strong></td><td>Detected = 100%, Partial = 50%, Missed = 0% &mdash; weighted by technique count per tactic</td></tr>
            </table>
        </div>
    </div>

    <div class="footer">
        LPAT Assessment Report &mdash; Generated by Linux Purple Assessment Toolkit v1.0.0<br>
        Author: Larry Odeyemi | github.com/Sh8rlock/LPAT<br>
        &copy; {datetime.now().year} All rights reserved.
    </div>
</body>
</html>"""

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)


def generate_json_report(all_gaps: List[GapAnalysis],
                         all_attack_results: List[AttackResult],
                         all_detection_results: List[DetectionResult],
                         combined: GapAnalysis,
                         output_path: str):
    """Generate JSON assessment report."""
    report = {
        "report": {
            "title": "LPAT Assessment Report",
            "tool": "Linux Purple Assessment Toolkit v1.0.0",
            "author": "Larry Odeyemi",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "framework": "MITRE ATT&CK for Enterprise + ICS"
        },
        "summary": {
            "overall_score": combined.coverage_score,
            "grade": combined.grade,
            "grade_label": combined.grade_label,
            "total_techniques": combined.total_techniques,
            "detected": combined.detected,
            "partial": combined.partial,
            "missed": combined.missed,
            "scenarios_tested": len(all_gaps)
        },
        "scenarios": [gap.to_dict() for gap in all_gaps],
        "attack_results": [ar.to_dict() for ar in all_attack_results],
        "detection_results": [dr.to_dict() for dr in all_detection_results]
    }

    with open(output_path, 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
