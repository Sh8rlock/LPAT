#!/usr/bin/env python3
"""
LPAT - Linux Purple Assessment Toolkit
Attack Simulation & Defense Validation
Author: Larry Odeyemi

Usage:
    python run_lpat.py --demo                     # Run all 3 scenarios
    python run_lpat.py --demo --scenario ot       # OT/ICS intrusion only
    python run_lpat.py --demo --scenario ransomware
    python run_lpat.py --demo --scenario apt
    python run_lpat.py --demo --all-scenarios
    python run_lpat.py --demo --dark              # Dark mode reports
    python run_lpat.py --demo --verbose           # Show detailed logs
"""

import argparse
import os
import sys
import time
from datetime import datetime

VERSION = "1.0.0"

BANNER = r"""
 ╔══════════════════════════════════════════════════════════╗
 ║     _     ____   _  _____                               ║
 ║    | |   |  _ \ / \|_   _|                              ║
 ║    | |   | |_) / _ \ | |                                ║
 ║    | |___|  __/ ___ \| |                                ║
 ║    |_____|_| /_/   \_\_|                                ║
 ║                                                          ║
 ║    Linux Purple Assessment Toolkit v{version}              ║
 ║    Attack Simulation & Defense Validation                ║
 ║    Author: Larry Odeyemi                                 ║
 ╚══════════════════════════════════════════════════════════╝
"""


def print_banner():
    print(BANNER.format(version=VERSION))


def print_separator(char="\u2500", width=56):
    print(f"  {char * width}")


def print_header(title):
    print()
    print(f"  {'=' * 56}")
    print(f"  {title}")
    print(f"  {'=' * 56}")


def print_section(title):
    print()
    print(f"  {'\u2500' * 56}")
    print(f"    {title}")
    print(f"  {'\u2500' * 56}")


def parse_args():
    parser = argparse.ArgumentParser(
        description="LPAT - Linux Purple Assessment Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python run_lpat.py --demo                     Run all demo scenarios
  python run_lpat.py --demo --scenario ot       OT/ICS intrusion scenario
  python run_lpat.py --demo --scenario ransomware  Ransomware scenario
  python run_lpat.py --demo --scenario apt      APT lateral movement
  python run_lpat.py --demo --dark              Dark mode HTML reports
  python run_lpat.py --demo --verbose           Show detailed log output
        """
    )

    parser.add_argument("--demo", action="store_true",
                        help="Run with built-in demo scenarios")
    parser.add_argument("--scenario", type=str, default="all",
                        choices=["all", "ransomware", "apt", "ot"],
                        help="Which demo scenario to run (default: all)")
    parser.add_argument("--dark", action="store_true",
                        help="Generate dark-themed HTML reports")
    parser.add_argument("--verbose", action="store_true",
                        help="Show detailed log output during simulation")
    parser.add_argument("--output", type=str, default="output",
                        help="Output directory for reports (default: output)")
    parser.add_argument("--version", action="version",
                        version=f"LPAT v{VERSION}")

    return parser.parse_args()


def ensure_output_dir(output_dir):
    os.makedirs(output_dir, exist_ok=True)
    return output_dir


def run_scenario(scenario, rules, verbose=False):
    """Run a single attack scenario through red and blue engines."""
    from red_engine import RedEngine
    from blue_engine import BlueEngine
    from gap_analyzer import GapAnalyzer

    red = RedEngine()
    blue = BlueEngine(rules)
    analyzer = GapAnalyzer()

    # Phase 1: Red Team - Simulate attacks
    print(f"\n  [*] Loading scenario: {scenario.name}")
    print(f"  [*] Threat actor: {scenario.threat_actor}")
    print(f"  [*] Target: {scenario.target_environment}")
    print(f"  [*] Simulating {len(scenario.techniques)} ATT&CK techniques...\n")

    attack_results = red.execute_chain(scenario, verbose=verbose)

    # Phase 2: Blue Team - Run detection
    all_logs = []
    for result in attack_results:
        all_logs.extend(result.logs_generated)

    detection_results = blue.analyze(attack_results, all_logs, verbose=verbose)

    # Print real-time results
    for det in detection_results:
        icon = det.status_icon
        status_label = det.status.value.upper()
        pad_id = det.technique_id.ljust(12)
        pad_name = det.technique_name[:35].ljust(35)

        if det.status.value == "detected":
            detail = f"({', '.join(det.matched_rules[:1])})" if det.matched_rules else ""
        elif det.status.value == "partial":
            detail = f"(partial match)"
        else:
            detail = f"(no matching rule)"

        print(f"    \U0001f534 {pad_id} {pad_name} \u2192 \U0001f535 {icon} {status_label} {detail}")

    # Phase 3: Gap Analysis
    gap = analyzer.analyze(scenario, detection_results)

    return attack_results, detection_results, gap


def print_coverage_summary(gap):
    """Print the coverage summary for a scenario."""
    print_section("COVERAGE SUMMARY")
    print(f"    Techniques Simulated:  {gap.total_techniques}")
    print(f"    \u2705 Detected:            {gap.detected:>2}  ({round(gap.detected/gap.total_techniques*100) if gap.total_techniques else 0}%)")
    print(f"    \u26a0\ufe0f  Partial:             {gap.partial:>2}  ({round(gap.partial/gap.total_techniques*100) if gap.total_techniques else 0}%)")
    print(f"    \u274c Missed:              {gap.missed:>2}  ({round(gap.missed/gap.total_techniques*100) if gap.total_techniques else 0}%)")
    print(f"    \U0001f3af Overall Score:      {gap.coverage_score}% \u2014 {gap.grade_label.upper()}")
    print(f"  {'\u2500' * 56}")


def print_overall_summary(all_gaps):
    """Print combined summary across all scenarios."""
    from attack_model import GapAnalysis

    combined = GapAnalysis(scenario_name="All Scenarios")
    for g in all_gaps:
        combined.total_techniques += g.total_techniques
        combined.detected += g.detected
        combined.partial += g.partial
        combined.missed += g.missed
    combined.calculate_score()

    print_header("LPAT ASSESSMENT COMPLETE")
    print(f"    Scenarios Tested:     {len(all_gaps)}")
    print(f"    Total Techniques:     {combined.total_techniques}")
    print(f"    \u2705 Detected:            {combined.detected}")
    print(f"    \u26a0\ufe0f  Partial:             {combined.partial}")
    print(f"    \u274c Missed:              {combined.missed}")
    print(f"    \U0001f3af Overall Coverage:    {combined.coverage_score}%")
    print(f"    Grade:                {combined.grade} \u2014 {combined.grade_label}")
    print(f"  {'=' * 56}")

    return combined


def main():
    print_banner()
    args = parse_args()

    if not args.demo:
        print("  [!] No input specified. Use --demo for built-in scenarios.")
        print("  [*] Run 'python run_lpat.py --help' for usage information.")
        sys.exit(1)

    # Import modules
    from demo_scenarios import get_scenarios, get_detection_rules
    from report_generator import generate_html_report, generate_json_report

    # Load scenarios
    if args.scenario == "all":
        scenarios = get_scenarios()
    else:
        scenarios = get_scenarios(args.scenario)

    rules = get_detection_rules()

    print(f"  [*] Loaded {len(scenarios)} scenario(s), {len(rules)} detection rules")

    # Run each scenario
    all_attack_results = []
    all_detection_results = []
    all_gaps = []

    for scenario in scenarios:
        attacks, detections, gap = run_scenario(scenario, rules, verbose=args.verbose)
        all_attack_results.extend(attacks)
        all_detection_results.extend(detections)
        all_gaps.append(gap)
        print_coverage_summary(gap)

    # Print overall summary
    combined = print_overall_summary(all_gaps)

    # Generate reports
    output_dir = ensure_output_dir(args.output)
    print(f"\n  [*] Generating reports...")

    start = time.time()

    # HTML report
    html_path = os.path.join(output_dir, "lpat_report.html")
    generate_html_report(
        all_gaps=all_gaps,
        all_attack_results=all_attack_results,
        all_detection_results=all_detection_results,
        combined=combined,
        output_path=html_path,
        dark_mode=args.dark
    )
    html_size = os.path.getsize(html_path) / 1024
    print(f"    [+] lpat_report.html{' ' * 28}{html_size:.1f} KB")

    # JSON report
    json_path = os.path.join(output_dir, "lpat_report.json")
    generate_json_report(
        all_gaps=all_gaps,
        all_attack_results=all_attack_results,
        all_detection_results=all_detection_results,
        combined=combined,
        output_path=json_path
    )
    json_size = os.path.getsize(json_path) / 1024
    print(f"    [+] lpat_report.json{' ' * 28}{json_size:.1f} KB")

    elapsed = time.time() - start
    print(f"    Reports generated in {elapsed:.2f}s")

    # Final output summary
    files = [f for f in os.listdir(output_dir) if os.path.isfile(os.path.join(output_dir, f))]
    print(f"\n  {'=' * 56}")
    print(f"  LPAT COMPLETE")
    print(f"  {'=' * 56}")
    print(f"  Output directory: {os.path.abspath(output_dir)}")
    print(f"  Files generated:  {len(files)}")
    for f in sorted(files):
        fsize = os.path.getsize(os.path.join(output_dir, f)) / 1024
        print(f"    \u2022 {f:<45} {fsize:.1f} KB")
    print(f"  {'=' * 56}")


if __name__ == "__main__":
    main()
