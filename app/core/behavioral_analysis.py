"""
app/core/behavioral_analysis.py

PHASE 4 — Behavioral Analysis Integration
--------------------------------------------
IMPORTANT CONTEXT FOR VEE:
The original Cuckoo Sandbox (2.x) is no longer actively maintained - its
GitHub repo has been archived. The recommended, actively-maintained
successor is CAPEv2 (github.com/kevoreilly/CAPEv2), which runs on Ubuntu
with KVM virtualization - a good fit since you're on Linux. CAPEv2 keeps
the same architectural concepts and a very similar JSON report structure
to classic Cuckoo, so this parser is written against that shared report
format. If you end up using a different sandbox tool, only this file
(the field-mapping logic) needs to change - nothing else in the system
does, because everything downstream just consumes the clean dictionary
this file produces.

WHAT THIS FILE DOES:
Takes a raw JSON report (the output of running a file through your
sandbox - CAPEv2, Cuckoo, or similar) and extracts a small set of
meaningful BEHAVIORAL FEATURES from it: things the file DID when it
actually ran, as opposed to what it merely CONTAINS (which is what our
Phase 1 static analysis already covers).

WHY THIS MATTERS:
Static analysis can be fooled - a file can look harmless on disk but do
something malicious once executed (e.g. downloading a second-stage
payload, injecting into another process, modifying the registry for
persistence). Behavioral analysis is the ground truth check that static
analysis alone cannot provide. This is exactly why your requirements doc
lists it as a separate analysis layer, not a replacement for static
analysis.

HOW TO GET A REAL REPORT INTO THIS SYSTEM:
1. Submit a sample to your CAPEv2/Cuckoo instance (via its web UI or API)
2. Once analysis completes, CAPEv2 produces a JSON report file
3. Feed that JSON file's path into `parse_behavioral_report()` below
4. The resulting dictionary plugs directly into the Risk Engine
   (see integrate_behavioral_risk() at the bottom of this file)

This module NEVER runs, downloads, or executes any file itself - it only
reads and interprets a report that your sandbox already produced.
"""

import json
from dataclasses import dataclass, field
from typing import Optional


# A small set of behaviors that are strong indicators of malicious intent
# when observed during actual execution. This list is intentionally
# starter-sized - expanding it based on your literature review is a
# legitimate and valuable contribution to your project.
SUSPICIOUS_BEHAVIORS = {
    "process_injection": "Injected code into another running process",
    "registry_persistence": "Modified registry keys commonly used for persistence (e.g. Run keys)",
    "network_beaconing": "Made repeated network connections to the same external address (C2-like pattern)",
    "file_dropping": "Wrote new executable files to disk during execution",
    "process_hollowing": "Created a suspended process and replaced its memory (process hollowing)",
    "clipboard_access": "Accessed clipboard contents",
    "keyboard_hooking": "Installed a keyboard hook (possible keylogging)",
    "disabled_security_tools": "Attempted to disable antivirus or security services",
}


@dataclass
class BehavioralFindings:
    """Clean, structured summary of what a file did during sandbox execution."""
    executed_successfully: bool
    behaviors_detected: list = field(default_factory=list)
    network_connections: int = 0
    files_created: int = 0
    registry_changes: int = 0
    processes_spawned: int = 0
    behavior_score: float = 0.0  # 0-100, how concerning the observed behavior was
    raw_summary: Optional[str] = None


def parse_behavioral_report(report_path: str) -> BehavioralFindings:
    """
    Reads a CAPEv2/Cuckoo-style JSON report and extracts the fields we
    care about.

    NOTE ON REPORT STRUCTURE: CAPEv2/Cuckoo reports are large and deeply
    nested. The exact field names below (`network`, `behavior`,
    `signatures`, etc.) match the standard Cuckoo/CAPEv2 report schema,
    but you should VERIFY these against a real report from your own
    sandbox instance once you have one, since minor structural
    differences can exist between sandbox versions.
    """
    with open(report_path, "r", encoding="utf-8") as f:
        report = json.load(f)

    behaviors_detected = []

    # --- Network activity ---
    network = report.get("network", {})
    tcp_connections = network.get("tcp", [])
    udp_connections = network.get("udp", [])
    total_connections = len(tcp_connections) + len(udp_connections)

    if total_connections > 5:
        behaviors_detected.append("network_beaconing")

    # --- Dropped files ---
    dropped_files = report.get("dropped", [])
    if len(dropped_files) > 0:
        behaviors_detected.append("file_dropping")

    # --- Process activity ---
    processes = report.get("behavior", {}).get("processes", [])

    # --- Signatures: CAPEv2/Cuckoo run community-maintained detection
    # rules ("signatures") that flag specific known-bad behavior patterns.
    # This is often the richest, most reliable part of the report.
    signatures = report.get("signatures", [])
    signature_names = [sig.get("name", "") for sig in signatures]

    for sig_name in signature_names:
        lower_name = sig_name.lower()
        if "inject" in lower_name:
            behaviors_detected.append("process_injection")
        if "persist" in lower_name or "autorun" in lower_name:
            behaviors_detected.append("registry_persistence")
        if "hollow" in lower_name:
            behaviors_detected.append("process_hollowing")
        if "keylog" in lower_name or "hook" in lower_name:
            behaviors_detected.append("keyboard_hooking")
        if "disable" in lower_name and ("defender" in lower_name or "antivirus" in lower_name or "security" in lower_name):
            behaviors_detected.append("disabled_security_tools")

    behaviors_detected = list(set(behaviors_detected))  # remove duplicates

    # --- Registry changes ---
    registry_summary = report.get("behavior", {}).get("summary", {}).get("regkey_written", [])

    # --- Calculate a behavior score (0-100) based on what was found ---
    # This uses the same "weighted, multi-signal" philosophy as our main
    # Risk Engine - no single behavior alone maxes out the score.
    score = 0.0
    score += min(len(behaviors_detected) * 12, 60)  # each distinct suspicious behavior adds points, capped
    score += min(total_connections * 2, 20)          # network activity adds points, capped
    score += min(len(dropped_files) * 5, 20)          # dropped files add points, capped
    score = min(score, 100.0)

    return BehavioralFindings(
        executed_successfully=report.get("info", {}).get("status") == "completed",
        behaviors_detected=behaviors_detected,
        network_connections=total_connections,
        files_created=len(dropped_files),
        registry_changes=len(registry_summary),
        processes_spawned=len(processes),
        behavior_score=score,
        raw_summary=f"{len(signatures)} signature(s) matched during dynamic analysis",
    )


def integrate_behavioral_risk(findings: BehavioralFindings) -> tuple:
    """
    Converts behavioral findings into (points, reasons) - the same shape
    our risk_engine.py scoring functions use - so this plugs directly
    into calculate_risk() as a fifth evidence source once you're ready
    to wire it in.

    Suggested weight: behavioral evidence is strong ground-truth, so it
    deserves a meaningful share of the total score. If you add this as a
    5th category, you'll want to rebalance the existing weights in
    risk_engine.py (WEIGHT_ML_CLASSIFIER, WEIGHT_ANOMALY_DETECTOR, etc.)
    so all categories still sum sensibly to 100.
    """
    WEIGHT_BEHAVIORAL = 30  # suggested weight if added as a 5th category

    points = (findings.behavior_score / 100) * WEIGHT_BEHAVIORAL
    reasons = []

    for behavior in findings.behaviors_detected:
        if behavior in SUSPICIOUS_BEHAVIORS:
            reasons.append(f"Behavioral analysis: {SUSPICIOUS_BEHAVIORS[behavior]}")

    if findings.network_connections > 5:
        reasons.append(f"Made {findings.network_connections} network connections during execution")

    if findings.files_created > 0:
        reasons.append(f"Dropped {findings.files_created} file(s) to disk during execution")

    return points, reasons


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python behavioral_analysis.py <path_to_capev2_or_cuckoo_report.json>")
        print("\nThis script expects a REAL report JSON file produced by your sandbox.")
        print("It does not generate, download, or run any sample itself.")
        sys.exit(1)

    findings = parse_behavioral_report(sys.argv[1])
    print("\n" + "=" * 60)
    print("BEHAVIORAL ANALYSIS SUMMARY")
    print("=" * 60)
    print(f"  Executed successfully: {findings.executed_successfully}")
    print(f"  Behaviors detected:    {findings.behaviors_detected}")
    print(f"  Network connections:   {findings.network_connections}")
    print(f"  Files dropped:         {findings.files_created}")
    print(f"  Registry changes:      {findings.registry_changes}")
    print(f"  Processes spawned:     {findings.processes_spawned}")
    print(f"  Behavior score:        {findings.behavior_score:.1f}/100")

    points, reasons = integrate_behavioral_risk(findings)
    print(f"\n  Risk points contributed: {points:.1f}")
    print(f"  Reasons: {reasons}")
