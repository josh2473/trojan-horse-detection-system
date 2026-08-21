"""
app/core/mitre_mapping.py

PHASE 5 — MITRE ATT&CK Mapping
----------------------------------
Section 3.6: "The system shall present detected behaviours in a MITRE
ATT&CK-oriented view. Where sufficient evidence exists, findings can be
mapped to relevant ATT&CK techniques so analysts can better understand
the potential behaviour represented by the sample."

WHAT IS MITRE ATT&CK?
It's a public, community-maintained knowledge base of real-world
adversary tactics and techniques (attack.mitre.org), maintained by
MITRE Corporation. Rather than inventing your own vocabulary for "this
file did X", you map your findings onto ATT&CK's standardized technique
IDs (like T1055 for Process Injection). This matters for two reasons:
  1. It's the industry-standard language security analysts already use
  2. It makes your findings comparable/interoperable with other tools

This is NOT an exhaustive mapping - it covers the specific behaviors and
static indicators our system already detects. Expanding this table as
you learn more ATT&CK techniques in your literature review is genuine,
valid project work.

Reference: https://attack.mitre.org/techniques/enterprise/
"""

from dataclasses import dataclass


@dataclass
class AttackTechnique:
    technique_id: str
    name: str
    tactic: str  # the broader category this technique belongs to
    description: str


# Mapping from OUR internal finding names to real ATT&CK techniques.
# Each key here should match a string that appears somewhere in our
# risk_reasons / behaviors_detected / suspicious_apis_found outputs.
ATTACK_TECHNIQUE_MAP = {
    # --- From behavioral_analysis.py's SUSPICIOUS_BEHAVIORS ---
    "process_injection": AttackTechnique(
        technique_id="T1055",
        name="Process Injection",
        tactic="Defense Evasion, Privilege Escalation",
        description="Adversaries may inject code into processes to evade defenses and/or escalate privileges.",
    ),
    "registry_persistence": AttackTechnique(
        technique_id="T1547.001",
        name="Boot or Logon Autostart Execution: Registry Run Keys",
        tactic="Persistence, Privilege Escalation",
        description="Adversaries may achieve persistence by adding a program to a registry run key.",
    ),
    "network_beaconing": AttackTechnique(
        technique_id="T1071",
        name="Application Layer Protocol",
        tactic="Command and Control",
        description="Adversaries may communicate using application layer protocols to blend in with normal traffic, often as repeated C2 beacon-like connections.",
    ),
    "file_dropping": AttackTechnique(
        technique_id="T1105",
        name="Ingress Tool Transfer",
        tactic="Command and Control",
        description="Adversaries may transfer additional tools or files onto a compromised system.",
    ),
    "process_hollowing": AttackTechnique(
        technique_id="T1055.012",
        name="Process Hollowing",
        tactic="Defense Evasion, Privilege Escalation",
        description="Adversaries may inject malicious code into suspended processes by replacing legitimate code.",
    ),
    "keyboard_hooking": AttackTechnique(
        technique_id="T1056.001",
        name="Input Capture: Keylogging",
        tactic="Collection, Credential Access",
        description="Adversaries may log user keystrokes to intercept credentials or other information.",
    ),
    "disabled_security_tools": AttackTechnique(
        technique_id="T1562.001",
        name="Impair Defenses: Disable or Modify Tools",
        tactic="Defense Evasion",
        description="Adversaries may disable security tools to avoid possible detection.",
    ),

    # --- From feature_extractor.py's SUSPICIOUS_APIS ---
    "VirtualAllocEx": AttackTechnique(
        technique_id="T1055",
        name="Process Injection",
        tactic="Defense Evasion, Privilege Escalation",
        description="Memory allocation in a remote process is a common precursor to process injection.",
    ),
    "WriteProcessMemory": AttackTechnique(
        technique_id="T1055",
        name="Process Injection",
        tactic="Defense Evasion, Privilege Escalation",
        description="Writing to another process's memory is a core step of most process injection techniques.",
    ),
    "CreateRemoteThread": AttackTechnique(
        technique_id="T1055",
        name="Process Injection",
        tactic="Defense Evasion, Privilege Escalation",
        description="Starting a thread in a remote process to execute injected code.",
    ),
    "SetWindowsHookEx": AttackTechnique(
        technique_id="T1056.001",
        name="Input Capture: Keylogging",
        tactic="Collection, Credential Access",
        description="System-wide hooks are a classic mechanism for intercepting keyboard input.",
    ),
    "RegSetValueEx": AttackTechnique(
        technique_id="T1547.001",
        name="Boot or Logon Autostart Execution: Registry Run Keys",
        tactic="Persistence, Privilege Escalation",
        description="Writing to the registry is commonly used to establish persistence.",
    ),
    "URLDownloadToFile": AttackTechnique(
        technique_id="T1105",
        name="Ingress Tool Transfer",
        tactic="Command and Control",
        description="Downloading additional files from the internet at runtime.",
    ),
    "IsDebuggerPresent": AttackTechnique(
        technique_id="T1622",
        name="Debugger Evasion",
        tactic="Defense Evasion",
        description="Checking for a debugger is a common anti-analysis technique.",
    ),
    "CreateToolhelp32Snapshot": AttackTechnique(
        technique_id="T1057",
        name="Process Discovery",
        tactic="Discovery",
        description="Enumerating running processes, often to find and evade security tools.",
    ),

    # --- From our own evasion detection findings ---
    "obfuscation_high": AttackTechnique(
        technique_id="T1027",
        name="Obfuscated Files or Information",
        tactic="Defense Evasion",
        description="High entropy suggests packed or encrypted content designed to evade static analysis.",
    ),
    "anti_debugging_detected": AttackTechnique(
        technique_id="T1622",
        name="Debugger Evasion",
        tactic="Defense Evasion",
        description="Techniques to detect and evade analysis in a debugger.",
    ),
}


def map_findings_to_attack(
    suspicious_apis_found: list,
    behaviors_detected: list = None,
    evasion_obfuscation: str = "NONE",
    evasion_anti_debugging: str = "NOT DETECTED",
) -> list:
    """
    Takes our various findings (static API list, behavioral findings,
    evasion results) and returns a de-duplicated list of matched ATT&CK
    techniques - ready to display on the Scan Page / include in reports.
    """
    matched = {}  # keyed by technique_id to avoid duplicate entries

    for api in suspicious_apis_found or []:
        if api in ATTACK_TECHNIQUE_MAP:
            technique = ATTACK_TECHNIQUE_MAP[api]
            matched[technique.technique_id] = technique

    for behavior in behaviors_detected or []:
        if behavior in ATTACK_TECHNIQUE_MAP:
            technique = ATTACK_TECHNIQUE_MAP[behavior]
            matched[technique.technique_id] = technique

    if evasion_obfuscation == "HIGH":
        technique = ATTACK_TECHNIQUE_MAP["obfuscation_high"]
        matched[technique.technique_id] = technique

    if evasion_anti_debugging == "DETECTED":
        technique = ATTACK_TECHNIQUE_MAP["anti_debugging_detected"]
        matched[technique.technique_id] = technique

    return list(matched.values())


if __name__ == "__main__":
    # Self-test with a realistic combined finding set
    techniques = map_findings_to_attack(
        suspicious_apis_found=["VirtualAlloc", "CreateRemoteThread", "RegSetValueEx"],
        behaviors_detected=["network_beaconing", "file_dropping"],
        evasion_obfuscation="HIGH",
        evasion_anti_debugging="DETECTED",
    )

    print(f"Mapped {len(techniques)} unique ATT&CK techniques:\n")
    for t in techniques:
        print(f"  [{t.technique_id}] {t.name}")
        print(f"      Tactic: {t.tactic}")
        print(f"      {t.description}\n")
