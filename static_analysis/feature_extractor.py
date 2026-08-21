"""
feature_extractor.py

PHASE 1 — Static Analysis
--------------------------
This script takes a Windows executable (.exe / .dll) and extracts a set of
numeric and categorical FEATURES that describe the file WITHOUT running it.

Why this matters for your project:
Your system needs to feed a machine-learning model (Random Forest) with
numbers that describe a file. A model can't "look" at a file the way a
human can — it needs measurements. This script is where those measurements
come from.

We are using the `pefile` library, which understands the PE (Portable
Executable) format — the internal structure of every Windows .exe/.dll file.

IMPORTANT SAFETY NOTE FOR YOU (Vee):
This script only READS the file's structure. It never executes anything.
That means it is 100% safe to run against ANY file, including real malware
samples later on — because we are just parsing bytes, not running code.
"""

import pefile
import math
import hashlib
import os
from collections import Counter


def calculate_entropy(data: bytes) -> float:
    """
    Entropy measures how 'random' a chunk of data looks, on a scale of
    0 (completely uniform, e.g. all zeros) to 8 (completely random).

    WHY THIS MATTERS FOR TROJAN DETECTION:
    Legitimate compiled code tends to have entropy in a predictable range
    (~4.5-6.5). Malware authors often ENCRYPT or PACK their malicious code
    to hide it from antivirus signature scanners. Encrypted/packed data
    looks almost totally random, so its entropy is very high (close to 8).

    So: a section of a file with entropy above ~7.0 is a red flag that
    something is encrypted or compressed inside it — a classic evasion
    technique your project's "Evasion Detection" module should catch.
    """
    if len(data) == 0:
        return 0.0

    occurrences = Counter(data)
    entropy = 0.0
    length = len(data)

    for count in occurrences.values():
        p_x = count / length
        entropy -= p_x * math.log2(p_x)

    return entropy


def get_file_hash(filepath: str) -> dict:
    """
    Calculates SHA-256 (and MD5 for legacy compatibility) hashes of the file.

    WHY THIS MATTERS:
    Your Dashboard requirement mentions 'search for the file scanned Hash'.
    The hash is a unique fingerprint of the file. Two identical files ALWAYS
    produce the same hash. This lets your system:
      1. Instantly recognize a file it has seen before (fast signature check)
      2. Look up the hash against known-malware databases
      3. Let a user search their scan history by hash later
    """
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()

    with open(filepath, "rb") as f:
        while chunk := f.read(8192):
            sha256.update(chunk)
            md5.update(chunk)

    return {
        "sha256": sha256.hexdigest(),
        "md5": md5.hexdigest(),
    }


# A small, well-known list of Windows API functions that are commonly
# abused by malware. This is NOT a complete list (you will expand this as
# you learn more in Chapter 2's literature), but it's a solid starting
# point that teaches the concept: certain legitimate Windows functions are
# disproportionately used by malicious software because of what they let
# a program do (inject code, hide itself, log keystrokes, etc).
SUSPICIOUS_APIS = {
    "VirtualAlloc": "Allocates memory manually - often used to unpack or inject code at runtime",
    "VirtualAllocEx": "Allocates memory in ANOTHER process - classic code injection technique",
    "WriteProcessMemory": "Writes into another process's memory - used for code injection",
    "CreateRemoteThread": "Starts a thread inside another process - used to execute injected code",
    "SetWindowsHookEx": "Installs a system-wide hook - can be used for keylogging",
    "GetAsyncKeyState": "Checks real-time keyboard state - common in keyloggers",
    "RegSetValueEx": "Writes to the Windows Registry - often used for persistence",
    "URLDownloadToFile": "Downloads a file from the internet - can fetch additional payloads",
    "WinExec": "Executes a program - can launch dropped malicious files",
    "ShellExecute": "Executes a program or opens a file - similar risk to WinExec",
    "IsDebuggerPresent": "Checks if the file is being analyzed in a debugger - anti-analysis technique",
    "CreateToolhelp32Snapshot": "Lists running processes - can be used to find security tools to evade",
}


def extract_features(filepath: str) -> dict:
    """
    Main function: given a path to a .exe file, return a dictionary of
    features ready to be fed into the ML model in Phase 2.

    Returns None if the file isn't a valid PE file (e.g. wrong file type).
    """
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"No such file: {filepath}")

    try:
        pe = pefile.PE(filepath)
    except pefile.PEFormatError:
        print(f"[!] {filepath} is not a valid PE (.exe/.dll) file.")
        return None

    features = {}

    # --- Basic file info ---
    features["file_size"] = os.path.getsize(filepath)
    features.update(get_file_hash(filepath))

    # --- Header info ---
    # Number of sections: legitimate compilers produce a fairly predictable
    # number of sections (.text, .data, .rdata, etc). Malware that has been
    # packed or manually crafted sometimes has unusually few or many.
    features["number_of_sections"] = pe.FILE_HEADER.NumberOfSections

    # Timestamp the file claims to be compiled at. Malware authors
    # sometimes forge this, or leave it at 0 - both are worth recording.
    features["timestamp"] = pe.FILE_HEADER.TimeDateStamp

    # --- Section-level entropy ---
    # We compute entropy PER SECTION and track the maximum.
    # A single highly-encrypted section is a stronger signal than an
    # average across the whole file (which can dilute the signal).
    section_entropies = []
    for section in pe.sections:
        data = section.get_data()
        ent = calculate_entropy(data)
        section_entropies.append(ent)

    features["max_section_entropy"] = max(section_entropies) if section_entropies else 0.0
    features["avg_section_entropy"] = (
        sum(section_entropies) / len(section_entropies) if section_entropies else 0.0
    )

    # --- Imports ---
    # We look at every function this file imports from Windows DLLs, and
    # count how many match our suspicious API list above.
    imported_functions = []
    suspicious_found = []

    try:
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    func_name = imp.name.decode(errors="ignore")
                    imported_functions.append(func_name)
                    if func_name in SUSPICIOUS_APIS:
                        suspicious_found.append(func_name)
    except AttributeError:
        # Some files (rare) have no import table at all
        pass

    features["total_imported_functions"] = len(imported_functions)
    features["suspicious_api_count"] = len(suspicious_found)
    features["suspicious_apis_found"] = suspicious_found  # keep names for the report later

    # --- Digital signature check ---
    # Legitimate commercial software is usually digitally signed by its
    # publisher. Absence of a signature isn't proof of malice (lots of
    # legitimate small/free software is unsigned), but it's one more piece
    # of evidence for the Intelligence Engine to weigh, not decide alone.
    features["has_digital_signature"] = hasattr(pe, "DIRECTORY_ENTRY_SECURITY")

    # --- Executable characteristics ---
    features["is_dll"] = pe.is_dll()
    features["is_exe"] = pe.is_exe()

    pe.close()

    return features


def print_report(features: dict, filepath: str):
    """Simple human-readable printout for testing purposes."""
    print(f"\n{'='*60}")
    print(f"STATIC ANALYSIS REPORT: {filepath}")
    print(f"{'='*60}")
    print(f"  File size:              {features['file_size']:,} bytes")
    print(f"  SHA-256:                {features['sha256']}")
    print(f"  Sections:               {features['number_of_sections']}")
    print(f"  Max section entropy:    {features['max_section_entropy']:.2f} / 8.0")
    print(f"  Avg section entropy:    {features['avg_section_entropy']:.2f} / 8.0")
    print(f"  Imported functions:     {features['total_imported_functions']}")
    print(f"  Suspicious APIs found:  {features['suspicious_api_count']}")
    if features["suspicious_apis_found"]:
        for api in features["suspicious_apis_found"]:
            print(f"      - {api}: {SUSPICIOUS_APIS[api]}")
    print(f"  Digitally signed:       {features['has_digital_signature']}")
    print(f"{'='*60}\n")


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print("Usage: python feature_extractor.py <path_to_exe_file>")
        sys.exit(1)

    target = sys.argv[1]
    result = extract_features(target)

    if result:
        print_report(result, target)
