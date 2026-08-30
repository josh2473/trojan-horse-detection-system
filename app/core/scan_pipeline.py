"""
app/core/scan_pipeline.py

PHASE 3 — Scan Pipeline
--------------------------
This is the glue code that implements the exact functional flow from
your requirements doc, section 2.2:

  File Upload → File Validation → Static/Behavioural Analysis →
  Evasion Analysis → Risk Calculation → AI Interpretation →
  MITRE ATT&CK Mapping → Recommendations → Results Display →
  Report Generation → History/Logging

This file handles everything from "Static Analysis" through "Risk
Calculation". Report generation and the AI Agent's natural-language
interpretation come in Phase 5. Behavioral analysis (Cuckoo Sandbox)
plugs in during Phase 4 - notice there's already a placeholder for it
below, so adding it later won't require restructuring this file.
"""

import sys
import os
import joblib
import numpy as np
import pandas as pd

# Allow importing from our static_analysis and ml_models folders
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from static_analysis.feature_extractor import extract_features
from app.core.risk_engine import calculate_risk
from app.core.behavioral_analysis import parse_behavioral_report, integrate_behavioral_risk
from app.core.ai_agent_client import get_ai_agent_opinion

MODEL_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "ml_models", "saved_models")


class ScanPipeline:
    """
    Loads the trained ML models ONCE when the server starts (not on every
    scan - that would be slow), then reuses them for every file submitted.
    """

    def __init__(self):
        rf_path = os.path.join(MODEL_DIR, "random_forest.joblib")
        iso_path = os.path.join(MODEL_DIR, "isolation_forest.joblib")
        columns_path = os.path.join(MODEL_DIR, "feature_columns.joblib")

        if not os.path.exists(rf_path):
            raise FileNotFoundError(
                "Trained models not found. Run ml_models/train_models.py first "
                "(Phase 2) before starting the scan pipeline."
            )

        self.rf_model = joblib.load(rf_path)
        self.iso_model = joblib.load(iso_path)
        self.feature_columns = joblib.load(columns_path)
        print(f"[+] Scan pipeline ready. Models loaded from {MODEL_DIR}")

    def _build_feature_vector(self, features: dict) -> pd.DataFrame:
        """
        Takes our feature_extractor.py's output (a dict) and arranges it
        into the exact column order the ML models expect, as a DataFrame
        with matching column names (this avoids sklearn's "missing
        feature names" warning and is the same format used in training,
        which is good practice - always match your training and
        inference data shapes exactly).
        """
        row = {}
        for col in self.feature_columns:
            if col == "has_digital_signature":
                row[col] = int(features[col])
            else:
                row[col] = features[col]
        return pd.DataFrame([row], columns=self.feature_columns)

    def run_evasion_detection(self, features: dict) -> dict:
        """
        PLACEHOLDER for section 1.9 / 3.5's Evasion Detection module.

        Right now this uses simple rule-of-thumb logic based on our
        static features. As your project matures, you could expand this
        with more sophisticated checks (e.g. specific packer signatures,
        known anti-debug instruction patterns via disassembly). For now,
        this gives you a genuinely functional first version.
        """
        obfuscation = "NONE"
        if features["max_section_entropy"] >= 7.5:
            obfuscation = "HIGH"
        elif features["max_section_entropy"] >= 6.8:
            obfuscation = "MEDIUM"

        # Polymorphism is hard to detect from a single static snapshot -
        # true polymorphism detection normally needs multiple samples of
        # the "same" malware family to compare. For now we flag it as a
        # possibility when entropy is high AND section count is unusually
        # low (a rough proxy pattern), and note this limitation honestly
        # in your documentation.
        polymorphism = "NONE"
        if features["max_section_entropy"] >= 7.0 and features["number_of_sections"] <= 3:
            polymorphism = "POSSIBLE"

        anti_debugging = "NOT DETECTED"
        if "IsDebuggerPresent" in features.get("suspicious_apis_found", []):
            anti_debugging = "DETECTED"

        return {
            "obfuscation": obfuscation,
            "polymorphism": polymorphism,
            "anti_debugging": anti_debugging,
        }

    def scan_file(self, filepath: str, behavioral_report_path: str = None) -> dict:
        """
        MAIN ENTRY POINT. Runs a submitted file through the full pipeline
        and returns a complete result dictionary, ready to be saved to
        the database and displayed on the Scan Page / Risk Analysis Page.

        behavioral_report_path (Phase 4, optional): path to a JSON report
        already produced by your sandbox (CAPEv2/Cuckoo) for this exact
        file. If provided, behavioral evidence is folded into the risk
        verdict as a 5th evidence source. If omitted (the normal case for
        most scans, since sandboxing takes real time), the verdict is
        still complete and fair - it's just based on the other four
        evidence sources.
        """
        # --- Static analysis (Phase 1) ---
        features = extract_features(filepath)
        if features is None:
            return {"error": "File is not a valid PE (.exe/.dll) file and cannot be analyzed."}

        # --- ML predictions (Phase 2) ---
        X = self._build_feature_vector(features)

        rf_probability = self.rf_model.predict_proba(X)[0][1]  # probability of class "1" = malicious
        iso_prediction = self.iso_model.predict(X)[0]  # -1 = anomaly, 1 = normal
        iso_score = self.iso_model.decision_function(X)[0]  # raw anomaly score
        is_anomaly = iso_prediction == -1

        # --- Evasion detection ---
        evasion = self.run_evasion_detection(features)

        # --- Behavioral analysis (Phase 4, optional) ---
        behavior_score = None
        behavior_reasons = None
        behavioral_findings_dict = None
        if behavioral_report_path:
            findings = parse_behavioral_report(behavioral_report_path)
            _, behavior_reasons = integrate_behavioral_risk(findings)
            behavior_score = findings.behavior_score
            behavioral_findings_dict = {
                "executed_successfully": findings.executed_successfully,
                "behaviors_detected": findings.behaviors_detected,
                "network_connections": findings.network_connections,
                "files_created": findings.files_created,
                "registry_changes": findings.registry_changes,
                "processes_spawned": findings.processes_spawned,
                "behavior_score": findings.behavior_score,
            }

        # --- AI Agent opinion (separate Gemini-powered service) ---
        # Optional sixth evidence source, same philosophy as behavioral
        # analysis: if the service is unreachable, ai_opinion is None and
        # the risk engine simply weighs the other five sources.
        ai_opinion = get_ai_agent_opinion(filepath, os.path.basename(filepath))

        # --- Risk Engine: combine everything into one verdict ---
        assessment = calculate_risk(
            rf_probability=rf_probability,
            is_anomaly=is_anomaly,
            anomaly_score=iso_score,
            suspicious_api_count=features["suspicious_api_count"],
            max_section_entropy=features["max_section_entropy"],
            has_digital_signature=features["has_digital_signature"],
            evasion_obfuscation=evasion["obfuscation"],
            evasion_polymorphism=evasion["polymorphism"],
            evasion_anti_debugging=evasion["anti_debugging"],
            behavior_score=behavior_score,
            behavior_reasons=behavior_reasons,
            ai_risk_level=ai_opinion["risk_level"] if ai_opinion else None,
            ai_confidence=ai_opinion["confidence"] if ai_opinion else None,
            ai_explanation=ai_opinion["explanation"] if ai_opinion else None,
        )

        return {
            "filename": os.path.basename(filepath),
            "sha256_hash": features["sha256"],
            "md5_hash": features["md5"],
            "file_size": features["file_size"],
            "number_of_sections": features["number_of_sections"],
            "max_section_entropy": features["max_section_entropy"],
            "avg_section_entropy": features["avg_section_entropy"],
            "total_imported_functions": features["total_imported_functions"],
            "suspicious_api_count": features["suspicious_api_count"],
            "suspicious_apis_found": features["suspicious_apis_found"],
            "has_digital_signature": features["has_digital_signature"],
            "rf_malicious_probability": float(rf_probability),
            "isolation_forest_anomaly_score": float(iso_score),
            "evasion_obfuscation": evasion["obfuscation"],
            "evasion_polymorphism": evasion["polymorphism"],
            "evasion_anti_debugging": evasion["anti_debugging"],
            "risk_score": assessment.risk_score,
            "risk_level": assessment.risk_level,
            "risk_reasons": assessment.reasons,
            "behavior_score": behavior_score,
            "behavioral_report": behavioral_findings_dict,
            "ai_risk_level": ai_opinion["risk_level"] if ai_opinion else None,
            "ai_confidence": ai_opinion["confidence"] if ai_opinion else None,
            "ai_explanation": ai_opinion["explanation"] if ai_opinion else None,
        }


if __name__ == "__main__":
    import sys as _sys

    if len(_sys.argv) != 2:
        print("Usage: python scan_pipeline.py <path_to_file>")
        _sys.exit(1)

    pipeline = ScanPipeline()
    result = pipeline.scan_file(_sys.argv[1])

    print("\n" + "=" * 60)
    print("FULL SCAN RESULT")
    print("=" * 60)
    for key, value in result.items():
        print(f"  {key}: {value}")
