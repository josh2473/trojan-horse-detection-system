"""
app/core/risk_engine.py

PHASE 3 — Risk Engine
------------------------
This is the "Intelligence Engine" from the requirements doc, section 3.3:
"The Risk Engine shall evaluate analysis results and assign a risk level.
Risk calculation should consider the severity and combination of detected
indicators rather than relying on a single file characteristic."

WHY THIS MATTERS (the core idea of your whole project):
Imagine you only used Random Forest. If Random Forest is wrong (all models
are wrong sometimes), you have no second opinion. Your project's whole
value proposition - being "intelligent" rather than a basic scanner - comes
from COMBINING multiple independent signals so no single point of failure
can produce a bad verdict on its own.

This engine combines FOUR evidence sources:
  1. Random Forest probability (Phase 2)         - "does this match known malware patterns?"
  2. Isolation Forest anomaly score (Phase 2)     - "does this look statistically unusual?"
  3. Static rule-based signals (Phase 1)          - "are there specific known-bad indicators?"
  4. Evasion detection signals (this file)        - "is this file trying to hide itself?"

Each contributes points to a 0-100 risk score. The final classification
(critical/high/medium/low) follows directly from that score, matching the
categories your requirements doc specifies in section 1.4.
"""

from dataclasses import dataclass, field
from typing import Optional
import json


# ---------------------------------------------------------------------
# SCORING WEIGHTS
# These numbers are a REASONABLE STARTING POINT, not scientifically
# derived constants. Part of your project's contribution can genuinely be
# tuning these weights against real validation data and explaining your
# reasoning in Chapter 4 - examiners like seeing that a design decision
# was tested, not just assumed.
# ---------------------------------------------------------------------

WEIGHT_ML_CLASSIFIER = 30      # Random Forest's opinion (out of 100 points)
WEIGHT_ANOMALY_DETECTOR = 15   # Isolation Forest's opinion
WEIGHT_STATIC_INDICATORS = 20  # rule-based static analysis red flags
WEIGHT_EVASION_SIGNALS = 10    # obfuscation / polymorphism / anti-debugging
WEIGHT_BEHAVIORAL = 25         # sandbox-observed behavior (Phase 4) - ground truth,
                                 # so it carries real weight, but doesn't dominate:
                                 # a file with NO behavioral report yet (Phase 1-3 only)
                                 # should still get a fair verdict from the other four.
WEIGHT_AI_AGENT = 15           # Gemini's independent reasoning, via the separate
                                 # AI-Malware-Detector service (app/core/ai_agent_client.py).
                                 # Same philosophy as WEIGHT_BEHAVIORAL: if the AI service
                                 # is unreachable, this contributes ZERO points rather than
                                 # penalizing the file for a missing opinion. NOTE: total
                                 # possible points across all six sources is now 115, capped
                                 # at 100 by calculate_risk() below - this is intentional,
                                 # not a bug: a file flagged by nearly everything should
                                 # saturate the score, while a file flagged only by one or
                                 # two sources still gets weighed fairly against the rest.

# Risk level thresholds - match section 1.4's four categories exactly
THRESHOLD_CRITICAL = 80
THRESHOLD_HIGH = 60
THRESHOLD_MEDIUM = 35
# below THRESHOLD_MEDIUM = "low"


@dataclass
class RiskAssessment:
    """The final, combined verdict - this is what gets saved to the
    Scan table and shown on the Risk Analysis Page (section 1.4)."""
    risk_score: float
    risk_level: str
    reasons: list = field(default_factory=list)

    def to_json(self) -> str:
        return json.dumps({
            "risk_score": round(self.risk_score, 1),
            "risk_level": self.risk_level,
            "reasons": self.reasons,
        })


def score_from_ml_classifier(rf_probability: float) -> tuple:
    """
    Converts Random Forest's malicious-probability (0.0 to 1.0) into
    points out of WEIGHT_ML_CLASSIFIER, plus a human-readable reason.
    """
    points = rf_probability * WEIGHT_ML_CLASSIFIER
    reason = None
    if rf_probability > 0.8:
        reason = f"ML classifier strongly indicates malicious pattern ({rf_probability:.0%} confidence)"
    elif rf_probability > 0.5:
        reason = f"ML classifier leans malicious ({rf_probability:.0%} confidence)"
    return points, reason


def score_from_anomaly_detector(is_anomaly: bool, anomaly_score: float) -> tuple:
    """
    Isolation Forest outputs a score where MORE NEGATIVE = more anomalous.
    We normalize it into points. This is the safety net that can catch a
    file even if Random Forest doesn't recognize its exact pattern.
    """
    points = 0
    reason = None
    if is_anomaly:
        # anomaly_score is typically negative for anomalies; the more
        # negative, the stronger the anomaly signal
        severity = min(abs(anomaly_score) * 2, 1.0)  # clamp to max 1.0
        points = severity * WEIGHT_ANOMALY_DETECTOR
        reason = "File behaves statistically differently from known-normal files (anomaly detected)"
    return points, reason


def score_from_static_indicators(suspicious_api_count: int, max_section_entropy: float,
                                   has_digital_signature: bool) -> tuple:
    """
    Rule-based scoring from our Phase 1 static features. These are
    simple, explainable "if this, add points" rules - useful because they
    give you concrete, defensible reasoning independent of the ML models.
    """
    points = 0
    reasons = []

    if suspicious_api_count >= 5:
        points += WEIGHT_STATIC_INDICATORS * 0.5
        reasons.append(f"{suspicious_api_count} suspicious Windows API calls detected")
    elif suspicious_api_count >= 2:
        points += WEIGHT_STATIC_INDICATORS * 0.25
        reasons.append(f"{suspicious_api_count} suspicious Windows API calls detected")

    if max_section_entropy >= 7.2:
        points += WEIGHT_STATIC_INDICATORS * 0.4
        reasons.append(f"High section entropy ({max_section_entropy:.1f}/8.0) suggests packing or encryption")

    if not has_digital_signature:
        points += WEIGHT_STATIC_INDICATORS * 0.1
        reasons.append("File is not digitally signed")

    points = min(points, WEIGHT_STATIC_INDICATORS)  # cap at the max weight for this category
    return points, reasons


def score_from_evasion_signals(obfuscation: str, polymorphism: str, anti_debugging: str) -> tuple:
    """
    Section 1.9 / 3.5: Evasion Detection. Converts the three evasion
    findings into points. These matter a lot because a file actively
    trying to hide itself is a strong intent signal, regardless of what
    it looks like otherwise.
    """
    points = 0
    reasons = []

    if obfuscation == "HIGH":
        points += WEIGHT_EVASION_SIGNALS * 0.4
        reasons.append("High obfuscation detected")
    elif obfuscation == "MEDIUM":
        points += WEIGHT_EVASION_SIGNALS * 0.2

    if polymorphism == "POSSIBLE":
        points += WEIGHT_EVASION_SIGNALS * 0.3
        reasons.append("Possible polymorphic behaviour (code that changes its own structure)")

    if anti_debugging == "DETECTED":
        points += WEIGHT_EVASION_SIGNALS * 0.3
        reasons.append("Anti-debugging technique detected (file may be trying to evade analysis)")

    points = min(points, WEIGHT_EVASION_SIGNALS)
    return points, reasons


def score_from_behavioral_analysis(behavior_score: Optional[float], behavior_reasons: Optional[list]) -> tuple:
    """
    PHASE 4: Converts sandbox-observed behavior into risk points.

    behavior_score is a 0-100 value produced by
    app/core/behavioral_analysis.py's integrate_behavioral_risk() logic.
    behavior_reasons is the list of human-readable findings from the same
    place.

    If no behavioral report exists yet (behavior_score is None - e.g. the
    file hasn't been through the sandbox), this contributes ZERO points
    and no reasons - the verdict simply relies on the other four evidence
    sources. This is important: a MISSING behavioral report should never
    be treated as evidence of anything, good or bad.
    """
    if behavior_score is None:
        return 0, []

    points = (behavior_score / 100) * WEIGHT_BEHAVIORAL
    reasons = behavior_reasons or []
    return points, reasons


def score_from_ai_agent(ai_risk_level: Optional[str], ai_confidence: Optional[int],
                          ai_explanation: Optional[str]) -> tuple:
    """
    Converts the separate AI-Malware-Detector service's Gemini-based
    verdict into risk points. Follows the exact same philosophy as
    score_from_behavioral_analysis(): if no AI opinion is available
    (ai_risk_level is None - the service was unreachable, not configured,
    or timed out), this contributes ZERO points and no reasons. A missing
    AI opinion is never treated as evidence of anything, good or bad.
    """
    if ai_risk_level is None or ai_risk_level == "unknown":
        return 0, []

    risk_multiplier = {"low": 0.15, "medium": 0.55, "high": 1.0}.get(ai_risk_level, 0.0)
    confidence_factor = (ai_confidence or 0) / 100

    points = WEIGHT_AI_AGENT * risk_multiplier * max(confidence_factor, 0.5)
    # confidence_factor is floored at 0.5 so a "high risk, low confidence"
    # verdict still carries some weight - Gemini flagging something as
    # possibly dangerous is worth acting on even at moderate confidence.

    reasons = []
    if ai_risk_level in ("medium", "high"):
        reason = f"AI analysis (Gemini) flagged this file as {ai_risk_level} risk"
        if ai_confidence:
            reason += f" ({ai_confidence}% confidence)"
        if ai_explanation:
            reason += f": {ai_explanation}"
        reasons.append(reason)

    return points, reasons


def classify_risk_level(score: float) -> str:
    """Maps a 0-100 score to the four categories from section 1.4."""
    if score >= THRESHOLD_CRITICAL:
        return "critical"
    elif score >= THRESHOLD_HIGH:
        return "high"
    elif score >= THRESHOLD_MEDIUM:
        return "medium"
    else:
        return "low"


def calculate_risk(
    rf_probability: float,
    is_anomaly: bool,
    anomaly_score: float,
    suspicious_api_count: int,
    max_section_entropy: float,
    has_digital_signature: bool,
    evasion_obfuscation: str = "NONE",
    evasion_polymorphism: str = "NONE",
    evasion_anti_debugging: str = "NOT DETECTED",
    behavior_score: Optional[float] = None,
    behavior_reasons: Optional[list] = None,
    ai_risk_level: Optional[str] = None,
    ai_confidence: Optional[int] = None,
    ai_explanation: Optional[str] = None,
) -> RiskAssessment:
    """
    MAIN ENTRY POINT. Call this with all evidence sources - it returns
    the combined, final verdict.

    This function IS the answer to "risk calculation should consider the
    severity and combination of detected indicators rather than relying
    on a single file characteristic" from your requirements doc.

    behavior_score / behavior_reasons (Phase 4, both optional): pass
    these once you have a real sandbox report parsed via
    behavioral_analysis.py. Leave them as None for files that haven't
    been through the sandbox yet - the engine will simply weigh the
    other four evidence sources instead of penalizing the file for
    missing data it doesn't have.

    ai_risk_level / ai_confidence / ai_explanation (all optional): pass
    these once you have a verdict from app/core/ai_agent_client.py's
    get_ai_agent_opinion(). Leave them as None if that service was
    unreachable - same "missing evidence, not negative evidence"
    philosophy as behavioral analysis above.
    """
    total_score = 0.0
    all_reasons = []

    ml_points, ml_reason = score_from_ml_classifier(rf_probability)
    total_score += ml_points
    if ml_reason:
        all_reasons.append(ml_reason)

    anomaly_points, anomaly_reason = score_from_anomaly_detector(is_anomaly, anomaly_score)
    total_score += anomaly_points
    if anomaly_reason:
        all_reasons.append(anomaly_reason)

    static_points, static_reasons = score_from_static_indicators(
        suspicious_api_count, max_section_entropy, has_digital_signature
    )
    total_score += static_points
    all_reasons.extend(static_reasons)

    evasion_points, evasion_reasons = score_from_evasion_signals(
        evasion_obfuscation, evasion_polymorphism, evasion_anti_debugging
    )
    total_score += evasion_points
    all_reasons.extend(evasion_reasons)

    behavioral_points, behavioral_reasons_out = score_from_behavioral_analysis(
        behavior_score, behavior_reasons
    )
    total_score += behavioral_points
    all_reasons.extend(behavioral_reasons_out)

    ai_points, ai_reasons_out = score_from_ai_agent(ai_risk_level, ai_confidence, ai_explanation)
    total_score += ai_points
    all_reasons.extend(ai_reasons_out)

    total_score = min(total_score, 100.0)  # cap at 100
    risk_level = classify_risk_level(total_score)

    if not all_reasons:
        all_reasons.append("No significant risk indicators detected")

    return RiskAssessment(risk_score=total_score, risk_level=risk_level, reasons=all_reasons)


if __name__ == "__main__":
    # Quick self-test with a couple of realistic scenarios

    print("SCENARIO 1: Clean benign file")
    result = calculate_risk(
        rf_probability=0.05,
        is_anomaly=False,
        anomaly_score=0.1,
        suspicious_api_count=0,
        max_section_entropy=4.2,
        has_digital_signature=True,
    )
    print(f"  Score: {result.risk_score:.1f} | Level: {result.risk_level}")
    print(f"  Reasons: {result.reasons}\n")

    print("SCENARIO 2: Suspicious file with evasion characteristics")
    result = calculate_risk(
        rf_probability=0.72,
        is_anomaly=True,
        anomaly_score=-0.35,
        suspicious_api_count=4,
        max_section_entropy=7.5,
        has_digital_signature=False,
        evasion_obfuscation="HIGH",
        evasion_polymorphism="POSSIBLE",
        evasion_anti_debugging="DETECTED",
    )
    print(f"  Score: {result.risk_score:.1f} | Level: {result.risk_level}")
    print(f"  Reasons: {result.reasons}\n")

    print("SCENARIO 3: Same file as Scenario 2, but now WITH a sandbox report")
    print("  confirming process injection + persistence + C2 beaconing")
    result = calculate_risk(
        rf_probability=0.72,
        is_anomaly=True,
        anomaly_score=-0.35,
        suspicious_api_count=4,
        max_section_entropy=7.5,
        has_digital_signature=False,
        evasion_obfuscation="HIGH",
        evasion_polymorphism="POSSIBLE",
        evasion_anti_debugging="DETECTED",
        behavior_score=72.0,
        behavior_reasons=[
            "Behavioral analysis: Injected code into another running process",
            "Behavioral analysis: Modified registry keys commonly used for persistence",
            "Made 7 network connections during execution",
        ],
    )
    print(f"  Score: {result.risk_score:.1f} | Level: {result.risk_level}")
    print(f"  Reasons: {result.reasons}")
