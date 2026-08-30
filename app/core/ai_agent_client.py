"""
app/core/ai_agent_client.py

Integration point for Josh's separate AI-Malware-Detector service
(Flask app, static analysis + Gemini reasoning, deployed independently).

WHY A SEPARATE SERVICE RATHER THAN MERGING CODEBASES:
This system and the AI-Malware-Detector are two independently deployed
apps (this one on FastAPI, the other on Flask). Keeping them separate
means either can be demoed on its own, and this system treats the AI
detector's verdict exactly like Phase 4's behavioral analysis: an
OPTIONAL sixth evidence source. If the AI detector service is asleep
(Render free tier), slow, or unreachable, this system's own five
evidence sources still produce a complete, fair verdict on their own -
a missing AI opinion is never treated as evidence of anything.
"""

import os
import logging
import requests

logger = logging.getLogger(__name__)

AI_DETECTOR_URL = os.environ.get("AI_DETECTOR_URL")  # e.g. https://ai-malware-detector-9uut.onrender.com/scan
AI_DETECTOR_API_KEY = os.environ.get("AI_DETECTOR_API_KEY")
AI_DETECTOR_TIMEOUT_SECONDS = 45  # generous, to allow for Render free-tier cold starts


def get_ai_agent_opinion(filepath: str, filename: str) -> dict | None:
    """
    Sends the file to the AI-Malware-Detector's /scan endpoint and
    returns its verdict, or None if the service is unavailable for any
    reason (not configured, asleep, network error, bad response).

    Returns (on success):
        {
            "risk_level": "low" | "medium" | "high" | "unknown",
            "confidence": int (0-100),
            "explanation": str,   # Gemini's plain-English reasoning
            "rule_score": int,    # the detector's own 0-100 rule-based score
        }
    """
    if not AI_DETECTOR_URL:
        logger.info("AI_DETECTOR_URL not configured — skipping AI agent opinion.")
        return None

    try:
        with open(filepath, "rb") as f:
            response = requests.post(
                AI_DETECTOR_URL,
                files={"file": (filename, f)},
                headers={"X-Internal-Api-Key": AI_DETECTOR_API_KEY} if AI_DETECTOR_API_KEY else {},
                timeout=AI_DETECTOR_TIMEOUT_SECONDS,
            )

        if response.status_code != 200:
            logger.warning(f"AI detector returned {response.status_code}: {response.text[:200]}")
            return None

        data = response.json()
        ai_verdict = data.get("ai_verdict", {})
        rule_score = data.get("rule_score", {})

        return {
            "risk_level": ai_verdict.get("risk_level", "unknown"),
            "confidence": ai_verdict.get("confidence", 0),
            "explanation": ai_verdict.get("explanation", ""),
            "rule_score": rule_score.get("score", 0),
        }

    except (requests.RequestException, ValueError) as e:
        # Covers connection errors, timeouts (e.g. a cold Render instance
        # taking too long to wake), and malformed JSON responses.
        logger.warning(f"AI detector call failed, continuing without it: {e}")
        return None
