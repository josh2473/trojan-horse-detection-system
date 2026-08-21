"""
app/core/report_generator.py

PHASE 5 — Reporting Module
------------------------------
Section 1.5: "The system shall generate analysis reports in PDF, XML and
HTML formats. Reports shall contain the scan summary, detected
indicators, risk assessment, relevant behavioural findings, evasion
analysis, MITRE ATT&CK mapping where available, and recommended safety
precautions."

This module takes a completed scan result dictionary (the same shape our
scan_pipeline.py already produces) and renders it into all three required
formats. All three formats contain the SAME information - just packaged
differently for different consumers:
  - PDF:  human-readable, printable, good for sharing with non-technical
          stakeholders or archiving
  - HTML: viewable in a browser, good for the web dashboard
  - XML:  machine-readable, good for feeding into OTHER security tools
          or SIEM systems that expect structured data
"""

import xml.etree.ElementTree as ET
from xml.dom import minidom
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
)

from app.core.mitre_mapping import map_findings_to_attack


# ---------------------------------------------------------------------
# SAFETY RECOMMENDATIONS
# Section 1.8 / 3.4 (AI Agent): "Security recommendations and safety
# precautions based on detected findings." These are template-based
# recommendations chosen according to the risk level and specific
# findings - simple, but genuinely useful and easy to explain in your
# defense as "rule-based expert guidance" layered on top of the ML output.
# ---------------------------------------------------------------------

def generate_recommendations(risk_level: str, risk_reasons: list) -> list:
    recommendations = []

    if risk_level in ("critical", "high"):
        recommendations.append("Do NOT execute this file. Isolate it immediately.")
        recommendations.append("Submit the file hash to threat intelligence platforms for further verification.")
        recommendations.append("If this file was received via email or download, alert your IT/security team.")
    elif risk_level == "medium":
        recommendations.append("Exercise caution. Avoid executing this file until further verification.")
        recommendations.append("Consider submitting for deeper behavioral analysis if not already performed.")
    else:
        recommendations.append("No significant threats detected. Standard precautions still apply.")

    reasons_text = " ".join(risk_reasons).lower()

    if "registry" in reasons_text or "persistence" in reasons_text:
        recommendations.append("Check the listed registry locations manually and remove unauthorized entries if confirmed malicious.")
    if "network" in reasons_text or "beacon" in reasons_text:
        recommendations.append("Review firewall/network logs for connections to the addresses observed during analysis.")
    if "inject" in reasons_text:
        recommendations.append("Inspect running processes for signs of injected code; consider a full system scan.")
    if "not digitally signed" in reasons_text:
        recommendations.append("Verify the file's source and publisher through an alternate trusted channel before use.")

    return recommendations


# ---------------------------------------------------------------------
# PDF REPORT
# ---------------------------------------------------------------------

RISK_COLORS = {
    "critical": colors.HexColor("#8B0000"),
    "high": colors.HexColor("#D2691E"),
    "medium": colors.HexColor("#DAA520"),
    "low": colors.HexColor("#2E8B57"),
}


def generate_pdf_report(scan_result: dict, output_path: str):
    """Generates a human-readable PDF report matching section 1.5's
    required content: scan summary, indicators, risk assessment,
    behavioral findings, evasion analysis, MITRE mapping, recommendations."""

    doc = SimpleDocTemplate(output_path, pagesize=letter,
                             topMargin=0.7*inch, bottomMargin=0.7*inch)
    styles = getSampleStyleSheet()

    risk_level = scan_result.get("risk_level", "low")
    risk_color = RISK_COLORS.get(risk_level, colors.grey)

    risk_style = ParagraphStyle(
        "RiskLevel", parent=styles["Heading1"], textColor=risk_color, fontSize=20
    )
    section_style = ParagraphStyle(
        "SectionHeader", parent=styles["Heading2"], spaceBefore=14, spaceAfter=6
    )

    story = []

    # --- Title ---
    story.append(Paragraph("Trojan Horse Intelligent Detection System", styles["Title"]))
    story.append(Paragraph("Analysis Report", styles["Heading2"]))
    story.append(Spacer(1, 12))

    # --- Scan Summary (section 1.3) ---
    story.append(Paragraph("Scan Summary", section_style))
    summary_data = [
        ["File Name:", scan_result.get("filename", "N/A")],
        ["SHA-256:", scan_result.get("sha256_hash", "N/A")],
        ["MD5:", scan_result.get("md5_hash", "N/A")],
        ["File Size:", f"{scan_result.get('file_size', 0):,} bytes"],
        ["Scan Date:", datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")],
    ]
    t = Table(summary_data, colWidths=[1.5*inch, 4.5*inch])
    t.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(t)
    story.append(Spacer(1, 10))

    # --- Risk Assessment (section 1.4) ---
    story.append(Paragraph("Risk Assessment", section_style))
    story.append(Paragraph(f"{risk_level.upper()}  ({scan_result.get('risk_score', 0):.1f} / 100)", risk_style))
    story.append(Spacer(1, 6))
    story.append(Paragraph("Supporting Evidence:", styles["Heading4"]))
    for reason in scan_result.get("risk_reasons", []):
        story.append(Paragraph(f"&bull; {reason}", styles["Normal"]))
    story.append(Spacer(1, 10))

    # --- Detection Details (section 1.3) ---
    story.append(Paragraph("Detection Details", section_style))
    detail_data = [
        ["Sections", str(scan_result.get("number_of_sections", "N/A"))],
        ["Max Section Entropy", f"{scan_result.get('max_section_entropy', 0):.2f} / 8.0"],
        ["Imported Functions", str(scan_result.get("total_imported_functions", "N/A"))],
        ["Suspicious API Calls", str(scan_result.get("suspicious_api_count", 0))],
        ["Digitally Signed", "Yes" if scan_result.get("has_digital_signature") else "No"],
        ["ML Malicious Probability", f"{scan_result.get('rf_malicious_probability', 0):.1%}"],
    ]
    t2 = Table(detail_data, colWidths=[2.5*inch, 3.5*inch])
    t2.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
    ]))
    story.append(t2)
    story.append(Spacer(1, 10))

    # --- Evasion Analysis (section 1.9) ---
    story.append(Paragraph("Evasion Analysis", section_style))
    evasion_data = [
        ["Obfuscation", scan_result.get("evasion_obfuscation", "NONE")],
        ["Polymorphism", scan_result.get("evasion_polymorphism", "NONE")],
        ["Anti-Debugging", scan_result.get("evasion_anti_debugging", "NOT DETECTED")],
    ]
    t3 = Table(evasion_data, colWidths=[2.5*inch, 3.5*inch])
    t3.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
    ]))
    story.append(t3)
    story.append(Spacer(1, 10))

    # --- Behavioral Findings (Phase 4, if present) ---
    if scan_result.get("behavioral_report"):
        story.append(Paragraph("Behavioral Findings", section_style))
        br = scan_result["behavioral_report"]
        behav_data = [
            ["Network Connections", str(br.get("network_connections", 0))],
            ["Files Dropped", str(br.get("files_created", 0))],
            ["Registry Changes", str(br.get("registry_changes", 0))],
            ["Behavior Score", f"{br.get('behavior_score', 0):.1f} / 100"],
        ]
        t4 = Table(behav_data, colWidths=[2.5*inch, 3.5*inch])
        t4.setStyle(TableStyle([
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ]))
        story.append(t4)
        story.append(Spacer(1, 10))

    # --- MITRE ATT&CK Mapping (section 3.6) ---
    techniques = map_findings_to_attack(
        suspicious_apis_found=scan_result.get("suspicious_apis_found", []),
        behaviors_detected=(scan_result.get("behavioral_report") or {}).get("behaviors_detected", []),
        evasion_obfuscation=scan_result.get("evasion_obfuscation", "NONE"),
        evasion_anti_debugging=scan_result.get("evasion_anti_debugging", "NOT DETECTED"),
    )
    if techniques:
        story.append(Paragraph("MITRE ATT&amp;CK Mapping", section_style))
        attack_data = [["Technique ID", "Name", "Tactic"]]
        for t_ in techniques:
            attack_data.append([t_.technique_id, t_.name, t_.tactic])
        t5 = Table(attack_data, colWidths=[1*inch, 2.7*inch, 2.3*inch])
        t5.setStyle(TableStyle([
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#333333")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ]))
        story.append(t5)
        story.append(Spacer(1, 10))

    # --- Recommendations (section 1.8) ---
    story.append(Paragraph("Recommended Safety Precautions", section_style))
    recommendations = generate_recommendations(risk_level, scan_result.get("risk_reasons", []))
    for rec in recommendations:
        story.append(Paragraph(f"&bull; {rec}", styles["Normal"]))

    doc.build(story)


# ---------------------------------------------------------------------
# HTML REPORT
# ---------------------------------------------------------------------

def generate_html_report(scan_result: dict, output_path: str):
    """Generates a browser-viewable HTML report with the same content
    as the PDF, styled for readability."""

    risk_level = scan_result.get("risk_level", "low")
    risk_colors_hex = {"critical": "#8B0000", "high": "#D2691E", "medium": "#DAA520", "low": "#2E8B57"}
    color = risk_colors_hex.get(risk_level, "#666")

    reasons_html = "".join(f"<li>{r}</li>" for r in scan_result.get("risk_reasons", []))
    recommendations = generate_recommendations(risk_level, scan_result.get("risk_reasons", []))
    recs_html = "".join(f"<li>{r}</li>" for r in recommendations)

    techniques = map_findings_to_attack(
        suspicious_apis_found=scan_result.get("suspicious_apis_found", []),
        behaviors_detected=(scan_result.get("behavioral_report") or {}).get("behaviors_detected", []),
        evasion_obfuscation=scan_result.get("evasion_obfuscation", "NONE"),
        evasion_anti_debugging=scan_result.get("evasion_anti_debugging", "NOT DETECTED"),
    )
    attack_rows = "".join(
        f"<tr><td>{t.technique_id}</td><td>{t.name}</td><td>{t.tactic}</td></tr>"
        for t in techniques
    )

    behavioral_section = ""
    if scan_result.get("behavioral_report"):
        br = scan_result["behavioral_report"]
        behavioral_section = f"""
        <h2>Behavioral Findings</h2>
        <table>
            <tr><td>Network Connections</td><td>{br.get('network_connections', 0)}</td></tr>
            <tr><td>Files Dropped</td><td>{br.get('files_created', 0)}</td></tr>
            <tr><td>Registry Changes</td><td>{br.get('registry_changes', 0)}</td></tr>
            <tr><td>Behavior Score</td><td>{br.get('behavior_score', 0):.1f} / 100</td></tr>
        </table>
        """

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Scan Report - {scan_result.get('filename', '')}</title>
<style>
    body {{ font-family: Arial, sans-serif; max-width: 800px; margin: 40px auto; color: #222; }}
    h1 {{ color: #222; }}
    h2 {{ border-bottom: 2px solid #eee; padding-bottom: 6px; margin-top: 30px; }}
    table {{ border-collapse: collapse; width: 100%; margin: 10px 0; }}
    td, th {{ padding: 8px; border: 1px solid #ddd; text-align: left; font-size: 14px; }}
    th {{ background: #333; color: white; }}
    .risk-badge {{ display: inline-block; padding: 10px 24px; border-radius: 6px; color: white;
                   font-weight: bold; font-size: 22px; background: {color}; }}
    ul {{ line-height: 1.6; }}
</style>
</head>
<body>
    <h1>Trojan Horse Intelligent Detection System</h1>
    <p><em>Analysis Report generated {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}</em></p>

    <h2>Scan Summary</h2>
    <table>
        <tr><td>File Name</td><td>{scan_result.get('filename', 'N/A')}</td></tr>
        <tr><td>SHA-256</td><td>{scan_result.get('sha256_hash', 'N/A')}</td></tr>
        <tr><td>MD5</td><td>{scan_result.get('md5_hash', 'N/A')}</td></tr>
        <tr><td>File Size</td><td>{scan_result.get('file_size', 0):,} bytes</td></tr>
    </table>

    <h2>Risk Assessment</h2>
    <p><span class="risk-badge">{risk_level.upper()} — {scan_result.get('risk_score', 0):.1f}/100</span></p>
    <ul>{reasons_html}</ul>

    <h2>Detection Details</h2>
    <table>
        <tr><td>Sections</td><td>{scan_result.get('number_of_sections', 'N/A')}</td></tr>
        <tr><td>Max Section Entropy</td><td>{scan_result.get('max_section_entropy', 0):.2f} / 8.0</td></tr>
        <tr><td>Imported Functions</td><td>{scan_result.get('total_imported_functions', 'N/A')}</td></tr>
        <tr><td>Suspicious API Calls</td><td>{scan_result.get('suspicious_api_count', 0)}</td></tr>
        <tr><td>Digitally Signed</td><td>{'Yes' if scan_result.get('has_digital_signature') else 'No'}</td></tr>
        <tr><td>ML Malicious Probability</td><td>{scan_result.get('rf_malicious_probability', 0):.1%}</td></tr>
    </table>

    <h2>Evasion Analysis</h2>
    <table>
        <tr><td>Obfuscation</td><td>{scan_result.get('evasion_obfuscation', 'NONE')}</td></tr>
        <tr><td>Polymorphism</td><td>{scan_result.get('evasion_polymorphism', 'NONE')}</td></tr>
        <tr><td>Anti-Debugging</td><td>{scan_result.get('evasion_anti_debugging', 'NOT DETECTED')}</td></tr>
    </table>

    {behavioral_section}

    {"<h2>MITRE ATT&amp;CK Mapping</h2><table><tr><th>Technique ID</th><th>Name</th><th>Tactic</th></tr>" + attack_rows + "</table>" if techniques else ""}

    <h2>Recommended Safety Precautions</h2>
    <ul>{recs_html}</ul>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)


# ---------------------------------------------------------------------
# XML REPORT
# ---------------------------------------------------------------------

def generate_xml_report(scan_result: dict, output_path: str):
    """Generates a machine-readable XML report - useful for feeding into
    other security tools or a SIEM system that expects structured data."""

    root = ET.Element("ScanReport")
    root.set("generated", datetime.utcnow().isoformat())

    file_info = ET.SubElement(root, "FileInformation")
    ET.SubElement(file_info, "Filename").text = str(scan_result.get("filename", ""))
    ET.SubElement(file_info, "SHA256").text = str(scan_result.get("sha256_hash", ""))
    ET.SubElement(file_info, "MD5").text = str(scan_result.get("md5_hash", ""))
    ET.SubElement(file_info, "FileSize").text = str(scan_result.get("file_size", 0))

    risk = ET.SubElement(root, "RiskAssessment")
    ET.SubElement(risk, "Score").text = f"{scan_result.get('risk_score', 0):.1f}"
    ET.SubElement(risk, "Level").text = str(scan_result.get("risk_level", "low"))
    reasons_el = ET.SubElement(risk, "Reasons")
    for reason in scan_result.get("risk_reasons", []):
        ET.SubElement(reasons_el, "Reason").text = reason

    detection = ET.SubElement(root, "DetectionDetails")
    ET.SubElement(detection, "NumberOfSections").text = str(scan_result.get("number_of_sections", 0))
    ET.SubElement(detection, "MaxSectionEntropy").text = f"{scan_result.get('max_section_entropy', 0):.2f}"
    ET.SubElement(detection, "TotalImportedFunctions").text = str(scan_result.get("total_imported_functions", 0))
    ET.SubElement(detection, "SuspiciousAPICount").text = str(scan_result.get("suspicious_api_count", 0))
    ET.SubElement(detection, "HasDigitalSignature").text = str(scan_result.get("has_digital_signature", False))
    ET.SubElement(detection, "MLMaliciousProbability").text = f"{scan_result.get('rf_malicious_probability', 0):.3f}"

    evasion = ET.SubElement(root, "EvasionAnalysis")
    ET.SubElement(evasion, "Obfuscation").text = str(scan_result.get("evasion_obfuscation", "NONE"))
    ET.SubElement(evasion, "Polymorphism").text = str(scan_result.get("evasion_polymorphism", "NONE"))
    ET.SubElement(evasion, "AntiDebugging").text = str(scan_result.get("evasion_anti_debugging", "NOT DETECTED"))

    if scan_result.get("behavioral_report"):
        br = scan_result["behavioral_report"]
        behavioral = ET.SubElement(root, "BehavioralFindings")
        ET.SubElement(behavioral, "NetworkConnections").text = str(br.get("network_connections", 0))
        ET.SubElement(behavioral, "FilesDropped").text = str(br.get("files_created", 0))
        ET.SubElement(behavioral, "RegistryChanges").text = str(br.get("registry_changes", 0))
        ET.SubElement(behavioral, "BehaviorScore").text = f"{br.get('behavior_score', 0):.1f}"
        behaviors_el = ET.SubElement(behavioral, "DetectedBehaviors")
        for b in br.get("behaviors_detected", []):
            ET.SubElement(behaviors_el, "Behavior").text = b

    techniques = map_findings_to_attack(
        suspicious_apis_found=scan_result.get("suspicious_apis_found", []),
        behaviors_detected=(scan_result.get("behavioral_report") or {}).get("behaviors_detected", []),
        evasion_obfuscation=scan_result.get("evasion_obfuscation", "NONE"),
        evasion_anti_debugging=scan_result.get("evasion_anti_debugging", "NOT DETECTED"),
    )
    if techniques:
        attack_el = ET.SubElement(root, "MitreAttackMapping")
        for t_ in techniques:
            tech_el = ET.SubElement(attack_el, "Technique")
            ET.SubElement(tech_el, "ID").text = t_.technique_id
            ET.SubElement(tech_el, "Name").text = t_.name
            ET.SubElement(tech_el, "Tactic").text = t_.tactic

    recommendations_el = ET.SubElement(root, "Recommendations")
    for rec in generate_recommendations(scan_result.get("risk_level", "low"), scan_result.get("risk_reasons", [])):
        ET.SubElement(recommendations_el, "Recommendation").text = rec

    # Pretty-print the XML (raw ElementTree output is unindented/unreadable)
    rough_string = ET.tostring(root, encoding="utf-8")
    pretty = minidom.parseString(rough_string).toprettyxml(indent="  ")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(pretty)


def generate_all_reports(scan_result: dict, output_dir: str, base_filename: str = "report"):
    """Convenience function: generates all three required formats at once."""
    import os
    os.makedirs(output_dir, exist_ok=True)

    pdf_path = os.path.join(output_dir, f"{base_filename}.pdf")
    html_path = os.path.join(output_dir, f"{base_filename}.html")
    xml_path = os.path.join(output_dir, f"{base_filename}.xml")

    generate_pdf_report(scan_result, pdf_path)
    generate_html_report(scan_result, html_path)
    generate_xml_report(scan_result, xml_path)

    return {"pdf": pdf_path, "html": html_path, "xml": xml_path}
