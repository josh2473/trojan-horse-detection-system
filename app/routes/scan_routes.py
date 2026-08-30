"""
app/routes/scan_routes.py

Implements sections 1.2 (Dashboard), 1.3 (Scan Page), 1.4 (Risk Analysis),
1.7 (Logs/History) of the requirements doc.
"""

import os
import shutil
import tempfile
import json
from fastapi import APIRouter, Depends, UploadFile, File, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models.database import get_db, User, Scan, RiskLevel, ScanStatus
from app.models.schemas import ScanResult, ScanHistoryItem, DashboardStats
from app.core.dependencies import get_current_user
from app.core.scan_pipeline import ScanPipeline
from app.core.report_generator import generate_pdf_report, generate_html_report, generate_xml_report

router = APIRouter(tags=["Scanning"])

# Load ML models ONCE at server startup, not per-request (loading a model
# from disk takes real time - doing it on every scan would make the API slow)
pipeline = ScanPipeline()


@router.post("/scan", response_model=ScanResult)
async def scan_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Section 1.3: "The Scan Page shall allow users to submit files for
    analysis and display organised results."

    Flow: save uploaded file temporarily -> run it through our pipeline
    (static analysis + ML + risk engine) -> save the result to the
    database -> return it to the frontend -> clean up the temp file.
    """
    # Basic validation - only accept plausible executable file extensions
    allowed_extensions = {".exe", ".dll"}
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{ext}'. Only .exe and .dll files are supported.",
        )

    # Save to a temp location so pefile/our extractor can read it from disk
    with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp:
        shutil.copyfileobj(file.file, tmp)
        tmp_path = tmp.name

    try:
        result = pipeline.scan_file(tmp_path)

        if "error" in result:
            raise HTTPException(status_code=422, detail=result["error"])

        # The pipeline extracted the temp file's name (e.g. "tmpXXXX.exe")
        # since that's the path it actually read from disk. Swap in the
        # user's real, original filename before it goes anywhere else.
        result["filename"] = file.filename

        # Save to database (section 2.1: Database and Logging Layer)
        scan_record = Scan(
            owner_id=current_user.id,
            filename=file.filename,  # keep the ORIGINAL filename, not the temp one
            sha256_hash=result["sha256_hash"],
            md5_hash=result["md5_hash"],
            file_size=result["file_size"],
            status=ScanStatus.COMPLETE,
            number_of_sections=result["number_of_sections"],
            max_section_entropy=result["max_section_entropy"],
            avg_section_entropy=result["avg_section_entropy"],
            total_imported_functions=result["total_imported_functions"],
            suspicious_api_count=result["suspicious_api_count"],
            suspicious_apis_found=",".join(result["suspicious_apis_found"]),
            has_digital_signature=result["has_digital_signature"],
            rf_malicious_probability=result["rf_malicious_probability"],
            isolation_forest_anomaly_score=result["isolation_forest_anomaly_score"],
            risk_score=result["risk_score"],
            risk_level=RiskLevel(result["risk_level"]),
            risk_reasons=json.dumps(result["risk_reasons"]),
            evasion_obfuscation=result["evasion_obfuscation"],
            evasion_polymorphism=result["evasion_polymorphism"],
            evasion_anti_debugging=result["evasion_anti_debugging"],
            behavior_score=result.get("behavior_score"),
            behavioral_report_json=json.dumps(result["behavioral_report"]) if result.get("behavioral_report") else None,
            ai_risk_level=result.get("ai_risk_level"),
            ai_confidence=result.get("ai_confidence"),
            ai_explanation=result.get("ai_explanation"),
        )
        db.add(scan_record)
        db.commit()

        return ScanResult(**result)

    finally:
        # Always clean up the temp file, even if something went wrong
        os.unlink(tmp_path)


@router.get("/history", response_model=list[ScanHistoryItem])
def get_scan_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Section 1.7: Logs and History Page - lets a user review their
    previous analyses."""
    scans = (
        db.query(Scan)
        .filter(Scan.owner_id == current_user.id)
        .order_by(Scan.scanned_at.desc())
        .all()
    )
    return scans


@router.get("/dashboard/stats", response_model=DashboardStats)
def get_dashboard_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Section 1.2: Dashboard Requirements - total scanned, average risk,
    counts by risk category.
    """
    user_scans = db.query(Scan).filter(Scan.owner_id == current_user.id)

    total = user_scans.count()
    avg_risk = user_scans.with_entities(func.avg(Scan.risk_score)).scalar() or 0.0

    def count_by_level(level: RiskLevel) -> int:
        return user_scans.filter(Scan.risk_level == level).count()

    return DashboardStats(
        total_files_scanned=total,
        average_risk_score=round(avg_risk, 1),
        critical_count=count_by_level(RiskLevel.CRITICAL),
        high_count=count_by_level(RiskLevel.HIGH),
        medium_count=count_by_level(RiskLevel.MEDIUM),
        low_count=count_by_level(RiskLevel.LOW),
    )


@router.get("/scan/search/{file_hash}", response_model=ScanHistoryItem)
def search_by_hash(
    file_hash: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Section 1.2: "Search functionality for previously scanned files
    using their file hash." """
    scan = (
        db.query(Scan)
        .filter(Scan.sha256_hash == file_hash, Scan.owner_id == current_user.id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="No scan found with that hash.")
    return scan


def _scan_record_to_result_dict(scan: Scan) -> dict:
    """Converts a database Scan record back into the dict shape our
    report_generator.py functions expect (the same shape scan_pipeline.py
    originally produced before it was saved to the database)."""
    behavioral_report = json.loads(scan.behavioral_report_json) if scan.behavioral_report_json else None

    return {
        "filename": scan.filename,
        "sha256_hash": scan.sha256_hash,
        "md5_hash": scan.md5_hash,
        "file_size": scan.file_size,
        "number_of_sections": scan.number_of_sections,
        "max_section_entropy": scan.max_section_entropy,
        "avg_section_entropy": scan.avg_section_entropy,
        "total_imported_functions": scan.total_imported_functions,
        "suspicious_api_count": scan.suspicious_api_count,
        "suspicious_apis_found": scan.suspicious_apis_found.split(",") if scan.suspicious_apis_found else [],
        "has_digital_signature": scan.has_digital_signature,
        "rf_malicious_probability": scan.rf_malicious_probability,
        "evasion_obfuscation": scan.evasion_obfuscation,
        "evasion_polymorphism": scan.evasion_polymorphism,
        "evasion_anti_debugging": scan.evasion_anti_debugging,
        "risk_score": scan.risk_score,
        "risk_level": scan.risk_level.value if scan.risk_level else "low",
        "risk_reasons": json.loads(scan.risk_reasons) if scan.risk_reasons else [],
        "behavioral_report": behavioral_report,
    }


@router.get("/scan/{scan_id}/report/{format}")
def download_report(
    scan_id: int,
    format: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Section 1.5: "The system shall generate analysis reports in PDF, XML
    and HTML formats."

    format must be one of: pdf, html, xml
    """
    if format not in ("pdf", "html", "xml"):
        raise HTTPException(status_code=400, detail="Format must be one of: pdf, html, xml")

    scan = (
        db.query(Scan)
        .filter(Scan.id == scan_id, Scan.owner_id == current_user.id)
        .first()
    )
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")

    result_dict = _scan_record_to_result_dict(scan)

    with tempfile.NamedTemporaryFile(delete=False, suffix=f".{format}") as tmp:
        tmp_path = tmp.name

    if format == "pdf":
        generate_pdf_report(result_dict, tmp_path)
        media_type = "application/pdf"
    elif format == "html":
        generate_html_report(result_dict, tmp_path)
        media_type = "text/html"
    else:
        generate_xml_report(result_dict, tmp_path)
        media_type = "application/xml"

    download_name = f"scan_report_{scan.sha256_hash[:12]}.{format}"
    return FileResponse(tmp_path, media_type=media_type, filename=download_name)
