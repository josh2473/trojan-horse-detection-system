"""
app/models/schemas.py

Pydantic models define what shape of data our API accepts and returns.
FastAPI uses these to automatically validate incoming requests (rejecting
malformed data before it ever reaches our code) and to generate API
documentation automatically.
"""

import re
from pydantic import AfterValidator, BaseModel, EmailStr, ConfigDict
from datetime import date, datetime
from typing import Annotated, Optional, List


def check_date_of_birth(value: str) -> str:
    """Accepts only a real past date from 1900 on, written YYYY-MM-DD."""
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("Date of birth must be YYYY-MM-DD.")
    if not date(1900, 1, 1) <= date.fromisoformat(value) <= date.today():
        raise ValueError("Enter a real date of birth.")
    return value


DateOfBirth = Annotated[str, AfterValidator(check_date_of_birth)]


# --- User schemas ---

class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str
    # Optional so older pages keep working; the user is asked after sign in instead.
    date_of_birth: Optional[DateOfBirth] = None


class DateOfBirthIn(BaseModel):
    date_of_birth: DateOfBirth


class DateOfBirthOut(BaseModel):
    """Only ever returned to the user it belongs to."""
    date_of_birth: Optional[str]


class UserLogin(BaseModel):
    username: str
    password: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    email: str
    role: str
    created_at: datetime


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


# --- Scan schemas ---

class ScanResult(BaseModel):
    """What we return to the frontend after a scan completes."""
    filename: str
    sha256_hash: str
    md5_hash: str
    file_size: int
    number_of_sections: int
    max_section_entropy: float
    avg_section_entropy: float
    total_imported_functions: int
    suspicious_api_count: int
    suspicious_apis_found: List[str]
    has_digital_signature: bool
    rf_malicious_probability: float
    isolation_forest_anomaly_score: float
    evasion_obfuscation: str
    evasion_polymorphism: str
    evasion_anti_debugging: str
    risk_score: float
    risk_level: str
    risk_reasons: List[str]
    ai_risk_level: Optional[str] = None
    ai_confidence: Optional[int] = None
    ai_explanation: Optional[str] = None


class ScanHistoryItem(BaseModel):
    """Lightweight summary for the History/Logs page (section 1.7) -
    doesn't need every detail, just enough for a list view."""
    model_config = ConfigDict(from_attributes=True)
    id: int
    filename: str
    sha256_hash: str
    risk_level: Optional[str]
    risk_score: Optional[float]
    scanned_at: datetime


class DashboardStats(BaseModel):
    """Section 1.2's dashboard requirements."""
    total_files_scanned: int
    average_risk_score: float
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
