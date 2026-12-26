"""
app/models/database.py

PHASE 3 — Database Layer
--------------------------
This defines the shape of every piece of data our system stores, using
SQLAlchemy (an "ORM" - Object Relational Mapper, which lets us write
Python classes instead of raw SQL to define database tables).

This directly implements section 2.1 "Database and Logging Layer" from
the requirements doc: "stores user accounts, scan metadata, hashes,
results, risk scores and system history."

WHY SQLite TO START:
SQLite stores the whole database as a single file - zero setup, perfect
for development and even for a final-year project demo. If this ever
needs to scale to many concurrent users, you'd swap to PostgreSQL by
changing one connection string - the rest of this code stays the same,
because SQLAlchemy abstracts away the database-specific details.
"""

from sqlalchemy import (
    create_engine,
    Column,
    Integer,
    String,
    Float,
    Boolean,
    DateTime,
    ForeignKey,
    Text,
    Enum,
    inspect,
    text,
)
from sqlalchemy.orm import deferred, sessionmaker, relationship, declarative_base
from datetime import datetime
import enum
import logging

DATABASE_URL = "sqlite:///./trojan_detector.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------
# ENUMS - fixed sets of allowed values, matching the doc's terminology
# exactly (section 1.4: "critical, high, medium and low categories")
# ---------------------------------------------------------------------

class RiskLevel(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class UserRole(str, enum.Enum):
    ADMIN = "admin"
    USER = "user"


class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    ANALYZING = "analyzing"
    COMPLETE = "complete"
    FAILED = "failed"


# ---------------------------------------------------------------------
# USER TABLE
# Section 1.1: "separate administrative and normal-user access"
# ---------------------------------------------------------------------

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(120), unique=True, index=True, nullable=False)

    # We NEVER store plain-text passwords. This column holds a bcrypt HASH -
    # a one-way scrambled version of the password. Even if the database
    # were ever leaked, the real passwords couldn't be recovered from it.
    hashed_password = Column(String(255), nullable=False)

    role = Column(Enum(UserRole), default=UserRole.USER, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    is_active = Column(Boolean, default=True)

    # "YYYY-MM-DD", or NULL for accounts made before we asked. Private to the
    # user. deferred() leaves it out of ordinary queries, so sign in still
    # works on a database that does not have the column yet.
    date_of_birth = deferred(Column(String(10), nullable=True))

    # One user can have many scans (this is a "one-to-many" relationship)
    scans = relationship("Scan", back_populates="owner")


# ---------------------------------------------------------------------
# SCAN TABLE
# Sections 1.2, 1.3, 1.7: dashboard stats, scan results, history all
# read from this table.
# ---------------------------------------------------------------------

class Scan(Base):
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, index=True)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    # --- File identification (section 1.3: "File identification information
    # such as hash and analysis status") ---
    filename = Column(String(255), nullable=False)
    sha256_hash = Column(String(64), index=True, nullable=False)  # indexed for fast hash search (section 1.2)
    md5_hash = Column(String(32))
    file_size = Column(Integer)

    status = Column(Enum(ScanStatus), default=ScanStatus.PENDING)

    # --- Static analysis features (from our Phase 1 extractor) ---
    number_of_sections = Column(Integer)
    max_section_entropy = Column(Float)
    avg_section_entropy = Column(Float)
    total_imported_functions = Column(Integer)
    suspicious_api_count = Column(Integer)
    suspicious_apis_found = Column(Text)  # stored as comma-separated string
    has_digital_signature = Column(Boolean)

    # --- ML model outputs (from our Phase 2 models) ---
    rf_malicious_probability = Column(Float)  # Random Forest's confidence, 0.0-1.0
    isolation_forest_anomaly_score = Column(Float)  # how "unusual" Isolation Forest thinks it is

    # --- Final combined verdict (produced by the Risk Engine, section 3.3) ---
    risk_score = Column(Float)  # a single 0-100 combined score
    risk_level = Column(Enum(RiskLevel))
    risk_reasons = Column(Text)  # human-readable explanation, stored as JSON string

    # --- Evasion Detection (section 1.9 / 3.5) ---
    evasion_obfuscation = Column(String(20))    # e.g. "HIGH", "LOW", "NONE"
    evasion_polymorphism = Column(String(20))   # e.g. "POSSIBLE", "NONE"
    evasion_anti_debugging = Column(String(20)) # e.g. "DETECTED", "NOT DETECTED"

    # --- MITRE ATT&CK mapping (section 3.6) - stored as JSON string ---
    mitre_attack_techniques = Column(Text)

    # --- Behavioral analysis (Phase 4, populated once a sandbox report exists) ---
    behavior_score = Column(Float, nullable=True)  # 0-100, None if not yet sandboxed
    behavioral_report_json = Column(Text, nullable=True)  # full parsed findings, for the Scan Page detail view

    # --- AI Agent opinion (separate Gemini-powered AI-Malware-Detector service) ---
    ai_risk_level = Column(String(20), nullable=True)   # "low" | "medium" | "high", None if unavailable
    ai_confidence = Column(Integer, nullable=True)       # 0-100, Gemini's stated confidence
    ai_explanation = Column(Text, nullable=True)         # Gemini's plain-English reasoning

    scanned_at = Column(DateTime, default=datetime.utcnow)

    owner = relationship("User", back_populates="scans")


def init_db():
    """Creates all tables. Safe to call multiple times - only creates
    tables that don't already exist, and the one column added since."""
    Base.metadata.create_all(bind=engine)
    add_date_of_birth_column()


def add_date_of_birth_column(bind=engine):
    """create_all() never alters an existing table, so databases made before
    this column existed get it here. Additive, nullable, safe to repeat."""
    if "date_of_birth" in {c["name"] for c in inspect(bind).get_columns("users")}:
        return
    try:
        with bind.begin() as connection:
            connection.execute(text("ALTER TABLE users ADD COLUMN date_of_birth VARCHAR(10)"))
    except Exception:
        # Another worker may have just added it. Either way sign in works without it.
        logger.warning("Could not add users.date_of_birth", exc_info=True)


def get_db():
    """
    FastAPI dependency - provides a database session to each request and
    guarantees it gets closed afterward, even if an error occurs.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


if __name__ == "__main__":
    init_db()
    print(f"[+] Database initialized at trojan_detector.db")
    print(f"[+] Tables created: {list(Base.metadata.tables.keys())}")
