import os
from datetime import datetime
from sqlalchemy import create_engine, Column, Integer, String, Text, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATABASE_URL = f"sqlite:///{os.path.join(BASE_DIR, 'sentinel_ai.db')}"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(100), nullable=False)
    email = Column(String(120), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(30), default="Admin")  # Admin, Analyst, Viewer
    created_at = Column(DateTime, default=datetime.utcnow)


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id = Column(Integer, primary_key=True, index=True)
    filename = Column(String(255), nullable=False)
    file_hash = Column(String(64), nullable=False)
    risk_score = Column(Integer, default=0)
    overall_severity = Column(String(20), default="Low")
    entities_json = Column(Text, default="[]")
    categories_json = Column(Text, default="{}")
    explanation = Column(Text, default="")
    recommendations_json = Column(Text, default="[]")
    original_preview = Column(Text, default="")
    masked_preview = Column(Text, default="")
    masked_file_path = Column(String(500), default="")
    encryption_status = Column(String(50), default="AES-256-GCM Encrypted")
    integrity_status = Column(String(50), default="SHA-256 Verified")
    cloud_status = Column(String(80), default="S3 Private Bucket Ready")
    processing_mode = Column(String(30), default="Single")
    scan_duration_ms = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor_email = Column(String(120), default="system@sentinel.ai")
    action = Column(String(100), nullable=False)
    resource = Column(String(255), nullable=False)
    status = Column(String(30), default="SUCCESS")
    timestamp = Column(DateTime, default=datetime.utcnow)


def init_db():
    Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()