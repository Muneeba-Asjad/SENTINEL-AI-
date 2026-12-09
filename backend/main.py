import os
import json
import shutil
import hashlib
from typing import List
from fastapi import FastAPI, UploadFile, File, Depends, HTTPException, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.database import init_db, get_db, User, ScanRecord, AuditLog
from backend.mock_engines import run_ai_and_security_pipeline
from parallel_processing.pdc_engine import run_pdc_benchmark

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
MASKED_DIR = os.path.join(BASE_DIR, "masked_outputs")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(MASKED_DIR, exist_ok=True)

app = FastAPI(title="SENTINEL AI — Cyber & PDC Security API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    init_db()


class AuthRequest(BaseModel):
    full_name: str = "Security Analyst"
    email: str
    password: str
    role: str = "Admin"


def _hash_pw(pw: str) -> str:
    return hashlib.sha256(f"sentinel_salt_{pw}".encode()).hexdigest()


def _log_event(db: Session, actor: str, action: str, resource: str, status: str = "SUCCESS"):
    db.add(AuditLog(actor_email=actor, action=action, resource=resource, status=status))
    db.commit()


@app.get("/api/health")
def health():
    return {"status": "online", "system": "SENTINEL AI", "pdc_ready": True}


@app.post("/api/auth/register")
def register(payload: AuthRequest, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    user = User(
        full_name=payload.full_name,
        email=payload.email,
        hashed_password=_hash_pw(payload.password),
        role=payload.role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    _log_event(db, payload.email, "USER_REGISTER", f"Role:{payload.role}")
    return {"token": f"sentinel-jwt-{user.id}", "user": {"id": user.id, "full_name": user.full_name, "email": user.email, "role": user.role}}


@app.post("/api/auth/login")
def login(payload: AuthRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or user.hashed_password != _hash_pw(payload.password):
        _log_event(db, payload.email, "LOGIN_ATTEMPT", "Auth Portal", "DENIED")
        raise HTTPException(status_code=401, detail="Invalid email or password")
    _log_event(db, payload.email, "USER_LOGIN", "Auth Portal", "SUCCESS")
    return {"token": f"sentinel-jwt-{user.id}", "user": {"id": user.id, "full_name": user.full_name, "email": user.email, "role": user.role}}


@app.post("/api/scan/single")
async def scan_single_document(file: UploadFile = File(...), db: Session = Depends(get_db)):
    allowed_ext = {".pdf", ".docx", ".txt"}
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in allowed_ext:
        raise HTTPException(status_code=400, detail="Only PDF, DOCX, and TXT files are supported.")

    saved_path = os.path.join(UPLOAD_DIR, file.filename)
    with open(saved_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    analysis = run_ai_and_security_pipeline(saved_path, MASKED_DIR)

    record = ScanRecord(
        filename=file.filename,
        file_hash=analysis["file_hash"],
        risk_score=analysis["risk_score"],
        overall_severity=analysis["overall_severity"],
        entities_json=json.dumps(analysis["entities"]),
        categories_json=json.dumps(analysis["category_counts"]),
        explanation=analysis["explanation"],
        recommendations_json=json.dumps(analysis["recommendations"]),
        original_preview=analysis["original_preview"],
        masked_preview=analysis["masked_preview"],
        masked_file_path=analysis["masked_file_path"],
        encryption_status=analysis["encryption_status"],
        integrity_status=analysis["integrity_status"],
        cloud_status=analysis["cloud_status"],
        processing_mode="Single",
        scan_duration_ms=analysis["scan_duration_ms"],
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    _log_event(db, "analyst@sentinel.ai", "SINGLE_DOCUMENT_SCAN", file.filename)

    return {"id": record.id, "filename": file.filename, **analysis}


@app.post("/api/scan/pdc-batch")
async def scan_pdc_batch(
    files: List[UploadFile] = File(...),
    workers: int = Form(4),
    executor_type: str = Form("thread"),
    db: Session = Depends(get_db),
):
    saved_paths = []
    for f in files:
        dest = os.path.join(UPLOAD_DIR, f.filename)
        with open(dest, "wb") as buffer:
            shutil.copyfileobj(f.file, buffer)
        saved_paths.append(dest)

    benchmark = run_pdc_benchmark(saved_paths, MASKED_DIR, num_workers=workers, executor_type=executor_type)

    for item in benchmark.get("results", []):
        rec = ScanRecord(
            filename=item["filename"],
            file_hash=item["file_hash"],
            risk_score=item["risk_score"],
            overall_severity=item["overall_severity"],
            entities_json=json.dumps(item["entities"]),
            categories_json=json.dumps(item["category_counts"]),
            explanation=item["explanation"],
            recommendations_json=json.dumps(item["recommendations"]),
            original_preview=item["original_preview"],
            masked_preview=item["masked_preview"],
            masked_file_path=item["masked_file_path"],
            processing_mode=f"PDC-{workers}W",
            scan_duration_ms=int(item["worker_duration_ms"]),
        )
        db.add(rec)
    db.commit()
    _log_event(db, "analyst@sentinel.ai", f"PDC_BATCH_SCAN ({workers} workers)", f"{len(saved_paths)} files")
    return benchmark


@app.post("/api/pdc/synthetic-experiment")
def run_synthetic_pdc_experiment(doc_count: int = 12, workers: int = 4, executor_type: str = "thread"):
    """Generates N synthetic sensitive documents and runs Sequential vs Parallel PDC comparison."""
    synth_dir = os.path.join(UPLOAD_DIR, "synthetic_pdc")
    os.makedirs(synth_dir, exist_ok=True)
    paths = []
    for i in range(1, max(2, min(doc_count, 50)) + 1):
        p = os.path.join(synth_dir, f"synthetic_doc_{i:02d}.txt")
        with open(p, "w", encoding="utf-8") as f:
            f.write(
                f"Employee Record #{i}\nName: Ali Raza\nCNIC: 35202-482910{i % 9}-1\n"
                f"Email: user{i}@enterprise.pk\nPhone: +92300-123456{i % 9}\n"
                f"API_KEY: sk-live9876543210abcdef{i:02d}\nIBAN: PK36SCBL000000112345670{i % 9}\n"
            )
        paths.append(p)
    return run_pdc_benchmark(paths, MASKED_DIR, num_workers=workers, executor_type=executor_type)


@app.get("/api/dashboard/stats")
def dashboard_stats(db: Session = Depends(get_db)):
    records = db.query(ScanRecord).order_by(ScanRecord.created_at.desc()).all()
    total = len(records)
    critical = sum(1 for r in records if r.overall_severity == "Critical")
    high = sum(1 for r in records if r.overall_severity == "High")
    medium = sum(1 for r in records if r.overall_severity == "Medium")
    low = sum(1 for r in records if r.overall_severity == "Low")
    avg_score = round(sum(r.risk_score for r in records) / total, 1) if total else 0

    category_totals: Dict[str, int] = {}
    for r in records:
        cats = json.loads(r.categories_json or "{}")
        for k, v in cats.items():
            category_totals[k] = category_totals.get(k, 0) + v

    logs = db.query(AuditLog).order_by(AuditLog.timestamp.desc()).limit(10).all()

    return {
        "total_scanned": total,
        "critical_count": critical,
        "high_count": high,
        "medium_count": medium,
        "low_count": low,
        "average_risk_score": avg_score,
        "category_distribution": [{"name": k, "value": v} for k, v in category_totals.items()],
        "recent_scans": [
            {
                "id": r.id,
                "filename": r.filename,
                "risk_score": r.risk_score,
                "overall_severity": r.overall_severity,
                "processing_mode": r.processing_mode,
                "cloud_status": r.cloud_status,
                "created_at": r.created_at.strftime("%Y-%m-%d %H:%M"),
            }
            for r in records[:8]
        ],
        "audit_logs": [
            {
                "id": l.id,
                "actor": l.actor_email,
                "action": l.action,
                "resource": l.resource,
                "status": l.status,
                "time": l.timestamp.strftime("%H:%M:%S"),
            }
            for l in logs
        ],
    }


@app.get("/api/history")
def get_history(db: Session = Depends(get_db)):
    records = db.query(ScanRecord).order_by(ScanRecord.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "filename": r.filename,
            "file_hash": r.file_hash,
            "risk_score": r.risk_score,
            "overall_severity": r.overall_severity,
            "entities": json.loads(r.entities_json or "[]"),
            "categories": json.loads(r.categories_json or "{}"),
            "explanation": r.explanation,
            "recommendations": json.loads(r.recommendations_json or "[]"),
            "original_preview": r.original_preview,
            "masked_preview": r.masked_preview,
            "encryption_status": r.encryption_status,
            "integrity_status": r.integrity_status,
            "cloud_status": r.cloud_status,
            "processing_mode": r.processing_mode,
            "scan_duration_ms": r.scan_duration_ms,
            "created_at": r.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        }
        for r in records
    ]


@app.get("/api/documents/download-masked/{record_id}")
def download_masked(record_id: int, db: Session = Depends(get_db)):
    rec = db.query(ScanRecord).filter(ScanRecord.id == record_id).first()
    if not rec or not os.path.exists(rec.masked_file_path):
        raise HTTPException(status_code=404, detail="Masked file not found")
    return FileResponse(rec.masked_file_path, filename=os.path.basename(rec.masked_file_path))