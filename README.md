# SENTINEL AI — Parallel & Distributed Sensitive Data Detection and Cloud Protection System

**Parallel and Distributed Computing (PDC) Semester Final Project**  
An end-to-end enterprise Data Loss Prevention (DLP) and security platform combining NLP/ML sensitive entity detection, automated redaction, AES-256-GCM cryptographic protection, and multi-worker parallel document processing.

---

## Team Contributions & Module Ownership

| Team Member | Role & Domain | Key Modules & Deliverables |
| :--- | :--- | :--- |
| **Novera** | Full-Stack Architecture, Integration & PDC Lead | `backend/` (FastAPI REST API, SQLite ORM, unified integration bridge), `frontend/` (React + Vite + Tailwind Cyber-Command SOC Dashboard, Recharts telemetry), `parallel_processing/pdc_engine.py` (Concurrent `ThreadPoolExecutor` / `ProcessPoolExecutor` benchmarking engine & speedup analytics), `tests/test_unified_pdc.py`. |
| **Muneeba Asjad** | AI / ML & NLP Detection Lead | `ai_engine/` (Multi-format document parser `document_reader.py`, regex + ML entity `classifier.py`, spaCy NLP recognition, risk scoring, explainable AI summaries, automated redaction `masking.py`, and JSON/PDF DLP reporting). |
| **Meerab** | Cryptography & Cloud Security Lead | `security/` (AES-256-GCM authenticated file encryption `.sntl1`, streaming SHA-256 integrity verification, PBKDF2 authentication, RBAC, audit logging), `cloud/` (AWS S3 & AWS KMS configuration and key management helpers). |

---

## System Architecture

1. **Ingestion & Integrity Layer (`security/hashing.py`):** Computes streaming SHA-256 digests on uploaded PDF, DOCX, and TXT files to guarantee tamper-evident chain of custody.
2. **AI Detection & Masking Engine (`ai_engine/`):** Extracts document text via PyMuPDF / `python-docx`, identifies PII/credentials (CNIC, Email, Phone, API Keys, IBAN, Passwords), computes weighted risk scores, and generates masked outputs.
3. **Cryptographic Vault & Cloud Layer (`security/encryption.py`, `cloud/`):** Encrypts redacted outputs using 256-bit AES-GCM (`SNTL1` binary envelope) and validates AWS S3/KMS cloud readiness.
4. **Parallel & Distributed Execution Engine (`parallel_processing/pdc_engine.py`):** Distributes multi-document batches across configurable worker pools (`1, 2, 4, 8` workers) using thread-safe locking and isolated I/O directories to measure **Execution Time**, **Speedup ($S_p = T_1 / T_p$)**, and **Parallel Efficiency ($E_p = S_p / p \times 100\%$)**.
5. **Cyber-Command SOC Dashboard (`frontend/`):** Interactive React interface featuring live threat telemetry, X-Ray side-by-side redaction comparison, PDC Parallel Lab, encrypted archive history, and printable security audit certificates.

---

## Local Setup & Execution Guide

### 1. Prerequisites
* Python 3.11+
* Node.js 18+ & npm

### 2. Backend Setup (FastAPI + AI + Security + PDC)
```powershell
# Activate virtual environment
.\venv\Scripts\Activate.ps1

# Install all required dependencies
pip install -r requirements.txt
pip install fastapi uvicorn sqlalchemy python-multipart pymupdf python-docx reportlab matplotlib

# Start the FastAPI server on port 8000
uvicorn backend.main:app --reload --port 8000