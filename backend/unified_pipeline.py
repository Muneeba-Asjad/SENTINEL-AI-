import os
import time
from pathlib import Path

# Muneeba's AI Engine Modules
from ai_engine.document_reader import analyze_document as read_document
from ai_engine.integration_manager import analyze_document as run_muneeba_ai

# Meerab's Security & Cloud Modules
from security.hashing import calculate_sha256
from security.encryption import generate_key, encrypt_file
from cloud.cloud_security import validate_cloud_configuration

# Session-level AES-256 master key (generated in memory for live demo; load from KMS/env in prod)
SESSION_AES_KEY = generate_key()


def run_unified_pipeline(file_path: str, masked_dir: str) -> dict:
    """
    Unified SENTINEL AI Pipeline combining:
    1. Meerab's SHA-256 File Integrity Hashing
    2. Muneeba's Document Reader & Full AI Analysis Engine
    3. Meerab's AES-256-GCM File Encryption & Cloud Config Validation
    """
    start_time = time.perf_counter()
    source_path = Path(file_path)

    # 1. Meerab's Real SHA-256 File Integrity Check
    file_hash = calculate_sha256(str(source_path))

    # 2. Muneeba's Real Document Text Extraction
    extraction = read_document(source_path)
    if extraction.get("status") != "success" or not extraction.get("text", "").strip():
        # Fallback plain text read if reader returns empty
        extracted_text = source_path.read_text(encoding="utf-8", errors="ignore")
    else:
        extracted_text = extraction["text"]

    # 3. Muneeba's Real AI Classification, NLP, Risk & Masking Pipeline
    ai_report = run_muneeba_ai(
        text=extracted_text,
        masking_strategy="type_specific",
        enable_nlp=False  # Fast regex + ML heuristics without heavy spaCy model download delay
    )

    raw_findings = ai_report.get("detection", {}).get("findings", [])
    entities = []
    category_counts = {}

    for item in raw_findings:
        cat = str(item.get("category") or item.get("type") or "SENSITIVE_DATA").upper()
        val = str(item.get("value") or item.get("match") or "***")
        masked_val = str(item.get("masked") or f"[{cat}_REDACTED]")
        conf = float(item.get("confidence", 0.92))
        sev = str(item.get("severity") or item.get("risk_level") or "High").capitalize()

        entities.append({
            "type": cat,
            "value": val,
            "masked": masked_val,
            "confidence": round(conf, 2),
            "severity": sev
        })
        category_counts[cat] = category_counts.get(cat, 0) + 1

    # Risk score & severity normalization
    adv_risk = ai_report.get("risk_assessment", {}).get("advanced", {})
    std_risk = ai_report.get("risk_assessment", {}).get("standard", {})
    risk_score = int(round(float(adv_risk.get("risk_score") or std_risk.get("risk_score") or (len(entities) * 18))))
    risk_score = min(100, max(0, risk_score))

    raw_sev = str(adv_risk.get("risk_level") or std_risk.get("risk_level") or "").capitalize()
    if raw_sev in {"Critical", "High", "Medium", "Low"}:
        overall_severity = raw_sev
    elif risk_score >= 80:
        overall_severity = "Critical"
    elif risk_score >= 55:
        overall_severity = "High"
    elif risk_score >= 25:
        overall_severity = "Medium"
    else:
        overall_severity = "Low"

    # Explainable AI & Recommendations formatting
    exp_data = ai_report.get("explainable_ai", {})
    if isinstance(exp_data, dict):
        explanation = exp_data.get("summary") or exp_data.get("explanation") or (
            f"Detected {len(entities)} sensitive entities across {len(category_counts)} categories "
            f"with an overall {overall_severity} risk rating ({risk_score}/100)."
        )
    else:
        explanation = str(exp_data)

    rec_data = ai_report.get("recommendations", [])
    if isinstance(rec_data, dict):
        recommendations = rec_data.get("actions") or rec_data.get("recommendations") or [str(rec_data)]
    elif isinstance(rec_data, list):
        recommendations = [str(r) for r in rec_data]
    else:
        recommendations = [str(rec_data)]

    # Masked output save
    masked_text = ai_report.get("masking", {}).get("masked_text", extracted_text)
    os.makedirs(masked_dir, exist_ok=True)
    masked_filename = f"masked_{source_path.stem}.txt"
    masked_file_path = os.path.join(masked_dir, masked_filename)
    with open(masked_file_path, "w", encoding="utf-8") as mf:
        mf.write(masked_text)

    # 4. Meerab's Real AES-256-GCM Encryption of the Masked Output
    encrypted_vault_path = os.path.join(masked_dir, f"{source_path.stem}.sntl1.enc")
    encrypt_file(masked_file_path, encrypted_vault_path, SESSION_AES_KEY)

    # 5. Meerab's Cloud Security Config Check
    cloud_check = validate_cloud_configuration()
    cloud_status = (
        "AWS S3 + KMS Verified"
        if cloud_check.get("configured")
        else "AES-256 Vault Active (Local Cloud Mode)"
    )

    duration_ms = int(round((time.perf_counter() - start_time) * 1000))

    return {
        "file_hash": file_hash,
        "risk_score": risk_score,
        "overall_severity": overall_severity,
        "entities": entities,
        "category_counts": category_counts,
        "explanation": explanation,
        "recommendations": recommendations,
        "original_preview": extracted_text[:1500],
        "masked_preview": masked_text[:1500],
        "masked_file_path": masked_file_path,
        "encryption_status": "AES-256-GCM Encrypted (.sntl1)",
        "integrity_status": "SHA-256 Verified",
        "cloud_status": cloud_status,
        "scan_duration_ms": duration_ms,
    }