"""
SECRET SCAN - AI-Powered Secrets Leak Scanner (Flask Backend)
-------------------------------------------------------------
Secure local web server for scanning pasted source code and uploaded files
for hardcoded credentials, generating sanitized JSON/TXT reports, and
managing scan history without ever storing raw source code or secrets.
"""

from __future__ import annotations

import io
import json
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from flask import (
    Flask,
    Response,
    jsonify,
    render_template,
    request,
    send_file,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from pdf_report import generate_pdf_report
from scanner import (
    EXTENSION_LANGUAGE_MAP,
    REMEDIATION_STATUSES,
    SECURITY_SCORE_DISCLAIMER,
    build_assistant_response,
    compute_security_score,
    generate_gitignore,
    get_sample_code,
    scan_code,
    scan_files,
    scan_realtime,
)


# Base directories (created automatically if missing).
BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
REPORT_DIR = BASE_DIR / "reports"
HISTORY_FILE = REPORT_DIR / "scan_history.json"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# Security constraints.
ALLOWED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".html",
    ".json", ".xml", ".yml", ".yaml", ".txt", ".env",
    ".cfg", ".ini", ".conf",
}
MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024       # 2 MB per file
MAX_BATCH_FILES = 30                        # Max files per folder/multi-file upload
MAX_BATCH_TOTAL_BYTES = 6 * 1024 * 1024     # 6 MB total multipart request limit
MAX_CODE_CHARS = 500_000                    # 500k characters for pasted code
MAX_HISTORY_ITEMS = 100

# GitHub public repo scanning safety caps.
GITHUB_MAX_FILES = 25
GITHUB_MAX_FILE_BYTES = 200 * 1024          # 200 KB per file from GitHub
GITHUB_SKIP_DIRS = {
    "node_modules", ".git", "vendor", "dist", "build",
    "__pycache__", ".venv", "venv", "target", ".next", "coverage",
}
GITHUB_REPO_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})(?:\.git)?/?$"
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BATCH_TOTAL_BYTES
app.config["JSON_SORT_KEYS"] = False

_history_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Security Response Headers
# ---------------------------------------------------------------------------
@app.after_request
def add_security_headers(response: Response) -> Response:
    """Attach defensive HTTP headers to every response."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


# ---------------------------------------------------------------------------
# History Persistence Helpers (stores SANITIZED metadata & masked previews only)
# ---------------------------------------------------------------------------
def _load_history() -> List[Dict[str, object]]:
    """Read sanitized scan history records from disk."""
    if not HISTORY_FILE.exists():
        return []
    try:
        data = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def _save_history(records: List[Dict[str, object]]) -> None:
    """Atomically write sanitized scan history records to disk."""
    tmp_path = HISTORY_FILE.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(records, indent=2), encoding="utf-8")
    os.replace(tmp_path, HISTORY_FILE)


def _append_history(record: Dict[str, object]) -> None:
    with _history_lock:
        records = _load_history()
        records.insert(0, record)
        if len(records) > MAX_HISTORY_ITEMS:
            records = records[:MAX_HISTORY_ITEMS]
        _save_history(records)


def _find_scan(scan_id: str) -> Optional[Dict[str, object]]:
    if not re.fullmatch(r"[A-Za-z0-9\-]{6,40}", scan_id or ""):
        return None
    with _history_lock:
        for item in _load_history():
            if item.get("scan_id") == scan_id:
                return item
    return None


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _extract_extension(filename: str) -> str:
    """Extract lowercase extension while properly supporting dotfiles like '.env'."""
    name = (filename or "").strip().lower()
    if name == ".env":
        return ".env"
    if name.endswith(".env"):
        return ".env"
    return Path(name).suffix.lower()


def _sanitize_display_name(filename: str, fallback: str = "pasted_code.txt") -> str:
    """Return a safe filename for display/storage without path traversal characters."""
    raw = (filename or "").strip()
    if not raw:
        return fallback
    basename = os.path.basename(raw.replace("\\", "/"))
    if basename.lower() == ".env":
        return ".env"
    if basename.lower().endswith(".env"):
        prefix = secure_filename(basename[:-4])
        return f"{prefix}.env" if prefix else ".env"
    cleaned = secure_filename(basename)
    return cleaned if cleaned else fallback


def _validate_upload(file_storage) -> Tuple[bool, str, str, str]:
    """
    Validate an uploaded file's presence, filename, and extension.
    Returns (is_valid, error_message, safe_display_name, extension).
    """
    if file_storage is None or not file_storage.filename:
        return False, "No file selected. Please choose a supported file to scan.", "", ""

    original_name = os.path.basename(file_storage.filename.replace("\\", "/"))
    ext = _extract_extension(original_name)
    if ext not in ALLOWED_EXTENSIONS:
        allowed_list = ", ".join(sorted(ALLOWED_EXTENSIONS))
        return (
            False,
            f"Unsupported file type '{ext or 'unknown'}'. Allowed extensions: {allowed_list}",
            "",
            "",
        )

    safe_name = _sanitize_display_name(original_name, fallback=f"uploaded{ext}")
    return True, "", safe_name, ext


def _build_scan_record(
    scan_result: Dict[str, object],
    source_type: str,
    target_name: str,
    file_size_bytes: int,
    extra_meta: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    """Wrap scanner output with metadata for dashboard, history, and reports."""
    rec = {
        "scan_id": uuid.uuid4().hex[:12],
        "timestamp": _utc_now_iso(),
        "source_type": source_type,  # "paste", "file", "folder", or "github"
        "target_name": target_name,
        "file_size_bytes": file_size_bytes,
        **scan_result,
    }
    if extra_meta:
        rec.update(extra_meta)
    return rec


def _summarize_record(record: Dict[str, object]) -> Dict[str, object]:
    """Compact summary object for history lists and dashboard feeds."""
    sev_counts = record.get("severity_counts") or {}
    default_score, default_rating = compute_security_score(sev_counts)
    return {
        "scan_id": record.get("scan_id"),
        "timestamp": record.get("timestamp"),
        "source_type": record.get("source_type"),
        "target_name": record.get("target_name"),
        "repo_url": record.get("repo_url", ""),
        "language": record.get("language"),
        "files_count": int(record.get("files_count", 1)),
        "lines_scanned": record.get("lines_scanned", 0),
        "total_findings": record.get("total_findings", 0),
        "severity_counts": sev_counts,
        "risk_score": record.get("risk_score", 0),
        "security_score": int(record.get("security_score", default_score)),
        "security_rating": str(record.get("security_rating", default_rating)),
        "security_status": record.get("security_status", "SECURE"),
    }


def _compute_dashboard_stats(records: List[Dict[str, object]]) -> Dict[str, object]:
    """Aggregate KPI metrics and visual chart distributions from scan history."""
    total_scans = len(records)
    secrets_detected = sum(int(r.get("total_findings", 0)) for r in records)
    critical_issues = sum(
        int((r.get("severity_counts") or {}).get("CRITICAL", 0)) for r in records
    )
    high_issues = sum(
        int((r.get("severity_counts") or {}).get("HIGH", 0)) for r in records
    )
    total_repositories = sum(1 for r in records if r.get("source_type") == "github")
    # Count files scanned across single-file, folder/batch, and GitHub scans.
    files_scanned = sum(
        int(r.get("files_count", 1))
        for r in records
        if r.get("source_type") in {"file", "folder", "github"}
    )

    severity_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    category_totals: Dict[str, int] = {}

    for rec in records:
        sev_map = rec.get("severity_counts") or {}
        for key in severity_totals:
            severity_totals[key] += int(sev_map.get(key, 0))
        cat_map = rec.get("category_counts") or {}
        for cat, count in cat_map.items():
            category_totals[str(cat)] = category_totals.get(str(cat), 0) + int(count)

    # Sort categories descending by count.
    sorted_categories = dict(
        sorted(category_totals.items(), key=lambda kv: (-kv[1], kv[0]))
    )

    # Determine overall security indicator and estimated Security Score (0-100).
    if total_scans == 0:
        overall_status = "READY"
        overall_risk_score = 0
        overall_security_score = 100
        overall_rating = "No Scans"
    else:
        latest = records[0]
        latest_sev = latest.get("severity_counts") or {}
        default_score, default_rating = compute_security_score(latest_sev)
        overall_status = str(latest.get("security_status", "SECURE"))
        overall_risk_score = int(latest.get("risk_score", 0))
        overall_security_score = int(latest.get("security_score", default_score))
        overall_rating = str(latest.get("security_rating", default_rating))

    # Build recent scan trend (oldest to newest, up to last 8 scans).
    recent_trend = [
        {
            "scan_id": r.get("scan_id"),
            "label": str(r.get("target_name", "scan"))[:16],
            "findings": int(r.get("total_findings", 0)),
            "critical": int((r.get("severity_counts") or {}).get("CRITICAL", 0)),
            "risk_score": int(r.get("risk_score", 0)),
            "security_score": int(
                r.get(
                    "security_score",
                    compute_security_score(r.get("severity_counts") or {})[0],
                )
            ),
        }
        for r in reversed(records[:8])
    ]

    return {
        "total_scans": total_scans,
        "total_repositories": total_repositories,
        "secrets_detected": secrets_detected,
        "total_vulnerabilities": secrets_detected,
        "critical_issues": critical_issues,
        "high_issues": high_issues,
        "files_scanned": files_scanned,
        "total_files_scanned": files_scanned,
        "security_status": overall_status,
        "risk_score": overall_risk_score,
        "security_score": overall_security_score,
        "security_rating": overall_rating,
        "security_score_disclaimer": SECURITY_SCORE_DISCLAIMER,
        "severity_distribution": severity_totals,
        "category_distribution": sorted_categories,
        "recent_activity": [_summarize_record(r) for r in records[:10]],
        "recent_trend": recent_trend,
        "last_scan": _summarize_record(records[0]) if records else None,
    }


def _parse_github_repo_url(raw_url: str) -> Tuple[bool, str, str, str]:
    """
    Strictly validate a public GitHub repository URL to prevent SSRF or auth tricks.
    Only accepts https://github.com/<owner>/<repo> (no query, credentials, or custom hosts).
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return False, "Please enter a public GitHub repository URL.", "", ""
    if "@" in cleaned or "?" in cleaned or "#" in cleaned:
        return False, "Invalid repository URL. Use https://github.com/<owner>/<repo> without credentials or query strings.", "", ""

    match = GITHUB_REPO_RE.fullmatch(cleaned)
    if not match:
        return False, "Invalid GitHub URL. Expected format: https://github.com/<owner>/<repo>", "", ""

    owner, repo = match.group(1), match.group(2)
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not repo or ".." in repo:
        return False, "Invalid repository name.", "", ""
    return True, "", owner, repo


def _github_http_get(url: str, timeout: int = 12, max_bytes: int = 2_000_000) -> bytes:
    """Perform a strictly scoped HTTPS GET to GitHub public endpoints."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in {"api.github.com", "raw.githubusercontent.com"}:
        raise ValueError("Blocked non-GitHub request destination.")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "SECRET-SCAN-Local-Scanner/2.0",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError("Remote response exceeded safety size cap.")
        return data


def _generate_txt_report(record: Dict[str, object]) -> str:
    """
    Generate a clean, human-readable TXT security report.
    Strictly contains masked previews only — NEVER raw secrets.
    """
    sev = record.get("severity_counts") or {}
    cats = record.get("category_counts") or {}
    findings = record.get("findings") or []

    lines: List[str] = [
        "=" * 74,
        "  SECRET SCAN - AI-Powered Secrets Leak Scanner",
        "  SECURITY ASSESSMENT REPORT (SANITIZED - NO RAW SECRETS INCLUDED)",
        "=" * 74,
        f"Scan ID          : {record.get('scan_id')}",
        f"Timestamp (UTC)  : {record.get('timestamp')}",
        f"Source Type      : {str(record.get('source_type', '')).upper()}",
        f"Target Name      : {record.get('target_name')}",
        f"Language         : {str(record.get('language', '')).upper()}",
        f"Files Scanned    : {record.get('files_count', 1)}",
        f"Lines Scanned    : {record.get('lines_scanned', 0)}",
        f"Security Score   : {record.get('security_score', 100 - int(record.get('risk_score', 0)))} / 100 ({record.get('security_rating', 'Estimated')})",
        f"Risk Score       : {record.get('risk_score', 0)} / 100",
        f"Security Status  : {record.get('security_status', 'SECURE')}",
        f"Score Notice     : {SECURITY_SCORE_DISCLAIMER}",
        "",
        "-" * 74,
        "VULNERABILITY SUMMARY & SEVERITY DISTRIBUTION",
        "-" * 74,
        f"Total Findings   : {record.get('total_findings', 0)}",
        f"  CRITICAL       : {sev.get('CRITICAL', 0)}",
        f"  HIGH           : {sev.get('HIGH', 0)}",
        f"  MEDIUM         : {sev.get('MEDIUM', 0)}",
        f"  LOW            : {sev.get('LOW', 0)}",
        "",
    ]

    if cats:
        lines.append("Category Breakdown:")
        for cat, count in cats.items():
            lines.append(f"  - {cat}: {count}")
        lines.append("")

    lines.append("-" * 74)
    lines.append("DETAILED FINDINGS & SECURITY RECOMMENDATIONS")
    lines.append("-" * 74)

    if not findings:
        lines.append("No hardcoded secrets or sensitive patterns were detected.")
        lines.append("Continue following secure coding practices and secret management.")
    else:
        for f in findings:
            recs = f.get("recommendations") or {}
            lines.extend([
                f"\n[{f.get('id')}] {f.get('secret_type')}  |  Severity: {f.get('severity')}  |  "
                f"Confidence: {f.get('confidence')} ({f.get('confidence_score')}%)",
                f"  File            : {f.get('filename', record.get('target_name', 'snippet'))}",
                f"  Line Number     : {f.get('line_number')}",
                f"  Status          : {f.get('status')}",
                f"  Remediation     : {f.get('remediation_status', 'Open')}",
                f"  Category        : {f.get('category')}",
                f"  Masked Preview  : {f.get('masked_preview')}",
                f"  Affected Line   : {f.get('code_preview')}",
                f"  Why Dangerous   : {recs.get('why_dangerous', '')}",
                f"  Solution        : {recs.get('solution', '')}",
                f"  How to Remove   : {recs.get('removal_steps', '')}",
                f"  Env Var Example : {str(recs.get('env_var_example', '')).replace(chr(10), ' | ')}",
                f"  Rotation Advice : {recs.get('rotation_advice', '')}",
            ])

    lines.extend([
        "",
        "=" * 74,
        "End of Report | Generated locally by SECRET SCAN",
        "Reminder: Rotate any exposed credentials immediately and audit Git history.",
        "=" * 74,
    ])
    return "\n".join(lines) + "\n"


def _build_json_report(record: Dict[str, object]) -> Dict[str, object]:
    """Build a structured, strictly sanitized JSON report payload."""
    return {
        "report_metadata": {
            "tool": "SECRET SCAN – Secrets Leak Scanner",
            "report_version": "2.0",
            "generated_at_utc": _utc_now_iso(),
            "privacy_notice": "Raw credentials and full source code are intentionally excluded from this report.",
        },
        "scan_summary": {
            "scan_id": record.get("scan_id"),
            "timestamp": record.get("timestamp"),
            "source_type": record.get("source_type"),
            "target_name": record.get("target_name"),
            "repo_url": record.get("repo_url", ""),
            "language": record.get("language"),
            "files_count": record.get("files_count", 1),
            "lines_scanned": record.get("lines_scanned", 0),
            "characters_scanned": record.get("characters_scanned", 0),
            "total_findings": record.get("total_findings", 0),
            "security_score": record.get("security_score", 100 - int(record.get("risk_score", 0))),
            "security_rating": record.get("security_rating", "Estimated"),
            "security_score_disclaimer": SECURITY_SCORE_DISCLAIMER,
            "risk_score": record.get("risk_score", 0),
            "security_status": record.get("security_status", "SECURE"),
        },
        "vulnerability_statistics": {
            "severity_distribution": record.get("severity_counts", {}),
            "category_distribution": record.get("category_counts", {}),
        },
        "findings": record.get("findings", []),
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    """Render the main single-page cybersecurity dashboard."""
    return render_template("index.html")


@app.route("/api/health", methods=["GET"])
def health_check():
    """Simple health check endpoint for verifying the backend is running."""
    return jsonify({
        "status": "ok",
        "service": "SECRET SCAN",
        "timestamp": _utc_now_iso(),
    })


@app.route("/api/sample", methods=["GET"])
def get_sample():
    """Return safe dummy source code for instant demonstration and testing."""
    return jsonify({
        "filename": "sample_demo.py",
        "language": "python",
        "code": get_sample_code(),
    })


@app.route("/api/dashboard", methods=["GET"])
def get_dashboard():
    """Return aggregate dashboard statistics and recent scan activity."""
    with _history_lock:
        records = _load_history()
    return jsonify(_compute_dashboard_stats(records))


@app.route("/api/scan/code", methods=["POST"])
def scan_pasted_code():
    """Scan source code submitted as JSON text."""
    payload = request.get_json(silent=True)
    if not payload or not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload. Expected { code, language }."}), 400

    code = payload.get("code", "")
    language = str(payload.get("language", "auto")).strip().lower()
    raw_name = str(payload.get("filename", "")).strip()

    if not isinstance(code, str) or not code.strip():
        return jsonify({"error": "Please paste some source code before starting a scan."}), 400

    if len(code) > MAX_CODE_CHARS:
        return jsonify({
            "error": f"Code input exceeds the maximum limit of {MAX_CODE_CHARS:,} characters."
        }), 413

    ext_hint = {
        "python": ".py",
        "javascript": ".js",
        "java": ".java",
        "html": ".html",
        "json": ".json",
        "env": ".env",
        "xml": ".xml",
        "text": ".txt",
    }.get(language, ".txt")
    target_name = _sanitize_display_name(raw_name, fallback=f"snippet{ext_hint}")

    try:
        result = scan_code(code=code, language=language, filename=target_name)
    except Exception as exc:
        app.logger.exception("Error while scanning pasted code: %s", exc)
        return jsonify({"error": "An internal error occurred while analyzing the code."}), 500

    record = _build_scan_record(
        scan_result=result,
        source_type="paste",
        target_name=target_name,
        file_size_bytes=len(code.encode("utf-8")),
    )
    _append_history(record)

    return jsonify(record), 200


@app.route("/api/scan/file", methods=["POST"])
def scan_uploaded_file():
    """
    Securely validate, read, and scan an uploaded source file.
    - Never executes the file.
    - Uses a random temporary filename inside uploads/.
    - Always deletes the uploaded file immediately after scanning.
    """
    if "file" not in request.files:
        return jsonify({"error": "No file part found in request."}), 400

    uploaded = request.files["file"]
    is_valid, err_msg, safe_name, ext = _validate_upload(uploaded)
    if not is_valid:
        return jsonify({"error": err_msg}), 400

    temp_path = UPLOAD_DIR / f"tmp_{uuid.uuid4().hex}{ext}"

    try:
        uploaded.save(temp_path)
        file_size = temp_path.stat().st_size

        if file_size == 0:
            return jsonify({"error": "The uploaded file is empty."}), 400
        if file_size > MAX_FILE_SIZE_BYTES:
            return jsonify({"error": "File exceeds maximum allowed size of 2 MB."}), 413

        raw_bytes = temp_path.read_bytes()
        # Basic binary content safeguard (reject files with excessive null bytes).
        if b"\x00" in raw_bytes[:2048]:
            return jsonify({"error": "Binary files are not supported. Upload plain-text source files only."}), 400

        try:
            content = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            content = raw_bytes.decode("latin-1", errors="replace")

        language_hint = EXTENSION_LANGUAGE_MAP.get(ext, "auto")
        result = scan_code(code=content, language=language_hint, filename=safe_name)

        record = _build_scan_record(
            scan_result=result,
            source_type="file",
            target_name=safe_name,
            file_size_bytes=file_size,
        )
        _append_history(record)
        return jsonify(record), 200

    except RequestEntityTooLarge:
        return jsonify({"error": "File exceeds maximum allowed size of 2 MB."}), 413
    except Exception as exc:
        app.logger.exception("Error while scanning uploaded file: %s", exc)
        return jsonify({"error": "Failed to process the uploaded file safely."}), 500
    finally:
        # Never keep uploaded source code on disk after scanning completes.
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                app.logger.warning("Could not remove temporary upload: %s", temp_path.name)


@app.route("/api/history", methods=["GET"])
def get_history():
    """Return compact scan history list (newest first)."""
    with _history_lock:
        records = _load_history()
    return jsonify({
        "count": len(records),
        "history": [_summarize_record(r) for r in records],
    })


@app.route("/api/history/<scan_id>", methods=["GET"])
def get_history_item(scan_id: str):
    """Retrieve full sanitized scan details for a previous scan."""
    record = _find_scan(scan_id)
    if record is None:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify(record)


@app.route("/api/history/<scan_id>", methods=["DELETE"])
def delete_history_item(scan_id: str):
    """Delete a single scan record from history."""
    if not re.fullmatch(r"[A-Za-z0-9\-]{6,40}", scan_id or ""):
        return jsonify({"error": "Invalid scan ID."}), 400
    with _history_lock:
        records = _load_history()
        updated = [r for r in records if r.get("scan_id") != scan_id]
        if len(updated) == len(records):
            return jsonify({"error": "Scan record not found."}), 404
        _save_history(updated)
    return jsonify({"message": "Scan record deleted.", "scan_id": scan_id})


@app.route("/api/history", methods=["DELETE"])
def clear_history():
    """Clear all stored scan history and generated report artifacts."""
    with _history_lock:
        _save_history([])
    # Clean up generated report files so clear history leaves no stale reports.
    for report_file in REPORT_DIR.glob("secret_scan_report_*"):
        try:
            report_file.unlink()
        except OSError:
            pass
    return jsonify({"message": "Scan history cleared successfully."})


@app.route("/api/scan/realtime", methods=["POST"])
def scan_code_realtime():
    """Fast debounced endpoint for real-time warnings while typing (does not save to history)."""
    payload = request.get_json(silent=True)
    if not payload or not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400
    code = payload.get("code", "")
    language = str(payload.get("language", "auto")).strip().lower()
    if not isinstance(code, str) or not code.strip():
        return jsonify({
            "total_findings": 0,
            "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "security_score": 100,
            "security_rating": "Excellent",
            "security_status": "SECURE",
            "risk_score": 0,
            "suspicious_lines": [],
            "warnings": [],
        })
    try:
        return jsonify(scan_realtime(code, language=language))
    except Exception as exc:
        app.logger.exception("Realtime scan error: %s", exc)
        return jsonify({"error": "Realtime scan failed."}), 500


@app.route("/api/scan/batch", methods=["POST"])
def scan_batch_files():
    """
    Scan multiple uploaded files or a folder selection securely.
    Deletes all temporary files immediately after reading into memory.
    """
    uploaded_list = request.files.getlist("files")
    if not uploaded_list:
        return jsonify({"error": "No files selected. Choose one or more supported files or a folder."}), 400

    if len(uploaded_list) > MAX_BATCH_FILES:
        return jsonify({"error": f"Too many files selected (max {MAX_BATCH_FILES} files per scan)."}), 400

    prepared: List[Dict[str, str]] = []
    skipped: List[str] = []
    total_bytes = 0

    for uploaded in uploaded_list:
        raw_name = (uploaded.filename or "").replace("\\", "/").strip()
        if not raw_name:
            continue
        # Keep sanitized relative path for folder scans, preventing path traversal.
        parts = [p for p in raw_name.split("/") if p and p not in {".", ".."}]
        if any(p.lower() in GITHUB_SKIP_DIRS for p in parts[:-1]):
            skipped.append(f"{raw_name} (ignored directory)")
            continue
        safe_rel = "/".join(parts[-4:]) if parts else "file"
        ext = _extract_extension(parts[-1] if parts else raw_name)
        if ext not in ALLOWED_EXTENSIONS:
            skipped.append(f"{safe_rel} (unsupported extension)")
            continue

        temp_path = UPLOAD_DIR / f"tmp_{uuid.uuid4().hex}{ext}"
        try:
            uploaded.save(temp_path)
            size = temp_path.stat().st_size
            if size == 0:
                skipped.append(f"{safe_rel} (empty)")
                continue
            if size > MAX_FILE_SIZE_BYTES:
                skipped.append(f"{safe_rel} (exceeds 2 MB)")
                continue
            total_bytes += size
            if total_bytes > MAX_BATCH_TOTAL_BYTES:
                skipped.append(f"{safe_rel} (batch limit exceeded)")
                continue
            raw_bytes = temp_path.read_bytes()
            if b"\x00" in raw_bytes[:2048]:
                skipped.append(f"{safe_rel} (binary file)")
                continue
            try:
                content = raw_bytes.decode("utf-8")
            except UnicodeDecodeError:
                content = raw_bytes.decode("latin-1", errors="replace")
            prepared.append({
                "filename": safe_rel,
                "content": content,
                "language": EXTENSION_LANGUAGE_MAP.get(ext, "auto"),
            })
        finally:
            if temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass

    if not prepared:
        return jsonify({
            "error": "No supported text source files were found to scan.",
            "skipped": skipped,
        }), 400

    result = scan_files(prepared)
    source_type = "folder" if len(prepared) > 1 else "file"
    target_name = f"Folder ({len(prepared)} files)" if len(prepared) > 1 else prepared[0]["filename"]

    record = _build_scan_record(
        scan_result=result,
        source_type=source_type,
        target_name=target_name,
        file_size_bytes=total_bytes,
        extra_meta={"skipped_files": skipped[:25]},
    )
    _append_history(record)
    return jsonify(record), 200


@app.route("/api/scan/github", methods=["POST"])
def scan_github_repo():
    """
    Scan permitted source files of a PUBLIC GitHub repository.
    - Strictly validates https://github.com/<owner>/<repo> (no SSRF, no auth bypass).
    - Processes file contents in memory and stores only sanitized findings.
    """
    payload = request.get_json(silent=True)
    if not payload or not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload. Expected { repo_url }."}), 400

    repo_url = str(payload.get("repo_url", "")).strip()
    is_valid, err_msg, owner, repo = _parse_github_repo_url(repo_url)
    if not is_valid:
        return jsonify({"error": err_msg}), 400

    canonical_url = f"https://github.com/{owner}/{repo}"

    try:
        meta_bytes = _github_http_get(f"https://api.github.com/repos/{owner}/{repo}")
        repo_meta = json.loads(meta_bytes.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return jsonify({"error": "Repository not found or is private. Only public GitHub repositories are supported."}), 404
        if exc.code == 403:
            return jsonify({"error": "GitHub API rate limit reached or access denied. Please try again later."}), 429
        return jsonify({"error": f"GitHub API returned HTTP {exc.code}."}), 502
    except Exception as exc:
        return jsonify({"error": f"Could not reach GitHub API: {exc}"}), 502

    if repo_meta.get("private"):
        return jsonify({"error": "Private repositories are not supported without explicit authorization."}), 403

    default_branch = str(repo_meta.get("default_branch") or "main")

    try:
        tree_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{urllib.parse.quote(default_branch)}?recursive=1"
        tree_data = json.loads(_github_http_get(tree_url).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return jsonify({"error": f"Could not read repository file tree (HTTP {exc.code})."}), 502
    except Exception as exc:
        return jsonify({"error": f"Failed to retrieve repository tree: {exc}"}), 502

    tree_entries = tree_data.get("tree") or []
    candidates: List[Tuple[str, int]] = []
    skipped: List[str] = []

    for entry in tree_entries:
        if entry.get("type") != "blob":
            continue
        path = str(entry.get("path") or "")
        size = int(entry.get("size") or 0)
        parts = path.split("/")
        if any(p.lower() in GITHUB_SKIP_DIRS for p in parts[:-1]):
            continue
        lower_name = parts[-1].lower()
        if lower_name.endswith(".min.js") or lower_name.endswith(".min.css") or lower_name == "package-lock.json":
            skipped.append(f"{path} (generated/lockfile)")
            continue
        ext = _extract_extension(parts[-1])
        if ext not in ALLOWED_EXTENSIONS:
            continue
        if size <= 0 or size > GITHUB_MAX_FILE_BYTES:
            skipped.append(f"{path} (size limit)")
            continue
        candidates.append((path, size))

    if not candidates:
        return jsonify({"error": "No permitted source files found in this public repository."}), 404

    # Prioritize sensitive config/env files first, then source code.
    def _priority_key(item: Tuple[str, int]) -> Tuple[int, str]:
        p = item[0].lower()
        if p.endswith(".env") or "config" in p or "secret" in p or "setting" in p or p.endswith((".yml", ".yaml")):
            return (0, p)
        return (1, p)

    candidates.sort(key=_priority_key)
    selected = candidates[:GITHUB_MAX_FILES]
    if len(candidates) > GITHUB_MAX_FILES:
        skipped.append(f"...and {len(candidates) - GITHUB_MAX_FILES} additional files (scan cap: {GITHUB_MAX_FILES} files)")

    prepared: List[Dict[str, str]] = []
    total_bytes = 0
    for path, _size in selected:
        quoted_path = "/".join(urllib.parse.quote(seg) for seg in path.split("/"))
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{urllib.parse.quote(default_branch)}/{quoted_path}"
        try:
            raw_bytes = _github_http_get(raw_url, max_bytes=GITHUB_MAX_FILE_BYTES)
            if b"\x00" in raw_bytes[:2048]:
                continue
            text = raw_bytes.decode("utf-8", errors="replace")
            total_bytes += len(raw_bytes)
            ext = _extract_extension(path.split("/")[-1])
            prepared.append({
                "filename": path,
                "content": text,
                "language": EXTENSION_LANGUAGE_MAP.get(ext, "auto"),
            })
        except Exception:
            skipped.append(f"{path} (fetch failed)")

    if not prepared:
        return jsonify({"error": "Failed to fetch readable source files from the repository."}), 502

    result = scan_files(prepared)
    record = _build_scan_record(
        scan_result=result,
        source_type="github",
        target_name=f"{owner}/{repo}",
        file_size_bytes=total_bytes,
        extra_meta={
            "repo_url": canonical_url,
            "default_branch": default_branch,
            "repo_stars": int(repo_meta.get("stargazers_count") or 0),
            "skipped_files": skipped[:25],
        },
    )
    _append_history(record)
    return jsonify(record), 200


@app.route("/api/assistant", methods=["POST"])
def security_assistant():
    """Honest, deterministic rule-based Security Assistant (no external AI model)."""
    payload = request.get_json(silent=True) or {}
    question = str(payload.get("question", "")).strip()
    scan_id = str(payload.get("scan_id", "")).strip()
    finding_id = str(payload.get("finding_id", "")).strip()
    language = str(payload.get("language", "python")).strip().lower()

    findings: List[Dict[str, object]] = []
    if scan_id:
        record = _find_scan(scan_id)
        if record:
            language = str(record.get("language") or language)
            all_f = record.get("findings") or []
            if finding_id:
                findings = [f for f in all_f if f.get("id") == finding_id] or all_f
            else:
                findings = all_f
    elif isinstance(payload.get("findings"), list):
        findings = payload["findings"][:50]

    response = build_assistant_response(question=question, findings=findings, language=language)
    return jsonify(response)


@app.route("/api/history/<scan_id>/finding/<finding_id>", methods=["PATCH"])
def update_finding_status(scan_id: str, finding_id: str):
    """Persist remediation status changes for a specific detected vulnerability."""
    if not re.fullmatch(r"[A-Za-z0-9\-]{6,40}", scan_id or ""):
        return jsonify({"error": "Invalid scan ID."}), 400
    payload = request.get_json(silent=True) or {}
    new_status = str(payload.get("remediation_status", "")).strip()
    if new_status not in REMEDIATION_STATUSES:
        return jsonify({
            "error": f"Invalid status. Allowed: {', '.join(REMEDIATION_STATUSES)}"
        }), 400

    updated_score = None
    updated_rating = None
    with _history_lock:
        records = _load_history()
        updated = False
        for rec in records:
            if rec.get("scan_id") == scan_id:
                findings_list = rec.get("findings") or []
                for finding in findings_list:
                    if finding.get("id") == finding_id:
                        finding["remediation_status"] = new_status
                        updated = True
                        break
                if updated:
                    # Recalculate Security Score based on remaining open validated findings.
                    updated_score, updated_rating = compute_security_score(
                        rec.get("severity_counts") or {},
                        findings=findings_list,
                    )
                    rec["security_score"] = updated_score
                    rec["security_rating"] = updated_rating
                    rec["validated_findings"] = sum(
                        1 for f in findings_list
                        if f.get("remediation_status", "Open") not in {"Resolved", "Accepted Risk"}
                    )
                break
        if not updated:
            return jsonify({"error": "Scan or finding not found."}), 404
        _save_history(records)

    return jsonify({
        "scan_id": scan_id,
        "finding_id": finding_id,
        "remediation_status": new_status,
        "security_score": updated_score,
        "security_rating": updated_rating,
    })


@app.route("/api/toolkit/gitignore", methods=["GET"])
def toolkit_gitignore():
    """Return a generated .gitignore tailored to selected technology stacks."""
    raw_stacks = request.args.get("stacks", "env,python,node,ide")
    stacks = [s.strip() for s in raw_stacks.split(",") if s.strip()]
    content = generate_gitignore(stacks)
    if request.args.get("download") == "1":
        return send_file(
            io.BytesIO(content.encode("utf-8")),
            as_attachment=True,
            download_name=".gitignore",
            mimetype="text/plain; charset=utf-8",
        )
    return jsonify({"stacks": stacks, "content": content})


@app.route("/api/report/<scan_id>/<fmt>", methods=["GET"])
def download_report(scan_id: str, fmt: str):
    """Generate and download a sanitized JSON, TXT, or PDF security report."""
    fmt_lower = (fmt or "").strip().lower()
    if fmt_lower not in {"json", "txt", "pdf"}:
        return jsonify({"error": "Unsupported report format. Use 'json', 'txt', or 'pdf'."}), 400

    record = _find_scan(scan_id)
    if record is None:
        return jsonify({"error": "Scan record not found. Please run a scan first."}), 404

    report_filename = f"secret_scan_report_{record['scan_id']}.{fmt_lower}"
    report_path = REPORT_DIR / report_filename

    if fmt_lower == "json":
        payload = _build_json_report(record)
        encoded = json.dumps(payload, indent=2).encode("utf-8")
        mimetype = "application/json"
    elif fmt_lower == "txt":
        txt_content = _generate_txt_report(record)
        encoded = txt_content.encode("utf-8")
        mimetype = "text/plain; charset=utf-8"
    else:
        encoded = generate_pdf_report(record)
        mimetype = "application/pdf"

    report_path.write_bytes(encoded)

    # Stream from memory so Windows never locks the saved report file against Clear History.
    return send_file(
        io.BytesIO(encoded),
        as_attachment=True,
        download_name=report_filename,
        mimetype=mimetype,
    )


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(400)
def bad_request(_error):
    return jsonify({"error": "Bad request."}), 400


@app.errorhandler(404)
def not_found(_error):
    if request.path.startswith("/api/"):
        return jsonify({"error": "API endpoint not found."}), 404
    return render_template("index.html"), 404


@app.errorhandler(413)
def file_too_large(_error):
    return jsonify({"error": "Upload exceeds the 6 MB maximum batch size limit."}), 413


@app.errorhandler(500)
def internal_error(_error):
    return jsonify({"error": "An unexpected server error occurred."}), 500


if __name__ == "__main__":
    # Local development server (debug=False avoids exposing interactive debugger).
    port = int(os.environ.get("PORT", "5000"))
    print(f"Starting SECRET SCAN locally at http://127.0.0.1:{port}")
    app.run(host="127.0.0.1", port=port, debug=False)
