"""FastAPI backend for the SAP Security Posture Analyzer SPA."""

from __future__ import annotations

import io
import json
import logging
import os
import time
import uuid
from contextlib import asynccontextmanager
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, UploadFile, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, Response, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from sap_security_analyzer.paths import get_resource_root

logger = logging.getLogger(__name__)

# Project paths
_HERE = Path(__file__).parent
_PROJECT_ROOT = get_resource_root()
_TEMPLATES_DIR = _HERE / "templates"
_STATIC_DIR = _HERE / "static"

from sap_security_analyzer.services.scan_service import (
    ACCEPTED_TABLES,
    ANALYZER_CLASSES,
    CATEGORY_DESCRIPTIONS,
    CATEGORY_LABELS,
    identify_table,
    run_scan_on_store,
)
from sap_security_analyzer import __version__
from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.connectors.base import build_manifest
from sap_security_analyzer.engine.rule_loader import load_rules
from sap_security_analyzer.model.registry import CategoryRegistry, EntityTypeRegistry
from sap_security_analyzer.parsers.data_store import DataStore, MAX_INPUT_FILE_BYTES
from sap_security_analyzer.persistence.repository import SQLiteRepository
from sap_security_analyzer.model.enums import LifecycleState
from sap_security_analyzer.model.finding_group import group_findings_by_rule
from sap_security_analyzer.reporting.html_report import generate_pdf_report

# ---------------------------------------------------------------------------
# Infrastructure (loaded once at startup)
# ---------------------------------------------------------------------------

_cats: CategoryRegistry | None = None
_ets: EntityTypeRegistry | None = None
_cr: ComplianceRegistry | None = None
_rules_by_cat: dict[str, list] | None = None

# Small report cache backed by a durable SQLite repository.
_scan_store: dict[str, dict[str, Any]] = {}
_repository: SQLiteRepository | None = None
_rate_windows: dict[str, deque[float]] = defaultdict(deque)
_request_metrics: Counter = Counter()


def _api_db_path() -> Path:
    override = os.environ.get("SAP_SECURITY_ANALYZER_API_DB") or os.environ.get("SAP_SECURITY_ANALYZER_DB")
    if override:
        path = Path(override).expanduser().resolve()
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
        path = (base / "sap-security-analyzer" / "api-scans.db").resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _repo() -> SQLiteRepository:
    if _repository is None:
        raise RuntimeError("API repository is not initialized")
    return _repository


def _load_infra() -> tuple:
    global _cats, _ets, _cr, _rules_by_cat
    if _cats is None:
        _cats = CategoryRegistry.load(_PROJECT_ROOT / "registries" / "categories.yaml")
        _ets = EntityTypeRegistry.load(_PROJECT_ROOT / "registries" / "entity_types.yaml")
        _cr = ComplianceRegistry.load(_PROJECT_ROOT / "compliance")
        _rules_by_cat = load_rules(_PROJECT_ROOT / "rules", _cats, _ets, _cr)
    return _cats, _ets, _cr, _rules_by_cat


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _repository
    _load_infra()
    _repository = SQLiteRepository(_api_db_path())
    _repository.initialize()
    try:
        yield
    finally:
        if _repository is not None:
            _repository.close()
            _repository = None


app = FastAPI(
    title="SAP Security Posture Analyzer",
    version=__version__,
    lifespan=lifespan,
)

# Mount static files
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    api_key = os.environ.get("SAP_SECURITY_ANALYZER_API_KEY", "")
    if api_key and request.url.path.startswith("/api/"):
        supplied = request.headers.get("X-API-Key", "")
        if not supplied or not __import__("hmac").compare_digest(supplied, api_key):
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid or missing API key", "request_id": request_id},
                headers={"X-Request-ID": request_id},
            )

    try:
        limit = max(1, int(os.environ.get("SAP_SECURITY_ANALYZER_RATE_LIMIT_PER_MINUTE", "120")))
    except ValueError:
        limit = 120
    client = request.client.host if request.client else "unknown"
    window = _rate_windows[client]
    now = time.monotonic()
    while window and now - window[0] > 60:
        window.popleft()
    if len(window) >= limit:
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded", "request_id": request_id},
            headers={"Retry-After": "60", "X-Request-ID": request_id},
        )
    window.append(now)

    started = time.perf_counter()
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
    _request_metrics["requests_total"] += 1
    _request_metrics[f"status_{response.status_code}"] += 1
    _request_metrics[f"method_{request.method}"] += 1
    logger.info(
        "request method=%s path=%s status=%s duration_ms=%.1f request_id=%s",
        request.method, request.url.path, response.status_code,
        (time.perf_counter() - started) * 1000, request_id,
    )
    return response




# ---------------------------------------------------------------------------
# Safe upload handling
# ---------------------------------------------------------------------------

MAX_UPLOAD_FILES = 20
MAX_TOTAL_UPLOAD_BYTES = 200 * 1024 * 1024
_ALLOWED_UPLOAD_SUFFIXES = {".xlsx", ".xls", ".csv", ".tsv", ".json"}


async def _read_upload_limited(upload: UploadFile) -> bytes:
    """Read an upload without accepting an unbounded request body."""
    suffix = Path(upload.filename or "").suffix.lower()
    if suffix not in _ALLOWED_UPLOAD_SUFFIXES:
        raise HTTPException(status_code=415, detail=f"Unsupported file type: {suffix or 'unknown'}")

    content = bytearray()
    while chunk := await upload.read(1024 * 1024):
        content.extend(chunk)
        if len(content) > MAX_INPUT_FILE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"{upload.filename} exceeds the {MAX_INPUT_FILE_BYTES // (1024 * 1024)} MiB limit",
            )
    return bytes(content)


def _validate_upload_count(files: list[UploadFile]) -> None:
    if len(files) > MAX_UPLOAD_FILES:
        raise HTTPException(
            status_code=413,
            detail=f"Too many files: {len(files)} supplied, limit is {MAX_UPLOAD_FILES}",
        )


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def serve_spa():
    """Serve the single-page application shell."""
    html_path = _TEMPLATES_DIR / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


@app.get("/api/health")
async def health():
    """Return a non-sensitive liveness/readiness response."""
    repository_ready = _repository is not None
    return {
        "status": "ok" if repository_ready else "degraded",
        "version": __version__,
        "repository_ready": repository_ready,
        "rules_loaded": _rules_by_cat is not None,
    }


@app.get("/api/metrics")
async def metrics():
    """Return bounded process-local operational counters."""
    return {
        "requests": dict(_request_metrics),
        "cached_reports": len(_scan_store),
        "rate_limit_clients": len(_rate_windows),
    }


@app.get("/api/info")
async def get_info():
    """Return tool capabilities and metadata."""
    cats, ets, cr, rules_by_cat = _load_infra()

    all_rules = []
    for cat_rules in rules_by_cat.values():
        all_rules.extend(cat_rules)

    severity_dist: dict[str, int] = Counter()
    for rule in all_rules:
        severity_dist[rule.severity.value] += 1

    return {
        "rules_count": len(all_rules),
        "analyzers": list(ANALYZER_CLASSES.keys()),
        "frameworks": cr.all_enabled_frameworks(),
        "tables_supported": len(ACCEPTED_TABLES),
        "severity_distribution": dict(severity_dist),
        "accepted_tables": {k: v for k, v in ACCEPTED_TABLES.items()},
        "category_labels": CATEGORY_LABELS,
        "category_descriptions": CATEGORY_DESCRIPTIONS,
    }


@app.get("/api/details")
async def get_details():
    """Return full detail lists for rules, analyzers, frameworks, and tables."""
    cats, ets, cr, rules_by_cat = _load_infra()

    # Rules — grouped by category, each with severity + title
    rules_out = []
    for cat_id, cat_rules in rules_by_cat.items():
        for rule in cat_rules:
            rules_out.append({
                "id": rule.id,
                "title": rule.title,
                "severity": rule.severity.value,
                "category": cat_id,
                "category_label": CATEGORY_LABELS.get(cat_id, cat_id),
                "description": rule.description,
                "required_tables": list(rule.required_tables),
            })
    rules_out.sort(key=lambda r: r["id"])

    # Analyzers
    analyzers_out = []
    for name, cls in ANALYZER_CLASSES.items():
        analyzer_instance = cls(rules=rules_by_cat.get(name, []))
        required = []
        try:
            required = analyzer_instance.required_tables
        except Exception:
            pass
        analyzers_out.append({
            "id": name,
            "label": CATEGORY_LABELS.get(name, name),
            "description": CATEGORY_DESCRIPTIONS.get(name, ""),
            "rules_count": len(rules_by_cat.get(name, [])),
            "required_tables": required,
        })

    # Frameworks
    frameworks_out = []
    for fw_id in cr.all_enabled_frameworks():
        catalog = cr.get_catalog(fw_id)
        if catalog:
            frameworks_out.append({
                "id": fw_id,
                "name": catalog.name,
                "version": catalog.version,
                "total_controls": catalog.total_controls,
                "applicable_controls": catalog.applicable_count,
            })

    # Tables
    tables_out = []
    for table, desc in ACCEPTED_TABLES.items():
        tables_out.append({
            "name": table,
            "description": desc,
        })

    return {
        "rules": rules_out,
        "analyzers": analyzers_out,
        "frameworks": frameworks_out,
        "tables": tables_out,
    }


@app.post("/api/detect")
async def detect_files(files: list[UploadFile] = File(...)):
    """Detect which SAP table each uploaded file represents."""
    _validate_upload_count(files)
    results = []
    total_bytes = 0
    for uf in files:
        raw = await _read_upload_limited(uf)
        total_bytes += len(raw)
        if total_bytes > MAX_TOTAL_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Combined upload exceeds 200 MiB limit")
        buf = io.BytesIO(raw)
        suffix = Path(uf.filename or "").suffix.lower()

        # JSON files → system parameters
        if suffix == ".json":
            try:
                buf.seek(0)
                data = json.load(buf)
                from sap_security_analyzer.parsers.normalizer import normalize_parameters_json
                params = normalize_parameters_json(data)
                results.append({
                    "filename": uf.filename,
                    "table": "SYSTEM_PARAMS",
                    "tier": "filename",
                    "confidence": 1.0,
                    "description": f"System Parameters ({len(params)} parameters)",
                })
            except Exception as e:
                results.append({
                    "filename": uf.filename,
                    "table": None,
                    "tier": "unknown",
                    "confidence": 0.0,
                    "description": f"Failed to parse JSON: {e}",
                })
            continue

        # Excel/CSV → table detection
        table_name, tier, cls_result = identify_table(uf.filename, file_buffer=buf)

        confidence = {
            "filename": 1.0,
            "se16": 0.95,
            "heuristic": 0.80,
            "content_auto": 0.85,
            "content_ambiguous": 0.55,
            "unknown": 0.0,
        }.get(tier, 0.0)

        description = ""
        if table_name:
            description = ACCEPTED_TABLES.get(table_name, "")
            if table_name == "SYSTEM_PARAMS":
                description = "System Profile Parameters"

        results.append({
            "filename": uf.filename,
            "table": table_name,
            "tier": tier,
            "confidence": confidence,
            "description": description,
        })

    return {"files": results}


@app.post("/api/scan")
async def run_scan(
    files: list[UploadFile] = File(...),
    overrides: str = Form(default="{}"),
    source_system: str = Form(default=""),
    client: str = Form(default=""),
):
    """Run a full security scan on uploaded files.

    ``overrides`` is a JSON string mapping filename → forced table name,
    for cases where auto-detect was wrong or ambiguous.
    """
    cats, ets, cr, rules_by_cat = _load_infra()
    _validate_upload_count(files)

    try:
        parsed_overrides = json.loads(overrides)
        if not isinstance(parsed_overrides, dict):
            raise ValueError("overrides must be a JSON object")
        override_map: dict[str, str] = {
            str(name): str(table) for name, table in parsed_overrides.items()
        }
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid overrides: {exc}") from exc

    table_map: dict[str, io.BytesIO] = {}
    classification_map: dict[str, Any] = {}
    source_names: dict[str, str] = {}
    json_params = None
    json_params_raw: bytes | None = None
    json_params_name = "system_params.json"
    total_bytes = 0

    for uf in files:
        raw = await _read_upload_limited(uf)
        total_bytes += len(raw)
        if total_bytes > MAX_TOTAL_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Combined upload exceeds 200 MiB limit")
        buf = io.BytesIO(raw)
        suffix = Path(uf.filename or "").suffix.lower()

        # Check for user override
        forced_table = override_map.get(uf.filename)

        if suffix == ".json":
            try:
                buf.seek(0)
                data = json.load(buf)
                from sap_security_analyzer.parsers.normalizer import normalize_parameters_json
                json_params = normalize_parameters_json(data)
                json_params_raw = raw
                json_params_name = uf.filename or "system_params.json"
            except Exception as e:
                logger.warning("Failed to parse JSON %s: %s", uf.filename, e)
            continue

        if forced_table:
            forced_table = forced_table.upper()
            if forced_table not in ACCEPTED_TABLES and forced_table != "SYSTEM_PARAMS":
                raise HTTPException(status_code=400, detail=f"Unsupported table override: {forced_table}")
            if forced_table in table_map:
                raise HTTPException(status_code=400, detail=f"Duplicate upload for table {forced_table}")
            buf.seek(0)
            table_map[forced_table] = buf
            source_names[forced_table] = uf.filename or forced_table
        else:
            table_name, tier, cls_result = identify_table(uf.filename, file_buffer=buf)
            buf.seek(0)
            if table_name:
                if table_name in table_map:
                    raise HTTPException(status_code=400, detail=f"Duplicate upload for table {table_name}")
                table_map[table_name] = buf
                source_names[table_name] = uf.filename or table_name
                if cls_result:
                    classification_map[table_name] = cls_result

    if not table_map and json_params is None:
        raise HTTPException(status_code=400, detail="No recognized files uploaded")

    # Build DataStore and run scan
    store = DataStore.load_from_uploaded_files(
        table_map or {},
        system_params=json_params,
        classification_results=classification_map,
        source_names=source_names,
        system_params_source_name=json_params_name,
        system_params_raw_bytes=json_params_raw,
        source_system=source_system.strip()[:100],
        client=client.strip()[:10],
    )
    meta = store.snapshot_metadata
    manifest = build_manifest(
        "web_upload",
        store,
        source_system=store.source_context.get("source_system", ""),
        client=store.source_context.get("client", ""),
        metadata={"uploaded_files": len(files)},
    )
    scan, findings, groups = run_scan_on_store(
        store,
        cr,
        rules_by_cat,
        label="Web scan",
        repository=_repo(),
        connector_manifest=manifest.to_dict(),
    )

    # Store results for report download
    _scan_store[scan.scan_id] = {
        "scan": scan,
        "findings": findings,
        "groups": groups,
    }
    while len(_scan_store) > 20:
        _scan_store.pop(next(iter(_scan_store)))

    severity_counts = Counter(f.severity.value for f in findings)
    category_counts = Counter(f.category for f in findings)

    # Build response
    response = {
        "scan": {
            "scan_id": scan.scan_id,
            "status": scan.status.value,
            "started_at": scan.started_at.isoformat(),
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "findings_summary": scan.findings_summary,
        },
        "snapshot": {
            "tables_present": meta.tables_present if meta else [],
            "tables_missing": meta.tables_missing if meta else [],
            "row_counts": meta.row_counts if meta else {},
            "warnings": meta.warnings if meta else [],
        },
        "groups": [
            {
                "rule_id": g.rule_id,
                "rule_title": g.rule_title,
                "severity": g.severity.value,
                "category": g.category,
                "subcategory": g.subcategory,
                "total_count": g.total_count,
                "remediation_summary": g.remediation_summary,
                "findings": [
                    {
                        "finding_id": f.finding_id,
                        "entity_type": f.subject.entity_type,
                        "entity_id": f.subject.entity_id,
                        "entity_name": f.subject.entity_name,
                        "title": f.title,
                        "facts": f.evidence.facts,
                        "risk": {
                            "score": f.risk.score,
                            "priority": f.risk.priority,
                            "band": f.risk.band,
                            "confidence": f.risk.confidence,
                            "factors": list(f.risk.factors),
                        },
                        "compliance_controls": [
                            {
                                "framework": c.framework,
                                "control_id": c.control_id,
                                "control_name": c.control_name,
                            }
                            for c in f.compliance.controls
                        ],
                    }
                    for f in findings
                    if f.rule_id == g.rule_id
                ],
            }
            for g in groups
        ],
        "compliance": scan.findings_summary.get("compliance", {}),
    }

    return response


class WorkflowUpdate(BaseModel):
    actor: str = Field(min_length=1, max_length=200)
    state: LifecycleState | None = None
    owner: str | None = Field(default=None, max_length=200)
    due_date: str | None = None
    ticket_reference: str | None = Field(default=None, max_length=500)
    mitigation: str | None = Field(default=None, max_length=5000)
    exception_justification: str | None = Field(default=None, max_length=5000)
    exception_expires_at: str | None = None
    approved_by: str | None = Field(default=None, max_length=200)
    resolution_verified: bool = False
    note: str | None = Field(default=None, max_length=5000)


@app.get("/api/scans")
async def list_scans(limit: int = 25):
    limit = max(1, min(limit, 100))
    return {
        "scans": [
            {
                "scan_id": scan.scan_id,
                "started_at": scan.started_at.isoformat(),
                "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
                "status": scan.status.value,
                "source_label": scan.source_label,
                "summary": scan.findings_summary,
            }
            for scan in _repo().list_scans(limit=limit)
        ]
    }


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str):
    scan = _repo().get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    findings = _repo().get_findings_for_scan(scan_id)
    return {
        "scan": {
            "scan_id": scan.scan_id,
            "status": scan.status.value,
            "started_at": scan.started_at.isoformat(),
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "input_fingerprint": scan.input_fingerprint,
            "source_label": scan.source_label,
            "summary": scan.findings_summary,
        },
        "findings": [finding.to_dict() for finding in findings],
    }


@app.get("/api/findings/{finding_id}")
async def get_finding(finding_id: str):
    finding = _repo().get_finding(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {
        "finding": finding.to_dict(),
        "workflow_events": _repo().get_workflow_events(finding_id),
    }


@app.patch("/api/findings/{finding_id}/workflow")
async def update_finding_workflow(finding_id: str, update: WorkflowUpdate):
    try:
        finding = _repo().update_workflow(
            finding_id,
            update.actor,
            state=update.state.value if update.state else None,
            owner=update.owner,
            due_date=update.due_date,
            ticket_reference=update.ticket_reference,
            mitigation=update.mitigation,
            exception_justification=update.exception_justification,
            exception_expires_at=update.exception_expires_at,
            approved_by=update.approved_by,
            resolution_verified=update.resolution_verified,
            note=update.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        "finding": finding.to_dict(),
        "workflow_events": _repo().get_workflow_events(finding_id),
    }


@app.get("/api/report/{scan_id}")
async def download_report(scan_id: str):
    """Download the PDF report for a completed scan."""
    cats, ets, cr, rules_by_cat = _load_infra()

    stored = _scan_store.get(scan_id)
    if stored:
        scan = stored["scan"]
        findings = stored["findings"]
        groups = stored["groups"]
    else:
        scan = _repo().get_scan(scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        findings = _repo().get_findings_for_scan(scan_id)
        groups = group_findings_by_rule(findings)

    pdf_bytes = generate_pdf_report(
        scan,
        findings,
        groups,
        cr,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="sap_security_report_{scan_id[:8]}.pdf"'},
    )
