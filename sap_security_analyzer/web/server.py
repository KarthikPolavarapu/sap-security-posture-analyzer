"""FastAPI backend for the SAP Security Posture Analyzer SPA."""

from __future__ import annotations

import io
import json
import logging
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, UploadFile, Form, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

logger = logging.getLogger(__name__)

# Project paths
_HERE = Path(__file__).parent
_PROJECT_ROOT = _HERE.parent.parent
_TEMPLATES_DIR = _HERE / "templates"
_STATIC_DIR = _HERE / "static"

# Reuse constants from dashboard
from sap_security_analyzer.dashboard.app import (
    ACCEPTED_TABLES,
    ANALYZER_CLASSES,
    CATEGORY_LABELS,
    CATEGORY_DESCRIPTIONS,
    SEVERITY_COLORS,
    _identify_table,
    run_scan_on_store,
)
from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.engine.rule_loader import load_rules
from sap_security_analyzer.model.finding import Finding
from sap_security_analyzer.model.finding_group import group_findings_by_rule
from sap_security_analyzer.model.registry import CategoryRegistry, EntityTypeRegistry
from sap_security_analyzer.parsers.data_store import DataStore
from sap_security_analyzer.reporting.html_report import generate_html_report, generate_pdf_report

# ---------------------------------------------------------------------------
# Infrastructure (loaded once at startup)
# ---------------------------------------------------------------------------

_cats: CategoryRegistry | None = None
_ets: EntityTypeRegistry | None = None
_cr: ComplianceRegistry | None = None
_rules_by_cat: dict[str, list] | None = None

# In-memory scan result store (single-user; no persistence needed)
_scan_store: dict[str, dict[str, Any]] = {}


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

app = FastAPI(title="SAP Security Posture Analyzer", version="1.0.0")

# Mount static files
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


@app.on_event("startup")
async def startup():
    _load_infra()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def serve_spa():
    """Serve the single-page application shell."""
    html_path = _TEMPLATES_DIR / "index.html"
    return HTMLResponse(content=html_path.read_text(encoding="utf-8"))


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
            required = analyzer_instance.required_tables()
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
    results = []
    for uf in files:
        raw = await uf.read()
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
        table_name, tier, cls_result = _identify_table(uf.filename, file_buffer=buf)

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
):
    """Run a full security scan on uploaded files.

    ``overrides`` is a JSON string mapping filename → forced table name,
    for cases where auto-detect was wrong or ambiguous.
    """
    cats, ets, cr, rules_by_cat = _load_infra()

    try:
        override_map: dict[str, str] = json.loads(overrides)
    except (json.JSONDecodeError, TypeError):
        override_map = {}

    table_map: dict[str, io.BytesIO] = {}
    classification_map: dict[str, Any] = {}
    json_params = None

    for uf in files:
        raw = await uf.read()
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
            except Exception as e:
                logger.warning("Failed to parse JSON %s: %s", uf.filename, e)
            continue

        if forced_table:
            buf.seek(0)
            table_map[forced_table] = buf
        else:
            table_name, tier, cls_result = _identify_table(uf.filename, file_buffer=buf)
            buf.seek(0)
            if table_name:
                table_map[table_name] = buf
                if cls_result:
                    classification_map[table_name] = cls_result

    if not table_map and json_params is None:
        raise HTTPException(status_code=400, detail="No recognized files uploaded")

    # Build DataStore and run scan
    store = DataStore.load_from_uploaded_files(
        table_map or {},
        system_params=json_params,
        classification_results=classification_map,
    )
    meta = store.snapshot_metadata
    scan, findings, groups = run_scan_on_store(
        store, cats, ets, cr, rules_by_cat, label="Web scan"
    )

    # Store results for report download
    _scan_store[scan.scan_id] = {
        "scan": scan,
        "findings": findings,
        "groups": groups,
    }

    severity_counts = Counter(f.severity.value for f in findings)
    category_counts = Counter(f.category for f in findings)

    # Build response
    response = {
        "scan": {
            "scan_id": scan.scan_id,
            "status": scan.status.value,
            "started_at": scan.started_at.isoformat(),
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
            "findings_summary": {
                "total": len(findings),
                "by_severity": dict(severity_counts),
                "by_category": dict(category_counts),
            },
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
        "compliance": _build_compliance_response(findings, cr),
    }

    return response


@app.get("/api/report/{scan_id}")
async def download_report(scan_id: str):
    """Download the PDF report for a completed scan."""
    cats, ets, cr, rules_by_cat = _load_infra()

    stored = _scan_store.get(scan_id)
    if not stored:
        raise HTTPException(status_code=404, detail="Scan not found")

    pdf_bytes = generate_pdf_report(
        stored["scan"],
        stored["findings"],
        stored["groups"],
        cr,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="sap_security_report_{scan_id[:8]}.pdf"'},
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_compliance_response(
    findings: list[Finding],
    cr: ComplianceRegistry,
) -> dict[str, Any]:
    """Build the compliance section of the scan response."""
    result = {}

    for fw_id in cr.all_enabled_frameworks():
        catalog = cr.get_catalog(fw_id)
        if not catalog:
            continue

        # Map control_id → findings that reference it
        control_findings: dict[str, list[Finding]] = {}
        for f in findings:
            for c in f.compliance.controls:
                if c.framework == fw_id:
                    control_findings.setdefault(c.control_id, []).append(f)

        applicable = catalog.applicable_controls
        pass_count = 0
        fail_count = 0
        untested_count = 0
        controls_out = []

        for ctrl in applicable:
            ctrl_findings = control_findings.get(ctrl.id, [])
            if not ctrl_findings:
                # No findings reference this control → untested (no rule maps to it)
                if ctrl.id in control_findings:
                    status = "pass"
                    pass_count += 1
                else:
                    status = "untested"
                    untested_count += 1
            else:
                open_findings = [
                    f for f in ctrl_findings
                    if f.lifecycle.state.value in ("open", "acknowledged", "in_progress")
                ]
                if open_findings:
                    status = "fail"
                    fail_count += 1
                else:
                    status = "pass"
                    pass_count += 1

            controls_out.append({
                "id": ctrl.id,
                "name": ctrl.name,
                "category": ctrl.category,
                "status": status,
                "finding_count": len(ctrl_findings),
            })

        mapped = pass_count + fail_count
        score = (pass_count / mapped * 100) if mapped > 0 else 0.0

        result[fw_id] = {
            "name": catalog.name,
            "version": catalog.version,
            "total_applicable": len(applicable),
            "tested": mapped,
            "passed": pass_count,
            "failed": fail_count,
            "untested": untested_count,
            "score": round(score, 1),
            "controls": controls_out,
        }

    return result
