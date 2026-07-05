"""Streamlit dashboard for the SAP Security Posture Analyzer."""

from __future__ import annotations

import io
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path

import plotly.graph_objects as go
import streamlit as st

# Ensure project root is on path
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.engine.rule_loader import load_rules
from sap_security_analyzer.engine.scanner import ScanEngine
from sap_security_analyzer.model.enums import Severity
from sap_security_analyzer.model.finding import Finding
from sap_security_analyzer.model.finding_group import FindingGroup, group_findings_by_rule
from sap_security_analyzer.model.registry import CategoryRegistry, EntityTypeRegistry
from sap_security_analyzer.parsers.data_store import DataStore
from sap_security_analyzer.persistence.repository import SQLiteRepository
from sap_security_analyzer.reporting.html_report import generate_html_report

from sap_security_analyzer.analyzers.user_security import UserSecurityAnalyzer
from sap_security_analyzer.analyzers.sod_analyzer import SoDAnalyzer
from sap_security_analyzer.analyzers.critical_access import CriticalAccessAnalyzer
from sap_security_analyzer.analyzers.role_design import RoleDesignAnalyzer
from sap_security_analyzer.analyzers.system_config import SystemConfigAnalyzer

ANALYZER_CLASSES = {
    "user_security": UserSecurityAnalyzer,
    "sod": SoDAnalyzer,
    "critical_access": CriticalAccessAnalyzer,
    "role_design": RoleDesignAnalyzer,
    "system_config": SystemConfigAnalyzer,
}

SEVERITY_COLORS = {
    "critical": "#dc3545",
    "high": "#fd7e14",
    "medium": "#ffc107",
    "low": "#28a745",
    "info": "#6c757d",
}

# Human-readable category names
CATEGORY_LABELS = {
    "user_security": "User Security",
    "sod": "SoD Conflicts",
    "critical_access": "Critical Access",
    "role_design": "Role Design",
    "system_config": "System Config",
}

# What each category means in plain English
CATEGORY_DESCRIPTIONS = {
    "user_security": "User account risks: default accounts left unlocked, dormant accounts, users with SUPER group, accounts that never logged in",
    "sod": "Segregation of Duties violations: users who have conflicting roles (e.g. can both create a purchase order AND approve it)",
    "critical_access": "Users or roles with access to critical transactions (SE38, SU01, PFCG, SM49...) or dangerous authorization objects (S_DEVELOP, S_TABU_DIS)",
    "role_design": "Roles that are over-provisioned (too many transactions) or over-shared (assigned to too many users)",
    "system_config": "SAP system parameter settings that don't meet security baselines (password length, lockout thresholds, etc.)",
}

# Known SAP table names we accept for upload
ACCEPTED_TABLES = {
    "USR02": "User Master (accounts, lock status, login dates)",
    "AGR_USERS": "Role-to-User Assignments",
    "AGR_1251": "Authorization Values in Roles",
    "AGR_TCODES": "Transaction-to-Role Assignments",
    "AGR_DEFINE": "Role Definitions",
    "AGR_AGRS": "Composite Role Hierarchy",
    "USR41": "User Last Login Details",
    "USH02": "User Change History",
    "USR40": "Password Exclusion List",
    "USOBT_C": "Auth Object Check Indicators (customer)",
    "USOBX_C": "Auth Object Transaction Assignments (customer)",
    "TSTC": "Transaction Code Catalog",
    "TSTCT": "Transaction Code Descriptions",
}

st.set_page_config(
    page_title="SAP Security Posture Analyzer",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def load_infrastructure():
    """Load registries and compliance — cached across reruns."""
    root = project_root
    cats = CategoryRegistry.load(root / "registries" / "categories.yaml")
    ets = EntityTypeRegistry.load(root / "registries" / "entity_types.yaml")
    cr = ComplianceRegistry.load(root / "compliance")
    rules = load_rules(root / "rules", cats, ets, cr)
    return cats, ets, cr, rules


def _identify_table(
    filename: str,
    file_buffer: io.BytesIO | None = None,
) -> tuple[str | None, str, "ClassificationResult | None"]:
    """Identify which SAP table a file represents.

    Returns (table_name, detection_tier, classification_result).
    detection_tier: "filename", "se16", "heuristic", "content_auto",
                    "content_ambiguous", or "unknown".
    classification_result: populated only for content-classified files.
    """
    from sap_security_analyzer.parsers.content_classifier import (
        ClassificationResult,
        classify_dataframe,
    )
    from sap_security_analyzer.parsers.column_mapper import map_columns

    stem = Path(filename).stem.upper()

    # 1. Exact match
    if stem in ACCEPTED_TABLES:
        return stem, "filename", None

    # 2. Table name in filename
    for table in ACCEPTED_TABLES:
        if table in stem:
            return table, "filename", None

    # 3-4. SE16 metadata + column-header heuristic via shared function
    if file_buffer is not None:
        from sap_security_analyzer.parsers.excel_parser import (
            detect_table_name,
            identify_table_from_file,
            parse_excel,
        )

        file_buffer.seek(0)
        detected = detect_table_name(file_buffer)
        file_buffer.seek(0)
        if detected and detected in ACCEPTED_TABLES:
            return detected, "se16", None

        # Write to temp file for deeper detection
        suffix = Path(filename).suffix or ".xlsx"
        try:
            with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
                file_buffer.seek(0)
                tmp.write(file_buffer.read())
                tmp_path = Path(tmp.name)
            file_buffer.seek(0)

            # Try column-header heuristic first (layer 4 only)
            from sap_security_analyzer.parsers.excel_parser import TABLE_SIGNATURES
            import openpyxl

            try:
                wb = openpyxl.load_workbook(str(tmp_path), read_only=True)
                ws = wb.active
                rows = list(ws.iter_rows(values_only=True, max_row=7))
                wb.close()
                all_values = set()
                for row in rows:
                    for cell in row:
                        if cell:
                            all_values.add(str(cell).strip().upper())
                best_match = None
                best_score = 0
                for table, sig_cols in TABLE_SIGNATURES.items():
                    matched = sig_cols & all_values
                    score = len(matched) / len(sig_cols)
                    if score > best_score and score >= 0.5:
                        best_score = score
                        best_match = table
                if best_match:
                    tmp_path.unlink(missing_ok=True)
                    return best_match, "heuristic", None
            except Exception:
                pass

            # 5. Content-based classification
            try:
                df = parse_excel(tmp_path)
                results = classify_dataframe(df)
                tmp_path.unlink(missing_ok=True)

                if results:
                    best = results[0]
                    table = best.canonical_table
                    if table in ACCEPTED_TABLES or table == "SYSTEM_PARAMS":
                        if best.tier == "auto_accept":
                            return table, "content_auto", best
                        elif best.tier == "ambiguous":
                            return table, "content_ambiguous", best
            except Exception:
                tmp_path.unlink(missing_ok=True)

        except Exception:
            pass

    return None, "unknown", None


def run_scan_on_store(store: DataStore, cats, ets, cr, rules_by_cat, label: str = ""):
    """Run a fresh scan on a DataStore and return (scan, findings, groups, store)."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "scan.db"
        repo = SQLiteRepository(db_path)
        repo.initialize()

        analyzers = []
        for name, cls in ANALYZER_CLASSES.items():
            rules = rules_by_cat.get(name, [])
            analyzers.append(cls(rules=rules))

        engine = ScanEngine(analyzers, repo, cr)
        scan = engine.run_scan(store, source_label=label)
        findings = repo.get_findings_for_scan(scan.scan_id)
        groups = group_findings_by_rule(findings)
        repo.close()

    return scan, findings, groups


def _run_and_store(store, cats, ets, cr, rules_by_cat, label):
    """Run scan, store results in session state, rerun."""
    meta = store.snapshot_metadata
    scan, findings, groups = run_scan_on_store(
        store, cats, ets, cr, rules_by_cat, label=label
    )
    st.session_state.scan_results = (scan, findings, groups)
    st.session_state.scan_meta = meta
    st.rerun()


def render_upload_page(cats, ets, cr, rules_by_cat):
    """Render the file upload landing page."""
    st.title("SAP Security Posture Analyzer")
    st.markdown(
        "Automated security assessment for SAP systems. "
        "Upload your SAP SE16 data exports to scan them for security risks."
    )

    st.markdown("---")

    # --- File Upload ---
    col_upload, col_info = st.columns([3, 2])

    with col_upload:
        st.subheader("Upload SAP Security Data")
        st.markdown(
            "Upload any SAP security data files — SE16 exports, SUIM reports, "
            "RSPARAM output, or custom extracts. The tool auto-detects what each "
            "file contains by analyzing column names and values."
        )

        uploaded_files = st.file_uploader(
            "Drop SAP data files here",
            type=["xlsx", "xls", "csv", "json"],
            accept_multiple_files=True,
            help="Auto-detects: user master, role assignments, authorizations, "
                 "transactions, role hierarchy, system parameters, and more",
        )

        params_file = None  # JSON files handled inline via content classifier

        scan_label = st.text_input(
            "Scan label (optional)",
            placeholder="e.g. Production T3X — April 2026",
        )

    with col_info:
        st.subheader("What To Upload")
        st.markdown(
            "Upload SAP data exports from SE16, SUIM, RSPARAM, or custom reports. "
            "Files are **auto-detected** by their content — no special naming needed. "
            "Upload **more data for broader coverage**:"
        )
        st.markdown(
            "| Data Needed | What Gets Analyzed |\n"
            "|-------------|--------------------|\n"
            "| **User accounts** (USR02) | Default users, dormant accounts, lock status |\n"
            "| + **Role assignments** (AGR_USERS) | SUPER group users, over-shared roles |\n"
            "| + **Transactions** (AGR_TCODES) | SoD conflicts, critical transaction access |\n"
            "| + **Authorizations** (AGR_1251) | Critical auth objects (S_DEVELOP, S_TABU_DIS) |\n"
            "| + **System params** (JSON/CSV) | Password policy, lockout, audit settings |"
        )
        st.markdown("---")
        st.markdown("**Recognized data types:**")
        for table, description in ACCEPTED_TABLES.items():
            st.caption(f"**{table}** — {description}")
        st.caption("**SYSTEM_PARAMS** — System profile parameters (JSON or CSV)")

    # --- Show detected files & run button ---
    if uploaded_files:
        st.markdown("---")

        table_map: dict[str, io.BytesIO] = {}
        classification_map: dict[str, "ClassificationResult"] = {}
        unrecognized = []
        json_params = None

        # Domain name -> human description for display
        _DOMAIN_DESCRIPTIONS = {
            "USR02": "User Master Data",
            "AGR_USERS": "Role-to-User Assignments",
            "AGR_1251": "Authorization Values",
            "AGR_TCODES": "Transaction-to-Role Assignments",
            "AGR_DEFINE": "Role Definitions",
            "AGR_AGRS": "Composite Role Hierarchy",
            "SYSTEM_PARAMS": "System Parameters",
        }

        for uf in uploaded_files:
            raw_bytes = uf.read()
            buf = io.BytesIO(raw_bytes)
            suffix = Path(uf.name).suffix.lower()
            import sys; print(f"[DEBUG] Processing upload: {uf.name} ({len(raw_bytes)} bytes, suffix={suffix})", file=sys.stderr)

            # Handle JSON files as system parameters directly
            if suffix == ".json":
                try:
                    buf.seek(0)
                    data = json.load(buf)
                    from sap_security_analyzer.parsers.normalizer import normalize_parameters_json
                    json_params = normalize_parameters_json(data)
                    st.markdown(
                        f"**{uf.name}** — Detected as **System Parameters** "
                        f"({len(json_params)} parameters)"
                    )
                    import sys; print(f"[DEBUG] -> JSON params: {len(json_params)} loaded", file=sys.stderr)
                except Exception as e:
                    st.error(f"Failed to parse {uf.name}: {e}")
                    import sys; print(f"[DEBUG] -> JSON parse error: {e}", file=sys.stderr)
                continue

            # Auto-detect table
            table_name, tier, cls_result = _identify_table(uf.name, file_buffer=buf)
            buf.seek(0)
            import sys; print(f"[DEBUG] -> Detected: table={table_name}, tier={tier}", file=sys.stderr)

            # Override dropdown for ambiguous or user choice
            override_key = f"override_{uf.name}"
            override_options = ["Auto-detect"] + list(ACCEPTED_TABLES.keys()) + ["SYSTEM_PARAMS"]

            if table_name and tier in ("filename", "se16", "heuristic", "content_auto"):
                desc = _DOMAIN_DESCRIPTIONS.get(table_name, ACCEPTED_TABLES.get(table_name, ""))
                st.markdown(f"**{uf.name}** — Detected as **{desc}** (`{table_name}`)")
                table_map[table_name] = buf
                if cls_result:
                    classification_map[table_name] = cls_result

            elif table_name and tier == "content_ambiguous":
                desc = _DOMAIN_DESCRIPTIONS.get(table_name, ACCEPTED_TABLES.get(table_name, ""))
                st.warning(
                    f"**{uf.name}** — This looks like **{desc}** (`{table_name}`) "
                    f"but confidence is low. Is that correct?"
                )
                choice = st.selectbox(
                    f"Override detection for {uf.name}",
                    options=override_options,
                    index=0,
                    key=override_key,
                )
                if choice == "Auto-detect":
                    table_map[table_name] = buf
                    if cls_result:
                        classification_map[table_name] = cls_result
                else:
                    table_map[choice] = buf

            else:
                st.error(
                    f"**{uf.name}** — Could not identify this file. "
                    "You can manually select what it contains below."
                )
                choice = st.selectbox(
                    f"What does {uf.name} contain?",
                    options=override_options,
                    index=0,
                    key=override_key,
                )
                if choice != "Auto-detect":
                    table_map[choice] = buf
                else:
                    unrecognized.append(uf.name)

        if table_map:
            st.success(f"Ready to scan {len(table_map)} file(s)")

        if unrecognized:
            st.info(
                f"Skipping: {', '.join(unrecognized)} — "
                "select a table type from the dropdown to include."
            )

        import sys; print(f"[DEBUG] table_map keys: {list(table_map.keys())}, json_params: {json_params is not None}", file=sys.stderr)
        if table_map or json_params:
            if st.button("Run Security Scan", type="primary", use_container_width=True):
                # Verify buffers have data before returning
                for tname, tbuf in table_map.items():
                    tbuf.seek(0)
                    sz = len(tbuf.read())
                    tbuf.seek(0)
                    import sys; print(f"[DEBUG] Scan triggered — {tname}: {sz} bytes in buffer", file=sys.stderr)
                return table_map, json_params, scan_label, classification_map
    else:
        # No files uploaded — offer sample data as alternative
        st.markdown("---")
        sample_dir = project_root / "data"
        has_sample = (sample_dir / "exports").exists() and any((sample_dir / "exports").glob("*.xlsx"))

        if has_sample:
            sample_files = list((sample_dir / "exports").glob("*.xlsx"))
            tables_found = [f.stem.upper() for f in sample_files]
            st.markdown(
                f"**No files uploaded yet.** You can also try the included sample data "
                f"({', '.join(tables_found)}):"
            )
            if st.button("Run Demo Scan with Sample Data", use_container_width=True):
                with st.spinner("Running security scan on sample data..."):
                    store = DataStore.load_from_directory(sample_dir)
                    _run_and_store(store, cats, ets, cr, rules_by_cat, label="Sample data scan")

    return None, None, None, None


def _severity_icon(sev: str) -> str:
    """Return a colored circle for severity level."""
    icons = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "⚪"}
    return icons.get(sev, "⚪")


def main():
    cats, ets, cr, rules_by_cat = load_infrastructure()

    if "scan_results" not in st.session_state:
        st.session_state.scan_results = None
    if "scan_meta" not in st.session_state:
        st.session_state.scan_meta = None

    # Sidebar
    st.sidebar.title("SAP Security Posture")
    st.sidebar.markdown("---")

    if st.session_state.scan_results:
        if st.sidebar.button("New Scan", use_container_width=True):
            st.session_state.scan_results = None
            st.session_state.scan_meta = None
            st.rerun()

        scan, findings, groups = st.session_state.scan_results
        severity_counts = Counter(f.severity.value for f in findings)
        category_counts = Counter(f.category for f in findings)

        pages = ["Overview", "User Security", "SoD Conflicts", "Critical Access",
                 "Role Design", "System Config", "Compliance"]
        page = st.sidebar.radio("Navigate", pages)

        st.sidebar.markdown("---")
        st.sidebar.markdown(f"**Scan ID:** `{scan.scan_id[:8]}...`")
        st.sidebar.markdown(f"**Status:** {scan.status.value}")
        st.sidebar.markdown(f"**Total Findings:** {len(findings)}")
        if severity_counts.get("critical", 0):
            st.sidebar.markdown(f"🔴 **{severity_counts['critical']} Critical**")
        if severity_counts.get("high", 0):
            st.sidebar.markdown(f"🟠 **{severity_counts['high']} High**")

        # Download report
        st.sidebar.markdown("---")
        html_report = generate_html_report(scan, findings, groups, cr)
        st.sidebar.download_button(
            "Download HTML Report",
            data=html_report,
            file_name="sap_security_report.html",
            mime="text/html",
            use_container_width=True,
        )

        if page == "Overview":
            render_overview(scan, findings, groups, severity_counts, category_counts, cr)
        elif page == "Compliance":
            render_compliance(findings, cr)
        else:
            category_map = {
                "User Security": "user_security",
                "SoD Conflicts": "sod",
                "Critical Access": "critical_access",
                "Role Design": "role_design",
                "System Config": "system_config",
            }
            cat_id = category_map.get(page, "")
            render_category(cat_id, page, findings, groups)
    else:
        table_map, json_params, scan_label, classification_map = render_upload_page(
            cats, ets, cr, rules_by_cat,
        )

        if table_map or json_params:
            with st.spinner("Running security scan..."):
                store = DataStore.load_from_uploaded_files(
                    table_map or {},
                    system_params=json_params,
                    classification_results=classification_map,
                )
                meta = store.snapshot_metadata
                scan, findings, groups = run_scan_on_store(
                    store, cats, ets, cr, rules_by_cat, label=scan_label or ""
                )

            st.session_state.scan_results = (scan, findings, groups)
            st.session_state.scan_meta = meta
            st.rerun()


def render_overview(scan, findings, groups, severity_counts, category_counts, cr):
    st.title("Security Posture Overview")

    meta = st.session_state.scan_meta

    # --- How Your Files Feed Into The Analysis ---
    # Which SAP table feeds which analysis category
    TABLE_TO_CATEGORIES = {
        "USR02": ["user_security"],
        "AGR_USERS": ["user_security", "sod", "critical_access", "role_design"],
        "AGR_TCODES": ["sod", "critical_access", "role_design"],
        "AGR_1251": ["critical_access"],
        "AGR_DEFINE": ["role_design"],
        "AGR_AGRS": ["role_design"],
    }

    if meta and meta.tables_present:
        st.subheader("Input Data & Analysis Breakdown")
        st.markdown(
            "Your uploaded files are **combined into a single security scan**. "
            "Each file feeds different security checks. Here's what each contributed:"
        )

        breakdown_rows = []
        for table in meta.tables_present:
            rows_loaded = meta.row_counts.get(table, 0)
            fed_categories = TABLE_TO_CATEGORIES.get(table, [])
            fed_labels = [CATEGORY_LABELS.get(c, c) for c in fed_categories]
            # Count findings from those categories
            cat_finding_count = sum(
                1 for f in findings if f.category in fed_categories
            )
            breakdown_rows.append({
                "SAP Table": table,
                "Description": ACCEPTED_TABLES.get(table, ""),
                "Rows Loaded": f"{rows_loaded:,}",
                "Feeds Analysis": ", ".join(fed_labels) if fed_labels else "—",
            })

        st.dataframe(breakdown_rows, use_container_width=True, hide_index=True)

        # Per-category finding counts
        st.markdown("**Findings per analysis area:**")
        cat_cols = st.columns(len(CATEGORY_LABELS))
        for i, (cat_id, cat_label) in enumerate(CATEGORY_LABELS.items()):
            count = category_counts.get(cat_id, 0)
            cat_cols[i].metric(cat_label, count)

    st.markdown("---")

    # --- Summary Cards ---
    st.subheader("Severity Summary")
    cols = st.columns(5)
    cols[0].metric("Total Findings", len(findings))
    cols[1].metric("Critical", severity_counts.get("critical", 0), delta_color="inverse")
    cols[2].metric("High", severity_counts.get("high", 0), delta_color="inverse")
    cols[3].metric("Medium", severity_counts.get("medium", 0), delta_color="off")
    cols[4].metric("Low/Info", severity_counts.get("low", 0) + severity_counts.get("info", 0))

    # --- Executive Summary ---
    st.markdown("---")
    st.subheader("Executive Summary")

    critical_groups = [g for g in groups if g.severity.value == "critical"]
    high_groups = [g for g in groups if g.severity.value == "high"]

    if critical_groups:
        st.error("**Critical issues requiring immediate attention:**")
        for g in critical_groups:
            st.markdown(
                f"- 🔴 **{g.rule_title}** — {g.total_count} finding(s). "
                f"*{g.remediation_summary[:150]}*"
            )

    if high_groups:
        st.warning("**High-severity issues:**")
        for g in high_groups:
            st.markdown(
                f"- 🟠 **{g.rule_title}** — {g.total_count} finding(s). "
                f"*{g.remediation_summary[:150]}*"
            )

    if not critical_groups and not high_groups:
        st.success("No critical or high-severity findings detected.")

    # --- Charts ---
    st.markdown("---")
    col1, col2 = st.columns(2)

    with col1:
        labels = list(severity_counts.keys())
        values = list(severity_counts.values())
        colors = [SEVERITY_COLORS.get(l, "#999") for l in labels]
        fig = go.Figure(data=[go.Pie(
            labels=[l.upper() for l in labels], values=values,
            hole=0.4, marker=dict(colors=colors),
            textinfo="label+value",
        )])
        fig.update_layout(
            title="Findings by Severity",
            height=400, margin=dict(t=50, b=20, l=20, r=20),
            paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="white"),
        )
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        # Use human-readable category labels
        cat_labels = [CATEGORY_LABELS.get(k, k) for k in category_counts.keys()]
        fig = go.Figure(data=[go.Bar(
            x=cat_labels,
            y=list(category_counts.values()),
            marker_color="#58a6ff",
        )])
        fig.update_layout(
            title="Findings by Category",
            height=400, margin=dict(t=50, b=80, l=50, r=20),
            paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="white"),
            xaxis=dict(tickangle=-30),
        )
        st.plotly_chart(fig, use_container_width=True)

    # --- All Findings by Rule ---
    st.markdown("---")
    st.subheader("All Findings by Rule")

    for g in groups:
        sev = g.severity.value
        icon = _severity_icon(sev)
        cat_label = CATEGORY_LABELS.get(g.category, g.category)
        with st.expander(
            f"{icon} **{g.rule_id}** — {g.rule_title} ({g.total_count} findings) | {sev.upper()} | {cat_label}",
            expanded=False,
        ):
            st.markdown(f"**What this means:** {CATEGORY_DESCRIPTIONS.get(g.category, '')}")
            st.markdown(f"**How to fix:** {g.remediation_summary}")
            st.markdown("---")

            cat_findings = [f for f in findings if f.rule_id == g.rule_id]
            rows = []
            for f in cat_findings[:50]:
                rows.append({
                    "Entity": f.subject.entity_id,
                    "Type": f.subject.entity_type,
                    "Finding": f.title,
                })
            if rows:
                st.dataframe(rows, use_container_width=True)
            if len(cat_findings) > 50:
                st.caption(f"Showing 50 of {len(cat_findings)} findings. See full list in category page.")


def render_category(category_id, page_title, findings, groups):
    st.title(page_title)

    # Category explanation
    desc = CATEGORY_DESCRIPTIONS.get(category_id, "")
    if desc:
        st.markdown(f"*{desc}*")

    cat_findings = [f for f in findings if f.category == category_id]
    cat_groups = [g for g in groups if g.category == category_id]

    if not cat_findings:
        st.info(
            f"No findings in {page_title}. "
            "This could mean no issues were detected, or the required data tables were not loaded."
        )

        # Show what tables are needed
        table_hints = {
            "user_security": ["USR02"],
            "sod": ["AGR_USERS", "AGR_TCODES"],
            "critical_access": ["AGR_USERS", "AGR_TCODES", "AGR_1251"],
            "role_design": ["AGR_USERS", "AGR_TCODES"],
            "system_config": ["system_params.json"],
        }
        needed = table_hints.get(category_id, [])
        if needed:
            st.markdown(f"**Required data:** {', '.join(needed)}")
        return

    # Summary metrics
    severity_counts = Counter(f.severity.value for f in cat_findings)
    cols = st.columns(5)
    cols[0].metric("Total", len(cat_findings))
    cols[1].metric("Critical", severity_counts.get("critical", 0))
    cols[2].metric("High", severity_counts.get("high", 0))
    cols[3].metric("Medium", severity_counts.get("medium", 0))
    cols[4].metric("Low", severity_counts.get("low", 0))

    st.markdown("---")

    for g in cat_groups:
        sev = g.severity.value
        icon = _severity_icon(sev)
        with st.expander(
            f"{icon} **{g.rule_id}** — {g.rule_title} ({g.total_count} findings)",
            expanded=True,
        ):
            st.markdown(f"**Severity:** {sev.upper()} | **How to fix:** {g.remediation_summary}")
            st.markdown("---")

            rule_findings = [f for f in cat_findings if f.rule_id == g.rule_id]
            rows = []
            for f in rule_findings:
                facts = f.evidence.facts
                # Build a readable row with entity + key evidence facts
                row = {
                    "Entity": f.subject.entity_id,
                    "Finding": f.title,
                }
                # Add evidence facts with readable keys
                for k, v in list(facts.items())[:4]:
                    # Convert snake_case keys to Title Case
                    label = k.replace("_", " ").title()
                    row[label] = str(v)
                rows.append(row)

            st.dataframe(rows, use_container_width=True, height=min(500, 40 + 35 * len(rows)))


def render_compliance(findings, cr):
    st.title("Compliance Posture")
    st.markdown(
        "*Maps security findings to industry compliance frameworks. "
        "FAIL = open findings exist for that control. "
        "UNTESTED = no rule currently checks that control.*"
    )

    for fw_id in cr.all_enabled_frameworks():
        catalog = cr.get_catalog(fw_id)
        if not catalog:
            continue

        st.markdown("---")
        st.subheader(f"{catalog.name} v{catalog.version}")

        # Calculate per-control status
        control_findings: dict[str, list[Finding]] = {}
        for f in findings:
            for c in f.compliance.controls:
                if c.framework == fw_id:
                    control_findings.setdefault(c.control_id, []).append(f)

        applicable = catalog.applicable_controls
        pass_count = 0
        fail_count = 0
        untested_count = 0

        rows = []
        for ctrl in applicable:
            ctrl_findings = control_findings.get(ctrl.id, [])
            if not ctrl_findings:
                has_mapping = ctrl.id in control_findings
                if has_mapping:
                    status = "PASS"
                    pass_count += 1
                else:
                    status = "UNTESTED"
                    untested_count += 1
            else:
                open_findings = [
                    f for f in ctrl_findings
                    if f.lifecycle.state.value in ("open", "acknowledged", "in_progress")
                ]
                if open_findings:
                    status = "FAIL"
                    fail_count += 1
                else:
                    status = "PASS"
                    pass_count += 1

            status_icon = {"PASS": "🟢", "FAIL": "🔴", "UNTESTED": "⚪"}.get(status, "")
            rows.append({
                "Status": f"{status_icon} {status}",
                "Control": ctrl.id,
                "Name": ctrl.name,
                "Category": ctrl.category,
                "Findings": len(ctrl_findings),
            })

        mapped = pass_count + fail_count
        total_applicable = len(applicable)
        score = (pass_count / mapped * 100) if mapped > 0 else 0
        coverage = (mapped / total_applicable * 100) if total_applicable > 0 else 0

        cols = st.columns(4)
        cols[0].metric("Compliance Score", f"{score:.0f}%")
        cols[1].metric("Coverage", f"{coverage:.0f}%")
        cols[2].metric("Pass / Fail", f"{pass_count} / {fail_count}")
        cols[3].metric("Untested", untested_count)

        st.dataframe(rows, use_container_width=True, height=min(500, 40 + 35 * len(rows)))


if __name__ == "__main__":
    main()
