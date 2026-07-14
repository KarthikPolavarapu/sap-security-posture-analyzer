"""Streamlit dashboard for the SAP Security Posture Analyzer."""

from __future__ import annotations

import io
import json
from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING

import plotly.graph_objects as go
import streamlit as st

from sap_security_analyzer.compliance.loader import ComplianceRegistry
from sap_security_analyzer.engine.rule_loader import load_rules
from sap_security_analyzer.model.finding import Finding
from sap_security_analyzer.model.registry import CategoryRegistry, EntityTypeRegistry
from sap_security_analyzer.parsers.data_store import DataStore
from sap_security_analyzer.paths import get_resource_root
from sap_security_analyzer.reporting.html_report import generate_html_report
from sap_security_analyzer.services.scan_service import (
    ACCEPTED_TABLES,
    ANALYZER_CLASSES,
    CATEGORY_DESCRIPTIONS,
    CATEGORY_LABELS,
    SEVERITY_COLORS,
    identify_table,
    run_scan_on_store,
)

if TYPE_CHECKING:
    from sap_security_analyzer.parsers.content_classifier import ClassificationResult



st.set_page_config(
    page_title="SAP Security Posture Analyzer",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def load_infrastructure():
    """Load registries and compliance — cached across reruns."""
    root = get_resource_root()
    cats = CategoryRegistry.load(root / "registries" / "categories.yaml")
    ets = EntityTypeRegistry.load(root / "registries" / "entity_types.yaml")
    cr = ComplianceRegistry.load(root / "compliance")
    rules = load_rules(root / "rules", cats, ets, cr)
    return cats, ets, cr, rules


def _run_and_store(store, cr, rules_by_cat, label):
    """Run scan, store results in session state, rerun."""
    meta = store.snapshot_metadata
    scan, findings, groups = run_scan_on_store(
        store, cr, rules_by_cat, label=label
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
                except Exception as e:
                    st.error(f"Failed to parse {uf.name}: {e}")
                continue

            # Auto-detect table
            table_name, tier, cls_result = identify_table(uf.name, file_buffer=buf)
            buf.seek(0)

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

        if table_map or json_params:
            if st.button("Run Security Scan", type="primary", use_container_width=True):
                # Verify buffers have data before returning
                for tname, tbuf in table_map.items():
                    tbuf.seek(0)
                    sz = len(tbuf.read())
                    tbuf.seek(0)
                return table_map, json_params, scan_label, classification_map
    else:
        # No files uploaded — offer sample data as alternative
        st.markdown("---")
        sample_dir = get_resource_root() / "data"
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
                    _run_and_store(store, cr, rules_by_cat, label="Sample data scan")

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
            render_compliance(scan, cr)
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
                    store, cr, rules_by_cat, label=scan_label or ""
                )

            st.session_state.scan_results = (scan, findings, groups)
            st.session_state.scan_meta = meta
            st.rerun()


def render_overview(scan, findings, groups, severity_counts, category_counts, cr):
    st.title("Security Posture Overview")

    meta = st.session_state.scan_meta
    risk = scan.findings_summary.get("risk", {})
    attack_paths = scan.findings_summary.get("attack_paths", [])

    if risk:
        risk_cols = st.columns(4)
        risk_cols[0].metric("Posture Score", f"{risk.get('posture_score', 0):.1f}/100")
        risk_cols[1].metric("Posture Band", str(risk.get("posture_band", "n/a")).title())
        risk_cols[2].metric("P0 Findings", risk.get("priority_counts", {}).get("P0", 0))
        risk_cols[3].metric("Attack Paths", len(attack_paths))

    if attack_paths:
        st.error("**Correlated attack paths requiring prioritized containment:**")
        for path in attack_paths[:5]:
            st.markdown(
                f"- **[{path['priority']}] {path['user_id']}** — {path['title']} "
                f"(risk {path['score']:.1f}). {path['recommended_action']}"
            )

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


def render_compliance(scan, cr):
    st.title("Compliance Posture")
    st.markdown(
        "*PASS = evaluated mapped rules produced no open findings. "
        "FAIL = at least one mapped rule produced an open finding. "
        "UNTESTED = no evaluated rule maps to the control.*"
    )

    compliance = scan.findings_summary.get("compliance", {})
    for fw_id in cr.all_enabled_frameworks():
        framework = compliance.get(fw_id)
        if not framework:
            continue

        st.markdown("---")
        st.subheader(f"{framework['name']} v{framework['version']}")
        rows = []
        for ctrl in framework.get("controls", []):
            status = str(ctrl.get("status", "untested")).upper()
            status_icon = {"PASS": "🟢", "FAIL": "🔴", "UNTESTED": "⚪"}.get(status, "")
            rows.append({
                "Status": f"{status_icon} {status}",
                "Control": ctrl.get("id", ""),
                "Name": ctrl.get("name", ""),
                "Category": ctrl.get("category", ""),
                "Mapped Rules": ", ".join(ctrl.get("mapped_rule_ids", [])) or "—",
                "Findings": ctrl.get("finding_count", 0),
            })

        cols = st.columns(4)
        cols[0].metric("Compliance Score", f"{framework.get('score', 0):.0f}%")
        cols[1].metric("Coverage", f"{framework.get('coverage', 0):.0f}%")
        cols[2].metric(
            "Pass / Fail",
            f"{framework.get('passed', 0)} / {framework.get('failed', 0)}",
        )
        cols[3].metric("Untested", framework.get("untested", 0))

        st.dataframe(rows, use_container_width=True, height=min(500, 40 + 35 * len(rows)))


if __name__ == "__main__":
    main()
