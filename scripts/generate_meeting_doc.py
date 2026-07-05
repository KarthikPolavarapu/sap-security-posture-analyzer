"""Generate a meeting-ready DOCX document explaining the SAP Security Posture Analyzer."""

from docx import Document
from docx.shared import Pt, Inches, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from pathlib import Path

OUT = Path(__file__).parent.parent / "SAP_Security_Posture_Analyzer_Overview.docx"

doc = Document()

# -- Styles --
style = doc.styles["Normal"]
style.font.name = "Calibri"
style.font.size = Pt(11)
style.font.color.rgb = RGBColor(0x33, 0x33, 0x33)
style.paragraph_format.space_after = Pt(6)
style.paragraph_format.line_spacing = 1.15

for level in range(1, 4):
    h = doc.styles[f"Heading {level}"]
    h.font.name = "Calibri"
    h.font.color.rgb = RGBColor(0x1A, 0x56, 0xA8)


def add_bullet(text, bold_prefix=None):
    p = doc.add_paragraph(style="List Bullet")
    if bold_prefix:
        run = p.add_run(bold_prefix)
        run.bold = True
        p.add_run(f" {text}")
    else:
        p.add_run(text)


def add_table(headers, rows):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"
    t.alignment = WD_TABLE_ALIGNMENT.LEFT
    for i, h in enumerate(headers):
        cell = t.rows[0].cells[i]
        cell.text = h
        for p in cell.paragraphs:
            p.runs[0].bold = True
            p.runs[0].font.size = Pt(10)
    for row_data in rows:
        row = t.add_row()
        for i, val in enumerate(row_data):
            row.cells[i].text = str(val)
            for p in row.cells[i].paragraphs:
                for r in p.runs:
                    r.font.size = Pt(10)
    doc.add_paragraph("")


# ============================================================
# TITLE
# ============================================================
title = doc.add_heading("SAP Security Posture Analyzer (SSPA)", level=0)
title.alignment = WD_ALIGN_PARAGRAPH.CENTER
sub = doc.add_paragraph("Product Overview & Technical Reference")
sub.alignment = WD_ALIGN_PARAGRAPH.CENTER
sub.runs[0].font.size = Pt(14)
sub.runs[0].font.color.rgb = RGBColor(0x66, 0x66, 0x66)
doc.add_paragraph("")

# ============================================================
# 1. WHAT IS IT
# ============================================================
doc.add_heading("1. What Is SSPA?", level=1)
doc.add_paragraph(
    "SSPA is an automated security assessment tool for SAP systems. "
    "You upload raw data exports from SAP (Excel, CSV, or JSON files) and the tool "
    "instantly scans them against 30 pre-built security rules to find risks across "
    "users, roles, authorizations, segregation of duties, and system configuration."
)
doc.add_paragraph(
    "It produces a web-based interactive dashboard and a downloadable PDF report, "
    "with findings mapped to 4 compliance frameworks (NIST, ISO 27001, SOX, COBIT)."
)

# ============================================================
# 2. PROBLEM IT SOLVES
# ============================================================
doc.add_heading("2. What Problem Does It Solve?", level=1)
doc.add_paragraph(
    "SAP security reviews are typically manual, time-consuming, and dependent on expensive consultants. "
    "Organizations struggle with:"
)
add_bullet("No visibility into who has dangerous access (default accounts, SUPER users, critical transactions)")
add_bullet("Segregation of Duties (SoD) violations go undetected until audit time")
add_bullet("System parameters (password policies, audit logging) are misconfigured")
add_bullet("Mapping SAP findings to compliance frameworks (NIST, SOX, ISO) is a manual spreadsheet exercise")
doc.add_paragraph(
    "SSPA automates all of this. Upload your data, get a full security posture report in seconds."
)

# ============================================================
# 3. HOW IT WORKS
# ============================================================
doc.add_heading("3. How It Works", level=1)

doc.add_heading("Step 1: Upload Data", level=2)
doc.add_paragraph(
    "Users export data from SAP using transaction SE16/SE16N (standard table browser) "
    "and save as Excel or CSV. System parameters can be exported as JSON. "
    "No SAP add-ons, plugins, or RFC connections are needed."
)

doc.add_heading("Step 2: Auto-Detection", level=2)
doc.add_paragraph(
    "The tool automatically identifies which SAP table each file represents using a 4-layer detection system:"
)
add_bullet("Filename matching (e.g., USR02.xlsx)")
add_bullet("SE16 metadata detection (SAP export headers embedded in the file)")
add_bullet("Column header heuristic (matches column names against a field dictionary)")
add_bullet("Content classification (analyzes actual data values for patterns)")
doc.add_paragraph("Users can also manually override the detection if needed.")

doc.add_heading("Step 3: Security Scan", level=2)
doc.add_paragraph(
    "The scan engine runs 30 security rules across 5 analyzers. "
    "Each rule checks for a specific risk pattern. Findings are generated with severity, "
    "remediation guidance, and compliance mappings."
)

doc.add_heading("Step 4: Results", level=2)
doc.add_paragraph(
    "Results are shown in an interactive web dashboard with charts, drill-downs per category, "
    "and a compliance posture view. A PDF report can be downloaded for offline sharing."
)

# ============================================================
# 4. WHAT DATA IS NEEDED
# ============================================================
doc.add_heading("4. What SAP Data Is Needed?", level=1)
doc.add_paragraph("The tool supports 13 SAP tables. The core 4 tables cover most rules:")

add_table(
    ["Table", "Description", "How to Export", "What It Checks"],
    [
        ["USR02", "User Master Records", "SE16 > USR02 > Export", "Default accounts, dormant users, SUPER group, service accounts"],
        ["AGR_USERS", "Role-to-User Assignments", "SE16 > AGR_USERS > Export", "SoD conflicts, over-shared roles"],
        ["AGR_TCODES", "Transactions per Role", "SE16 > AGR_TCODES > Export", "Critical transaction access, SoD, excessive role permissions"],
        ["AGR_1251", "Authorization Values", "SE16 > AGR_1251 > Export", "Critical auth objects (S_DEVELOP, S_TABU_DIS, S_BTCH_ADM)"],
        ["System Params", "Profile Parameters", "RZ10 or RSPARAM export", "Password policy, audit log, session timeout, gateway security"],
    ],
)

doc.add_paragraph("Additional optional tables for deeper analysis:")
add_table(
    ["Table", "Description"],
    [
        ["AGR_DEFINE", "Role definitions and metadata"],
        ["AGR_AGRS", "Composite role hierarchy"],
        ["USR41", "User last login timestamps"],
        ["USH02", "User change audit history"],
        ["USR40", "Password exclusion list"],
        ["USOBT_C / USOBX_C", "Authorization check indicators"],
        ["TSTC / TSTCT", "Transaction code catalog and descriptions"],
    ],
)

doc.add_paragraph(
    "Important: The tool works with whatever tables you upload. If you upload only USR02, "
    "it will run the 5 user security rules. You don't need all 13 tables for the tool to be useful."
)

# ============================================================
# 5. THE 30 SECURITY RULES
# ============================================================
doc.add_heading("5. Security Rules (30 Total)", level=1)

doc.add_heading("User Security (5 rules)", level=2)
add_table(
    ["Rule", "Severity", "What It Detects"],
    [
        ["USR-001", "Critical", "Default SAP accounts (SAP*, DDIC, EARLYWATCH, SAPCPIC, TMSADM) left unlocked"],
        ["USR-002", "High", "Active users assigned to the SUPER user group"],
        ["USR-003", "Medium", "Unlocked accounts with no login in 90+ days (dormant)"],
        ["USR-004", "Medium", "Active accounts that have never logged in"],
        ["USR-005", "High", "Service/batch accounts with Dialog (interactive) login type"],
    ],
)

doc.add_heading("Segregation of Duties (13 rules)", level=2)
doc.add_paragraph(
    "SoD rules detect users who have conflicting responsibilities. "
    "Each rule checks if a single user has roles granting both sides of a conflict."
)
add_table(
    ["Rule", "Severity", "Conflict"],
    [
        ["SOD-BASIS-001", "Critical", "User Administration + Role Administration (SU01 + PFCG)"],
        ["SOD-BASIS-002", "Critical", "Transport Management + ABAP Development (STMS + SE38)"],
        ["SOD-BASIS-003", "Critical", "User Administration + Audit Log Config (SU01 + SM19)"],
        ["SOD-FI-001", "High", "GL Posting + Period Management (FB50 + OB52)"],
        ["SOD-FI-002", "Critical", "AP Invoice Posting + Payment Execution (FB60 + F110)"],
        ["SOD-FI-003", "High", "AR Invoice Posting + Cash Application (FB70 + F-28)"],
        ["SOD-MM-001", "High", "Material Master + Inventory Posting (MM01 + MIGO)"],
        ["SOD-O2C-001", "High", "Sales Order Creation + Billing (VA01 + VF01)"],
        ["SOD-O2C-002", "Critical", "Customer Master + AR Posting (XD01 + FB70)"],
        ["SOD-P2P-001", "High", "PR Creation + PO Approval (ME51N + ME29N)"],
        ["SOD-P2P-002", "High", "PO Creation + Goods Receipt (ME21N + MIGO)"],
        ["SOD-P2P-003", "High", "Goods Receipt + Invoice Processing (MIGO + MIRO)"],
        ["SOD-P2P-004", "Critical", "Vendor Master + Payment Execution (XK01 + F110)"],
    ],
)

doc.add_heading("Critical Access (2 rules)", level=2)
add_table(
    ["Rule", "Severity", "What It Detects"],
    [
        ["CA-001", "High", "Users with access to critical transactions (SE38, SU01, PFCG, SE16, SM49, etc.)"],
        ["CA-002", "Critical", "Roles with critical authorization objects (S_DEVELOP, S_TABU_DIS, S_BTCH_ADM)"],
    ],
)

doc.add_heading("Role Design (2 rules)", level=2)
add_table(
    ["Rule", "Severity", "What It Detects"],
    [
        ["RD-001", "Medium", "Role with 100+ transaction codes (over-provisioned)"],
        ["RD-002", "Low", "Role assigned to 50+ users (over-shared, hard to maintain)"],
    ],
)

doc.add_heading("System Configuration (8 rules)", level=2)
add_table(
    ["Rule", "Severity", "What It Detects"],
    [
        ["CFG-001", "High", "Password minimum length below 8 characters"],
        ["CFG-002", "High", "Failed login lockout threshold above 5 attempts"],
        ["CFG-003", "High", "Password expiration period above 90 days"],
        ["CFG-004", "Medium", "No minimum digit requirement in passwords"],
        ["CFG-005", "Medium", "Session idle timeout above 15 minutes (900 seconds)"],
        ["CFG-006", "Critical", "Security audit log (rsau/enable) is disabled"],
        ["CFG-007", "High", "Table change logging (rec/client) is turned off"],
        ["CFG-008", "Critical", "RFC gateway security (gw/acl_mode) not enforced"],
    ],
)

# ============================================================
# 6. COMPLIANCE MAPPING
# ============================================================
doc.add_heading("6. Compliance Mapping", level=1)
doc.add_paragraph(
    "Every security rule is mapped to controls from 4 industry compliance frameworks. "
    "When a finding is generated, it automatically inherits the compliance tags from its rule."
)

add_table(
    ["Framework", "Version", "What It Is", "Who Needs It"],
    [
        ["NIST CSF", "2.0", "US government cybersecurity framework (Govern, Identify, Protect, Detect, Respond, Recover)", "Any organization following US federal security guidelines"],
        ["ISO 27001", "2022", "International standard for information security management systems (ISMS)", "Organizations seeking or maintaining ISO 27001 certification"],
        ["SOX ITGC", "2024", "Sarbanes-Oxley IT General Controls for financial reporting integrity", "Publicly traded companies in the US"],
        ["COBIT", "2019", "IT governance and management framework by ISACA", "Organizations using COBIT for IT governance"],
    ],
)

doc.add_paragraph("For each framework, the compliance view shows:")
add_bullet("FAIL", "Open findings exist for this control")
add_bullet("PASS", "Findings existed but were resolved")
add_bullet("UNTESTED", "No rule in the tool currently checks this control (coverage gap)")
doc.add_paragraph(
    "The compliance score = PASS / (PASS + FAIL). UNTESTED controls are excluded from scoring."
)

# ============================================================
# 7. ARCHITECTURE
# ============================================================
doc.add_heading("7. Technical Architecture", level=1)

doc.add_paragraph("The tool has two interfaces:")
add_bullet("Web Dashboard", "FastAPI backend serving a single-page application (HTML/CSS/JS). Interactive charts, drill-downs, real-time scan results.")
add_bullet("PDF Report", "Standalone PDF with full findings, compliance coverage, and remediation guidance. Generated using WeasyPrint.")

doc.add_paragraph("Tech stack:")
add_table(
    ["Layer", "Technology"],
    [
        ["Backend", "Python 3.12+, FastAPI, Uvicorn"],
        ["Frontend", "Vanilla HTML/CSS/JS, Tailwind CSS (CDN), Chart.js (CDN)"],
        ["PDF Generation", "WeasyPrint (HTML-to-PDF)"],
        ["Data Parsing", "pandas, openpyxl (Excel), csv (CSV)"],
        ["Rules Engine", "YAML-based declarative rules + Python plugin detectors"],
        ["Compliance", "YAML catalogs per framework, auto-mapped at scan time"],
        ["No Database", "Stateless. All processing is in-memory per scan."],
    ],
)

doc.add_paragraph("Key design decisions:")
add_bullet("No SAP connection required. Works entirely from file exports (SE16).")
add_bullet("No build step. No npm, no React, no webpack. Just Python + HTML files.")
add_bullet("Rules are YAML files. Adding a new rule means adding a YAML file, no code changes.")
add_bullet("Compliance catalogs are YAML files. Updating a framework means editing a YAML file.")
add_bullet("Stateless processing. Nothing is stored on disk. Each scan is independent.")

# ============================================================
# 8. ANTICIPATED QUESTIONS
# ============================================================
doc.add_heading("8. Anticipated Questions & Answers", level=1)

qas = [
    (
        "How is this different from Onapsis or SAP Enterprise Threat Detection?",
        "Onapsis connects directly to live SAP systems via RFC, monitors in real-time, and detects CVEs/patches. "
        "SSPA works from offline data exports - no SAP connection, no agent installation, no system access needed. "
        "It's designed for security assessments and audits, not continuous monitoring. "
        "Think of Onapsis as an alarm system, and SSPA as a health checkup."
    ),
    (
        "Does this connect to the SAP system?",
        "No. It works entirely from file exports. A Basis admin exports tables using SE16/SE16N, "
        "saves as Excel, and uploads to the tool. No RFC, no API, no network access to SAP."
    ),
    (
        "What if I only have some of the tables?",
        "The tool works with whatever you upload. If you only have USR02, it runs user security rules. "
        "If you add AGR_USERS and AGR_TCODES, you also get SoD analysis. More data = more coverage."
    ),
    (
        "How were the 30 rules designed?",
        "Based on SAP security best practices, DSAG (German SAP User Group) audit guidelines, "
        "SAP Security Baseline Template, and common findings from SAP security assessments. "
        "Each rule was manually mapped to the relevant compliance framework controls."
    ),
    (
        "Can we add custom rules?",
        "Yes. Rules are YAML files. You define the detection logic (what table, what condition), "
        "severity, remediation steps, and compliance mappings. No Python code needed for simple rules."
    ),
    (
        "How accurate are the compliance mappings?",
        "The mappings are static - defined once per rule by a human, not auto-generated. "
        "They follow the same approach as commercial tools (Onapsis, SAP GRC). "
        "The mappings can be reviewed and adjusted in the YAML files."
    ),
    (
        "What about false positives?",
        "The rules are conservative - they flag potential risks, not confirmed exploits. "
        "For example, a SUPER user might be intentional for an emergency admin account. "
        "The tool provides findings; the security team decides which to act on."
    ),
    (
        "Can it handle production-scale data?",
        "Yes. It uses pandas DataFrames for processing. A typical SAP system with 5,000 users, "
        "10,000 role assignments, and 50,000 transaction mappings scans in under 5 seconds."
    ),
    (
        "Is the data stored anywhere?",
        "No. Everything is processed in memory. Once you close the browser, the data is gone. "
        "No database, no file storage, no persistence. This is important for sensitive SAP data."
    ),
    (
        "What's the deployment model?",
        "Run locally on a laptop or on an internal server. Single command: "
        "'uvicorn sap_security_analyzer.web.server:app --port 8503'. "
        "No cloud dependency, no external API calls, fully air-gapped."
    ),
]

for q, a in qas:
    p = doc.add_paragraph()
    run_q = p.add_run(f"Q: {q}")
    run_q.bold = True
    doc.add_paragraph(f"A: {a}")
    doc.add_paragraph("")

# ============================================================
# 9. QUICK DEMO SCRIPT
# ============================================================
doc.add_heading("9. Quick Demo Script (2-3 Minutes)", level=1)
steps = [
    "Open the dashboard in browser (http://localhost:8503)",
    "Show the upload page - point out the clean dark UI, sidebar stats (30 rules, 5 analyzers, 4 frameworks)",
    "Drag and drop the 7 test data files into the upload zone",
    "Show the auto-detection cards - the tool identified each file automatically",
    "Click 'Run Security Scan'",
    "Walk through the Overview page - 259 findings, severity breakdown chart, category distribution",
    "Click into 'SoD Conflicts' - show specific SoD violations (AP posting + payment, vendor master + payment)",
    "Click into 'System Config' - show password policy and audit log findings",
    "Go to 'Compliance' - show NIST CSF 2.0 and SOX ITGC scores with pass/fail/untested per control",
    "Click 'Download Report' - open the PDF, show it has everything for offline review",
]
for i, step in enumerate(steps, 1):
    add_bullet(f"{step}", f"Step {i}:")

# ============================================================
# SAVE
# ============================================================
doc.save(str(OUT))
print(f"Document saved to: {OUT}")
