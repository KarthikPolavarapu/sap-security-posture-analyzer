"""Generate comprehensive test data that triggers all 30 security rules.

Creates Excel + JSON files in data/test_data/ with realistic SAP-like data.
File naming uses descriptive names (not just SAP table codes).
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

OUT_DIR = Path(__file__).parent.parent / "data" / "test_data"
OUT_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# 1. USR02 — User Master Records
# ---------------------------------------------------------------------------
def build_usr02() -> pd.DataFrame:
    """User Master Records — triggers USR-001..USR-005."""
    rows = []

    # USR-001: Default accounts unlocked
    for default_user in ["SAP*", "DDIC", "EARLYWATCH", "SAPCPIC", "TMSADM"]:
        rows.append({
            "BNAME": default_user, "MANDT": "100", "USTYP": "A",
            "CLASS": "SUPER" if default_user in ("SAP*", "DDIC") else "BASIS",
            "UFLAG": 0, "TRDAT": "10.09.2024", "ERDAT": "01.01.2020",
            "ANAME": "INSTALL", "GLTGV": "01.01.2020", "GLTGB": "31.12.9999",
            "CODVN": "H",
        })

    # USR-002: SUPER group users (active)
    for i, name in enumerate(["ADMIN_KPOL", "ADMIN_JSMITH", "ADMIN_RJONES",
                               "POWER_USER01", "POWER_USER02"]):
        rows.append({
            "BNAME": name, "MANDT": "100", "USTYP": "A", "CLASS": "SUPER",
            "UFLAG": 0, "TRDAT": "01.04.2026", "ERDAT": "15.03.2024",
            "ANAME": "ADMIN", "GLTGV": "01.01.2024", "GLTGB": "31.12.9999",
            "CODVN": "H",
        })

    # USR-003: Dormant accounts (no login > 90 days)
    for name in ["CONTRACTOR_EXT01", "VENDOR_PORTAL_SVC", "TEMP_AUDITOR",
                  "LEGACY_MIGRATION", "OLD_CONSULTANT"]:
        rows.append({
            "BNAME": name, "MANDT": "100", "USTYP": "A", "CLASS": "USERS",
            "UFLAG": 0, "TRDAT": "15.06.2025", "ERDAT": "01.01.2023",
            "ANAME": "HR_ADMIN", "GLTGV": "01.01.2023", "GLTGB": "31.12.9999",
            "CODVN": "H",
        })

    # USR-004: Never logged in
    for name in ["NEW_HIRE_ADATE", "NEW_HIRE_BWILSON", "TRAINING_USER01",
                  "TRAINING_USER02", "TEST_QUALITY01"]:
        rows.append({
            "BNAME": name, "MANDT": "100", "USTYP": "A", "CLASS": "USERS",
            "UFLAG": 0, "TRDAT": None, "ERDAT": "01.02.2026",
            "ANAME": "HR_ADMIN", "GLTGV": "01.02.2026", "GLTGB": "31.12.9999",
            "CODVN": "H",
        })

    # USR-005: Service accounts with Dialog type
    for name in ["SVC_RFC_INTERFACE", "SVC_BATCH_PROC", "SVC_EDI_GATEWAY",
                  "RFC_MIDDLEWARE", "BATCH_SCHEDULER"]:
        rows.append({
            "BNAME": name, "MANDT": "100", "USTYP": "A", "CLASS": "SERVICE",
            "UFLAG": 0, "TRDAT": "20.04.2026", "ERDAT": "10.06.2024",
            "ANAME": "BASIS_ADMIN", "GLTGV": "01.06.2024", "GLTGB": "31.12.9999",
            "CODVN": "H",
        })

    # Normal healthy users (provide contrast — locked, recent login, correct type)
    for i in range(1, 31):
        rows.append({
            "BNAME": f"USER_{i:03d}", "MANDT": "100", "USTYP": "A",
            "CLASS": "USERS", "UFLAG": 0,
            "TRDAT": "28.04.2026", "ERDAT": "15.01.2025",
            "ANAME": "HR_ADMIN", "GLTGV": "01.01.2025", "GLTGB": "31.12.9999",
            "CODVN": "H",
        })

    # Some locked users (should NOT trigger findings)
    for name in ["LOCKED_EX_EMPLOYEE", "LOCKED_TERMINATED"]:
        rows.append({
            "BNAME": name, "MANDT": "100", "USTYP": "A", "CLASS": "USERS",
            "UFLAG": 32, "TRDAT": "01.01.2025", "ERDAT": "01.01.2023",
            "ANAME": "HR_ADMIN", "GLTGV": "01.01.2023", "GLTGB": "31.12.9999",
            "CODVN": "H",
        })

    # System/Communication accounts (correct type — should NOT trigger USR-005)
    for name in ["SYS_BACKGROUND_JOB", "COMM_IDOC_PROC"]:
        rows.append({
            "BNAME": name, "MANDT": "100", "USTYP": "B", "CLASS": "SERVICE",
            "UFLAG": 0, "TRDAT": "28.04.2026", "ERDAT": "01.01.2024",
            "ANAME": "BASIS_ADMIN", "GLTGV": "01.01.2024", "GLTGB": "31.12.9999",
            "CODVN": "H",
        })

    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# 2. AGR_USERS — User-Role Assignments
# ---------------------------------------------------------------------------
def build_agr_users() -> pd.DataFrame:
    """Role assignments — supports SoD + RD-002 (over-shared role)."""
    rows = []

    # Realistic role names
    roles_per_user = {
        # SoD conflicts — each user gets conflicting roles
        # SOD-BASIS-001: User admin (SU01) + Role admin (PFCG)
        "ADMIN_KPOL":       ["Z_BASIS_USER_ADMIN", "Z_BASIS_ROLE_ADMIN"],
        # SOD-BASIS-002: Transport (SE09) + Development (SE38)
        "ADMIN_JSMITH":     ["Z_BASIS_TRANSPORT_MGR", "Z_BASIS_DEVELOPER"],
        # SOD-BASIS-003: User admin (SU01) + Audit log (SM19)
        "ADMIN_RJONES":     ["Z_BASIS_USER_ADMIN", "Z_BASIS_AUDIT_CONFIG"],
        # SOD-FI-001: GL posting (FB50) + Period mgmt (OB52)
        "USER_001":         ["Z_FI_GL_POSTING", "Z_FI_PERIOD_MGMT"],
        # SOD-FI-002: AP posting (FB60) + Payment execution (F110)
        "USER_002":         ["Z_FI_AP_POSTING", "Z_FI_PAYMENT_RUN"],
        # SOD-FI-003: AR posting (FB70) + Cash application (F-28)
        "USER_003":         ["Z_FI_AR_POSTING", "Z_FI_CASH_APPLICATION"],
        # SOD-MM-001: Material master (MM01) + Inventory posting (MIGO)
        "USER_004":         ["Z_MM_MATERIAL_MASTER", "Z_MM_INVENTORY_POST"],
        # SOD-O2C-001: Sales order (VA01) + Billing (VF01)
        "USER_005":         ["Z_SD_SALES_ORDER", "Z_SD_BILLING"],
        # SOD-O2C-002: Customer master (XD01) + AR posting (FB70)
        "USER_006":         ["Z_SD_CUSTOMER_MASTER", "Z_FI_AR_POSTING"],
        # SOD-P2P-001: PR creation (ME51N) + PO approval (ME29N)
        "USER_007":         ["Z_MM_PR_CREATOR", "Z_MM_PO_APPROVER"],
        # SOD-P2P-002: PO creation (ME21N) + GR posting (MIGO)
        "USER_008":         ["Z_MM_PO_CREATOR", "Z_MM_INVENTORY_POST"],
        # SOD-P2P-003: GR posting (MIGO) + Invoice processing (MIRO)
        "USER_009":         ["Z_MM_INVENTORY_POST", "Z_MM_INVOICE_PROC"],
        # SOD-P2P-004: Vendor master (XK01) + Payment (F110)
        "USER_010":         ["Z_MM_VENDOR_MASTER", "Z_FI_PAYMENT_RUN"],
        # CA-001: Critical transaction access
        "POWER_USER01":     ["Z_BASIS_DEVELOPER", "Z_BASIS_TABLE_ACCESS"],
        "POWER_USER02":     ["Z_BASIS_USER_ADMIN", "Z_BASIS_TRANSPORT_MGR"],
    }

    # Assign roles
    for uname, role_list in roles_per_user.items():
        for role in role_list:
            rows.append({
                "UNAME": uname, "AGR_NAME": role,
                "FROM_DAT": "01.01.2025", "TO_DAT": "31.12.9999",
            })

    # Normal users with safe single roles
    safe_roles = [
        "Z_SD_DISPLAY_ONLY", "Z_FI_DISPLAY_ONLY", "Z_MM_DISPLAY_ONLY",
        "Z_HR_ESS_PORTAL", "Z_GENERAL_REPORTING",
    ]
    for i in range(11, 31):
        role = safe_roles[i % len(safe_roles)]
        rows.append({
            "UNAME": f"USER_{i:03d}", "AGR_NAME": role,
            "FROM_DAT": "01.01.2025", "TO_DAT": "31.12.9999",
        })

    # RD-002: Over-shared role — need >50 unique users on one role
    over_shared_role = "Z_GENERAL_REPORTING"
    existing_users = {r["UNAME"] for r in rows if r["AGR_NAME"] == over_shared_role}
    all_candidates = (
        list(roles_per_user.keys())
        + [f"USER_{i:03d}" for i in range(1, 31)]
        + ["CONTRACTOR_EXT01", "VENDOR_PORTAL_SVC", "TEMP_AUDITOR",
           "LEGACY_MIGRATION", "OLD_CONSULTANT",
           "NEW_HIRE_ADATE", "NEW_HIRE_BWILSON", "TRAINING_USER01",
           "TRAINING_USER02", "TEST_QUALITY01",
           "SVC_RFC_INTERFACE", "SVC_BATCH_PROC", "SVC_EDI_GATEWAY",
           "RFC_MIDDLEWARE", "BATCH_SCHEDULER"]
        # Extra users to guarantee >50 unique
        + [f"REPORT_USER_{i:02d}" for i in range(1, 21)]
    )
    for uname in all_candidates:
        if uname in existing_users:
            continue
        existing_users.add(uname)
        rows.append({
            "UNAME": uname, "AGR_NAME": over_shared_role,
            "FROM_DAT": "01.01.2025", "TO_DAT": "31.12.9999",
        })
        if len(existing_users) >= 55:
            break

    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# 3. AGR_TCODES — Transaction Code Assignments per Role
# ---------------------------------------------------------------------------
def build_agr_tcodes() -> pd.DataFrame:
    """Role-transaction mappings — supports SoD, CA-001, RD-001."""
    rows = []

    # Role → transaction code mappings
    role_tcodes = {
        # Basis roles
        "Z_BASIS_USER_ADMIN":    ["SU01", "SU01D", "SU10", "SU02", "SU53"],
        "Z_BASIS_ROLE_ADMIN":    ["PFCG", "PFUD", "SU25", "SUPC"],
        "Z_BASIS_TRANSPORT_MGR": ["SE09", "SE10", "STMS", "SCC1"],
        "Z_BASIS_DEVELOPER":     ["SE38", "SE80", "SE37", "SE24", "SE11", "SE93"],
        "Z_BASIS_AUDIT_CONFIG":  ["SM19", "SM20", "SM21", "RSAU_CONFIG"],
        "Z_BASIS_TABLE_ACCESS":  ["SE16", "SE16N", "SM30", "SM31"],

        # FI roles
        "Z_FI_GL_POSTING":       ["FB50", "FB01", "F-02", "FB70", "FV50", "FS10N"],
        "Z_FI_PERIOD_MGMT":      ["OB52", "S_ALR_87003642", "MMRV"],
        "Z_FI_AP_POSTING":       ["FB60", "FB65", "MIRO", "MIR7", "F-43"],
        "Z_FI_PAYMENT_RUN":      ["F110", "F-53", "F-58", "FBZ1", "FBZ2"],
        "Z_FI_AR_POSTING":       ["FB70", "FB75", "F-22", "FV70", "VF01"],
        "Z_FI_CASH_APPLICATION":  ["F-28", "F-32", "FBCJ", "F-06", "F-51"],

        # MM roles
        "Z_MM_MATERIAL_MASTER":  ["MM01", "MM02", "MM06", "MM03", "MM60"],
        "Z_MM_INVENTORY_POST":   ["MIGO", "MB1A", "MB1B", "MB1C", "MI01", "MI04"],
        "Z_MM_PR_CREATOR":       ["ME51N", "ME51", "ME52N", "ME52", "ME53N"],
        "Z_MM_PO_APPROVER":      ["ME29N", "ME28", "ME35K"],
        "Z_MM_PO_CREATOR":       ["ME21N", "ME21", "ME22N", "ME22", "ME23N"],
        "Z_MM_INVOICE_PROC":     ["MIRO", "MIR7", "MIR4", "FB60"],
        "Z_MM_VENDOR_MASTER":    ["XK01", "XK02", "FK01", "FK02", "MK01", "MK02"],

        # SD roles
        "Z_SD_SALES_ORDER":      ["VA01", "VA02", "VA41", "VA42", "VA03"],
        "Z_SD_BILLING":          ["VF01", "VF02", "VF04", "VF11"],
        "Z_SD_CUSTOMER_MASTER":  ["XD01", "XD02", "FD01", "FD02", "VD01", "VD02", "BP"],
        "Z_SD_DISPLAY_ONLY":     ["VA03", "VF03", "VD03", "ME23N"],
        "Z_FI_DISPLAY_ONLY":     ["FB03", "FBL1N", "FBL3N", "FBL5N"],
        "Z_MM_DISPLAY_ONLY":     ["ME23N", "ME53N", "MIGO_GI", "MMBE"],
        "Z_HR_ESS_PORTAL":       ["PPMDT", "CATS", "PT62"],
        "Z_GENERAL_REPORTING":   ["SE38", "SA38", "SE16", "ST22", "SM37"],
    }

    for role, tcodes in role_tcodes.items():
        for tcode in tcodes:
            rows.append({"AGR_NAME": role, "TCODE": tcode})

    # RD-001: Excessive transactions role — 120 tcodes
    mega_tcodes = [
        "VA01", "VA02", "VA03", "VA11", "VA12", "VA13", "VA21", "VA22", "VA23",
        "VA41", "VA42", "VA43", "VF01", "VF02", "VF03", "VF04", "VF11",
        "VL01N", "VL02N", "VL03N", "VL06O", "VL10",
        "ME21N", "ME22N", "ME23N", "ME27", "ME28", "ME29N",
        "ME51N", "ME52N", "ME53N", "ME54N", "ME55", "ME56", "ME57",
        "MIGO", "MB01", "MB02", "MB03", "MB1A", "MB1B", "MB1C", "MI01",
        "MIRO", "MIR4", "MIR7",
        "MM01", "MM02", "MM03", "MM06", "MM17", "MM60",
        "FB01", "FB02", "FB03", "FB50", "FB60", "FB65", "FB70", "FB75",
        "F-02", "F-22", "F-28", "F-32", "F-43", "F-51", "F-53", "F-58",
        "F110", "FBZ1", "FBZ2", "FS10N", "FBL1N", "FBL3N", "FBL5N",
        "OB52", "MMRV",
        "XD01", "XD02", "XD03", "FD01", "FD02", "FD03",
        "XK01", "XK02", "XK03", "FK01", "FK02", "FK03",
        "SU01", "SU10", "PFCG", "SE38", "SE80", "SE16", "SM37",
        "STMS", "SE09", "SE10", "SM19", "SM21", "SM49", "SM59",
        "BP", "BUPA_CENTRAL", "NWBC",
        "KS01", "KS02", "KS03", "KA01", "KA02", "KA03",
        "PA20", "PA30", "PA40", "PT62", "CATS",
        "SPRO", "SCC1", "SCC4", "SCC8", "SM30", "SM31",
        "AL11", "SM51", "SM50", "SM66", "ST22", "ST05",
        "SA38", "SE11", "SE37", "SE24", "SE93", "SU53",
        "CO01", "CO02", "CO03", "KP06", "KSBT",
    ]
    for tcode in mega_tcodes[:120]:
        rows.append({"AGR_NAME": "Z_MEGA_ROLE_EVERYTHING", "TCODE": tcode})

    # Assign mega role to a couple of users (done via AGR_USERS separately)

    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# 4. AGR_1251 — Authorization Values in Roles
# ---------------------------------------------------------------------------
def build_agr_1251() -> pd.DataFrame:
    """Authorization values — triggers CA-002."""
    rows = []

    # CA-002: Critical authorization objects
    critical_auths = [
        # S_DEVELOP with modify access
        ("Z_BASIS_DEVELOPER", "S_DEVELOP", "DEV_FULL", "ACTVT", "01", ""),
        ("Z_BASIS_DEVELOPER", "S_DEVELOP", "DEV_FULL", "ACTVT", "02", ""),
        ("Z_BASIS_DEVELOPER", "S_DEVELOP", "DEV_FULL", "DEVCLASS", "*", ""),
        ("Z_BASIS_DEVELOPER", "S_DEVELOP", "DEV_FULL", "OBJTYPE", "*", ""),

        # S_TABU_DIS with full table access
        ("Z_BASIS_TABLE_ACCESS", "S_TABU_DIS", "TBL_FULL", "ACTVT", "02", ""),
        ("Z_BASIS_TABLE_ACCESS", "S_TABU_DIS", "TBL_FULL", "DICBERCLS", "*", ""),

        # S_BTCH_ADM with batch admin
        ("Z_MM_INVENTORY_POST", "S_BTCH_ADM", "BTCH_ADM", "BTCADMIN", "Y", ""),

        # Normal non-critical auths (for contrast)
        ("Z_FI_GL_POSTING", "F_BKPF_BUK", "FI_POST", "ACTVT", "01", ""),
        ("Z_FI_GL_POSTING", "F_BKPF_BUK", "FI_POST", "BUKRS", "1000", ""),
        ("Z_SD_SALES_ORDER", "V_VBAK_AAT", "SD_ORDER", "ACTVT", "01", ""),
        ("Z_SD_SALES_ORDER", "V_VBAK_AAT", "SD_ORDER", "AUART", "*", ""),
        ("Z_MM_PO_CREATOR", "M_BEST_BSA", "MM_PO", "ACTVT", "01", ""),
        ("Z_MM_PO_CREATOR", "M_BEST_BSA", "MM_PO", "BSART", "*", ""),
    ]

    for role, obj, auth, fld, low, high in critical_auths:
        rows.append({
            "AGR_NAME": role, "OBJECT": obj, "AUTH": auth,
            "FIELD": fld, "LOW": low, "HIGH": high,
            "DELETED": "", "MODIFIED": "",
        })

    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# 5. AGR_DEFINE — Role Definitions
# ---------------------------------------------------------------------------
def build_agr_define() -> pd.DataFrame:
    """Role definitions metadata."""
    roles = [
        ("Z_BASIS_USER_ADMIN", "", "Basis: User Administration"),
        ("Z_BASIS_ROLE_ADMIN", "", "Basis: Role Administration"),
        ("Z_BASIS_TRANSPORT_MGR", "", "Basis: Transport Management"),
        ("Z_BASIS_DEVELOPER", "", "Basis: ABAP Development Full Access"),
        ("Z_BASIS_AUDIT_CONFIG", "", "Basis: Security Audit Configuration"),
        ("Z_BASIS_TABLE_ACCESS", "", "Basis: Direct Table Maintenance"),
        ("Z_FI_GL_POSTING", "", "Finance: General Ledger Posting"),
        ("Z_FI_PERIOD_MGMT", "", "Finance: Period Open/Close Management"),
        ("Z_FI_AP_POSTING", "", "Finance: Accounts Payable Posting"),
        ("Z_FI_PAYMENT_RUN", "", "Finance: Automatic Payment Run"),
        ("Z_FI_AR_POSTING", "", "Finance: Accounts Receivable Posting"),
        ("Z_FI_CASH_APPLICATION", "", "Finance: Cash Application and Clearing"),
        ("Z_FI_DISPLAY_ONLY", "", "Finance: Display Only Access"),
        ("Z_MM_MATERIAL_MASTER", "", "Materials: Material Master Maintenance"),
        ("Z_MM_INVENTORY_POST", "", "Materials: Inventory Posting (GR/GI)"),
        ("Z_MM_PR_CREATOR", "", "Materials: Purchase Requisition Creator"),
        ("Z_MM_PO_APPROVER", "", "Materials: Purchase Order Approver"),
        ("Z_MM_PO_CREATOR", "", "Materials: Purchase Order Creator"),
        ("Z_MM_INVOICE_PROC", "", "Materials: Invoice Processing (MIRO)"),
        ("Z_MM_VENDOR_MASTER", "", "Materials: Vendor Master Maintenance"),
        ("Z_MM_DISPLAY_ONLY", "", "Materials: Display Only Access"),
        ("Z_SD_SALES_ORDER", "", "Sales: Sales Order Processing"),
        ("Z_SD_BILLING", "", "Sales: Billing Document Processing"),
        ("Z_SD_CUSTOMER_MASTER", "", "Sales: Customer Master Maintenance"),
        ("Z_SD_DISPLAY_ONLY", "", "Sales: Display Only Access"),
        ("Z_HR_ESS_PORTAL", "", "HR: Employee Self-Service Portal"),
        ("Z_GENERAL_REPORTING", "", "Cross-Module: General Reporting Access"),
        ("Z_MEGA_ROLE_EVERYTHING", "", "LEGACY: Unrestricted Access (CRITICAL)"),
        ("Z_COMPOSITE_FINANCE", "Z_FI_GL_POSTING", "Composite: All Finance Roles"),
    ]
    rows = []
    for agr, parent, text in roles:
        rows.append({"AGR_NAME": agr, "PARENT_AGR": parent, "TEXT": text})
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# 6. AGR_AGRS — Composite Role Hierarchy
# ---------------------------------------------------------------------------
def build_agr_agrs() -> pd.DataFrame:
    """Composite role structure."""
    composites = [
        ("Z_COMPOSITE_FINANCE", "Z_FI_GL_POSTING"),
        ("Z_COMPOSITE_FINANCE", "Z_FI_AP_POSTING"),
        ("Z_COMPOSITE_FINANCE", "Z_FI_AR_POSTING"),
        ("Z_COMPOSITE_FINANCE", "Z_FI_PAYMENT_RUN"),
        ("Z_COMPOSITE_FINANCE", "Z_FI_CASH_APPLICATION"),
    ]
    rows = [{"PARENT_AGR": p, "CHILD_AGR": c} for p, c in composites]
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# 7. System Parameters (JSON)
# ---------------------------------------------------------------------------
def build_system_params() -> dict:
    """System parameters — triggers CFG-001..CFG-008."""
    return {
        "_comment": "SAP System Profile Parameters — exported for security review",
        "parameters": {
            # CFG-001: Password min length < 8  (bad: 6)
            "login/min_password_lng": {
                "current_value": "6",
                "default_value": "8",
                "profile_source": "DEFAULT.PFL",
            },
            # CFG-002: Failed login lockout > 5  (bad: 10)
            "login/fails_to_user_lock": {
                "current_value": "10",
                "default_value": "5",
                "profile_source": "DEFAULT.PFL",
            },
            # CFG-003: Password expiration > 90 days  (bad: 180)
            "login/password_expiration_time": {
                "current_value": "180",
                "default_value": "90",
                "profile_source": "DEFAULT.PFL",
            },
            # CFG-004: Min password digits < 1  (bad: 0)
            "login/min_password_digits": {
                "current_value": "0",
                "default_value": "1",
                "profile_source": "DEFAULT.PFL",
            },
            # CFG-005: Session idle timeout > 900s  (bad: 3600)
            "rdisp/gui_auto_logout": {
                "current_value": "3600",
                "default_value": "900",
                "profile_source": "DEFAULT.PFL",
            },
            # CFG-006: Audit log not enabled  (bad: 0)
            "rsau/enable": {
                "current_value": "0",
                "default_value": "1",
                "profile_source": "DEFAULT.PFL",
            },
            # CFG-007: Table logging off  (bad: OFF)
            "rec/client": {
                "current_value": "OFF",
                "default_value": "ALL",
                "profile_source": "DEFAULT.PFL",
            },
            # CFG-008: Gateway security not enforced  (bad: 0)
            "gw/acl_mode": {
                "current_value": "0",
                "default_value": "1",
                "profile_source": "DEFAULT.PFL",
            },
            # Some healthy parameters (should NOT trigger findings)
            "login/min_password_letters": {
                "current_value": "1",
                "default_value": "1",
                "profile_source": "DEFAULT.PFL",
            },
            "login/min_password_specials": {
                "current_value": "1",
                "default_value": "0",
                "profile_source": "DEFAULT.PFL",
            },
            "login/password_max_idle_initial": {
                "current_value": "14",
                "default_value": "0",
                "profile_source": "DEFAULT.PFL",
            },
            "rdisp/max_wprun_time": {
                "current_value": "600",
                "default_value": "600",
                "profile_source": "DEFAULT.PFL",
            },
            "login/password_history_size": {
                "current_value": "5",
                "default_value": "5",
                "profile_source": "DEFAULT.PFL",
            },
        },
    }


# ---------------------------------------------------------------------------
# 8. Normalized Security Audit Log telemetry (CSV)
# ---------------------------------------------------------------------------
def build_sal_events() -> pd.DataFrame:
    """Synthetic telemetry that deterministically triggers BEH-001..BEH-004."""
    columns = [
        "EVENT_ID", "TIMESTAMP", "USER_ID", "EVENT_TYPE", "OUTCOME",
        "CLIENT", "SOURCE_IP", "TRANSACTION", "OBJECT_TYPE",
        "OBJECT_NAME", "MESSAGE",
    ]
    rows = [
        ("SAL-0001", "2026-07-12T22:00:00Z", "SAP*", "LOGIN", "FAILED", "100", "203.0.113.25", "", "", "", "Invalid password"),
        ("SAL-0002", "2026-07-12T22:02:00Z", "SAP*", "LOGIN", "FAILED", "100", "203.0.113.25", "", "", "", "Invalid password"),
        ("SAL-0003", "2026-07-12T22:04:00Z", "SAP*", "LOGIN", "FAILED", "100", "203.0.113.25", "", "", "", "Invalid password"),
        ("SAL-0004", "2026-07-12T22:06:00Z", "SAP*", "LOGIN", "FAILED", "100", "203.0.113.25", "", "", "", "Invalid password"),
        ("SAL-0005", "2026-07-12T22:08:00Z", "SAP*", "LOGIN", "FAILED", "100", "203.0.113.25", "", "", "", "Invalid password"),
        ("SAL-0006", "2026-07-12T22:10:00Z", "SAP*", "LOGIN", "SUCCESS", "100", "203.0.113.25", "", "", "", "Interactive logon succeeded"),
        ("SAL-0007", "2026-07-12T22:12:00Z", "SAP*", "TRANSACTION_EXECUTION", "SUCCESS", "100", "203.0.113.25", "SU01", "", "", "User administration opened"),
        ("SAL-0008", "2026-07-12T23:15:00Z", "OLD_CONSULTANT", "TRANSACTION_EXECUTION", "SUCCESS", "100", "198.51.100.44", "SE16N", "", "", "Table browser execution"),
        ("SAL-0009", "2026-07-12T18:00:00Z", "SECURITY_ADMIN", "ROLE_ASSIGNMENT", "SUCCESS", "100", "10.0.0.15", "", "ROLE", "ADMIN_KPOL", "Assigned emergency role SAP_ALL_EMERGENCY"),
        ("SAL-0010", "2026-07-12T18:17:00Z", "ADMIN_KPOL", "TRANSACTION_EXECUTION", "SUCCESS", "100", "10.0.0.27", "SM59", "", "", "RFC destination maintenance"),
        ("SAL-0011", "2026-07-12T12:30:00Z", "POWER_USER01", "TRANSACTION_EXECUTION", "SUCCESS", "100", "10.0.0.31", "ME21N", "", "", "Purchase order created"),
    ]
    return pd.DataFrame(rows, columns=columns)


# ---------------------------------------------------------------------------
# Write all files
# ---------------------------------------------------------------------------
def main():
    print(f"Generating test data in {OUT_DIR}/\n")

    # Add mega role to AGR_USERS after building
    agr_users_df = build_agr_users()
    # Assign mega role to two power users
    mega_rows = pd.DataFrame([
        {"UNAME": "POWER_USER01", "AGR_NAME": "Z_MEGA_ROLE_EVERYTHING",
         "FROM_DAT": "01.01.2025", "TO_DAT": "31.12.9999"},
        {"UNAME": "POWER_USER02", "AGR_NAME": "Z_MEGA_ROLE_EVERYTHING",
         "FROM_DAT": "01.01.2025", "TO_DAT": "31.12.9999"},
    ])
    agr_users_df = pd.concat([agr_users_df, mega_rows], ignore_index=True)

    files = [
        ("User_Master_Records.xlsx",            build_usr02(),       "USR02"),
        ("Role_User_Assignments.xlsx",           agr_users_df,        "AGR_USERS"),
        ("Role_Transaction_Codes.xlsx",          build_agr_tcodes(),  "AGR_TCODES"),
        ("Role_Authorization_Values.xlsx",       build_agr_1251(),    "AGR_1251"),
        ("Role_Definitions.xlsx",                build_agr_define(),  "AGR_DEFINE"),
        ("Composite_Role_Hierarchy.xlsx",        build_agr_agrs(),    "AGR_AGRS"),
    ]

    for filename, df, table_name in files:
        path = OUT_DIR / filename
        df.to_excel(path, index=False, sheet_name=table_name)
        print(f"  {filename:<40s}  {len(df):>4d} rows  ({table_name})")

    sal_events = build_sal_events()
    sal_path = OUT_DIR / "SAL_EVENTS.csv"
    sal_events.to_csv(sal_path, index=False)
    print(f"  {'SAL_EVENTS.csv':<40s}  {len(sal_events):>4d} rows  (SAL_EVENTS)")

    # System parameters JSON
    params = build_system_params()
    params_path = OUT_DIR / "System_Profile_Parameters.json"
    with open(params_path, "w") as f:
        json.dump(params, f, indent=2)
    param_count = len(params["parameters"])
    print(f"  {'System_Profile_Parameters.json':<40s}  {param_count:>4d} params")

    print(f"\nDone — {len(files) + 2} files written to {OUT_DIR}/")


if __name__ == "__main__":
    main()
