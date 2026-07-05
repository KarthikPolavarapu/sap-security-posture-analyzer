"""SAP SE16 Excel export parser.

Auto-detects two layouts:
1. SE16 format — metadata rows at top, headers on row 5, spacer on row 6, data from row 7
2. Flat format — headers on row 1, data from row 2

Detection: inspect first cell. If it contains "SAP" or "Table:" markers,
or if the first few rows are metadata-like, treat as SE16 layout.
"""

from __future__ import annotations

import csv
import io
import logging
from pathlib import Path

import openpyxl
import pandas as pd

logger = logging.getLogger(__name__)


def detect_table_name(path_or_buffer) -> str | None:
    """Try to extract the SAP table name from an SE16 export's metadata rows.

    Reads only the first few rows. Returns the table name (e.g. 'AGR_TCODES')
    or None if not an SE16 format or table name not found.
    """
    try:
        if isinstance(path_or_buffer, (str, Path)):
            wb = openpyxl.load_workbook(str(path_or_buffer), read_only=True)
        else:
            pos = path_or_buffer.tell() if hasattr(path_or_buffer, "tell") else 0
            wb = openpyxl.load_workbook(path_or_buffer, read_only=True)
            if hasattr(path_or_buffer, "seek"):
                path_or_buffer.seek(pos)

        ws = wb.active
        rows = list(ws.iter_rows(values_only=True, max_row=5))
        wb.close()

        if len(rows) < 2:
            return None

        # SE16 format: Row 1 has "Table:" in col 0 and the table name in col 3
        row1 = rows[1] if len(rows) > 1 else ()
        if row1 and len(row1) > 0:
            cell0 = str(row1[0]).strip() if row1[0] else ""
            if cell0 == "Table:":
                # Table name can be in col 3 (with leading spaces) or elsewhere
                for cell in row1[1:]:
                    val = str(cell).strip() if cell else ""
                    if val and val != "Table:":
                        return val.upper()

        # Also check row 0 in case format varies
        row0 = rows[0] if rows else ()
        if row0 and len(row0) > 0:
            cell0 = str(row0[0]).strip() if row0[0] else ""
            if cell0 == "Table:":
                for cell in row0[1:]:
                    val = str(cell).strip() if cell else ""
                    if val:
                        return val.upper()

    except Exception:
        pass

    return None


# Column signatures for each supported SAP table
TABLE_SIGNATURES = {
    "USR02": {"BNAME", "USTYP", "UFLAG"},
    "AGR_USERS": {"AGR_NAME", "UNAME", "FROM_DAT", "TO_DAT"},
    "AGR_1251": {"AGR_NAME", "OBJECT", "AUTH", "FIELD"},
    "AGR_TCODES": {"AGR_NAME", "TCODE"},
    "AGR_DEFINE": {"AGR_NAME", "PARENT_AGR"},
    "AGR_AGRS": {"PARENT_AGR", "CHILD_AGR"},
    "TSTC": {"TCODE", "PGMNA"},
    "TSTCT": {"TCODE", "TTEXT"},
}

# All tables the system knows about
KNOWN_TABLES = {
    "USR02", "USR41", "USH02", "USR40",
    "AGR_USERS", "AGR_DEFINE", "AGR_AGRS", "AGR_1251", "AGR_TCODES",
    "USOBT_C", "USOBX_C", "TSTC", "TSTCT",
}


def identify_table_from_file(path: Path) -> str | None:
    """Identify which SAP table a file represents using 5-layer detection.

    1. Exact filename match (USR02.xlsx)
    2. Table name in filename (EXPORT_USR02_20260422.xlsx)
    3. SE16 metadata inside the file (reads 'Table:' row)
    4. Column-header heuristic (matches known column patterns)
    5. Content-based classification (field dictionary matching)
    """
    stem = path.stem.upper()

    # 1. Exact filename match
    if stem in KNOWN_TABLES:
        return stem

    # 2. Table name substring in filename
    for table in KNOWN_TABLES:
        if table in stem:
            return table

    # 3. SE16 metadata
    detected = detect_table_name(path)
    if detected and detected in KNOWN_TABLES:
        return detected

    # 4. Column-header heuristic
    try:
        wb = openpyxl.load_workbook(str(path), read_only=True)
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
            return best_match
    except Exception:
        pass

    # 5. Content-based classification fallback (field dictionary)
    try:
        from sap_security_analyzer.parsers.content_classifier import classify_dataframe

        suffix = path.suffix.lower()
        if suffix in (".xlsx", ".xls"):
            df = parse_excel(path)
        elif suffix in (".csv", ".tsv"):
            df = parse_csv(path)
        else:
            return None

        results = classify_dataframe(df)
        if results and results[0].tier in ("auto_accept", "ambiguous"):
            return results[0].canonical_table
    except Exception:
        pass

    return None


def parse_excel(path_or_buffer, filename: str | None = None) -> pd.DataFrame:
    """Parse an Excel file, auto-detecting SE16 vs flat format.

    Accepts a Path, str, or file-like buffer (e.g. BytesIO from Streamlit upload).
    Returns a clean DataFrame with stripped string values.
    Extra columns in the export are kept (analyzers ignore what they don't need).
    """
    if isinstance(path_or_buffer, (str, Path)):
        name = Path(path_or_buffer).name
        wb = openpyxl.load_workbook(str(path_or_buffer), read_only=True)
    else:
        name = filename or "uploaded_file"
        wb = openpyxl.load_workbook(path_or_buffer, read_only=True)

    ws = wb.active
    rows = list(ws.iter_rows(values_only=True))
    wb.close()

    if len(rows) < 2:
        raise ValueError(f"File {name} has only {len(rows)} rows — no usable data")

    if _is_se16_format(rows):
        logger.info("Detected SE16 export format for %s", name)
        return _parse_se16(rows, name)
    else:
        logger.info("Detected flat Excel format for %s", name)
        return _parse_flat(rows, name)


def _is_se16_format(rows: list[tuple]) -> bool:
    """Detect SE16 export layout by inspecting first few rows."""
    if len(rows) < 7:
        return False

    first_cell = str(rows[0][0]).strip() if rows[0] and rows[0][0] else ""
    second_row = str(rows[1][0]).strip() if len(rows) > 1 and rows[1] and rows[1][0] else ""

    # SE16 exports typically have "Table:" or the SAP table name in early rows
    if "Table:" in second_row or "Table:" in first_cell:
        return True

    # Another heuristic: if row 0 is empty/blank and row 1 has metadata
    if not first_cell and second_row and "Displayed" in str(rows[2][0] if rows[2] and rows[2][0] else ""):
        return True

    # Check if row 4 looks like headers (multiple non-empty cells) and row 5 is empty
    row4 = rows[4] if len(rows) > 4 else ()
    row5 = rows[5] if len(rows) > 5 else ()
    non_empty_r4 = sum(1 for v in row4 if v and str(v).strip())
    non_empty_r5 = sum(1 for v in row5 if v and str(v).strip())

    if non_empty_r4 >= 3 and non_empty_r5 == 0:
        return True

    return False


def _parse_se16(rows: list[tuple], filename: str) -> pd.DataFrame:
    """Parse SE16 format: headers on row 4 (0-indexed), data from row 6."""
    if len(rows) < 7:
        raise ValueError(f"{filename}: SE16 format requires at least 7 rows")

    header_row = rows[4]
    col_indices = []
    col_names = []
    for i, val in enumerate(header_row):
        if val and str(val).strip():
            col_indices.append(i)
            col_names.append(str(val).strip())

    if not col_names:
        raise ValueError(f"{filename}: No column headers found on row 5")

    records = []
    for row in rows[6:]:
        record = {}
        for idx, name in zip(col_indices, col_names):
            val = row[idx] if idx < len(row) else None
            record[name] = str(val).strip() if val is not None else ""
        records.append(record)

    df = pd.DataFrame(records, columns=col_names)
    df = _clean_dataframe(df)
    logger.info("%s: loaded %d rows, %d columns (SE16)", filename, len(df), len(df.columns))
    return df


def _parse_flat(rows: list[tuple], filename: str) -> pd.DataFrame:
    """Parse flat Excel: headers on row 0, data from row 1."""
    header_row = rows[0]
    col_names = [str(v).strip() for v in header_row if v and str(v).strip()]

    if not col_names:
        raise ValueError(f"{filename}: No column headers found on row 1")

    col_indices = [i for i, v in enumerate(header_row) if v and str(v).strip()]

    records = []
    for row in rows[1:]:
        record = {}
        for idx, name in zip(col_indices, col_names):
            val = row[idx] if idx < len(row) else None
            record[name] = str(val).strip() if val is not None else ""
        records.append(record)

    df = pd.DataFrame(records, columns=col_names)
    df = _clean_dataframe(df)
    logger.info("%s: loaded %d rows, %d columns (flat)", filename, len(df), len(df.columns))
    return df


def parse_csv(path: Path) -> pd.DataFrame:
    """Parse a CSV or TSV file."""
    suffix = path.suffix.lower()
    sep = "\t" if suffix == ".tsv" else ","

    # Handle UTF-8 BOM
    df = pd.read_csv(path, sep=sep, encoding="utf-8-sig", dtype=str)
    df = df.apply(lambda col: col.str.strip() if col.dtype == "object" else col)
    df = _clean_dataframe(df)
    logger.info("%s: loaded %d rows, %d columns (CSV)", path.name, len(df), len(df.columns))
    return df


def _clean_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Drop fully empty rows and "None" artifacts."""
    df = df.replace({"None": "", "none": "", "null": ""})
    df = df.dropna(how="all").reset_index(drop=True)
    df = df[df.apply(lambda r: any(str(v).strip() != "" for v in r), axis=1)].reset_index(drop=True)
    return df
