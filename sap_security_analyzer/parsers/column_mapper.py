"""Column mapper — renames DataFrame columns to canonical SAP names.

Takes a DataFrame and a ClassificationResult, renames matched columns
to their canonical names. Unmapped columns are preserved as-is.
"""

from __future__ import annotations

import logging

import pandas as pd

from sap_security_analyzer.parsers.content_classifier import ClassificationResult

logger = logging.getLogger(__name__)


def map_columns(df: pd.DataFrame, classification: ClassificationResult) -> pd.DataFrame:
    """Rename DataFrame columns from aliases to canonical SAP field names.

    Only columns present in classification.column_mapping are renamed.
    Unmapped columns are left unchanged — analyzers ignore what they don't need.

    Returns a new DataFrame (does not mutate the original).
    """
    if not classification.column_mapping:
        return df

    # Build rename dict: only include columns that actually need renaming
    rename_map = {}
    for original_col, canonical_col in classification.column_mapping.items():
        if original_col != canonical_col and original_col in df.columns:
            rename_map[original_col] = canonical_col

    if not rename_map:
        return df

    renamed = df.rename(columns=rename_map)
    logger.info(
        "Mapped %d columns for %s: %s",
        len(rename_map),
        classification.canonical_table,
        ", ".join(f"{k} -> {v}" for k, v in rename_map.items()),
    )
    return renamed
