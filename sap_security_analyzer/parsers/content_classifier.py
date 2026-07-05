"""Content-based file classifier for SAP security data.

Classifies DataFrames by matching column names against a field dictionary,
rather than relying on filenames or SE16 metadata. Supports alias matching,
value-hint sampling, discriminator field bonuses, and three-tier confidence
thresholds (auto-accept >= 0.70, ambiguous 0.40-0.69, reject < 0.40).
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

import pandas as pd
import yaml

logger = logging.getLogger(__name__)

# Value hints are checked against first N non-empty values per column
HINT_SAMPLE_SIZE = 50

# Three-tier confidence thresholds
THRESHOLD_AUTO_ACCEPT = 0.70
THRESHOLD_AMBIGUOUS = 0.40

# If top-1 and top-2 are within this gap, treat as ambiguous
CONFIDENCE_GAP = 0.10

# Discriminator field bonus
DISCRIMINATOR_BONUS = 0.15

# Weight split: base confidence vs value-hint score
BASE_WEIGHT = 0.70
HINT_WEIGHT = 0.30


@dataclass
class ClassificationResult:
    """Result of classifying a DataFrame against the field dictionary."""

    domain_name: str
    canonical_table: str
    confidence: float
    column_mapping: dict[str, str]  # original_col -> canonical_col
    unmapped_columns: list[str]
    tier: str = ""  # "auto_accept", "ambiguous", or "reject"

    def __post_init__(self):
        if not self.tier:
            if self.confidence >= THRESHOLD_AUTO_ACCEPT:
                self.tier = "auto_accept"
            elif self.confidence >= THRESHOLD_AMBIGUOUS:
                self.tier = "ambiguous"
            else:
                self.tier = "reject"


@dataclass
class _DomainSpec:
    """Parsed domain specification from the field dictionary."""

    name: str
    canonical_table: str
    description: str
    min_required_fields: int
    priority: int
    discriminator_fields: list[str]
    fields: dict[str, _FieldSpec]  # canonical_name -> spec


@dataclass
class _FieldSpec:
    """Parsed field specification."""

    canonical: str
    semantic: str
    aliases: list[str] = field(default_factory=list)
    value_hints: list[str] = field(default_factory=list)


def _get_dictionary_path() -> Path:
    """Resolve path to the field dictionary YAML."""
    # Relative to this file: ../../config/sap_field_dictionary.yaml
    return Path(__file__).parent.parent.parent / "config" / "sap_field_dictionary.yaml"


@lru_cache(maxsize=1)
def load_field_dictionary() -> dict[str, _DomainSpec]:
    """Load and parse the SAP field dictionary. Cached after first call."""
    path = _get_dictionary_path()
    with open(path) as f:
        raw = yaml.safe_load(f)

    domains: dict[str, _DomainSpec] = {}
    for domain_name, domain_data in raw.get("domains", {}).items():
        fields = {}
        for field_name, field_data in domain_data.get("fields", {}).items():
            fields[field_name] = _FieldSpec(
                canonical=field_data.get("canonical", field_name),
                semantic=field_data.get("semantic", ""),
                aliases=field_data.get("aliases", []),
                value_hints=field_data.get("value_hints", []),
            )
        domains[domain_name] = _DomainSpec(
            name=domain_name,
            canonical_table=domain_data.get("canonical_table", ""),
            description=domain_data.get("description", ""),
            min_required_fields=domain_data.get("min_required_fields", 1),
            priority=domain_data.get("priority", 99),
            discriminator_fields=domain_data.get("discriminator_fields", []),
            fields=fields,
        )

    logger.info("Loaded field dictionary: %d domains", len(domains))
    return domains


def _build_alias_lookup(domain: _DomainSpec) -> dict[str, str]:
    """Build a case-insensitive lookup: normalized_alias -> canonical_field_name.

    Includes the canonical name itself and all aliases.
    """
    lookup: dict[str, str] = {}
    for field_name, fspec in domain.fields.items():
        # Add the canonical field name (exact match)
        lookup[field_name.upper().strip()] = fspec.canonical
        # Add all aliases
        for alias in fspec.aliases:
            lookup[alias.upper().strip()] = fspec.canonical
    return lookup


def _check_value_hints(series: pd.Series, patterns: list[str]) -> float:
    """Check value hints against a pre-sampled Series.

    Returns fraction of patterns that matched at least one value.
    """
    if not patterns or series.empty:
        return 0.0

    sample = series.dropna().head(HINT_SAMPLE_SIZE).astype(str)
    if sample.empty:
        return 0.0

    matched_patterns = 0
    for pattern in patterns:
        try:
            regex = re.compile(pattern)
            if sample.apply(lambda v: bool(regex.search(v))).any():
                matched_patterns += 1
        except re.error:
            continue

    return matched_patterns / len(patterns)


def _score_domain(
    df: pd.DataFrame,
    domain: _DomainSpec,
) -> tuple[float, dict[str, str], list[str]]:
    """Score a DataFrame against a single domain.

    Returns (confidence, column_mapping, unmapped_columns).
    """
    alias_lookup = _build_alias_lookup(domain)
    df_columns_upper = {col.upper().strip(): col for col in df.columns}

    # Match columns
    column_mapping: dict[str, str] = {}  # original_col -> canonical
    matched_canonical: set[str] = set()

    for col_upper, original_col in df_columns_upper.items():
        if col_upper in alias_lookup:
            canonical = alias_lookup[col_upper]
            # Avoid double-mapping: first match wins
            if canonical not in matched_canonical:
                column_mapping[original_col] = canonical
                matched_canonical.add(canonical)

    total_domain_fields = len(domain.fields)
    if total_domain_fields == 0:
        return 0.0, {}, list(df.columns)

    # Base confidence = recall (matched / total domain fields)
    base_confidence = len(matched_canonical) / total_domain_fields

    # Check min_required_fields
    if len(matched_canonical) < domain.min_required_fields:
        return 0.0, column_mapping, [c for c in df.columns if c not in column_mapping]

    # Discriminator bonus
    discriminator_bonus = 0.0
    for disc_field in domain.discriminator_fields:
        if disc_field in matched_canonical:
            discriminator_bonus = DISCRIMINATOR_BONUS
            break  # One discriminator match is enough

    # Value-hint scoring
    hint_score = 0.0
    hints_checked = 0
    hints_passed = 0

    for field_name, fspec in domain.fields.items():
        if not fspec.value_hints:
            continue
        # Find the original column mapped to this canonical field
        original_col = None
        for orig, canon in column_mapping.items():
            if canon == fspec.canonical:
                original_col = orig
                break
        if original_col is None:
            continue

        hints_checked += 1
        score = _check_value_hints(df[original_col], fspec.value_hints)
        if score > 0:
            hints_passed += 1

    if hints_checked > 0:
        hint_score = hints_passed / hints_checked
        final_confidence = base_confidence * BASE_WEIGHT + hint_score * HINT_WEIGHT
    else:
        final_confidence = base_confidence

    final_confidence += discriminator_bonus
    # Cap at 1.0
    final_confidence = min(final_confidence, 1.0)

    unmapped = [c for c in df.columns if c not in column_mapping]

    return final_confidence, column_mapping, unmapped


def classify_dataframe(df: pd.DataFrame) -> list[ClassificationResult]:
    """Classify a DataFrame against all domains in the field dictionary.

    Returns a list of ClassificationResult sorted by confidence descending.
    Results below the reject threshold are excluded.

    If top-1 and top-2 are within CONFIDENCE_GAP of each other, both are
    marked as ambiguous regardless of absolute score.
    """
    domains = load_field_dictionary()
    results: list[ClassificationResult] = []

    for domain_name, domain in domains.items():
        confidence, mapping, unmapped = _score_domain(df, domain)
        if confidence < THRESHOLD_AMBIGUOUS:
            continue

        results.append(ClassificationResult(
            domain_name=domain_name,
            canonical_table=domain.canonical_table,
            confidence=confidence,
            column_mapping=mapping,
            unmapped_columns=unmapped,
        ))

    # Sort by confidence descending, then by priority ascending (lower = higher priority)
    results.sort(key=lambda r: (-r.confidence, domains[r.domain_name].priority))

    # Tie-breaking: if top-1 and top-2 are within gap, mark both as ambiguous
    if len(results) >= 2:
        gap = results[0].confidence - results[1].confidence
        if gap < CONFIDENCE_GAP:
            results[0].tier = "ambiguous"
            results[1].tier = "ambiguous"

    return results
