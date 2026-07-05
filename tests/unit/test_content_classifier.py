"""Unit tests for the content-based file classifier."""

import pandas as pd
import pytest

from sap_security_analyzer.parsers.content_classifier import (
    THRESHOLD_AMBIGUOUS,
    THRESHOLD_AUTO_ACCEPT,
    ClassificationResult,
    classify_dataframe,
    load_field_dictionary,
)
from sap_security_analyzer.parsers.column_mapper import map_columns


class TestFieldDictionary:
    """Tests for loading the field dictionary."""

    def test_load_field_dictionary(self):
        domains = load_field_dictionary()
        assert len(domains) >= 7
        assert "user_master" in domains
        assert "role_user_assignment" in domains
        assert "authorization_values" in domains
        assert "system_parameters" in domains

    def test_domain_has_required_attributes(self):
        domains = load_field_dictionary()
        for name, domain in domains.items():
            assert domain.canonical_table, f"{name} missing canonical_table"
            assert domain.min_required_fields >= 1, f"{name} min_required_fields < 1"
            assert domain.priority > 0, f"{name} priority <= 0"
            assert len(domain.fields) > 0, f"{name} has no fields"


class TestSE16CanonicalColumns:
    """Files with exact SAP column names should auto-classify."""

    def test_usr02_canonical(self):
        df = pd.DataFrame({
            "BNAME": ["USER1", "USER2"],
            "USTYP": ["A", "B"],
            "UFLAG": ["0", "32"],
            "TRDAT": ["01.01.2026", "15.03.2026"],
            "ERDAT": ["01.06.2020", "01.01.2021"],
        })
        results = classify_dataframe(df)
        assert len(results) >= 1
        best = results[0]
        assert best.domain_name == "user_master"
        assert best.canonical_table == "USR02"
        assert best.confidence >= THRESHOLD_AUTO_ACCEPT
        assert best.tier == "auto_accept"

    def test_agr_users_canonical(self):
        df = pd.DataFrame({
            "UNAME": ["USER1"],
            "AGR_NAME": ["Z:ROLE_A"],
            "FROM_DAT": ["01.01.2026"],
            "TO_DAT": ["31.12.9999"],
        })
        results = classify_dataframe(df)
        assert len(results) >= 1
        best = results[0]
        assert best.domain_name == "role_user_assignment"
        assert best.canonical_table == "AGR_USERS"
        assert best.confidence >= THRESHOLD_AUTO_ACCEPT

    def test_agr_1251_canonical(self):
        df = pd.DataFrame({
            "AGR_NAME": ["Z:ROLE_A"],
            "OBJECT": ["S_TCODE"],
            "AUTH": ["AUTH001"],
            "FIELD": ["TCD"],
            "LOW": ["SE38"],
            "HIGH": [""],
        })
        results = classify_dataframe(df)
        assert len(results) >= 1
        best = results[0]
        assert best.domain_name == "authorization_values"
        assert best.canonical_table == "AGR_1251"
        assert best.confidence >= THRESHOLD_AUTO_ACCEPT


class TestRenamedColumns:
    """Files with human-readable column names should be classified and mapped."""

    def test_user_master_aliases(self):
        df = pd.DataFrame({
            "User Name": ["USER1", "USER2"],
            "Lock Status": ["0", "32"],
            "User Type": ["A", "B"],
            "Last Login": ["01.01.2026", "15.03.2026"],
        })
        results = classify_dataframe(df)
        assert len(results) >= 1
        best = results[0]
        assert best.domain_name == "user_master"
        # Verify column mapping
        assert "User Name" in best.column_mapping
        assert best.column_mapping["User Name"] == "BNAME"
        assert best.column_mapping["Lock Status"] == "UFLAG"
        assert best.column_mapping["User Type"] == "USTYP"
        assert best.column_mapping["Last Login"] == "TRDAT"

    def test_column_mapper_renames(self):
        df = pd.DataFrame({
            "User Name": ["USER1"],
            "Lock Status": ["0"],
            "User Type": ["A"],
            "Last Login": ["01.01.2026"],
        })
        results = classify_dataframe(df)
        best = results[0]
        mapped_df = map_columns(df, best)
        assert "BNAME" in mapped_df.columns
        assert "UFLAG" in mapped_df.columns
        assert "USTYP" in mapped_df.columns
        assert "TRDAT" in mapped_df.columns


class TestAmbiguousTwoDomainFile:
    """Files matching multiple domains within confidence gap."""

    def test_agr_name_uname_tcode_ambiguous(self):
        """AGR_NAME + UNAME matches AGR_USERS (2/4 fields).
        AGR_NAME + TCODE matches AGR_TCODES (2/2 fields).
        AGR_TCODES has higher recall so it should score higher,
        but the overlap means both should be surfaced.
        """
        df = pd.DataFrame({
            "AGR_NAME": ["Z:ROLE_A"],
            "UNAME": ["USER1"],
            "TCODE": ["SE38"],
        })
        results = classify_dataframe(df)
        assert len(results) >= 2
        # Both should be present — check the two relevant domains exist
        domain_names = {r.domain_name for r in results}
        assert "role_user_assignment" in domain_names
        assert "role_transactions" in domain_names


class TestZTableReject:
    """Z-table with only one matching field should be rejected."""

    def test_ztable_below_min_required(self):
        df = pd.DataFrame({
            "BNAME": ["USER1"],
            "ZCUSTOM_FIELD1": ["VAL1"],
            "ZCUSTOM_FIELD2": ["VAL2"],
        })
        results = classify_dataframe(df)
        # user_master requires min_required_fields=3, but only BNAME matches
        # Should either be empty or all results below auto-accept
        user_results = [r for r in results if r.domain_name == "user_master"]
        assert len(user_results) == 0  # min_required_fields not met → confidence = 0


class TestValidDomainWithNoise:
    """Extra unmapped columns should not penalize classification."""

    def test_agr_users_with_noise(self):
        df = pd.DataFrame({
            "AGR_NAME": ["Z:ROLE_A"],
            "UNAME": ["USER1"],
            "FROM_DAT": ["01.01.2026"],
            "TO_DAT": ["31.12.9999"],
            "EXTRA1": ["foo"],
            "EXTRA2": ["bar"],
            "NOTES": ["some note"],
        })
        results = classify_dataframe(df)
        assert len(results) >= 1
        best = results[0]
        assert best.domain_name == "role_user_assignment"
        # 4/4 domain fields matched → recall = 1.0
        assert best.confidence >= THRESHOLD_AUTO_ACCEPT
        # Noise columns preserved in unmapped
        assert "EXTRA1" in best.unmapped_columns
        assert "EXTRA2" in best.unmapped_columns
        assert "NOTES" in best.unmapped_columns


class TestEmptyDataFrame:
    """Classification should work on headers alone (0 data rows)."""

    def test_empty_with_matching_headers(self):
        df = pd.DataFrame(columns=["AGR_NAME", "TCODE"])
        results = classify_dataframe(df)
        assert len(results) >= 1
        best = results[0]
        assert best.domain_name == "role_transactions"
        assert best.canonical_table == "AGR_TCODES"

    def test_headers_only_no_data(self):
        df = pd.DataFrame(columns=["AGR_NAME", "OBJECT", "AUTH", "FIELD"])
        results = classify_dataframe(df)
        assert len(results) >= 1
        best = results[0]
        assert best.domain_name == "authorization_values"


class TestValueHints:
    """Value hints should boost confidence for matching patterns."""

    def test_system_params_value_hints(self):
        """Column named 'Data' with parameter-like values should match system_params
        via value hint boosting when combined with the right alias."""
        df = pd.DataFrame({
            "Parameter Name": [
                "login/min_password_lng",
                "login/fails_to_user_lock",
                "rdisp/gui_auto_logout",
            ],
            "Current Value": ["8", "5", "900"],
        })
        results = classify_dataframe(df)
        assert len(results) >= 1
        best = results[0]
        assert best.domain_name == "system_parameters"
        assert best.canonical_table == "SYSTEM_PARAMS"


class TestDiscriminatorBonus:
    """Discriminator fields should boost the right domain."""

    def test_auth_discriminators_win(self):
        """AGR_NAME + OBJECT + AUTH should favor authorization_values
        over role_user_assignment (which also has AGR_NAME)."""
        df = pd.DataFrame({
            "AGR_NAME": ["Z:ROLE_A"],
            "OBJECT": ["S_TCODE"],
            "AUTH": ["AUTH001"],
        })
        results = classify_dataframe(df)
        assert len(results) >= 1
        best = results[0]
        assert best.domain_name == "authorization_values"


class TestSystemParamsRSPARAM:
    """RSPARAM-like format with friendly column names."""

    def test_rsparam_format(self):
        df = pd.DataFrame({
            "Parameter": ["login/fails_to_user_lock", "login/min_password_lng"],
            "Value": ["5", "8"],
        })
        results = classify_dataframe(df)
        assert len(results) >= 1
        best = results[0]
        assert best.domain_name == "system_parameters"
        # Verify mapping
        assert best.column_mapping.get("Parameter") == "name"
        assert best.column_mapping.get("Value") == "current_value"


class TestClassificationResult:
    """Test the ClassificationResult dataclass."""

    def test_tier_auto_accept(self):
        r = ClassificationResult(
            domain_name="test",
            canonical_table="TEST",
            confidence=0.85,
            column_mapping={},
            unmapped_columns=[],
        )
        assert r.tier == "auto_accept"

    def test_tier_ambiguous(self):
        r = ClassificationResult(
            domain_name="test",
            canonical_table="TEST",
            confidence=0.55,
            column_mapping={},
            unmapped_columns=[],
        )
        assert r.tier == "ambiguous"

    def test_tier_reject(self):
        r = ClassificationResult(
            domain_name="test",
            canonical_table="TEST",
            confidence=0.20,
            column_mapping={},
            unmapped_columns=[],
        )
        assert r.tier == "reject"
