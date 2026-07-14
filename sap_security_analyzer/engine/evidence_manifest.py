"""Canonical hashing and optional HMAC sealing for evidence manifests."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
from typing import Any


def _payload(manifest: dict[str, Any]) -> bytes:
    unsigned = copy.deepcopy(manifest)
    unsigned.pop("integrity", None)
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")


def seal_evidence_manifest(
    manifest: dict[str, Any],
    signing_key: str | bytes | None = None,
    key_id: str = "",
) -> dict[str, Any]:
    """Attach a canonical digest and, when configured, an HMAC-SHA256 seal."""
    sealed = copy.deepcopy(manifest)
    payload = _payload(sealed)
    digest = hashlib.sha256(payload).hexdigest()
    integrity: dict[str, Any] = {
        "canonical_sha256": f"sha256:{digest}",
        "signed": bool(signing_key),
    }
    if signing_key:
        key_bytes = signing_key.encode("utf-8") if isinstance(signing_key, str) else signing_key
        signature = hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()
        integrity.update({
            "algorithm": "HMAC-SHA256",
            "key_id": key_id or "environment-key",
            "signature": signature,
        })
    sealed["integrity"] = integrity
    return sealed


def verify_evidence_manifest(
    manifest: dict[str, Any],
    signing_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Verify canonical content integrity and an optional HMAC seal."""
    integrity = manifest.get("integrity", {}) or {}
    payload = _payload(manifest)
    expected_digest = f"sha256:{hashlib.sha256(payload).hexdigest()}"
    digest_valid = hmac.compare_digest(
        str(integrity.get("canonical_sha256", "")), expected_digest
    )
    signed = bool(integrity.get("signed"))
    signature_valid: bool | None = None
    if signed and signing_key:
        key_bytes = signing_key.encode("utf-8") if isinstance(signing_key, str) else signing_key
        expected_signature = hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()
        signature_valid = hmac.compare_digest(
            str(integrity.get("signature", "")), expected_signature
        )
    return {
        "digest_valid": digest_valid,
        "signed": signed,
        "signature_checked": signed and signing_key is not None,
        "signature_valid": signature_valid,
        "algorithm": integrity.get("algorithm", ""),
        "key_id": integrity.get("key_id", ""),
        "valid": digest_valid and (not signed or signature_valid is True),
    }
