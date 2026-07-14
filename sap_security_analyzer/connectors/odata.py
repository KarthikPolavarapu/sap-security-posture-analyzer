"""Bounded, read-only OData connector for SAP Gateway-style endpoints."""

from __future__ import annotations

import base64
import json
import ssl
from dataclasses import dataclass, field
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlparse
from urllib.request import Request, urlopen

import pandas as pd

from sap_security_analyzer.connectors.base import ConnectorResult, build_manifest
from sap_security_analyzer.parsers.data_store import DataStore, InputSecurityError


@dataclass
class ODataConnector:
    base_url: str
    endpoints: dict[str, str]
    source_system: str
    client: str = ""
    username: str = ""
    password: str = field(default="", repr=False)
    bearer_token: str = field(default="", repr=False)
    timeout_seconds: float = 20.0
    max_pages: int = 25
    max_rows_per_table: int = 250_000
    max_response_bytes: int = 20 * 1024 * 1024
    verify_tls: bool = True
    extra_headers: dict[str, str] = field(default_factory=dict)
    connector_id: str = "odata"

    def __post_init__(self) -> None:
        parsed = urlparse(self.base_url)
        if parsed.scheme not in ({"https"} if self.verify_tls else {"http", "https"}):
            raise ValueError("OData base_url must use HTTPS unless verify_tls is explicitly disabled")
        if not parsed.netloc:
            raise ValueError("OData base_url must include a host")
        if self.username and not self.password:
            raise ValueError("A password is required when username authentication is configured")

    @property
    def _origin(self) -> tuple[str, str]:
        parsed = urlparse(self.base_url)
        return parsed.scheme.lower(), parsed.netloc.lower()

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "User-Agent": "sap-security-analyzer-readonly/3",
            **self.extra_headers,
        }
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        elif self.username:
            token = base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        return headers

    def _safe_url(self, url: str) -> str:
        absolute = urljoin(self.base_url.rstrip("/") + "/", url)
        parsed = urlparse(absolute)
        if (parsed.scheme.lower(), parsed.netloc.lower()) != self._origin:
            raise InputSecurityError("OData pagination attempted to leave the configured origin")
        return absolute

    def _fetch_json(self, url: str) -> dict[str, Any]:
        request = Request(self._safe_url(url), headers=self._headers(), method="GET")
        context = None
        if not self.verify_tls:
            context = ssl._create_unverified_context()  # noqa: SLF001 - explicit test-only option
        try:
            with urlopen(request, timeout=self.timeout_seconds, context=context) as response:
                content_length = response.headers.get("Content-Length")
                if content_length and int(content_length) > self.max_response_bytes:
                    raise InputSecurityError("OData response exceeds configured size limit")
                body = response.read(self.max_response_bytes + 1)
                if len(body) > self.max_response_bytes:
                    raise InputSecurityError("OData response exceeds configured size limit")
        except HTTPError as exc:
            raise ConnectionError(f"OData request failed with HTTP {exc.code}") from exc
        except URLError as exc:
            raise ConnectionError(f"OData request failed: {exc.reason}") from exc
        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            raise ValueError("OData endpoint returned invalid JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("OData endpoint returned a non-object JSON payload")
        return payload

    @staticmethod
    def _extract_rows(payload: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None]:
        if isinstance(payload.get("value"), list):
            return payload["value"], payload.get("@odata.nextLink")
        legacy = payload.get("d")
        if isinstance(legacy, dict):
            results = legacy.get("results", [])
            if isinstance(results, list):
                return results, legacy.get("__next")
        raise ValueError("OData response does not contain a supported result collection")

    def _collect_table(self, endpoint: str) -> pd.DataFrame:
        rows: list[dict[str, Any]] = []
        next_url: str | None = endpoint
        pages = 0
        while next_url:
            if pages >= self.max_pages:
                raise InputSecurityError("OData pagination exceeded configured page limit")
            payload = self._fetch_json(next_url)
            page_rows, next_url = self._extract_rows(payload)
            rows.extend(row for row in page_rows if isinstance(row, dict))
            if len(rows) > self.max_rows_per_table:
                raise InputSecurityError("OData table exceeded configured row limit")
            pages += 1
        return pd.DataFrame(rows)

    def collect(self) -> ConnectorResult:
        tables: dict[str, pd.DataFrame] = {}
        uris: dict[str, str] = {}
        for table_name, endpoint in sorted(self.endpoints.items()):
            canonical = table_name.upper()
            tables[canonical] = self._collect_table(endpoint)
            uris[canonical] = self._safe_url(endpoint)
        store = DataStore.load_from_dataframes(
            tables,
            connector_id=self.connector_id,
            source_system=self.source_system,
            client=self.client,
            source_uris=uris,
        )
        return ConnectorResult(
            data_store=store,
            manifest=build_manifest(
                self.connector_id,
                store,
                source_system=self.source_system,
                client=self.client,
                metadata={
                    "base_origin": f"{self._origin[0]}://{self._origin[1]}",
                    "read_only": True,
                    "tls_verified": self.verify_tls,
                },
            ),
        )
