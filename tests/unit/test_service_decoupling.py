"""Architecture regression tests for shared application services."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def test_fastapi_import_does_not_load_streamlit(tmp_path: Path) -> None:
    """The API must not depend on importing the Streamlit process."""
    code = """
import sys
from sap_security_analyzer.web.server import app
assert app.version == '2.0.0'
assert 'streamlit' not in sys.modules
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
