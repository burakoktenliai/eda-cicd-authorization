"""Pytest configuration ensuring clean-room OPA v1.0.0 resolution/provisioning."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from eda_v2.opa_resolver import resolve_opa_binary  # noqa: E402


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--require-opa",
        action="store_true",
        default=False,
        help="Fail instead of skipping if CNCF OPA v1.0.0 cannot be resolved or downloaded.",
    )


@pytest.fixture(scope="session")
def opa_binary_path(request: pytest.FixtureRequest) -> Path:
    opa = resolve_opa_binary(ROOT, auto_download=True)
    if opa is not None and opa.exists():
        return opa
    if request.config.getoption("--require-opa") or os.environ.get("CI") == "true":
        pytest.fail(
            "CNCF OPA v1.0.0 binary is required (--require-opa / CI=true) and could not be resolved."
        )
    pytest.skip("OPA v1.0.0 binary unavailable in offline environment")
