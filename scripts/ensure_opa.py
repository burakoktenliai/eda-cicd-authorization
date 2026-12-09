#!/usr/bin/env python3
"""Provision and verify official CNCF Open Policy Agent v1.0.0 into ./bin/opa."""
from __future__ import annotations

from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from eda_v2.opa_resolver import resolve_opa_binary  # noqa: E402


def main() -> int:
    opa = resolve_opa_binary(ROOT, auto_download=True)
    if opa is None:
        print("ERROR: Could not locate or download CNCF OPA v1.0.0.", file=sys.stderr)
        return 1
    ver = subprocess.check_output([str(opa), "version"]).decode("utf-8").splitlines()[0]
    print(f"[OK] OPA ready at {opa} ({ver})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
