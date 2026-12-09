"""Platform-aware CNCF Open Policy Agent (OPA v1.0.0) resolver and SHA-256 verifier.

Ensures clean-room artifact reproducibility: locates `EDA_OPA_BIN`, `./bin/opa`, or `opa`
on `PATH`, and when absent can automatically download and cryptographically verify the
pinned official CNCF OPA v1.0.0 static binary for Linux/macOS (x86_64 and arm64).
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import platform
import shutil
import stat
from typing import Optional
import urllib.request


OPA_VERSION = "v1.0.0"

# Official CNCF Open Policy Agent v1.0.0 SHA-256 release digests
PINNED_OPA_V1_ASSETS: dict[tuple[str, str], tuple[str, str]] = {
    ("darwin", "arm64"): (
        "opa_darwin_arm64_static",
        "836cfeaa6713c59ae681e4f1e2f510980ae3df15112adc30dc6cebc5ff636db4",
    ),
    ("darwin", "x86_64"): (
        "opa_darwin_amd64",
        "859acbab43124a43dd6d454de57e2f3c867d451afa289562b872f35ccedfe1f2",
    ),
    ("linux", "x86_64"): (
        "opa_linux_amd64_static",
        "3985fb4814b3860511beac516f59c5509eee9fdc83dbe910b67f3999f743b901",
    ),
    ("linux", "aarch64"): (
        "opa_linux_arm64_static",
        "e1a35b18fc7778534f17ad599378373d43e026aa677d9a7f388cdea83a008c51",
    ),
    ("linux", "arm64"): (
        "opa_linux_arm64_static",
        "e1a35b18fc7778534f17ad599378373d43e026aa677d9a7f388cdea83a008c51",
    ),
}


def resolve_opa_binary(
    project_root: Optional[Path] = None,
    *,
    auto_download: bool = True,
) -> Optional[Path]:
    """Locate or download+SHA256-verify the CNCF OPA v1.0.0 executable."""
    env_override = os.environ.get("EDA_OPA_BIN")
    if env_override:
        p = Path(env_override)
        if p.exists() and os.access(p, os.X_OK):
            return p

    root = project_root or Path(__file__).resolve().parents[2]
    local_bin = root / "bin" / "opa"
    if local_bin.exists() and os.access(local_bin, os.X_OK):
        return local_bin

    which_opa = shutil.which("opa")
    if which_opa:
        return Path(which_opa)

    if not auto_download or os.environ.get("EDA_NO_AUTO_OPA") == "1":
        return None

    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    asset_info = PINNED_OPA_V1_ASSETS.get((sys_name, machine))
    if asset_info is None:
        return None

    asset_name, expected_sha256 = asset_info
    url = f"https://openpolicyagent.org/downloads/{OPA_VERSION}/{asset_name}"
    try:
        local_bin.parent.mkdir(parents=True, exist_ok=True)
        tmp_dest = local_bin.with_suffix(".download")
        with urllib.request.urlopen(url, timeout=30) as resp:
            data = resp.read()
        actual_sha256 = hashlib.sha256(data).hexdigest()
        if actual_sha256 != expected_sha256:
            raise RuntimeError(
                f"OPA v1.0.0 SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
            )
        tmp_dest.write_bytes(data)
        tmp_dest.chmod(tmp_dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        tmp_dest.replace(local_bin)
        return local_bin
    except Exception:
        return None
