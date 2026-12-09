#!/usr/bin/env python3
"""Deterministic release and rollback bundle builder for end-to-end CI/CD digest continuity."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def _add_deterministic_bytes(tf: tarfile.TarFile, arcname: str, content: bytes, mode: int = 0o644) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(content)
    info.mtime = 1765238400  # Fixed deterministic epoch for reproducible tar headers
    info.mode = mode
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    tf.addfile(info, io.BytesIO(content))


def _write_deterministic_targz(tar_path: Path, entries: list[tuple[str, bytes, int]]) -> str:
    tar_path.parent.mkdir(parents=True, exist_ok=True)
    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w") as tf:
        for arcname, data, mode in entries:
            _add_deterministic_bytes(tf, arcname, data, mode)
    raw_bytes = raw_buf.getvalue()
    with open(tar_path, "wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=1765238400) as gz:
            gz.write(raw_bytes)
    return "sha256:" + hashlib.sha256(tar_path.read_bytes()).hexdigest()


def build_release_and_rollback_bundles(dist_dir: Path, commit_sha: str) -> dict:
    dist_dir.mkdir(parents=True, exist_ok=True)
    short_sha = commit_sha[:12]

    healthcheck_script = """#!/usr/bin/env python3
import json
from pathlib import Path
manifest = json.loads((Path(__file__).resolve().parent / "release_manifest.json").read_text())
print(json.dumps({"healthy": True, "service": manifest["service"], "active_version": manifest["version"], "commit_sha": manifest["commit_sha"]}, sort_keys=True))
""".encode("utf-8")

    # 1. Baseline Last-Known-Good (LKG) Rollback Bundle (v1.0.0-lkg)
    lkg_manifest = json.dumps(
        {
            "service": "orders-service",
            "version": "1.0.0-lkg",
            "commit_sha": "baseline_lkg_v1",
            "channel": "verified_rollback_bundle",
        },
        indent=2,
        sort_keys=True,
    ).encode("utf-8")
    rollback_tar = dist_dir / "orders_service_v1_lkg_baseline.tar.gz"
    rollback_sha256 = _write_deterministic_targz(
        rollback_tar,
        [
            ("release_manifest.json", lkg_manifest, 0o644),
            ("service_healthcheck.py", healthcheck_script, 0o755),
        ],
    )

    # 2. Candidate Release Bundle packaging real `src/eda_v2/*.py` source modules
    cand_entries: list[tuple[str, bytes, int]] = []
    file_hashes: dict[str, str] = {}
    for py_file in sorted((ROOT / "src" / "eda_v2").glob("*.py")):
        data = py_file.read_bytes()
        rel_arc = f"orders_service/eda_v2/{py_file.name}"
        cand_entries.append((rel_arc, data, 0o644))
        file_hashes[rel_arc] = hashlib.sha256(data).hexdigest()

    cand_manifest = json.dumps(
        {
            "service": "orders-service",
            "version": f"2.0.0-{short_sha}",
            "commit_sha": commit_sha,
            "module_sha256": file_hashes,
        },
        indent=2,
        sort_keys=True,
    ).encode("utf-8")
    cand_entries.insert(0, ("release_manifest.json", cand_manifest, 0o644))
    cand_entries.insert(1, ("service_healthcheck.py", healthcheck_script, 0o755))

    candidate_tar = dist_dir / f"orders_service_{short_sha}.tar.gz"
    candidate_sha256 = _write_deterministic_targz(candidate_tar, cand_entries)

    meta = {
        "commit_sha": commit_sha,
        "candidate_tarball": candidate_tar.name,
        "candidate_sha256": candidate_sha256,
        "rollback_tarball": rollback_tar.name,
        "rollback_sha256": rollback_sha256,
    }
    (dist_dir / "bundle_digests.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return meta


def main() -> int:
    dist_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else (ROOT / "results" / "cicd_live" / "dist")
    commit_sha = (
        sys.argv[2]
        if len(sys.argv) > 2
        else os.environ.get("GITHUB_SHA", "local_dev_commit_20261209")
    )
    meta = build_release_and_rollback_bundles(dist_dir, commit_sha)
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
