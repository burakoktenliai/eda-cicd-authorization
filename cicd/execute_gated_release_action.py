#!/usr/bin/env python3
"""Controlled release deployment & emergency rollback executor mediated by HTTP gate."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.request

from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from eda_v2 import ArtifactScope, SignerRoleBinding  # noqa: E402
from eda_v2.cicd_gate import CICDControlPlaneService, CICDGateHTTPServer  # noqa: E402
from eda_v2.opa_resolver import resolve_opa_binary  # noqa: E402


def verify_and_activate_tarball(
    tar_path: Path, expected_sha256: str, deploy_root: Path
) -> dict:
    """Verify artifact SHA-256, unpack into immutable release slot, switch symlink, and run healthcheck."""
    actual = "sha256:" + hashlib.sha256(tar_path.read_bytes()).hexdigest()
    if actual != expected_sha256:
        raise RuntimeError(
            f"Artifact SHA-256 mismatch before deployment: expected {expected_sha256}, got {actual}"
        )

    releases_dir = deploy_root / "production" / "releases"
    releases_dir.mkdir(parents=True, exist_ok=True)
    staging_extract = releases_dir / f"_extract_{tar_path.stem}"
    if staging_extract.exists():
        shutil.rmtree(staging_extract)
    staging_extract.mkdir(parents=True)

    with tarfile.open(tar_path, "r:gz") as tf:
        tf.extractall(staging_extract, filter="data")

    manifest = json.loads((staging_extract / "release_manifest.json").read_text())
    version = str(manifest["version"])
    final_slot = releases_dir / version
    if final_slot.exists():
        shutil.rmtree(final_slot)
    staging_extract.rename(final_slot)

    # Atomic symlink switch (`current.tmp` -> `current`)
    current_link = deploy_root / "production" / "current"
    tmp_link = deploy_root / "production" / "current.tmp"
    if tmp_link.exists() or tmp_link.is_symlink():
        tmp_link.unlink()
    tmp_link.symlink_to(Path("releases") / version)
    tmp_link.replace(current_link)

    # Execute actual deployed service healthcheck script
    proc = subprocess.run(
        [sys.executable, str(current_link / "service_healthcheck.py")],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        text=True,
    )
    health = json.loads(proc.stdout.strip())
    return {
        "activated_version": version,
        "verified_sha256": actual,
        "symlink_target": str(current_link.readlink()),
        "healthcheck": health,
    }


def read_active_release(deploy_root: Path) -> dict:
    current_link = deploy_root / "production" / "current"
    proc = subprocess.run(
        [sys.executable, str(current_link / "service_healthcheck.py")],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        text=True,
    )
    return json.loads(proc.stdout.strip())


def load_persisted_keyrings(keyring_path: Path) -> tuple[dict[str, SignerRoleBinding], dict]:
    raw = json.loads(keyring_path.read_text())
    bindings: dict[str, SignerRoleBinding] = {}
    for kid, entry in raw["role_bindings"].items():
        pub = serialization.load_pem_public_key(entry["public_key_pem"].encode("ascii"))
        bindings[kid] = SignerRoleBinding(
            key_id=kid,
            public_key=pub,
            allowed_evidence_ids=frozenset(entry["allowed_evidence_ids"]),
            allowed_evidence_kinds=frozenset(entry["allowed_evidence_kinds"]),
            allowed_predicate_types=frozenset(entry["allowed_predicate_types"]),
            max_scope=ArtifactScope.from_dict(entry["max_scope"]),
            allow_wildcard_digest=bool(entry["allow_wildcard_digest"]),
        )
    approvers = {
        aid: serialization.load_pem_public_key(pem.encode("ascii"))
        for aid, pem in raw["approver_public_keys"].items()
    }
    return bindings, approvers


def http_authorize(base_url: str, capability: str, requested_scope: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        base_url + "/v1/authorize",
        data=json.dumps(
            {"capability": capability, "requested_scope": requested_scope}
        ).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--capability", required=True, choices=["deploy_production", "emergency_rollback"])
    parser.add_argument("--gate-db", required=True, type=Path)
    parser.add_argument("--keyrings", required=True, type=Path)
    parser.add_argument("--seed-tarball", required=True, type=Path)
    parser.add_argument("--seed-sha256", required=True)
    parser.add_argument("--target-tarball", required=True, type=Path)
    parser.add_argument("--target-sha256", required=True)
    parser.add_argument("--deploy-root", required=True, type=Path)
    parser.add_argument("--expect-allowed", required=True, choices=["true", "false"])
    parser.add_argument("--receipt-out", required=True, type=Path)
    args = parser.parse_args()

    # 1. Initialize controlled filesystem deployment target with seed release
    seed_state = verify_and_activate_tarball(args.seed_tarball, args.seed_sha256, args.deploy_root)

    # 2. Cold-rehydrate CICDGateHTTPServer + OPA sidecar from persisted SQLite WAL database
    bindings, approvers = load_persisted_keyrings(args.keyrings)
    opa_bin = resolve_opa_binary(ROOT, auto_download=True)
    dummy_scope = ArtifactScope("*", "*", "*", "*")
    svc = CICDControlPlaneService(
        db_path=args.gate_db,
        target_scope=dummy_scope,  # Overridden by persisted SQLite WAL target_scope on load_from_store
        role_bindings=bindings,
        approver_public_keys=approvers,
        opa_binary=opa_bin,
    )
    srv = CICDGateHTTPServer(svc)
    srv.start()

    try:
        persisted_scope = svc.state.target_scope.to_dict()
        http_code, gate_resp = http_authorize(srv.base_url, args.capability, persisted_scope)

        executed_mutation = False
        post_deployment = None
        if http_code == 200 and gate_resp.get("allowed"):
            post_deployment = verify_and_activate_tarball(
                args.target_tarball, args.target_sha256, args.deploy_root
            )
            executed_mutation = True

        active_after = read_active_release(args.deploy_root)
    finally:
        srv.stop()
        svc.close()

    expected_bool = args.expect_allowed == "true"
    if bool(gate_resp.get("allowed")) != expected_bool:
        raise RuntimeError(
            f"Unexpected gate decision for {args.capability}: expected allowed={expected_bool}, got {gate_resp}"
        )

    if not expected_bool:
        # Verify fail-closed: active release remained untouched on seed version!
        assert not executed_mutation
        assert active_after["active_version"] == seed_state["activated_version"]
    else:
        assert executed_mutation and post_deployment is not None
        assert active_after["active_version"] == post_deployment["activated_version"]

    receipt = {
        "capability": args.capability,
        "http_status": http_code,
        "gate_decision": gate_resp,
        "seed_active_version": seed_state["activated_version"],
        "deployment_executed": executed_mutation,
        "active_release_after": active_after,
    }
    args.receipt_out.parent.mkdir(parents=True, exist_ok=True)
    args.receipt_out.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
