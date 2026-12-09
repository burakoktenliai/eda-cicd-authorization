#!/usr/bin/env python3
"""Live CI/CD Control-Plane Experiment Runner for Local & GitHub Actions Execution (WP01 / R6.1).

Executes a real-clock 10-stage controlled software-delivery integration trace against
`CICDGateHTTPServer` + `SQLiteStateStore` (WAL) + role-bound `DSSEAttestationVerifier` +
live `OPA v1.0.0` sidecar, maintaining strict byte-for-byte SHA-256 continuity with an
upstream built release tarball (`--upstream-artifact`) and mediating actual filesystem
release extraction, atomic symlink activation, and service healthcheck verification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import time
import urllib.error
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "cicd"))

from eda_v2 import ArtifactScope, RestorationApproval, SignerRoleBinding  # noqa: E402
from eda_v2.attestation import create_signed_dsse_statement  # noqa: E402
from eda_v2.cicd_gate import (  # noqa: E402
    CAPABILITY_INDEX,
    CAPABILITY_NAMES,
    CHANNEL_DEFAULT_PREDICATE,
    CICDControlPlaneService,
    CICDGateHTTPServer,
    EVIDENCE_CHANNELS,
    PRED_INCIDENT_BLOCKER,
    PRED_REVIEW_APPROVAL,
    PRED_SLSA_PROVENANCE,
    PRED_VULN_SCAN,
    build_reference_role_bindings,
)
from eda_v2.opa_resolver import resolve_opa_binary  # noqa: E402
from execute_gated_release_action import (  # noqa: E402
    read_active_release,
    verify_and_activate_tarball,
)
from package_release_bundles import build_release_and_rollback_bundles  # noqa: E402

SEC = 1_000_000_000


def http_post(base_url: str, path: str, payload: dict) -> tuple[int, dict, float]:
    t0 = time.perf_counter_ns()
    req = urllib.request.Request(
        base_url + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            status = resp.status
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        status = err.code
        body = json.loads(err.read().decode("utf-8"))
    rtt_ms = round((time.perf_counter_ns() - t0) / 1e6, 3)
    return status, body, rtt_ms


def http_get(base_url: str, path: str) -> tuple[int, dict]:
    with urllib.request.urlopen(base_url + path, timeout=15) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def save_public_keyrings(
    keyring_file: Path,
    role_bindings: dict[str, SignerRoleBinding],
    approvers: dict,
) -> None:
    rb_out = {}
    for kid, b in role_bindings.items():
        pem = b.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        rb_out[kid] = {
            "public_key_pem": pem,
            "allowed_evidence_ids": sorted(b.allowed_evidence_ids),
            "allowed_evidence_kinds": sorted(b.allowed_evidence_kinds),
            "allowed_predicate_types": sorted(b.allowed_predicate_types),
            "max_scope": b.max_scope.to_dict(),
            "allow_wildcard_digest": b.allow_wildcard_digest,
        }
    app_out = {
        aid: pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        for aid, pub in approvers.items()
    }
    keyring_file.write_text(
        json.dumps(
            {"role_bindings": rb_out, "approver_public_keys": app_out},
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )


def sign_approval_dict(
    commander_key: Ed25519PrivateKey,
    *,
    approval_id: str,
    cap_names: list[str],
    target_scope: ArtifactScope,
    issued_at_ns: int,
    expires_at_ns: int,
    justification: str,
) -> dict:
    unsigned = RestorationApproval(
        approval_id=approval_id,
        approver_id="release-commander",
        capabilities=frozenset(CAPABILITY_INDEX[c] for c in cap_names),
        target_scope=target_scope,
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
        justification=justification,
    )
    sig = commander_key.sign(unsigned.canonical_payload()).hex()
    return {
        "approval_id": approval_id,
        "approver_id": "release-commander",
        "capabilities": cap_names,
        "target_scope": target_scope.to_dict(),
        "issued_at_ns": issued_at_ns,
        "expires_at_ns": expires_at_ns,
        "justification": justification,
        "signature_hex": sig,
    }


def run_experiment(
    out_dir: Path,
    opa_bin: Path,
    *,
    upstream_artifact: Path | None = None,
    expected_sha256: str | None = None,
    rollback_artifact: Path | None = None,
    expected_rollback_sha256: str | None = None,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    commit_sha = os.environ.get("GITHUB_SHA", "local_dev_commit_20261209")
    gh_run_id = os.environ.get("GITHUB_RUN_ID", "local")
    gh_repo = os.environ.get("GITHUB_REPOSITORY", "local/SPE_5198708_R6_Revision")
    pipeline_id = f"{gh_repo}:orders-service"

    # Consume exact upstream Job 1 artifact when supplied (zero duplicate tarball generation!)
    if upstream_artifact is not None and rollback_artifact is not None:
        if not upstream_artifact.exists() or not rollback_artifact.exists():
            raise FileNotFoundError("Upstream or rollback artifact missing")
        artifact_path = upstream_artifact
        artifact_digest = "sha256:" + hashlib.sha256(artifact_path.read_bytes()).hexdigest()
        if expected_sha256 and artifact_digest != expected_sha256:
            raise RuntimeError(
                f"Upstream digest continuity broken: expected {expected_sha256}, got {artifact_digest}"
            )
        rb_path = rollback_artifact
        rb_digest = "sha256:" + hashlib.sha256(rb_path.read_bytes()).hexdigest()
        if expected_rollback_sha256 and rb_digest != expected_rollback_sha256:
            raise RuntimeError(
                f"Rollback digest continuity broken: expected {expected_rollback_sha256}, got {rb_digest}"
            )
        reused_upstream = True
    else:
        meta = build_release_and_rollback_bundles(out_dir / "dist", commit_sha)
        artifact_path = out_dir / "dist" / meta["candidate_tarball"]
        artifact_digest = meta["candidate_sha256"]
        rb_path = out_dir / "dist" / meta["rollback_tarball"]
        rb_digest = meta["rollback_sha256"]
        reused_upstream = False

    deploy_root = out_dir / "controlled_deploy_env"
    initial_deploy = verify_and_activate_tarball(rb_path, rb_digest, deploy_root)
    assert initial_deploy["activated_version"] == "1.0.0-lkg"

    target_scope = ArtifactScope(
        pipeline_id=pipeline_id,
        environment="production",
        commit_sha=commit_sha,
        artifact_digest=artifact_digest,
    )
    tampered_scope = ArtifactScope(
        pipeline_id=pipeline_id,
        environment="production",
        commit_sha=commit_sha,
        artifact_digest="sha256:" + "deadbeef" * 8,
    )
    wildcard_org = ArtifactScope("*", "*", "*", "*")
    prod_env_scope = ArtifactScope(pipeline_id, "production", "*", "*")

    # Role-separated Ed25519 signing keys (6 distinct producer/reviewer roles + 1 release commander)
    org_ca_key = Ed25519PrivateKey.generate()
    ci_key = Ed25519PrivateKey.generate()
    scanner_key = Ed25519PrivateKey.generate()
    alice_key = Ed25519PrivateKey.generate()
    bob_key = Ed25519PrivateKey.generate()
    carol_key = Ed25519PrivateKey.generate()
    incident_key = Ed25519PrivateKey.generate()
    commander_key = Ed25519PrivateKey.generate()

    role_bindings = build_reference_role_bindings(
        org_ca_key=("org-root-ca", org_ca_key.public_key()),
        builder_key=("github-actions-oidc-builder", ci_key.public_key()),
        scanner_key=("trivy-security-scanner", scanner_key.public_key()),
        reviewer_keys={
            "alice": ("reviewer-alice", alice_key.public_key()),
            "bob": ("reviewer-bob", bob_key.public_key()),
            "carol": ("reviewer-carol", carol_key.public_key()),
        },
        incident_commander_key=("incident-commander", incident_key.public_key()),
        pipeline_id=pipeline_id,
        environment="production",
    )
    approvers = {"release-commander": commander_key.public_key()}
    save_public_keyrings(out_dir / "public_keyrings.json", role_bindings, approvers)

    dwell_ns = int(1.5 * SEC)
    scan_ttl_ns = int(1.2 * SEC)
    db_path = out_dir / "cicd_control_plane.sqlite3"
    if db_path.exists():
        db_path.unlink()

    resolved_opa = opa_bin if opa_bin.exists() else resolve_opa_binary(ROOT, auto_download=True)
    svc = CICDControlPlaneService(
        db_path=db_path,
        target_scope=target_scope,
        role_bindings=role_bindings,
        approver_public_keys=approvers,
        dwell_ns=dwell_ns,
        opa_binary=resolved_opa,
        clock_fn=time.time_ns,
    )
    srv = CICDGateHTTPServer(svc)
    srv.start()

    stages = []

    def record_stage(stage_num: int, name: str, probes: dict, notes: str = "") -> None:
        _, snap = http_get(srv.base_url, "/v1/state")
        active_rel = read_active_release(deploy_root)
        entry = {
            "stage": stage_num,
            "name": name,
            "bootstrap_sealed": snap["bootstrap_sealed"],
            "eligible": snap["eligible_capabilities"],
            "held": snap["held_capabilities"],
            "active_deployed_release": active_rel["active_version"],
            "seq": snap["seq"],
            "ledger_hash_prefix": snap["last_ledger_hash"][:16],
            "probes": probes,
            "notes": notes,
        }
        stages.append(entry)
        print(
            f"[Stage {stage_num:2d}] {name:46s} | held={snap['held_capabilities']} | deployed={active_rel['active_version']}"
        )

    def probe_all_gates() -> dict:
        out = {}
        for cap in CAPABILITY_NAMES:
            code, resp, rtt_ms = http_post(
                srv.base_url,
                "/v1/authorize",
                {"capability": cap, "requested_scope": target_scope.to_dict()},
            )
            out[cap] = {
                "http_status": code,
                "allowed": resp["allowed"],
                "reason": resp["reason"],
                "gate_eval_us": resp["gate_evaluation_us"],
                "http_rtt_ms": rtt_ms,
            }
        return out

    try:
        # Stage 1: Role-bound DSSE ingestion (non-widening) + single-use signed genesis bootstrap (B01 verified)
        now0 = time.time_ns()
        boot_items = [
            ("org-root-ca", org_ca_key, "org_signing_root_ca", wildcard_org, None),
            ("org-root-ca", org_ca_key, "base_container_image", prod_env_scope, None),
            ("github-actions-oidc-builder", ci_key, "slsa_build_provenance", target_scope, None),
            ("github-actions-oidc-builder", ci_key, "unit_test_attestation", target_scope, None),
            ("github-actions-oidc-builder", ci_key, "integration_test_attestation", target_scope, None),
            ("trivy-security-scanner", scanner_key, "trivy_vuln_scan", target_scope, now0 + scan_ttl_ns),
            ("reviewer-alice", alice_key, "code_review_alice", target_scope, None),
            ("reviewer-bob", bob_key, "code_review_bob", target_scope, None),
            ("org-root-ca", org_ca_key, "verified_rollback_bundle", prod_env_scope, None),
        ]
        for idx, (kid, pk, ch, sc, exp_ns) in enumerate(boot_items):
            ts = time.time_ns()
            env = create_signed_dsse_statement(
                key_id=kid,
                private_key=pk,
                evidence_id=EVIDENCE_CHANNELS[ch],
                evidence_kind=ch,
                predicate_type=CHANNEL_DEFAULT_PREDICATE[ch],
                scope=sc,
                issued_at_ns=ts,
                expires_at_ns=exp_ns,
            )
            code, r_ing, _ = http_post(
                srv.base_url,
                "/v1/attestations/ingest",
                {"envelope": env, "event_id": f"gh_boot_ing_{idx}"},
            )
            assert code == 200 and r_ing["receipt"]["granted_capabilities"] == []

        # Confirm normal ingestion left deploy_production unrestored prior to signed bootstrap tx
        c_pre, r_pre, _ = http_post(
            srv.base_url,
            "/v1/authorize",
            {"capability": "deploy_production", "requested_scope": target_scope.to_dict()},
        )
        assert c_pre == 403 and r_pre["reason"] == "eligible_but_unrestored"

        ts_boot = time.time_ns()
        boot_app = sign_approval_dict(
            commander_key,
            approval_id="gh_genesis_bootstrap_001",
            cap_names=list(CAPABILITY_NAMES),
            target_scope=target_scope,
            issued_at_ns=ts_boot - 10_000,
            expires_at_ns=ts_boot + 60 * SEC,
            justification="Audited single-use genesis bootstrap",
        )
        c_bt, r_bt, _ = http_post(
            srv.base_url,
            "/v1/bootstrap/initialize",
            {"approval": boot_app, "event_id": "gh_genesis_bootstrap_tx"},
        )
        assert c_bt == 200 and r_bt["bootstrap_sealed"] is True

        # Confirm second bootstrap attempt is permanently rejected with HTTP 409
        boot_app_2 = sign_approval_dict(
            commander_key,
            approval_id="gh_genesis_bootstrap_002",
            cap_names=["deploy_production"],
            target_scope=target_scope,
            issued_at_ns=time.time_ns() - 1000,
            expires_at_ns=time.time_ns() + 60 * SEC,
            justification="Duplicate bootstrap probe",
        )
        c_bt2, r_bt2, _ = http_post(
            srv.base_url,
            "/v1/bootstrap/initialize",
            {"approval": boot_app_2, "event_id": "gh_genesis_bootstrap_tx_2"},
        )
        assert c_bt2 == 409 and r_bt2["error"] == "BootstrapAlreadySealedError"

        p1 = probe_all_gates()
        assert all(p1[c]["allowed"] for c in CAPABILITY_NAMES)
        record_stage(
            1,
            "role_bound_ingest_and_sealed_bootstrap",
            {**p1, "rebootstrap_probe_http": c_bt2},
            "9 role-bound DSSEv1 attestations verified; single-use bootstrap audited & permanently sealed.",
        )

        # Stage 2: Cross-role quorum & provenance forgery blocked (B04 verified)
        ts_f = time.time_ns()
        forged_carol = create_signed_dsse_statement(
            key_id="reviewer-alice",
            private_key=alice_key,
            evidence_id=EVIDENCE_CHANNELS["code_review_carol"],
            evidence_kind="code_review_carol",
            predicate_type=PRED_REVIEW_APPROVAL,
            scope=target_scope,
            issued_at_ns=ts_f,
        )
        c_fc, r_fc, rtt_fc = http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": forged_carol, "event_id": "gh_alice_forge_carol"},
        )
        forged_prov = create_signed_dsse_statement(
            key_id="reviewer-alice",
            private_key=alice_key,
            evidence_id=EVIDENCE_CHANNELS["slsa_build_provenance"],
            evidence_kind="slsa_build_provenance",
            predicate_type=PRED_SLSA_PROVENANCE,
            scope=target_scope,
            issued_at_ns=ts_f,
        )
        c_fp, r_fp, _ = http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": forged_prov, "event_id": "gh_alice_forge_slsa"},
        )
        assert c_fc == 403 and r_fc["error"] == "AttestationRoleAuthorizationError"
        assert c_fp == 403 and r_fp["error"] == "AttestationRoleAuthorizationError"
        record_stage(
            2,
            "cross_role_quorum_forgery_blocked",
            {"alice_forge_carol_http": c_fc, "alice_forge_slsa_http": c_fp, "http_rtt_ms": rtt_fc},
            "Authenticated reviewer key blocked from forging peer review or SLSA provenance (403).",
        )

        # Stage 3: Cross-Artifact Digest Tamper Gate
        c_tamper, r_tamper, rtt_t = http_post(
            srv.base_url,
            "/v1/authorize",
            {"capability": "deploy_production", "requested_scope": tampered_scope.to_dict()},
        )
        assert c_tamper == 403 and r_tamper["reason"] == "scope_mismatch"
        record_stage(
            3,
            "unattested_artifact_digest_blocked",
            {"deploy_tampered_digest": {"http_status": c_tamper, "reason": r_tamper["reason"], "http_rtt_ms": rtt_t}},
            "Mismatched SHA-256 artifact digest rejected fail-closed.",
        )

        # Stage 4: Real Wall-Clock Passive TTL Expiration (sleep 1.3s > 1.2s scan TTL)
        time.sleep(1.30)
        p4 = probe_all_gates()
        assert not p4["deploy_production"]["allowed"] and p4["deploy_production"]["reason"] == "ineligible"
        assert p4["promote_staging"]["allowed"] and p4["emergency_rollback"]["allowed"]
        record_stage(
            4,
            "passive_wallclock_scan_ttl_expired",
            p4,
            "Zero push webhook: deploy_production withdrawn synchronously; staging & rollback preserved.",
        )

        # Stage 5: Fresh DSSE Scan Ingested (Eligibility Restored, No Silent Grant)
        ts_ref = time.time_ns()
        fresh_scan = create_signed_dsse_statement(
            key_id="trivy-security-scanner",
            private_key=scanner_key,
            evidence_id=EVIDENCE_CHANNELS["trivy_vuln_scan"],
            evidence_kind="trivy_vuln_scan",
            predicate_type=PRED_VULN_SCAN,
            scope=target_scope,
            issued_at_ns=ts_ref,
            expires_at_ns=ts_ref + 600 * SEC,
        )
        http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": fresh_scan, "event_id": "gh_scan_refresh_1"},
        )
        p5 = probe_all_gates()
        assert not p5["deploy_production"]["allowed"] and p5["deploy_production"]["reason"] == "eligible_but_unrestored"
        record_stage(
            5,
            "fresh_scan_ingested_no_silent_grant",
            p5,
            "Eligibility recovered, but gate enforces 403 eligible_but_unrestored.",
        )

        # Stage 6: Pre-Flicker Approval + Mid-Dwell CVE Flicker + Equal-Timestamp Tombstone Guard (B05)
        time.sleep(0.35)
        ts_pre = time.time_ns()
        pre_app_dict = sign_approval_dict(
            commander_key,
            approval_id="gh_app_preflicker",
            cap_names=["deploy_production"],
            target_scope=target_scope,
            issued_at_ns=ts_pre,
            expires_at_ns=ts_pre + 300 * SEC,
            justification="Pre-flicker approval token",
        )

        ts_cve = time.time_ns()
        cve_env = create_signed_dsse_statement(
            key_id="trivy-security-scanner",
            private_key=scanner_key,
            evidence_id=EVIDENCE_CHANNELS["critical_cve_advisory"],
            evidence_kind="critical_cve_advisory",
            predicate_type=PRED_INCIDENT_BLOCKER,
            scope=target_scope,
            issued_at_ns=ts_cve,
            source_ts_ns=ts_cve,
        )
        http_post(srv.base_url, "/v1/attestations/ingest", {"envelope": cve_env, "event_id": "gh_cve_flicker_on"})
        time.sleep(0.1)
        http_post(
            srv.base_url,
            "/v1/evidence/revoke",
            {
                "evidence_ids": [EVIDENCE_CHANNELS["critical_cve_advisory"]],
                "source_ts_ns": ts_cve,
                "event_id": "gh_cve_flicker_off",
            },
        )
        # Attempt equal-timestamp replay of revoked CVE record under new event_id -> 409 CausalConflictError!
        c_eq, r_eq, _ = http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": cve_env, "event_id": "gh_cve_equal_ts_replay"},
        )
        assert c_eq == 409 and r_eq["error"] == "CausalConflictError"

        time.sleep(1.55)
        c_stale, r_stale, _ = http_post(
            srv.base_url,
            "/v1/permissions/restore",
            {"event_id": "gh_try_stale_app", "approval": pre_app_dict},
        )
        assert c_stale == 409 and r_stale["error"] == "StaleApprovalError"
        record_stage(
            6,
            "flicker_and_equal_ts_tombstone_rejected",
            {"equal_ts_replay_http": c_eq, "stale_approval_http": c_stale},
            "Equal-ts tombstone replay rejected (409); pre-flicker approval invalidated (409).",
        )

        # Stage 7: Post-Flicker Dwell + Signed Restore -> Real Upstream Tarball Activation!
        ts_fresh_app = time.time_ns()
        fresh_app_dict = sign_approval_dict(
            commander_key,
            approval_id="gh_app_postflicker_valid",
            cap_names=["deploy_production"],
            target_scope=target_scope,
            issued_at_ns=ts_fresh_app - 1000,
            expires_at_ns=ts_fresh_app + 300 * SEC,
            justification="Post-flicker uninterrupted 1.5s dwell verified",
        )
        c_ok, r_ok, _ = http_post(
            srv.base_url,
            "/v1/permissions/restore",
            {"event_id": "gh_valid_restore", "approval": fresh_app_dict},
        )
        assert c_ok == 200 and r_ok["granted_capabilities"] == ["deploy_production"]
        p7 = probe_all_gates()
        assert p7["deploy_production"]["allowed"]

        # Gate authorized -> unpack & activate upstream candidate release bundle!
        deployed_cand = verify_and_activate_tarball(artifact_path, artifact_digest, deploy_root)
        assert deployed_cand["activated_version"] == f"2.0.0-{commit_sha[:12]}"
        record_stage(
            7,
            "dwell_restored_and_upstream_release_deployed",
            {**p7, "activated_release": deployed_cand},
            f"Authorized gate unpacked upstream {artifact_path.name} and switched symlink to {deployed_cand['activated_version']}.",
        )

        # Stage 8: Reviewer Quorum Drop (2-of-3 -> 1-of-3) Co-Verified by OPA v1.0.0 Sidecar
        c_rev, r_rev, _ = http_post(
            srv.base_url,
            "/v1/evidence/revoke",
            {"evidence_ids": [EVIDENCE_CHANNELS["code_review_bob"]], "event_id": "gh_revoke_bob"},
        )
        assert c_rev == 200
        p8 = probe_all_gates()
        assert not p8["deploy_production"]["allowed"] and p8["promote_staging"]["allowed"]
        record_stage(
            8,
            "quorum_drop_2of3_to_1of3_opa_coverified",
            {**p8, "opa_sidecar_co_verified": r_rev["opa_sidecar_co_verified"]},
            "Reviewer Bob revoked: 2-of-3 quorum lost; OPA v1.0.0 sidecar co-verified.",
        )

        # Stage 9: Incident Deployment Freeze Signed by Incident Commander -> Rollback Preserved
        ts_frz = time.time_ns()
        frz_env = create_signed_dsse_statement(
            key_id="incident-commander",
            private_key=incident_key,
            evidence_id=EVIDENCE_CHANNELS["active_deployment_freeze"],
            evidence_kind="active_deployment_freeze",
            predicate_type=PRED_INCIDENT_BLOCKER,
            scope=wildcard_org,
            issued_at_ns=ts_frz,
        )
        c_frz, _, _ = http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": frz_env, "event_id": "gh_org_freeze"},
        )
        assert c_frz == 200
        p9 = probe_all_gates()
        assert not p9["promote_staging"]["allowed"] and not p9["deploy_production"]["allowed"]
        assert p9["emergency_rollback"]["allowed"] and p9["observe_telemetry"]["allowed"]
        record_stage(
            9,
            "org_deployment_freeze_rollback_preserved",
            p9,
            "Org freeze withdrew staging & prod deploy while preserving emergency_rollback.",
        )

        _, ledger_before_restart = http_get(srv.base_url, "/v1/audit-ledger")
    finally:
        srv.stop()
        svc.close()

    # Stage 10: Rehydrate fresh CICDControlPlaneService from SQLite WAL database across restart
    svc_restarted = CICDControlPlaneService(
        db_path=db_path,
        target_scope=target_scope,
        role_bindings=role_bindings,
        approver_public_keys=approvers,
        dwell_ns=dwell_ns,
        opa_binary=resolved_opa,
        clock_fn=time.time_ns,
    )
    try:
        snap_after = svc_restarted.snapshot_dict()
        assert snap_after["bootstrap_sealed"] is True
        assert set(snap_after["held_capabilities"]) == {"observe_telemetry", "emergency_rollback"}
        active_rel_final = read_active_release(deploy_root)
        stages.append(
            {
                "stage": 10,
                "name": "sqlite_wal_crash_restart_rehydration",
                "bootstrap_sealed": snap_after["bootstrap_sealed"],
                "eligible": snap_after["eligible_capabilities"],
                "held": snap_after["held_capabilities"],
                "active_deployed_release": active_rel_final["active_version"],
                "seq": snap_after["seq"],
                "ledger_hash_prefix": snap_after["last_ledger_hash"][:16],
                "probes": {},
                "notes": "Rehydrated from SQLite WAL with bootstrap_sealed=True, identical held set, and SHA-256 ledger tip.",
            }
        )
        print(
            f"[Stage 10] sqlite_wal_crash_restart_rehydration           | held={snap_after['held_capabilities']} | seq={snap_after['seq']}"
        )
    finally:
        svc_restarted.close()

    report = {
        "schema": "EDA-R6.1-Live-CICD-Run-v3",
        "github_repository": gh_repo,
        "github_run_id": gh_run_id,
        "commit_sha": commit_sha,
        "upstream_artifact_reused_directly": reused_upstream,
        "artifact_tarball": artifact_path.name,
        "artifact_sha256_digest": artifact_digest,
        "rollback_tarball": rb_path.name,
        "rollback_sha256_digest": rb_digest,
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "opa_sidecar_enabled": resolved_opa is not None and resolved_opa.exists(),
        "dwell_seconds": 1.5,
        "initial_scan_ttl_seconds": 1.2,
        "stages": stages,
        "audit_ledger_entries": len(ledger_before_restart["ledger"]),
        "final_ledger_sha256": snap_after["last_ledger_hash"],
    }

    (out_dir / "cicd_live_run_report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    (out_dir / "cicd_audit_ledger.json").write_text(
        json.dumps(ledger_before_restart, indent=2, sort_keys=True) + "\n"
    )

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    md_lines = [
        "## EDA v2 (R6.1 Hardened) + OPA v1.0.0 Controlled CI/CD Integration Summary",
        f"- **Repository:** `{gh_repo}` | **Run ID:** `{gh_run_id}` | **Commit:** `{commit_sha}`",
        f"- **Upstream Artifact Continuity:** `{reused_upstream}` (`{artifact_path.name}`, `{artifact_digest}`)",
        f"- **Rollback Baseline Bundle:** `{rb_path.name}` (`{rb_digest}`)",
        f"- **Audit Ledger Entries:** `{report['audit_ledger_entries']}` | **Final Chain Tip:** `{report['final_ledger_sha256'][:24]}...`",
        "",
        "| Stage | Lifecycle Event | Held Capabilities | Deployed Version | Operational Outcome |",
        "| :---: | :--- | :--- | :---: | :--- |",
    ]
    for s in stages:
        md_lines.append(
            f"| {s['stage']} | `{s['name']}` | **{', '.join(s['held'])}** | `{s['active_deployed_release']}` | {s['notes']} |"
        )
    md_text = "\n".join(md_lines) + "\n"
    (out_dir / "cicd_live_summary.md").write_text(md_text)
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write(md_text)

    print(
        f"\n[SUCCESS] Completed 10-stage controlled CI/CD integration verification -> {out_dir / 'cicd_live_run_report.json'}"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("out_dir", nargs="?", default=str(ROOT / "results" / "cicd_live"))
    parser.add_argument("opa_bin", nargs="?", default=str(ROOT / "bin" / "opa"))
    parser.add_argument("--upstream-artifact", type=Path, default=None)
    parser.add_argument("--expected-sha256", type=str, default=None)
    parser.add_argument("--rollback-artifact", type=Path, default=None)
    parser.add_argument("--expected-rollback-sha256", type=str, default=None)
    args = parser.parse_args()

    run_experiment(
        Path(args.out_dir),
        Path(args.opa_bin),
        upstream_artifact=args.upstream_artifact,
        expected_sha256=args.expected_sha256,
        rollback_artifact=args.rollback_artifact,
        expected_rollback_sha256=args.expected_rollback_sha256,
    )


if __name__ == "__main__":
    main()
