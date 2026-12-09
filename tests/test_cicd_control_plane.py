"""End-to-end HTTP control-plane, role-bound DSSE, one-time bootstrap, concurrency & OPA tests."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from eda_v2 import ArtifactScope, RestorationApproval  # noqa: E402
from eda_v2.attestation import create_signed_dsse_statement  # noqa: E402
from eda_v2.cicd_gate import (  # noqa: E402
    CAPABILITY_INDEX,
    CAPABILITY_NAMES,
    CHANNEL_DEFAULT_PREDICATE,
    CICDControlPlaneService,
    CICDGateHTTPServer,
    EVIDENCE_CHANNELS,
    PRED_INCIDENT_BLOCKER,
    PRED_SLSA_PROVENANCE,
    PRED_VULN_SCAN,
    build_reference_role_bindings,
)

SEC = 1_000_000_000


def _http_post(base_url: str, path: str, payload: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        base_url + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _http_get(base_url: str, path: str) -> tuple[int, dict]:
    with urllib.request.urlopen(base_url + path, timeout=10) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def _sign_approval(
    approver_key: Ed25519PrivateKey,
    *,
    approval_id: str,
    approver_id: str,
    cap_names: list[str],
    target_scope: ArtifactScope,
    issued_at_ns: int,
    expires_at_ns: int,
    justification: str,
) -> dict:
    unsigned = RestorationApproval(
        approval_id=approval_id,
        approver_id=approver_id,
        capabilities=frozenset(CAPABILITY_INDEX[c] for c in cap_names),
        target_scope=target_scope,
        issued_at_ns=issued_at_ns,
        expires_at_ns=expires_at_ns,
        justification=justification,
    )
    sig_hex = approver_key.sign(unsigned.canonical_payload()).hex()
    return {
        "approval_id": approval_id,
        "approver_id": approver_id,
        "capabilities": cap_names,
        "target_scope": target_scope.to_dict(),
        "issued_at_ns": issued_at_ns,
        "expires_at_ns": expires_at_ns,
        "justification": justification,
        "signature_hex": sig_hex,
    }


def test_http_cicd_gate_end_to_end_lifecycle_with_opa_sidecar(
    tmp_path: Path, opa_binary_path: Path
):
    """Exercises full HTTP webhook ingestion, one-time signed bootstrap, TTL expiry, freeze rollback preservation, and concurrency."""
    org_ca_key = Ed25519PrivateKey.generate()
    ci_key = Ed25519PrivateKey.generate()
    sec_key = Ed25519PrivateKey.generate()
    rev_alice = Ed25519PrivateKey.generate()
    rev_bob = Ed25519PrivateKey.generate()
    rev_carol = Ed25519PrivateKey.generate()
    incident_key = Ed25519PrivateKey.generate()
    untrusted_key = Ed25519PrivateKey.generate()
    approver_key = Ed25519PrivateKey.generate()

    role_bindings = build_reference_role_bindings(
        org_ca_key=("org-root-ca", org_ca_key.public_key()),
        builder_key=("github-actions-builder", ci_key.public_key()),
        scanner_key=("trivy-scanner", sec_key.public_key()),
        reviewer_keys={
            "alice": ("reviewer-alice", rev_alice.public_key()),
            "bob": ("reviewer-bob", rev_bob.public_key()),
            "carol": ("reviewer-carol", rev_carol.public_key()),
        },
        incident_commander_key=("incident-commander", incident_key.public_key()),
        pipeline_id="orders-service",
        environment="production",
    )
    approvers = {"release-commander": approver_key.public_key()}

    target_scope = ArtifactScope(
        pipeline_id="orders-service",
        environment="production",
        commit_sha="9f8e7d6c5b4a",
        artifact_digest="sha256:" + "42" * 32,
    )
    wildcard_org = ArtifactScope("*", "*", "*", "*")
    prod_env_scope = ArtifactScope("orders-service", "production", "*", "*")

    db_path = tmp_path / "control_plane.sqlite3"
    svc = CICDControlPlaneService(
        db_path=db_path,
        target_scope=target_scope,
        role_bindings=role_bindings,
        approver_public_keys=approvers,
        dwell_ns=30 * SEC,
        opa_binary=opa_binary_path,
    )
    srv = CICDGateHTTPServer(svc)
    srv.start()

    try:
        code, health = _http_get(srv.base_url, "/health")
        assert code == 200 and health["ok"] and health["opa_sidecar_active"]
        assert not health["bootstrap_sealed"]

        # 1. Untrusted DSSE signature is rejected with HTTP 401
        forged_env = create_signed_dsse_statement(
            key_id="github-actions-builder",
            private_key=untrusted_key,
            evidence_id=EVIDENCE_CHANNELS["slsa_build_provenance"],
            evidence_kind="slsa_build_provenance",
            predicate_type=PRED_SLSA_PROVENANCE,
            scope=target_scope,
            issued_at_ns=1 * SEC,
        )
        c_forge, _ = _http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": forged_env, "event_id": "ev_forged", "now_ns": 1 * SEC},
        )
        assert c_forge == 401

        # 2. Ingest all 9 role-bound DSSE attestations (strictly non-widening!)
        bootstrap_specs = [
            ("org-root-ca", org_ca_key, "org_signing_root_ca", wildcard_org, None),
            ("org-root-ca", org_ca_key, "base_container_image", prod_env_scope, None),
            ("github-actions-builder", ci_key, "slsa_build_provenance", target_scope, None),
            ("github-actions-builder", ci_key, "unit_test_attestation", target_scope, None),
            ("github-actions-builder", ci_key, "integration_test_attestation", target_scope, None),
            ("trivy-scanner", sec_key, "trivy_vuln_scan", target_scope, 60 * SEC),
            ("reviewer-alice", rev_alice, "code_review_alice", target_scope, None),
            ("reviewer-bob", rev_bob, "code_review_bob", target_scope, None),
            ("org-root-ca", org_ca_key, "verified_rollback_bundle", prod_env_scope, None),
        ]
        for idx, (kid, pk, ch_name, sc, exp) in enumerate(bootstrap_specs):
            env = create_signed_dsse_statement(
                key_id=kid,
                private_key=pk,
                evidence_id=EVIDENCE_CHANNELS[ch_name],
                evidence_kind=ch_name,
                predicate_type=CHANNEL_DEFAULT_PREDICATE[ch_name],
                scope=sc,
                issued_at_ns=2 * SEC,
                expires_at_ns=exp,
            )
            c_ing, res_ing = _http_post(
                srv.base_url,
                "/v1/attestations/ingest",
                {
                    "envelope": env,
                    "event_id": f"boot_{idx}",
                    "now_ns": 2 * SEC,
                },
            )
            assert c_ing == 200
            assert res_ing["receipt"]["granted_capabilities"] == []

        # Before one-time bootstrap transaction, deploy_production is eligible_but_unrestored!
        c_pre, r_pre = _http_post(
            srv.base_url,
            "/v1/authorize",
            {
                "capability": "deploy_production",
                "requested_scope": target_scope.to_dict(),
                "now_ns": 3 * SEC,
            },
        )
        assert c_pre == 403 and r_pre["reason"] == "eligible_but_unrestored"

        # Execute dedicated single-use signed genesis bootstrap transaction
        boot_app = _sign_approval(
            approver_key,
            approval_id="genesis_bootstrap_001",
            approver_id="release-commander",
            cap_names=list(CAPABILITY_NAMES),
            target_scope=target_scope,
            issued_at_ns=3 * SEC,
            expires_at_ns=30 * SEC,
            justification="Initial green release bootstrap",
        )
        c_boot, r_boot = _http_post(
            srv.base_url,
            "/v1/bootstrap/initialize",
            {"approval": boot_app, "event_id": "genesis_boot_tx", "now_ns": 3 * SEC},
        )
        assert c_boot == 200 and r_boot["bootstrap_sealed"] is True
        assert set(r_boot["granted_capabilities"]) == {
            "promote_staging",
            "deploy_production",
            "emergency_rollback",
        }

        # At t=10s, all 4 capabilities are authorized
        c_auth, r_auth = _http_post(
            srv.base_url,
            "/v1/authorize",
            {
                "capability": "deploy_production",
                "requested_scope": target_scope.to_dict(),
                "now_ns": 10 * SEC,
            },
        )
        assert c_auth == 200 and r_auth["allowed"]

        # 3. Passive TTL expiry at t=61s (zero push webhook!) blocks deploy_production
        c_exp, r_exp = _http_post(
            srv.base_url,
            "/v1/authorize",
            {
                "capability": "deploy_production",
                "requested_scope": target_scope.to_dict(),
                "now_ns": 61 * SEC,
            },
        )
        assert c_exp == 403 and r_exp["reason"] == "ineligible"
        assert set(r_exp["held_capabilities"]) == {
            "observe_telemetry",
            "promote_staging",
            "emergency_rollback",
        }

        # 4. Fresh signed Trivy scan arrives at t=65s: eligibility recovers, but gate STILL blocks!
        fresh_scan = create_signed_dsse_statement(
            key_id="trivy-scanner",
            private_key=sec_key,
            evidence_id=EVIDENCE_CHANNELS["trivy_vuln_scan"],
            evidence_kind="trivy_vuln_scan",
            predicate_type=PRED_VULN_SCAN,
            scope=target_scope,
            issued_at_ns=65 * SEC,
            expires_at_ns=600 * SEC,
        )
        _http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": fresh_scan, "event_id": "scan_refresh_65", "now_ns": 65 * SEC},
        )
        c_unrest, r_unrest = _http_post(
            srv.base_url,
            "/v1/authorize",
            {
                "capability": "deploy_production",
                "requested_scope": target_scope.to_dict(),
                "now_ns": 70 * SEC,
            },
        )
        assert c_unrest == 403 and r_unrest["reason"] == "eligible_but_unrestored"

        # 5. Signed Ed25519 RestorationApproval after 30s dwell (at t=96s) restores deploy_production!
        rest_app = _sign_approval(
            approver_key,
            approval_id="rel_restore_001",
            approver_id="release-commander",
            cap_names=["deploy_production"],
            target_scope=target_scope,
            issued_at_ns=70 * SEC,
            expires_at_ns=200 * SEC,
            justification="Fresh Trivy scan stable for >30s",
        )
        c_rest, r_rest = _http_post(
            srv.base_url,
            "/v1/permissions/restore",
            {
                "event_id": "ev_rest_001",
                "now_ns": 96 * SEC,
                "approval": rest_app,
            },
        )
        assert c_rest == 200 and r_rest["granted_capabilities"] == ["deploy_production"]

        # 6. Incident Deployment Freeze signed by authorized incident-commander arrives at t=110s
        freeze_env = create_signed_dsse_statement(
            key_id="incident-commander",
            private_key=incident_key,
            evidence_id=EVIDENCE_CHANNELS["active_deployment_freeze"],
            evidence_kind="active_deployment_freeze",
            predicate_type=PRED_INCIDENT_BLOCKER,
            scope=wildcard_org,
            issued_at_ns=110 * SEC,
        )
        _http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": freeze_env, "event_id": "incident_freeze_110", "now_ns": 110 * SEC},
        )
        c_dep_frz, _ = _http_post(
            srv.base_url,
            "/v1/authorize",
            {
                "capability": "deploy_production",
                "requested_scope": target_scope.to_dict(),
                "now_ns": 111 * SEC,
            },
        )
        c_rb_frz, r_rb_frz = _http_post(
            srv.base_url,
            "/v1/authorize",
            {
                "capability": "emergency_rollback",
                "requested_scope": target_scope.to_dict(),
                "now_ns": 111 * SEC,
            },
        )
        assert c_dep_frz == 403
        assert c_rb_frz == 200 and r_rb_frz["allowed"]

        # 7. Concurrent multi-threaded authorization checks under RLock serialization
        def worker(i: int) -> int:
            status, _ = _http_post(
                srv.base_url,
                "/v1/authorize",
                {
                    "capability": "emergency_rollback" if i % 2 == 0 else "deploy_production",
                    "requested_scope": target_scope.to_dict(),
                    "now_ns": (112 + i) * SEC,
                },
            )
            return status

        with ThreadPoolExecutor(max_workers=8) as pool:
            codes = list(pool.map(worker, range(24)))
        assert codes == [200 if i % 2 == 0 else 403 for i in range(24)]

        c_led, ledger_resp = _http_get(srv.base_url, "/v1/audit-ledger")
        assert c_led == 200 and len(ledger_resp["ledger"]) >= 13
    finally:
        srv.stop()
        svc.close()
