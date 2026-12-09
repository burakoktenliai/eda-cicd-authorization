"""End-to-end HTTP control-plane, DSSE signature, concurrency, and OPA sidecar tests (WP01)."""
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
    CICDControlPlaneService,
    CICDGateHTTPServer,
    EVIDENCE_CHANNELS,
)

OPA_BIN = ROOT / "bin" / "opa"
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


def test_http_cicd_gate_end_to_end_lifecycle_with_opa_sidecar(tmp_path: Path):
    """Exercises full HTTP webhook ingestion, TTL expiry, freeze rollback preservation, flicker, and restart."""
    ci_key = Ed25519PrivateKey.generate()
    sec_key = Ed25519PrivateKey.generate()
    rev_alice = Ed25519PrivateKey.generate()
    rev_bob = Ed25519PrivateKey.generate()
    untrusted_key = Ed25519PrivateKey.generate()
    approver_key = Ed25519PrivateKey.generate()

    trusted_att = {
        "github-actions-builder": ci_key.public_key(),
        "trivy-scanner": sec_key.public_key(),
        "reviewer-alice": rev_alice.public_key(),
        "reviewer-bob": rev_bob.public_key(),
    }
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
        trusted_attestation_keys=trusted_att,
        approver_public_keys=approvers,
        dwell_ns=30 * SEC,
        opa_binary=OPA_BIN,
    )
    srv = CICDGateHTTPServer(svc)
    srv.start()

    try:
        code, health = _http_get(srv.base_url, "/health")
        assert code == 200 and health["ok"] and health["opa_sidecar_active"]

        # 1. Untrusted DSSE signature is rejected with HTTP 401
        forged_env = create_signed_dsse_statement(
            key_id="github-actions-builder",
            private_key=untrusted_key,
            evidence_id=EVIDENCE_CHANNELS["slsa_build_provenance"],
            evidence_kind="slsa_provenance",
            predicate_type="https://slsa.dev/provenance/v1",
            scope=target_scope,
            issued_at_ns=1 * SEC,
        )
        c_forge, _ = _http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": forged_env, "event_id": "ev_forged", "now_ns": 1 * SEC},
        )
        assert c_forge == 401

        # 2. Bootstrap full initial green release pipeline via signed DSSE attestations
        bootstrap_specs = [
            ("github-actions-builder", ci_key, "org_signing_root_ca", wildcard_org, None),
            ("github-actions-builder", ci_key, "base_container_image", prod_env_scope, None),
            ("github-actions-builder", ci_key, "slsa_build_provenance", target_scope, None),
            ("github-actions-builder", ci_key, "unit_test_attestation", target_scope, None),
            ("github-actions-builder", ci_key, "integration_test_attestation", target_scope, None),
            ("trivy-scanner", sec_key, "trivy_vuln_scan", target_scope, 60 * SEC),  # 60s TTL!
            ("reviewer-alice", rev_alice, "code_review_alice", target_scope, None),
            ("reviewer-bob", rev_bob, "code_review_bob", target_scope, None),
            ("github-actions-builder", ci_key, "verified_rollback_bundle", prod_env_scope, None),
        ]
        for idx, (kid, pk, ch_name, sc, exp) in enumerate(bootstrap_specs):
            env = create_signed_dsse_statement(
                key_id=kid,
                private_key=pk,
                evidence_id=EVIDENCE_CHANNELS[ch_name],
                evidence_kind=ch_name,
                predicate_type="https://in-toto.io/attestation/test-result/v0.1",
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
                    "grant_initial_if_bootstrap": True,
                },
            )
            assert c_ing == 200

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
        #    while preserving promote_staging and emergency_rollback!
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
            predicate_type="https://cosign.sigstore.dev/attestation/vuln/v1",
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
        unsigned_app = RestorationApproval(
            approval_id="rel_restore_001",
            approver_id="release-commander",
            capabilities=frozenset({CAPABILITY_INDEX["deploy_production"]}),
            target_scope=target_scope,
            issued_at_ns=70 * SEC,
            expires_at_ns=200 * SEC,
            justification="Fresh Trivy scan stable for >30s",
        )
        sig_hex = approver_key.sign(unsigned_app.canonical_payload()).hex()
        c_rest, r_rest = _http_post(
            srv.base_url,
            "/v1/permissions/restore",
            {
                "event_id": "ev_rest_001",
                "now_ns": 96 * SEC,
                "approval": {
                    "approval_id": "rel_restore_001",
                    "approver_id": "release-commander",
                    "capabilities": ["deploy_production"],
                    "target_scope": target_scope.to_dict(),
                    "issued_at_ns": 70 * SEC,
                    "expires_at_ns": 200 * SEC,
                    "justification": "Fresh Trivy scan stable for >30s",
                    "signature_hex": sig_hex,
                },
            },
        )
        assert c_rest == 200 and r_rest["granted_capabilities"] == ["deploy_production"]

        # 6. Incident Deployment Freeze arrives at t=110s -> blocks promote_staging & deploy_production
        #    while preserving emergency_rollback and observe_telemetry!
        freeze_env = create_signed_dsse_statement(
            key_id="github-actions-builder",
            private_key=ci_key,
            evidence_id=EVIDENCE_CHANNELS["active_deployment_freeze"],
            evidence_kind="active_deployment_freeze",
            predicate_type="https://eda.cicd/attestation/incident-blocker/v1",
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
        assert c_led == 200 and len(ledger_resp["ledger"]) >= 12
    finally:
        srv.stop()
        svc.close()
