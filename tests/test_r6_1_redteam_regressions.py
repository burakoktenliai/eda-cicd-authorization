"""Red-team counterexample regression test suite for SPE 5198708 R6.1 Hardening.

Explicitly reproduces and guards against all five red-team counterexamples (B01-B05)
plus multi-TTL chronological crossover and cross-digest scope-rebinding confluence:
  - B01: Bootstrap bypass via normal ingestion or post-loss bootstrap re-invocation
  - B02: Out-of-scope evidence TTL lost across `rebind_target_scope` (and across SQLite restart)
  - B03: Unobserved expiry-refresh gap preserving held permission or stale dwell history
         (including staggered multi-TTL witness/blocker crossover windows)
  - B04: Single authenticated signer key forging unauthorized evidence roles / 2-of-3 quorum
  - B05: Equal-timestamp conflicting ingestion resurrecting a revocation/expiry tombstone
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from eda_v2 import (  # noqa: E402
    ArtifactScope,
    AttestationRoleAuthorizationError,
    BootstrapAlreadySealedError,
    CapabilitySpec,
    CausalConflictError,
    EDAv2Engine,
    EvidenceRecord,
    GLOBAL_WILDCARD_SCOPE,
    ObligationSpec,
    OutOfOrderEventError,
    RestorationApproval,
    SQLiteStateStore,
    StaleApprovalError,
    WitnessClause,
    create_signed_dsse_statement,
)
from eda_v2.baselines import serialize_policy  # noqa: E402
from eda_v2.cicd_gate import (  # noqa: E402
    CAPABILITY_INDEX,
    CAPABILITY_NAMES,
    CHANNEL_DEFAULT_PREDICATE,
    CICDControlPlaneService,
    CICDGateHTTPServer,
    EVIDENCE_CHANNELS,
    ManualTestClock,
    PRED_INCIDENT_BLOCKER,
    PRED_REVIEW_APPROVAL,
    PRED_SLSA_PROVENANCE,
    PRED_VULN_SCAN,
    build_reference_role_bindings,
)
from eda_v2.independent_oracle import IndependentSpecificationOracle  # noqa: E402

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


def _rec_dict(r: EvidenceRecord) -> dict:
    return {
        "evidence_id": r.evidence_id,
        "kind": r.kind,
        "scope": r.scope.to_dict(),
        "issued_at_ns": r.issued_at_ns,
        "expires_at_ns": r.expires_at_ns,
        "source_ts_ns": r.source_ts_ns,
        "payload_digest": r.payload_digest,
    }


def test_b01_bootstrap_cannot_bypass_restoration_or_reexecute_after_seal(tmp_path: Path):
    """B01 Regression: Normal ingestion NEVER grants permissions, and bootstrap is strictly one-time."""
    org_ca_key = Ed25519PrivateKey.generate()
    ci_key = Ed25519PrivateKey.generate()
    sec_key = Ed25519PrivateKey.generate()
    alice_key = Ed25519PrivateKey.generate()
    bob_key = Ed25519PrivateKey.generate()
    incident_key = Ed25519PrivateKey.generate()
    approver_key = Ed25519PrivateKey.generate()

    scope = ArtifactScope("orders-svc", "production", "sha_b01", "sha256:" + "aa" * 32)
    wildcard_org = ArtifactScope("*", "*", "*", "*")
    prod_env = ArtifactScope("orders-svc", "production", "*", "*")

    bindings = build_reference_role_bindings(
        org_ca_key=("org-ca", org_ca_key.public_key()),
        builder_key=("ci-builder", ci_key.public_key()),
        scanner_key=("trivy", sec_key.public_key()),
        reviewer_keys={
            "alice": ("rev-alice", alice_key.public_key()),
            "bob": ("rev-bob", bob_key.public_key()),
        },
        incident_commander_key=("inc-cmd", incident_key.public_key()),
        pipeline_id="orders-svc",
        environment="production",
    )

    clock = ManualTestClock(1 * SEC)
    db_path = tmp_path / "b01_gate.sqlite3"
    svc = CICDControlPlaneService(
        db_path=db_path,
        target_scope=scope,
        role_bindings=bindings,
        approver_public_keys={"commander": approver_key.public_key()},
        dwell_ns=30 * SEC,
        clock_fn=clock,
    )
    srv = CICDGateHTTPServer(svc)
    srv.start()

    try:
        # 1) Attempting to pass `grant_initial_if_bootstrap` on /v1/attestations/ingest is rejected (400)!
        scan_env = create_signed_dsse_statement(
            key_id="trivy",
            private_key=sec_key,
            evidence_id=EVIDENCE_CHANNELS["trivy_vuln_scan"],
            evidence_kind="trivy_vuln_scan",
            predicate_type=PRED_VULN_SCAN,
            scope=scope,
            issued_at_ns=1 * SEC,
            expires_at_ns=50 * SEC,
        )
        c_bad, r_bad = _http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {
                "envelope": scan_env,
                "event_id": "b01_try_flag",
                "grant_initial_if_bootstrap": True,
            },
        )
        assert c_bad == 400 and "forbidden" in r_bad["detail"].lower()

        # 2) Ingest all required initial attestations normally -> held remains ONLY observe_telemetry!
        clock.set_to(2 * SEC)
        boot_items = [
            ("org-ca", org_ca_key, "org_signing_root_ca", wildcard_org, None),
            ("org-ca", org_ca_key, "base_container_image", prod_env, None),
            ("ci-builder", ci_key, "slsa_build_provenance", scope, None),
            ("ci-builder", ci_key, "unit_test_attestation", scope, None),
            ("ci-builder", ci_key, "integration_test_attestation", scope, None),
            ("trivy", sec_key, "trivy_vuln_scan", scope, 50 * SEC),
            ("rev-alice", alice_key, "code_review_alice", scope, None),
            ("rev-bob", bob_key, "code_review_bob", scope, None),
            ("org-ca", org_ca_key, "verified_rollback_bundle", prod_env, None),
        ]
        for idx, (kid, pk, ch, sc, exp) in enumerate(boot_items):
            env = create_signed_dsse_statement(
                key_id=kid,
                private_key=pk,
                evidence_id=EVIDENCE_CHANNELS[ch],
                evidence_kind=ch,
                predicate_type=CHANNEL_DEFAULT_PREDICATE[ch],
                scope=sc,
                issued_at_ns=2 * SEC,
                expires_at_ns=exp,
            )
            c_ok, r_ok = _http_post(
                srv.base_url,
                "/v1/attestations/ingest",
                {"envelope": env, "event_id": f"b01_ing_{idx}"},
            )
            assert c_ok == 200
            assert r_ok["state"]["held_capabilities"] == ["observe_telemetry"]
            assert r_ok["receipt"]["granted_capabilities"] == []

        # 3) Execute one-time signed genesis bootstrap -> grants all 3 new capabilities in audited receipt!
        clock.set_to(3 * SEC)
        unsigned_boot = RestorationApproval(
            approval_id="b01_boot_app_1",
            approver_id="commander",
            capabilities=frozenset(range(len(CAPABILITY_NAMES))),
            target_scope=scope,
            issued_at_ns=2 * SEC,
            expires_at_ns=20 * SEC,
            justification="Genesis bootstrap",
        )
        boot_sig = approver_key.sign(unsigned_boot.canonical_payload()).hex()
        c_b1, r_b1 = _http_post(
            srv.base_url,
            "/v1/bootstrap/initialize",
            {
                "event_id": "b01_boot_tx",
                "approval": {
                    "approval_id": "b01_boot_app_1",
                    "approver_id": "commander",
                    "capabilities": list(CAPABILITY_NAMES),
                    "target_scope": scope.to_dict(),
                    "issued_at_ns": 2 * SEC,
                    "expires_at_ns": 20 * SEC,
                    "justification": "Genesis bootstrap",
                    "signature_hex": boot_sig,
                },
            },
        )
        assert c_b1 == 200 and r_b1["bootstrap_sealed"] is True
        assert r_b1["receipt"]["transition_type"] == "bootstrap_initialize"
        assert set(r_b1["granted_capabilities"]) == {
            "promote_staging",
            "deploy_production",
            "emergency_rollback",
        }

        # 4) Now reproduce the exact B01 red-team attack sequence:
        #    Revoke security scan -> deploy_production withdrawn -> refresh scan -> attempt bootstrap again!
        clock.set_to(10 * SEC)
        _http_post(
            srv.base_url,
            "/v1/evidence/revoke",
            {
                "evidence_ids": [EVIDENCE_CHANNELS["trivy_vuln_scan"]],
                "event_id": "b01_rev_scan",
            },
        )
        clock.set_to(12 * SEC)
        refresh_env = create_signed_dsse_statement(
            key_id="trivy",
            private_key=sec_key,
            evidence_id=EVIDENCE_CHANNELS["trivy_vuln_scan"],
            evidence_kind="trivy_vuln_scan",
            predicate_type=PRED_VULN_SCAN,
            scope=scope,
            issued_at_ns=12 * SEC,
            expires_at_ns=300 * SEC,
        )
        c_ref, r_ref = _http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": refresh_env, "event_id": "b01_refresh_scan"},
        )
        assert c_ref == 200
        assert "deploy_production" not in r_ref["state"]["held_capabilities"]

        # Attempt second /v1/bootstrap/initialize with a fresh signed approval -> 409 BootstrapAlreadySealedError!
        clock.set_to(13 * SEC)
        unsigned_boot2 = RestorationApproval(
            approval_id="b01_boot_app_2",
            approver_id="commander",
            capabilities=frozenset({CAPABILITY_INDEX["deploy_production"]}),
            target_scope=scope,
            issued_at_ns=13 * SEC,
            expires_at_ns=40 * SEC,
            justification="Attempted post-revocation bootstrap bypass",
        )
        boot_sig2 = approver_key.sign(unsigned_boot2.canonical_payload()).hex()
        c_b2, r_b2 = _http_post(
            srv.base_url,
            "/v1/bootstrap/initialize",
            {
                "event_id": "b01_boot_tx_2",
                "approval": {
                    "approval_id": "b01_boot_app_2",
                    "approver_id": "commander",
                    "capabilities": ["deploy_production"],
                    "target_scope": scope.to_dict(),
                    "issued_at_ns": 13 * SEC,
                    "expires_at_ns": 40 * SEC,
                    "justification": "Attempted post-revocation bootstrap bypass",
                    "signature_hex": boot_sig2,
                },
            },
        )
        assert c_b2 == 409 and r_b2["error"] == "BootstrapAlreadySealedError"
    finally:
        srv.stop()
        svc.close()

    # 5) Verify bootstrap_sealed also survives process crash / SQLite WAL restart!
    svc_rehydrated = CICDControlPlaneService(
        db_path=db_path,
        target_scope=scope,
        role_bindings=bindings,
        approver_public_keys={"commander": approver_key.public_key()},
        dwell_ns=30 * SEC,
        clock_fn=ManualTestClock(14 * SEC),
    )
    try:
        assert svc_rehydrated.state.bootstrap_sealed is True
        with pytest.raises(BootstrapAlreadySealedError):
            svc_rehydrated.engine.initialize_bootstrap(svc_rehydrated.state, now_ns=15 * SEC)
    finally:
        svc_rehydrated.close()


def test_b02_scope_rebind_preserves_ttl_tracking_and_blocks_cross_digest_transfer(tmp_path: Path):
    """B02 Regression: Out-of-scope timed record expires properly at t=21ns after scope rebind."""
    scope_a = ArtifactScope("svc", "prod", "commit_a", "sha256:aaa")
    scope_b = ArtifactScope("svc", "prod", "commit_b", "sha256:bbb")

    obs = [ObligationSpec.from_positive_witnesses((frozenset({0}),), name="scan")]
    caps = [CapabilitySpec(frozenset({0}), name="deploy")]

    db_file = tmp_path / "b02.sqlite3"
    store = SQLiteStateStore(db_file)
    eng = EDAv2Engine(obs, caps, dwell_ns=0, store=store)

    # Exact auditor counterexample setup:
    # Start in scope_a with active scan 0 (no expiry) so capability 0 is held, OR test out-of-scope
    # record ingested while targeting scope_a with expires_at_ns=20, then rebound to scope_b.
    rec_a = EvidenceRecord(0, "scan_a", scope_a, issued_at_ns=1, expires_at_ns=None, source_ts_ns=1)
    st = eng.new_state([rec_a], target_scope=scope_a, now_ns=1)
    assert eng.authorize_action(st, 0, scope_a, now_ns=2) == (True, "authorized")

    # Ingest a timed record for scope_b (expires_at_ns = 20) while engine is targeting scope_a!
    # Also test a second obligation/evidence channel (e=1) pre-staged while inactive in scope_a:
    obs2 = [ObligationSpec.from_positive_witnesses((frozenset({0}), frozenset({1})), name="scan_or_alt")]
    eng2 = EDAv2Engine(obs2, caps, dwell_ns=0)
    rec_wildcard = EvidenceRecord(0, "org_cert", ArtifactScope("svc", "prod", "*", "*"), issued_at_ns=1, expires_at_ns=100, source_ts_ns=1)
    rec_b_timed = EvidenceRecord(1, "scan_b", scope_b, issued_at_ns=5, expires_at_ns=20, source_ts_ns=5)

    # Sub-test A: Direct reproduction of auditor's B02 counterexample (t_exp=20ns, check at t=21ns -> DENIED)
    eng_single = EDAv2Engine(obs, caps, dwell_ns=0)
    st_s = eng_single.new_state([], target_scope=scope_a, initial_held=(), now_ns=0)
    # Ingest record for scope_b with expires_at_ns=20 while in scope_a (currently out-of-scope!)
    eng_single.ingest_evidence(
        st_s,
        [EvidenceRecord(0, "scan_b", scope_b, issued_at_ns=5, expires_at_ns=20, source_ts_ns=5)],
        now_ns=5,
    )
    # Rebind to scope_b at t=10ns -> record becomes active, then explicitly restore at t=10ns (dwell=0)
    eng_single.rebind_target_scope(st_s, scope_b, now_ns=10)
    eng_single.explicit_restore(
        st_s,
        RestorationApproval("app_b02", "ops", frozenset({0}), scope_b, 10, 50),
        now_ns=10,
    )
    assert eng_single.authorize_action(st_s, 0, scope_b, now_ns=19) == (True, "authorized")
    # At t=21ns (> 20ns expiry), authorization check MUST be DENIED!
    assert eng_single.authorize_action(st_s, 0, scope_b, now_ns=21) == (False, "ineligible")
    assert st_s.held == set()

    # Sub-test B: Pre-staging scope_b's digest-specific evidence MUST NOT transfer scope_a's held
    # deploy permission across `rebind_target_scope(scope_b)` without approval for scope_b!
    st_bridge = eng.new_state([rec_a], target_scope=scope_a, now_ns=1)
    assert 0 in st_bridge.held
    # Pre-stage scope_b's evidence on a 2-evidence DNF engine where e=0 is scope_a and e=1 is scope_b
    st_dnf = eng2.new_state(
        [EvidenceRecord(0, "scan_a", scope_a, 1, None, 1)],
        target_scope=scope_a,
        now_ns=1,
    )
    assert 0 in st_dnf.held
    eng2.ingest_evidence(st_dnf, [rec_b_timed], now_ns=5)
    # Rebinding from scope_a to scope_b swaps e=0 (off) and e=1 (on): bridge intersection is empty,
    # so held capability 0 MUST be withdrawn until explicitly approved for scope_b!
    reb_rec = eng2.rebind_target_scope(st_dnf, scope_b, now_ns=10)
    assert reb_rec.withdrawn_capabilities == (0,)
    assert st_dnf.held == set() and st_dnf.eligible[0] is True
    assert eng2.authorize_action(st_dnf, 0, scope_b, now_ns=11) == (False, "eligible_but_unrestored")
    # And at t=21ns, rec_b_timed passively expires too!
    assert eng2.authorize_action(st_dnf, 0, scope_b, now_ns=21) == (False, "ineligible")
    store.close()


def test_b03_unobserved_expiry_refresh_gap_withdraws_held_and_resets_dwell():
    """B03 Regression: Refresh arriving after unobserved TTL expiry withdraws held & resets dwell."""
    obs = [ObligationSpec.from_positive_witnesses((frozenset({0}),), name="scan")]
    caps = [CapabilitySpec(frozenset({0}), name="deploy")]
    eng = EDAv2Engine(obs, caps, dwell_ns=30 * SEC)
    oracle = IndependentSpecificationOracle(serialize_policy(obs, caps, 30 * SEC))

    r_init = EvidenceRecord(
        0, "scan", GLOBAL_WILDCARD_SCOPE, issued_at_ns=0, expires_at_ns=20 * SEC, source_ts_ns=1
    )
    st = eng.new_state([r_init], now_ns=0)
    oracle.initialize(
        [_rec_dict(r_init)],
        target_scope=GLOBAL_WILDCARD_SCOPE.to_dict(),
        initial_held=None,
        now_ns=0,
    )
    assert st.held == {0}

    # Unobserved expiry occurs at t=20s; no authorize_action or reap_expired is called!
    # At t=30s, a fresh scan arrives. Held capability 0 MUST have been withdrawn during [20s, 30s)
    # and `eligible_since_ns[0]` MUST reset to 30s!
    r_refresh = EvidenceRecord(
        0,
        "scan",
        GLOBAL_WILDCARD_SCOPE,
        issued_at_ns=30 * SEC,
        expires_at_ns=200 * SEC,
        source_ts_ns=30 * SEC,
    )
    eng.ingest_evidence(st, [r_refresh], now_ns=30 * SEC, event_id="late_refresh")
    oracle.step_ingest([_rec_dict(r_refresh)], now_ns=30 * SEC, event_id="late_refresh")

    assert st.held == set(), "Held permission illegally survived unobserved TTL expiry gap!"
    assert st.eligible[0] is True
    assert st.eligible_since_ns[0] == 30 * SEC

    ok, diffs = oracle.compare_with_engine_snapshot(
        engine_supported=st.supported, engine_eligible=st.eligible, engine_held=st.held
    )
    assert ok and not diffs

    # Also test unobserved expiry during dwell recovery (not held):
    # Attempting explicit_restore at t=45s (only 15s since t=30s < 30s dwell) MUST grant nothing,
    # and pre-expiry approval signed at t=10s MUST raise StaleApprovalError!
    early_app = RestorationApproval("early_b03", "ops", frozenset({0}), GLOBAL_WILDCARD_SCOPE, 31 * SEC, 90 * SEC)
    r_early = eng.explicit_restore(st, early_app, now_ns=45 * SEC)
    assert r_early.granted_capabilities == () and st.held == set()

    stale_app = RestorationApproval("stale_b03", "ops", frozenset({0}), GLOBAL_WILDCARD_SCOPE, 10 * SEC, 90 * SEC)
    with pytest.raises(StaleApprovalError):
        eng.explicit_restore(st, stale_app, now_ns=65 * SEC)

    # Sub-test B: Chronological multi-TTL crossover!
    # Witness 1 = {0} (expires at t=20s); Witness 2 = {1} & NOT {2} (e=1 permanent, blocker 2 expires at t=25s).
    # During [20s, 25s), BOTH witnesses are false -> held MUST be withdrawn and dwell starts at 25s!
    obs_multi = [
        ObligationSpec.from_clauses(
            (
                WitnessClause(positive=frozenset({0})),
                WitnessClause(positive=frozenset({1}), negative=frozenset({2})),
            ),
            name="crossover_dnf",
        )
    ]
    eng_m = EDAv2Engine(obs_multi, caps, dwell_ns=30 * SEC)
    oracle_m = IndependentSpecificationOracle(serialize_policy(obs_multi, caps, 30 * SEC))
    init_m = [
        EvidenceRecord(0, "w1", GLOBAL_WILDCARD_SCOPE, 0, expires_at_ns=20 * SEC, source_ts_ns=1),
        EvidenceRecord(1, "w2_pos", GLOBAL_WILDCARD_SCOPE, 0, expires_at_ns=None, source_ts_ns=1),
        EvidenceRecord(2, "w2_blk", GLOBAL_WILDCARD_SCOPE, 0, expires_at_ns=25 * SEC, source_ts_ns=1),
    ]
    st_m = eng_m.new_state(init_m, now_ns=0)
    oracle_m.initialize(
        [_rec_dict(r) for r in init_m],
        target_scope=GLOBAL_WILDCARD_SCOPE.to_dict(),
        initial_held=None,
        now_ns=0,
    )
    assert st_m.held == {0}

    # Query first arrives at t=40s (after BOTH t=20s and t=25s expirations!).
    eng_m.reap_expired(st_m, now_ns=40 * SEC)
    oracle_m.step_reap_expired(now_ns=40 * SEC)
    assert st_m.held == set(), "Chronological [20s, 25s) outage gap was missed!"
    assert st_m.eligible[0] is True
    assert st_m.eligible_since_ns[0] == 25 * SEC
    ok_m, diffs_m = oracle_m.compare_with_engine_snapshot(
        engine_supported=st_m.supported, engine_eligible=st_m.eligible, engine_held=st_m.held
    )
    assert ok_m and not diffs_m


def test_b04_signer_role_binding_blocks_cross_role_and_quorum_forgery(tmp_path: Path):
    """B04 Regression: Single reviewer key cannot forge other reviewers, provenance, scans, or freezes."""
    org_ca_key = Ed25519PrivateKey.generate()
    ci_key = Ed25519PrivateKey.generate()
    sec_key = Ed25519PrivateKey.generate()
    alice_key = Ed25519PrivateKey.generate()
    bob_key = Ed25519PrivateKey.generate()
    carol_key = Ed25519PrivateKey.generate()
    incident_key = Ed25519PrivateKey.generate()
    approver_key = Ed25519PrivateKey.generate()

    scope = ArtifactScope("orders-svc", "production", "sha_b04", "sha256:" + "bb" * 32)
    wildcard_org = ArtifactScope("*", "*", "*", "*")

    bindings = build_reference_role_bindings(
        org_ca_key=("org-ca", org_ca_key.public_key()),
        builder_key=("ci-builder", ci_key.public_key()),
        scanner_key=("trivy", sec_key.public_key()),
        reviewer_keys={
            "alice": ("rev-alice", alice_key.public_key()),
            "bob": ("rev-bob", bob_key.public_key()),
            "carol": ("rev-carol", carol_key.public_key()),
        },
        incident_commander_key=("inc-cmd", incident_key.public_key()),
        pipeline_id="orders-svc",
        environment="production",
    )

    clock = ManualTestClock(1 * SEC)
    svc = CICDControlPlaneService(
        db_path=tmp_path / "b04.sqlite3",
        target_scope=scope,
        role_bindings=bindings,
        approver_public_keys={"commander": approver_key.public_key()},
        clock_fn=clock,
    )
    srv = CICDGateHTTPServer(svc)
    srv.start()

    try:
        # 1) Reviewer Alice legitimately signs her own review channel -> 200 OK
        alice_legit = create_signed_dsse_statement(
            key_id="rev-alice",
            private_key=alice_key,
            evidence_id=EVIDENCE_CHANNELS["code_review_alice"],
            evidence_kind="code_review_alice",
            predicate_type=PRED_REVIEW_APPROVAL,
            scope=scope,
            issued_at_ns=1 * SEC,
        )
        c_ok, _ = _http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": alice_legit, "event_id": "b04_alice_ok"},
        )
        assert c_ok == 200

        # 2) Reviewer Alice tries to sign Reviewer Bob's channel to satisfy 2-of-3 quorum alone -> 403!
        clock.set_to(2 * SEC)
        alice_forges_bob = create_signed_dsse_statement(
            key_id="rev-alice",
            private_key=alice_key,
            evidence_id=EVIDENCE_CHANNELS["code_review_bob"],
            evidence_kind="code_review_bob",
            predicate_type=PRED_REVIEW_APPROVAL,
            scope=scope,
            issued_at_ns=2 * SEC,
        )
        c_bob, r_bob = _http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": alice_forges_bob, "event_id": "b04_forge_bob"},
        )
        assert c_bob == 403 and r_bob["error"] == "AttestationRoleAuthorizationError"

        # 3) Reviewer Alice tries to spoof channel mapping (evidence_id=7 Bob, evidence_kind="code_review_alice") -> 403!
        alice_spoof_map = create_signed_dsse_statement(
            key_id="rev-alice",
            private_key=alice_key,
            evidence_id=EVIDENCE_CHANNELS["code_review_bob"],
            evidence_kind="code_review_alice",
            predicate_type=PRED_REVIEW_APPROVAL,
            scope=scope,
            issued_at_ns=2 * SEC,
        )
        c_map, r_map = _http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": alice_spoof_map, "event_id": "b04_spoof_map"},
        )
        assert c_map == 403 and r_map["error"] == "AttestationRoleAuthorizationError"

        # 4) Reviewer Alice tries to forge SLSA build provenance, Trivy scan, and org freeze -> all 403!
        clock.set_to(3 * SEC)
        for ch, pred, sc in [
            ("slsa_build_provenance", PRED_SLSA_PROVENANCE, scope),
            ("trivy_vuln_scan", PRED_VULN_SCAN, scope),
            ("active_deployment_freeze", PRED_INCIDENT_BLOCKER, wildcard_org),
        ]:
            forged = create_signed_dsse_statement(
                key_id="rev-alice",
                private_key=alice_key,
                evidence_id=EVIDENCE_CHANNELS[ch],
                evidence_kind=ch,
                predicate_type=pred,
                scope=sc,
                issued_at_ns=3 * SEC,
            )
            code, body = _http_post(
                srv.base_url,
                "/v1/attestations/ingest",
                {"envelope": forged, "event_id": f"b04_forge_{ch}"},
            )
            assert code == 403 and body["error"] == "AttestationRoleAuthorizationError"

        # 5) Reviewer Alice tries to sign a wildcard-digest review approval -> 403!
        clock.set_to(4 * SEC)
        wildcard_digest_scope = ArtifactScope("orders-svc", "production", "*", "*")
        alice_wildcard = create_signed_dsse_statement(
            key_id="rev-alice",
            private_key=alice_key,
            evidence_id=EVIDENCE_CHANNELS["code_review_alice"],
            evidence_kind="code_review_alice",
            predicate_type=PRED_REVIEW_APPROVAL,
            scope=wildcard_digest_scope,
            issued_at_ns=4 * SEC,
        )
        c_wc, r_wc = _http_post(
            srv.base_url,
            "/v1/attestations/ingest",
            {"envelope": alice_wildcard, "event_id": "b04_wildcard"},
        )
        assert c_wc == 403 and r_wc["error"] == "AttestationRoleAuthorizationError"

        # Confirm ONLY channel 6 (code_review_alice) entered active state!
        assert svc.state.active_set == {EVIDENCE_CHANNELS["code_review_alice"]}
    finally:
        srv.stop()
        svc.close()


def test_b05_equal_timestamp_tombstone_dominance_and_conflict_rejection(tmp_path: Path):
    """B05 Regression: Equal-timestamp ingestion cannot override revocation tombstone or conflict."""
    obs = [ObligationSpec.from_positive_witnesses((frozenset({0}),), name="q0")]
    caps = [CapabilitySpec(frozenset({0}), name="c0")]
    db_file = tmp_path / "b05.sqlite3"
    store = SQLiteStateStore(db_file)
    eng = EDAv2Engine(obs, caps, store=store)

    r_initial = EvidenceRecord(
        0, "sbom", GLOBAL_WILDCARD_SCOPE, issued_at_ns=100, source_ts_ns=100, payload_digest="aaa"
    )
    st = eng.new_state([r_initial], now_ns=100)
    assert st.held == {0}

    # 1) Content-identical re-delivery at equal timestamp (source_ts_ns=100) with new event_id is idempotent
    eng.ingest_evidence(st, [r_initial], now_ns=101, event_id="ing_identical_100")
    assert st.active_set == {0}

    # 2) Conflicting payload at equal timestamp (source_ts_ns=100, digest="bbb") is rejected!
    r_conflict = EvidenceRecord(
        0, "sbom", GLOBAL_WILDCARD_SCOPE, issued_at_ns=100, source_ts_ns=100, payload_digest="bbb"
    )
    with pytest.raises(CausalConflictError):
        eng.ingest_evidence(st, [r_conflict], now_ns=102, event_id="ing_conflict_100")
    assert isinstance(CausalConflictError("x"), OutOfOrderEventError)

    # 3) Revocation at equal timestamp (source_ts_ns=100) WINS (fail-closed tombstone dominance!)
    eng.invalidate_evidence(st, [0], now_ns=103, source_ts_ns=100, event_id="rev_at_100")
    assert st.active_set == set() and st.held == set()

    # 4) Exact B05 red-team reproduction: attempting to re-ingest `r_initial` (or any record)
    #    at equal timestamp source_ts_ns=100 with a fresh event_id MUST FAIL!
    with pytest.raises(CausalConflictError):
        eng.ingest_evidence(st, [r_initial], now_ns=104, event_id="replay_after_rev_100")
    assert st.active_set == set() and not st.eligible[0] and st.held == set()
    store.close()

    # 5) Verify tombstone dominance at source_ts_ns=100 also holds across cold SQLite WAL restart!
    store2 = SQLiteStateStore(db_file)
    eng2 = EDAv2Engine(obs, caps, store=store2)
    st2 = eng2.load_from_store(now_ns=105)
    with pytest.raises(CausalConflictError):
        eng2.ingest_evidence(st2, [r_initial], now_ns=106, event_id="replay_post_restart_100")
    assert st2.active_set == set() and not st2.eligible[0]

    # 6) Strictly newer causal timestamp (source_ts_ns=101 > 100) succeeds normally (restoring eligibility only!)
    r_newer = EvidenceRecord(
        0, "sbom", GLOBAL_WILDCARD_SCOPE, issued_at_ns=101, source_ts_ns=101, payload_digest="ccc"
    )
    eng2.ingest_evidence(st2, [r_newer], now_ns=107, event_id="fresh_101")
    assert st2.active_set == {0} and st2.eligible[0] and st2.held == set()
    store2.close()


def test_r6_1_randomized_continuous_time_scope_and_equal_ts_fuzzer():
    """Fuzzes 1,500 random continuous-time steps mixing unobserved TTL gaps, scope rebinds & equal-ts conflicts."""
    import random

    rng = random.Random(20261210)
    scopes = [
        GLOBAL_WILDCARD_SCOPE,
        ArtifactScope("orders", "prod", "*", "*"),
        ArtifactScope("orders", "prod", "sha_v1", "sha256:111"),
        ArtifactScope("orders", "prod", "sha_v2", "sha256:222"),
    ]
    obs = [
        ObligationSpec.from_clauses(
            (
                WitnessClause(positive=frozenset({0, 1}), negative=frozenset({6})),
                WitnessClause(positive=frozenset({2})),
            ),
            name="q0",
        ),
        ObligationSpec.from_quorum(
            k=2, pool=frozenset({3, 4, 5}), negative_blockers=frozenset({7}), name="q1"
        ),
    ]
    caps = [
        CapabilitySpec(frozenset({0}), "c_stage"),
        CapabilitySpec(frozenset({0, 1}), "c_prod"),
    ]
    pol = serialize_policy(obs, caps, dwell_ns=15 * SEC)
    eng = EDAv2Engine(obs, caps, dwell_ns=15 * SEC, max_evidence_id_hint=8)

    steps_verified = 0
    conflict_rejections = 0
    for ep in range(75):
        init_scope = scopes[2]
        st = eng.new_state([], target_scope=init_scope, initial_held=(), now_ns=0)
        oracle = IndependentSpecificationOracle(pol)
        oracle.initialize(
            [], target_scope=init_scope.to_dict(), initial_held=set(), now_ns=0
        )

        now = 0
        for step in range(20):
            # Advance clock by 0..10s (including 0s steps to stress equal-timestamp behavior!)
            dt = rng.choice([0, 1, 3, 6, 10]) * SEC
            now += dt
            op = rng.choice(
                ["ingest_scoped_ttl", "invalidate", "equal_ts_probe", "rebind", "restore", "bootstrap"]
            )

            if op == "bootstrap":
                eng_err = False
                ora_err = False
                try:
                    eng.initialize_bootstrap(st, now_ns=now, event_id=f"b_{ep}_{step}")
                except Exception:
                    eng_err = True
                try:
                    oracle.step_bootstrap(now_ns=now, event_id=f"b_{ep}_{step}")
                except Exception:
                    ora_err = True
                assert eng_err == ora_err

            elif op == "ingest_scoped_ttl":
                eid = rng.randrange(8)
                sc = rng.choice(scopes)
                ttl = rng.choice([None, 2 * SEC, 5 * SEC, 12 * SEC])
                exp = (now + ttl) if ttl is not None else None
                src_ts = max(now, st.latest_source_ts.get(eid, 0) + 1)
                rec = EvidenceRecord(
                    eid, f"k{eid}", sc, issued_at_ns=now, expires_at_ns=exp, source_ts_ns=src_ts, payload_digest=f"d_{ep}_{step}"
                )
                eng.ingest_evidence(st, [rec], now_ns=now, event_id=f"ing_{ep}_{step}")
                oracle.step_ingest([_rec_dict(rec)], now_ns=now, event_id=f"ing_{ep}_{step}")

            elif op == "invalidate":
                eid = rng.randrange(8)
                src_ts = max(now, st.latest_source_ts.get(eid, 0))
                eng.invalidate_evidence(st, [eid], now_ns=now, source_ts_ns=src_ts, event_id=f"inv_{ep}_{step}")
                oracle.step_invalidate([eid], now_ns=now, source_ts_ns=src_ts, event_id=f"inv_{ep}_{step}")

            elif op == "equal_ts_probe" and st.latest_source_ts:
                eid = rng.choice(sorted(st.latest_source_ts.keys()))
                eq_ts = st.latest_source_ts[eid]
                # Deliberately send a conflicting digest or tombstone resurrection at exact equal timestamp!
                rec_bad = EvidenceRecord(
                    eid, "forged", GLOBAL_WILDCARD_SCOPE, issued_at_ns=eq_ts, expires_at_ns=None, source_ts_ns=eq_ts, payload_digest="conflict_digest"
                )
                eng_rejected = False
                ora_rejected = False
                try:
                    eng.ingest_evidence(st, [rec_bad], now_ns=now, event_id=f"eq_{ep}_{step}")
                except CausalConflictError:
                    eng_rejected = True
                    conflict_rejections += 1
                try:
                    oracle.step_ingest([_rec_dict(rec_bad)], now_ns=now, event_id=f"eq_{ep}_{step}")
                except ValueError:
                    ora_rejected = True
                assert eng_rejected and ora_rejected

            elif op == "rebind":
                new_sc = rng.choice([scopes[2], scopes[3]])
                eng.rebind_target_scope(st, new_sc, now_ns=now, event_id=f"reb_{ep}_{step}")
                oracle.step_rebind_scope(new_sc.to_dict(), now_ns=now, event_id=f"reb_{ep}_{step}")

            elif op == "restore":
                # Reap first to inspect true current eligibility
                eng.reap_expired(st, now_ns=now)
                oracle.step_reap_expired(now_ns=now)
                cands = [
                    c for c in range(2)
                    if st.eligible[c] and c not in st.held and st.eligible_since_ns[c] is not None
                ]
                if cands:
                    issued = max(st.eligible_since_ns[c] for c in cands if st.eligible_since_ns[c] is not None)
                    app_id = f"app_{ep}_{step}"
                    tok = RestorationApproval(app_id, "ops", frozenset(cands), st.target_scope, issued, now + 60 * SEC)
                    eng.explicit_restore(st, tok, now_ns=now, event_id=f"res_{ep}_{step}")
                    oracle.step_explicit_restore(
                        {
                            "approval_id": app_id,
                            "approver_id": "ops",
                            "capabilities": cands,
                            "target_scope": st.target_scope.to_dict(),
                            "issued_at_ns": issued,
                            "expires_at_ns": now + 60 * SEC,
                        },
                        now_ns=now,
                        event_id=f"res_{ep}_{step}",
                    )

            # Compare WITHOUT pre-calling reap_expired first when the op itself just executed at `now`!
            if op in {"ingest_scoped_ttl", "invalidate", "rebind", "restore"}:
                ok_imm, diffs_imm = oracle.compare_with_engine_snapshot(
                    engine_supported=st.supported, engine_eligible=st.eligible, engine_held=st.held
                )
                assert ok_imm, f"Immediate divergence at ep={ep} step={step} op={op}: {diffs_imm}"
                assert st.eligible_since_ns == oracle.eligible_since_ns

            # And verify authorize_action / reap alignment
            eng.reap_expired(st, now_ns=now)
            oracle.step_reap_expired(now_ns=now)
            ok, diffs = oracle.compare_with_engine_snapshot(
                engine_supported=st.supported, engine_eligible=st.eligible, engine_held=st.held
            )
            assert ok, f"Post-reap divergence at ep={ep} step={step} op={op}: {diffs}"
            assert st.eligible_since_ns == oracle.eligible_since_ns
            assert all(st.eligible[c] for c in st.held)
            steps_verified += 1

    assert steps_verified == 1500
    assert conflict_rejections > 50
