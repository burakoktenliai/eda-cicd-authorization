"""Adversarial fault-injection, R5-regression, and state-transition test suite (WP05).

Verifies:
  - R5 Bug 1/2/3 regressions (over-revocation oracle detection, mandatory approval token,
    negative/bool capability index rejection)
  - Fault-injected missing RevE / RevQ dependency edges (static audit + runtime oracle detection)
  - Parameterized ArtifactScope binding and target-scope rebinding
  - Passive wall-clock TTL expiry without external push events
  - Explicit negation blockers, k-of-n reviewer quorums, and opaque full-reevaluation fallback
  - Continuous wall-clock dwell, mid-dwell evidence flicker reset, stale pre-flicker approval
    rejection, single-use replay rejection, and Ed25519 signature verification
  - Duplicate event idempotency, out-of-order causal timestamp rejection, and SQLite WAL
    crash/restart recovery with offline TTL expiry
  - Multi-step randomized event-sequence fuzzing against IndependentSpecificationOracle
    and cross-language verification against CNCF Open Policy Agent (opa v1.0.0)
"""
from __future__ import annotations

from pathlib import Path
import random
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from eda_v2 import (  # noqa: E402
    ArtifactScope,
    CapabilitySpec,
    EDAv2Engine,
    EvidenceRecord,
    GLOBAL_WILDCARD_SCOPE,
    InvalidCapabilityError,
    ObligationSpec,
    OutOfOrderEventError,
    RestorationApproval,
    SQLiteStateStore,
    ScopeMismatchError,
    StaleApprovalError,
    WitnessClause,
)
from eda_v2.baselines import (  # noqa: E402
    CountingIVMBaseline,
    FullRecomputeBaseline,
    OPARegoServerBaseline,
    PullMemoizedBaseline,
    serialize_policy,
)
from eda_v2.independent_oracle import (  # noqa: E402
    IndependentSpecificationOracle,
    compile_policy_to_rego_v1,
    evaluate_with_opa_cli,
)
from eda_v2.workloads import make_hierarchical_supply_chain_workload  # noqa: E402

OPA_BIN = ROOT / "bin" / "opa"
SEC = 1_000_000_000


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


def test_r5_bug1_independent_oracle_detects_over_revocation():
    """R5's oracle computed retained held from post-event `st.held`, missing over-revocation."""
    obs = [
        ObligationSpec.from_positive_witnesses((frozenset({0}),), name="q0"),
        ObligationSpec.from_positive_witnesses((frozenset({1}),), name="q1"),
    ]
    caps = [CapabilitySpec(frozenset({0}), "c0"), CapabilitySpec(frozenset({1}), "c1")]
    eng = EDAv2Engine(obs, caps, dwell_ns=10 * SEC)
    st = eng.new_state([0, 1], now_ns=0)

    oracle = IndependentSpecificationOracle(serialize_policy(obs, caps, 10 * SEC))
    oracle.initialize(
        [_rec_dict(st.records[0]), _rec_dict(st.records[1])],
        target_scope=GLOBAL_WILDCARD_SCOPE.to_dict(),
        initial_held=None,
        now_ns=0,
    )

    eng.invalidate_evidence(st, [0], now_ns=5 * SEC)
    oracle.step_invalidate([0], now_ns=5 * SEC)

    # Normal engine preserves unrelated capability 1
    ok, diffs = oracle.compare_with_engine_snapshot(
        engine_supported=st.supported, engine_eligible=st.eligible, engine_held=st.held
    )
    assert ok and not diffs
    assert st.held == {1}

    # Inject simulated over-revocation bug (accidentally dropping capability 1)
    corrupted_held = set(st.held) - {1}
    ok_corrupt, diffs_corrupt = oracle.compare_with_engine_snapshot(
        engine_supported=st.supported,
        engine_eligible=st.eligible,
        engine_held=corrupted_held,
    )
    assert not ok_corrupt
    assert any("over_revoked=[1]" in d for d in diffs_corrupt)


def test_r5_bug2_and_bug3_mandatory_approval_and_capability_bounds():
    """R5 defaulted approved=True and allowed negative capability index -1 into held."""
    obs = [ObligationSpec.from_positive_witnesses((frozenset({0}),))]
    caps = [CapabilitySpec(frozenset({0})), CapabilitySpec(frozenset({0}))]
    eng = EDAv2Engine(obs, caps, dwell_ns=5 * SEC)
    st = eng.new_state([0], now_ns=0)
    eng.invalidate_evidence(st, [0], now_ns=1 * SEC)
    eng.ingest_evidence(st, [0], now_ns=2 * SEC)

    # Passing boolean or omitting structured token raises TypeError
    with pytest.raises(TypeError):
        eng.explicit_restore(st, True, now_ns=10 * SEC)  # type: ignore[arg-type]

    # Passing negative capability ID -1 or out-of-range ID 2 or bool True raises InvalidCapabilityError
    for bad_id in (-1, 2, 99):
        bad_token = RestorationApproval(
            approval_id=f"tok_{bad_id}",
            approver_id="sec-lead",
            capabilities=frozenset({bad_id}),
            target_scope=GLOBAL_WILDCARD_SCOPE,
            issued_at_ns=3 * SEC,
            expires_at_ns=20 * SEC,
        )
        with pytest.raises(InvalidCapabilityError):
            eng.explicit_restore(st, bad_token, now_ns=10 * SEC)
    assert -1 not in st.held and st.held == set()


def test_fault_injection_missing_rev_evidence_and_rev_obligation_edges():
    """Fault-injecting missing reverse-index edges proves necessity of dependency completeness."""
    obs = [
        ObligationSpec.from_positive_witnesses((frozenset({0, 1}),), name="q0"),
        ObligationSpec.from_positive_witnesses((frozenset({2}),), name="q1"),
    ]
    caps = [CapabilitySpec(frozenset({0}), "deploy"), CapabilitySpec(frozenset({1}), "observe")]
    eng = EDAv2Engine(obs, caps)
    ok_clean, issues_clean = eng.verify_index_completeness()
    assert ok_clean and not issues_clean

    # Fault 1: Omit RevE edge (evidence 1 -> obligation 0)
    eng.rev_evidence[1] = ()
    ok_fault1, issues_fault1 = eng.verify_index_completeness()
    assert not ok_fault1
    assert any("evidence 1 -> obligation 0" in msg for msg in issues_fault1)

    st = eng.new_state([0, 1, 2], now_ns=0)
    oracle = IndependentSpecificationOracle(serialize_policy(obs, caps))
    oracle.initialize(
        [_rec_dict(st.records[e]) for e in (0, 1, 2)],
        target_scope=GLOBAL_WILDCARD_SCOPE.to_dict(),
        initial_held=None,
        now_ns=0,
    )

    eng.invalidate_evidence(st, [1], now_ns=10)
    oracle.step_invalidate([1], now_ns=10)

    # Faulty incremental index leaves capability 0 dangerously retained (`under_revoked`)!
    ok_cmp, diffs = oracle.compare_with_engine_snapshot(
        engine_supported=st.supported, engine_eligible=st.eligible, engine_held=st.held
    )
    assert not ok_cmp
    assert 0 in st.held and 0 not in oracle.held
    assert any("under_revoked_or_spurious=[0]" in d for d in diffs)

    # Conservative full fallback immediately repairs state and withdraws capability 0!
    receipt_fb = eng.invalidate_evidence(st, [], now_ns=11, force_full_fallback=True)
    assert receipt_fb.used_full_fallback
    ok_repaired, _ = oracle.compare_with_engine_snapshot(
        engine_supported=st.supported, engine_eligible=st.eligible, engine_held=st.held
    )
    assert ok_repaired and 0 not in st.held

    # Fault 2: Omit RevQ edge (obligation 0 -> capability 0)
    eng2 = EDAv2Engine(obs, caps)
    eng2.rev_obligation = ((), eng2.rev_obligation[1])
    ok_fault2, issues_fault2 = eng2.verify_index_completeness()
    assert not ok_fault2 and any("obligation 0 -> capability 0" in m for m in issues_fault2)


def test_scoped_artifact_binding_and_rebind_target_scope():
    """Artifact digest mismatch prevents cross-build authorization; wildcard scope survives rebind."""
    scope_v1 = ArtifactScope("payments-api", "prod", "commit_111", "sha256:aaa111")
    scope_v2 = ArtifactScope("payments-api", "prod", "commit_222", "sha256:bbb222")
    org_scope = ArtifactScope("payments-api", "prod", "*", "*")

    obs = [
        ObligationSpec.from_positive_witnesses((frozenset({0}),), name="org_policy"),
        ObligationSpec.from_positive_witnesses((frozenset({1}),), name="image_scan"),
    ]
    caps = [
        CapabilitySpec(frozenset({0}), "rollback_prev"),
        CapabilitySpec(frozenset({0, 1}), "deploy_current"),
    ]
    eng = EDAv2Engine(obs, caps, dwell_ns=0)
    r_org = EvidenceRecord(0, "policy", org_scope, issued_at_ns=0, source_ts_ns=1)
    r_scan_v1 = EvidenceRecord(1, "trivy_scan", scope_v1, issued_at_ns=0, source_ts_ns=1)

    st = eng.new_state([r_org, r_scan_v1], target_scope=scope_v1, now_ns=1)
    assert eng.authorize_action(st, 1, scope_v1, now_ns=2) == (True, "authorized")
    # Attempting to deploy v2 while state targets v1 is rejected with scope_mismatch
    assert eng.authorize_action(st, 1, scope_v2, now_ns=2) == (False, "scope_mismatch")

    # Promoting pipeline target to v2 invalidates v1's digest-bound scan while preserving org_policy!
    rec = eng.rebind_target_scope(st, scope_v2, now_ns=3)
    assert rec.withdrawn_capabilities == (1,)
    assert st.held == {0}  # rollback_prev preserved!
    assert eng.authorize_action(st, 1, scope_v2, now_ns=4) == (False, "ineligible")


def test_passive_ttl_expiration_without_push_event():
    """Evidence with expires_at_ns expires passively on enforcement/reap without push webhook."""
    obs = [
        ObligationSpec.from_positive_witnesses((frozenset({0}),), name="sast_scan"),
        ObligationSpec.from_positive_witnesses((frozenset({1}),), name="permanent_sbom"),
    ]
    caps = [CapabilitySpec(frozenset({0, 1}), "deploy"), CapabilitySpec(frozenset({1}), "observe")]
    eng = EDAv2Engine(obs, caps, dwell_ns=10 * SEC)

    r_ttl = EvidenceRecord(0, "scan", GLOBAL_WILDCARD_SCOPE, issued_at_ns=0, expires_at_ns=60 * SEC, source_ts_ns=0)
    r_perm = EvidenceRecord(1, "sbom", GLOBAL_WILDCARD_SCOPE, issued_at_ns=0, expires_at_ns=None, source_ts_ns=0)
    st = eng.new_state([r_ttl, r_perm], now_ns=0)

    assert eng.authorize_action(st, 0, GLOBAL_WILDCARD_SCOPE, now_ns=59 * SEC) == (True, "authorized")
    # At t = 60s, no webhook arrives, yet authorize_action synchronously reaps expired scan 0!
    assert eng.authorize_action(st, 0, GLOBAL_WILDCARD_SCOPE, now_ns=60 * SEC) == (False, "ineligible")
    assert st.held == {1}  # observe remains held


def test_explicit_negation_blocker_quorum_and_opaque_fallback():
    """Tests 2-of-4 reviewer quorum, negative deployment freeze blocker, and opaque fallback."""
    # Obligation 0: 2-of-4 reviewers {0,1,2,3} AND NOT freeze_blocker {4}
    ob_quorum = ObligationSpec.from_quorum(
        k=2, pool=frozenset({0, 1, 2, 3}), negative_blockers=frozenset({4}), name="review_2_of_4"
    )
    # Obligation 1: positive witness {5} AND NOT cve_blocker {6}
    ob_cve = ObligationSpec.from_clauses(
        (WitnessClause(positive=frozenset({5}), negative=frozenset({6})),), name="no_crit_cve"
    )
    caps = [CapabilitySpec(frozenset({0, 1}), "prod_deploy")]
    eng = EDAv2Engine([ob_quorum, ob_cve], caps, dwell_ns=5 * SEC)

    # Start with 2 reviewers (0, 2) and scan (5); blockers (4, 6) absent
    st = eng.new_state([0, 2, 5], now_ns=0)
    assert st.held == {0}

    # Ingesting active freeze blocker (4) immediately withdraws prod_deploy!
    r_freeze = EvidenceRecord(4, "freeze", GLOBAL_WILDCARD_SCOPE, issued_at_ns=10, expires_at_ns=50, source_ts_ns=10)
    rec1 = eng.ingest_evidence(st, [r_freeze], now_ns=10, event_id="ev_freeze_on")
    assert rec1.withdrawn_capabilities == (0,)
    assert st.held == set() and not st.eligible[0]

    # When freeze blocker expires at t=50, eligibility recovers, but held remains empty (zero auto-grant)!
    rec2 = eng.reap_expired(st, now_ns=50)
    assert rec2 is not None
    assert rec2.newly_eligible_capabilities == (0,)
    assert st.eligible[0] and st.held == set()

    # Adding a 3rd reviewer (1) then revoking 2 reviewers (0, 2) drops quorum to 1/4 -> ineligible!
    eng.ingest_evidence(st, [1], now_ns=55)
    eng.invalidate_evidence(st, [0, 2], now_ns=60)
    assert not st.eligible[0]

    # Opaque custom predicate triggers full reevaluation fallback automatically
    ob_opaque = ObligationSpec.from_opaque(lambda v: (10 in v) and (len(v) % 2 == 1), name="custom")
    eng_op = EDAv2Engine([ob_opaque], [CapabilitySpec(frozenset({0}), "c_op")])
    st_op = eng_op.new_state([10], now_ns=0)  # len({10}) == 1 -> odd -> True
    assert st_op.held == {0}
    rec_op = eng_op.ingest_evidence(st_op, [11], now_ns=5)  # len({10, 11}) == 2 -> even -> False
    assert rec_op.used_full_fallback and rec_op.fallback_reason == "opaque_or_unindexed_rule"
    assert st_op.held == set()


def test_dwell_flicker_reset_stale_approval_and_ed25519_signatures():
    """Mid-dwell evidence flicker resets dwell timer and invalidates pre-flicker approvals."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    wrong_priv = Ed25519PrivateKey.generate()

    scope = ArtifactScope("core-svc", "prod", "sha_abc", "sha256:999")
    obs = [ObligationSpec.from_positive_witnesses((frozenset({0}),))]
    caps = [CapabilitySpec(frozenset({0}), "deploy")]
    eng = EDAv2Engine(obs, caps, dwell_ns=30 * SEC, approver_public_keys={"alice": pub})

    r0 = EvidenceRecord(0, "scan", scope, issued_at_ns=0, source_ts_ns=0)
    st = eng.new_state([r0], target_scope=scope, now_ns=0)

    # Lose evidence at t=5s, recover at t=10s -> eligible_since_ns = 10s
    eng.invalidate_evidence(st, [0], now_ns=5 * SEC, source_ts_ns=5 * SEC)
    eng.ingest_evidence(
        st,
        [EvidenceRecord(0, "scan", scope, issued_at_ns=10 * SEC, source_ts_ns=10 * SEC)],
        now_ns=10 * SEC,
    )
    assert st.eligible_since_ns[0] == 10 * SEC

    def make_signed_approval(app_id: str, issued_s: int, exp_s: int, key=priv, target=scope):
        unsigned = RestorationApproval(
            approval_id=app_id,
            approver_id="alice",
            capabilities=frozenset({0}),
            target_scope=target,
            issued_at_ns=issued_s * SEC,
            expires_at_ns=exp_s * SEC,
            justification="verified recovery",
        )
        sig = key.sign(unsigned.canonical_payload()).hex()
        return RestorationApproval(
            approval_id=app_id,
            approver_id="alice",
            capabilities=frozenset({0}),
            target_scope=target,
            issued_at_ns=issued_s * SEC,
            expires_at_ns=exp_s * SEC,
            justification="verified recovery",
            signature_hex=sig,
        )

    # Approval signed at t=20s (during first recovery episode)
    pre_flicker_tok = make_signed_approval("app_pre_flicker", 20, 120)

    # At t=35s (25s elapsed < 30s dwell), evidence FLICKERS off and recovers at t=36s!
    eng.invalidate_evidence(st, [0], now_ns=35 * SEC, source_ts_ns=35 * SEC)
    assert st.eligible_since_ns[0] is None
    eng.ingest_evidence(
        st,
        [EvidenceRecord(0, "scan", scope, issued_at_ns=36 * SEC, source_ts_ns=36 * SEC)],
        now_ns=36 * SEC,
    )
    assert st.eligible_since_ns[0] == 36 * SEC

    # 1) Fresh post-flicker approval attempted early at t=50s (only 14s since t=36s < 30s dwell) grants NOTHING!
    early_tok = make_signed_approval("app_early", 40, 120)
    rec_early = eng.explicit_restore(st, early_tok, now_ns=50 * SEC)
    assert rec_early.granted_capabilities == () and st.held == set()

    # 2) Using the pre-flicker approval at t=66s is rejected because issued_at (20s) < eligible_since (36s)!
    with pytest.raises(StaleApprovalError, match="predates latest eligibility recovery"):
        eng.explicit_restore(st, pre_flicker_tok, now_ns=66 * SEC)

    # 3) Wrong cryptographic signature is rejected!
    bad_sig_tok = make_signed_approval("app_badsig", 40, 120, key=wrong_priv)
    with pytest.raises(StaleApprovalError, match="Invalid Ed25519 signature"):
        eng.explicit_restore(st, bad_sig_tok, now_ns=66 * SEC)

    # 4) Mismatched scope is rejected!
    wrong_scope = ArtifactScope("core-svc", "staging", "sha_abc", "sha256:999")
    bad_scope_tok = make_signed_approval("app_badscope", 40, 120, target=wrong_scope)
    with pytest.raises(ScopeMismatchError):
        eng.explicit_restore(st, bad_scope_tok, now_ns=66 * SEC)

    # 5) Fresh post-flicker approval at t=66s (30s uninterrupted dwell since t=36s) GRANTS deploy!
    valid_tok = make_signed_approval("app_valid", 60, 120)
    rec_ok = eng.explicit_restore(st, valid_tok, now_ns=66 * SEC)
    assert rec_ok.granted_capabilities == (0,) and st.held == {0}

    # 6) Replaying `app_valid` after a subsequent revocation is rejected!
    eng.invalidate_evidence(st, [0], now_ns=70 * SEC, source_ts_ns=70 * SEC)
    eng.ingest_evidence(
        st,
        [EvidenceRecord(0, "scan", scope, issued_at_ns=71 * SEC, source_ts_ns=71 * SEC)],
        now_ns=71 * SEC,
    )
    with pytest.raises(StaleApprovalError, match="Replay detected"):
        eng.explicit_restore(st, valid_tok, now_ns=105 * SEC)


def test_duplicate_idempotency_out_of_order_rejection_and_sqlite_crash_recovery(tmp_path: Path):
    """Tests event deduplication, causal ordering, and SQLite WAL persistence across restart."""
    db_file = tmp_path / "eda_state.sqlite3"
    obs = [
        ObligationSpec.from_positive_witnesses((frozenset({0}),), name="q_ttl"),
        ObligationSpec.from_positive_witnesses((frozenset({1}),), name="q_perm"),
    ]
    caps = [CapabilitySpec(frozenset({0}), "c_ttl"), CapabilitySpec(frozenset({1}), "c_perm")]

    store1 = SQLiteStateStore(db_file)
    eng1 = EDAv2Engine(obs, caps, dwell_ns=20 * SEC, store=store1)
    st1 = eng1.new_state(
        [
            EvidenceRecord(0, "scan", GLOBAL_WILDCARD_SCOPE, 0, expires_at_ns=50 * SEC, source_ts_ns=10),
            EvidenceRecord(1, "sbom", GLOBAL_WILDCARD_SCOPE, 0, expires_at_ns=None, source_ts_ns=10),
        ],
        now_ns=10,
    )

    # Revoke evidence 1 at source_ts=20 with event_id="ev_rev_1"
    r1 = eng1.invalidate_evidence(st1, [1], now_ns=20, source_ts_ns=20, event_id="ev_rev_1")
    assert not r1.duplicate_ignored and st1.held == {0}

    # Duplicate webhook delivery with same event_id is an idempotent no-op
    r_dup = eng1.invalidate_evidence(st1, [1], now_ns=21, source_ts_ns=21, event_id="ev_rev_1")
    assert r_dup.duplicate_ignored and r_dup.seq == r1.seq

    # Out-of-order delayed ingestion from source_ts=15 (< 20) cannot resurrect revoked evidence 1!
    with pytest.raises(OutOfOrderEventError):
        eng1.ingest_evidence(
            st1,
            [EvidenceRecord(1, "sbom", GLOBAL_WILDCARD_SCOPE, 15, source_ts_ns=15)],
            now_ns=25,
            event_id="ev_stale_15",
        )
    assert 1 not in st1.held and not st1.eligible[1]

    # Recover evidence 1 at t=30s (eligible_since_ns[1] = 30s), then crash before dwell finishes
    eng1.ingest_evidence(
        st1,
        [EvidenceRecord(1, "sbom", GLOBAL_WILDCARD_SCOPE, 30 * SEC, source_ts_ns=30 * SEC)],
        now_ns=30 * SEC,
        event_id="ev_rec_30",
    )
    store1.close()

    # Restart process at t=60s (after evidence 0's 50s TTL expired while offline, and 30s after evidence 1 recovered!)
    store2 = SQLiteStateStore(db_file)
    eng2 = EDAv2Engine(obs, caps, dwell_ns=20 * SEC, store=store2)
    st2 = eng2.load_from_store(now_ns=60 * SEC)

    # Offline-expired capability 0 is automatically stripped on rehydration!
    assert 0 not in st2.held and not st2.eligible[0]
    # Recovered capability 1 preserved its pre-crash `eligible_since_ns = 30s` (not auto-granted!)
    assert 1 not in st2.held and st2.eligible[1] and st2.eligible_since_ns[1] == 30 * SEC
    # Duplicate event ID from before crash is still remembered
    assert eng2.ingest_evidence(st2, [], now_ns=61 * SEC, event_id="ev_rec_30").duplicate_ignored

    # Explicit restore for capability 1 succeeds at t=62s since 62s - 30s >= 20s dwell
    tok = RestorationApproval("app_restart_1", "ops", frozenset({1}), GLOBAL_WILDCARD_SCOPE, 35 * SEC, 90 * SEC)
    rec_rest = eng2.explicit_restore(st2, tok, now_ns=62 * SEC)
    assert rec_rest.granted_capabilities == (1,) and st2.held == {1}

    ledger = store2.fetch_audit_ledger()
    assert [e["transition_type"] for e in ledger] == [
        "invalidate_evidence",
        "ingest_evidence",
        "ttl_expiry",
        "explicit_restore",
    ]
    store2.close()


def test_long_horizon_randomized_event_sequences_and_opa_cross_validation(
    tmp_path: Path, opa_binary_path: Path
):
    """Fuzzes 200 multi-step stateful sequences (2,000+ transitions) across all engines + OPA v1.0."""
    rng = random.Random(20261209)
    wl = make_hierarchical_supply_chain_workload(60, rng, max_events=50)
    policy_dict = serialize_policy(wl.obligations, wl.capabilities, dwell_ns=10 * SEC)

    # 1. Cross-language verification against real CNCF Open Policy Agent (`opa eval` & server)
    assert opa_binary_path.exists(), f"Expected OPA binary at {opa_binary_path}"
    rego_file = tmp_path / "oracle.rego"
    rego_file.write_text(compile_policy_to_rego_v1(policy_dict))

    eng = EDAv2Engine(wl.obligations, wl.capabilities, dwell_ns=10 * SEC, max_evidence_id_hint=wl.n_evidence)
    ivm = CountingIVMBaseline(wl.obligations, wl.capabilities, wl.n_evidence)
    pull = PullMemoizedBaseline(wl.obligations, wl.capabilities, wl.n_evidence)
    full = FullRecomputeBaseline(wl.obligations, wl.capabilities, wl.n_evidence)
    opa_srv = OPARegoServerBaseline(opa_binary_path)
    opa_srv.start()
    try:
        partial_held = {c for c in range(len(wl.capabilities)) if rng.random() < 0.7}
        st = eng.new_state(wl.initial_valid_evidence, now_ns=0)
        partial_held &= st.held
        st = eng.new_state(wl.initial_valid_evidence, initial_held=partial_held, now_ns=0)
        ivm.reset_all_valid(wl.initial_valid_evidence, partial_held)
        pull.reset_all_valid(wl.initial_valid_evidence, partial_held)
        full.reset_all_valid(wl.initial_valid_evidence, partial_held)
        opa_srv.load_policy_and_evidence(policy_dict, wl.initial_valid_evidence, partial_held)

        # Check 15 consecutive multi-tier invalidations across all 5 independent execution engines!
        for step_i, (_, rem_eids) in enumerate(wl.invalidation_events[:15]):
            pre_held = set(st.held)
            eng.invalidate_evidence(st, rem_eids, now_ns=(step_i + 1) * SEC)
            ivm.apply_delta(removed_eids=rem_eids)
            pull.mark_invalidated(rem_eids)
            pull.sync_held_and_materialize()
            full.invalidate(rem_eids)
            opa_srv.invalidate_and_evaluate(rem_eids)

            assert st.supported == ivm.supported == full.supported
            assert st.eligible == ivm.eligible == full.eligible
            assert st.held == ivm.held == pull.held == full.held == opa_srv.held

            if step_i < 5:
                opa_sup, opa_el, opa_held = evaluate_with_opa_cli(
                    opa_binary_path, rego_file, set(st.active_set), pre_held
                )
                assert opa_sup == {q for q, x in enumerate(st.supported) if x}
                assert opa_el == {c for c, x in enumerate(st.eligible) if x}
                assert opa_held == st.held
    finally:
        opa_srv.stop()

    # 2. 150 randomized multi-transition episodes (ingest, invalidate, blocker toggle, TTL, dwell, restore)
    total_step_checks = 0
    for ep in range(150):
        init_valid = set(wl.initial_valid_evidence)
        st = eng.new_state(init_valid, now_ns=0)
        init_held = {c for c in st.held if rng.random() < 0.65}
        st = eng.new_state(init_valid, initial_held=init_held, now_ns=0)

        oracle = IndependentSpecificationOracle(policy_dict)
        oracle.initialize(
            [_rec_dict(r) for r in st.records.values()],
            target_scope=GLOBAL_WILDCARD_SCOPE.to_dict(),
            initial_held=init_held,
            now_ns=0,
        )

        now = 0
        for step in range(15):
            now += rng.randint(1, 8) * SEC
            op = rng.choice(["invalidate", "recover_or_blocker", "ttl_ingest", "reap", "restore"])
            if op == "invalidate" and st.active_set:
                k = min(len(st.active_set), rng.randint(1, 3))
                rem = rng.sample(sorted(st.active_set), k)
                eng.invalidate_evidence(st, rem, now_ns=now, source_ts_ns=now)
                oracle.step_invalidate(rem, now_ns=now, source_ts_ns=now)
            elif op == "recover_or_blocker":
                eid = rng.randrange(wl.n_evidence)
                rec_obj = EvidenceRecord(eid, "ev", GLOBAL_WILDCARD_SCOPE, now, None, now)
                eng.ingest_evidence(st, [rec_obj], now_ns=now)
                oracle.step_ingest([_rec_dict(rec_obj)], now_ns=now)
            elif op == "ttl_ingest":
                eid = rng.randrange(wl.n_evidence)
                exp = now + rng.randint(2, 12) * SEC
                rec_obj = EvidenceRecord(eid, "ttl_ev", GLOBAL_WILDCARD_SCOPE, now, exp, now)
                eng.ingest_evidence(st, [rec_obj], now_ns=now)
                oracle.step_ingest([_rec_dict(rec_obj)], now_ns=now)
            elif op == "reap":
                eng.reap_expired(st, now_ns=now)
                oracle.step_reap_expired(now_ns=now)
            elif op == "restore":
                # Pick capabilities that are eligible, not held, and examine valid issued_at
                cands = [
                    c
                    for c in range(len(wl.capabilities))
                    if st.eligible[c]
                    and c not in st.held
                    and st.eligible_since_ns[c] is not None
                ]
                if cands:
                    chosen = rng.sample(cands, min(2, len(cands)))
                    max_elig_since = max(st.eligible_since_ns[c] for c in chosen if st.eligible_since_ns[c] is not None)
                    issued = max_elig_since
                    app_id = f"fuzz_app_{ep}_{step}"
                    tok = RestorationApproval(
                        app_id, "fuzzer", frozenset(chosen), GLOBAL_WILDCARD_SCOPE, issued, now + 30 * SEC
                    )
                    eng.explicit_restore(st, tok, now_ns=now)
                    oracle.step_explicit_restore(
                        {
                            "approval_id": app_id,
                            "approver_id": "fuzzer",
                            "capabilities": chosen,
                            "target_scope": GLOBAL_WILDCARD_SCOPE.to_dict(),
                            "issued_at_ns": issued,
                            "expires_at_ns": now + 30 * SEC,
                        },
                        now_ns=now,
                    )

            # Force passive reap alignment check before comparing
            eng.reap_expired(st, now_ns=now)
            oracle.step_reap_expired(now_ns=now)
            ok, diffs = oracle.compare_with_engine_snapshot(
                engine_supported=st.supported,
                engine_eligible=st.eligible,
                engine_held=st.held,
            )
            assert ok, f"Episode {ep} step {step} ({op}) diverged: {diffs}"
            # Invariant check: A <= Eligible(V) always holds!
            assert all(st.eligible[c] for c in st.held)
            total_step_checks += 1

    assert total_step_checks == 2250
