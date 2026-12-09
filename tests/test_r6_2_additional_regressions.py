"""Auditor-supplied and extended R6.2 temporal & restart regression tests (B06, B07, B08)."""
from __future__ import annotations

import json
from pathlib import Path
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from eda_v2 import (
    ArtifactScope,
    CapabilitySpec,
    EDAv2Engine,
    EvidenceRecord,
    GLOBAL_WILDCARD_SCOPE,
    ObligationSpec,
    RestorationApproval,
    SQLiteStateStore,
    SignerRoleBinding,
    WitnessClause,
)
from eda_v2.cicd_gate import (
    CAPABILITY_INDEX,
    CICDControlPlaneService,
    CICDGateHTTPServer,
    EVIDENCE_CHANNELS,
)


def test_b06_restart_preserves_chronological_ttl_semantics(tmp_path: Path):
    scope = GLOBAL_WILDCARD_SCOPE
    obs = [
        ObligationSpec.from_clauses(
            (
                WitnessClause(positive=frozenset({0})),
                WitnessClause(positive=frozenset({1}), negative=frozenset({2})),
            ),
            name="crossover",
        )
    ]
    caps = [CapabilitySpec(frozenset({0}), name="deploy")]
    records = [
        EvidenceRecord(0, "w1", scope, 0, 20, 1),
        EvidenceRecord(1, "w2", scope, 0, None, 1),
        EvidenceRecord(2, "blocker", scope, 0, 25, 1),
    ]
    continuous = EDAv2Engine(obs, caps, dwell_ns=30)
    ref = continuous.new_state(records, now_ns=0)
    continuous.reap_expired(ref, 40)
    assert ref.held == set() and ref.eligible_since_ns == [25]

    path = tmp_path / "restart.sqlite"
    store = SQLiteStateStore(path)
    try:
        eng = EDAv2Engine(obs, caps, dwell_ns=30, store=store)
        eng.new_state(records, now_ns=0)
    finally:
        store.close()

    store = SQLiteStateStore(path)
    try:
        eng = EDAv2Engine(obs, caps, dwell_ns=30, store=store)
        st = eng.load_from_store(now_ns=40)
        assert (st.held, st.eligible_since_ns) == (ref.held, ref.eligible_since_ns), (
            f"restart held={st.held}, dwell={st.eligible_since_ns}; "
            f"continuous held={ref.held}, dwell={ref.eligible_since_ns}"
        )
        assert eng.authorize_action(st, 0, scope, now_ns=40)[0] is False
        # Also verify the offline chronological TTL expiry was recorded in the persistent audit ledger
        ledger = store.fetch_audit_ledger()
        assert len(ledger) == 1 and ledger[0]["transition_type"] == "ttl_expiry"
        assert ledger[0]["withdrawn_capabilities"] == [0]
    finally:
        store.close()


def test_b07_future_issued_evidence_not_currently_valid():
    scope = GLOBAL_WILDCARD_SCOPE
    obs = [ObligationSpec.from_positive_witnesses((frozenset({0}),), name="scan")]
    caps = [CapabilitySpec(frozenset({0}), name="deploy")]
    eng = EDAv2Engine(obs, caps, dwell_ns=30)
    st = eng.new_state([], initial_held=[], now_ns=0)
    rec = EvidenceRecord(0, "scan", scope, 100, 200, 100)
    assert rec.is_valid_at(10, scope) is False
    try:
        eng.ingest_evidence(st, [rec], now_ns=10, event_id="future")
    except ValueError:
        assert 0 not in st.active_set and not st.eligible[0]
        return
    assert 0 not in st.active_set and not st.eligible[0], (
        f"future-issued evidence active={st.active_set}, eligible={st.eligible}"
    )


def test_b08_runtime_http_authorization_uses_trusted_clock(tmp_path: Path):
    scope = ArtifactScope("orders", "production", "a", "sha256:" + "a" * 64)
    approver_priv = Ed25519PrivateKey.generate()
    pub = approver_priv.public_key()
    binding = SignerRoleBinding("k", pub, frozenset({0}), frozenset({"test"}), frozenset({"test"}))
    service = CICDControlPlaneService(
        db_path=tmp_path / "gate.db",
        target_scope=scope,
        role_bindings={"k": binding},
        approver_public_keys={"approver": pub},
        dwell_ns=50,
        clock_fn=lambda: 30,
    )
    # Trusted model-state setup: all positive evidence is present at t=10,
    # scan expiry is t=20, and the service's trusted clock is now t=30.
    records = [
        EvidenceRecord(i, kind, scope, 0, 20 if kind == "trivy_vuln_scan" else None, 1)
        for kind, i in EVIDENCE_CHANNELS.items()
        if kind not in {"active_deployment_freeze", "critical_cve_advisory"}
    ]
    service.state = service.engine.new_state(records, target_scope=scope, now_ns=10)
    srv = CICDGateHTTPServer(service)
    srv.start()
    try:
        # 1) Rewind attack: caller attempts to send `now_ns=10` to bypass t=20 expiry when trusted clock=30
        req = urllib.request.Request(
            srv.base_url + "/v1/authorize",
            data=json.dumps(
                {
                    "capability": "deploy_production",
                    "requested_scope": scope.to_dict(),
                    "now_ns": 10,
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                status, body = response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            status, body = exc.code, json.loads(exc.read())
        assert status == 403 and not body.get("allowed", False), (
            f"HTTP {status}: caller clock authorized expired evidence"
        )

        # 2) Fast-forward attack: caller attempts `now_ns=9999` on /v1/permissions/restore to bypass 50ns dwell
        #    for `promote_staging` after revoking and restoring eligibility at trusted clock t=30
        service.state = service.engine.new_state(
            [
                EvidenceRecord(i, kind, scope, 0, None, 1)
                for kind, i in EVIDENCE_CHANNELS.items()
                if kind not in {"active_deployment_freeze", "critical_cve_advisory"}
            ],
            target_scope=scope,
            initial_held=(CAPABILITY_INDEX["observe_telemetry"],),
            now_ns=20,
        )
        unsigned = RestorationApproval(
            approval_id="ff_attack",
            approver_id="approver",
            capabilities=frozenset({CAPABILITY_INDEX["promote_staging"]}),
            target_scope=scope,
            issued_at_ns=25,
            expires_at_ns=10000,
            justification="fast-forward dwell bypass attempt",
        )
        sig = approver_priv.sign(unsigned.canonical_payload()).hex()
        req_ff = urllib.request.Request(
            srv.base_url + "/v1/permissions/restore",
            data=json.dumps(
                {
                    "event_id": "ff_restore",
                    "now_ns": 9999,  # Untrusted caller fast-forward attempt (trusted clock is 30; elapsed=10 < 50 dwell!)
                    "approval": {
                        "approval_id": "ff_attack",
                        "approver_id": "approver",
                        "capabilities": ["promote_staging"],
                        "target_scope": scope.to_dict(),
                        "issued_at_ns": 25,
                        "expires_at_ns": 10000,
                        "justification": "fast-forward dwell bypass attempt",
                        "signature_hex": sig,
                    },
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_ff, timeout=5) as resp_ff:
            body_ff = json.loads(resp_ff.read())
        assert body_ff["granted_capabilities"] == []
        assert "promote_staging" not in body_ff["state"]["held_capabilities"]
    finally:
        srv.stop()
        service.close()


def test_b08_monotonic_engine_clock_rejects_backward_time_travel():
    obs = [ObligationSpec.from_positive_witnesses((frozenset({0}),), name="q0")]
    caps = [CapabilitySpec(frozenset({0}), name="c0")]
    eng = EDAv2Engine(obs, caps, dwell_ns=10)
    st = eng.new_state([EvidenceRecord(0, "scan", GLOBAL_WILDCARD_SCOPE, 0, 50, 1)], now_ns=30)
    with pytest.raises(ValueError, match="clock regression"):
        eng.authorize_action(st, 0, GLOBAL_WILDCARD_SCOPE, now_ns=10)
    with pytest.raises(ValueError, match="clock regression"):
        eng.ingest_evidence(
            st,
            [EvidenceRecord(0, "scan", GLOBAL_WILDCARD_SCOPE, 5, 100, 2)],
            now_ns=20,
        )
