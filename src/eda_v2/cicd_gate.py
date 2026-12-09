"""Stateful HTTP/Webhook CI/CD Deployment Gate and Control-Plane Service (WP01 / R6.1).

Integrates:
  - Thread-safe concurrent request serialization (`threading.RLock`)
  - ACID crash-safe SQLite WAL persistence (`SQLiteStateStore`)
  - Role-bound Ed25519 DSSEv1 / in-toto v1 attestation verification (`DSSEAttestationVerifier`)
  - Dedicated single-use genesis bootstrap (`/v1/bootstrap/initialize`, permanently sealed)
  - Strictly non-widening attestation ingestion (`/v1/attestations/ingest`)
  - Incremental affected-region state maintenance (`EDAv2Engine`)
  - Optional CNCF Open Policy Agent (`opa v1.0.0`) hybrid subgraph policy co-verifier
"""
from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time
from typing import Dict, Mapping, Optional, Sequence, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .attestation import (
    AttestationRoleAuthorizationError,
    AttestationVerificationError,
    DSSEAttestationVerifier,
    SignerRoleBinding,
)
from .baselines import OPARegoServerBaseline, serialize_policy
from .engine import EDAv2Engine, EngineState
from .model import (
    ArtifactScope,
    BootstrapAlreadySealedError,
    CapabilitySpec,
    CausalConflictError,
    EngineError,
    FutureDatedEvidenceError,
    GLOBAL_WILDCARD_SCOPE,
    InvalidCapabilityError,
    NonMonotonicTimeError,
    ObligationSpec,
    OutOfOrderEventError,
    RestorationApproval,
    ScopeMismatchError,
    StaleApprovalError,
    WitnessClause,
)
from .persistence import SQLiteStateStore


class ManualTestClock:
    """Monotonic server-side test clock for deterministic unit tests (never exposed to HTTP callers)."""

    def __init__(self, initial_ns: int = 0):
        self._lock = threading.Lock()
        self._now_ns = int(initial_ns)

    def __call__(self) -> int:
        with self._lock:
            return self._now_ns

    def set_to(self, new_now_ns: int) -> int:
        with self._lock:
            if new_now_ns < self._now_ns:
                raise NonMonotonicTimeError(
                    f"ManualTestClock cannot regress: {new_now_ns} < {self._now_ns}"
                )
            self._now_ns = int(new_now_ns)
            return self._now_ns


# Canonical in-toto Predicate Type URIs
PRED_ORG_ROOT = "https://eda.cicd/attestation/org-root/v1"
PRED_BASE_IMAGE = "https://eda.cicd/attestation/base-image/v1"
PRED_SLSA_PROVENANCE = "https://slsa.dev/provenance/v1"
PRED_TEST_RESULT = "https://in-toto.io/attestation/test-result/v0.1"
PRED_VULN_SCAN = "https://cosign.sigstore.dev/attestation/vuln/v1"
PRED_REVIEW_APPROVAL = "https://eda.cicd/attestation/review-approval/v1"
PRED_ROLLBACK_READINESS = "https://eda.cicd/attestation/rollback-readiness/v1"
PRED_INCIDENT_BLOCKER = "https://eda.cicd/attestation/incident-blocker/v1"

# Canonical Evidence IDs for the Reference CI/CD Delivery Policy
EVIDENCE_CHANNELS: Dict[str, int] = {
    "org_signing_root_ca": 0,
    "base_container_image": 1,
    "slsa_build_provenance": 2,
    "unit_test_attestation": 3,
    "integration_test_attestation": 4,
    "trivy_vuln_scan": 5,
    "code_review_alice": 6,
    "code_review_bob": 7,
    "code_review_carol": 8,
    "verified_rollback_bundle": 9,
    "active_deployment_freeze": 10,  # Negative blocker
    "critical_cve_advisory": 11,     # Negative blocker
}

CHANNEL_DEFAULT_PREDICATE: Dict[str, str] = {
    "org_signing_root_ca": PRED_ORG_ROOT,
    "base_container_image": PRED_BASE_IMAGE,
    "slsa_build_provenance": PRED_SLSA_PROVENANCE,
    "unit_test_attestation": PRED_TEST_RESULT,
    "integration_test_attestation": PRED_TEST_RESULT,
    "trivy_vuln_scan": PRED_VULN_SCAN,
    "code_review_alice": PRED_REVIEW_APPROVAL,
    "code_review_bob": PRED_REVIEW_APPROVAL,
    "code_review_carol": PRED_REVIEW_APPROVAL,
    "verified_rollback_bundle": PRED_ROLLBACK_READINESS,
    "active_deployment_freeze": PRED_INCIDENT_BLOCKER,
    "critical_cve_advisory": PRED_INCIDENT_BLOCKER,
}

# Channels that MUST NEVER accept wildcard commit_sha or wildcard artifact_digest
ARTIFACT_BOUND_CHANNELS = frozenset(
    {
        EVIDENCE_CHANNELS["slsa_build_provenance"],
        EVIDENCE_CHANNELS["unit_test_attestation"],
        EVIDENCE_CHANNELS["integration_test_attestation"],
        EVIDENCE_CHANNELS["trivy_vuln_scan"],
        EVIDENCE_CHANNELS["code_review_alice"],
        EVIDENCE_CHANNELS["code_review_bob"],
        EVIDENCE_CHANNELS["code_review_carol"],
    }
)

CAPABILITY_NAMES: Tuple[str, ...] = (
    "observe_telemetry",
    "promote_staging",
    "deploy_production",
    "emergency_rollback",
)

CAPABILITY_INDEX: Dict[str, int] = {name: i for i, name in enumerate(CAPABILITY_NAMES)}


def build_reference_role_bindings(
    *,
    org_ca_key: Tuple[str, Ed25519PublicKey],
    builder_key: Tuple[str, Ed25519PublicKey],
    scanner_key: Tuple[str, Ed25519PublicKey],
    reviewer_keys: Mapping[str, Tuple[str, Ed25519PublicKey]],
    incident_commander_key: Tuple[str, Ed25519PublicKey],
    pipeline_id: str,
    environment: str = "production",
) -> Dict[str, SignerRoleBinding]:
    """Build least-privilege SignerRoleBindings enforcing producer and reviewer separation of duties.

    Guarantees:
      - Each reviewer (`alice`, `bob`, `carol`) has a distinct key authorized ONLY for their
        individual review channel (`code_review_alice`, `code_review_bob`, `code_review_carol`)
        on concrete non-wildcard commit/artifact digests.
      - The vulnerability scanner key can only emit `trivy_vuln_scan` and `critical_cve_advisory`.
      - The CI builder key can only emit build provenance and automated test attestations on
        concrete artifact digests (plus pipeline-scoped base image / rollback readiness).
      - Only `org_ca_key` can emit `org_signing_root_ca`, and only `incident_commander_key`
        can activate `active_deployment_freeze`.
    """
    e = EVIDENCE_CHANNELS
    pipe_env_scope = ArtifactScope(pipeline_id, environment, "*", "*")
    bindings: Dict[str, SignerRoleBinding] = {}

    ca_id, ca_pub = org_ca_key
    bindings[ca_id] = SignerRoleBinding(
        key_id=ca_id,
        public_key=ca_pub,
        allowed_evidence_ids=frozenset({e["org_signing_root_ca"], e["base_container_image"], e["verified_rollback_bundle"]}),
        allowed_evidence_kinds=frozenset({"org_signing_root_ca", "base_container_image", "verified_rollback_bundle"}),
        allowed_predicate_types=frozenset({PRED_ORG_ROOT, PRED_BASE_IMAGE, PRED_ROLLBACK_READINESS}),
        max_scope=GLOBAL_WILDCARD_SCOPE,
        allow_wildcard_digest=True,
    )

    b_id, b_pub = builder_key
    bindings[b_id] = SignerRoleBinding(
        key_id=b_id,
        public_key=b_pub,
        allowed_evidence_ids=frozenset(
            {
                e["slsa_build_provenance"],
                e["unit_test_attestation"],
                e["integration_test_attestation"],
            }
        ),
        allowed_evidence_kinds=frozenset(
            {
                "slsa_build_provenance",
                "unit_test_attestation",
                "integration_test_attestation",
            }
        ),
        allowed_predicate_types=frozenset({PRED_SLSA_PROVENANCE, PRED_TEST_RESULT}),
        max_scope=pipe_env_scope,
        allow_wildcard_digest=False,
    )

    s_id, s_pub = scanner_key
    bindings[s_id] = SignerRoleBinding(
        key_id=s_id,
        public_key=s_pub,
        allowed_evidence_ids=frozenset({e["trivy_vuln_scan"], e["critical_cve_advisory"]}),
        allowed_evidence_kinds=frozenset({"trivy_vuln_scan", "critical_cve_advisory"}),
        allowed_predicate_types=frozenset({PRED_VULN_SCAN, PRED_INCIDENT_BLOCKER}),
        max_scope=pipe_env_scope,
        allow_wildcard_digest=False,
    )

    for rev_short, (r_id, r_pub) in reviewer_keys.items():
        ch_name = f"code_review_{rev_short}"
        if ch_name not in e:
            raise ValueError(f"Unknown reviewer role {rev_short!r}")
        bindings[r_id] = SignerRoleBinding(
            key_id=r_id,
            public_key=r_pub,
            allowed_evidence_ids=frozenset({e[ch_name]}),
            allowed_evidence_kinds=frozenset({ch_name}),
            allowed_predicate_types=frozenset({PRED_REVIEW_APPROVAL}),
            max_scope=pipe_env_scope,
            allow_wildcard_digest=False,
        )

    ic_id, ic_pub = incident_commander_key
    bindings[ic_id] = SignerRoleBinding(
        key_id=ic_id,
        public_key=ic_pub,
        allowed_evidence_ids=frozenset({e["active_deployment_freeze"]}),
        allowed_evidence_kinds=frozenset({"active_deployment_freeze"}),
        allowed_predicate_types=frozenset({PRED_INCIDENT_BLOCKER}),
        max_scope=GLOBAL_WILDCARD_SCOPE,
        allow_wildcard_digest=True,
    )
    return bindings


def build_reference_cicd_policy() -> Tuple[Tuple[ObligationSpec, ...], Tuple[CapabilitySpec, ...]]:
    """Construct the 12-evidence, 6-obligation, 4-capability CI/CD supply-chain policy."""
    e = EVIDENCE_CHANNELS
    obligations = (
        # Q0: Supply-chain provenance (org CA + base image + SLSA build provenance)
        ObligationSpec.from_clauses(
            (
                WitnessClause(
                    positive=frozenset(
                        {
                            e["org_signing_root_ca"],
                            e["base_container_image"],
                            e["slsa_build_provenance"],
                        }
                    )
                ),
            ),
            name="supply_chain_provenance",
        ),
        # Q1: Automated unit + integration test attestations
        ObligationSpec.from_clauses(
            (
                WitnessClause(
                    positive=frozenset(
                        {e["unit_test_attestation"], e["integration_test_attestation"]}
                    )
                ),
            ),
            name="automated_test_suite",
        ),
        # Q2: Fresh vulnerability scan AND NO active critical CVE advisory
        ObligationSpec.from_clauses(
            (
                WitnessClause(
                    positive=frozenset({e["trivy_vuln_scan"]}),
                    negative=frozenset({e["critical_cve_advisory"]}),
                ),
            ),
            name="fresh_security_posture",
        ),
        # Q3: 2-of-3 peer review quorum AND NO active deployment freeze
        ObligationSpec.from_quorum(
            k=2,
            pool=frozenset(
                {e["code_review_alice"], e["code_review_bob"], e["code_review_carol"]}
            ),
            negative_blockers=frozenset({e["active_deployment_freeze"]}),
            name="peer_review_quorum_2of3",
        ),
        # Q4: Release window open (org CA valid AND NO active deployment freeze)
        ObligationSpec.from_clauses(
            (
                WitnessClause(
                    positive=frozenset({e["org_signing_root_ca"]}),
                    negative=frozenset({e["active_deployment_freeze"]}),
                ),
            ),
            name="release_window_open",
        ),
        # Q5: Rollback readiness (preserved even during freeze or CVE advisory!)
        ObligationSpec.from_clauses(
            (
                WitnessClause(
                    positive=frozenset(
                        {e["org_signing_root_ca"], e["verified_rollback_bundle"]}
                    )
                ),
            ),
            name="rollback_readiness",
        ),
    )

    capabilities = (
        CapabilitySpec(requires=frozenset(), name="observe_telemetry"),
        CapabilitySpec(requires=frozenset({0, 1, 4}), name="promote_staging"),
        CapabilitySpec(requires=frozenset({0, 1, 2, 3, 4, 5}), name="deploy_production"),
        CapabilitySpec(requires=frozenset({5}), name="emergency_rollback"),
    )
    return obligations, capabilities


class CICDControlPlaneService:
    """Thread-safe stateful CI/CD authorization control plane with SQLite WAL & OPA sidecar."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        target_scope: ArtifactScope,
        role_bindings: Mapping[str, SignerRoleBinding],
        approver_public_keys: Mapping[str, Ed25519PublicKey],
        dwell_ns: int = 5_000_000_000,
        max_future_skew_ns: int = 0,
        opa_binary: Optional[str | Path] = None,
        initial_held_names: Sequence[str] = ("observe_telemetry",),
        clock_fn=time.time_ns,
    ):
        self._lock = threading.RLock()
        self._clock_fn = clock_fn
        self.store = SQLiteStateStore(db_path)
        self.verifier = DSSEAttestationVerifier.from_role_bindings(
            role_bindings, canonical_channels=EVIDENCE_CHANNELS
        )

        obs, caps = build_reference_cicd_policy()
        self.engine = EDAv2Engine(
            obs,
            caps,
            dwell_ns=dwell_ns,
            max_future_skew_ns=max_future_skew_ns,
            max_evidence_id_hint=max(EVIDENCE_CHANNELS.values()),
            store=self.store,
            approver_public_keys=approver_public_keys,
        )

        now_ns = self._clock_fn()
        if self.store.has_persisted_state():
            self.state: EngineState = self.engine.load_from_store(now_ns=now_ns)
        else:
            init_ids = [CAPABILITY_INDEX[name] for name in initial_held_names]
            self.state = self.engine.new_state(
                (),
                target_scope=target_scope,
                initial_held=init_ids,
                now_ns=now_ns,
                bootstrap_sealed=False,
            )

        self.opa_sidecar: Optional[OPARegoServerBaseline] = None
        if opa_binary is not None and Path(opa_binary).exists():
            self.opa_sidecar = OPARegoServerBaseline(opa_binary)
            self.opa_sidecar.start()
            self._sync_opa_full()

    def _sync_opa_full(self) -> None:
        if self.opa_sidecar is None:
            return
        pol = serialize_policy(self.engine.obligations, self.engine.capabilities, self.engine.dwell_ns)
        self.opa_sidecar.load_policy_and_evidence(
            pol, self.state.active_set, self.state.held
        )

    def close(self) -> None:
        with self._lock:
            if self.opa_sidecar is not None:
                self.opa_sidecar.stop()
                self.opa_sidecar = None
            self.store.close()

    def _trusted_now(self) -> int:
        return int(self._clock_fn())

    def _parse_approval_dict(self, approval_dict: dict) -> RestorationApproval:
        cap_ids = []
        for item in approval_dict["capabilities"]:
            if isinstance(item, str):
                if item not in CAPABILITY_INDEX:
                    raise InvalidCapabilityError(f"Unknown capability name {item!r}")
                cap_ids.append(CAPABILITY_INDEX[item])
            else:
                cap_ids.append(int(item))

        return RestorationApproval(
            approval_id=str(approval_dict["approval_id"]),
            approver_id=str(approval_dict["approver_id"]),
            capabilities=frozenset(cap_ids),
            target_scope=ArtifactScope.from_dict(approval_dict["target_scope"]),
            issued_at_ns=int(approval_dict["issued_at_ns"]),
            expires_at_ns=int(approval_dict["expires_at_ns"]),
            justification=str(approval_dict.get("justification", "")),
            signature_hex=str(approval_dict.get("signature_hex", "")),
        )

    def _snapshot_at(self, ts: int) -> dict:
        seq_before = self.state.seq
        self.engine.reap_expired(self.state, ts)
        if self.opa_sidecar is not None and self.state.seq != seq_before:
            self._sync_opa_full()
        return {
            "seq": self.state.seq,
            "bootstrap_sealed": self.state.bootstrap_sealed,
            "last_observed_now_ns": self.state.last_observed_now_ns,
            "target_scope": self.state.target_scope.to_dict(),
            "active_evidence": sorted(self.state.active_set),
            "supported_obligations": [
                self.engine.obligations[q].name
                for q, ok in enumerate(self.state.supported)
                if ok
            ],
            "eligible_capabilities": [
                CAPABILITY_NAMES[c]
                for c, ok in enumerate(self.state.eligible)
                if ok
            ],
            "held_capabilities": [
                CAPABILITY_NAMES[c] for c in sorted(self.state.held)
            ],
            "eligible_since_ns": {
                CAPABILITY_NAMES[c]: self.state.eligible_since_ns[c]
                for c in range(len(CAPABILITY_NAMES))
            },
            "last_ledger_hash": self.state.last_ledger_hash,
            "opa_sidecar_active": self.opa_sidecar is not None,
        }

    def snapshot_dict(self) -> dict:
        with self._lock:
            return self._snapshot_at(self._trusted_now())

    def ingest_dsse_attestation(
        self,
        envelope: dict,
        *,
        event_id: str,
    ) -> dict:
        """Verify DSSEv1 signature + role binding and ingest evidence using trusted service clock."""
        with self._lock:
            ts = self._trusted_now()
            rec = self.verifier.verify_and_extract(envelope)
            if rec.evidence_id in ARTIFACT_BOUND_CHANNELS and (
                rec.scope.commit_sha == "*" or rec.scope.artifact_digest == "*"
            ):
                raise AttestationRoleAuthorizationError(
                    f"Channel {rec.kind!r} requires concrete commit_sha and artifact_digest"
                )
            t0 = time.perf_counter_ns()
            receipt = self.engine.ingest_evidence(
                self.state, [rec], now_ns=ts, event_id=event_id
            )
            dt_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)
            if self.opa_sidecar is not None:
                self._sync_opa_full()
            return {
                "status": "ingested",
                "evidence_id": rec.evidence_id,
                "evidence_kind": rec.kind,
                "engine_time_us": dt_us,
                "receipt": receipt.to_dict(),
                "state": self._snapshot_at(ts),
            }

    def initialize_bootstrap(
        self,
        approval_dict: dict,
        *,
        event_id: str = "bootstrap_initialize",
    ) -> dict:
        """Execute the single-use, cryptographically signed genesis bootstrap grant transaction."""
        with self._lock:
            ts = self._trusted_now()
            approval = self._parse_approval_dict(approval_dict)
            t0 = time.perf_counter_ns()
            receipt = self.engine.initialize_bootstrap(
                self.state,
                approval=approval,
                now_ns=ts,
                event_id=event_id,
            )
            dt_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)
            if self.opa_sidecar is not None:
                self._sync_opa_full()
            return {
                "status": "bootstrapped_and_sealed",
                "bootstrap_sealed": self.state.bootstrap_sealed,
                "granted_capabilities": [
                    CAPABILITY_NAMES[c] for c in receipt.granted_capabilities
                ],
                "engine_time_us": dt_us,
                "receipt": receipt.to_dict(),
                "state": self._snapshot_at(ts),
            }

    def revoke_evidence(
        self,
        evidence_ids: Sequence[int],
        *,
        event_id: str,
        source_ts_ns: Optional[int] = None,
    ) -> dict:
        with self._lock:
            ts = self._trusted_now()
            seq_before = self.state.seq
            t0 = time.perf_counter_ns()
            receipt = self.engine.invalidate_evidence(
                self.state,
                evidence_ids,
                now_ns=ts,
                source_ts_ns=ts if source_ts_ns is None else source_ts_ns,
                event_id=event_id,
            )
            dt_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)
            opa_co_verified = False
            if self.opa_sidecar is not None and not receipt.duplicate_ignored:
                if self.state.seq - seq_before > 1:
                    self._sync_opa_full()
                else:
                    self.opa_sidecar.invalidate_and_evaluate_subgraph(
                        evidence_ids, self.engine.rev_evidence, self.engine.rev_obligation
                    )
                assert self.opa_sidecar.held == self.state.held
                opa_co_verified = True
            return {
                "status": "revoked",
                "opa_sidecar_co_verified": opa_co_verified,
                "engine_time_us": dt_us,
                "receipt": receipt.to_dict(),
                "state": self._snapshot_at(ts),
            }

    def restore_permissions(
        self,
        approval_dict: dict,
        *,
        event_id: str = "",
    ) -> dict:
        with self._lock:
            ts = self._trusted_now()
            approval = self._parse_approval_dict(approval_dict)
            receipt = self.engine.explicit_restore(
                self.state, approval, now_ns=ts, event_id=event_id
            )
            if self.opa_sidecar is not None:
                self._sync_opa_full()
            return {
                "status": "restoration_evaluated",
                "granted_capabilities": [
                    CAPABILITY_NAMES[c] for c in receipt.granted_capabilities
                ],
                "receipt": receipt.to_dict(),
                "state": self._snapshot_at(ts),
            }

    def rebind_scope(
        self,
        new_scope_dict: dict,
        *,
        event_id: str = "",
    ) -> dict:
        with self._lock:
            ts = self._trusted_now()
            new_scope = ArtifactScope.from_dict(new_scope_dict)
            receipt = self.engine.rebind_target_scope(
                self.state, new_scope, now_ns=ts, event_id=event_id
            )
            if self.opa_sidecar is not None:
                self._sync_opa_full()
            return {
                "status": "scope_rebound",
                "receipt": receipt.to_dict(),
                "state": self._snapshot_at(ts),
            }

    def check_authorization(
        self,
        capability: str | int,
        requested_scope_dict: dict,
    ) -> dict:
        with self._lock:
            ts = self._trusted_now()
            if isinstance(capability, str):
                if capability not in CAPABILITY_INDEX:
                    raise InvalidCapabilityError(f"Unknown capability {capability!r}")
                cid = CAPABILITY_INDEX[capability]
            else:
                cid = int(capability)

            req_scope = ArtifactScope.from_dict(requested_scope_dict)
            seq_before = self.state.seq
            t0 = time.perf_counter_ns()
            allowed, reason = self.engine.authorize_action(
                self.state, cid, req_scope, now_ns=ts
            )
            dt_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)
            if self.opa_sidecar is not None and self.state.seq != seq_before:
                self._sync_opa_full()
            return {
                "allowed": allowed,
                "capability": CAPABILITY_NAMES[cid],
                "reason": reason,
                "gate_evaluation_us": dt_us,
                "seq": self.state.seq,
                "ledger_hash": self.state.last_ledger_hash,
                "held_capabilities": [
                    CAPABILITY_NAMES[c] for c in sorted(self.state.held)
                ],
            }


class _HighBacklogThreadingHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True


class CICDGateHTTPServer:
    """Embedded HTTP control-plane server exposing JSON endpoints for CI/CD workflows.

    Security boundary (B08): Caller-supplied `now_ns` fields in HTTP payloads are never
    honored; all time-dependent checks use the service's trusted internal clock exclusively.
    """

    def __init__(self, service: CICDControlPlaneService, host: str = "127.0.0.1", port: int = 0):
        self.service = service
        self._httpd = _HighBacklogThreadingHTTPServer((host, port), self._make_handler())
        self.host, self.port = self._httpd.server_address[:2]
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def _make_handler(self):
        svc = self.service

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return  # Keep test/benchmark stdout clean

            def _send_json(self, status: int, payload: dict) -> None:
                raw = json.dumps(payload, sort_keys=True).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> dict:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0:
                    return {}
                return json.loads(self.rfile.read(length).decode("utf-8"))

            def do_GET(self):
                if self.path == "/health":
                    snap = svc.snapshot_dict()
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "seq": snap["seq"],
                            "bootstrap_sealed": snap["bootstrap_sealed"],
                            "last_ledger_hash": snap["last_ledger_hash"],
                            "opa_sidecar_active": snap["opa_sidecar_active"],
                        },
                    )
                elif self.path == "/v1/state":
                    self._send_json(HTTPStatus.OK, svc.snapshot_dict())
                elif self.path == "/v1/audit-ledger":
                    self._send_json(
                        HTTPStatus.OK, {"ledger": svc.store.fetch_audit_ledger()}
                    )
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

            def do_POST(self):
                try:
                    body = self._read_json()
                    if self.path == "/v1/attestations/ingest":
                        if "grant_initial_if_bootstrap" in body:
                            raise ValueError(
                                "grant_initial_if_bootstrap is forbidden on /v1/attestations/ingest; "
                                "normal ingestion never grants authority. Use single-use /v1/bootstrap/initialize."
                            )
                        out = svc.ingest_dsse_attestation(
                            body["envelope"],
                            event_id=str(body.get("event_id", "")),
                        )
                        self._send_json(HTTPStatus.OK, out)
                    elif self.path == "/v1/bootstrap/initialize":
                        out = svc.initialize_bootstrap(
                            body["approval"],
                            event_id=str(body.get("event_id", "bootstrap_initialize")),
                        )
                        self._send_json(HTTPStatus.OK, out)
                    elif self.path == "/v1/evidence/revoke":
                        out = svc.revoke_evidence(
                            body["evidence_ids"],
                            event_id=str(body.get("event_id", "")),
                            source_ts_ns=body.get("source_ts_ns"),
                        )
                        self._send_json(HTTPStatus.OK, out)
                    elif self.path == "/v1/permissions/restore":
                        out = svc.restore_permissions(
                            body["approval"],
                            event_id=str(body.get("event_id", "")),
                        )
                        self._send_json(HTTPStatus.OK, out)
                    elif self.path == "/v1/scope/rebind":
                        out = svc.rebind_scope(
                            body["new_scope"],
                            event_id=str(body.get("event_id", "")),
                        )
                        self._send_json(HTTPStatus.OK, out)
                    elif self.path == "/v1/authorize":
                        out = svc.check_authorization(
                            body["capability"],
                            body["requested_scope"],
                        )
                        code = HTTPStatus.OK if out["allowed"] else HTTPStatus.FORBIDDEN
                        self._send_json(code, out)
                    else:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                except AttestationRoleAuthorizationError as exc:
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"error": "AttestationRoleAuthorizationError", "detail": str(exc)},
                    )
                except AttestationVerificationError as exc:
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"error": "AttestationVerificationError", "detail": str(exc)},
                    )
                except (
                    StaleApprovalError,
                    ScopeMismatchError,
                    OutOfOrderEventError,
                    CausalConflictError,
                    BootstrapAlreadySealedError,
                    FutureDatedEvidenceError,
                    NonMonotonicTimeError,
                ) as exc:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"error": type(exc).__name__, "detail": str(exc)},
                    )
                except (InvalidCapabilityError, EngineError, KeyError, ValueError, TypeError) as exc:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": type(exc).__name__, "detail": str(exc)},
                    )

        return Handler

    def start(self) -> None:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
