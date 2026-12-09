"""Stateful HTTP/Webhook CI/CD Deployment Gate and Control-Plane Service (WP01).

Integrates:
  - Thread-safe concurrent request serialization (`threading.RLock`)
  - ACID crash-safe SQLite WAL persistence (`SQLiteStateStore`)
  - Cryptographic Ed25519 DSSEv1 / in-toto v1 attestation ingestion (`DSSEAttestationVerifier`)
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

from .attestation import AttestationVerificationError, DSSEAttestationVerifier
from .baselines import OPARegoServerBaseline, serialize_policy
from .engine import EDAv2Engine, EngineState
from .model import (
    ArtifactScope,
    CapabilitySpec,
    EngineError,
    InvalidCapabilityError,
    ObligationSpec,
    OutOfOrderEventError,
    RestorationApproval,
    ScopeMismatchError,
    StaleApprovalError,
    WitnessClause,
)
from .persistence import SQLiteStateStore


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

CAPABILITY_NAMES: Tuple[str, ...] = (
    "observe_telemetry",
    "promote_staging",
    "deploy_production",
    "emergency_rollback",
)

CAPABILITY_INDEX: Dict[str, int] = {name: i for i, name in enumerate(CAPABILITY_NAMES)}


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
        trusted_attestation_keys: Mapping[str, Ed25519PublicKey],
        approver_public_keys: Mapping[str, Ed25519PublicKey],
        dwell_ns: int = 5_000_000_000,
        opa_binary: Optional[str | Path] = None,
        initial_held_names: Sequence[str] = ("observe_telemetry",),
        clock_fn=time.time_ns,
    ):
        self._lock = threading.RLock()
        self._clock_fn = clock_fn
        self.store = SQLiteStateStore(db_path)
        self.verifier = DSSEAttestationVerifier.from_mapping(trusted_attestation_keys)

        obs, caps = build_reference_cicd_policy()
        self.engine = EDAv2Engine(
            obs,
            caps,
            dwell_ns=dwell_ns,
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

    def _now(self, override_ns: Optional[int]) -> int:
        return int(self._clock_fn() if override_ns is None else override_ns)

    def snapshot_dict(self, now_ns: Optional[int] = None) -> dict:
        with self._lock:
            ts = self._now(now_ns)
            self.engine.reap_expired(self.state, ts)
            return {
                "seq": self.state.seq,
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

    def ingest_dsse_attestation(
        self,
        envelope: dict,
        *,
        event_id: str,
        now_ns: Optional[int] = None,
        grant_initial_if_bootstrap: bool = False,
    ) -> dict:
        with self._lock:
            ts = self._now(now_ns)
            rec = self.verifier.verify_and_extract(envelope)
            t0 = time.perf_counter_ns()
            receipt = self.engine.ingest_evidence(
                self.state, [rec], now_ns=ts, event_id=event_id
            )
            # Bootstrap helper only when explicitly requested during initial green pipeline setup
            if grant_initial_if_bootstrap and not receipt.duplicate_ignored:
                for c, is_el in enumerate(self.state.eligible):
                    if is_el and c not in self.state.held:
                        self.state.held.add(c)
                        self.state.held_flags[c] = 1
                self.store.save_full_checkpoint(
                    target_scope=self.state.target_scope,
                    seq=self.state.seq,
                    last_ledger_hash=self.state.last_ledger_hash,
                    records=self.state.records,
                    latest_source_ts=self.state.latest_source_ts,
                    held=self.state.held,
                    eligible_since_ns=self.state.eligible_since_ns,
                    processed_events=self.state.processed_events,
                    consumed_approvals=self.state.consumed_approvals,
                )
            if self.opa_sidecar is not None:
                self._sync_opa_full()
            dt_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)
            return {
                "status": "ingested",
                "evidence_id": rec.evidence_id,
                "evidence_kind": rec.kind,
                "engine_time_us": dt_us,
                "receipt": receipt.to_dict(),
                "state": self.snapshot_dict(ts),
            }

    def revoke_evidence(
        self,
        evidence_ids: Sequence[int],
        *,
        event_id: str,
        source_ts_ns: Optional[int] = None,
        now_ns: Optional[int] = None,
    ) -> dict:
        with self._lock:
            ts = self._now(now_ns)
            t0 = time.perf_counter_ns()
            receipt = self.engine.invalidate_evidence(
                self.state,
                evidence_ids,
                now_ns=ts,
                source_ts_ns=ts if source_ts_ns is None else source_ts_ns,
                event_id=event_id,
            )
            opa_co_verified = False
            if self.opa_sidecar is not None and not receipt.duplicate_ignored:
                self.opa_sidecar.invalidate_and_evaluate_subgraph(
                    evidence_ids, self.engine.rev_evidence, self.engine.rev_obligation
                )
                assert self.opa_sidecar.held == self.state.held
                opa_co_verified = True
            dt_us = round((time.perf_counter_ns() - t0) / 1000.0, 2)
            return {
                "status": "revoked",
                "opa_sidecar_co_verified": opa_co_verified,
                "engine_time_us": dt_us,
                "receipt": receipt.to_dict(),
                "state": self.snapshot_dict(ts),
            }

    def restore_permissions(
        self,
        approval_dict: dict,
        *,
        event_id: str = "",
        now_ns: Optional[int] = None,
    ) -> dict:
        with self._lock:
            ts = self._now(now_ns)
            cap_ids = []
            for item in approval_dict["capabilities"]:
                if isinstance(item, str):
                    if item not in CAPABILITY_INDEX:
                        raise InvalidCapabilityError(f"Unknown capability name {item!r}")
                    cap_ids.append(CAPABILITY_INDEX[item])
                else:
                    cap_ids.append(int(item))

            approval = RestorationApproval(
                approval_id=str(approval_dict["approval_id"]),
                approver_id=str(approval_dict["approver_id"]),
                capabilities=frozenset(cap_ids),
                target_scope=ArtifactScope.from_dict(approval_dict["target_scope"]),
                issued_at_ns=int(approval_dict["issued_at_ns"]),
                expires_at_ns=int(approval_dict["expires_at_ns"]),
                justification=str(approval_dict.get("justification", "")),
                signature_hex=str(approval_dict.get("signature_hex", "")),
            )
            receipt = self.engine.explicit_restore(
                self.state, approval, now_ns=ts, event_id=event_id
            )
            if self.opa_sidecar is not None:
                self.opa_sidecar.held = set(self.state.held)
            return {
                "status": "restoration_evaluated",
                "granted_capabilities": [
                    CAPABILITY_NAMES[c] for c in receipt.granted_capabilities
                ],
                "receipt": receipt.to_dict(),
                "state": self.snapshot_dict(ts),
            }

    def rebind_scope(
        self,
        new_scope_dict: dict,
        *,
        event_id: str = "",
        now_ns: Optional[int] = None,
    ) -> dict:
        with self._lock:
            ts = self._now(now_ns)
            new_scope = ArtifactScope.from_dict(new_scope_dict)
            receipt = self.engine.rebind_target_scope(
                self.state, new_scope, now_ns=ts, event_id=event_id
            )
            if self.opa_sidecar is not None:
                self._sync_opa_full()
            return {
                "status": "scope_rebound",
                "receipt": receipt.to_dict(),
                "state": self.snapshot_dict(ts),
            }

    def check_authorization(
        self,
        capability: str | int,
        requested_scope_dict: dict,
        *,
        now_ns: Optional[int] = None,
    ) -> dict:
        with self._lock:
            ts = self._now(now_ns)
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
    """Embedded HTTP control-plane server exposing JSON endpoints for CI/CD workflows."""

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
                    now_ns = body.get("now_ns")
                    if self.path == "/v1/attestations/ingest":
                        out = svc.ingest_dsse_attestation(
                            body["envelope"],
                            event_id=str(body.get("event_id", "")),
                            now_ns=now_ns,
                            grant_initial_if_bootstrap=bool(
                                body.get("grant_initial_if_bootstrap", False)
                            ),
                        )
                        self._send_json(HTTPStatus.OK, out)
                    elif self.path == "/v1/evidence/revoke":
                        out = svc.revoke_evidence(
                            body["evidence_ids"],
                            event_id=str(body.get("event_id", "")),
                            source_ts_ns=body.get("source_ts_ns"),
                            now_ns=now_ns,
                        )
                        self._send_json(HTTPStatus.OK, out)
                    elif self.path == "/v1/permissions/restore":
                        out = svc.restore_permissions(
                            body["approval"],
                            event_id=str(body.get("event_id", "")),
                            now_ns=now_ns,
                        )
                        self._send_json(HTTPStatus.OK, out)
                    elif self.path == "/v1/scope/rebind":
                        out = svc.rebind_scope(
                            body["new_scope"],
                            event_id=str(body.get("event_id", "")),
                            now_ns=now_ns,
                        )
                        self._send_json(HTTPStatus.OK, out)
                    elif self.path == "/v1/authorize":
                        out = svc.check_authorization(
                            body["capability"],
                            body["requested_scope"],
                            now_ns=now_ns,
                        )
                        code = HTTPStatus.OK if out["allowed"] else HTTPStatus.FORBIDDEN
                        self._send_json(code, out)
                    else:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                except AttestationVerificationError as exc:
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"error": "attestation_verification_failed", "detail": str(exc)},
                    )
                except (StaleApprovalError, ScopeMismatchError, OutOfOrderEventError) as exc:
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
