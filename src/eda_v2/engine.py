"""EDA v2 Incremental Evidence-Dependent Authorization Engine (R6.1 Hardened).

Implements the complete audited state-transition machine:
  T0. initialize_bootstrap - Single-use, permanently sealed genesis grant transaction
  T1. ingest_evidence      - Pre-reaped, causally ordered scoped evidence arrival/refresh (never grants held)
  T2. invalidate_evidence  - Pre-reaped explicit revocation/invalidation (revocation-wins tie-breaking)
  T3. reap_expired         - Chronological passive wall-clock TTL expiration across all scoped records
  T4. explicit_restore     - Mandatory, single-use, scope-bound, post-recovery, dwell-gated grant
  T5. rebind_target_scope  - Two-phase bridge-confluent artifact/commit/environment scope transition
  T6. authorize_action     - Synchronous enforcement gate with pre-check TTL reaping
"""
from __future__ import annotations

from dataclasses import dataclass, field
import heapq
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .model import (
    ArtifactScope,
    BootstrapAlreadySealedError,
    CapabilitySpec,
    CausalConflictError,
    EngineError,
    EvidenceRecord,
    GLOBAL_WILDCARD_SCOPE,
    InvalidCapabilityError,
    InvalidObligationError,
    ObligationSpec,
    OutOfOrderEventError,
    RestorationApproval,
    RuleKind,
    ScopeMismatchError,
    StaleApprovalError,
    TransitionReceipt,
    compute_ledger_hash,
)
from .persistence import SQLiteStateStore


GENESIS_HASH = "0" * 64


@dataclass
class EngineState:
    """Mutable runtime authorization state maintained atomically by EDAv2Engine."""

    target_scope: ArtifactScope
    active_flags: bytearray
    active_set: Set[int]
    records: Dict[int, EvidenceRecord]
    latest_source_ts: Dict[int, int]
    supported: List[bool]
    eligible: List[bool]
    held: Set[int]
    held_flags: bytearray
    eligible_since_ns: List[Optional[int]]
    expiry_heap: List[Tuple[int, int]] = field(default_factory=list)
    seq: int = 0
    last_ledger_hash: str = GENESIS_HASH
    bootstrap_sealed: bool = False
    processed_events: Dict[str, Tuple[int, int]] = field(default_factory=dict)
    consumed_approvals: Dict[str, Tuple[str, int, Tuple[int, ...]]] = field(default_factory=dict)


class EDAv2Engine:
    """Stateful, incremental, scope- and TTL-aware evidence-dependent authorization engine."""

    def __init__(
        self,
        obligations: Sequence[ObligationSpec],
        capabilities: Sequence[CapabilitySpec],
        *,
        dwell_ns: int = 0,
        max_evidence_id_hint: int = 0,
        store: Optional[SQLiteStateStore] = None,
        approver_public_keys: Optional[Mapping[str, Ed25519PublicKey]] = None,
    ):
        if not obligations or not capabilities:
            raise ValueError("Policy requires non-empty obligations and capabilities")
        if dwell_ns < 0:
            raise ValueError("dwell_ns must be non-negative")

        self.obligations: Tuple[ObligationSpec, ...] = tuple(obligations)
        self.capabilities: Tuple[CapabilitySpec, ...] = tuple(capabilities)
        self.n_obligations = len(self.obligations)
        self.n_capabilities = len(self.capabilities)
        self.dwell_ns = int(dwell_ns)
        self.store = store
        self.approver_public_keys: Dict[str, Ed25519PublicKey] = (
            dict(approver_public_keys) if approver_public_keys else {}
        )

        # Determine dense array capacity from static policy declarations and hint.
        max_eid = max_evidence_id_hint
        self.has_opaque_rules = False
        for q_idx, ob in enumerate(self.obligations):
            if not ob.complete_dependencies or ob.kind == RuleKind.OPAQUE_FALLBACK:
                self.has_opaque_rules = True
            for e in ob.all_reads():
                if e < 0:
                    raise ValueError(f"Negative evidence ID {e} in obligation {q_idx}")
                if e > max_eid:
                    max_eid = e
        self._flag_capacity = max_eid + 1

        # Build reverse dependency indexes: RevE (evidence -> obligations) and RevQ (obligation -> capabilities).
        self.rev_evidence_pos: Dict[int, Tuple[int, ...]] = {}
        self.rev_evidence_neg: Dict[int, Tuple[int, ...]] = {}
        rev_e_all: Dict[int, Set[int]] = {}
        rev_e_pos_tmp: Dict[int, Set[int]] = {}
        rev_e_neg_tmp: Dict[int, Set[int]] = {}

        for q_idx, ob in enumerate(self.obligations):
            for e in ob.positive_reads():
                rev_e_pos_tmp.setdefault(e, set()).add(q_idx)
                rev_e_all.setdefault(e, set()).add(q_idx)
            for e in ob.negative_reads():
                rev_e_neg_tmp.setdefault(e, set()).add(q_idx)
                rev_e_all.setdefault(e, set()).add(q_idx)

        self.rev_evidence: Dict[int, Tuple[int, ...]] = {
            e: tuple(sorted(qs)) for e, qs in rev_e_all.items()
        }
        self.rev_evidence_pos = {e: tuple(sorted(qs)) for e, qs in rev_e_pos_tmp.items()}
        self.rev_evidence_neg = {e: tuple(sorted(qs)) for e, qs in rev_e_neg_tmp.items()}

        rev_q_tmp: List[Set[int]] = [set() for _ in range(self.n_obligations)]
        self._cap_req_tuples: List[Tuple[int, ...]] = []
        for c_idx, cap in enumerate(self.capabilities):
            for q_idx in cap.requires:
                if (
                    not isinstance(q_idx, int)
                    or isinstance(q_idx, bool)
                    or q_idx < 0
                    or q_idx >= self.n_obligations
                ):
                    raise InvalidObligationError(
                        f"Capability {c_idx} references undeclared obligation {q_idx}"
                    )
                rev_q_tmp[q_idx].add(c_idx)
            self._cap_req_tuples.append(tuple(sorted(cap.requires)))

        self.rev_obligation: Tuple[Tuple[int, ...], ...] = tuple(
            tuple(sorted(cs)) for cs in rev_q_tmp
        )

    def verify_index_completeness(self) -> Tuple[bool, List[str]]:
        """Static integrity audit verifying that RevE and RevQ cover all declared dependencies."""
        issues: List[str] = []
        for q_idx, ob in enumerate(self.obligations):
            if not ob.complete_dependencies:
                continue
            for e in ob.all_reads():
                if q_idx not in self.rev_evidence.get(e, ()):
                    issues.append(f"Missing RevE edge: evidence {e} -> obligation {q_idx}")
        for c_idx, cap in enumerate(self.capabilities):
            for q_idx in cap.requires:
                if c_idx not in self.rev_obligation[q_idx]:
                    issues.append(f"Missing RevQ edge: obligation {q_idx} -> capability {c_idx}")
        return (len(issues) == 0), issues

    def _validate_capability_id(self, c: int) -> None:
        if not isinstance(c, int) or isinstance(c, bool) or c < 0 or c >= self.n_capabilities:
            raise InvalidCapabilityError(
                f"Invalid capability ID {c!r}; valid range is [0, {self.n_capabilities - 1}]"
            )

    def _ensure_flag_capacity(self, st: EngineState, eid: int) -> None:
        if eid >= len(st.active_flags):
            st.active_flags.extend(b"\x00" * (eid + 1 - len(st.active_flags)))

    def new_state(
        self,
        initial_records: Iterable[EvidenceRecord | int] = (),
        *,
        target_scope: ArtifactScope = GLOBAL_WILDCARD_SCOPE,
        initial_held: Optional[Iterable[int]] = None,
        now_ns: int = 0,
        persist_checkpoint: bool = True,
        bootstrap_sealed: Optional[bool] = None,
    ) -> EngineState:
        """Construct a fresh, fully evaluated EngineState.

        Maintains the universal expiry-heap invariant: EVERY unexpired present record with
        `expires_at_ns is not None` is tracked in `expiry_heap`, regardless of current scope.
        """
        records: Dict[int, EvidenceRecord] = {}
        latest_source_ts: Dict[int, int] = {}
        max_eid = self._flag_capacity - 1
        for item in initial_records:
            rec = (
                EvidenceRecord(evidence_id=int(item), issued_at_ns=now_ns, source_ts_ns=now_ns)
                if isinstance(item, int)
                else item
            )
            if rec.evidence_id < 0:
                raise ValueError(f"Negative evidence ID {rec.evidence_id}")
            if rec.evidence_id > max_eid:
                max_eid = rec.evidence_id
            if rec.expires_at_ns is not None and now_ns >= rec.expires_at_ns:
                # Already expired at initialization time -> record causal tombstone only.
                latest_source_ts[rec.evidence_id] = max(
                    latest_source_ts.get(rec.evidence_id, 0),
                    rec.source_ts_ns,
                )
                records.pop(rec.evidence_id, None)
            else:
                records[rec.evidence_id] = rec
                latest_source_ts[rec.evidence_id] = rec.source_ts_ns

        active_flags = bytearray(max_eid + 1)
        active_set: Set[int] = set()
        expiry_heap: List[Tuple[int, int]] = []
        for eid, rec in records.items():
            # Track TTL in expiry_heap for ALL present records, even if currently out of scope!
            if rec.expires_at_ns is not None:
                heapq.heappush(expiry_heap, (rec.expires_at_ns, eid))
            if rec.is_valid_at(now_ns, target_scope):
                active_flags[eid] = 1
                active_set.add(eid)

        supported = [ob.evaluate_array(active_flags, active_set) for ob in self.obligations]
        eligible = [
            all(supported[q] for q in reqs) for reqs in self._cap_req_tuples
        ]
        eligible_since_ns: List[Optional[int]] = [
            now_ns if is_el else None for is_el in eligible
        ]

        held_flags = bytearray(self.n_capabilities)
        if initial_held is None:
            held = {c for c, is_el in enumerate(eligible) if is_el}
            sealed = True if bootstrap_sealed is None else bool(bootstrap_sealed)
        else:
            held = set()
            for c in initial_held:
                self._validate_capability_id(c)
                if not eligible[c]:
                    raise EngineError(f"Initial held capability {c} is not eligible")
                held.add(c)
            sealed = False if bootstrap_sealed is None else bool(bootstrap_sealed)
        for c in held:
            held_flags[c] = 1

        st = EngineState(
            target_scope=target_scope,
            active_flags=active_flags,
            active_set=active_set,
            records=records,
            latest_source_ts=latest_source_ts,
            supported=supported,
            eligible=eligible,
            held=held,
            held_flags=held_flags,
            eligible_since_ns=eligible_since_ns,
            expiry_heap=expiry_heap,
            bootstrap_sealed=sealed,
        )
        if self.store is not None and persist_checkpoint:
            self.store.save_full_checkpoint(
                target_scope=st.target_scope,
                seq=st.seq,
                last_ledger_hash=st.last_ledger_hash,
                records=st.records,
                latest_source_ts=st.latest_source_ts,
                held=st.held,
                eligible_since_ns=st.eligible_since_ns,
                processed_events=st.processed_events,
                consumed_approvals=st.consumed_approvals,
                bootstrap_sealed=st.bootstrap_sealed,
            )
        return st

    def load_from_store(self, now_ns: int) -> EngineState:
        """Rehydrate EngineState across a process restart and immediately purge offline-expired TTLs."""
        if self.store is None or not self.store.has_persisted_state():
            raise EngineError("No persisted state found in SQLiteStateStore")
        raw = self.store.load_state()
        target_scope: ArtifactScope = raw["target_scope"]
        loaded_records: Dict[int, EvidenceRecord] = raw["records"]
        latest_source_ts: Dict[int, int] = raw["latest_source_ts"]
        bootstrap_sealed: bool = bool(raw.get("bootstrap_sealed", False))

        records: Dict[int, EvidenceRecord] = {}
        purged_offline = False
        for eid, rec in loaded_records.items():
            if rec.expires_at_ns is not None and now_ns >= rec.expires_at_ns:
                latest_source_ts[eid] = max(
                    latest_source_ts.get(eid, 0), rec.source_ts_ns
                )
                purged_offline = True
            else:
                records[eid] = rec

        max_eid = max([self._flag_capacity - 1, *records.keys(), *latest_source_ts.keys()])
        active_flags = bytearray(max_eid + 1)
        active_set: Set[int] = set()
        expiry_heap: List[Tuple[int, int]] = []
        for eid, rec in records.items():
            if rec.expires_at_ns is not None:
                heapq.heappush(expiry_heap, (rec.expires_at_ns, eid))
            if rec.is_valid_at(now_ns, target_scope):
                active_flags[eid] = 1
                active_set.add(eid)

        supported = [ob.evaluate_array(active_flags, active_set) for ob in self.obligations]
        eligible = [all(supported[q] for q in reqs) for reqs in self._cap_req_tuples]

        persisted_held: Set[int] = raw["held"]
        persisted_elig_since: List[Optional[int]] = raw["eligible_since_ns"]
        # Enforce A <= Eligible(V) and clear dwell timestamps for anything that expired while offline.
        held: Set[int] = set()
        held_flags = bytearray(self.n_capabilities)
        eligible_since_ns: List[Optional[int]] = [None] * self.n_capabilities
        for c in range(self.n_capabilities):
            if eligible[c]:
                eligible_since_ns[c] = (
                    persisted_elig_since[c] if persisted_elig_since[c] is not None else now_ns
                )
                if c in persisted_held:
                    held.add(c)
                    held_flags[c] = 1
            else:
                eligible_since_ns[c] = None

        if purged_offline or held != persisted_held:
            bootstrap_sealed = True

        st = EngineState(
            target_scope=target_scope,
            active_flags=active_flags,
            active_set=active_set,
            records=records,
            latest_source_ts=latest_source_ts,
            supported=supported,
            eligible=eligible,
            held=held,
            held_flags=held_flags,
            eligible_since_ns=eligible_since_ns,
            expiry_heap=expiry_heap,
            seq=raw["seq"],
            last_ledger_hash=raw["last_ledger_hash"],
            bootstrap_sealed=bootstrap_sealed,
            processed_events=raw["processed_events"],
            consumed_approvals=raw["consumed_approvals"],
        )
        # Persist any offline-expiry withdrawal or tombstone purge atomically.
        if (
            purged_offline
            or held != persisted_held
            or eligible_since_ns != persisted_elig_since
            or bootstrap_sealed != bool(raw.get("bootstrap_sealed", False))
        ):
            self.store.save_full_checkpoint(
                target_scope=st.target_scope,
                seq=st.seq,
                last_ledger_hash=st.last_ledger_hash,
                records=st.records,
                latest_source_ts=st.latest_source_ts,
                held=st.held,
                eligible_since_ns=st.eligible_since_ns,
                processed_events=st.processed_events,
                consumed_approvals=st.consumed_approvals,
                bootstrap_sealed=st.bootstrap_sealed,
            )
        return st

    def _propagate_evidence_delta(
        self,
        st: EngineState,
        changed_eids: Iterable[int],
        now_ns: int,
        force_full_fallback: bool = False,
        fallback_reason: str = "",
    ) -> Tuple[bool, str, int, int, int, List[int], List[int], Set[int]]:
        """Core incremental / fallback propagation kernel.

        Never widens `st.held`. Narrows `st.held` when reached capabilities lose eligibility,
        and maintains continuous wall-clock `eligible_since_ns` timestamps.
        """
        use_fallback = force_full_fallback or self.has_opaque_rules
        reason = fallback_reason or ("opaque_or_unindexed_rule" if self.has_opaque_rules else "")

        active_flags = st.active_flags
        active_set = st.active_set
        supported = st.supported
        eligible = st.eligible
        held = st.held
        held_flags = st.held_flags
        elig_since = st.eligible_since_ns

        withdrawn: List[int] = []
        newly_eligible: List[int] = []
        touched_caps: Set[int] = set()

        if use_fallback:
            cand_q_count = self.n_obligations
            changed_q_count = 0
            for q_idx, ob in enumerate(self.obligations):
                after = ob.evaluate_array(active_flags, active_set)
                if supported[q_idx] != after:
                    supported[q_idx] = after
                    changed_q_count += 1
            reached_c_count = self.n_capabilities
            for c_idx, reqs in enumerate(self._cap_req_tuples):
                before_el = eligible[c_idx]
                after_el = all(supported[q] for q in reqs)
                if before_el != after_el:
                    eligible[c_idx] = after_el
                    touched_caps.add(c_idx)
                    if not after_el:
                        elig_since[c_idx] = None
                        if held_flags[c_idx]:
                            held_flags[c_idx] = 0
                            held.discard(c_idx)
                            withdrawn.append(c_idx)
                    else:
                        elig_since[c_idx] = now_ns
                        newly_eligible.append(c_idx)
                elif not after_el and held_flags[c_idx]:
                    held_flags[c_idx] = 0
                    held.discard(c_idx)
                    withdrawn.append(c_idx)
                    touched_caps.add(c_idx)
            return (
                True,
                reason,
                cand_q_count,
                changed_q_count,
                reached_c_count,
                withdrawn,
                newly_eligible,
                touched_caps,
            )

        cand_q: Set[int] = set()
        rev_e = self.rev_evidence
        for eid in changed_eids:
            qs = rev_e.get(eid)
            if qs:
                cand_q.update(qs)

        if not cand_q:
            return False, "", 0, 0, 0, withdrawn, newly_eligible, touched_caps

        changed_q: List[int] = []
        obligations = self.obligations
        for q_idx in cand_q:
            after = obligations[q_idx].evaluate_array(active_flags, active_set)
            if supported[q_idx] != after:
                supported[q_idx] = after
                changed_q.append(q_idx)

        if not changed_q:
            return False, "", len(cand_q), 0, 0, withdrawn, newly_eligible, touched_caps

        cand_c: Set[int] = set()
        rev_q = self.rev_obligation
        for q_idx in changed_q:
            cand_c.update(rev_q[q_idx])

        cap_reqs = self._cap_req_tuples
        for c_idx in cand_c:
            before_el = eligible[c_idx]
            after_el = all(supported[q] for q in cap_reqs[c_idx])
            if before_el != after_el:
                eligible[c_idx] = after_el
                touched_caps.add(c_idx)
                if not after_el:
                    elig_since[c_idx] = None
                    if held_flags[c_idx]:
                        held_flags[c_idx] = 0
                        held.discard(c_idx)
                        withdrawn.append(c_idx)
                else:
                    elig_since[c_idx] = now_ns
                    newly_eligible.append(c_idx)

        if len(withdrawn) > 1:
            withdrawn.sort()
        if len(newly_eligible) > 1:
            newly_eligible.sort()

        return (
            False,
            "",
            len(cand_q),
            len(changed_q),
            len(cand_c),
            withdrawn,
            newly_eligible,
            touched_caps,
        )

    def _finalize_receipt(
        self,
        st: EngineState,
        *,
        event_id: str,
        transition_type: str,
        now_ns: int,
        used_fallback: bool,
        fallback_reason: str,
        cand_q: int,
        changed_q: int,
        reached_c: int,
        withdrawn: Sequence[int],
        newly_eligible: Sequence[int],
        granted: Sequence[int],
        expired_eids: Sequence[int],
        upserted_records: Iterable[EvidenceRecord] = (),
        removed_evidence_ts: Optional[Dict[int, int]] = None,
        touched_caps: Iterable[int] = (),
        consumed_approval: Optional[Tuple[str, str, int, Tuple[int, ...]]] = None,
    ) -> TransitionReceipt:
        st.seq += 1
        payload = {
            "seq": st.seq,
            "event_id": event_id,
            "transition_type": transition_type,
            "timestamp_ns": now_ns,
            "used_full_fallback": used_fallback,
            "fallback_reason": fallback_reason,
            "candidate_obligations": cand_q,
            "changed_obligations": changed_q,
            "reached_capabilities": reached_c,
            "withdrawn": list(withdrawn),
            "newly_eligible": list(newly_eligible),
            "granted": list(granted),
            "expired": list(expired_eids),
        }
        new_hash = compute_ledger_hash(st.last_ledger_hash, payload)
        st.last_ledger_hash = new_hash
        if event_id:
            st.processed_events[event_id] = (st.seq, now_ns)

        receipt = TransitionReceipt(
            seq=st.seq,
            event_id=event_id,
            transition_type=transition_type,
            timestamp_ns=now_ns,
            duplicate_ignored=False,
            used_full_fallback=used_fallback,
            fallback_reason=fallback_reason,
            candidate_obligations=cand_q,
            changed_obligations=changed_q,
            reached_capabilities=reached_c,
            withdrawn_capabilities=tuple(withdrawn),
            newly_eligible_capabilities=tuple(newly_eligible),
            granted_capabilities=tuple(granted),
            expired_evidence=tuple(expired_eids),
            ledger_hash=new_hash,
        )
        if self.store is not None:
            self.store.commit_transition_delta(
                target_scope=st.target_scope,
                seq=st.seq,
                last_ledger_hash=st.last_ledger_hash,
                upserted_records=upserted_records,
                removed_evidence_ts=removed_evidence_ts or {},
                changed_capabilities=touched_caps,
                held=st.held,
                eligible_since_ns=st.eligible_since_ns,
                receipt=receipt,
                consumed_approval=consumed_approval,
                bootstrap_sealed=st.bootstrap_sealed,
            )
        return receipt

    def _duplicate_receipt(
        self, st: EngineState, event_id: str, transition_type: str, now_ns: int
    ) -> TransitionReceipt:
        return TransitionReceipt(
            seq=st.seq,
            event_id=event_id,
            transition_type=transition_type,
            timestamp_ns=now_ns,
            duplicate_ignored=True,
            used_full_fallback=False,
            fallback_reason="",
            candidate_obligations=0,
            changed_obligations=0,
            reached_capabilities=0,
            withdrawn_capabilities=(),
            newly_eligible_capabilities=(),
            granted_capabilities=(),
            expired_evidence=(),
            ledger_hash=st.last_ledger_hash,
        )

    def _verify_approval_token(
        self, st: EngineState, approval: RestorationApproval, now_ns: int
    ) -> List[int]:
        if not isinstance(approval, RestorationApproval):
            raise TypeError("Approval must be a structured RestorationApproval token")
        if not approval.approval_id:
            raise StaleApprovalError("approval_id must be non-empty")
        if approval.approval_id in st.consumed_approvals:
            raise StaleApprovalError(f"Replay detected for approval_id={approval.approval_id!r}")
        if approval.target_scope != st.target_scope:
            raise ScopeMismatchError(
                f"Approval scope {approval.target_scope} does not match engine scope {st.target_scope}"
            )
        if now_ns < approval.issued_at_ns or now_ns > approval.expires_at_ns:
            raise StaleApprovalError(
                f"Approval {approval.approval_id!r} outside validity window "
                f"[{approval.issued_at_ns}, {approval.expires_at_ns}] at now_ns={now_ns}"
            )
        if self.approver_public_keys:
            pub = self.approver_public_keys.get(approval.approver_id)
            if pub is None:
                raise StaleApprovalError(f"Unknown approver_id={approval.approver_id!r}")
            try:
                sig_bytes = bytes.fromhex(approval.signature_hex)
                pub.verify(sig_bytes, approval.canonical_payload())
            except (ValueError, InvalidSignature) as exc:
                raise StaleApprovalError("Invalid Ed25519 signature on RestorationApproval") from exc

        sorted_caps = sorted(approval.capabilities)
        for c in sorted_caps:
            self._validate_capability_id(c)
        return sorted_caps

    # -------------------------------------------------------------------------
    # T0: Single-Use, Audited Genesis Bootstrap Initialization (Fixes B01)
    # -------------------------------------------------------------------------
    def initialize_bootstrap(
        self,
        st: EngineState,
        *,
        approval: Optional[RestorationApproval] = None,
        capabilities: Optional[Iterable[int]] = None,
        now_ns: int,
        event_id: str = "bootstrap_initialize",
    ) -> TransitionReceipt:
        """One-time genesis initialization transaction that audits initial grants and seals forever.

        Cannot be invoked once `st.bootstrap_sealed` is True (after first bootstrap or after any
        revocation, passive TTL expiration, blocker withdrawal, scope rebind, or explicit restore).
        """
        if st.bootstrap_sealed:
            raise BootstrapAlreadySealedError(
                "Genesis bootstrap initialization is permanently sealed on this EngineState"
            )
        # Reap any evidence that already expired prior to bootstrap completion.
        self.reap_expired(st, now_ns)
        if st.bootstrap_sealed:
            raise BootstrapAlreadySealedError(
                "Genesis bootstrap sealed due to pre-bootstrap evidence TTL expiration"
            )

        consumed_approval: Optional[Tuple[str, str, int, Tuple[int, ...]]] = None
        if self.approver_public_keys or approval is not None:
            if approval is None:
                raise StaleApprovalError(
                    "Signed RestorationApproval is required for bootstrap when approver keys are configured"
                )
            target_caps = self._verify_approval_token(st, approval, now_ns)
            if capabilities is not None and sorted(set(capabilities)) != target_caps:
                raise ScopeMismatchError(
                    "Requested bootstrap capabilities do not match signed approval capabilities"
                )
        else:
            if capabilities is None:
                target_caps = [c for c, ok in enumerate(st.eligible) if ok]
            else:
                target_caps = sorted(set(capabilities))
                for c in target_caps:
                    self._validate_capability_id(c)

        for c in target_caps:
            if not st.eligible[c]:
                raise EngineError(f"Cannot bootstrap currently ineligible capability {c}")

        granted: List[int] = []
        for c in target_caps:
            if st.eligible[c] and not st.held_flags[c]:
                st.held.add(c)
                st.held_flags[c] = 1
                granted.append(c)

        st.bootstrap_sealed = True
        if approval is not None:
            st.consumed_approvals[approval.approval_id] = (
                approval.approver_id,
                now_ns,
                tuple(granted),
            )
            consumed_approval = (
                approval.approval_id,
                approval.approver_id,
                now_ns,
                tuple(granted),
            )

        return self._finalize_receipt(
            st,
            event_id=event_id,
            transition_type="bootstrap_initialize",
            now_ns=now_ns,
            used_fallback=False,
            fallback_reason="",
            cand_q=0,
            changed_q=0,
            reached_c=len(target_caps),
            withdrawn=(),
            newly_eligible=(),
            granted=granted,
            expired_eids=(),
            touched_caps=granted,
            consumed_approval=consumed_approval,
        )

    # -------------------------------------------------------------------------
    # T1: Scoped Evidence Ingestion / Refresh (Fixes B01, B02, B03, B05)
    # -------------------------------------------------------------------------
    def ingest_evidence(
        self,
        st: EngineState,
        records: Iterable[EvidenceRecord | int],
        *,
        now_ns: int = 0,
        event_id: str = "",
    ) -> TransitionReceipt:
        if event_id and event_id in st.processed_events:
            return self._duplicate_receipt(st, event_id, "ingest_evidence", now_ns)

        # B03 Fix: Synchronously reap all records whose TTL expired at or before `now_ns`
        # BEFORE comparing active flags, ensuring unobserved expiry-refresh gaps withdraw
        # held authority and reset continuous dwell clocks.
        self.reap_expired(st, now_ns)

        normalized: List[EvidenceRecord] = []
        staged_ts: Dict[int, int] = {}
        staged_rec: Dict[int, Optional[EvidenceRecord]] = {}

        for item in records:
            rec = (
                EvidenceRecord(evidence_id=int(item), issued_at_ns=now_ns, source_ts_ns=now_ns)
                if isinstance(item, int)
                else item
            )
            eid = rec.evidence_id
            if eid < 0:
                raise ValueError(f"Negative evidence ID {eid}")

            if eid in staged_ts:
                prev_ts: Optional[int] = staged_ts[eid]
                existing_rec = staged_rec[eid]
            else:
                prev_ts = st.latest_source_ts.get(eid)
                existing_rec = st.records.get(eid)

            if prev_ts is not None:
                if rec.source_ts_ns < prev_ts:
                    raise OutOfOrderEventError(
                        f"Out-of-order ingestion for evidence {eid}: "
                        f"source_ts_ns={rec.source_ts_ns} < latest={prev_ts}"
                    )
                if rec.source_ts_ns == prev_ts:
                    # B05 Fix: Tombstones dominate positive assertions at equal timestamp,
                    # and conflicting payloads at equal timestamp are rejected fail-closed.
                    if existing_rec is None:
                        raise CausalConflictError(
                            f"Equal-timestamp ingestion cannot override revocation/expiry tombstone "
                            f"for evidence {eid} at source_ts_ns={rec.source_ts_ns}"
                        )
                    if existing_rec != rec:
                        raise CausalConflictError(
                            f"Conflicting equal-timestamp ingestion for evidence {eid} "
                            f"at source_ts_ns={rec.source_ts_ns}"
                        )

            staged_ts[eid] = rec.source_ts_ns
            if rec.expires_at_ns is not None and now_ns >= rec.expires_at_ns:
                staged_rec[eid] = None
            else:
                staged_rec[eid] = rec
            normalized.append(rec)

        changed_eids: List[int] = []
        upserted_records: List[EvidenceRecord] = []
        removed_ts: Dict[int, int] = {}

        for rec in normalized:
            eid = rec.evidence_id
            self._ensure_flag_capacity(st, eid)
            was_active = bool(st.active_flags[eid])

            if rec.expires_at_ns is not None and now_ns >= rec.expires_at_ns:
                # Arrived already expired at `now_ns` -> record causal tombstone and deactivate.
                st.records.pop(eid, None)
                tomb_ts = max(st.latest_source_ts.get(eid, 0), rec.source_ts_ns)
                st.latest_source_ts[eid] = tomb_ts
                removed_ts[eid] = tomb_ts
                now_active = False
            else:
                st.records[eid] = rec
                st.latest_source_ts[eid] = rec.source_ts_ns
                upserted_records.append(rec)
                removed_ts.pop(eid, None)
                # B02 Fix: Always push TTL to expiry_heap regardless of current scope coverage!
                if rec.expires_at_ns is not None:
                    heapq.heappush(st.expiry_heap, (rec.expires_at_ns, eid))
                now_active = rec.is_valid_at(now_ns, st.target_scope)

            if now_active:
                st.active_flags[eid] = 1
                st.active_set.add(eid)
            else:
                st.active_flags[eid] = 0
                st.active_set.discard(eid)

            if was_active != now_active:
                changed_eids.append(eid)

        (
            used_fb,
            fb_reason,
            cand_q,
            changed_q,
            reached_c,
            withdrawn,
            newly_el,
            touched_caps,
        ) = self._propagate_evidence_delta(st, changed_eids, now_ns)

        if withdrawn:
            st.bootstrap_sealed = True

        return self._finalize_receipt(
            st,
            event_id=event_id,
            transition_type="ingest_evidence",
            now_ns=now_ns,
            used_fallback=used_fb,
            fallback_reason=fb_reason,
            cand_q=cand_q,
            changed_q=changed_q,
            reached_c=reached_c,
            withdrawn=withdrawn,
            newly_eligible=newly_el,
            granted=(),
            expired_eids=(),
            upserted_records=upserted_records,
            removed_evidence_ts=removed_ts,
            touched_caps=touched_caps,
        )

    # -------------------------------------------------------------------------
    # T2: Explicit Evidence Invalidation / Revocation
    # -------------------------------------------------------------------------
    def invalidate_evidence(
        self,
        st: EngineState,
        evidence_ids: Iterable[int],
        *,
        now_ns: int = 0,
        source_ts_ns: Optional[int] = None,
        event_id: str = "",
        force_full_fallback: bool = False,
    ) -> TransitionReceipt:
        if event_id and event_id in st.processed_events:
            return self._duplicate_receipt(st, event_id, "invalidate_evidence", now_ns)

        self.reap_expired(st, now_ns)

        eff_source_ts = now_ns if source_ts_ns is None else source_ts_ns
        eids = list(evidence_ids)
        for eid in eids:
            if eid < 0:
                raise ValueError(f"Negative evidence ID {eid}")
            prev_ts = st.latest_source_ts.get(eid)
            if prev_ts is not None and eff_source_ts < prev_ts:
                raise OutOfOrderEventError(
                    f"Out-of-order invalidation for evidence {eid}: "
                    f"source_ts_ns={eff_source_ts} < latest={prev_ts}"
                )

        st.bootstrap_sealed = True
        changed_eids: List[int] = []
        removed_ts: Dict[int, int] = {}
        for eid in eids:
            self._ensure_flag_capacity(st, eid)
            st.records.pop(eid, None)
            st.latest_source_ts[eid] = eff_source_ts
            removed_ts[eid] = eff_source_ts
            if st.active_flags[eid]:
                st.active_flags[eid] = 0
                st.active_set.discard(eid)
                changed_eids.append(eid)

        (
            used_fb,
            fb_reason,
            cand_q,
            changed_q,
            reached_c,
            withdrawn,
            newly_el,
            touched_caps,
        ) = self._propagate_evidence_delta(
            st,
            changed_eids,
            now_ns,
            force_full_fallback=force_full_fallback,
            fallback_reason="caller_forced_fallback" if force_full_fallback else "",
        )

        return self._finalize_receipt(
            st,
            event_id=event_id,
            transition_type="invalidate_evidence",
            now_ns=now_ns,
            used_fallback=used_fb,
            fallback_reason=fb_reason,
            cand_q=cand_q,
            changed_q=changed_q,
            reached_c=reached_c,
            withdrawn=withdrawn,
            newly_eligible=newly_el,
            granted=(),
            expired_eids=(),
            removed_evidence_ts=removed_ts,
            touched_caps=touched_caps,
        )

    # -------------------------------------------------------------------------
    # T3: Chronological Passive TTL Expiration Reaping (O(1) peek fast path)
    # -------------------------------------------------------------------------
    def reap_expired(
        self, st: EngineState, now_ns: int, *, event_id: str = ""
    ) -> Optional[TransitionReceipt]:
        heap = st.expiry_heap
        if not heap or heap[0][0] > now_ns:
            return None

        pre_eligible = list(st.eligible)
        all_expired_active_eids: List[int] = []
        all_removed_ts: Dict[int, int] = {}
        all_withdrawn: Set[int] = set()
        all_touched_caps: Set[int] = set()
        any_fallback = False
        fb_reason_out = ""
        total_cand_q = 0
        total_changed_q = 0
        total_reached_c = 0

        # Process distinct expiration timestamps in strict ascending chronological order
        # so multi-record expirations (e.g., positive witness expiring before a negative blocker)
        # faithfully detect transient ineligibility windows and reset dwell clocks.
        while heap and heap[0][0] <= now_ns:
            batch_exp_ns = heap[0][0]
            batch_active_eids: List[int] = []
            while heap and heap[0][0] == batch_exp_ns:
                exp_ns, eid = heapq.heappop(heap)
                rec = st.records.get(eid)
                if rec is None or rec.expires_at_ns != exp_ns:
                    continue
                st.records.pop(eid, None)
                st.latest_source_ts[eid] = max(st.latest_source_ts.get(eid, 0), rec.source_ts_ns)
                all_removed_ts[eid] = st.latest_source_ts[eid]
                if st.active_flags[eid]:
                    st.active_flags[eid] = 0
                    st.active_set.discard(eid)
                    batch_active_eids.append(eid)

            if batch_active_eids:
                st.bootstrap_sealed = True
                all_expired_active_eids.extend(batch_active_eids)
                (
                    u_fb,
                    r_fb,
                    cq,
                    chq,
                    rc,
                    w_batch,
                    _,
                    t_caps,
                ) = self._propagate_evidence_delta(st, batch_active_eids, batch_exp_ns)
                if u_fb:
                    any_fallback = True
                    fb_reason_out = fb_reason_out or r_fb
                total_cand_q += cq
                total_changed_q += chq
                total_reached_c += rc
                all_withdrawn.update(w_batch)
                all_touched_caps.update(t_caps)

        if not all_expired_active_eids:
            if all_removed_ts and self.store is not None:
                self.store.persist_tombstones_only(all_removed_ts)
            return None

        newly_el_final = sorted(
            c for c in all_touched_caps if (not pre_eligible[c]) and st.eligible[c]
        )
        eff_event_id = event_id or f"ttl_reap_{st.seq + 1}_{now_ns}"
        return self._finalize_receipt(
            st,
            event_id=eff_event_id,
            transition_type="ttl_expiry",
            now_ns=now_ns,
            used_fallback=any_fallback,
            fallback_reason=fb_reason_out,
            cand_q=total_cand_q,
            changed_q=total_changed_q,
            reached_c=total_reached_c,
            withdrawn=sorted(all_withdrawn),
            newly_eligible=newly_el_final,
            granted=(),
            expired_eids=sorted(all_expired_active_eids),
            removed_evidence_ts=all_removed_ts,
            touched_caps=all_touched_caps,
        )

    # -------------------------------------------------------------------------
    # T4: Mandatory, Scope-Bound, Dwell-Gated Explicit Restoration
    # -------------------------------------------------------------------------
    def explicit_restore(
        self,
        st: EngineState,
        approval: RestorationApproval,
        *,
        now_ns: int,
        event_id: str = "",
    ) -> TransitionReceipt:
        if not isinstance(approval, RestorationApproval):
            raise TypeError("explicit_restore requires a structured RestorationApproval token")

        if event_id and event_id in st.processed_events:
            return self._duplicate_receipt(st, event_id, "explicit_restore", now_ns)

        # Synchronously reap any passively expired evidence before considering restoration.
        self.reap_expired(st, now_ns)
        sorted_caps = self._verify_approval_token(st, approval, now_ns)

        # Verify post-recovery freshness: an approval issued before a capability's latest
        # eligibility recovery (e.g., signed prior to an outage or mid-dwell flicker) is rejected.
        for c in sorted_caps:
            if st.eligible[c] and c not in st.held:
                elig_since = st.eligible_since_ns[c]
                if elig_since is not None and approval.issued_at_ns < elig_since:
                    raise StaleApprovalError(
                        f"Approval {approval.approval_id!r} (issued_at={approval.issued_at_ns}) "
                        f"predates latest eligibility recovery ({elig_since}) for capability {c}"
                    )

        st.bootstrap_sealed = True
        granted: List[int] = []
        for c in sorted_caps:
            if not st.eligible[c] or st.held_flags[c]:
                continue
            elig_since = st.eligible_since_ns[c]
            if elig_since is None:
                continue
            if now_ns - elig_since >= self.dwell_ns:
                st.held.add(c)
                st.held_flags[c] = 1
                granted.append(c)

        consumed_tuple = (approval.approver_id, now_ns, tuple(granted))
        st.consumed_approvals[approval.approval_id] = consumed_tuple

        eff_event_id = event_id or f"restore_{approval.approval_id}"
        return self._finalize_receipt(
            st,
            event_id=eff_event_id,
            transition_type="explicit_restore",
            now_ns=now_ns,
            used_fallback=False,
            fallback_reason="",
            cand_q=0,
            changed_q=0,
            reached_c=len(sorted_caps),
            withdrawn=(),
            newly_eligible=(),
            granted=granted,
            expired_eids=(),
            touched_caps=granted,
            consumed_approval=(
                approval.approval_id,
                approval.approver_id,
                now_ns,
                tuple(granted),
            ),
        )

    # -------------------------------------------------------------------------
    # T5: Two-Phase Bridge-Confluent Target Scope Rebinding (Fixes B02 + Cross-Digest Transfer)
    # -------------------------------------------------------------------------
    def rebind_target_scope(
        self,
        st: EngineState,
        new_scope: ArtifactScope,
        *,
        now_ns: int,
        event_id: str = "",
    ) -> TransitionReceipt:
        if event_id and event_id in st.processed_events:
            return self._duplicate_receipt(st, event_id, "rebind_target_scope", now_ns)

        # Synchronously purge all TTL-expired records across all scopes first.
        self.reap_expired(st, now_ns)
        st.bootstrap_sealed = True

        pre_eligible = list(st.eligible)
        st.target_scope = new_scope

        deactivated_eids: List[int] = []
        activated_eids: List[int] = []
        for eid, rec in list(st.records.items()):
            self._ensure_flag_capacity(st, eid)
            was_active = bool(st.active_flags[eid])
            now_active = rec.is_valid_at(now_ns, new_scope)
            if was_active and not now_active:
                st.active_flags[eid] = 0
                st.active_set.discard(eid)
                deactivated_eids.append(eid)
            elif (not was_active) and now_active:
                # Defensive heap invariant check for newly activated scoped records
                if rec.expires_at_ns is not None:
                    heapq.heappush(st.expiry_heap, (rec.expires_at_ns, eid))
                activated_eids.append(eid)

        # Phase 1: Evaluate over bridge intersection V_old ∩ V_new so capabilities bound only
        # to the old scope/digest lose held authority even if new-scope records were pre-staged.
        (
            u_fb1,
            r_fb1,
            cq1,
            chq1,
            rc1,
            w1,
            _,
            t_caps1,
        ) = self._propagate_evidence_delta(st, deactivated_eids, now_ns)

        # Phase 2: Activate records covering `new_scope` (restores eligibility + starts dwell; never widens held).
        for eid in activated_eids:
            st.active_flags[eid] = 1
            st.active_set.add(eid)
        (
            u_fb2,
            r_fb2,
            cq2,
            chq2,
            rc2,
            w2,
            _,
            t_caps2,
        ) = self._propagate_evidence_delta(st, activated_eids, now_ns)

        combined_withdrawn = sorted(set(w1) | set(w2))
        combined_touched = t_caps1 | t_caps2
        newly_el_final = sorted(
            c for c in combined_touched if (not pre_eligible[c]) and st.eligible[c]
        )

        return self._finalize_receipt(
            st,
            event_id=event_id or f"rebind_{st.seq + 1}",
            transition_type="rebind_target_scope",
            now_ns=now_ns,
            used_fallback=(u_fb1 or u_fb2),
            fallback_reason=r_fb1 or r_fb2,
            cand_q=cq1 + cq2,
            changed_q=chq1 + chq2,
            reached_c=rc1 + rc2,
            withdrawn=combined_withdrawn,
            newly_eligible=newly_el_final,
            granted=(),
            expired_eids=(),
            touched_caps=combined_touched,
        )

    # -------------------------------------------------------------------------
    # T6: Complete-Mediation Enforcement Gate
    # -------------------------------------------------------------------------
    def authorize_action(
        self,
        st: EngineState,
        capability_id: int,
        requested_scope: ArtifactScope,
        *,
        now_ns: int,
    ) -> Tuple[bool, str]:
        self._validate_capability_id(capability_id)
        self.reap_expired(st, now_ns)
        if requested_scope != st.target_scope:
            return False, "scope_mismatch"
        if not st.held_flags[capability_id]:
            if st.eligible[capability_id]:
                return False, "eligible_but_unrestored"
            return False, "ineligible"
        return True, "authorized"
