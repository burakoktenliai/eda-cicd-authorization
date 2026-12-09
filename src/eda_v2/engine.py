"""EDA v2 Incremental Evidence-Dependent Authorization Engine.

Implements the complete 6-transition formal state machine:
  T1. ingest_evidence      - Scoped evidence arrival/refresh (never auto-grants held)
  T2. invalidate_evidence  - Explicit revocation/invalidation (narrows held via affected region)
  T3. reap_expired         - Passive wall-clock/monotonic TTL expiration via O(1)-peek min-heap
  T4. explicit_restore     - Mandatory, single-use, scope-bound, post-recovery, dwell-gated grant
  T5. rebind_target_scope  - Artifact/commit/environment scope transition
  T6. authorize_action     - Synchronous enforcement gate with pre-check TTL reaping
"""
from __future__ import annotations

from dataclasses import dataclass, field
import heapq
from typing import Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .model import (
    ArtifactScope,
    CapabilitySpec,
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
                if not isinstance(q_idx, int) or isinstance(q_idx, bool) or q_idx < 0 or q_idx >= self.n_obligations:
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
    ) -> EngineState:
        """Construct a fresh, fully evaluated EngineState."""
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
            records[rec.evidence_id] = rec
            latest_source_ts[rec.evidence_id] = rec.source_ts_ns

        active_flags = bytearray(max_eid + 1)
        active_set: Set[int] = set()
        expiry_heap: List[Tuple[int, int]] = []
        for eid, rec in records.items():
            if rec.is_valid_at(now_ns, target_scope):
                active_flags[eid] = 1
                active_set.add(eid)
                if rec.expires_at_ns is not None:
                    heapq.heappush(expiry_heap, (rec.expires_at_ns, eid))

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
        else:
            held = set()
            for c in initial_held:
                self._validate_capability_id(c)
                if not eligible[c]:
                    raise EngineError(f"Initial held capability {c} is not eligible")
                held.add(c)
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
            )
        return st

    def load_from_store(self, now_ns: int) -> EngineState:
        """Rehydrate EngineState across a process restart and immediately reap expired TTLs."""
        if self.store is None or not self.store.has_persisted_state():
            raise EngineError("No persisted state found in SQLiteStateStore")
        raw = self.store.load_state()
        target_scope: ArtifactScope = raw["target_scope"]
        records: Dict[int, EvidenceRecord] = raw["records"]
        max_eid = max([self._flag_capacity - 1, *records.keys()])
        active_flags = bytearray(max_eid + 1)
        active_set: Set[int] = set()
        expiry_heap: List[Tuple[int, int]] = []
        for eid, rec in records.items():
            if rec.is_valid_at(now_ns, target_scope):
                active_flags[eid] = 1
                active_set.add(eid)
                if rec.expires_at_ns is not None:
                    heapq.heappush(expiry_heap, (rec.expires_at_ns, eid))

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

        st = EngineState(
            target_scope=target_scope,
            active_flags=active_flags,
            active_set=active_set,
            records=records,
            latest_source_ts=raw["latest_source_ts"],
            supported=supported,
            eligible=eligible,
            held=held,
            held_flags=held_flags,
            eligible_since_ns=eligible_since_ns,
            expiry_heap=expiry_heap,
            seq=raw["seq"],
            last_ledger_hash=raw["last_ledger_hash"],
            processed_events=raw["processed_events"],
            consumed_approvals=raw["consumed_approvals"],
        )
        # Persist any offline-expiry withdrawal atomically.
        if held != persisted_held or eligible_since_ns != persisted_elig_since:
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

    # -------------------------------------------------------------------------
    # T1: Scoped Evidence Ingestion / Refresh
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

        normalized: List[EvidenceRecord] = []
        for item in records:
            rec = (
                EvidenceRecord(evidence_id=int(item), issued_at_ns=now_ns, source_ts_ns=now_ns)
                if isinstance(item, int)
                else item
            )
            if rec.evidence_id < 0:
                raise ValueError(f"Negative evidence ID {rec.evidence_id}")
            prev_ts = st.latest_source_ts.get(rec.evidence_id)
            if prev_ts is not None and rec.source_ts_ns < prev_ts:
                raise OutOfOrderEventError(
                    f"Out-of-order ingestion for evidence {rec.evidence_id}: "
                    f"source_ts_ns={rec.source_ts_ns} < latest={prev_ts}"
                )
            normalized.append(rec)

        changed_eids: List[int] = []
        for rec in normalized:
            eid = rec.evidence_id
            self._ensure_flag_capacity(st, eid)
            st.records[eid] = rec
            st.latest_source_ts[eid] = rec.source_ts_ns
            was_active = bool(st.active_flags[eid])
            now_active = rec.is_valid_at(now_ns, st.target_scope)
            if now_active:
                st.active_flags[eid] = 1
                st.active_set.add(eid)
                if rec.expires_at_ns is not None:
                    heapq.heappush(st.expiry_heap, (rec.expires_at_ns, eid))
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
            upserted_records=normalized,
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
    # T3: Passive TTL Expiration Reaping (O(1) peek when nothing expired)
    # -------------------------------------------------------------------------
    def reap_expired(
        self, st: EngineState, now_ns: int, *, event_id: str = ""
    ) -> Optional[TransitionReceipt]:
        heap = st.expiry_heap
        if not heap or heap[0][0] > now_ns:
            return None

        expired_eids: List[int] = []
        removed_ts: Dict[int, int] = {}
        while heap and heap[0][0] <= now_ns:
            exp_ns, eid = heapq.heappop(heap)
            rec = st.records.get(eid)
            # Ignore stale heap entries superseded by a fresher ingestion or revocation.
            if rec is None or rec.expires_at_ns != exp_ns:
                continue
            st.records.pop(eid, None)
            st.latest_source_ts[eid] = max(st.latest_source_ts.get(eid, 0), exp_ns)
            removed_ts[eid] = st.latest_source_ts[eid]
            if st.active_flags[eid]:
                st.active_flags[eid] = 0
                st.active_set.discard(eid)
                expired_eids.append(eid)

        if not expired_eids:
            return None

        (
            used_fb,
            fb_reason,
            cand_q,
            changed_q,
            reached_c,
            withdrawn,
            newly_el,
            touched_caps,
        ) = self._propagate_evidence_delta(st, expired_eids, now_ns)

        eff_event_id = event_id or f"ttl_reap_{st.seq + 1}_{now_ns}"
        return self._finalize_receipt(
            st,
            event_id=eff_event_id,
            transition_type="ttl_expiry",
            now_ns=now_ns,
            used_fallback=used_fb,
            fallback_reason=fb_reason,
            cand_q=cand_q,
            changed_q=changed_q,
            reached_c=reached_c,
            withdrawn=withdrawn,
            newly_eligible=newly_el,
            granted=(),
            expired_eids=sorted(expired_eids),
            removed_evidence_ts=removed_ts,
            touched_caps=touched_caps,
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

        # Verify cryptographic signature if Ed25519 keys are configured on the engine.
        if self.approver_public_keys:
            pub = self.approver_public_keys.get(approval.approver_id)
            if pub is None:
                raise StaleApprovalError(f"Unknown approver_id={approval.approver_id!r}")
            try:
                sig_bytes = bytes.fromhex(approval.signature_hex)
                pub.verify(sig_bytes, approval.canonical_payload())
            except (ValueError, InvalidSignature) as exc:
                raise StaleApprovalError("Invalid Ed25519 signature on RestorationApproval") from exc

        # Validate every requested capability ID strictly BEFORE mutating any state.
        sorted_caps = sorted(approval.capabilities)
        for c in sorted_caps:
            self._validate_capability_id(c)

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
    # T5: Target Scope Rebinding (Commit SHA / Digest / Environment Promotion)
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

        st.target_scope = new_scope
        changed_eids: List[int] = []
        for eid, rec in list(st.records.items()):
            was_active = bool(st.active_flags[eid])
            now_active = rec.is_valid_at(now_ns, new_scope)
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

        return self._finalize_receipt(
            st,
            event_id=event_id or f"rebind_{st.seq + 1}",
            transition_type="rebind_target_scope",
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
            touched_caps=touched_caps,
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
