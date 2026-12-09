"""Formal data model and policy specification types for EDA v2.

Defines parameterized artifact scopes, evidence records with passive TTLs,
expressive obligation rules (positive/negative witness DNF, k-of-n quorum,
and opaque fallback-triggering predicates), scope-bound restoration approvals,
and structured audit ledger entries.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
from typing import Callable, FrozenSet, Optional, Tuple


class EngineError(Exception):
    """Base class for EDA v2 domain errors."""


class InvalidCapabilityError(EngineError):
    """Raised when a capability index is negative or out of bounds."""


class InvalidObligationError(EngineError):
    """Raised when an obligation index is negative or out of bounds."""


class ScopeMismatchError(EngineError):
    """Raised when an operation or approval targets a mismatched artifact scope."""


class StaleApprovalError(EngineError):
    """Raised when a restoration approval is expired, replayed, or predates recovery."""


class OutOfOrderEventError(EngineError):
    """Raised when an event is causally older than the latest state for an evidence ID."""


class CausalConflictError(OutOfOrderEventError):
    """Raised when an equal-timestamp event conflicts with a revocation tombstone or distinct record."""


class BootstrapAlreadySealedError(EngineError):
    """Raised when a single-use genesis bootstrap initialization is attempted after sealing."""


class FutureDatedEvidenceError(EngineError, ValueError):
    """Raised when an evidence record's issued_at_ns exceeds now_ns + max_future_skew_ns."""


class NonMonotonicTimeError(EngineError, ValueError):
    """Raised when an operation attempts to move an EngineState's clock backwards."""


@dataclass(frozen=True)
class ArtifactScope:
    """Parameterized CI/CD target scope binding evidence, obligations, and approvals.

    Wildcard '*' in an evidence scope matches any concrete value in that field
    (e.g., an organization-wide freeze or shared base-image attestation).
    """
    pipeline_id: str
    environment: str
    commit_sha: str
    artifact_digest: str

    def covers(self, target: "ArtifactScope") -> bool:
        """Return True iff this (possibly wildcarded) scope applies to `target`."""
        return (
            (self.pipeline_id == "*" or self.pipeline_id == target.pipeline_id)
            and (self.environment == "*" or self.environment == target.environment)
            and (self.commit_sha == "*" or self.commit_sha == target.commit_sha)
            and (self.artifact_digest == "*" or self.artifact_digest == target.artifact_digest)
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "pipeline_id": self.pipeline_id,
            "environment": self.environment,
            "commit_sha": self.commit_sha,
            "artifact_digest": self.artifact_digest,
        }

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> "ArtifactScope":
        return cls(
            pipeline_id=str(data["pipeline_id"]),
            environment=str(data["environment"]),
            commit_sha=str(data["commit_sha"]),
            artifact_digest=str(data["artifact_digest"]),
        )


GLOBAL_WILDCARD_SCOPE = ArtifactScope("*", "*", "*", "*")


@dataclass(frozen=True)
class EvidenceRecord:
    """A concrete evidence object ingested from a CI/CD producer or attestation verifier."""
    evidence_id: int
    kind: str = "generic"
    scope: ArtifactScope = GLOBAL_WILDCARD_SCOPE
    issued_at_ns: int = 0
    expires_at_ns: Optional[int] = None
    source_ts_ns: int = 0
    payload_digest: str = ""

    def is_valid_at(
        self,
        now_ns: int,
        target_scope: ArtifactScope,
        max_clock_skew_ns: int = 0,
    ) -> bool:
        if self.issued_at_ns > now_ns + max_clock_skew_ns:
            return False
        if self.expires_at_ns is not None and now_ns >= self.expires_at_ns:
            return False
        return self.scope.covers(target_scope)


class RuleKind(str, Enum):
    DNF_WITNESS = "dnf_witness"
    QUORUM = "quorum"
    OPAQUE_FALLBACK = "opaque_fallback"


@dataclass(frozen=True)
class WitnessClause:
    """Conjunctive witness clause with positive prerequisites and negative blockers.

    Satisfied under active evidence set V iff:
        positive.issubset(V) and negative.isdisjoint(V)
    """
    positive: FrozenSet[int]
    negative: FrozenSet[int] = frozenset()


@dataclass(frozen=True)
class ObligationSpec:
    """Specification of an engineering obligation in the policy graph.

    Supports three rule classes:
      1. DNF_WITNESS: Disjunction of WitnessClause items (positive + explicit negative reads).
      2. QUORUM: k-of-n threshold over `quorum_pool` with optional `negative_blockers`.
      3. OPAQUE_FALLBACK: Arbitrary custom predicate without complete static read index;
         forces conservative fallback to full reevaluation when invoked.
    """
    name: str = ""
    kind: RuleKind = RuleKind.DNF_WITNESS
    clauses: Tuple[WitnessClause, ...] = ()
    quorum_k: int = 0
    quorum_pool: FrozenSet[int] = frozenset()
    negative_blockers: FrozenSet[int] = frozenset()
    opaque_fn: Optional[Callable[[FrozenSet[int]], bool]] = field(default=None, compare=False, hash=False)
    complete_dependencies: bool = True

    @classmethod
    def from_positive_witnesses(
        cls, witnesses: Tuple[FrozenSet[int], ...], name: str = ""
    ) -> "ObligationSpec":
        return cls(
            name=name,
            kind=RuleKind.DNF_WITNESS,
            clauses=tuple(WitnessClause(positive=frozenset(w)) for w in witnesses),
            complete_dependencies=True,
        )

    @classmethod
    def from_clauses(
        cls, clauses: Tuple[WitnessClause, ...], name: str = ""
    ) -> "ObligationSpec":
        return cls(
            name=name,
            kind=RuleKind.DNF_WITNESS,
            clauses=tuple(clauses),
            complete_dependencies=True,
        )

    @classmethod
    def from_quorum(
        cls,
        k: int,
        pool: FrozenSet[int],
        negative_blockers: FrozenSet[int] = frozenset(),
        name: str = "",
    ) -> "ObligationSpec":
        if k < 0 or (k > len(pool) and len(pool) > 0):
            raise ValueError(f"Invalid quorum threshold k={k} for pool size {len(pool)}")
        return cls(
            name=name,
            kind=RuleKind.QUORUM,
            quorum_k=k,
            quorum_pool=frozenset(pool),
            negative_blockers=frozenset(negative_blockers),
            complete_dependencies=True,
        )

    @classmethod
    def from_opaque(
        cls, fn: Callable[[FrozenSet[int]], bool], name: str = ""
    ) -> "ObligationSpec":
        return cls(
            name=name,
            kind=RuleKind.OPAQUE_FALLBACK,
            opaque_fn=fn,
            complete_dependencies=False,
        )

    def positive_reads(self) -> FrozenSet[int]:
        if self.kind == RuleKind.DNF_WITNESS:
            out: set[int] = set()
            for c in self.clauses:
                out.update(c.positive)
            return frozenset(out)
        if self.kind == RuleKind.QUORUM:
            return self.quorum_pool
        return frozenset()

    def negative_reads(self) -> FrozenSet[int]:
        if self.kind == RuleKind.DNF_WITNESS:
            out: set[int] = set()
            for c in self.clauses:
                out.update(c.negative)
            return frozenset(out)
        if self.kind == RuleKind.QUORUM:
            return self.negative_blockers
        return frozenset()

    def all_reads(self) -> FrozenSet[int]:
        return self.positive_reads() | self.negative_reads()

    def evaluate_array(self, active_flags: bytearray | list[bool], active_set: FrozenSet[int] | set[int]) -> bool:
        """Fast evaluation using dense boolean array when evidence IDs fall in bounds."""
        n_flags = len(active_flags)
        if self.kind == RuleKind.DNF_WITNESS:
            for clause in self.clauses:
                pos_ok = True
                for e in clause.positive:
                    if not (active_flags[e] if 0 <= e < n_flags else (e in active_set)):
                        pos_ok = False
                        break
                if not pos_ok:
                    continue
                neg_ok = True
                for e in clause.negative:
                    if active_flags[e] if 0 <= e < n_flags else (e in active_set):
                        neg_ok = False
                        break
                if neg_ok:
                    return True
            return False

        if self.kind == RuleKind.QUORUM:
            for b in self.negative_blockers:
                if active_flags[b] if 0 <= b < n_flags else (b in active_set):
                    return False
            count = 0
            for e in self.quorum_pool:
                if active_flags[e] if 0 <= e < n_flags else (e in active_set):
                    count += 1
                    if count >= self.quorum_k:
                        return True
            return self.quorum_k == 0

        if self.kind == RuleKind.OPAQUE_FALLBACK and self.opaque_fn is not None:
            return bool(self.opaque_fn(frozenset(active_set)))

        raise ValueError(f"Unsupported obligation rule kind: {self.kind}")


@dataclass(frozen=True)
class CapabilitySpec:
    """Capability eligibility specification over required obligation indices."""
    requires: FrozenSet[int]
    name: str = ""


@dataclass(frozen=True)
class RestorationApproval:
    """Mandatory, single-use, scope-bound approval token for explicit permission restoration.

    Eliminates silent default approval (`approved=True`) and blocks replay, cross-artifact
    reuse, expired approvals, and approvals signed prior to the latest outage/flicker recovery.
    """
    approval_id: str
    approver_id: str
    capabilities: FrozenSet[int]
    target_scope: ArtifactScope
    issued_at_ns: int
    expires_at_ns: int
    justification: str = ""
    signature_hex: str = ""

    def canonical_payload(self) -> bytes:
        body = {
            "approval_id": self.approval_id,
            "approver_id": self.approver_id,
            "capabilities": sorted(self.capabilities),
            "expires_at_ns": self.expires_at_ns,
            "issued_at_ns": self.issued_at_ns,
            "justification": self.justification,
            "target_scope": self.target_scope.to_dict(),
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class TransitionReceipt:
    """Structured telemetry and audit outcome returned by every state transition."""
    seq: int
    event_id: str
    transition_type: str
    timestamp_ns: int
    duplicate_ignored: bool
    used_full_fallback: bool
    fallback_reason: str
    candidate_obligations: int
    changed_obligations: int
    reached_capabilities: int
    withdrawn_capabilities: Tuple[int, ...]
    newly_eligible_capabilities: Tuple[int, ...]
    granted_capabilities: Tuple[int, ...]
    expired_evidence: Tuple[int, ...]
    ledger_hash: str

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "event_id": self.event_id,
            "transition_type": self.transition_type,
            "timestamp_ns": self.timestamp_ns,
            "duplicate_ignored": self.duplicate_ignored,
            "used_full_fallback": self.used_full_fallback,
            "fallback_reason": self.fallback_reason,
            "candidate_obligations": self.candidate_obligations,
            "changed_obligations": self.changed_obligations,
            "reached_capabilities": self.reached_capabilities,
            "withdrawn_capabilities": list(self.withdrawn_capabilities),
            "newly_eligible_capabilities": list(self.newly_eligible_capabilities),
            "granted_capabilities": list(self.granted_capabilities),
            "expired_evidence": list(self.expired_evidence),
            "ledger_hash": self.ledger_hash,
        }


def compute_ledger_hash(prev_hash: str, payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    h = hashlib.sha256()
    h.update(prev_hash.encode("ascii"))
    h.update(b"|")
    h.update(canonical.encode("utf-8"))
    return h.hexdigest()
