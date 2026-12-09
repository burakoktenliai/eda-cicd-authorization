"""Comparative policy and incremental maintenance baselines for WP04 evaluation.

Implements four semantically aligned baselines against `EDAv2Engine`:
  1. FullRecomputeBaseline   - Dense-array O(|Q| + |C|) global reevaluation on every event.
  2. PullMemoizedBaseline    - Demand-driven dirty-bit invalidation + lazy memoized query
                               (build-system / pull memoization pattern).
  3. CountingIVMBaseline     - Relational Counting-IVM / Semi-Naive Datalog delta-counter
                               maintenance over normalized clause and capability strata.
  4. OPARegoServerBaseline   - Real CNCF Open Policy Agent (v1.0.0) running as a persistent
                               local server using OPA's native in-memory data store with
                               O(|ΔE|) REST state mutations over keep-alive HTTP.
"""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import socket
import subprocess
import time
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .model import CapabilitySpec, ObligationSpec, RuleKind


def serialize_policy(
    obligations: Sequence[ObligationSpec],
    capabilities: Sequence[CapabilitySpec],
    dwell_ns: int = 0,
) -> dict:
    obs_list = []
    for ob in obligations:
        if ob.kind == RuleKind.DNF_WITNESS:
            obs_list.append(
                {
                    "name": ob.name,
                    "kind": "dnf_witness",
                    "clauses": [
                        {
                            "positive": sorted(c.positive),
                            "negative": sorted(c.negative),
                        }
                        for c in ob.clauses
                    ],
                }
            )
        elif ob.kind == RuleKind.QUORUM:
            obs_list.append(
                {
                    "name": ob.name,
                    "kind": "quorum",
                    "quorum_k": ob.quorum_k,
                    "quorum_pool": sorted(ob.quorum_pool),
                    "negative_blockers": sorted(ob.negative_blockers),
                }
            )
        else:
            obs_list.append({"name": ob.name, "kind": "opaque_fallback"})
    caps_list = [
        {"name": cap.name, "requires": sorted(cap.requires)} for cap in capabilities
    ]
    return {
        "obligations": obs_list,
        "capabilities": caps_list,
        "dwell_ns": dwell_ns,
    }


# =============================================================================
# Baseline 1: Dense-Array Full Recomputation
# =============================================================================
class FullRecomputeBaseline:
    """Global O(|Q| + |C|) reevaluation sharing the same dense bytearray representation."""

    def __init__(
        self,
        obligations: Sequence[ObligationSpec],
        capabilities: Sequence[CapabilitySpec],
        max_evidence_id: int,
    ):
        self.obligations = tuple(obligations)
        self.capabilities = tuple(capabilities)
        self.cap_reqs = tuple(tuple(sorted(c.requires)) for c in self.capabilities)
        self.n_q = len(self.obligations)
        self.n_c = len(self.capabilities)
        self.max_eid = max_evidence_id

        self.active_flags = bytearray(max_evidence_id + 1)
        self.active_set: Set[int] = set()
        self.supported: List[bool] = [False] * self.n_q
        self.eligible: List[bool] = [False] * self.n_c
        self.held: Set[int] = set()

    def reset_all_valid(self, all_eids: Iterable[int], initial_held: Optional[Set[int]] = None) -> None:
        self.active_flags[:] = b"\x00" * len(self.active_flags)
        self.active_set.clear()
        for e in all_eids:
            self.active_flags[e] = 1
            self.active_set.add(e)
        self.supported = [
            ob.evaluate_array(self.active_flags, self.active_set) for ob in self.obligations
        ]
        self.eligible = [
            all(self.supported[q] for q in reqs) for reqs in self.cap_reqs
        ]
        self.held = (
            {c for c, el in enumerate(self.eligible) if el}
            if initial_held is None
            else set(initial_held)
        )

    def invalidate(self, removed_eids: Iterable[int]) -> Set[int]:
        for e in removed_eids:
            self.active_flags[e] = 0
            self.active_set.discard(e)
        sup = [
            ob.evaluate_array(self.active_flags, self.active_set) for ob in self.obligations
        ]
        elig = [all(sup[q] for q in reqs) for reqs in self.cap_reqs]
        self.supported = sup
        self.eligible = elig
        withdrawn = {c for c in self.held if not elig[c]}
        if withdrawn:
            self.held.difference_update(withdrawn)
        return withdrawn


# =============================================================================
# Baseline 2: Demand-Driven Pull Memoization (Dirty-Bit Invalidation)
# =============================================================================
class PullMemoizedBaseline:
    """Marks reverse-reachable obligations/capabilities dirty on update; evaluates lazily."""

    def __init__(
        self,
        obligations: Sequence[ObligationSpec],
        capabilities: Sequence[CapabilitySpec],
        max_evidence_id: int,
    ):
        self.obligations = tuple(obligations)
        self.capabilities = tuple(capabilities)
        self.cap_reqs = tuple(tuple(sorted(c.requires)) for c in self.capabilities)
        self.n_q = len(self.obligations)
        self.n_c = len(self.capabilities)

        rev_e_tmp: Dict[int, Set[int]] = {}
        for q_idx, ob in enumerate(self.obligations):
            for e in ob.all_reads():
                rev_e_tmp.setdefault(e, set()).add(q_idx)
        self.rev_e: Dict[int, Tuple[int, ...]] = {
            e: tuple(sorted(qs)) for e, qs in rev_e_tmp.items()
        }

        rev_q_tmp: List[Set[int]] = [set() for _ in range(self.n_q)]
        for c_idx, reqs in enumerate(self.cap_reqs):
            for q in reqs:
                rev_q_tmp[q].add(c_idx)
        self.rev_q: Tuple[Tuple[int, ...], ...] = tuple(
            tuple(sorted(cs)) for cs in rev_q_tmp
        )

        self.active_flags = bytearray(max_evidence_id + 1)
        self.active_set: Set[int] = set()
        self.memo_q: List[bool] = [False] * self.n_q
        self.dirty_q = bytearray(self.n_q)
        self.memo_c: List[bool] = [False] * self.n_c
        self.dirty_c = bytearray(self.n_c)
        self.dirty_cap_set: Set[int] = set()
        self.held: Set[int] = set()

    def reset_all_valid(self, all_eids: Iterable[int], initial_held: Optional[Set[int]] = None) -> None:
        self.active_flags[:] = b"\x00" * len(self.active_flags)
        self.active_set.clear()
        for e in all_eids:
            self.active_flags[e] = 1
            self.active_set.add(e)
        self.memo_q = [
            ob.evaluate_array(self.active_flags, self.active_set) for ob in self.obligations
        ]
        self.dirty_q[:] = b"\x00" * self.n_q
        self.memo_c = [
            all(self.memo_q[q] for q in reqs) for reqs in self.cap_reqs
        ]
        self.dirty_c[:] = b"\x00" * self.n_c
        self.dirty_cap_set.clear()
        self.held = (
            {c for c, el in enumerate(self.memo_c) if el}
            if initial_held is None
            else set(initial_held)
        )

    def mark_invalidated(self, removed_eids: Iterable[int]) -> None:
        """Record evidence removal and propagate dirty bits without running predicates."""
        for e in removed_eids:
            if self.active_flags[e]:
                self.active_flags[e] = 0
                self.active_set.discard(e)
                for q in self.rev_e.get(e, ()):
                    if not self.dirty_q[q]:
                        self.dirty_q[q] = 1
                        for c in self.rev_q[q]:
                            if not self.dirty_c[c]:
                                self.dirty_c[c] = 1
                                self.dirty_cap_set.add(c)

    def query_obligation(self, q: int) -> bool:
        if self.dirty_q[q]:
            self.memo_q[q] = self.obligations[q].evaluate_array(
                self.active_flags, self.active_set
            )
            self.dirty_q[q] = 0
        return self.memo_q[q]

    def query_capability_eligible(self, c: int) -> bool:
        if self.dirty_c[c]:
            ok = True
            for q in self.cap_reqs[c]:
                if not self.query_obligation(q):
                    ok = False
                    break
            self.memo_c[c] = ok
            self.dirty_c[c] = 0
            self.dirty_cap_set.discard(c)
        return self.memo_c[c]

    def sync_held_and_materialize(self) -> Set[int]:
        """Force evaluation of all dirty capabilities to synchronize held set."""
        withdrawn: Set[int] = set()
        for c in list(self.dirty_cap_set):
            el = self.query_capability_eligible(c)
            if not el and c in self.held:
                self.held.discard(c)
                withdrawn.add(c)
        return withdrawn


# =============================================================================
# Baseline 3: Relational Counting-IVM / Semi-Naive Datalog Delta Maintenance
# =============================================================================
class CountingIVMBaseline:
    """Classical Counting-IVM / Datalog delta maintenance over normalized clause tables.

    Maintains integer support/deficit counters for every DNF/quorum clause, obligation,
    and capability so evidence flips propagate purely via O(1) counter increments/decrements
    along delta edges without re-scanning witness sets.
    """

    def __init__(
        self,
        obligations: Sequence[ObligationSpec],
        capabilities: Sequence[CapabilitySpec],
        max_evidence_id: int,
    ):
        self.obligations = tuple(obligations)
        self.capabilities = tuple(capabilities)
        self.n_q = len(self.obligations)
        self.n_c = len(self.capabilities)
        self.max_eid = max_evidence_id

        # Flatten obligations into normalized clause rows:
        # Each clause cl belongs to obligation clause_owner[cl] and fires iff
        # active_pos_count[cl] >= required_pos_count[cl] AND active_neg_count[cl] == 0.
        self.clause_owner: List[int] = []
        self.clause_req_pos: List[int] = []
        pos_ev_to_clauses: Dict[int, List[int]] = {}
        neg_ev_to_clauses: Dict[int, List[int]] = {}

        for q_idx, ob in enumerate(self.obligations):
            if ob.kind == RuleKind.DNF_WITNESS:
                for cl in ob.clauses:
                    cid = len(self.clause_owner)
                    self.clause_owner.append(q_idx)
                    self.clause_req_pos.append(len(cl.positive))
                    for e in cl.positive:
                        pos_ev_to_clauses.setdefault(e, []).append(cid)
                    for e in cl.negative:
                        neg_ev_to_clauses.setdefault(e, []).append(cid)
            elif ob.kind == RuleKind.QUORUM:
                cid = len(self.clause_owner)
                self.clause_owner.append(q_idx)
                self.clause_req_pos.append(ob.quorum_k)
                for e in ob.quorum_pool:
                    pos_ev_to_clauses.setdefault(e, []).append(cid)
                for e in ob.negative_blockers:
                    neg_ev_to_clauses.setdefault(e, []).append(cid)
            else:
                raise ValueError("CountingIVMBaseline requires declarative DNF/Quorum rules")

        self.n_clauses = len(self.clause_owner)
        self.pos_ev_to_clauses: Dict[int, Tuple[int, ...]] = {
            e: tuple(cs) for e, cs in pos_ev_to_clauses.items()
        }
        self.neg_ev_to_clauses: Dict[int, Tuple[int, ...]] = {
            e: tuple(cs) for e, cs in neg_ev_to_clauses.items()
        }

        rev_q_tmp: List[List[int]] = [[] for _ in range(self.n_q)]
        self.cap_req_sizes: List[int] = []
        for c_idx, cap in enumerate(self.capabilities):
            self.cap_req_sizes.append(len(cap.requires))
            for q in cap.requires:
                rev_q_tmp[q].append(c_idx)
        self.rev_q: Tuple[Tuple[int, ...], ...] = tuple(tuple(cs) for cs in rev_q_tmp)

        # Runtime materialized counter views
        self.active_flags = bytearray(max_evidence_id + 1)
        self.clause_pos_cnt: List[int] = [0] * self.n_clauses
        self.clause_neg_cnt: List[int] = [0] * self.n_clauses
        self.clause_sat: List[bool] = [False] * self.n_clauses
        self.ob_sat_clauses: List[int] = [0] * self.n_q
        self.supported: List[bool] = [False] * self.n_q
        self.cap_sat_reqs: List[int] = [0] * self.n_c
        self.eligible: List[bool] = [False] * self.n_c
        self.held: Set[int] = set()

    def reset_all_valid(self, all_eids: Iterable[int], initial_held: Optional[Set[int]] = None) -> None:
        self.active_flags[:] = b"\x00" * len(self.active_flags)
        self.clause_pos_cnt = [0] * self.n_clauses
        self.clause_neg_cnt = [0] * self.n_clauses
        for e in all_eids:
            if not self.active_flags[e]:
                self.active_flags[e] = 1
                for cl in self.pos_ev_to_clauses.get(e, ()):
                    self.clause_pos_cnt[cl] += 1
                for cl in self.neg_ev_to_clauses.get(e, ()):
                    self.clause_neg_cnt[cl] += 1

        self.ob_sat_clauses = [0] * self.n_q
        for cl in range(self.n_clauses):
            sat = (self.clause_pos_cnt[cl] >= self.clause_req_pos[cl]) and (
                self.clause_neg_cnt[cl] == 0
            )
            self.clause_sat[cl] = sat
            if sat:
                self.ob_sat_clauses[self.clause_owner[cl]] += 1

        self.supported = [cnt > 0 for cnt in self.ob_sat_clauses]
        self.cap_sat_reqs = [0] * self.n_c
        for q, sup in enumerate(self.supported):
            if sup:
                for c in self.rev_q[q]:
                    self.cap_sat_reqs[c] += 1
        self.eligible = [
            self.cap_sat_reqs[c] == self.cap_req_sizes[c] for c in range(self.n_c)
        ]
        self.held = (
            {c for c, el in enumerate(self.eligible) if el}
            if initial_held is None
            else set(initial_held)
        )

    def apply_delta(self, removed_eids: Iterable[int] = (), added_eids: Iterable[int] = ()) -> Set[int]:
        """Semi-naive delta propagation across Clause -> Obligation -> Capability strata."""
        changed_q: List[Tuple[int, int]] = []  # (q_idx, +1 or -1)

        for e in removed_eids:
            if not self.active_flags[e]:
                continue
            self.active_flags[e] = 0
            for cl in self.pos_ev_to_clauses.get(e, ()):
                self.clause_pos_cnt[cl] -= 1
                if self.clause_sat[cl] and self.clause_pos_cnt[cl] < self.clause_req_pos[cl]:
                    self.clause_sat[cl] = False
                    q = self.clause_owner[cl]
                    self.ob_sat_clauses[q] -= 1
                    if self.ob_sat_clauses[q] == 0:
                        self.supported[q] = False
                        changed_q.append((q, -1))
            for cl in self.neg_ev_to_clauses.get(e, ()):
                self.clause_neg_cnt[cl] -= 1
                if (
                    not self.clause_sat[cl]
                    and self.clause_neg_cnt[cl] == 0
                    and self.clause_pos_cnt[cl] >= self.clause_req_pos[cl]
                ):
                    self.clause_sat[cl] = True
                    q = self.clause_owner[cl]
                    self.ob_sat_clauses[q] += 1
                    if self.ob_sat_clauses[q] == 1:
                        self.supported[q] = True
                        changed_q.append((q, +1))

        for e in added_eids:
            if self.active_flags[e]:
                continue
            self.active_flags[e] = 1
            for cl in self.pos_ev_to_clauses.get(e, ()):
                self.clause_pos_cnt[cl] += 1
                if (
                    not self.clause_sat[cl]
                    and self.clause_neg_cnt[cl] == 0
                    and self.clause_pos_cnt[cl] >= self.clause_req_pos[cl]
                ):
                    self.clause_sat[cl] = True
                    q = self.clause_owner[cl]
                    self.ob_sat_clauses[q] += 1
                    if self.ob_sat_clauses[q] == 1:
                        self.supported[q] = True
                        changed_q.append((q, +1))
            for cl in self.neg_ev_to_clauses.get(e, ()):
                self.clause_neg_cnt[cl] += 1
                if self.clause_sat[cl]:
                    self.clause_sat[cl] = False
                    q = self.clause_owner[cl]
                    self.ob_sat_clauses[q] -= 1
                    if self.ob_sat_clauses[q] == 0:
                        self.supported[q] = False
                        changed_q.append((q, -1))

        withdrawn: Set[int] = set()
        for q, delta in changed_q:
            for c in self.rev_q[q]:
                self.cap_sat_reqs[c] += delta
                after_el = self.cap_sat_reqs[c] == self.cap_req_sizes[c]
                self.eligible[c] = after_el
                if not after_el and c in self.held:
                    self.held.discard(c)
                    withdrawn.add(c)
        return withdrawn


# =============================================================================
# Baseline 4: Persistent Open Policy Agent (OPA v1.0.0) Local Server
# =============================================================================
DATA_DRIVEN_OPA_REGO = """package eda.bench
import rego.v1

clause_ok(cl) if {
    every e in cl.positive { data.valid_evidence[e] }
    every b in cl.negative { not data.valid_evidence[b] }
}

ob_ok(ob) if {
    ob.kind == "dnf_witness"
    some cl in ob.clauses
    clause_ok(cl)
}

ob_ok(ob) if {
    ob.kind == "quorum"
    every b in ob.negative_blockers { not data.valid_evidence[b] }
    cnt := count([e | some e in ob.quorum_pool; data.valid_evidence[e]])
    cnt >= ob.quorum_k
}

supported_q contains q_id if {
    some q_id, ob in data.policy.obligations
    ob_ok(ob)
}

eligible_c contains c_id if {
    some c_id, reqs in data.policy.capabilities
    every q_id in reqs { q_id in supported_q }
}

decision := {
    "eligible": eligible_c,
}

# Hybrid EDA-indexed subgraph query: evaluates ONLY obligations/capabilities in input.cand_q / input.cand_c
subgraph_supported contains q_id if {
    some q_id in input.cand_q
    ob_ok(data.policy.obligations[q_id])
}

subgraph_eligible contains c_id if {
    some c_id in input.cand_c
    every q_id in data.policy.capabilities[c_id] {
        ob_ok(data.policy.obligations[q_id])
    }
}

subgraph_decision := {
    "cand_c_eligible": subgraph_eligible,
}
"""


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class OPARegoServerBaseline:
    """Manages a live `opa run --server` daemon with keep-alive HTTP & idiomatic data-driven Rego."""

    def __init__(self, opa_binary: str | Path):
        self.opa_binary = Path(opa_binary)
        self.port = _find_free_port()
        self._proc: Optional[subprocess.Popen] = None
        self._conn: Optional[http.client.HTTPConnection] = None
        self.held: Set[int] = set()

    def start(self) -> None:
        self._proc = subprocess.Popen(
            [
                str(self.opa_binary),
                "run",
                "--server",
                "--addr",
                f"127.0.0.1:{self.port}",
                "--log-level",
                "error",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30.0)
                conn.request("GET", "/health")
                resp = conn.getresponse()
                resp.read()
                if resp.status == 200:
                    self._conn = conn
                    self._request(
                        "PUT",
                        "/v1/policies/eda_bench",
                        body=DATA_DRIVEN_OPA_REGO.encode("utf-8"),
                        headers={"Content-Type": "text/plain"},
                    )
                    return
                conn.close()
            except OSError:
                time.sleep(0.03)
        raise RuntimeError("Timed out waiting for local OPA daemon to start")

    def stop(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None
        if self._proc is not None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self._proc.kill()
            self._proc = None

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[bytes] = None,
        headers: Optional[dict] = None,
    ) -> bytes:
        assert self._conn is not None
        hdrs = headers or {"Content-Type": "application/json"}
        self._conn.request(method, path, body=body, headers=hdrs)
        resp = self._conn.getresponse()
        data = resp.read()
        if resp.status >= 400:
            raise RuntimeError(
                f"OPA HTTP {resp.status} on {method} {path}: {data.decode('utf-8', 'replace')}"
            )
        return data

    def load_policy_and_evidence(
        self,
        policy_spec: dict,
        all_eids: Iterable[int],
        initial_held: Set[int],
    ) -> float:
        """Upload structured policy graph + initial valid evidence into OPA's in-memory store."""
        t0 = time.perf_counter_ns()
        obs_dd = []
        for ob in policy_spec["obligations"]:
            kind = ob["kind"]
            if kind == "dnf_witness":
                obs_dd.append(
                    {
                        "kind": "dnf_witness",
                        "clauses": [
                            {
                                "positive": [str(x) for x in cl["positive"]],
                                "negative": [str(x) for x in cl.get("negative", ())],
                            }
                            for cl in ob["clauses"]
                        ],
                    }
                )
            elif kind == "quorum":
                obs_dd.append(
                    {
                        "kind": "quorum",
                        "quorum_k": int(ob["quorum_k"]),
                        "quorum_pool": [str(x) for x in ob["quorum_pool"]],
                        "negative_blockers": [
                            str(x) for x in ob.get("negative_blockers", ())
                        ],
                    }
                )
            else:
                raise ValueError("OPA baseline supports declarative DNF/Quorum rules")

        caps_dd = [list(cap["requires"]) for cap in policy_spec["capabilities"]]
        pol_doc = json.dumps({"obligations": obs_dd, "capabilities": caps_dd}).encode("utf-8")
        self._request("PUT", "/v1/data/policy", body=pol_doc)
        ev_doc = json.dumps({str(e): True for e in all_eids}).encode("utf-8")
        self._request("PUT", "/v1/data/valid_evidence", body=ev_doc)
        self.held = set(initial_held)
        t1 = time.perf_counter_ns()
        return (t1 - t0) / 1e6

    def invalidate_and_evaluate(self, removed_eids: Iterable[int]) -> Set[int]:
        """Apply O(|ΔE|) evidence deletions to OPA's store and query global Rego decision."""
        for e in removed_eids:
            self._request("DELETE", f"/v1/data/valid_evidence/{e}")
        raw = self._request("POST", "/v1/data/eda/bench/decision", body=b'{"input":{}}')
        parsed = json.loads(raw)
        eligible_set = {int(c) for c in parsed.get("result", {}).get("eligible", [])}
        withdrawn = self.held - eligible_set
        if withdrawn:
            self.held.difference_update(withdrawn)
        return withdrawn

    def invalidate_and_evaluate_subgraph(
        self,
        removed_eids: Iterable[int],
        rev_e: Dict[int, Tuple[int, ...]],
        rev_q: Tuple[Tuple[int, ...], ...],
    ) -> Set[int]:
        """Hybrid EDA-indexed OPA sidecar: sends only affected candidate subgraph to OPA."""
        cand_q: Set[int] = set()
        for e in removed_eids:
            self._request("DELETE", f"/v1/data/valid_evidence/{e}")
            cand_q.update(rev_e.get(e, ()))
        cand_c: Set[int] = set()
        for q in cand_q:
            cand_c.update(rev_q[q])
        if not cand_c:
            return set()
        payload = json.dumps(
            {"input": {"cand_q": sorted(cand_q), "cand_c": sorted(cand_c)}}
        ).encode("utf-8")
        raw = self._request("POST", "/v1/data/eda/bench/subgraph_decision", body=payload)
        parsed = json.loads(raw)
        still_el = {int(c) for c in parsed.get("result", {}).get("cand_c_eligible", [])}
        ineligible_cand_c = cand_c - still_el
        withdrawn = self.held & ineligible_cand_c
        if withdrawn:
            self.held.difference_update(withdrawn)
        return withdrawn

    def restore_evidence_only(self, added_eids: Iterable[int], restore_held: Set[int]) -> None:
        for e in added_eids:
            self._request("PUT", f"/v1/data/valid_evidence/{e}", body=b"true")
        self.held = set(restore_held)
