"""Independent set-theoretic specification oracle and Rego cross-validator for EDA v2.

Designed specifically to resolve the R5 oracle-blindness defect and shared-code threat:
  1. Zero imports from `eda_v2.engine` or `eda_v2.model`.
  2. Operates solely on serialized policy dictionaries and raw transition events.
  3. Tracks its own pre-event `held` set, `eligible_since_ns`, and `consumed_approvals`
     from genesis so accidental over-revocation, under-revocation, premature grant,
     and silent auto-grant are all detected immediately.
  4. Compiles policies to Rego v1 (`package eda.oracle`) for external cross-language
     verification against CNCF Open Policy Agent (`opa eval` / `opa run --server`).
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


def scope_covers(ev_scope: Dict[str, str], target_scope: Dict[str, str]) -> bool:
    for key in ("pipeline_id", "environment", "commit_sha", "artifact_digest"):
        if ev_scope[key] != "*" and ev_scope[key] != target_scope[key]:
            return False
    return True


class IndependentSpecificationOracle:
    """Clean-room reference state machine derived directly from the formal set equations."""

    def __init__(
        self,
        policy_spec: Dict[str, Any],
        opaque_evaluators: Optional[Dict[int, Callable[[frozenset[int]], bool]]] = None,
    ):
        self.obligations: List[Dict[str, Any]] = list(policy_spec["obligations"])
        self.capabilities: List[Dict[str, Any]] = list(policy_spec["capabilities"])
        self.dwell_ns: int = int(policy_spec.get("dwell_ns", 0))
        self.opaque_evaluators = dict(opaque_evaluators or {})

        self.target_scope: Dict[str, str] = {
            "pipeline_id": "*",
            "environment": "*",
            "commit_sha": "*",
            "artifact_digest": "*",
        }
        self.records: Dict[int, Dict[str, Any]] = {}
        self.latest_source_ts: Dict[int, int] = {}
        self.supported: List[bool] = [False] * len(self.obligations)
        self.eligible: List[bool] = [False] * len(self.capabilities)
        self.held: Set[int] = set()
        self.eligible_since_ns: List[Optional[int]] = [None] * len(self.capabilities)
        self.processed_events: Set[str] = set()
        self.consumed_approvals: Set[str] = set()

    def _active_evidence_set(self, now_ns: int) -> Set[int]:
        active: Set[int] = set()
        for eid, rec in list(self.records.items()):
            exp = rec.get("expires_at_ns")
            if exp is not None and now_ns >= exp:
                continue
            if scope_covers(rec["scope"], self.target_scope):
                active.add(eid)
        return active

    def _purge_expired_records(self, now_ns: int) -> None:
        for eid, rec in list(self.records.items()):
            exp = rec.get("expires_at_ns")
            if exp is not None and now_ns >= exp:
                self.latest_source_ts[eid] = max(self.latest_source_ts.get(eid, 0), exp)
                del self.records[eid]

    def _eval_obligation(self, q_idx: int, active: Set[int]) -> bool:
        ob = self.obligations[q_idx]
        kind = ob["kind"]
        if kind == "dnf_witness":
            for cl in ob["clauses"]:
                pos = set(cl["positive"])
                neg = set(cl.get("negative", ()))
                if pos.issubset(active) and neg.isdisjoint(active):
                    return True
            return False
        if kind == "quorum":
            blockers = set(ob.get("negative_blockers", ()))
            if not blockers.isdisjoint(active):
                return False
            pool = set(ob["quorum_pool"])
            return len(pool & active) >= int(ob["quorum_k"])
        if kind == "opaque_fallback":
            fn = self.opaque_evaluators[q_idx]
            return bool(fn(frozenset(active)))
        raise ValueError(f"Unknown rule kind in oracle: {kind}")

    def initialize(
        self,
        initial_records: List[Dict[str, Any]],
        *,
        target_scope: Dict[str, str],
        initial_held: Optional[Set[int]],
        now_ns: int,
    ) -> None:
        self.target_scope = dict(target_scope)
        self.records.clear()
        self.latest_source_ts.clear()
        for r in initial_records:
            eid = int(r["evidence_id"])
            self.records[eid] = dict(r)
            self.latest_source_ts[eid] = int(r.get("source_ts_ns", now_ns))

        active = self._active_evidence_set(now_ns)
        self.supported = [
            self._eval_obligation(q, active) for q in range(len(self.obligations))
        ]
        self.eligible = [
            all(self.supported[q] for q in cap["requires"])
            for cap in self.capabilities
        ]
        self.eligible_since_ns = [
            now_ns if el else None for el in self.eligible
        ]
        if initial_held is None:
            self.held = {c for c, el in enumerate(self.eligible) if el}
        else:
            self.held = set(initial_held)
        self.processed_events.clear()
        self.consumed_approvals.clear()

    def _recompute_non_widening(self, now_ns: int) -> None:
        """Apply exact set-theoretic update: Held' = Held_prev ∩ Eligible(V')."""
        pre_held = set(self.held)
        pre_eligible = list(self.eligible)

        active = self._active_evidence_set(now_ns)
        self.supported = [
            self._eval_obligation(q, active) for q in range(len(self.obligations))
        ]
        self.eligible = [
            all(self.supported[q] for q in cap["requires"])
            for cap in self.capabilities
        ]
        for c, after_el in enumerate(self.eligible):
            before_el = pre_eligible[c]
            if not after_el:
                self.eligible_since_ns[c] = None
            elif not before_el and after_el:
                self.eligible_since_ns[c] = now_ns

        # Critical oracle rule: computes intersection with PRE-EVENT held set!
        self.held = {c for c in pre_held if self.eligible[c]}

    def step_ingest(
        self, records: List[Dict[str, Any]], *, now_ns: int, event_id: str = ""
    ) -> None:
        if event_id and event_id in self.processed_events:
            return
        for r in records:
            eid = int(r["evidence_id"])
            src_ts = int(r.get("source_ts_ns", now_ns))
            if eid in self.latest_source_ts and src_ts < self.latest_source_ts[eid]:
                raise ValueError("Out-of-order event in oracle")
        for r in records:
            eid = int(r["evidence_id"])
            self.records[eid] = dict(r)
            self.latest_source_ts[eid] = int(r.get("source_ts_ns", now_ns))
        if event_id:
            self.processed_events.add(event_id)
        self._recompute_non_widening(now_ns)

    def step_invalidate(
        self,
        evidence_ids: List[int],
        *,
        now_ns: int,
        source_ts_ns: Optional[int] = None,
        event_id: str = "",
    ) -> None:
        if event_id and event_id in self.processed_events:
            return
        eff_ts = now_ns if source_ts_ns is None else source_ts_ns
        for eid in evidence_ids:
            if eid in self.latest_source_ts and eff_ts < self.latest_source_ts[eid]:
                raise ValueError("Out-of-order invalidation in oracle")
        for eid in evidence_ids:
            self.records.pop(eid, None)
            self.latest_source_ts[eid] = eff_ts
        if event_id:
            self.processed_events.add(event_id)
        self._recompute_non_widening(now_ns)

    def step_reap_expired(self, now_ns: int) -> None:
        self._purge_expired_records(now_ns)
        self._recompute_non_widening(now_ns)

    def step_rebind_scope(
        self, new_scope: Dict[str, str], *, now_ns: int, event_id: str = ""
    ) -> None:
        if event_id and event_id in self.processed_events:
            return
        self.target_scope = dict(new_scope)
        if event_id:
            self.processed_events.add(event_id)
        self._recompute_non_widening(now_ns)

    def step_explicit_restore(
        self, approval: Dict[str, Any], *, now_ns: int, event_id: str = ""
    ) -> None:
        if event_id and event_id in self.processed_events:
            return
        self.step_reap_expired(now_ns)
        app_id = approval["approval_id"]
        if not app_id or app_id in self.consumed_approvals:
            raise ValueError("Replay or empty approval_id")
        if approval["target_scope"] != self.target_scope:
            raise ValueError("Scope mismatch")
        if not (approval["issued_at_ns"] <= now_ns <= approval["expires_at_ns"]):
            raise ValueError("Approval expired or future-dated")
        caps = sorted(approval["capabilities"])
        for c in caps:
            if not isinstance(c, int) or isinstance(c, bool) or c < 0 or c >= len(self.capabilities):
                raise ValueError("Invalid capability index")
        for c in caps:
            if self.eligible[c] and c not in self.held:
                elig_since = self.eligible_since_ns[c]
                if elig_since is not None and approval["issued_at_ns"] < elig_since:
                    raise ValueError("Approval predates recovery")
        for c in caps:
            if self.eligible[c] and c not in self.held:
                elig_since = self.eligible_since_ns[c]
                if elig_since is not None and (now_ns - elig_since >= self.dwell_ns):
                    self.held.add(c)
        self.consumed_approvals.add(app_id)
        if event_id:
            self.processed_events.add(event_id)

    def compare_with_engine_snapshot(
        self,
        *,
        engine_supported: List[bool],
        engine_eligible: List[bool],
        engine_held: Set[int],
    ) -> Tuple[bool, List[str]]:
        diffs: List[str] = []
        if self.supported != list(engine_supported):
            bad_q = [
                i
                for i, (a, b) in enumerate(zip(self.supported, engine_supported))
                if a != b
            ]
            diffs.append(f"supported mismatch at obligations {bad_q[:10]}")
        if self.eligible != list(engine_eligible):
            bad_c = [
                i
                for i, (a, b) in enumerate(zip(self.eligible, engine_eligible))
                if a != b
            ]
            diffs.append(f"eligible mismatch at capabilities {bad_c[:10]}")
        if self.held != set(engine_held):
            over_revoked = sorted(self.held - set(engine_held))
            under_revoked = sorted(set(engine_held) - self.held)
            diffs.append(
                f"held mismatch: over_revoked={over_revoked[:10]}, under_revoked_or_spurious={under_revoked[:10]}"
            )
        return (len(diffs) == 0), diffs


def compile_policy_to_rego_v1(policy_spec: Dict[str, Any], package_name: str = "eda.oracle") -> str:
    """Compile a serialized EDA v2 policy specification into an executable Rego v1 module.

    Input document format expected by Rego:
      input.valid_evidence : object mapping stringified evidence_id -> true
      input.pre_held       : array of capability integer IDs held prior to event
    Outputs:
      data.<package>.supported_obligations : set of supported obligation IDs
      data.<package>.eligible_capabilities : set of eligible capability IDs
      data.<package>.retained_held         : set of retained held capability IDs
    """
    lines = [
        f"package {package_name}",
        "import rego.v1",
        "",
        "default supported_obligations := set()",
        "",
    ]
    for q_idx, ob in enumerate(policy_spec["obligations"]):
        kind = ob["kind"]
        if kind == "dnf_witness":
            for cl in ob["clauses"]:
                conds = [f'input.valid_evidence["{e}"]' for e in sorted(cl["positive"])]
                conds.extend(
                    [f'not input.valid_evidence["{e}"]' for e in sorted(cl.get("negative", ()))]
                )
                body = "\n    ".join(conds) if conds else "true"
                lines.append(f"supported_q contains {q_idx} if {{\n    {body}\n}}")
        elif kind == "quorum":
            pool_list = ", ".join(f'"{e}"' for e in sorted(ob["quorum_pool"]))
            conds = [
                f'not input.valid_evidence["{b}"]'
                for b in sorted(ob.get("negative_blockers", ()))
            ]
            conds.append(
                f"cnt := count([e | some e in [{pool_list}]; input.valid_evidence[e]])"
            )
            conds.append(f"cnt >= {int(ob['quorum_k'])}")
            body = "\n    ".join(conds)
            lines.append(f"supported_q contains {q_idx} if {{\n    {body}\n}}")
        else:
            raise ValueError(f"Opaque rules cannot be statically compiled to Rego: {kind}")

    lines.append("")
    for c_idx, cap in enumerate(policy_spec["capabilities"]):
        reqs = sorted(cap["requires"])
        conds = [f"{q} in supported_q" for q in reqs]
        body = "\n    ".join(conds) if conds else "true"
        lines.append(f"eligible_c contains {c_idx} if {{\n    {body}\n}}")

    lines.extend(
        [
            "",
            "retained_held contains c if {",
            "    some c in input.pre_held",
            "    c in eligible_c",
            "}",
            "",
            "result := {",
            '    "supported": supported_q,',
            '    "eligible": eligible_c,',
            '    "retained_held": retained_held,',
            "}",
            "",
        ]
    )
    return "\n".join(lines)


def evaluate_with_opa_cli(
    opa_binary: str | Path,
    rego_path: Path,
    valid_evidence: Set[int],
    pre_held: Set[int],
    package_query: str = "data.eda.oracle.result",
) -> Tuple[Set[int], Set[int], Set[int]]:
    """Invoke external `opa eval` binary for cross-language oracle verification."""
    input_doc = {
        "valid_evidence": {str(e): True for e in valid_evidence},
        "pre_held": sorted(pre_held),
    }
    proc = subprocess.run(
        [
            str(opa_binary),
            "eval",
            "--format",
            "json",
            "--data",
            str(rego_path),
            "--stdin-input",
            package_query,
        ],
        input=json.dumps(input_doc).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    out = json.loads(proc.stdout.decode("utf-8"))
    val = out["result"][0]["expressions"][0]["value"]
    return (
        {int(x) for x in val.get("supported", [])},
        {int(x) for x in val.get("eligible", [])},
        {int(x) for x in val.get("retained_held", [])},
    )
