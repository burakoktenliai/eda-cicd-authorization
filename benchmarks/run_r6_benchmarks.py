#!/usr/bin/env python3
"""Comprehensive Phase 1 Benchmark, Profiling, and Conformance Suite for SPE R6.

Executes six reproducible experiments addressing Reviewer 1 and Reviewer 2:
  Exp 1. R5 Sparse Scaling Anomaly Diagnostic (3-arm factorial decomposition).
  Exp 2. Multi-Topology Scaling & 6-Path Baseline Comparison (EDA v2, Counting-IVM,
         Pull-Memoized, Full Recomputation, OPA v1.0.0 Full Data-Driven, and
         OPA v1.0.0 Hybrid EDA-Indexed Subgraph) with median, IQR, p95, p99, memory,
         and index build cost across Sparse, 4-Tier Hierarchical, and Zipf Power-Law graphs.
  Exp 3. 9-Point Shared-Prerequisite Sweep (0.1% to 100%) and Empirical Crossover Point f*.
  Exp 4. Push-Incremental vs. Pull-Memoized Event-Burst-to-Query Ratio Trade-off.
  Exp 5. Practical CI/CD Operational Value: Measured Ed25519 DSSE Cryptographic Re-Verification
         Avoidance, External Registry/Transparency-Log Budgets, and Blast-Radius Preservation.
  Exp 6. Independent-Oracle Conformance, Dwell/Flicker Safety, and Missing-Dependency
         Fault-Injection Sensitivity Matrix.
"""
from __future__ import annotations

import gc
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import subprocess
import sys
import time
import tracemalloc
from typing import Dict, List, Sequence, Set, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "r5_baseline"))

from eda_v2 import (  # noqa: E402
    ArtifactScope,
    CapabilitySpec,
    DSSEAttestationVerifier,
    EDAv2Engine,
    EvidenceRecord,
    GLOBAL_WILDCARD_SCOPE,
    ObligationSpec,
    RestorationApproval,
    SignerRoleBinding,
    StaleApprovalError,
    create_signed_dsse_statement,
)
from eda_v2.baselines import (  # noqa: E402
    CountingIVMBaseline,
    FullRecomputeBaseline,
    OPARegoServerBaseline,
    PullMemoizedBaseline,
    serialize_policy,
)
from eda_v2.independent_oracle import IndependentSpecificationOracle  # noqa: E402
from eda_v2.opa_resolver import resolve_opa_binary  # noqa: E402
from eda_v2.workloads import (  # noqa: E402
    GeneratedWorkload,
    make_hierarchical_supply_chain_workload,
    make_powerlaw_skewed_workload,
    make_sharing_sweep_policy,
    make_sparse_local_workload,
)
import evidence_auth_engine as r5_mod  # noqa: E402

SEED = 20261209
OPA_BIN = resolve_opa_binary(ROOT, auto_download=True) or (ROOT / "bin" / "opa")
SEC = 1_000_000_000


def dist_stats_us(samples_ns: Sequence[int | float]) -> dict:
    arr = np.asarray(samples_ns, dtype=np.float64) / 1000.0  # nanoseconds -> microseconds
    p25, p50, p75, p95, p99 = np.percentile(arr, [25, 50, 75, 95, 99])
    mean_us = float(np.mean(arr))
    return {
        "n": int(len(arr)),
        "median_us": round(float(p50), 3),
        "iqr_us": round(float(p75 - p25), 3),
        "p25_us": round(float(p25), 3),
        "p75_us": round(float(p75), 3),
        "p95_us": round(float(p95), 3),
        "p99_us": round(float(p99), 3),
        "mean_us": round(mean_us, 3),
        "throughput_eps": round(1_000_000.0 / max(0.001, mean_us), 1),
    }


def collect_host_metadata() -> dict:
    cpu_brand = platform.processor()
    ram_bytes = 0
    if sys.platform == "darwin":
        try:
            cpu_brand = (
                subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"])
                .decode()
                .strip()
            )
            ram_bytes = int(
                subprocess.check_output(["sysctl", "-n", "hw.memsize"]).decode().strip()
            )
        except Exception:
            pass
    opa_ver = "unavailable"
    if OPA_BIN.exists():
        try:
            first_line = (
                subprocess.check_output([str(OPA_BIN), "version"])
                .decode()
                .splitlines()[0]
            )
            opa_ver = first_line.replace("Version:", "").strip()
        except Exception:
            pass
    return {
        "cpu_model": cpu_brand,
        "logical_cores": os.cpu_count(),
        "ram_gb": round(ram_bytes / (1024**3), 2) if ram_bytes else None,
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "opa_version": opa_ver,
        "seed": SEED,
    }


# =============================================================================
# Experiment 1: R5 Sparse Scaling Anomaly Diagnostic (3-Arm Factorial Ablation)
# =============================================================================
def run_exp1_r5_scaling_anomaly() -> List[dict]:
    print("[Exp 1] Running R5 sparse scaling anomaly 3-arm diagnostic...")
    sizes = [100, 1000, 5000, 10000, 20000]
    rows = []
    for nq in sizes:
        rng = random.Random(SEED + nq)
        wl = make_sparse_local_workload(nq, rng, max_events=250)

        # Build equivalent R5 objects
        r5_obs = [
            r5_mod.ObligationRule(tuple(cl.positive for cl in ob.clauses))
            for ob in wl.obligations
        ]
        r5_caps = [r5_mod.CapabilityRule(cap.requires) for cap in wl.capabilities]
        r5_eng = r5_mod.EvidenceAuthorizationEngine(r5_obs, r5_caps, dwell=2)
        all_e = set(wl.initial_valid_evidence)

        # Arm A: R5 original protocol (O(N) snapshot + full_recompute + restore_snapshot per sample)
        r5_state_a = r5_eng.full_state(all_e)
        arm_a_ns = []
        for _, rem in wl.invalidation_events:
            rem_set = set(rem)
            snap = (
                set(r5_state_a.valid),
                tuple(r5_state_a.supported),
                tuple(r5_state_a.eligible),
                frozenset(r5_state_a.held),
                tuple(r5_state_a.stable_counts),
            )
            t0 = time.perf_counter_ns()
            r5_eng.invalidate(r5_state_a, rem_set)
            t1 = time.perf_counter_ns()
            arm_a_ns.append(t1 - t0)
            r5_eng.full_recompute(r5_state_a)
            v, sp, el, he, sc = snap
            r5_state_a.valid = set(v)
            r5_state_a.supported = list(sp)
            r5_state_a.eligible = list(el)
            r5_state_a.held = set(he)
            r5_state_a.stable_counts = list(sc)

        # Arm B: R5 engine (`set[int]` state), O(1) local delta reset, GC paused during sample loop
        r5_state_b = r5_eng.full_state(all_e)
        arm_b_ns = []
        gc_was_enabled = gc.isenabled()
        gc.collect()
        gc.disable()
        try:
            for _, rem in wl.invalidation_events:
                rem_set = set(rem)
                t0 = time.perf_counter_ns()
                stats = r5_eng.invalidate(r5_state_b, rem_set)
                t1 = time.perf_counter_ns()
                arm_b_ns.append(t1 - t0)
                # O(1) local reset without copying 20,000-element hash tables
                r5_eng.restore_evidence(r5_state_b, rem_set)
                for c in stats["withdrawn"]:
                    r5_state_b.held.add(c)
        finally:
            if gc_was_enabled:
                gc.enable()

        # Arm C: EDA v2 core dense-array propagation kernel (without SHA-256 ledger hashing)
        v2_eng = EDAv2Engine(wl.obligations, wl.capabilities, max_evidence_id_hint=wl.n_evidence)
        v2_state_k = v2_eng.new_state(wl.initial_valid_evidence, now_ns=0)
        arm_k_ns = []
        gc.collect()
        gc.disable()
        try:
            for idx, (_, rem) in enumerate(wl.invalidation_events):
                now = (idx + 1) * 2
                t0 = time.perf_counter_ns()
                for eid in rem:
                    v2_state_k.active_flags[eid] = 0
                    v2_state_k.active_set.discard(eid)
                _, _, _, _, _, w_k, _, _ = v2_eng._propagate_evidence_delta(v2_state_k, rem, now)
                t1 = time.perf_counter_ns()
                arm_k_ns.append(t1 - t0)
                for eid in rem:
                    v2_state_k.active_flags[eid] = 1
                    v2_state_k.active_set.add(eid)
                v2_eng._propagate_evidence_delta(v2_state_k, rem, now + 1)
                for c in w_k:
                    v2_state_k.held.add(c)
                    v2_state_k.held_flags[c] = 1
        finally:
            if gc_was_enabled:
                gc.enable()

        # Arm D: EDA v2 full transition (dense array + causal metadata + SHA-256 hash-chained receipt)
        v2_state = v2_eng.new_state(wl.initial_valid_evidence, now_ns=0)
        arm_c_ns = []
        gc.collect()
        gc.disable()
        try:
            for idx, (_, rem) in enumerate(wl.invalidation_events):
                now = (idx + 1) * 2
                t0 = time.perf_counter_ns()
                rec = v2_eng.invalidate_evidence(v2_state, rem, now_ns=now, source_ts_ns=now)
                t1 = time.perf_counter_ns()
                arm_c_ns.append(t1 - t0)
                v2_eng.ingest_evidence(v2_state, rem, now_ns=now + 1)
                for c in rec.withdrawn_capabilities:
                    v2_state.held.add(c)
                    v2_state.held_flags[c] = 1
        finally:
            if gc_was_enabled:
                gc.enable()

        row = {
            "obligations": nq,
            "evidence": wl.n_evidence,
            "capabilities": len(wl.capabilities),
            "r5_original_harness": dist_stats_us(arm_a_ns),
            "r5_set_engine_local_reset": dist_stats_us(arm_b_ns),
            "eda_v2_core_kernel_local_reset": dist_stats_us(arm_k_ns),
            "eda_v2_full_ledger_local_reset": dist_stats_us(arm_c_ns),
        }
        rows.append(row)
        print(
            f"  N={nq:5d} | R5-orig={row['r5_original_harness']['median_us']:5.2f} us | "
            f"R5-local={row['r5_set_engine_local_reset']['median_us']:5.2f} us | "
            f"EDAv2-kernel={row['eda_v2_core_kernel_local_reset']['median_us']:5.2f} us | "
            f"EDAv2-ledger={row['eda_v2_full_ledger_local_reset']['median_us']:5.2f} us"
        )
    return rows


# =============================================================================
# Helper: Index Build Time & Memory Footprint Measurement
# =============================================================================
def measure_build_and_memory(wl: GeneratedWorkload) -> dict:
    out = {}
    for label, builder in [
        (
            "eda_v2",
            lambda: (
                eng := EDAv2Engine(
                    wl.obligations, wl.capabilities, max_evidence_id_hint=wl.n_evidence
                ),
                eng.new_state(wl.initial_valid_evidence, now_ns=0),
            ),
        ),
        (
            "counting_ivm",
            lambda: (
                b := CountingIVMBaseline(wl.obligations, wl.capabilities, wl.n_evidence),
                b.reset_all_valid(wl.initial_valid_evidence),
                b,
            ),
        ),
        (
            "pull_memoized",
            lambda: (
                b := PullMemoizedBaseline(wl.obligations, wl.capabilities, wl.n_evidence),
                b.reset_all_valid(wl.initial_valid_evidence),
                b,
            ),
        ),
        (
            "full_recompute",
            lambda: (
                b := FullRecomputeBaseline(wl.obligations, wl.capabilities, wl.n_evidence),
                b.reset_all_valid(wl.initial_valid_evidence),
                b,
            ),
        ),
    ]:
        gc.collect()
        tracemalloc.start()
        t0 = time.perf_counter_ns()
        keep_alive = builder()
        t1 = time.perf_counter_ns()
        curr_b, peak_b = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        del keep_alive
        out[label] = {
            "build_ms": round((t1 - t0) / 1e6, 3),
            "retained_kb": round(curr_b / 1024.0, 1),
            "peak_kb": round(peak_b / 1024.0, 1),
        }
    return out


# =============================================================================
# Experiment 2: Multi-Topology Scaling & 6-Path Baseline Comparison
# =============================================================================
def run_exp2_topologies_and_baselines() -> dict:
    print("[Exp 2] Running multi-topology scaling & 6-path baseline comparison...")
    sizes = [100, 1000, 5000, 10000]
    topo_builders = [
        ("sparse_local", make_sparse_local_workload),
        ("hierarchical_supply_chain", make_hierarchical_supply_chain_workload),
        ("powerlaw_skewed", make_powerlaw_skewed_workload),
    ]

    opa_srv = OPARegoServerBaseline(OPA_BIN)
    opa_srv.start()
    all_results = []
    tier_breakdown_10k = {}
    conformance_checks = 0

    try:
        for topo_name, builder_fn in topo_builders:
            for nq in sizes:
                rng = random.Random(SEED + hash(topo_name) % 10000 + nq)
                wl = builder_fn(nq, rng, max_events=240)
                mem_build = measure_build_and_memory(wl)

                eng = EDAv2Engine(
                    wl.obligations, wl.capabilities, max_evidence_id_hint=wl.n_evidence
                )
                ivm = CountingIVMBaseline(wl.obligations, wl.capabilities, wl.n_evidence)
                pull = PullMemoizedBaseline(wl.obligations, wl.capabilities, wl.n_evidence)
                full = FullRecomputeBaseline(wl.obligations, wl.capabilities, wl.n_evidence)

                init_ev = wl.initial_valid_evidence
                st = eng.new_state(init_ev, now_ns=0)
                full_held = set(st.held)
                ivm.reset_all_valid(init_ev, full_held)
                pull.reset_all_valid(init_ev, full_held)
                full.reset_all_valid(init_ev, full_held)

                eda_ns, ivm_ns, pull_ns, full_ns = [], [], [], []
                cand_qs, reached_cs, withdrawn_cnts = [], [], []
                tier_samples: Dict[str, Dict[str, list]] = {}

                for idx, (tier_label, rem) in enumerate(wl.invalidation_events):
                    now = (idx + 1) * 2
                    # 1. EDA v2
                    t0 = time.perf_counter_ns()
                    rec = eng.invalidate_evidence(st, rem, now_ns=now, source_ts_ns=now)
                    t1 = time.perf_counter_ns()
                    dt_eda = t1 - t0

                    # 2. Counting-IVM
                    t0 = time.perf_counter_ns()
                    w_ivm = ivm.apply_delta(removed_eids=rem)
                    t1 = time.perf_counter_ns()
                    dt_ivm = t1 - t0

                    # 3. Pull-Memoized (dirty mark + materialize affected held)
                    t0 = time.perf_counter_ns()
                    pull.mark_invalidated(rem)
                    w_pull = pull.sync_held_and_materialize()
                    t1 = time.perf_counter_ns()
                    dt_pull = t1 - t0

                    # 4. Full Recomputation
                    t0 = time.perf_counter_ns()
                    w_full = full.invalidate(rem)
                    t1 = time.perf_counter_ns()
                    dt_full = t1 - t0

                    # Exact 4-way semantic assertion on every single event!
                    assert set(rec.withdrawn_capabilities) == w_ivm == w_pull == w_full
                    assert st.held == ivm.held == pull.held == full.held
                    conformance_checks += 1

                    eda_ns.append(dt_eda)
                    ivm_ns.append(dt_ivm)
                    pull_ns.append(dt_pull)
                    full_ns.append(dt_full)
                    cand_qs.append(rec.candidate_obligations)
                    reached_cs.append(rec.reached_capabilities)
                    withdrawn_cnts.append(len(rec.withdrawn_capabilities))

                    bucket = tier_samples.setdefault(
                        tier_label,
                        {"eda_ns": [], "full_ns": [], "cand_q": [], "withdrawn": []},
                    )
                    bucket["eda_ns"].append(dt_eda)
                    bucket["full_ns"].append(dt_full)
                    bucket["cand_q"].append(rec.candidate_obligations)
                    bucket["withdrawn"].append(len(rec.withdrawn_capabilities))

                    # Local O(1) reset of all 4 in-memory engines for next independent trial
                    eng.ingest_evidence(st, rem, now_ns=now + 1)
                    for c in rec.withdrawn_capabilities:
                        st.held.add(c)
                        st.held_flags[c] = 1
                    ivm.apply_delta(added_eids=rem)
                    ivm.held.update(w_ivm)
                    pull.reset_all_valid(init_ev, full_held) if len(rem) > 50 else None
                    if len(rem) <= 50:
                        # Fast local reset for pull & full
                        for e in rem:
                            pull.active_flags[e] = 1
                            pull.active_set.add(e)
                            for q in pull.rev_e.get(e, ()):
                                pull.memo_q[q] = True
                                pull.dirty_q[q] = 0
                                for c in pull.rev_q[q]:
                                    pull.memo_c[c] = True
                                    pull.dirty_c[c] = 0
                        pull.dirty_cap_set.clear()
                        pull.held.update(w_pull)
                    for e in rem:
                        full.active_flags[e] = 1
                        full.active_set.add(e)
                    full.held.update(w_full)

                # 5 & 6. Real CNCF OPA v1.0.0 Server: Full Data-Driven vs Hybrid EDA-Subgraph
                pol_spec = serialize_policy(wl.obligations, wl.capabilities)
                opa_load_ms = opa_srv.load_policy_and_evidence(pol_spec, init_ev, full_held)
                mem_build["opa_v1_server"] = {"build_ms": round(opa_load_ms, 3)}
                n_opa_trials = 30 if nq >= 5000 else 50
                opa_subset = wl.invalidation_events[:n_opa_trials]

                opa_full_ns, opa_sub_ns = [], []
                for _, rem in opa_subset:
                    t0 = time.perf_counter_ns()
                    w_opa_full = opa_srv.invalidate_and_evaluate(rem)
                    t1 = time.perf_counter_ns()
                    opa_full_ns.append(t1 - t0)
                    opa_srv.restore_evidence_only(rem, full_held)

                    t0 = time.perf_counter_ns()
                    w_opa_sub = opa_srv.invalidate_and_evaluate_subgraph(
                        rem, eng.rev_evidence, eng.rev_obligation
                    )
                    t1 = time.perf_counter_ns()
                    opa_sub_ns.append(t1 - t0)
                    opa_srv.restore_evidence_only(rem, full_held)

                    assert w_opa_full == w_opa_sub
                    conformance_checks += 1

                if topo_name == "hierarchical_supply_chain" and nq == 10000:
                    total_held = max(1, len(full_held))
                    for t_lbl, b_data in sorted(tier_samples.items()):
                        med_w = float(np.median(b_data["withdrawn"]))
                        tier_breakdown_10k[t_lbl] = {
                            "events": len(b_data["eda_ns"]),
                            "cand_q_median": float(np.median(b_data["cand_q"])),
                            "withdrawn_median": med_w,
                            "preserved_held_pct": round(100.0 * (1.0 - med_w / total_held), 3),
                            "eda_v2": dist_stats_us(b_data["eda_ns"]),
                            "full_recompute": dist_stats_us(b_data["full_ns"]),
                        }

                eda_stats = dist_stats_us(eda_ns)
                full_stats = dist_stats_us(full_ns)
                opa_full_stats = dist_stats_us(opa_full_ns)
                opa_sub_stats = dist_stats_us(opa_sub_ns)

                entry = {
                    "topology": topo_name,
                    "obligations": nq,
                    "evidence": wl.n_evidence,
                    "capabilities": len(wl.capabilities),
                    "cand_q_median": round(float(np.median(cand_qs)), 2),
                    "cand_q_p95": round(float(np.percentile(cand_qs, 95)), 2),
                    "cand_q_max": int(max(cand_qs)),
                    "reached_c_median": round(float(np.median(reached_cs)), 2),
                    "reached_c_p95": round(float(np.percentile(reached_cs, 95)), 2),
                    "withdrawn_median": round(float(np.median(withdrawn_cnts)), 2),
                    "build_and_memory": mem_build,
                    "latencies": {
                        "eda_v2": eda_stats,
                        "counting_ivm": dist_stats_us(ivm_ns),
                        "pull_memoized": dist_stats_us(pull_ns),
                        "full_recompute": full_stats,
                        "opa_v1_full": opa_full_stats,
                        "opa_v1_eda_subgraph": opa_sub_stats,
                    },
                    "speedup_vs_full_median": round(
                        full_stats["median_us"] / max(0.001, eda_stats["median_us"]), 2
                    ),
                    "speedup_vs_opa_full_median": round(
                        opa_full_stats["median_us"] / max(0.001, eda_stats["median_us"]), 1
                    ),
                    "opa_subgraph_speedup_over_opa_full": round(
                        opa_full_stats["median_us"] / max(0.001, opa_sub_stats["median_us"]), 2
                    ),
                }
                all_results.append(entry)
                print(
                    f"  [{topo_name:25s}] N={nq:5d} | candQ(med/p95)={entry['cand_q_median']:5.1f}/{entry['cand_q_p95']:6.1f} | "
                    f"EDAv2={eda_stats['median_us']:6.2f} us (p99={eda_stats['p99_us']:6.2f}) | "
                    f"IVM={entry['latencies']['counting_ivm']['median_us']:6.2f} us | "
                    f"Full={full_stats['median_us']:7.1f} us | "
                    f"OPA-Full={opa_full_stats['median_us']/1000.0:6.2f} ms | "
                    f"OPA-Sub={opa_sub_stats['median_us']/1000.0:5.2f} ms"
                )
    finally:
        opa_srv.stop()

    return {
        "series": all_results,
        "hierarchical_10k_tier_breakdown": tier_breakdown_10k,
        "cross_engine_conformance_checks": conformance_checks,
    }


# =============================================================================
# Experiment 3: 9-Point Sharing Sweep & Empirical Crossover Point f*
# =============================================================================
def run_exp3_sharing_sweep() -> dict:
    print("[Exp 3] Running 9-point shared-prerequisite sweep at N=10,000...")
    nq = 10000
    fractions = [0.001, 0.01, 0.05, 0.10, 0.25, 0.50, 0.75, 0.90, 1.00]
    sweep_rows = []

    for frac in fractions:
        eda_ns, ivm_ns, pull_ns, full_ns = [], [], [], []
        cand_q_val = 0
        reached_c_vals = []
        # 5 independent randomized graph placements x 20 timed runs = 100 runs per sharing level
        for sub in range(5):
            rng = random.Random(SEED + int(frac * 100000) + sub)
            ne, obs, caps, g_eid, k_shared = make_sharing_sweep_policy(nq, frac, rng)
            cand_q_val = k_shared

            eng = EDAv2Engine(obs, caps, max_evidence_id_hint=ne)
            ivm = CountingIVMBaseline(obs, caps, ne)
            pull = PullMemoizedBaseline(obs, caps, ne)
            full = FullRecomputeBaseline(obs, caps, ne)

            all_e = list(range(ne))
            st = eng.new_state(all_e, now_ns=0)
            init_held = set(st.held)
            ivm.reset_all_valid(all_e, init_held)
            pull.reset_all_valid(all_e, init_held)
            full.reset_all_valid(all_e, init_held)

            for r_i in range(20):
                now = (r_i + 1) * 2
                t0 = time.perf_counter_ns()
                rec = eng.invalidate_evidence(st, [g_eid], now_ns=now, source_ts_ns=now)
                t1 = time.perf_counter_ns()
                eda_ns.append(t1 - t0)
                reached_c_vals.append(rec.reached_capabilities)

                t0 = time.perf_counter_ns()
                w_ivm = ivm.apply_delta(removed_eids=[g_eid])
                t1 = time.perf_counter_ns()
                ivm_ns.append(t1 - t0)

                t0 = time.perf_counter_ns()
                pull.mark_invalidated([g_eid])
                w_pull = pull.sync_held_and_materialize()
                t1 = time.perf_counter_ns()
                pull_ns.append(t1 - t0)

                t0 = time.perf_counter_ns()
                w_full = full.invalidate([g_eid])
                t1 = time.perf_counter_ns()
                full_ns.append(t1 - t0)

                assert set(rec.withdrawn_capabilities) == w_ivm == w_pull == w_full

                # Reset
                eng.ingest_evidence(st, [g_eid], now_ns=now + 1)
                for c in rec.withdrawn_capabilities:
                    st.held.add(c)
                    st.held_flags[c] = 1
                ivm.apply_delta(added_eids=[g_eid])
                ivm.held.update(w_ivm)
                pull.reset_all_valid(all_e, init_held)
                full.active_flags[g_eid] = 1
                full.active_set.add(g_eid)
                full.held.update(w_full)

        eda_st = dist_stats_us(eda_ns)
        full_st = dist_stats_us(full_ns)
        ratio = round(full_st["median_us"] / max(0.001, eda_st["median_us"]), 3)
        row = {
            "shared_fraction": frac,
            "shared_pct": round(frac * 100.0, 2),
            "candidate_obligations": cand_q_val,
            "reached_capabilities_median": int(np.median(reached_c_vals)),
            "eda_v2": eda_st,
            "counting_ivm": dist_stats_us(ivm_ns),
            "pull_memoized": dist_stats_us(pull_ns),
            "full_recompute": full_st,
            "speedup_full_over_eda": ratio,
        }
        sweep_rows.append(row)
        print(
            f"  share={row['shared_pct']:6.2f}% (Q={cand_q_val:5d}) | "
            f"EDAv2={eda_st['median_us']:7.1f} us | IVM={row['counting_ivm']['median_us']:7.1f} us | "
            f"Full={full_st['median_us']:7.1f} us | ratio={ratio:6.2f}x"
        )

    # Interpolate empirical crossover fraction f* where speedup_full_over_eda crosses 1.0
    crossover_fraction = None
    for i in range(len(sweep_rows) - 1):
        r0, r1 = sweep_rows[i]["speedup_full_over_eda"], sweep_rows[i + 1]["speedup_full_over_eda"]
        f0, f1 = sweep_rows[i]["shared_fraction"], sweep_rows[i + 1]["shared_fraction"]
        if r0 >= 1.0 >= r1 and r0 != r1:
            crossover_fraction = round(f0 + (1.0 - r0) * (f1 - f0) / (r1 - r0), 4)
            break

    print(f"  -> Empirical EDA v2 vs Full Recomputation crossover fraction f* = {crossover_fraction}")
    return {
        "obligations": nq,
        "sweep": sweep_rows,
        "empirical_crossover_fraction": crossover_fraction,
    }


# =============================================================================
# Experiment 4: Push-Incremental vs Pull-Memoized Event-Burst Trade-off
# =============================================================================
def run_exp4_push_vs_pull_bursts() -> List[dict]:
    print("[Exp 4] Running Push-Incremental vs Pull-Memoized burst ratio trade-off...")
    nq = 10000
    rng = random.Random(SEED + 404)
    wl = make_sparse_local_workload(nq, rng, max_events=400)
    eng = EDAv2Engine(wl.obligations, wl.capabilities, max_evidence_id_hint=wl.n_evidence)
    pull = PullMemoizedBaseline(wl.obligations, wl.capabilities, wl.n_evidence)
    init_ev = wl.initial_valid_evidence
    n_caps = len(wl.capabilities)

    rows = []
    # In a write-heavy CI/CD stream where B evidence updates arrive per single gate query (k=3 capabilities checked)
    for burst_size in [1, 5, 20, 50]:
        push_total_ns, pull_total_ns, push_query_ns, pull_query_ns = [], [], [], []
        for trial in range(40):
            batch = [
                wl.invalidation_events[(trial * burst_size + j) % len(wl.invalidation_events)][1]
                for j in range(burst_size)
            ]
            queried_caps = [(trial * 17 + j * 31) % n_caps for j in range(3)]

            st = eng.new_state(init_ev, now_ns=0)
            t0 = time.perf_counter_ns()
            for j, rem in enumerate(batch):
                eng.invalidate_evidence(st, rem, now_ns=j + 1, source_ts_ns=j + 1)
            tq0 = time.perf_counter_ns()
            for c in queried_caps:
                eng.authorize_action(st, c, GLOBAL_WILDCARD_SCOPE, now_ns=burst_size + 2)
            t1 = time.perf_counter_ns()
            push_total_ns.append(t1 - t0)
            push_query_ns.append(t1 - tq0)

            pull.reset_all_valid(init_ev)
            t0 = time.perf_counter_ns()
            for rem in batch:
                pull.mark_invalidated(rem)
            tq0 = time.perf_counter_ns()
            for c in queried_caps:
                pull.query_capability_eligible(c)
            t1 = time.perf_counter_ns()
            pull_total_ns.append(t1 - t0)
            pull_query_ns.append(t1 - tq0)

        rows.append(
            {
                "events_per_query_burst": burst_size,
                "queried_capabilities": 3,
                "eda_v2_push_total": dist_stats_us(push_total_ns),
                "eda_v2_gate_query_only": dist_stats_us(push_query_ns),
                "pull_memoized_lazy_total": dist_stats_us(pull_total_ns),
                "pull_memoized_gate_query_only": dist_stats_us(pull_query_ns),
            }
        )
    return rows


# =============================================================================
# Experiment 5: Practical CI/CD Operational Value (Crypto Re-Verification & Blast Radius)
# =============================================================================
def run_exp5_practical_cicd_value() -> dict:
    print("[Exp 5] Measuring full role-bound DSSEv1 verification & modeled operational cost budgets...")
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    bench_scope = ArtifactScope(
        pipeline_id="ghcr.io/org/orders-service",
        environment="production",
        commit_sha="9f8e7d6c5b4a3210",
        artifact_digest="sha256:" + "a" * 64,
    )
    signed_envelope = create_signed_dsse_statement(
        key_id="github-actions-oidc-builder",
        private_key=priv,
        evidence_id=2,
        evidence_kind="slsa_build_provenance",
        predicate_type="https://slsa.dev/provenance/v1",
        scope=bench_scope,
        issued_at_ns=1_000_000_000,
        expires_at_ns=601_000_000_000,
    )
    verifier = DSSEAttestationVerifier.from_role_bindings(
        [
            SignerRoleBinding(
                key_id="github-actions-oidc-builder",
                public_key=pub,
                allowed_evidence_ids=frozenset({2}),
                allowed_evidence_kinds=frozenset({"slsa_build_provenance"}),
                allowed_predicate_types=frozenset({"https://slsa.dev/provenance/v1"}),
                max_scope=ArtifactScope("ghcr.io/org/orders-service", "production", "*", "*"),
                allow_wildcard_digest=False,
            )
        ],
        canonical_channels={"slsa_build_provenance": 2},
    )

    # 1) Measure full end-to-end DSSEv1 + Base64 + PAE + Ed25519 + SignerRoleBinding + JSON + SHA-256 pipeline
    full_dsse_samples_ns = []
    for _ in range(1500):
        t0 = time.perf_counter_ns()
        rec_out = verifier.verify_and_extract(signed_envelope)
        t1 = time.perf_counter_ns()
        assert rec_out.evidence_id == 2
        full_dsse_samples_ns.append(t1 - t0)
    full_dsse_stats = dist_stats_us(full_dsse_samples_ns)
    full_dsse_us = full_dsse_stats["median_us"]

    # 2) Measure raw Ed25519 + SHA-256 primitive alone for component decomposition
    sample_statement = json.dumps(signed_envelope, sort_keys=True).encode("utf-8")
    raw_sig = priv.sign(sample_statement)
    raw_samples_ns = []
    for _ in range(1500):
        t0 = time.perf_counter_ns()
        _ = hashlib.sha256(sample_statement).hexdigest()
        pub.verify(raw_sig, sample_statement)
        t1 = time.perf_counter_ns()
        raw_samples_ns.append(t1 - t0)
    raw_crypto_stats = dist_stats_us(raw_samples_ns)

    # Evaluate obligation reevaluation avoidance & modeled cost profiles across all 3 topologies at N=10,000
    nq = 10000
    topo_operational = []
    for topo_name, builder_fn in [
        ("sparse_local", make_sparse_local_workload),
        ("hierarchical_supply_chain", make_hierarchical_supply_chain_workload),
        ("powerlaw_skewed", make_powerlaw_skewed_workload),
    ]:
        rng = random.Random(SEED + 505)
        wl = builder_fn(nq, rng, max_events=200)
        eng = EDAv2Engine(wl.obligations, wl.capabilities, max_evidence_id_hint=wl.n_evidence)
        st = eng.new_state(wl.initial_valid_evidence, now_ns=0)
        total_caps = len(st.held)

        cand_qs, withdrawn_cs = [], []
        for idx, (_, rem) in enumerate(wl.invalidation_events):
            now = (idx + 1) * 2
            rec = eng.invalidate_evidence(st, rem, now_ns=now, source_ts_ns=now)
            cand_qs.append(rec.candidate_obligations)
            withdrawn_cs.append(len(rec.withdrawn_capabilities))
            eng.ingest_evidence(st, rem, now_ns=now + 1)
            for c in rec.withdrawn_capabilities:
                st.held.add(c)
                st.held_flags[c] = 1

        med_cand_q = float(np.median(cand_qs))
        p95_cand_q = float(np.percentile(cand_qs, 95))
        med_withdrawn = float(np.median(withdrawn_cs))
        preserved_pct = round(100.0 * (total_caps - med_withdrawn) / max(1, total_caps), 3)

        topo_operational.append(
            {
                "topology": topo_name,
                "obligations": nq,
                "capabilities": total_caps,
                "rechecked_obligations_median": med_cand_q,
                "rechecked_obligations_p95": round(p95_cand_q, 1),
                "avoided_obligation_reevaluations_median_pct": round(
                    100.0 * (1.0 - med_cand_q / nq), 3
                ),
                "withdrawn_capabilities_median": med_withdrawn,
                "unrelated_capabilities_preserved_median_pct": preserved_pct,
                "global_freeze_preserved_pct": 0.0,
                "per_event_verification_budget_ms": {
                    "measured_local_full_dsse_incremental_ms": round(
                        med_cand_q * full_dsse_us / 1000.0, 3
                    ),
                    "measured_local_full_dsse_full_ms": round(nq * full_dsse_us / 1000.0, 2),
                    "modeled_vpc_cache_2ms_incremental_ms": round(med_cand_q * 2.0, 2),
                    "modeled_vpc_cache_2ms_full_ms": round(nq * 2.0, 1),
                    "modeled_remote_transparency_log_15ms_incremental_ms": round(
                        med_cand_q * 15.0, 2
                    ),
                    "modeled_remote_transparency_log_15ms_full_ms": round(nq * 15.0, 1),
                },
            }
        )

    return {
        "measured_full_dsse_role_bound_verify_us": full_dsse_stats,
        "measured_raw_ed25519_sha256_us": raw_crypto_stats,
        "external_cost_model_assumptions_ms": {
            "vpc_attestation_cache_ms_per_obligation": 2.0,
            "remote_transparency_or_registry_ms_per_obligation": 15.0,
            "methodology_note": (
                "Local full-DSSE verification latency is measured directly over 1,500 signed in-toto/DSSEv1 "
                "envelopes; VPC-cache (2 ms) and remote registry/transparency-log (15 ms) budgets are analytical "
                "cost models multiplying measured obligation reevaluation counts by assumed per-check I/O latency."
            ),
        },
        "topology_operational_impact_10k": topo_operational,
    }


# =============================================================================
# Experiment 6: Independent-Oracle Conformance, Flicker/Dwell & Fault Injection
# =============================================================================
def run_exp6_conformance_and_fault_injection() -> dict:
    print("[Exp 6] Running independent-oracle conformance, 10k dwell/flicker & fault-injection sweep...")
    rng = random.Random(SEED + 606)

    # Part A: 3,000 independent-oracle checks with partial held sets across all 3 topologies
    oracle_checks = 0
    oracle_mismatches = 0
    over_revocations = 0
    under_revocations = 0

    for topo_fn in (
        make_sparse_local_workload,
        make_hierarchical_supply_chain_workload,
        make_powerlaw_skewed_workload,
    ):
        wl = topo_fn(400, rng, max_events=200)
        pol = serialize_policy(wl.obligations, wl.capabilities, dwell_ns=10 * SEC)
        eng = EDAv2Engine(wl.obligations, wl.capabilities, dwell_ns=10 * SEC, max_evidence_id_hint=wl.n_evidence)

        for trial in range(1000):
            st = eng.new_state(wl.initial_valid_evidence, now_ns=0)
            partial_held = {c for c in st.held if rng.random() < 0.6}
            st = eng.new_state(wl.initial_valid_evidence, initial_held=partial_held, now_ns=0)

            oracle = IndependentSpecificationOracle(pol)
            oracle.initialize(
                [
                    {
                        "evidence_id": r.evidence_id,
                        "kind": r.kind,
                        "scope": r.scope.to_dict(),
                        "issued_at_ns": r.issued_at_ns,
                        "expires_at_ns": r.expires_at_ns,
                        "source_ts_ns": r.source_ts_ns,
                        "payload_digest": r.payload_digest,
                    }
                    for r in st.records.values()
                ],
                target_scope=GLOBAL_WILDCARD_SCOPE.to_dict(),
                initial_held=partial_held,
                now_ns=0,
            )
            _, rem = wl.invalidation_events[trial % len(wl.invalidation_events)]
            eng.invalidate_evidence(st, rem, now_ns=10, source_ts_ns=10)
            oracle.step_invalidate(list(rem), now_ns=10, source_ts_ns=10)

            ok, _ = oracle.compare_with_engine_snapshot(
                engine_supported=st.supported, engine_eligible=st.eligible, engine_held=st.held
            )
            oracle_checks += 1
            if not ok:
                oracle_mismatches += 1
            over_revocations += len(oracle.held - st.held)
            under_revocations += len(st.held - oracle.held)

    # Part B: 10,000 recovery + mid-dwell flicker + stale-approval episodes
    wl_r = make_hierarchical_supply_chain_workload(500, rng, max_events=250)
    eng_r = EDAv2Engine(wl_r.obligations, wl_r.capabilities, dwell_ns=30 * SEC, max_evidence_id_hint=wl_r.n_evidence)
    episodes = 10000
    auto_grants = 0
    premature_grants = 0
    flicker_bypass_grants = 0
    stale_preflicker_accepted = 0
    valid_post_dwell_grants = 0

    base_st = eng_r.new_state(wl_r.initial_valid_evidence, now_ns=0)
    full_init_held = set(base_st.held)

    for ep in range(episodes):
        _, rem = wl_r.invalidation_events[ep % len(wl_r.invalidation_events)]
        t_base = ep * 200 * SEC + 10 * SEC
        rec_inv = eng_r.invalidate_evidence(base_st, rem, now_ns=t_base, source_ts_ns=t_base)
        lost = set(rec_inv.withdrawn_capabilities)
        after_loss_held = set(base_st.held)

        # Recover at t_base + 5s
        rec_ing = eng_r.ingest_evidence(base_st, rem, now_ns=t_base + 5 * SEC)
        auto_grants += len(base_st.held - after_loss_held)

        if lost:
            # 1) Attempt premature explicit restore at +20s (< 30s dwell)
            tok_early = RestorationApproval(
                f"early_{ep}", "ops", frozenset(lost), GLOBAL_WILDCARD_SCOPE, t_base + 6 * SEC, t_base + 150 * SEC
            )
            r_early = eng_r.explicit_restore(base_st, tok_early, now_ns=t_base + 25 * SEC)
            premature_grants += len(r_early.granted_capabilities)

            # 2) On every 5th episode, inject a mid-dwell flicker at +28s -> +29s!
            if ep % 5 == 0:
                pre_flicker_tok = RestorationApproval(
                    f"preflick_{ep}", "ops", frozenset(lost), GLOBAL_WILDCARD_SCOPE, t_base + 10 * SEC, t_base + 150 * SEC
                )
                eng_r.invalidate_evidence(base_st, rem, now_ns=t_base + 28 * SEC, source_ts_ns=t_base + 28 * SEC)
                eng_r.ingest_evidence(base_st, rem, now_ns=t_base + 29 * SEC)

                # Pre-flicker token MUST be rejected as stale!
                try:
                    eng_r.explicit_restore(base_st, pre_flicker_tok, now_ns=t_base + 70 * SEC)
                    stale_preflicker_accepted += 1
                except StaleApprovalError:
                    pass

                # Fresh token at +45s (only 16s after +29s flicker, though 40s after initial +5s!) MUST grant 0
                tok_mid = RestorationApproval(
                    f"postflick_early_{ep}", "ops", frozenset(lost), GLOBAL_WILDCARD_SCOPE, t_base + 30 * SEC, t_base + 150 * SEC
                )
                r_mid = eng_r.explicit_restore(base_st, tok_mid, now_ns=t_base + 45 * SEC)
                flicker_bypass_grants += len(r_mid.granted_capabilities)

                # Fresh token at +60s (31s uninterrupted dwell since +29s) MUST succeed
                tok_ok = RestorationApproval(
                    f"ok_{ep}", "ops", frozenset(lost), GLOBAL_WILDCARD_SCOPE, t_base + 31 * SEC, t_base + 150 * SEC
                )
                r_ok = eng_r.explicit_restore(base_st, tok_ok, now_ns=t_base + 60 * SEC)
                valid_post_dwell_grants += len(r_ok.granted_capabilities)
            else:
                tok_ok = RestorationApproval(
                    f"ok_{ep}", "ops", frozenset(lost), GLOBAL_WILDCARD_SCOPE, t_base + 6 * SEC, t_base + 150 * SEC
                )
                r_ok = eng_r.explicit_restore(base_st, tok_ok, now_ns=t_base + 36 * SEC)
                valid_post_dwell_grants += len(r_ok.granted_capabilities)

        assert base_st.held == full_init_held

    # Part C: Missing-RevE Dependency Fault-Injection Sensitivity Sweep (0% to 50% dropped edges)
    fault_rows = []
    wl_f = make_hierarchical_supply_chain_workload(500, rng, max_events=300)
    pol_f = serialize_policy(wl_f.obligations, wl_f.capabilities)
    for drop_frac in [0.0, 0.01, 0.05, 0.10, 0.25, 0.50]:
        eng_f = EDAv2Engine(wl_f.obligations, wl_f.capabilities, max_evidence_id_hint=wl_f.n_evidence)
        all_edges = [
            (e, q) for e, qs in eng_f.rev_evidence.items() for q in qs
        ]
        n_drop = int(round(len(all_edges) * drop_frac))
        dropped = set(rng.sample(all_edges, n_drop)) if n_drop > 0 else set()
        if dropped:
            corrupted_rev: Dict[int, Tuple[int, ...]] = {}
            for e, qs in eng_f.rev_evidence.items():
                kept = tuple(q for q in qs if (e, q) not in dropped)
                if kept:
                    corrupted_rev[e] = kept
            eng_f.rev_evidence = corrupted_rev

        audit_ok, audit_issues = eng_f.verify_index_completeness()
        silent_under_revocation_events = 0
        fallback_under_revocation_events = 0

        for idx, (_, rem) in enumerate(wl_f.invalidation_events):
            st_bad = eng_f.new_state(wl_f.initial_valid_evidence, now_ns=0)
            oracle = IndependentSpecificationOracle(pol_f)
            oracle.initialize(
                [
                    {
                        "evidence_id": r.evidence_id,
                        "kind": r.kind,
                        "scope": r.scope.to_dict(),
                        "issued_at_ns": r.issued_at_ns,
                        "expires_at_ns": r.expires_at_ns,
                        "source_ts_ns": r.source_ts_ns,
                        "payload_digest": r.payload_digest,
                    }
                    for r in st_bad.records.values()
                ],
                target_scope=GLOBAL_WILDCARD_SCOPE.to_dict(),
                initial_held=None,
                now_ns=0,
            )
            eng_f.invalidate_evidence(st_bad, rem, now_ns=10, source_ts_ns=10)
            oracle.step_invalidate(list(rem), now_ns=10, source_ts_ns=10)
            if st_bad.held - oracle.held:
                silent_under_revocation_events += 1

            # Verify fallback repairs 100% of injected index faults
            st_fb = eng_f.new_state(wl_f.initial_valid_evidence, now_ns=0)
            eng_f.invalidate_evidence(st_fb, rem, now_ns=10, source_ts_ns=10, force_full_fallback=True)
            if st_fb.held - oracle.held:
                fallback_under_revocation_events += 1

        fault_rows.append(
            {
                "omitted_rev_e_pct": round(drop_frac * 100.0, 1),
                "total_rev_e_edges": len(all_edges),
                "dropped_edges": n_drop,
                "static_verifier_detected_all": (len(audit_issues) == n_drop),
                "events_tested": len(wl_f.invalidation_events),
                "unsafe_retention_events_without_audit": silent_under_revocation_events,
                "unsafe_retention_rate_pct": round(
                    100.0 * silent_under_revocation_events / len(wl_f.invalidation_events), 2
                ),
                "unsafe_retention_events_with_fallback": fallback_under_revocation_events,
            }
        )

    return {
        "independent_oracle_partial_held": {
            "checks": oracle_checks,
            "mismatches": oracle_mismatches,
            "over_revocations": over_revocations,
            "under_revocations": under_revocations,
        },
        "restoration_and_flicker_10k": {
            "episodes": episodes,
            "flicker_episodes": episodes // 5,
            "automatic_regrants": auto_grants,
            "premature_explicit_grants": premature_grants,
            "flicker_bypass_grants": flicker_bypass_grants,
            "stale_preflicker_approvals_accepted": stale_preflicker_accepted,
            "valid_post_dwell_grants": valid_post_dwell_grants,
        },
        "fault_injection_missing_rev_e": fault_rows,
    }


def main(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    t_start = time.monotonic()
    meta = collect_host_metadata()
    exp1 = run_exp1_r5_scaling_anomaly()
    exp2 = run_exp2_topologies_and_baselines()
    exp3 = run_exp3_sharing_sweep()
    exp4 = run_exp4_push_vs_pull_bursts()
    exp5 = run_exp5_practical_cicd_value()
    exp6 = run_exp6_conformance_and_fault_injection()

    payload = {
        "schema": "EDA-R6-Phase1-Benchmarks-v2",
        "elapsed_wall_seconds": round(time.monotonic() - t_start, 2),
        "environment": meta,
        "exp1_r5_scaling_anomaly_diagnostic": exp1,
        "exp2_multi_topology_and_baselines": exp2,
        "exp3_sharing_sweep_and_crossover": exp3,
        "exp4_push_vs_pull_burst_tradeoff": exp4,
        "exp5_practical_cicd_operational_value": exp5,
        "exp6_conformance_flicker_and_fault_injection": exp6,
    }
    out_file = out_dir / "r6_phase1_results.json"
    out_file.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(f"\n[DONE] Saved complete Phase 1 benchmark artifact to {out_file} in {payload['elapsed_wall_seconds']}s")


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else (ROOT / "results")
    main(target)
