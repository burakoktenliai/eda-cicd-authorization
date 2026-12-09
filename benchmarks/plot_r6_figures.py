#!/usr/bin/env python3
"""Generate publication-quality vector (.pdf) and raster (.png) figures for SPE R6.

Produces:
  1. Fig1_architecture_v2.{pdf,png}        - Corrected dual-path architecture separating
                                             automatic narrowing from dwell-gated widening.
  2. Fig2_multi_topology_scaling.{pdf,png} - 3-panel scaling & 6-engine baseline comparison
                                             across Sparse, Hierarchical, and Zipf graphs.
  3. Fig3_crossover_and_anomaly.{pdf,png}  - 2-panel empirical sharing-sweep crossover (f*)
                                             and R5 sparse scaling-anomaly decomposition.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.patches as mpatches
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
import matplotlib.pyplot as plt
import numpy as np


plt.rcParams.update(
    {
        "font.family": "sans-serif",
        "font.size": 9.5,
        "axes.titlesize": 10.5,
        "axes.labelsize": 9.5,
        "legend.fontsize": 8.2,
        "xtick.labelsize": 8.5,
        "ytick.labelsize": 8.5,
    }
)


def draw_fig1_architecture(out_dir: Path) -> None:
    fig, ax = plt.subplots(figsize=(10.2, 5.4))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 56)
    ax.axis("off")

    def box(x, y, w, h, text, fc="#F8FAFC", ec="#1E293B", lw=1.4, fontsize=9.0, bold=False):
        p = FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.5,rounding_size=1.2",
            facecolor=fc,
            edgecolor=ec,
            linewidth=lw,
        )
        ax.add_patch(p)
        ax.text(
            x + w / 2,
            y + h / 2,
            text,
            ha="center",
            va="center",
            fontsize=fontsize,
            fontweight="bold" if bold else "normal",
            color="#0F172A",
        )

    def arrow(x1, y1, x2, y2, color="#1E293B", lw=1.5, ls="-", label="", lx=0, ly=0, rad=0.0):
        arr = FancyArrowPatch(
            (x1, y1),
            (x2, y2),
            arrowstyle="-|>,head_length=5.5,head_width=3.2",
            connectionstyle=f"arc3,rad={rad}",
            color=color,
            linewidth=lw,
            linestyle=ls,
        )
        ax.add_patch(arr)
        if label:
            ax.text(
                lx,
                ly,
                label,
                ha="center",
                va="center",
                fontsize=7.9,
                color=color,
                fontweight="bold",
                bbox=dict(boxstyle="round,pad=0.18", facecolor="white", edgecolor="none", alpha=0.88),
            )

    # Title banner
    ax.text(
        50,
        53.5,
        "EDA v2 State-Transition Architecture: Disjoint Narrowing and Gated Widening Paths",
        ha="center",
        va="center",
        fontsize=11.2,
        fontweight="bold",
        color="#0F172A",
    )

    # Middle Structural Invariant Layer
    box(3, 25, 19, 10, "Scoped Evidence\nRecords V(τ, σ)\n[Digest · Env · TTL]", fc="#EFF6FF", ec="#1D4ED8", bold=True)
    box(28, 25, 19, 10, "Obligation Support\nSup[q]\n[DNF · Neg · Quorum]", fc="#EFF6FF", ec="#1D4ED8")
    box(53, 25, 19, 10, "Capability Eligibility\nElig[c] & Dwell Clock\nT_elig[c]", fc="#EFF6FF", ec="#1D4ED8")
    box(78, 25, 19, 10, "Held Permissions\nA ⊆ Eligible(V)\n[SQLite WAL + Ledger]", fc="#ECFDF5", ec="#047857", lw=1.8, bold=True)

    arrow(22.3, 30, 27.7, 30, color="#1D4ED8")
    arrow(47.3, 30, 52.7, 30, color="#1D4ED8")

    # Explicit NO-AUTO-GRANT barrier between Eligibility and Held Permissions
    ax.plot([75.0, 75.0], [24.2, 35.8], color="#DC2626", linestyle="--", linewidth=1.6)
    ax.text(
        75.0,
        37.2,
        "No automatic grant\non recovery",
        ha="center",
        va="center",
        fontsize=7.6,
        color="#B91C1C",
        fontweight="bold",
    )

    # TOP LANE: Automatic Narrowing Path (Revocation / Blocker Arrival / Passive TTL Expiry)
    box(
        15,
        41.5,
        24,
        8.0,
        "Loss / Blocker / Passive TTL\n(T2 Invalidate · T3 TTL Reap\n· T5 Scope Rebind)",
        fc="#FEF2F2",
        ec="#B91C1C",
    )
    box(
        46,
        41.5,
        26,
        8.0,
        "Reverse-Index Affected Region\nRevE → CandQ → ChangedQ → CandC\n(or Full Fallback if Unindexed)",
        fc="#FEF2F2",
        ec="#B91C1C",
    )

    arrow(12.5, 35.3, 21.0, 41.3, color="#B91C1C", label="ΔE⁻ / TTL ≤ τ", lx=12.5, ly=39.2)
    arrow(39.3, 45.5, 45.7, 45.5, color="#B91C1C")
    arrow(59.0, 41.3, 59.0, 35.3, color="#B91C1C", label="Elig'[c]=false\nT_elig←⊥", lx=52.5, ly=38.3)
    # Direct narrowing arrow into Held Permissions (NO detour through Explicit Restoration!)
    arrow(
        72.3,
        45.5,
        87.5,
        35.3,
        color="#B91C1C",
        lw=1.8,
        rad=-0.15,
        label="Direct Narrowing:\nA' = A \\ Withdraw",
        lx=85.5,
        ly=43.8,
    )

    # BOTTOM LANE: Recovery & Gated Explicit Restoration Path (Widening)
    box(
        15,
        5.5,
        24,
        8.5,
        "Evidence Recovery (T1)\nRestores Support & Eligibility\nStarts Dwell T_elig[c] ← τ",
        fc="#FFFBEB",
        ec="#B45309",
    )
    box(
        46,
        5.5,
        27,
        8.5,
        "Explicit Restoration Gate (T4)\n1. Continuous Dwell: τ − T_elig ≥ Δ\n2. Scope-Bound Signed Approval\n3. Freshness: issued_at ≥ T_elig",
        fc="#FEF3C7",
        ec="#B45309",
        lw=1.6,
    )

    arrow(12.5, 24.7, 21.0, 14.3, color="#B45309", label="ΔE⁺ refresh", lx=12.5, ly=18.8)
    arrow(39.3, 12.2, 56.0, 24.7, color="#B45309", label="Updates Elig only\n(A unchanged)", lx=43.5, ly=19.8)
    arrow(62.5, 24.7, 62.5, 14.3, color="#B45309", ls=":", label="Elig & T_elig check", lx=69.2, ly=19.5)
    arrow(
        73.3,
        9.7,
        87.5,
        24.7,
        color="#047857",
        lw=1.8,
        rad=0.15,
        label="Gated Widening:\nA' = A ∪ Granted",
        lx=86.5,
        ly=14.2,
    )

    ax.text(
        50,
        1.4,
        "Note: Unobserved TTL gaps & mid-dwell flickers reset T_elig[c] ← ⊥ (invalidating issued_at < T_elig); genesis bootstrap (T0) is one-time sealed.",
        ha="center",
        va="center",
        fontsize=8.0,
        style="italic",
        color="#334155",
    )

    fig.tight_layout()
    fig.savefig(out_dir / "Fig1_architecture_v2.pdf", bbox_inches="tight")
    fig.savefig(out_dir / "Fig1_architecture_v2.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def draw_fig2_topologies(data: dict, out_dir: Path) -> None:
    series = data["exp2_multi_topology_and_baselines"]["series"]
    topos = [
        ("sparse_local", "(a) Sparse Service-Local"),
        ("hierarchical_supply_chain", "(b) 4-Tier Supply-Chain Hierarchy"),
        ("powerlaw_skewed", "(c) Zipf Power-Law (α = 1.35)"),
    ]
    engines = [
        ("eda_v2", "EDA v2 (Affected Region)", "#0F766E", "o", "-"),
        ("counting_ivm", "Counting-IVM / Datalog", "#2563EB", "s", "--"),
        ("pull_memoized", "Pull-Memoized (Sync)", "#7C3AED", "^", "-."),
        ("full_recompute", "Full Recomputation", "#D97706", "D", "-"),
        ("opa_v1_eda_subgraph", "OPA v1.0 + EDA Subgraph", "#059669", "P", ":"),
        ("opa_v1_full", "OPA v1.0 (Full Data-Driven)", "#DC2626", "X", "-"),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(13.2, 4.3), sharey=True)
    for ax, (t_key, t_title) in zip(axes, topos):
        sub = sorted(
            [r for r in series if r["topology"] == t_key],
            key=lambda x: x["obligations"],
        )
        xs = [r["obligations"] for r in sub]
        for e_key, e_lbl, col, mk, ls in engines:
            med = [r["latencies"][e_key]["median_us"] for r in sub]
            p25 = [r["latencies"][e_key]["p25_us"] for r in sub]
            p75 = [r["latencies"][e_key]["p75_us"] for r in sub]
            ax.plot(xs, med, label=e_lbl, color=col, marker=mk, linestyle=ls, linewidth=1.7, markersize=5.2)
            ax.fill_between(xs, p25, p75, color=col, alpha=0.12)

        ax.set_xscale("log")
        ax.set_yscale("log")
        ax.set_title(t_title, fontweight="bold")
        ax.set_xlabel("Policy Graph Size (Obligations)")
        ax.grid(True, which="both", linestyle=":", linewidth=0.6, alpha=0.65)

    axes[0].set_ylabel("Per-Event Latency (µs, median & IQR band)")
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", ncol=3, frameon=True, bbox_to_anchor=(0.5, 1.08))
    fig.tight_layout()
    fig.savefig(out_dir / "Fig2_multi_topology_scaling.pdf", bbox_inches="tight")
    fig.savefig(out_dir / "Fig2_multi_topology_scaling.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def draw_fig3_crossover_and_anomaly(data: dict, out_dir: Path) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.4, 4.3))

    # Panel A: 9-point Sharing Sweep & Empirical Crossover
    sw = data["exp3_sharing_sweep_and_crossover"]["sweep"]
    f_star = data["exp3_sharing_sweep_and_crossover"]["empirical_crossover_fraction"]
    xs_pct = [r["shared_pct"] for r in sw]
    for key, lbl, col, mk, ls in [
        ("eda_v2", "EDA v2 (Affected Region)", "#0F766E", "o", "-"),
        ("counting_ivm", "Counting-IVM / Datalog", "#2563EB", "s", "--"),
        ("pull_memoized", "Pull-Memoized (Sync)", "#7C3AED", "^", "-."),
        ("full_recompute", "Full Recomputation", "#D97706", "D", "-"),
    ]:
        ys = [r[key]["median_us"] for r in sw]
        ax1.plot(xs_pct, ys, label=lbl, color=col, marker=mk, linestyle=ls, linewidth=1.7, markersize=5)

    ax1.set_xscale("log")
    ax1.set_yscale("log")
    if f_star is not None:
        ax1.axvline(f_star * 100.0, color="#DC2626", linestyle="--", linewidth=1.5)
        ax1.text(
            f_star * 100.0 * 0.88,
            24.0,
            f"Crossover\nf* ≈ {f_star*100:.1f}%",
            color="#B91C1C",
            fontweight="bold",
            ha="right",
            va="bottom",
            fontsize=8.6,
            bbox=dict(boxstyle="round,pad=0.22", facecolor="#FEF2F2", edgecolor="#FCA5A5", alpha=0.95),
        )

    ax1.set_title("(a) Shared-Prerequisite Sweep at N = 10,000", fontweight="bold")
    ax1.set_xlabel("Obligations Sharing Revoked Evidence (%)")
    ax1.set_ylabel("Median Update Latency (µs)")
    ax1.grid(True, which="both", linestyle=":", linewidth=0.6, alpha=0.65)
    ax1.legend(loc="upper left")

    # Panel B: 4-Arm Root-Cause Decomposition of R5 Scaling Overhead
    ab = data["exp1_r5_scaling_anomaly_diagnostic"]
    xs_n = [r["obligations"] for r in ab]
    for key, lbl, col, mk, ls in [
        ("eda_v2_full_ledger_local_reset", "EDA v2 Full (+ SHA-256 Ledger)", "#0F766E", "^", "-"),
        ("r5_original_harness", "R5 set[int] + O(N) Snapshot Harness", "#DC2626", "o", "-"),
        ("r5_set_engine_local_reset", "R5 set[int] + O(1) Local Reset", "#D97706", "s", "--"),
        ("eda_v2_core_kernel_local_reset", "EDA v2 Core Bytearray Kernel", "#2563EB", "D", "-."),
    ]:
        med = [r[key]["median_us"] for r in ab]
        p25 = [r[key]["p25_us"] for r in ab]
        p75 = [r[key]["p75_us"] for r in ab]
        ax2.plot(xs_n, med, label=lbl, color=col, marker=mk, linestyle=ls, linewidth=1.7, markersize=5.0)
        ax2.fill_between(xs_n, p25, p75, color=col, alpha=0.13)

    ax2.set_xscale("log")
    ax2.set_ylim(0, 10.8)
    ax2.set_title("(b) Root-Cause Decomposition of Sparse Scaling Overhead", fontweight="bold")
    ax2.set_xlabel("Policy Graph Size (Obligations, CandQ = 2, ReachedC = 1)")
    ax2.set_ylabel("Incremental Update Latency (µs, median & IQR)")
    ax2.grid(True, which="both", linestyle=":", linewidth=0.6, alpha=0.65)
    ax2.legend(loc="upper left", fontsize=7.8)

    fig.tight_layout()
    fig.savefig(out_dir / "Fig3_crossover_and_anomaly.pdf", bbox_inches="tight")
    fig.savefig(out_dir / "Fig3_crossover_and_anomaly.png", dpi=300, bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    res_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("results/r6_phase1_results.json")
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("results/figures")
    out_dir.mkdir(parents=True, exist_ok=True)

    data = json.loads(res_path.read_text())
    draw_fig1_architecture(out_dir)
    draw_fig2_topologies(data, out_dir)
    draw_fig3_crossover_and_anomaly(data, out_dir)
    print(f"Generated Fig1, Fig2, Fig3 (.pdf and .png) in {out_dir}")


if __name__ == "__main__":
    main()
