# Incremental Evidence-Dependent Authorization for Software Delivery Pipelines (`eda-v2`)

Executable reference implementation, HTTP/Webhook CI/CD Deployment Gate, role-bound DSSE/in-toto verifier, Open Policy Agent (`v1.0.0`) sidecar integration, comparative incremental baselines, and reproducibility benchmark suite supporting the *Software: Practice and Experience* study:

> **Incremental Evidence-Dependent Authorization for Software Delivery Pipelines: Design, Implementation, and Scaling Evaluation**

## Author & Affiliation

```text
Burak Oktenli, MBA
Master of Professional Studies in Applied Intelligence (in progress)
School of Continuing Studies
Georgetown University
Washington, DC, United States of America
ORCID: 0009-0001-8573-1667
bo236@georgetown.edu
```

## Architecture Highlights (`EDA v2` — R6.2 Hardened)

1. **Disjoint Narrowing, Temporal Monotonicity & Dwell-Gated Widening (`src/eda_v2/engine.py`):**
   - Separates scoped active evidence $V(\tau, \sigma)$, obligation support $\text{Sup}[q]$, capability eligibility $\text{Elig}[c]$, continuous wall-clock eligibility timestamps $T_{\text{elig}}[c]$, and held permissions $A \subseteq \text{Eligible}(V)$.
   - Enforces non-decreasing monotonic engine time (`NonMonotonicTimeError` on backward clock steps) and rejects future-issued evidence (`issued_at_ns > now_ns + max_future_skew_ns`, strict default `max_future_skew_ns = 0`).
   - Initial genesis grants execute through a dedicated, single-use, cryptographically signed initialization transaction (`T0: initialize_bootstrap` / `POST /v1/bootstrap/initialize`) that records explicit `granted_capabilities` in the SHA-256 audit ledger and permanently seals (`bootstrap_sealed = True` in memory and SQLite WAL).
   - Normal ingestion (`T1`), explicit revocation (`T2`), chronological passive wall-clock TTL expiration across all scoped records (`T3`), cold SQLite WAL crash-restart recovery (`load_from_store`, which reconstructs pre-shutdown state at `last_observed_now_ns` and replays offline staggered expirations chronologically into the audit ledger), and two-phase bridge-confluent target-scope rebinding (`T5`) synchronously reap expired TTLs first, enforce revocation-wins tombstone dominance at equal causal timestamps, narrow $A$ incrementally through reverse dependency indexes (`RevE`, `RevQ`), and **never widen** authority.
   - Evidence recovery restores eligibility only; widening $A$ (`T4: explicit_restore`) requires uninterrupted wall-clock dwell ($\tau - T_{\text{elig}}[c] \ge \Delta_{\text{dwell}}$) plus a single-use, scope-bound, post-recovery `RestorationApproval` signed with Ed25519 (`issued_at >= T_elig[c]`).
2. **Stateful CI/CD Control-Plane, Trusted Service Clock, Role-Bound DSSE & OPA Sidecar (`src/eda_v2/cicd_gate.py`, `src/eda_v2/attestation.py`):**
   - Thread-safe HTTP/Webhook Deployment Gate (`CICDGateHTTPServer`) backed by SQLite Write-Ahead Logging (`SQLiteStateStore`), SHA-256 hash-chained audit receipts, strict trusted-clock isolation (HTTP callers cannot override `now_ns`; deterministic simulated clocks are injected exclusively server-side via `ManualTestClock`), role-bound Ed25519 DSSEv1 / in-toto Statement v1 verification (`SignerRoleBinding` enforcing producer and 2-of-3 distinct-reviewer separation of duties), and live CNCF Open Policy Agent (`opa v1.0.0`) hybrid subgraph co-verification.
3. **Comparative Baselines & Skewed Workloads (`src/eda_v2/baselines.py`, `src/eda_v2/workloads.py`):**
   - Evaluates `EDAv2Engine` against `CountingIVMBaseline` (Semi-Naive Datalog / Counting-IVM), `PullMemoizedBaseline` (demand-driven dirty-bit memoization), `FullRecomputeBaseline`, and `OPARegoServerBaseline` (both full data-driven Rego and hybrid EDA-indexed subgraph queries) across Sparse, 4-Tier Supply-Chain Hierarchy, and Zipf Power-Law ($\alpha = 1.35$) topologies, plus a 9-point sharing sweep locating the empirical crossover fraction ($f^*$).

## Quick Clean-Room Reproduction

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 0. Automatically download & SHA-256-verify official CNCF OPA v1.0.0 into ./bin/opa
.venv/bin/python scripts/ensure_opa.py

# 1. Run all 20 adversarial fault-injection, B01-B08 red-team regression, and OPA tests
.venv/bin/pytest -v --require-opa

# 2. Build deterministic release bundles & run 10-stage controlled CI/CD gate trace
.venv/bin/python cicd/package_release_bundles.py results/cicd_live/dist
.venv/bin/python cicd/run_live_cicd_experiment.py results/cicd_live bin/opa

# 3. Regenerate full 6-experiment scaling, OPA comparison, crossover & fault-injection suite
.venv/bin/python benchmarks/run_r6_benchmarks.py results
.venv/bin/python benchmarks/plot_r6_figures.py results/r6_phase1_results.json results/figures
```

## Repository Layout

- `src/eda_v2/model.py` — Formal scope lattice, positive/negative DNF, $k$-of-$n$ quorum, opaque fallback algebra, and temporal/causal/bootstrap error types.
- `src/eda_v2/engine.py` — Hardened incremental authorization engine (`T0`–`T6` + chronological `load_from_store`).
- `src/eda_v2/persistence.py` — Crash-safe transactional SQLite WAL state store and hash-chained audit ledger.
- `src/eda_v2/attestation.py` — DSSEv1 PAE Ed25519 producer and `SignerRoleBinding` authorization verifier.
- `src/eda_v2/cicd_gate.py` — Multi-threaded HTTP/Webhook CI/CD Deployment Gate, `ManualTestClock`, and OPA v1.0 sidecar service.
- `src/eda_v2/opa_resolver.py` & `scripts/ensure_opa.py` — Pinned SHA-256-verified CNCF OPA v1.0.0 resolver.
- `src/eda_v2/baselines.py` — Full Recomputation, Pull Memoization, Counting-IVM, and OPA v1.0 Server baselines.
- `src/eda_v2/independent_oracle.py` — Clean-room set-theoretic specification oracle and Rego v1 compiler.
- `tests/test_r6_1_redteam_regressions.py` — Regression suite for counterexamples `B01`–`B05` and 1,500-step continuous-time fuzzer.
- `tests/test_r6_2_additional_regressions.py` — Regression suite for temporal & restart counterexamples `B06`–`B08`.
- `cicd/` — Deterministic release bundle packager, 10-stage live HTTP/OPA trace runner, and cross-VM rehydrated release/rollback executor.
- `.github/workflows/eda_delivery_gate.yml` — 4-job GitHub Actions build, upstream-digest-bound control plane, and gated rollback/deploy workflow.
