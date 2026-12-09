# Incremental Evidence-Dependent Authorization for Software Delivery Pipelines (`eda-v2`)

Executable reference implementation, HTTP/Webhook CI/CD Deployment Gate, Open Policy Agent (`v1.0.0`) sidecar integration, comparative incremental baselines, and reproducibility benchmark suite supporting the *Software: Practice and Experience* study:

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

## Architecture Highlights (`EDA v2`)

1. **Disjoint Narrowing vs. Dwell-Gated Widening (`src/eda_v2/engine.py`):**
   - Separates scoped active evidence $V(\tau, \sigma)$, obligation support $\text{Sup}[q]$, capability eligibility $\text{Elig}[c]$, continuous wall-clock eligibility timestamps $T_{\text{elig}}[c]$, and held permissions $A \subseteq \text{Eligible}(V)$.
   - Evidence revocation, negative blocker arrival (`deployment_freeze`, `critical_cve`), target-scope rebinding, and passive wall-clock TTL expiration (`O(1)`-peek min-heap) narrow $A$ incrementally through reverse dependency indexes (`RevE`, `RevQ`) and **never widen** authority.
   - Evidence recovery restores eligibility only; widening $A$ requires uninterrupted wall-clock dwell ($\tau - T_{\text{elig}}[c] \ge \Delta_{\text{dwell}}$) plus a single-use, scope-bound, post-recovery `RestorationApproval` signed with Ed25519 (`issued_at >= T_elig[c]`).
2. **Stateful CI/CD Control-Plane & OPA Sidecar (`src/eda_v2/cicd_gate.py`, `src/eda_v2/attestation.py`):**
   - Thread-safe HTTP/Webhook Deployment Gate (`CICDGateHTTPServer`) backed by SQLite Write-Ahead Logging (`SQLiteStateStore`), SHA-256 hash-chained audit receipts, Ed25519 DSSEv1 / in-toto Statement v1 verification, and live CNCF Open Policy Agent (`opa v1.0.0`) hybrid subgraph co-verification.
3. **Comparative Baselines & Skewed Workloads (`src/eda_v2/baselines.py`, `src/eda_v2/workloads.py`):**
   - Evaluates `EDAv2Engine` against `CountingIVMBaseline` (Semi-Naive Datalog / Counting-IVM), `PullMemoizedBaseline` (demand-driven dirty-bit memoization), `FullRecomputeBaseline`, and `OPARegoServerBaseline` (both full data-driven Rego and hybrid EDA-indexed subgraph queries) across Sparse, 4-Tier Supply-Chain Hierarchy, and Zipf Power-Law ($\alpha = 1.35$) topologies, plus a 9-point sharing sweep locating the empirical crossover fraction ($f^* \approx 58.1\%$).

## Quick Reproduction

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 1. Run 10 adversarial fault-injection, state-transition, and HTTP control-plane tests
.venv/bin/pytest -v

# 2. Run 9-stage live CI/CD control-plane experiment (with optional local ./bin/opa sidecar)
.venv/bin/python cicd/run_live_cicd_experiment.py results/cicd_live bin/opa

# 3. Regenerate full 6-experiment scaling, OPA comparison, crossover & fault-injection suite
.venv/bin/python benchmarks/run_r6_benchmarks.py results
.venv/bin/python benchmarks/plot_r6_figures.py results/r6_phase1_results.json results/figures
```

## Repository Layout

- `src/eda_v2/model.py` — Formal scope lattice, positive/negative DNF, $k$-of-$n$ quorum, and opaque fallback rule algebra.
- `src/eda_v2/engine.py` — 6-transition incremental authorization engine (`T1`–`T6`).
- `src/eda_v2/persistence.py` — Crash-safe transactional SQLite WAL state store and hash-chained audit ledger.
- `src/eda_v2/attestation.py` — DSSEv1 PAE Ed25519 producer and verifier for SLSA/in-toto supply-chain statements.
- `src/eda_v2/cicd_gate.py` — Multi-threaded HTTP/Webhook CI/CD Deployment Gate and OPA v1.0 sidecar service.
- `src/eda_v2/baselines.py` — Full Recomputation, Pull Memoization, Counting-IVM, and OPA v1.0 Server baselines.
- `src/eda_v2/independent_oracle.py` — Clean-room set-theoretic specification oracle and Rego v1 compiler.
- `cicd/run_live_cicd_experiment.py` — Real-clock 9-stage CI/CD lifecycle driver (local & GitHub Actions).
- `.github/workflows/eda_delivery_gate.yml` — Multi-job GitHub Actions build, attestation, and deployment gate workflow.
