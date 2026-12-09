"""Synthetic and realistic skewed/hierarchical CI/CD policy graph generators (WP03).

Provides three distinct dependency topologies plus a continuous sharing-fraction sweep:
  1. sparse_local              - Modular service-local witnesses (R5 reference structure).
  2. hierarchical_supply_chain - 4-tier software supply chain (org controls -> shared base
                                 container images -> internal build libraries -> service scans,
                                 2-of-3 reviewer quorums, and negative CVE/freeze blockers).
  3. powerlaw_skewed           - Heavy-tailed Zipfian hub-and-tail dependency graph (alpha=1.35)
                                 modeling skewed shared policy prerequisites.
  4. sharing_sweep             - Controlled shared-prerequisite fraction f in [0.001, 1.0]
                                 to empirically locate the incremental-vs-full crossover point.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import random
from typing import Dict, List, Sequence, Set, Tuple

from .model import CapabilitySpec, ObligationSpec, WitnessClause


@dataclass(frozen=True)
class GeneratedWorkload:
    topology: str
    n_evidence: int
    obligations: Tuple[ObligationSpec, ...]
    capabilities: Tuple[CapabilitySpec, ...]
    initial_valid_evidence: FrozenSet[int]  # excludes negative blockers initially inactive
    invalidation_events: Tuple[Tuple[str, Tuple[int, ...]], ...]  # (tier_label, removed_or_toggled_eids)
    metadata: Dict[str, object]


def make_sparse_local_workload(
    n_obligations: int, rng: random.Random, max_events: int = 400
) -> GeneratedWorkload:
    """Modular microservice workload matching R5's 2-neighbor DNF graph structure."""
    n_evidence = 2 * n_obligations
    obligations: List[ObligationSpec] = []
    for q in range(n_obligations):
        a = 2 * q
        b = 2 * q + 1
        neighbor = 2 * ((q + 1) % n_obligations)
        obligations.append(
            ObligationSpec.from_positive_witnesses(
                (frozenset({a}), frozenset({b, neighbor})),
                name=f"ob_local_{q}",
            )
        )
    n_caps = max(10, n_obligations // 2)
    capabilities: List[CapabilitySpec] = []
    for c in range(n_caps):
        base = (2 * c) % n_obligations
        width = 2 if (c % 4 != 0) else 3
        reqs = frozenset((base + i) % n_obligations for i in range(width))
        capabilities.append(CapabilitySpec(requires=reqs, name=f"cap_{c}"))

    qs = list(range(n_obligations))
    rng.shuffle(qs)
    qs = qs[: min(max_events, n_obligations)]
    events = tuple(("local_service", (2 * q, 2 * q + 1)) for q in qs)

    return GeneratedWorkload(
        topology="sparse_local",
        n_evidence=n_evidence,
        obligations=tuple(obligations),
        capabilities=tuple(capabilities),
        initial_valid_evidence=frozenset(range(n_evidence)),
        invalidation_events=events,
        metadata={"n_obligations": n_obligations, "n_capabilities": n_caps},
    )


def make_hierarchical_supply_chain_workload(
    n_obligations: int, rng: random.Random, max_events: int = 300
) -> GeneratedWorkload:
    """4-tier CI/CD supply-chain graph with base images, shared libraries, quorums, and blockers.

    Evidence layout:
      - ID 0: org_signing_root_ca (positive root read by 100% of deploy/release obligations, every 4th q)
      - ID 1: org_deployment_freeze_blocker (NEGATIVE blocker on every 3rd q; initially INACTIVE)
      - Tier 1 Base container images: n_base = max(4, int(sqrt(n_obligations) / 2))
      - Tier 2 Shared internal libraries: n_libs = max(10, n_obligations // 10)
      - Tier 3 Service-specific evidence: 3 items per obligation (scan/unit/provenance or 3 reviewers)
         plus 1 service-level CVE negative blocker (initially INACTIVE) per 5th obligation.
    """
    eid_org_ca = 0
    eid_org_freeze = 1
    cursor = 2

    n_base = max(4, int(math.isqrt(n_obligations) // 2))
    base_eids = list(range(cursor, cursor + n_base))
    cursor += n_base

    n_libs = max(10, n_obligations // 10)
    lib_eids = list(range(cursor, cursor + n_libs))
    cursor += n_libs

    # Skewed assignment of services to base images (Pareto-like weights so top base image hosts ~35-45%)
    base_weights = [1.0 / ((i + 1) ** 1.2) for i in range(n_base)]
    lib_weights = [1.0 / ((i + 1) ** 1.1) for i in range(n_libs)]

    obligations: List[ObligationSpec] = []
    negative_blocker_eids: Set[int] = {eid_org_freeze}
    service_events: List[Tuple[str, Tuple[int, ...]]] = []

    for q in range(n_obligations):
        b_eid = rng.choices(base_eids, weights=base_weights, k=1)[0]
        l_eid = rng.choices(lib_eids, weights=lib_weights, k=1)[0]
        s0, s1, s2 = cursor, cursor + 1, cursor + 2
        cursor += 3

        neg_set: Set[int] = set()
        if q % 3 == 0:
            neg_set.add(eid_org_freeze)
        if q % 5 == 0:
            cve_blocker = cursor
            cursor += 1
            negative_blocker_eids.add(cve_blocker)
            neg_set.add(cve_blocker)

        if q % 5 == 1:
            # 2-of-3 code-review quorum rule + negative blockers
            obligations.append(
                ObligationSpec.from_quorum(
                    k=2,
                    pool=frozenset({s0, s1, s2}),
                    negative_blockers=frozenset(neg_set),
                    name=f"ob_review_quorum_{q}",
                )
            )
            # Revoking 2 of the 3 reviewers breaks the 2-of-3 quorum
            service_events.append(("tier3_service_quorum_loss", (s0, s1)))
        else:
            pos_primary = {s0, l_eid}
            pos_alt = {s1, s2, b_eid}
            if q % 4 == 0:
                pos_primary.add(eid_org_ca)
                pos_alt.add(eid_org_ca)
            obligations.append(
                ObligationSpec.from_clauses(
                    (
                        WitnessClause(positive=frozenset(pos_primary), negative=frozenset(neg_set)),
                        WitnessClause(positive=frozenset(pos_alt), negative=frozenset(neg_set)),
                    ),
                    name=f"ob_supply_chain_{q}",
                )
            )
            service_events.append(("tier3_service_artifact_loss", (s0, s1)))

    n_evidence = cursor
    n_caps = max(12, n_obligations // 2)
    capabilities: List[CapabilitySpec] = []
    for c in range(n_caps):
        # Capabilities represent observe/build/promote/deploy actions across services
        base_q = (2 * c) % n_obligations
        deg = 2 + (c % 3)  # requires 2, 3, or 4 obligations
        reqs = frozenset((base_q + i) % n_obligations for i in range(deg))
        capabilities.append(CapabilitySpec(requires=reqs, name=f"cap_hier_{c}"))

    # Build realistic mixed operational event stream:
    # 75% Tier-3 service-local scan/quorum invalidations,
    # 18% Tier-2 shared library SBOM/provenance invalidations,
    # 6%  Tier-1 base container image vulnerability revocations,
    # 1%  Tier-0 org root CA revocation.
    mixed_events: List[Tuple[str, Tuple[int, ...]]] = []
    n_t3 = max(1, int(round(max_events * 0.75)))
    n_t2 = max(1, int(round(max_events * 0.18)))
    n_t1 = max(1, int(round(max_events * 0.06)))
    n_t0 = max(1, max_events - n_t3 - n_t2 - n_t1)

    mixed_events.extend(rng.sample(service_events, min(n_t3, len(service_events))))
    for _ in range(n_t2):
        mixed_events.append(("tier2_shared_library", (rng.choice(lib_eids),)))
    for _ in range(n_t1):
        mixed_events.append(("tier1_base_image", (rng.choice(base_eids),)))
    for _ in range(n_t0):
        mixed_events.append(("tier0_org_root", (eid_org_ca,)))
    rng.shuffle(mixed_events)

    initial_valid = frozenset(set(range(n_evidence)) - negative_blocker_eids)
    return GeneratedWorkload(
        topology="hierarchical_supply_chain",
        n_evidence=n_evidence,
        obligations=tuple(obligations),
        capabilities=tuple(capabilities),
        initial_valid_evidence=initial_valid,
        invalidation_events=tuple(mixed_events[:max_events]),
        metadata={
            "n_obligations": n_obligations,
            "n_capabilities": n_caps,
            "n_base_images": n_base,
            "n_shared_libs": n_libs,
            "n_negative_blockers": len(negative_blocker_eids),
            "org_freeze_eid": eid_org_freeze,
        },
    )


def make_powerlaw_skewed_workload(
    n_obligations: int,
    rng: random.Random,
    *,
    zipf_alpha: float = 1.35,
    max_events: int = 300,
) -> GeneratedWorkload:
    """Heavy-tailed Zipfian dependency topology (power-law exponent alpha=1.35).

    Models real-world policy repositories where a small set of hub evidence items
    (SSO identity providers, shared security baselines, golden images) have huge
    fan-out while most evidence items have small local fan-out.
    """
    n_hubs = max(20, n_obligations // 5)
    n_local = n_obligations
    n_evidence = n_hubs + n_local

    ranks = list(range(1, n_hubs + 1))
    weights = [1.0 / (r ** zipf_alpha) for r in ranks]

    obligations: List[ObligationSpec] = []
    for q in range(n_obligations):
        local_eid = n_hubs + q
        h1, h2 = rng.choices(range(n_hubs), weights=weights, k=2)
        if h1 == h2:
            h2 = (h1 + 1) % n_hubs
        # Obligation requires hub h1 AND (local_eid OR hub h2) -> revoking h1 guarantees support loss!
        obligations.append(
            ObligationSpec.from_positive_witnesses(
                (frozenset({h1, local_eid}), frozenset({h1, h2})),
                name=f"ob_zipf_{q}",
            )
        )

    n_caps = max(10, n_obligations // 2)
    capabilities: List[CapabilitySpec] = []
    # Capability fan-in also varies (1 to 5 obligations)
    for c in range(n_caps):
        deg = 1 + int(rng.paretovariate(2.2))
        deg = min(6, max(2, deg))
        reqs = frozenset(rng.sample(range(n_obligations), min(deg, n_obligations)))
        capabilities.append(CapabilitySpec(requires=reqs, name=f"cap_zipf_{c}"))

    # Sample events across both uniform evidence items and activity-weighted hubs
    events: List[Tuple[str, Tuple[int, ...]]] = []
    # Half sampled uniformly across hubs (covering tail, mid, and head hubs),
    # half sampled on local+hub pairs
    for _ in range(max_events // 2):
        hub = rng.randrange(n_hubs)
        events.append(("zipf_hub_uniform", (hub,)))
    for _ in range(max_events - len(events)):
        hub = rng.choices(range(n_hubs), weights=weights, k=1)[0]
        events.append(("zipf_hub_activity_weighted", (hub,)))
    rng.shuffle(events)

    return GeneratedWorkload(
        topology="powerlaw_skewed",
        n_evidence=n_evidence,
        obligations=tuple(obligations),
        capabilities=tuple(capabilities),
        initial_valid_evidence=frozenset(range(n_evidence)),
        invalidation_events=tuple(events),
        metadata={
            "n_obligations": n_obligations,
            "n_capabilities": n_caps,
            "n_hubs": n_hubs,
            "zipf_alpha": zipf_alpha,
        },
    )


def make_sharing_sweep_policy(
    n_obligations: int,
    shared_fraction: float,
    rng: random.Random,
) -> Tuple[int, Tuple[ObligationSpec, ...], Tuple[CapabilitySpec, ...], int, int]:
    """Create a policy where exact fraction `shared_fraction` of obligations require shared evidence `g`.

    Returns:
      (n_evidence, obligations, capabilities, shared_eid, exact_shared_count)
    """
    if not (0.0 <= shared_fraction <= 1.0):
        raise ValueError("shared_fraction must be in [0.0, 1.0]")
    n_evidence = 2 * n_obligations + 1
    shared_eid = 2 * n_obligations

    k_shared = max(1, min(n_obligations, int(round(n_obligations * shared_fraction))))
    shared_targets = set(rng.sample(range(n_obligations), k_shared))

    obligations: List[ObligationSpec] = []
    for q in range(n_obligations):
        a = 2 * q
        b = 2 * q + 1
        neighbor = 2 * ((q + 1) % n_obligations)
        if q in shared_targets:
            obligations.append(
                ObligationSpec.from_positive_witnesses(
                    (frozenset({a, shared_eid}), frozenset({b, neighbor, shared_eid})),
                    name=f"ob_sweep_{q}",
                )
            )
        else:
            obligations.append(
                ObligationSpec.from_positive_witnesses(
                    (frozenset({a}), frozenset({b, neighbor})),
                    name=f"ob_sweep_{q}",
                )
            )

    n_caps = max(10, n_obligations // 2)
    capabilities: List[CapabilitySpec] = []
    for c in range(n_caps):
        base = (2 * c) % n_obligations
        width = 2 if (c % 4 != 0) else 3
        reqs = frozenset((base + i) % n_obligations for i in range(width))
        capabilities.append(CapabilitySpec(requires=reqs, name=f"cap_sweep_{c}"))

    return n_evidence, tuple(obligations), tuple(capabilities), shared_eid, k_shared
