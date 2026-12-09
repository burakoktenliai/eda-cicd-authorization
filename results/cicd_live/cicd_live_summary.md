## EDA v2 (R6.1 Hardened) + OPA v1.0.0 Controlled CI/CD Integration Summary
- **Repository:** `local/SPE_5198708_R6_Revision` | **Run ID:** `local` | **Commit:** `local_dev_commit_20261209`
- **Upstream Artifact Continuity:** `False` (`orders_service_local_dev_co.tar.gz`, `sha256:b46c42986e214b083df591644d3d606c373f0e5d6d63cf8b0a384170a9ca392f`)
- **Rollback Baseline Bundle:** `orders_service_v1_lkg_baseline.tar.gz` (`sha256:1fe0eef77be48dbd557816290ffbf19ff8b567f76f51e67f1c6d3c7e2b92d2a8`)
- **Audit Ledger Entries:** `17` | **Final Chain Tip:** `cedbf3ca73105c064a3d842c...`

| Stage | Lifecycle Event | Held Capabilities | Deployed Version | Operational Outcome |
| :---: | :--- | :--- | :---: | :--- |
| 1 | `role_bound_ingest_and_sealed_bootstrap` | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | `1.0.0-lkg` | 9 role-bound DSSEv1 attestations verified; single-use bootstrap audited & permanently sealed. |
| 2 | `cross_role_quorum_forgery_blocked` | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | `1.0.0-lkg` | Authenticated reviewer key blocked from forging peer review or SLSA provenance (403). |
| 3 | `unattested_artifact_digest_blocked` | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | `1.0.0-lkg` | Mismatched SHA-256 artifact digest rejected fail-closed. |
| 4 | `passive_wallclock_scan_ttl_expired` | **observe_telemetry, promote_staging, emergency_rollback** | `1.0.0-lkg` | Zero push webhook: deploy_production withdrawn synchronously; staging & rollback preserved. |
| 5 | `fresh_scan_ingested_no_silent_grant` | **observe_telemetry, promote_staging, emergency_rollback** | `1.0.0-lkg` | Eligibility recovered, but gate enforces 403 eligible_but_unrestored. |
| 6 | `flicker_and_equal_ts_tombstone_rejected` | **observe_telemetry, promote_staging, emergency_rollback** | `1.0.0-lkg` | Equal-ts tombstone replay rejected (409); pre-flicker approval invalidated (409). |
| 7 | `dwell_restored_and_upstream_release_deployed` | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | `2.0.0-local_dev_co` | Authorized gate unpacked upstream orders_service_local_dev_co.tar.gz and switched symlink to 2.0.0-local_dev_co. |
| 8 | `quorum_drop_2of3_to_1of3_opa_coverified` | **observe_telemetry, promote_staging, emergency_rollback** | `2.0.0-local_dev_co` | Reviewer Bob revoked: 2-of-3 quorum lost; OPA v1.0.0 sidecar co-verified. |
| 9 | `org_deployment_freeze_rollback_preserved` | **observe_telemetry, emergency_rollback** | `2.0.0-local_dev_co` | Org freeze withdrew staging & prod deploy while preserving emergency_rollback. |
| 10 | `sqlite_wal_crash_restart_rehydration` | **observe_telemetry, emergency_rollback** | `2.0.0-local_dev_co` | Rehydrated from SQLite WAL with bootstrap_sealed=True, identical held set, and SHA-256 ledger tip. |
