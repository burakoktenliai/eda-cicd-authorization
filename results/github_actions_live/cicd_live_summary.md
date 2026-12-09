## EDA v2 (R6.1 Hardened) + OPA v1.0.0 Controlled CI/CD Integration Summary
- **Repository:** `burakoktenliai/eda-cicd-authorization` | **Run ID:** `48287692333` | **Commit:** `823f1e6b961e50a9388cd8811abe60af45d9e3f8`
- **Upstream Artifact Continuity:** `True` (`orders_service_823f1e6b961e.tar.gz`, `sha256:f3ccc377ae0aabac86637e2cadce0973337c8eb2191e4cdc54b0f5a2e92d72ef`)
- **Rollback Baseline Bundle:** `orders_service_v1_lkg_baseline.tar.gz` (`sha256:1fe0eef77be48dbd557816290ffbf19ff8b567f76f51e67f1c6d3c7e2b92d2a8`)
- **Audit Ledger Entries:** `17` | **Final Chain Tip:** `9ef45688e58c22fdeb556b3f...`

| Stage | Lifecycle Event | Held Capabilities | Deployed Version | Operational Outcome |
| :---: | :--- | :--- | :---: | :--- |
| 1 | `role_bound_ingest_and_sealed_bootstrap` | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | `1.0.0-lkg` | 9 role-bound DSSEv1 attestations verified; single-use bootstrap audited & permanently sealed. |
| 2 | `cross_role_quorum_forgery_blocked` | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | `1.0.0-lkg` | Authenticated reviewer key blocked from forging peer review or SLSA provenance (403). |
| 3 | `unattested_artifact_digest_blocked` | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | `1.0.0-lkg` | Mismatched SHA-256 artifact digest rejected fail-closed. |
| 4 | `passive_wallclock_scan_ttl_expired` | **observe_telemetry, promote_staging, emergency_rollback** | `1.0.0-lkg` | Zero push webhook: deploy_production withdrawn synchronously; staging & rollback preserved. |
| 5 | `fresh_scan_ingested_no_silent_grant` | **observe_telemetry, promote_staging, emergency_rollback** | `1.0.0-lkg` | Eligibility recovered, but gate enforces 403 eligible_but_unrestored. |
| 6 | `flicker_and_equal_ts_tombstone_rejected` | **observe_telemetry, promote_staging, emergency_rollback** | `1.0.0-lkg` | Equal-ts tombstone replay rejected (409); pre-flicker approval invalidated (409). |
| 7 | `dwell_restored_and_upstream_release_deployed` | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | `2.0.0-823f1e6b961e` | Authorized gate unpacked upstream orders_service_823f1e6b961e.tar.gz and switched symlink to 2.0.0-823f1e6b961e. |
| 8 | `quorum_drop_2of3_to_1of3_opa_coverified` | **observe_telemetry, promote_staging, emergency_rollback** | `2.0.0-823f1e6b961e` | Reviewer Bob revoked: 2-of-3 quorum lost; OPA v1.0.0 sidecar co-verified. |
| 9 | `org_deployment_freeze_rollback_preserved` | **observe_telemetry, emergency_rollback** | `2.0.0-823f1e6b961e` | Org freeze withdrew staging & prod deploy while preserving emergency_rollback. |
| 10 | `sqlite_wal_crash_restart_rehydration` | **observe_telemetry, emergency_rollback** | `2.0.0-823f1e6b961e` | Rehydrated from SQLite WAL with bootstrap_sealed=True, identical held set, and SHA-256 ledger tip. |
