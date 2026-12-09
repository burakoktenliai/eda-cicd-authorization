## EDA v2 + OPA v1.0.0 Live CI/CD Control-Plane Execution Summary
- **Repository:** `burakoktenliai/eda-cicd-authorization` | **Run ID:** `48259288239` | **Commit:** `e784bfb6c1753c8da7f6b527a00078d4ccb2e399`
- **Built Release Artifact:** `orders_service_e784bfb6c175.tar.gz` (`sha256:595f08666d2e9a69225b3c48423ad32a13e8f31572679b5a3f61503b3abb9a4a`)
- **Audit Ledger Entries:** `16` | **Final Chain Tip:** `a5fdafd9330b92d8f7a36807...`

| Stage | Lifecycle Event | Eligible Capabilities | Held Capabilities | Operational Outcome |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `initial_dsse_attested_green_pipeline` | observe_telemetry, promote_staging, deploy_production, emergency_rollback | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | All 9 DSSEv1 attestations verified; 4 capabilities held. |
| 2 | `unattested_artifact_digest_blocked` | observe_telemetry, promote_staging, deploy_production, emergency_rollback | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | Mismatched SHA-256 artifact digest rejected fail-closed. |
| 3 | `passive_wallclock_scan_ttl_expired` | observe_telemetry, promote_staging, emergency_rollback | **observe_telemetry, promote_staging, emergency_rollback** | Zero push webhook: deploy_production withdrawn synchronously; staging & rollback preserved. |
| 4 | `fresh_scan_ingested_no_silent_grant` | observe_telemetry, promote_staging, deploy_production, emergency_rollback | **observe_telemetry, promote_staging, emergency_rollback** | Eligibility recovered, but gate enforces 403 eligible_but_unrestored. |
| 5 | `mid_dwell_flicker_invalidated_stale_approval` | observe_telemetry, promote_staging, deploy_production, emergency_rollback | **observe_telemetry, promote_staging, emergency_rollback** | CVE flicker reset eligible_since_ns and invalidated pre-flicker signed approval. |
| 6 | `dwell_satisfied_signed_explicit_restore` | observe_telemetry, promote_staging, deploy_production, emergency_rollback | **observe_telemetry, promote_staging, deploy_production, emergency_rollback** | Fresh post-recovery Ed25519 approval re-authorized deploy_production. |
| 7 | `quorum_drop_2of3_to_1of3_opa_coverified` | observe_telemetry, promote_staging, emergency_rollback | **observe_telemetry, promote_staging, emergency_rollback** | Reviewer Bob revoked: 2-of-3 quorum lost; staging & rollback preserved. |
| 8 | `org_deployment_freeze_rollback_preserved` | observe_telemetry, emergency_rollback | **observe_telemetry, emergency_rollback** | Org freeze withdrew staging & prod deploy while preserving emergency_rollback. |
| 9 | `sqlite_wal_crash_restart_rehydration` | observe_telemetry, emergency_rollback | **observe_telemetry, emergency_rollback** | Rehydrated from SQLite WAL across process restart with identical held permissions and ledger hash. |
