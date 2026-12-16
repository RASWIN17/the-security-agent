# Changelog — `@secplan/engine2-architect`

## 4.7.0 (Schema `4.7.0`)

Phase D Domain Disambiguation, Config-Loader Inventory Separation & Held-Out Validation upgrade:

- **Schema Policy & Versioning (`4.7.0`):** Expanded closed `DOMAIN_IDS` enum with `"web_api_service"` (`L1`, activating `L2` floor escalation via `F1`/`F9`/`F12` when authentication/persistence/PII signals are present; 0-route static sites stay `"content_marketing_static"`), triggering minor bump `4.6.0` → `4.7.0` per `docs/schema-versioning-policy.md`.
- **Config & Environment Loader Inventory:** Added optional `config_loaders[]` pass-through (`ConfigLoaderInventorySchema`, sanitized via `stripControlChars`, excluding `non_runtime` files, sorted deterministically) plus Markdown Section 9, isolated from domain classification.
- **File Scope & Domain Noise Disambiguation:** Classified monorepo workspace manifests (`pnpm-workspace.yaml`, `lerna.json`, `nx.json`, `turbo.json`, `rush.json`, `biome.json*`), AI/editor dotfolders (`.ai/`, `.junie/`, `.amazonq/`, `.continue/`, `.zed/`, etc.), legacy migrations (`db/old_migrations/`), and frontend helper scripts (`ui/scripts/`, etc.) cleanly so non-runtime/UI identifiers (`sort_order`, `SmartPlaylistOrder`, `laravel/prompts`, `@playwright/mcp`, `usePrompt`, `pnpm-workspace.yaml`) no longer trigger false `ecommerce_marketplace`, `saas_b2b`, or `ai_agent` domains.

## 4.5.0 (Schema `4.5.0`)

Additive precision, dialect-awareness, and Engine 1 `1.2.0` alignment upgrade (`E2-01`–`E2-08`, `G4`):

- **E2-01:** Added runtime-vs-non-runtime env var partitioning and top-level `non_runtime_env_vars[]` (`{ name, files[] }`) plus Markdown Section 7; only `kind === "code"` references in runtime files bind requirements and domain signals.
- **E2-02:** Added `file_edges[]` support, `severity: "warn" | "info"` and `reason?` on `unmapped_surface_warnings[]`, top-level `non_runtime_summary`, extended `file-scope.ts` (`non_runtime` rules for `.aider`, `baselines`, and `data/` corpus artifacts), and excluded `severity: "info"` from top-level warning counts.
- **E2-03:** Added `realtime[]`, `proxy_buffering_disabled`, and `route_config` intake plus `targets.realtime_streams[]` binding on `F14_REALTIME_STREAMING` with updated streaming requirement `F14-02` (`V2.4.1`, `API4:2023`, `CWE-400`).
- **E2-04:** Added `(dialect, name)` internal table keying, `targets.sql_table_targets[]` (`{ dialect, name }`, keeping `sql_tables: string[]` intact), `sensitive_hint` column ingestion, dialect-scoped Postgres-only vs dialect-agnostic bindings (`docs/finding-dialect-matrix.md`), and SQLite inclusion in `F1-01`..`F1-05` & `F9-01`.
- **E2-05:** Added `os_command_calls[]` intake and targeted `targets.os_command_sinks[]` binding on `U2-02` (`U2-03` XXE left untouched).
- **E2-06:** Added `--config <path>` (`src/config.ts`) supporting `engine2.route_overrides`, intake of `guard_details[]`, new `RouteAuthClass` values `api_key_bearer`, `cron_secret_bearer`, `public_catalog`, additive `class_source` and `override_reason`, and bearer-only exclusion on `U3-04` CSRF while preserving mixed session+bearer routes.
- **E2-07:** Added `auth_sdk_calls[]` intake, `session_termination` route auth classification, tightened `F1-07` recovery/verification/callback binding so logout routes drop from `F1-07` while staying in `U3-04`.
- **E2-08:** Added additive top-level `tables[]` (`{ dialect, name, rls?: { enabled, policy_count, pattern, access_clients } }`) consuming `symbols`, `call_graph`, `direct_db_operations`, and `entry_points[].db_read_details`/`db_write_details` while filtering un-instantiated classes, non-runtime scripts, and SQLite ops.
- **G4:** Bumped package and `ARCHITECTURE_SCHEMA_VERSION` to `4.5.0`; added explicit `compatibility_warnings[]` and CLI `stderr` warning when consuming older Engine 1 `< 1.2.0` maps.

## 4.4.0 (Schema `4.4.0`)

- Initial multi-language Engine 2 release with OWASP ASVS 5.0.0 catalog, domain classification, 18 security categories, 64 requirements, prose linter, untrusted-data sanitization, and cross-OS deterministic hashing.
