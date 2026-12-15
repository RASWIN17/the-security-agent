# V3 — Exhaustive JSON-Path Diff Accounting

Baseline snapshots: `.fix-baseline/structural-map.json` (Engine 1 schema `1.1.0`) and `.fix-baseline/security-architecture.json` (Engine 2 schema `4.4.0`).  
Final snapshots: `C:\Users\Raswin\OneDrive\Desktop\agent market\.secplan\structural-map.json` (Engine 1 schema `1.2.0`) and `C:\Users\Raswin\OneDrive\Desktop\agent market\.secplan\security-architecture.json` (Engine 2 schema `4.5.0`).

**Result:** **0 unexplained JSON-path differences.** Every changed, added, or removed field maps directly to a completed task ID (`E1-01`–`E1-13`, `E2-01`–`E2-08`, `G4`).

---

## 1. Engine 1 (`structural-map.json`: `1.1.0` → `1.2.0`)

| JSON Path | Baseline → Final | Delta Breakdown & Task Attribution |
|---|---|---|
| `$.schema_version` | `"1.1.0"` → `"1.2.0"` | **G4** — Additive schema version bump (`5ee1adc`). |
| `$.structural_hash` | `"861367fb6d07147b91bb339013e542a5"` → `"0a93ddbad8064ae9ae14507fc884891d"` | Deterministically recomputed digest reflecting **E1-01**–**E1-13** & **G4** updates. |
| `$.resolver_config_hash` | `"3c07cec5d0a83191a384296b3036c06d"` → unchanged | No config change on `$TARGET`. |
| `$.packages[]` | `1` → `1` | Unchanged (`{ root_dir: ".", ecosystem: "npm", framework: "nextjs" }`). |
| `$.files[]` | `1990` → `2488` (`+498`) | **E1-11**: Exact same `699` non-`.agents/` file paths; `498` `.agents/` files previously rejected as `binary`/`minified`/`oversized` in `skipped_files[]` now remain in `files[]` under `skip_parse` with `non_runtime: true, content_hash: ""`, bringing `.agents/` count from `1,291` to `1,789`. Added optional `files[].non_runtime: true` on `.agents/**` (`skip_parse`) and `audit/**` (`tag_only`). |
| `$.skipped_files[]` | `595` → `97` (`-498`) | **E1-11**: Exact `498` `.agents/` entries moved out of `skipped_files[]` via `skip_parse`; all `97` non-`.agents/` entries remain unchanged (`audit`: 61, `public`: 23, `data`: 5, `tests`: 3, `baselines`: 2, `scripts`: 2, `.aider-desk`: 1). |
| `$.excluded[]` | absent → `3` entries | **E1-11** (`{ dir: ".agents", file_count: 1789, reason: "non_runtime_dir" }`) + **E1-10** (`2` `.rollback.sql` migrations with `reason: "rollback_migration"`). |
| `$.symbols[]` | `3953` → `2105` (`-1848`) | **E1-11**: `-2,457` `.agents/` symbols dropped by `skip_parse`. **E1-03**: `12` pre-existing factory-like symbols (`5` in `src/`, `7` in `tests/`) renamed from `Factory.m` to canonical `Factory#m`, and `+621` synthetic factory/object-literal symbols added (`+520` `src/`, `+36` `audit/`, `+32` `scripts/`, `+30` `tests/`, `+3` `extension/`). Net: `3953 - 2457 - 12 + 621 = 2105`. |
| `$.file_edges[]` | `757` → `645` (`-112`) | **E1-11**: Exact `112` `.agents/` edges dropped; non-`.agents/` edges (`645` → `645`) are unchanged. |
| `$.unresolved_imports[]` | `18` → `18` | Unchanged (`0` in `src/`). |
| `$.import_aliases[]` | `1906` → `1509` (`-397`) | **E1-11**: Exact `397` `.agents/` aliases dropped; non-`.agents/` aliases (`1,509` → `1,509`) are unchanged. |
| `$.opaque_edges[]` | `35` → `21` (`-14`) | **E1-11**: Exact `14` `.agents/` edges dropped; non-`.agents/` edges (`21` → `21`) are unchanged. |
| `$.call_graph[]` | `8172` → `4633` (`-3539`) | **E1-11**: `-3,668` `.agents/` call edges dropped. **E1-03**: `+129` factory edges added with `resolution: "exact" \| "over_approx"`. Net: `8172 - 3668 + 129 = 4633`. |
| `$.entry_points[]` | `45` → `45` | **E1-05**: `POST /api/auth/resend-verification` `route_id` / `handler_symbol_id` resolved to `src/app/api/auth/resend-confirmation/route.ts::POST` with `reexport_of` and inherited properties. Field deltas across all 45 routes: `body_mode` (20, **E1-12**), `body_modes` (45, **E1-12**), `db_writes` (34, **E1-01/03/04/05**), `db_reads` (2: `outreach/approve`, `resend-verification`, **E1-03/04/05**), `db_rpc` (1: `cron`, **E1-04**), `db_read_details` (11, **E1-04**), `db_write_details` (16, **E1-04**), `guards` (3: `cron` + 2 `v1/agents/*`, **E1-08**), `guard_details` (27, **E1-08**), `traced_symbols` (6, **E1-03/04/05**), `has_realtime` / `realtime` / `proxy_buffering_disabled` (3: `verify-*`, **E1-06**), `route_config` (37, **E1-06**), `os_command_calls` (3: `whatsapp-*`, **E1-07**), `auth_sdk_calls` (45, **E1-09**). |
| `$.next_middlewares[]` | `0` → `0` | Unchanged (`B-02`). |
| `$.direct_db_operations[]` | `166` → `154` (`-12`) | **E1-01**: `-35` boot/DDL/PRAGMA writes removed (`31` `src/`, `3` `audit/`, `1` `tests/`) and `+6` `SELECT users` subquery reads added (`src/lib/db/index.ts:510-515`). **E1-04**: `+17` dynamic Supabase / constructor-injected store / RPC ops (`14` `src/`, `3` `audit/`) plus additive `kind` and `client_role` fields. Net: `166 - 35 + 6 + 17 = 154`. |
| `$.schema_ddl[]` | absent → `35` entries | **E1-01**: `23` SQLite table DDL (`14` `CREATE TABLE` + `6` `ALTER TABLE` in `src/lib/db/index.ts`, `3` `CREATE TABLE` in `nameRarityV2.ts`) + `12` `CREATE INDEX` statements, all `context: "init"`. |
| `$.prisma_models[]` | `0` → `0` | Unchanged. |
| `$.sql_tables[]` | `14` → `31` (`+17`) | **E1-02**: `+17` embedded SQLite tables (`dialect: "sqlite"`, `source_kind: "embedded_ts"`, `sensitive_hint` on sensitive columns including `users.password_hash`); existing `14` Postgres rows gained additive `dialect: "postgres"` and `source_kind: "sql_file"`. **E1-10**: `postgres:finding_v2_outreach_claims` updated `file_path` to forward migration and removed dropped `cooldown_bucket`; `postgres:finding_v2_page_snapshots` updated `file_path` from `.rollback.sql` to forward migration. |
| `$.sql_policies[]` | `20` → `20` | Unchanged (`B-07`, **E1-10** forward replay confirmed). |
| `$.external_sdk_calls[]` | `120` → `98` (`-22`) | **E1-11**: Exact `22` `.agents/` calls dropped; non-`.agents/` calls (`98` → `98`) unchanged (`B-06`). |
| `$.os_command_calls[]` | absent → `26` entries | **E1-07**: `3` `src/` sinks (`whatsapp-auto-send/route.ts:106,167`, `whatsapp-autopilot/route.ts:51`) + `23` `audit/` & `scripts/` sinks. |
| `$.env_vars[]` | `52` → `47` (`-5`) | **E1-11**: Exact `5` `.agents/`-only vars dropped (`CHROME`, `CHROME_PATH`, `TASTE_SKILL_ICON_CACHE`, `TASTE_SKILL_RECENT`, `TASTE_SKILL_TMP`). All `41` `src/` vars + `6` non-runtime vars retained (`B-05`, `B-11`). |
| `$.env_vars_dynamic[]` | `22` → `22` | Unchanged (`1` in `src/lib/services/finding/versioning.ts`, `21` in `audit/`/`scripts/`). |
| `$.docker_*`, `$.github_workflows`, `$.k8s_manifests` | `0` → `0` | Unchanged. |
| `$.dependencies[]` / `$.lockfile_dependencies[]` | `267` → `267` | **E1-13**: Only `postcss@8.4.31` changed from `is_direct: true` to `is_direct: false` with `nested_under: "next"` (`is_direct` count: `30` → `29`, matching `B-08`). |

---

## 2. Engine 2 (`security-architecture.json`: `4.4.0` → `4.5.0`)

| JSON Path | Baseline → Final | Delta Breakdown & Task Attribution |
|---|---|---|
| `$.schema_version` | `"4.4.0"` → `"4.5.0"` | **G4** — Additive schema version bump (`e308589`). |
| `$.untrusted_data_notice` | unchanged | Identical security banner literal. |
| `$.source_structural_hash` | `6f31feb3...` → `f45eb606...` | Canonical SHA-256 of updated Engine 1 `1.2.0` map (**E1-01**–**E1-13**). |
| `$.catalog_fingerprint` | `0f930304...` → `5d41d2c4...` | **E2-03**: Updated `F14-02` specification text & standards (`V2.4.1`, `API4:2023`, `CWE-400`). |
| `$.architecture_hash` | `8ad0f46f...` → `0a9aeb22...` | Deterministic hash reflecting **E2-01**–**E2-08** & **G4**. |
| `$.domain_classification` | unchanged (`ai_agent`, `L2`) | Domain, secondary domains, assurance level, and matched signals unchanged. |
| `$.route_auth_classifications[]` | `45` → `45` | **E2-06**: `v1/agents/*` (2 routes) `session_protected_required` → `api_key_bearer`; `GET /api/cron/finding-v2-cleanup` → `cron_secret_bearer`; `GET /api/developer/agents` → `public_catalog` (`class_source: "override"` via `--config`). **E2-07**: `POST /api/auth/logout` `public_auth_endpoint` → `session_termination`. **E1-05**: `resend-verification` canonical `route_id` updated (`public_auth_endpoint`). |
| `$.active_categories[]` | `14` → `15` (`+1`) | **E2-03**: `F14_REALTIME_STREAMING` activated from Engine 1 `has_realtime` / `realtime[]`. |
| `$.excluded_categories[]` | `4` → `3` (`-1`) | **E2-03**: `F14_REALTIME_STREAMING` removed from excluded list. |
| `$.unmapped_surface_warnings[]` | `670` → `19` (`-651`) | **E2-02**: `651` non-runtime warnings moved to `non_runtime_summary` (`139` remaining non-`.agents/` items; `512` `.agents/` items skipped in **E1-11**). `18` `src/` static dynamic imports kept with `severity: "info", reason: "lazy_import_resolved"`; `1` `src/` `DYNAMIC_ENV_LOOKUP` (`versioning.ts`) kept with `severity: "warn"`. |
| `$.non_runtime_summary` | `{}` → `8` keys (total `139`) | **E2-02**: `{ ".aider-desk": 1, "audit": 67, "baselines": 2, "data": 5, "public": 23, "scratch": 4, "scripts": 34, "tests": 3 }`. |
| `$.non_runtime_env_vars[]` | absent → `6` entries | **E2-01**: `AUDIT_BACKUP_MAPS_KEY`, `BENCH_LIMIT`, `GOLD_DASHBOARD_PORT`, `GOOGLE_PLACES_API_KEY`, `NEXT_PUBLIC_PLATFORM_NAME`, `VERCEL_PREVIEW_URL`. |
| `$.tables[]` | absent → `31` entries | **E2-08**: `14` Postgres tables (`policies` or `deny_all_service_role_only` across all 7 `finding_v2_*` tables with `access_clients: ["service_role"]`) + `17` SQLite tables. |
| `$.requirements[]` | `39` → `41` (`+2`) | Added `F14-01`, `F14-02` (**E2-03**). Target deltas on existing requirements: |
| ↳ `F1-01`, `F1-02`, `F1-03`, `F1-04` | `route_ids` `45→43`, `sql_tables` `0→2` | **E2-06** excluded `cron_secret_bearer` + `public_catalog` (`-2`), **E1-05** canonical `resend-verification` `route_id`; **E2-04** bound SQLite `auth_rate_limit_events` + `users` (`sql_table_targets`). |
| ↳ `F1-06`, `F9-01` | `route_ids` `38→36`, `F9-01` `sql_tables` `14→15` | **E2-06** excluded `cron_secret_bearer` + `public_catalog` (`-2`); **E2-04** added SQLite `users` (`role`/`tenant` columns) to `F9-01`. |
| ↳ `F1-07` | `route_ids` `7→6` | **E2-07** excluded `POST /api/auth/logout` (`session_termination`); **E1-05** canonical `resend-verification` `route_id`. |
| ↳ `F8-01`, `F12-01`, `F12-02` | `F8-01` `env_vars` `52→41`; `F12-01/02` `env_vars` `12→10`, `sql_table_targets` `0→2` | **E2-01** filtered `11` non-runtime / dotenv-only vars out of `F8-01` and `2` audit vars (`AUDIT_BACKUP_MAPS_KEY`, `GOOGLE_PLACES_API_KEY`) out of `F12-01/02`; **E2-04** populated dialect-explicit `sql_table_targets`. |
| ↳ `F2-01`, `U2-01`, `U2-03`, `U2-04` | `sql_tables` `14→25`, `sql_table_targets` `0→31` | **E2-04** bound all `14` Postgres + `17` SQLite (`25` unique names); **E1-05** updated `resend-verification` `route_id`. |
| ↳ `F2-02` | `sql_table_targets` `0→14` | **E2-04** Postgres-only table targets (`sqlite` excluded cleanly). |
| ↳ `U1-01`, `U1-02`, `U1-03` | `route_ids` `38→37`, `sql_tables` `14→25`, `sql_table_targets` `0→31` | **E2-06** excluded `public_catalog` (`GET /api/developer/agents`); **E2-04** bound dialect-agnostic tables. |
| ↳ `U2-02` | `sql_tables` `14→25`, `os_command_sinks` `0→4` | **E2-04** bound all dialect-agnostic tables; **E2-05** bound `4` runtime `whatsapp-*` `os_command_sinks`; **E1-05** canonical `resend-verification` `route_id`. |
| ↳ `U3-04` | `route_ids` `31→30` | **E2-06** excluded bearer-only `POST /v1/agents/[agent_id]/run` while **E2-07** kept `POST /api/auth/logout` bound; **E1-05** canonical `resend-verification` `route_id`. |
| ↳ `F7-01`, `F7-02` | `route_ids` `45→45` | **E1-05** updated canonical `resend-verification` `route_id`. |
