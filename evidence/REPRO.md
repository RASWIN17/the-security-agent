# Phase 0.3 — Baseline Reproduction Sheet

Baseline captured directly from `packages/engine1-mapper` (`1.0.0`, schema `1.1.0`) and `packages/engine2-architect` (`4.4.0`, schema `4.4.0`) at pre-fix commit `50c4ce3` against `$TARGET` (`agent market`).

## Baseline Run Metadata

- **Node Version:** `v22.20.0`
- **Engine 1 Wall Time:** `52.89s` (`52891 ms`, CLI elapsed `51.59s`)
- **Engine 1 Schema / Structural Hash:** `1.1.0` / `861367fb6d07147b91bb339013e542a5`
- **Engine 2 Wall Time:** `0.84s` (`843 ms`)
- **Engine 2 Schema / Architecture Hash:** `4.4.0` / `8ad0f46f1f19609849b21c6dc60c75536bfb8bd13459921adc8f23970f37c44e`
- **Independent Oracle (`scripts/ground-truth-oracle.mjs`):** `11/11` PASS (`B-01` through `B-11`)
- **Snapshot Location:** `.fix-baseline/` (gitignored)

---

## Engine 1 Baseline Reproductions (`E1-01` to `E1-13`)

| Task | Severity | Reproduced | Observed Baseline Value (`.fix-baseline/structural-map.json`) |
|---|---|---|---|
| **E1-01** | HIGH | Yes | **31 routes** (`10 GET`, `19 POST`, `1 DELETE`, `1 PATCH`) inherit 15 bogus `db_writes` from boot-time `getDatabase()` DDL (`agent_email_connections`, `agent_runs`, `agent_task_history`, `api_keys`, `api_usage`, `auth_rate_limit_events`, `delivery_feedback`, `directory_parser_health`, `discovered_localities`, `finding_jobs`, `finding_stage_cache`, `recent_agent_activity`, `source_weight_adjustments`, `sqlite:dynamic`, `users`). `GET /api/auth/me`, `GET /api/developer/keys`, and `GET /api/agent/history` each report all 15 writes. `schema_ddl` field absent (`false`). |
| **E1-02** | HIGH | Yes | `sql_tables[]` has **14** entries (all Postgres from `.sql` files), **0** SQLite tables (`users` absent; `dialect` and `source_kind` fields absent). 17 SQLite tables (`14` in `src/lib/db/index.ts`, `3` in `src/lib/services/findingV2/nameRarityV2.ts`, including 11 SQLite-only tables) are missing. |
| **E1-03** | HIGH | Yes | `POST /api/outreach/approve` reports `db_reads: []`, `db_writes: []` (adapter factory `getDefaultApprovalAdapter()` methods unlinked). `GET /api/cron/finding-v2-cleanup` reports `db_reads: []`, `db_writes: []` (adapter factory `getCleanupAdapter()` methods unlinked). |
| **E1-04** | HIGH | Yes | `GET /api/cron/finding-v2-cleanup` has no `db_rpc` field and logs dynamic `import("@supabase/supabase-js")` at line 44 as an `opaque_edge` (`resolved_target: null`). All 3 service-role `.rpc()` mutations (`cleanup_expired_page_snapshots_v2`, `release_stale_claims_v2`, `cleanup_expired_serper_cache_v2`) and constructor-injected Supabase clients (`this.supabaseClient.from(this.tableName)`) are invisible. |
| **E1-05** | HIGH | Yes | `POST /api/auth/resend-verification` (1-line re-export of `resend-confirmation::POST`) reports `body_mode: "none"`, `guards: []`, `db_reads: []`, `db_writes: []`, while `POST /api/auth/resend-confirmation` reports `body_mode: "json"`, `db_reads: ["auth_rate_limit_events", "users"]`, and 15 `db_writes`. No `reexport_of` field exists. |
| **E1-06** | MEDIUM | Yes | `POST /api/agent/verify-v2`, `POST /api/agent/verify-unified-v2`, and `POST /api/agent/verify-outcome3` all report `has_realtime: false` (no `realtime[]`, `proxy_buffering_disabled`, or `route_config`). |
| **E1-07** | MEDIUM | Yes | No `os_command_calls` field exists in `structural-map.json`. `POST /api/agent/whatsapp-auto-send` and `POST /api/agent/whatsapp-autopilot` both report `guards: []` with zero OS-command sink metadata despite calling `child_process.spawn("python", ...)`. |
| **E1-08** | MEDIUM | Yes | `POST /v1/agents/[agent_id]/run`, `GET /v1/agents/[agent_id]/runs/[run_id]`, and `GET /api/cron/finding-v2-cleanup` all report `guards: []` despite calling `authenticateApiKey(authHeader)` and `isValidCronBearer(req)`. |
| **E1-09** | MEDIUM | Yes | No `auth_sdk_calls` field exists on entry points (`POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/auth/forgot-password`, `POST /api/auth/resend-confirmation`, `POST /api/auth/resend-verification`). |
| **E1-10** | MEDIUM | Yes | `sql_tables` entry for `finding_v2_outreach_claims` points to `supabase/migrations/20261201_02_finding_v2_audit_fixes.rollback.sql` and still contains dropped column `cooldown_bucket`. No top-level `excluded[]` field exists. |
| **E1-11** | LOW | Yes | Walker indexes **1,990** files (**1,291** under `.agents/`, **436** under `audit/`, 86.8% non-runtime) plus **595** `skipped_files` (**498** in `.agents/`, **61** in `audit/`). Engine 1 baseline wall time = **`52.89s`**. |
| **E1-12** | LOW | Yes | `GET /api/auth/me` and `POST /api/auth/logout` report `body_mode: "json"` (13 `GET` routes total report `body_mode: "json"`) due to `NextResponse.json(...)` calls. No `body_modes[]` field exists. |
| **E1-13** | LOW | Yes | `lockfile_dependencies` has **267** rows with **30** `is_direct: true` entries because both nested `postcss@8.4.31` (under `next`) and root `postcss@8.5.32` are marked `is_direct: true` (unique direct deps = 29). |

---

## Engine 2 Baseline Reproductions (`E2-01` to `E2-08`)

| Task | Severity | Reproduced | Observed Baseline Value (`.fix-baseline/security-architecture.json`) |
|---|---|---|---|
| **E2-01** | MEDIUM | Yes | `F8-01` binds all **52** env vars (`41` in `src/` code + `10` non-runtime-only code vars across `.agents/` and `audit/` + `1` `.env.example`-only `NEXT_PUBLIC_PLATFORM_NAME`). `F12-01`/`F12-02` bind `AUDIT_BACKUP_MAPS_KEY` and `GOOGLE_PLACES_API_KEY`. No `non_runtime_env_vars[]` field exists. |
| **E2-02** | MEDIUM | Yes | `unmapped_surface_warnings` has **670** entries: **19** in `src/` (`1` dynamic env lookup in `versioning.ts` + `18` static-string dynamic imports) and **651** outside `src/`. No `non_runtime_summary` field exists. |
| **E2-03** | MEDIUM | Yes | `F14_REALTIME_STREAMING` is in `excluded_categories[]` (*"No has_realtime signals in entry_points/files, no direct WebSocket/SSE packages, and no /stream\|/events\|/ws\|/socket routes detected."*). |
| **E2-04** | MEDIUM | Yes | `F2-01` (and `F2-02`, `F9-01`, `U1-*`, `U2-*`) binds only the **14** Postgres tables (`users` absent; no `sql_table_targets` dialect metadata). All 11 SQLite-only tables are unbound. |
| **E2-05** | MEDIUM | Yes | `U2-03` is XML/XXE (`"Any XML or structured document parser handling untrusted input MUST disable external entity resolution..."`); `U2-02` binds all 45 routes generically with no `os_command_sinks` metadata for the 2 `whatsapp` routes. |
| **E2-06** | LOW | Yes | `POST /v1/agents/[agent_id]/run`, `GET /v1/agents/[agent_id]/runs/[run_id]`, `GET /api/cron/finding-v2-cleanup`, and `GET /api/developer/agents` are all classified `session_protected_required`. `U3-04` (CSRF) binds `POST /v1/agents/[agent_id]/run`. |
| **E2-07** | LOW | Yes | `POST /api/auth/logout` is classified `public_auth_endpoint` and is bound by `F1-07` alongside 6 other `public_auth_endpoint` routes (`oauth/google/callback`, `/auth/callback`, `forgot-password`, `login`, `resend-confirmation`, `resend-verification`). |
| **E2-08** | BONUS | Yes | No top-level `tables[]` RLS metadata field exists on `ArchitectureOutput`. All **7** RLS-enabled 0-policy Postgres tables (`finding_v2_mobile_domain_seen`, `finding_v2_outreach_approvals`, `finding_v2_outreach_claims`, `finding_v2_page_snapshots`, `finding_v2_rate_limits`, `finding_v2_serper_cache`, `finding_v2_serper_usage`) lack `rls.pattern` and `access_clients` contract metadata for Engine 3. |
