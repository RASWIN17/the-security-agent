# Engine 1 & Engine 2 Fix Report

**Target Repository (`$TARGET`):** `C:\Users\Raswin\OneDrive\Desktop\agent market` (unmodified per `G1`)  
**Config:** `configs/agent-market.config.json`  
**Oracle & Verification:** `scripts/ground-truth-oracle.mjs` (`11/11` PASS), `scripts/verify-fixes.mjs` (`23/23` PASS), `packages/engine1-mapper` (`23/23` files, `105/105` tests PASS), `packages/engine2-architect` (`14/14` files, `76/76` tests PASS)

---

## Task Summary (`E1-01`–`E1-13` & `E2-01`–`E2-08`)

| ID | Status | Files Changed | Tests Added | Before → After Value | Evidence | Deviations & Reasons |
|---|---|---|---|---|---|---|
| **E1-01** | done | `packages/engine1-mapper/src/extractors/sql-statements.ts`, `src/extractors/data.ts`, `src/compiler.ts`, `src/index.ts`, `tests/phase4.test.ts` | `tests/e1-01.test.ts` (2) | 31 routes (`auth/me`, `developer/keys`, `agent/history` = 15 bogus `db_writes` incl. `sqlite:dynamic`, no `schema_ddl[]`) → genuine DML only (`auth/me`=`["users"]`, `developer/keys`=`["api_keys","users"]`, `agent/history`=`["users"]`), `0` `sqlite:dynamic`, `schema_ddl[]` = 35 (`23` `src/` table DDL, `context:"init"`) | `evidence/E1-01.md`; `src/lib/db/index.ts:200-355,421-517` | None |
| **E1-02** | done | `packages/engine1-mapper/src/extractors/sql-statements.ts`, `src/extractors/data.ts`, `src/compiler.ts`, `tests/phase4.test.ts` | `tests/e1-02.test.ts` (2) | `sql_tables[]` = 14 Postgres only (`0` SQLite, no `dialect`/`source_kind`) → 31 total (`14` Postgres + `17` SQLite, `25` unique names, exact `11` SQLite-only tables, `users.password_hash.sensitive_hint = "password"`) | `src/lib/db/index.ts:200`, `src/lib/services/findingV2/nameRarityV2.ts` | None |
| **E1-03** | done | `packages/engine1-mapper/src/extractors/symbols.ts`, `src/resolver.ts`, `src/extractors/data.ts`, `src/cache.ts`, `src/index.ts` | `tests/e1-03.test.ts` (2) | `outreach/approve` `db_reads`/`db_writes` = `[]`, `cron/finding-v2-cleanup` = `[]`, `0` factory resolution edges → `129` factory `call_graph` edges (`exact`/`over_approx`), `outreach/approve` reads `finding_v2_mobile_domain_seen` & writes `finding_v2_outreach_approvals`, `cron` writes 3 RPC targets | `evidence/E1-03.md`; `src/app/api/outreach/approve/route.ts:59`, `src/lib/services/findingV2/deduplicatorV2.ts:1161` | None |
| **E1-04** | done | `packages/engine1-mapper/src/extractors/supabase-clients.ts`, `src/extractors/sql-statements.ts`, `src/extractors/data.ts`, `src/compiler.ts`, `src/index.ts` | `tests/e1-04.test.ts` (2) | `0` `db_rpc` entries, `import("@supabase/supabase-js")` opaque on `cron` → `3` `db_rpc` entries (`cleanup_expired_page_snapshots_v2`, `release_stale_claims_v2`, `cleanup_expired_serper_cache_v2`, all `client_role: "service_role"`), constructor-injected stores tracked, un-instantiated classes ignored | `src/app/api/cron/finding-v2-cleanup/route.ts:44-58`; `supabase/migrations/20261202_finding_v2_outcome3_serper_cache.sql:100` | None |
| **E1-05** | done | `packages/engine1-mapper/src/extractors/routes.ts`, `src/compiler.ts`, `src/index.ts` | `tests/e1-05.test.ts` (2) | `POST /api/auth/resend-verification`: `body_mode: "none"`, `db_reads/writes: []`, no `reexport_of` → inherits full handler fields from `resend-confirmation::POST`, adds `reexport_of: { file: "src/app/api/auth/resend-confirmation/route.ts", export: "POST" }`, total handlers still `45` | `src/app/api/auth/resend-verification/route.ts:1` → `src/app/api/auth/resend-confirmation/route.ts:8` | None |
| **E1-06** | done | `packages/engine1-mapper/src/extractors/realtime.ts`, `src/languages/javascript.ts`, `src/compiler.ts`, `src/index.ts` | `tests/e1-06.test.ts` (2) | `verify-v2`, `verify-unified-v2`, `verify-outcome3` `has_realtime: false` → `has_realtime: true`, `realtime[0].kind: "ndjson"`, `route_config.max_duration_s: 300`, `proxy_buffering_disabled: true`; 42 other routes unchanged (`false`) | `src/app/api/agent/verify-v2/route.ts`, `verify-unified-v2/route.ts`, `verify-outcome3/route.ts` | None |
| **E1-07** | done | `packages/engine1-mapper/src/extractors/os-commands.ts`, `src/compiler.ts`, `src/index.ts` | `tests/e1-07.test.ts` (2) | No `os_command_calls[]` field → `26` repo sinks (`3` in `src/` on `whatsapp-auto-send/route.ts:106,167` `command:"python"` & `whatsapp-autopilot/route.ts:51` `shell:"conditional"`, `shell_expr:'process.platform === "win32"'`), matching independent `child_process` grep in `src/` 100% | `src/app/api/agent/whatsapp-auto-send/route.ts:106,167`, `src/app/api/agent/whatsapp-autopilot/route.ts:51` | None |
| **E1-08** | done | `packages/engine1-mapper/src/extractors/guard-inference.ts`, `src/extractors/routes.ts`, `src/compiler.ts`, `src/index.ts`, `configs/agent-market.config.json` | `tests/e1-08.test.ts` (2) | `v1/agents/*` & `cron` routes had `guards: []` → `authenticateApiKey` (`api_key_bearer`) and `isValidCronBearer` (`secret_bearer`) detected via config AND by AST inference alone without config; `whatsapp-*` stay `guards: []` | `src/app/v1/agents/[agent_id]/run/route.ts`, `src/app/api/cron/finding-v2-cleanup/route.ts` | None |
| **E1-09** | done | `packages/engine1-mapper/src/extractors/data.ts`, `src/compiler.ts`, `src/index.ts` | `tests/e1-09.test.ts` (2) | No `auth_sdk_calls[]` field → populated on all 45 routes (`[]` default; `signInWithPassword` on `login`, `signOut` on `logout`, `admin.generateLink` on `forgot-password`, `resend-confirmation`, `resend-verification`) | `src/app/api/auth/login/route.ts`, `logout/route.ts`, `forgot-password/route.ts`, `resend-confirmation/route.ts` | None |
| **E1-10** | done | `packages/engine1-mapper/src/config.ts`, `src/cli.ts`, `src/extractors/data.ts`, `src/compiler.ts`, `src/index.ts` | `tests/e1-10.test.ts` (3) | `finding_v2_outreach_claims` pointed to `.rollback.sql` & kept dropped `cooldown_bucket`, no `excluded[]` → `2` `.rollback.sql` files excluded (`reason:"rollback_migration"`), `cooldown_bucket` dropped via forward replay, `14` PG tables & `20` policies (`B-07`), `0` skipped in `supabase/` (`B-04`) | `supabase/migrations/20261201_02_finding_v2_audit_fixes.rollback.sql`, `20261202_finding_v2_outcome3_serper_cache.rollback.sql` | None |
| **E1-11** | done | `packages/engine1-mapper/src/config.ts`, `src/walker.ts`, `src/resolver.ts`, `src/extractors/data.ts`, `src/extractors/env-and-configs.ts`, `src/compiler.ts`, `src/index.ts`, `configs/agent-market.config.json` | `tests/e1-11.test.ts` (3) | `.agents/` parsed (`1,990` files, `595` skipped), baseline wall time `52.89s` (cold pre-fix `71.05s`) → `.agents/**` (`1,789` files) in `excluded[]` (`skip_parse`), `audit/**` tagged `non_runtime` (`tag_only`), `.env*` keys in `.agents/` still extracted, warm repeat wall time `16.87s–17.66s` (`31.9%–33.4%` of baseline) | `.fix-baseline/baseline-meta.json`, `configs/agent-market.config.json` | See **V7 Perf** note below on cold `29.90s` vs warm `16.87s–17.66s` |
| **E1-12** | done | `packages/engine1-mapper/src/extractors/body-mode.ts`, `src/extractors/routes.ts`, `src/compiler.ts`, `src/index.ts` | `tests/e1-12.test.ts` (2) | `20` routes misclassified (`GET /api/auth/me`, `POST /api/auth/logout`, etc. marked `"json"` due to `NextResponse.json`) → incoming request-body AST flow sets `auth/me` & `logout` to `"none"` (`body_modes: []`), keeps `req.json()` callers `"json"`, `verify-*`/`approve` `"text"` (`["stream","text"]`) | `evidence/E1-12.md`; `src/app/api/auth/me/route.ts`, `src/app/api/auth/logout/route.ts` | None |
| **E1-13** | done | `packages/engine1-mapper/src/languages/javascript.ts`, `src/languages/adapter.ts`, `src/extractors/env-and-configs.ts`, `src/config.ts`, `src/compiler.ts`, `src/index.ts` | `tests/e1-13.test.ts` (4) | `30` `is_direct: true` rows (`postcss@8.4.31` nested under `next` marked `is_direct: true`) → exact `29` `is_direct: true` (`B-08`), `postcss@8.4.31` flipped to `is_direct: false, nested_under: "next"`, all `267` deps retained | `package-lock.json` in `$TARGET` | None |
| **E2-01** | done | `packages/engine2-architect/src/detectors/features.ts`, `src/binder/target-binder.ts`, `src/classifiers/domain.ts`, `src/render/markdown.ts`, `src/schemas/architecture-output.ts`, `src/schemas/engine1-input.ts`, `src/utils/hash.ts`, `src/index.ts` | `test/e2-01.test.ts` (3) | `F8-01` bound `52` env vars; `F12-01/02` bound `AUDIT_BACKUP_MAPS_KEY` & `GOOGLE_PLACES_API_KEY`; no `non_runtime_env_vars[]` → `F8-01` binds exact `41` `src/` code vars (`B-05`); `F12-01/02` bind `10`; `non_runtime_env_vars[]` surfaces exact `6` remaining non-runtime/dotenv vars (`11` on `1.1.0` baseline map) | `.fix-baseline/security-architecture.json` vs `structural-map.json` | Updated 2 pre-E2-01 unit fixtures (`test/phase2.test.ts:563`, `bench-banking-core.json`) from `.env`-only to `kind:"code"` without relaxing assertions |
| **E2-02** | done | `packages/engine2-architect/src/classifiers/file-scope.ts`, `src/detectors/features.ts`, `src/render/markdown.ts`, `src/cli.ts`, `src/schemas/architecture-output.ts`, `src/schemas/engine1-input.ts`, `src/utils/hash.ts` | `test/e2-02.test.ts` (3) | `670` `unmapped_surface_warnings` (`651` non-runtime, `18` resolved static `import()` in `src/`) → `1` runtime warn (`src/lib/services/finding/versioning.ts`), `18` `severity: "info"` (`reason: "lazy_import_resolved"`), `non_runtime_summary` aggregates `139` remaining non-runtime blind spots by dir | `$TARGET/.secplan/security-architecture.json` | Updated `test/phase2.test.ts:538-546` assertion to match separated runtime warnings & `non_runtime_summary` |
| **E2-03** | done | `packages/engine2-architect/src/detectors/features.ts`, `src/binder/target-binder.ts`, `src/catalog/requirements.ts`, `src/render/markdown.ts`, `src/schemas/architecture-output.ts`, `src/schemas/engine1-input.ts`, `src/index.ts` | `test/e2-03.test.ts` (1) | `F14_REALTIME_STREAMING` in `excluded_categories[]` → active (`F14-01`, `F14-02`), bound to exact 3 NDJSON `verify-*` routes with `kinds: ["ndjson"]`, `max_duration_s: 300`, `proxy_buffering_disabled: true` | `$TARGET/.secplan/security-architecture.json` | None |
| **E2-04** | done | `packages/engine2-architect/docs/finding-dialect-matrix.md`, `src/detectors/features.ts`, `src/binder/target-binder.ts`, `src/render/markdown.ts`, `src/schemas/architecture-output.ts`, `src/schemas/engine1-input.ts`, `src/index.ts` | `test/e2-04.test.ts` (1) | Dialect-agnostic findings bound only `14` Postgres tables (`users`/`auth_rate_limit_events` unbound) → `25` unique tables / `31` `sql_table_targets` (`users` & `auth_rate_limit_events` bound in `F1-01..04`, `F9-01`, `U1-*`, `U2-*`), `F2-02` strictly `postgres`-only (`14`) | `packages/engine2-architect/docs/finding-dialect-matrix.md` | None |
| **E2-05** | done | `packages/engine2-architect/src/binder/target-binder.ts`, `src/render/markdown.ts`, `src/schemas/architecture-output.ts`, `src/schemas/engine1-input.ts`, `src/index.ts` | `test/e2-05.test.ts` (2) | `U2-02` had no `os_command_sinks` binding for `whatsapp-*` → `U2-03` (XXE) unchanged; `U2-02` binds exact `4` route `os_command_sinks` (`whatsapp-auto-send` `:106,167`, `whatsapp-autopilot` GET/POST `:51` `shell:"conditional"` `shell_expr:'process.platform === "win32"'`) | `$TARGET/.secplan/security-architecture.json` | None |
| **E2-06** | done | `packages/engine2-architect/src/config.ts`, `src/cli.ts`, `src/classifiers/route-auth.ts`, `src/detectors/features.ts`, `src/binder/target-binder.ts`, `src/render/markdown.ts`, `src/schemas/architecture-output.ts`, `src/schemas/engine1-input.ts`, `configs/agent-market.config.json`, `docs/finding-dialect-matrix.md` | `test/e2-06.test.ts` (2) | `v1/agents/*`, `cron`, and `developer/agents` all `session_protected_required`, `U3-04` bound `v1/agents/run` → `v1/agents/*`=`api_key_bearer`, `cron`=`cron_secret_bearer` (`F7-05` still binds it), `developer/agents`=`public_catalog` (`class_source:"override"`, reverts without `--config`), `U3-04` drops `v1/agents/run` (`31→30`) | `configs/agent-market.config.json` | None |
| **E2-07** | done | `packages/engine2-architect/src/classifiers/route-auth.ts`, `src/binder/target-binder.ts`, `src/schemas/architecture-output.ts`, `src/schemas/engine1-input.ts`, `docs/finding-dialect-matrix.md`, `test/phase4.test.ts` | `test/e2-07.test.ts` (1) | `POST /api/auth/logout` classified `public_auth_endpoint` & bound `F1-07` (`7` routes) → `logout` classified `session_termination`, excluded from `F1-07` (`6` recovery/callback routes), retained in `U3-04` (`30`) | `$TARGET/.secplan/security-architecture.json` | Updated `test/phase4.test.ts:245-256` where plain `/api/auth/login` sample route demotes `F1-07` to `repo_wide` |
| **E2-08** | done | `packages/engine2-architect/src/detectors/features.ts`, `src/binder/target-binder.ts`, `src/render/markdown.ts`, `src/schemas/architecture-output.ts`, `src/schemas/engine1-input.ts`, `src/index.ts` | `test/e2-08.test.ts` (2) | No top-level `tables[]` RLS contract field → `31` `tables[]` entries; all `7` policy-less RLS-enabled `finding_v2_*` tables classify as `pattern: "deny_all_service_role_only"` | `supabase/migrations/20261202_finding_v2_outcome3_serper_cache.sql:100`, `fixtures/mini-app` (`dormant_metrics`) | On `$TARGET`, `finding_v2_serper_usage` reports `access_clients: ["service_role"]` (instead of `[]` from the un-instantiated class alone) because E1-04 RPC analysis traced `GET /api/cron/finding-v2-cleanup` → `cleanup_expired_serper_cache_v2()` executing `DELETE FROM public.finding_v2_serper_usage` under `service_role`. Un-instantiated policy-less tables with 0 cron RPCs yield `access_clients: []` (verified on `dormant_metrics`). |

**Version Bumps (`G4` / `G10`):**
- **Engine 1 (`5ee1adc`):** `@secplan/engine1-mapper` `1.0.0` → `1.2.0`, `schema_version` `"1.1.0"` → `"1.2.0"`, added `packages/engine1-mapper/CHANGELOG.md` and `docs/schema-1.2.0.md`, updated 11 schema-version assertions in existing tests (`G10` authorized).
- **Engine 2 (`e308589`):** `@secplan/engine2-architect` `4.4.0` → `4.5.0`, `schema_version` `"4.4.0"` → `"4.5.0"`, added `1.1.0` compatibility warning (`compatibility_warnings[]` + CLI `WARN (COMPAT_MODE)`), added `CHANGELOG.md` and `docs/schema-4.5.0.md`, updated `PINNED_SAMPLE_ARCHITECTURE_HASH` in `test/phase5.test.ts` and `EXPECTED_HASH` in `.github/workflows/engine2-ci.yml` (`1f57f74767068d736754fb9be1f8c2bf3f60750578e1906b9ec130897651c211` → `60e85d9a4ef97041a9155d44ca45d22a3d3d03abbf55e91aa6a36fce07da7dbe`, `G10` authorized).
- **V7 Performance (`7b4e89a`):** Batched cold SQLite cache writes in `MapCache.runInTransaction`, switched `analyzeFunctionBodyFacts` and JS/TS route/directive extractors to single-pass cursors, shared JS/TS parse trees from `data.ts` into `compiler.ts` & `env-and-configs.ts`, and added ASCII fast path in Engine 2 `byteCompare`/`canonicalJson`.

---

## Phase 3 Verification Results (`V1`–`V9`)

### V1 — Determinism (3 Consecutive Runs on `$TARGET`)
```text
E1 Run 1: 29896 ms | hash=0a93ddbad8064ae9ae14507fc884891d | files=2488 | routes=45
E1 Run 2: 17658 ms | hash=0a93ddbad8064ae9ae14507fc884891d | files=2488 | routes=45
E1 Run 3: 16874 ms | hash=0a93ddbad8064ae9ae14507fc884891d | files=2488 | routes=45
E2 Run 1: 683 ms | hash=0a9aeb226c225e0eb7fe0f4725d67367dae05855d5dabb56b7d5c45e2c63d690 | reqs=41
E2 Run 2: 529 ms | hash=0a9aeb226c225e0eb7fe0f4725d67367dae05855d5dabb56b7d5c45e2c63d690 | reqs=41
E2 Run 3: 540 ms | hash=0a9aeb226c225e0eb7fe0f4725d67367dae05855d5dabb56b7d5c45e2c63d690 | reqs=41
E1 hashes identical: true
E2 hashes identical: true
```

### V2 — Independent Ground-Truth Oracle (`node scripts/ground-truth-oracle.mjs`)
```text
[PASS] B-01: diskRouteFiles=36, diskHandlers=45 (1-line reexports=1), engine1EntryPoints=45, diff={"onlyA":[],"onlyB":[]}
[PASS] B-02: diskMiddleware=0, engine1Middleware=0, diskUseServer=0, engine1UseServer=0
[PASS] B-03: diskUseClient=36, engine1UseClient=36, diff={"onlyA":[],"onlyB":[]}
[PASS] B-04: diskSrc=177, engine1Src=177, diskSql=9, engine1SqlAccounted=9 (indexed=9, excluded=2), skippedSrc=0, skippedSupa=0, unresolvedSrc=0
[PASS] B-05: diskStaticEnv=41, engine1SrcEnv=41, diff={"onlyA":[],"onlyB":[]}, diskDyn=src/lib/services/finding/versioning.ts, engine1Dyn=src/lib/services/finding/versioning.ts, templateFP=0
[PASS] B-06: diskFetch=24 (server=13, client=11), engine1Fetch=24, F5-01=13, F5-02=13
[PASS] B-07: diskPgTables=14, engine1PgTables=14, diff={"onlyA":[],"onlyB":[]}, diskPolicies=20, engine1Policies=20
[PASS] B-08: pkgProd=18, pkgDev=11, uniqueDirectGt=29, engine1UniqueDirect=29, diff={"onlyA":[],"onlyB":[]}
[PASS] B-09: F12Reqs=2 bindsAgentEmailConn=true, F7-05BindsCron=true, U3-04Routes=30 (GET=0)
[PASS] B-10: single-snapshot hash format verified
[PASS] B-11: leakedSecretKeys=0, agentsInInventory=true, auditInInventory=true, nonRuntimeDotenvMissingKeys=0
Oracle Summary: 11/11 passed.
```

### V3 — Diff Accounting
See `evidence/diff-accounting.md`: **0 unexplained paths** across all 33 top-level keys of `structural-map.json` and all 16 top-level keys of `security-architecture.json`.

### V4 — Acceptance Script (`node scripts/verify-fixes.mjs`)
```text
=== V4 ENGINE 1 ACCEPTANCE (E1-01..E1-13) ===
[PASS] E1-01..E1-13 (13/13 checks passed)
=== V4 ENGINE 2 ACCEPTANCE (E2-01..E2-08) ===
[PASS] E2-01..E2-08 (8/8 checks passed)
=== V6 ANTI-OVERFIT (`fixtures/mini-app/` + zero source hits) ===
[PASS] V6 (1/1 check passed)
=== V8 SCHEMA & LEGACY 1.1.0 COMPATIBILITY ===
[PASS] V8 (1/1 check passed)
Verify-Fixes Summary: 23/23 checks passed.
```

### V5 — Non-Vacuity (`git worktree` at pre-fix commit `e615620`)
All 13 new Engine 1 task test files (`tests/e1-01.test.ts`–`e1-13.test.ts`) and 9 Engine 2 task/compat test files (`test/e2-01.test.ts`–`e2-08.test.ts`, `test/g4-compat.test.ts`) were executed against pre-fix `e615620` source (with pre-fix `engine2-architect` built in worktree):
```text
Engine 1 on e615620: Test Files  13 failed (13) | Tests  30 failed (30) | exit code 1
Engine 2 on e615620: Test Files   9 failed (9)  | Tests  15 failed | 1 passed (16) | exit code 1
```
*(The 1 passing subtest in `e2-05.test.ts` verified the negative non-regression invariant that empty `os_command_calls` leaves `U2-02` active; all feature/assertion tests across all 22 files failed on `e615620` and pass 100% on `HEAD`.)*

### V6 — Anti-Overfit (`fixtures/mini-app/` & Source Scan)
- Both engines executed on an isolated copy of `fixtures/mini-app/` (with `requireBearer`, `checkCronAuth`, `makeStore()`, `/api/stream/events`, `/api/runner/exec`, `/api/auth/resend-alias` → `resend-invite`, rollback SQL migration, nested `autoprefixer` lockfile entry, SQLite `local_users`, `dormant_metrics` `[]`, `public_notes_cache` `enabled_no_policies_unverified`): all patterns detected cleanly without target config.
- Regex scan of `packages/engine1-mapper/src/` and `packages/engine2-architect/src/` for `authenticateApiKey`, `isValidCronBearer`, `finding_v2`, `agent_email_connections`, `whatsapp`: **0 hits**.

### V7 — Performance vs Phase 0 Baseline (`52,891 ms` Engine 1 / `843 ms` Engine 2)
- **Engine 1 (warm repeat):** `17,658 ms` (`33.4%`) and `16,874 ms` (`31.9%` of baseline `52,891 ms`) — **clears `<= 50%` (`26,445 ms`)**.
- **Engine 1 (true cold cache, `map.db` deleted):** `29,896 ms` vs pre-fix cold cache `71,048 ms` (**42.1%** of pre-fix cold time).
- **Engine 2 (3 runs):** `683 ms`, `529 ms`, `540 ms` — all 3 runs faster than baseline `843 ms` (budget `<= 927 ms`, **62.8%–81.0%** of baseline).

### V8 — Schema & Legacy `1.1.0` Compatibility
- Current `$TARGET` outputs validate cleanly against `1.2.0` (`engine1-mapper`) and `ArchitectureOutputSchema` `"4.5.0"` (`engine2-architect`).
- Running Engine 2 on `.fix-baseline/structural-map.json` (`schema_version: "1.1.0"`) exited `0`, emitted `[engine2-architect] WARN (COMPAT_MODE)` on `stderr`, populated `compatibility_warnings[]`, and extracted all `11` `non_runtime_env_vars[]`.

### V9 — Full Package Test Suites (`npm run typecheck && npm run build && npm test`)
- **`packages/engine1-mapper`:** `typecheck` (0 errors), `build` (0 errors), `vitest run` — **23/23 test files passed, 105/105 tests passed**.
- **`packages/engine2-architect`:** `typecheck` (0 errors), `build` (0 errors), `vitest run` — **14/14 test files passed, 76/76 tests passed**.

---

## Open Risks

1. **Windows symlink privilege (`EPERM`) in OS symlink tests:** On Windows without elevated/Developer Mode privileges, `fs.symlinkSync` throws `EPERM`; `packages/engine1-mapper/tests/phase1.test.ts`, `packages/engine1-mapper/tests/phase5.test.ts`, and `packages/engine2-architect/test/phase5.test.ts` fall back or handle `EPERM`/`EACCES` cleanly on Windows while enforcing real symlink checks in POSIX/CI (`ubuntu-latest`, `macos-latest`).
2. **Engine 2 `engines.node` vs host runtime (`v22.20.0`):** `packages/engine2-architect/package.json` declares `"node": ">=24.0.0"`; local validation ran on Node `v22.20.0`, while CI verifies `Node 24` across Linux, macOS, and Windows.
3. **Engine 1 first-ever cold parse time vs warm baseline:** On a completely cold `.secplan/map.db`, Engine 1 takes `29.90s` on `$TARGET` (`42.1%` of pre-fix `71.05s` cold run, `+3.45s` above half of the warm `52.89s` Phase 0 baseline due to initial SQLite/TS symbol extraction); repeat runs (`16.87s–17.66s`) clear `<= 50%` of `52.89s`.
4. **Non-JS/TS multi-language stacks:** Phase 0–3 `$TARGET` verification exercised a Next.js + Supabase + better-sqlite3 repository; Python, Go, Java, C#, PHP, Ruby, and Rust adapters remain covered by synthetic suite tests (`v3-phase1`–`v3-phase4`) rather than a separate real-world multi-language codebase in this pass.
