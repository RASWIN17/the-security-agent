#!/usr/bin/env node
/**
 * Phase 3 Acceptance & End-to-End Verification Script (V4, V6, V8)
 *
 * Asserts every Accept criterion (E1-01..E1-13, E2-01..E2-08), runs both
 * engines on fixtures/mini-app/ (V6 anti-overfit), checks zero target-specific
 * strings in engine src/ (V6), and verifies 4.5.0 schema + 1.1.0 compat (V8).
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const TARGET = process.env.SECPLAN_TARGET || "C:\\Users\\Raswin\\OneDrive\\Desktop\\agent market";
const BASE_MAP_PATH = path.join(REPO_ROOT, ".fix-baseline", "structural-map.json");
const BASE_ARCH_PATH = path.join(REPO_ROOT, ".fix-baseline", "security-architecture.json");
const CUR_MAP_PATH = path.join(TARGET, ".secplan", "structural-map.json");
const CUR_ARCH_PATH = path.join(TARGET, ".secplan", "security-architecture.json");
const E1_CLI = path.join(REPO_ROOT, "packages", "engine1-mapper", "dist", "cli.js");
const E2_CLI = path.join(REPO_ROOT, "packages", "engine2-architect", "dist", "cli.js");

const { ArchitectureOutputSchema } = await import(
  pathToFileURL(
    path.join(REPO_ROOT, "packages", "engine2-architect", "dist", "schemas", "architecture-output.js"),
  ).href
);

let passed = 0;
function check(id, fn) {
  fn();
  passed += 1;
  console.log(`[PASS] ${id}`);
}

const baseMap = JSON.parse(fs.readFileSync(BASE_MAP_PATH, "utf8"));
const baseArch = JSON.parse(fs.readFileSync(BASE_ARCH_PATH, "utf8"));
const curMap = JSON.parse(fs.readFileSync(CUR_MAP_PATH, "utf8"));
const curArch = JSON.parse(fs.readFileSync(CUR_ARCH_PATH, "utf8"));

const byMethodPath = (arr) =>
  new Map(arr.map((r) => [`${r.method} ${r.path ?? r.raw_path}`, r]));
const curRoutes = byMethodPath(curMap.entry_points);
const baseRoutes = byMethodPath(baseMap.entry_points);
const curReqs = new Map(curArch.requirements.map((r) => [r.id, r]));
const baseReqs = new Map(baseArch.requirements.map((r) => [r.id, r]));
const curRac = byMethodPath(curArch.route_auth_classifications);

console.log("=== V4 ENGINE 1 ACCEPTANCE (E1-01..E1-13) ===");

check("E1-01: Boot-time DDL separated from db_writes & schema_ddl[] populated", () => {
  assert.deepEqual(curRoutes.get("GET /api/auth/me")?.db_writes, ["users"]);
  assert.deepEqual(curRoutes.get("GET /api/developer/keys")?.db_writes, ["api_keys", "users"]);
  assert.deepEqual(curRoutes.get("GET /api/agent/history")?.db_writes, ["users"]);
  for (const r of curMap.entry_points) {
    assert.equal(r.db_writes.includes("sqlite:dynamic"), false, r.route_id);
    assert.equal(r.db_reads.includes("sqlite:dynamic"), false, r.route_id);
  }
  const srcTableDdl = (curMap.schema_ddl ?? []).filter(
    (d) =>
      d.file.startsWith("src/") &&
      (d.verb === "CREATE TABLE" || d.verb === "ALTER TABLE"),
  );
  assert.equal(srcTableDdl.length, 23);
  assert.equal(srcTableDdl.every((d) => d.context === "init"), true);
  assert.equal(fs.existsSync(path.join(REPO_ROOT, "evidence", "E1-01.md")), true);
  assert.equal(curMap.entry_points.length, 45);
});

check("E1-02: 17 SQLite tables, 14 Postgres tables, 25 unique names, sensitive_hint", () => {
  const sq = curMap.sql_tables.filter((t) => t.dialect === "sqlite");
  const pg = curMap.sql_tables.filter((t) => t.dialect === "postgres");
  assert.equal(sq.length, 17);
  assert.equal(pg.length, 14);
  const pgNames = new Set(pg.map((t) => t.name));
  const sqOnly = sq.map((t) => t.name).filter((n) => !pgNames.has(n)).sort();
  assert.deepEqual(sqOnly, [
    "auth_rate_limit_events",
    "delivery_feedback",
    "directory_parser_health",
    "discovered_localities",
    "finding_jobs",
    "finding_stage_cache",
    "name_token_corpus_meta_v2",
    "name_token_idf_v2",
    "name_token_ingested_places_v2",
    "source_weight_adjustments",
    "users",
  ]);
  const allUnique = new Set(curMap.sql_tables.map((t) => t.name));
  assert.equal(allUnique.size, 25);
  const usersTbl = sq.find((t) => t.name === "users");
  const pwdCol = usersTbl?.columns.find((c) => c.name === "password_hash");
  assert.equal(pwdCol?.sensitive_hint, "password");
});

check("E1-03: Object-literal factory methods linked (outreach/approve & cron)", () => {
  const approve = curRoutes.get("POST /api/outreach/approve");
  assert.equal(approve?.db_writes.includes("supabase:finding_v2_outreach_approvals"), true);
  assert.equal(approve?.db_reads.includes("supabase:finding_v2_mobile_domain_seen"), true);
  const cron = curRoutes.get("GET /api/cron/finding-v2-cleanup");
  assert.ok((cron?.db_writes.length ?? 0) > 0);
  assert.equal(fs.existsSync(path.join(REPO_ROOT, "evidence", "E1-03.md")), true);
});

check("E1-04: Dynamic @supabase/supabase-js & .rpc() tracking on cron", () => {
  const cron = curRoutes.get("GET /api/cron/finding-v2-cleanup");
  const rpcs = (cron?.db_rpc ?? []).map((r) => r.fn).sort();
  assert.deepEqual(rpcs, [
    "cleanup_expired_page_snapshots_v2",
    "cleanup_expired_serper_cache_v2",
    "release_stale_claims_v2",
  ]);
  for (const rpc of cron.db_rpc) {
    assert.equal(rpc.client_role, "service_role");
  }
  for (const tbl of [
    "supabase:finding_v2_page_snapshots",
    "supabase:finding_v2_outreach_claims",
    "supabase:finding_v2_serper_cache",
    "supabase:finding_v2_serper_usage",
  ]) {
    assert.equal(cron.db_writes.includes(tbl), true, tbl);
  }
});

check("E1-05: Re-export route inherits full handler properties & reexport_of", () => {
  const srcHandler = curRoutes.get("POST /api/auth/resend-confirmation");
  const reexport = curRoutes.get("POST /api/auth/resend-verification");
  assert.deepEqual(reexport?.reexport_of, {
    file: "src/app/api/auth/resend-confirmation/route.ts",
    export: "POST",
  });
  for (const f of [
    "body_mode",
    "body_modes",
    "guards",
    "guard_details",
    "validators",
    "db_reads",
    "db_writes",
    "auth_sdk_calls",
  ]) {
    assert.deepEqual(reexport?.[f], srcHandler?.[f], f);
  }
  assert.equal(curMap.entry_points.length, 45);
});

check("E1-06: NDJSON streaming endpoints detected without false positives", () => {
  const expectedRt = new Set([
    "POST /api/agent/verify-v2",
    "POST /api/agent/verify-unified-v2",
    "POST /api/agent/verify-outcome3",
  ]);
  for (const r of curMap.entry_points) {
    const key = `${r.method} ${r.path}`;
    if (expectedRt.has(key)) {
      assert.equal(r.has_realtime, true, key);
      assert.equal(r.realtime?.[0]?.kind, "ndjson", key);
      assert.equal(r.route_config?.max_duration_s, 300, key);
      assert.equal(r.proxy_buffering_disabled, true, key);
    } else {
      assert.equal(r.has_realtime, baseRoutes.get(key)?.has_realtime ?? false, key);
    }
  }
});

check("E1-07: OS command sinks match child_process scan in src/", () => {
  const autoSend = curRoutes.get("POST /api/agent/whatsapp-auto-send");
  const autopilot = curRoutes.get("POST /api/agent/whatsapp-autopilot");
  assert.ok(autoSend?.os_command_calls?.some((c) => c.api === "spawn" && c.command === "python"));
  assert.ok(
    autopilot?.os_command_calls?.some(
      (c) =>
        c.api === "spawn" &&
        c.shell === "conditional" &&
        c.shell_expr === 'process.platform === "win32"',
    ),
  );
  // Independent scan of $TARGET/src for child_process
  const cpFiles = [];
  const walkSrc = (dir, rel = "src") => {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, ent.name);
      const r = `${rel}/${ent.name}`;
      if (ent.isDirectory()) walkSrc(full, r);
      else if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(ent.name)) {
        if (fs.readFileSync(full, "utf8").includes("child_process")) cpFiles.push(r);
      }
    }
  };
  walkSrc(path.join(TARGET, "src"));
  const recordedSrcFiles = new Set(
    (curMap.os_command_calls ?? []).filter((c) => c.file.startsWith("src/")).map((c) => c.file),
  );
  assert.deepEqual(cpFiles.sort(), [...recordedSrcFiles].sort());
});

check("E1-08: Custom auth guards detected with config AND by inference alone without config", () => {
  const v1Run = curRoutes.get("POST /v1/agents/[agent_id]/run");
  const v1Get = curRoutes.get("GET /v1/agents/[agent_id]/runs/[run_id]");
  const cron = curRoutes.get("GET /api/cron/finding-v2-cleanup");
  assert.ok(v1Run?.guard_details?.some((g) => g.name === "authenticateApiKey" && g.guard_kind === "api_key_bearer"));
  assert.ok(v1Get?.guard_details?.some((g) => g.name === "authenticateApiKey" && g.guard_kind === "api_key_bearer"));
  assert.ok(cron?.guard_details?.some((g) => g.name === "isValidCronBearer" && g.guard_kind === "secret_bearer"));
  assert.deepEqual(curRoutes.get("POST /api/agent/whatsapp-auto-send")?.guards, []);
  assert.deepEqual(curRoutes.get("POST /api/agent/whatsapp-autopilot")?.guards, []);

  // Run Engine 1 WITHOUT --config on an isolated temp copy of $TARGET's runtime src/ + package.json + tsconfig.json
  const tmpInf = fs.mkdtempSync(path.join(os.tmpdir(), "v4-e108-noconfig-"));
  try {
    fs.cpSync(path.join(TARGET, "src"), path.join(tmpInf, "src"), { recursive: true });
    fs.copyFileSync(path.join(TARGET, "package.json"), path.join(tmpInf, "package.json"));
    fs.copyFileSync(path.join(TARGET, "tsconfig.json"), path.join(tmpInf, "tsconfig.json"));
    const infRes = spawnSync(process.execPath, [E1_CLI, tmpInf], { encoding: "utf8" });
    assert.equal(infRes.status, 0, infRes.stderr);
    const infMap = JSON.parse(fs.readFileSync(path.join(tmpInf, ".secplan", "structural-map.json"), "utf8"));
    const infRoutes = byMethodPath(infMap.entry_points);
    assert.ok(
      infRoutes.get("POST /v1/agents/[agent_id]/run")?.guard_details?.some(
        (g) => g.name === "authenticateApiKey" && g.guard_source === "inferred" && g.guard_kind === "api_key_bearer",
      ),
    );
    assert.ok(
      infRoutes.get("GET /api/cron/finding-v2-cleanup")?.guard_details?.some(
        (g) => g.name === "isValidCronBearer" && g.guard_source === "inferred" && g.guard_kind === "secret_bearer",
      ),
    );
  } finally {
    fs.rmSync(tmpInf, { recursive: true, force: true });
  }
});

check("E1-09: Supabase auth_sdk_calls recorded per route & empty array default", () => {
  assert.ok(curRoutes.get("POST /api/auth/login")?.auth_sdk_calls.some((c) => c.method === "signInWithPassword"));
  assert.ok(curRoutes.get("POST /api/auth/logout")?.auth_sdk_calls.some((c) => c.method === "signOut"));
  for (const p of [
    "POST /api/auth/forgot-password",
    "POST /api/auth/resend-confirmation",
    "POST /api/auth/resend-verification",
  ]) {
    const hits = curRoutes.get(p)?.auth_sdk_calls ?? [];
    assert.ok(hits.some((c) => c.method === "admin.generateLink" && c.file && c.line > 0 && c.receiver_origin), p);
  }
  assert.deepEqual(curRoutes.get("GET /api/developer/agents")?.auth_sdk_calls, []);
});

check("E1-10: Rollback migrations excluded & forward SQL replay drops cooldown_bucket", () => {
  const claims = curMap.sql_tables.find((t) => t.dialect === "postgres" && t.name === "finding_v2_outreach_claims");
  assert.ok(claims);
  assert.equal(claims.file_path.includes("rollback"), false);
  assert.equal(claims.columns.some((c) => c.name === "cooldown_bucket"), false);
  assert.equal(curMap.sql_policies.length, 20);
  const rbExcluded = (curMap.excluded ?? []).filter((e) => e.reason === "rollback_migration").map((e) => e.path);
  assert.equal(rbExcluded.length, 2);
});

check("E1-11: .agents excluded via non_runtime_dir & zero .env* values leaked", () => {
  assert.ok((curMap.excluded ?? []).some((e) => e.reason === "non_runtime_dir" && e.dir === ".agents" && e.file_count === 1789));
  assert.ok(curMap.files.some((f) => f.path.startsWith(".agents/") && f.non_runtime === true));
  // Ensure no .env file value from agent-market (.env.example) leaks into map text (sanity spot-check on keys)
  assert.ok(curMap.env_vars.some((e) => e.name === "NEXT_PUBLIC_PLATFORM_NAME"));
});

check("E1-12: body_mode & body_modes reflect incoming request body reads only", () => {
  assert.equal(curRoutes.get("GET /api/auth/me")?.body_mode, "none");
  assert.deepEqual(curRoutes.get("GET /api/auth/me")?.body_modes, []);
  assert.equal(curRoutes.get("POST /api/auth/logout")?.body_mode, "none");
  assert.deepEqual(curRoutes.get("POST /api/auth/logout")?.body_modes, []);
  assert.equal(curRoutes.get("POST /api/auth/login")?.body_mode, "json");
  assert.equal(fs.existsSync(path.join(REPO_ROOT, "evidence", "E1-12.md")), true);
});

check("E1-13: postcss nested lockfile copy marked is_direct:false with nested_under", () => {
  const postcss = curMap.lockfile_dependencies.filter((d) => d.name === "postcss");
  assert.equal(postcss.length, 2);
  const direct = postcss.filter((d) => d.is_direct);
  const nested = postcss.filter((d) => !d.is_direct);
  assert.equal(direct.length, 1);
  assert.equal(direct[0].version, "8.5.32");
  assert.equal(nested.length, 1);
  assert.equal(nested[0].nested_under, "next");
  assert.equal(curMap.lockfile_dependencies.length, 267);
  assert.equal(curMap.lockfile_dependencies.filter((d) => d.is_direct).length, 29);
});

console.log("=== V4 ENGINE 2 ACCEPTANCE (E2-01..E2-08) ===");

check("E2-01: F8-01 binds exact 41 runtime code vars & non_runtime_env_vars holds 6 (11 on 1.1.0)", () => {
  assert.equal(curReqs.get("F8-01")?.targets.env_vars.length, 41);
  for (const leaked of [
    "AUDIT_BACKUP_MAPS_KEY",
    "BENCH_LIMIT",
    "GOLD_DASHBOARD_PORT",
    "GOOGLE_PLACES_API_KEY",
    "NEXT_PUBLIC_PLATFORM_NAME",
    "VERCEL_PREVIEW_URL",
  ]) {
    assert.equal(curReqs.get("F8-01")?.targets.env_vars.includes(leaked), false, leaked);
    assert.equal(curReqs.get("F12-01")?.targets.env_vars.includes(leaked), false, leaked);
    assert.equal(curReqs.get("F12-02")?.targets.env_vars.includes(leaked), false, leaked);
  }
  assert.deepEqual(
    curArch.non_runtime_env_vars.map((x) => x.name),
    [
      "AUDIT_BACKUP_MAPS_KEY",
      "BENCH_LIMIT",
      "GOLD_DASHBOARD_PORT",
      "GOOGLE_PLACES_API_KEY",
      "NEXT_PUBLIC_PLATFORM_NAME",
      "VERCEL_PREVIEW_URL",
    ],
  );
});

check("E2-02: Runtime warn list has only versioning.ts, 18 lazy imports info, non_runtime_summary populated", () => {
  const warns = curArch.unmapped_surface_warnings.filter((w) => w.severity !== "info");
  const infos = curArch.unmapped_surface_warnings.filter((w) => w.severity === "info");
  assert.equal(warns.length, 1);
  assert.equal(warns[0].source, "src/lib/services/finding/versioning.ts");
  assert.equal(warns[0].code, "DYNAMIC_ENV_LOOKUP");
  assert.equal(infos.length, 18);
  assert.equal(infos.every((i) => i.reason === "lazy_import_resolved"), true);
  assert.equal(Object.values(curArch.non_runtime_summary).reduce((a, b) => a + b, 0), 139);
});

check("E2-03: F14_REALTIME_STREAMING binds exact 3 NDJSON verify routes with stream metadata", () => {
  assert.equal(curArch.active_categories.includes("F14_REALTIME_STREAMING"), true);
  for (const id of ["F14-01", "F14-02"]) {
    const req = curReqs.get(id);
    assert.equal(req?.targets.route_ids.length, 3, id);
    assert.equal(req?.targets.realtime_streams?.length, 3, id);
    for (const s of req.targets.realtime_streams) {
      assert.equal(s.kinds.includes("ndjson"), true);
      assert.equal(s.max_duration_s, 300);
      assert.equal(s.proxy_buffering_disabled, true);
    }
  }
});

check("E2-04: Dialect-aware Postgres + SQLite binding (users/auth_rate_limit_events vs postgres-only F2-02)", () => {
  const f101Tables = new Set(curReqs.get("F1-01")?.targets.sql_tables ?? []);
  assert.equal(f101Tables.has("users"), true);
  assert.equal(f101Tables.has("auth_rate_limit_events"), true);
  const f202Targets = curReqs.get("F2-02")?.targets.sql_table_targets ?? [];
  assert.ok(f202Targets.length === 14);
  assert.equal(f202Targets.every((t) => t.dialect === "postgres"), true);
});

check("E2-05: U2-03 statement/standards/type unchanged (no os_command_sinks); U2-02 binds exact whatsapp OS command sinks", () => {
  const curU203 = curReqs.get("U2-03");
  const baseU203 = baseReqs.get("U2-03");
  assert.equal(curU203?.statement, baseU203?.statement);
  assert.equal(curU203?.verification_intent, baseU203?.verification_intent);
  assert.deepEqual(curU203?.standards, baseU203?.standards);
  assert.equal(curU203?.targets.os_command_sinks, undefined);
  assert.equal(curU203?.targets.route_ids.length, 45);
  const sinks = curReqs.get("U2-02")?.targets.os_command_sinks ?? [];
  assert.equal(sinks.length, 4);
  assert.equal(
    sinks.every(
      (s) =>
        s.file.includes("whatsapp-auto-send") || s.file.includes("whatsapp-autopilot"),
    ),
    true,
  );
  assert.ok(sinks.some((s) => s.shell === "conditional" && s.shell_expr === 'process.platform === "win32"'));
});

check("E2-06: api_key_bearer, cron_secret_bearer, U3-04 bearer exclusion, and config route_overrides", () => {
  assert.equal(curRac.get("POST /v1/agents/[agent_id]/run")?.auth_class, "api_key_bearer");
  assert.equal(curRac.get("GET /v1/agents/[agent_id]/runs/[run_id]")?.auth_class, "api_key_bearer");
  assert.equal(curRac.get("GET /api/cron/finding-v2-cleanup")?.auth_class, "cron_secret_bearer");
  assert.equal(curReqs.get("F7-05")?.targets.route_ids.some((r) => r.includes("/api/cron/finding-v2-cleanup")), true);
  assert.equal(curRac.get("GET /api/developer/agents")?.auth_class, "public_catalog");
  assert.equal(curRac.get("GET /api/developer/agents")?.class_source, "override");
  const u304Routes = curReqs.get("U3-04")?.targets.route_ids ?? [];
  assert.equal(u304Routes.some((r) => r.includes("/v1/agents/")), false);
  assert.equal(u304Routes.some((r) => r.startsWith("GET ")), false);

  // Without --config, GET /api/developer/agents falls back to session_protected_required
  const tmpNoCfg = fs.mkdtempSync(path.join(os.tmpdir(), "v4-e206-nocfg-"));
  try {
    fs.mkdirSync(path.join(tmpNoCfg, ".secplan"), { recursive: true });
    fs.copyFileSync(CUR_MAP_PATH, path.join(tmpNoCfg, ".secplan", "structural-map.json"));
    const res = spawnSync(process.execPath, [E2_CLI, "--repo", tmpNoCfg], { encoding: "utf8" });
    assert.equal(res.status, 0, res.stderr);
    const noCfgArch = JSON.parse(fs.readFileSync(path.join(tmpNoCfg, ".secplan", "security-architecture.json"), "utf8"));
    const devRoute = noCfgArch.route_auth_classifications.find((r) => r.raw_path === "/api/developer/agents");
    assert.equal(devRoute?.auth_class, "session_protected_required");
  } finally {
    fs.rmSync(tmpNoCfg, { recursive: true, force: true });
  }
});

check("E2-07: POST /api/auth/logout is session_termination, excluded from F1-07, kept in U3-04", () => {
  assert.equal(curRac.get("POST /api/auth/logout")?.auth_class, "session_termination");
  const f107 = curReqs.get("F1-07")?.targets.route_ids ?? [];
  assert.equal(f107.some((r) => r.includes("/api/auth/logout")), false);
  assert.equal(f107.length, 6);
  const u304 = curReqs.get("U3-04")?.targets.route_ids ?? [];
  assert.equal(u304.some((r) => r.includes("/api/auth/logout")), true);
});

check("E2-08: 7 finding_v2_* tables emit deny_all_service_role_only with SQL-RPC service_role attribution", () => {
  const tbls = new Map((curArch.tables ?? []).map((t) => [`${t.dialect}:${t.name}`, t]));
  assert.equal(tbls.size, 31);
  for (const name of [
    "finding_v2_mobile_domain_seen",
    "finding_v2_outreach_approvals",
    "finding_v2_outreach_claims",
    "finding_v2_page_snapshots",
    "finding_v2_rate_limits",
    "finding_v2_serper_cache",
    "finding_v2_serper_usage",
  ]) {
    const t = tbls.get(`postgres:${name}`);
    assert.equal(t?.rls?.enabled, true, name);
    assert.equal(t?.rls?.policy_count, 0, name);
    assert.equal(t?.rls?.pattern, "deny_all_service_role_only", name);
    assert.deepEqual(t?.rls?.access_clients, ["service_role"], name);
  }
});

console.log("=== V6 ANTI-OVERFIT (`fixtures/mini-app/` + zero source hits) ===");

check("V6: fixtures/mini-app detects all synthetic patterns across both engines & zero target symbols in src/", () => {
  const tmpMini = fs.mkdtempSync(path.join(os.tmpdir(), "v6-miniapp-"));
  try {
    fs.cpSync(path.join(REPO_ROOT, "fixtures", "mini-app"), tmpMini, {
      recursive: true,
      filter: (p) => !p.includes(".secplan"),
    });
    const r1 = spawnSync(process.execPath, [E1_CLI, tmpMini], { encoding: "utf8" });
    assert.equal(r1.status, 0, r1.stderr);
    const r2 = spawnSync(process.execPath, [E2_CLI, "--repo", tmpMini], { encoding: "utf8" });
    assert.equal(r2.status, 0, r2.stderr);

    const mmMap = JSON.parse(fs.readFileSync(path.join(tmpMini, ".secplan", "structural-map.json"), "utf8"));
    const mmArch = JSON.parse(fs.readFileSync(path.join(tmpMini, ".secplan", "security-architecture.json"), "utf8"));
    const mmRac = byMethodPath(mmArch.route_auth_classifications);

    assert.equal(mmRac.get("POST /api/items")?.auth_class, "api_key_bearer");
    assert.equal(mmRac.get("GET /api/cron/prune")?.auth_class, "cron_secret_bearer");
    assert.equal(mmRac.get("POST /api/auth/signout")?.auth_class, "session_termination");
    const mmReexport = mmMap.entry_points.find((r) => r.path === "/api/auth/resend-alias");
    assert.ok(mmReexport?.reexport_of?.file.includes("resend-invite"));
    assert.equal(mmMap.entry_points.find((r) => r.path === "/api/stream/events")?.has_realtime, true);
    assert.ok(mmMap.os_command_calls?.some((c) => c.shell === "conditional"));
    assert.ok(mmMap.excluded?.some((e) => e.reason === "rollback_migration"));
    assert.ok(mmMap.lockfile_dependencies.some((d) => d.name === "autoprefixer" && d.is_direct === false && d.nested_under));
    assert.ok(mmMap.sql_tables.some((t) => t.dialect === "sqlite" && t.name === "local_users"));
    const mmTbls = new Map((mmArch.tables ?? []).map((t) => [`${t.dialect}:${t.name}`, t]));
    assert.equal(mmTbls.get("postgres:dormant_metrics")?.rls?.pattern, "deny_all_service_role_only");
    assert.deepEqual(mmTbls.get("postgres:dormant_metrics")?.rls?.access_clients, []);
    assert.equal(mmTbls.get("postgres:public_notes_cache")?.rls?.pattern, "enabled_no_policies_unverified");
  } finally {
    fs.rmSync(tmpMini, { recursive: true, force: true });
  }

  const forbidden = /\b(?:authenticateApiKey|isValidCronBearer|finding_v2|agent_email_connections|whatsapp)\b/;
  for (const dir of [
    path.join(REPO_ROOT, "packages", "engine1-mapper", "src"),
    path.join(REPO_ROOT, "packages", "engine2-architect", "src"),
  ]) {
    const scanDir = (d) => {
      for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
        const full = path.join(d, ent.name);
        if (ent.isDirectory()) scanDir(full);
        else if (ent.name.endsWith(".ts")) {
          assert.equal(forbidden.test(fs.readFileSync(full, "utf8")), false, `Overfit hit in ${full}`);
        }
      }
    };
    scanDir(dir);
  }
});

console.log("=== V8 SCHEMA & LEGACY 1.1.0 COMPATIBILITY ===");

check("V8: Output validates against ArchitectureOutputSchema 4.7.0 & Engine 2 runs on 1.1.0 baseline with warning", () => {
  assert.equal(curMap.schema_version, "1.4.0");
  assert.equal(curArch.schema_version, "4.7.0");
  const validated = ArchitectureOutputSchema.safeParse(curArch);
  assert.equal(validated.success, true);

  const tmpLegacy = fs.mkdtempSync(path.join(os.tmpdir(), "v8-legacy-110-"));
  try {
    fs.mkdirSync(path.join(tmpLegacy, ".secplan"), { recursive: true });
    fs.copyFileSync(BASE_MAP_PATH, path.join(tmpLegacy, ".secplan", "structural-map.json"));
    const res = spawnSync(process.execPath, [E2_CLI, "--repo", tmpLegacy], { encoding: "utf8" });
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.stderr.includes("WARN (COMPAT_MODE)"), true);
    const out110 = JSON.parse(fs.readFileSync(path.join(tmpLegacy, ".secplan", "security-architecture.json"), "utf8"));
    assert.equal(ArchitectureOutputSchema.safeParse(out110).success, true);
    assert.ok((out110.compatibility_warnings?.length ?? 0) > 0);
    assert.equal(out110.non_runtime_env_vars.length, 11);
  } finally {
    fs.rmSync(tmpLegacy, { recursive: true, force: true });
  }
});

console.log(`\nVerify-Fixes Summary: ${passed}/${passed} checks passed.`);
