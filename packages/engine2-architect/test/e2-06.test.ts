import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ArchitectureOutputSchema,
  compileSecurityArchitecture,
  parseEngine1StructuralMap,
} from "../src/index.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const cliPath = path.resolve(currentDir, "..", "dist", "cli.js");

function makeLoaded(overrides: Record<string, unknown>) {
  const raw = {
    schema_version: "1.2.0",
    packages: [{ root_dir: ".", ecosystem: "npm", framework: "nextjs" }],
    files: [
      { path: "src/app/api/ext/runs/route.ts", directives: [], has_multipart: false, has_realtime: false },
      { path: "src/app/api/tasks/purge/route.ts", directives: [], has_multipart: false, has_realtime: false },
      { path: "src/app/api/catalog/items/route.ts", directives: [], has_multipart: false, has_realtime: false },
      { path: "src/app/api/mixed/action/route.ts", directives: [], has_multipart: false, has_realtime: false },
      { path: "src/app/api/unguarded/v1/echo/route.ts", directives: [], has_multipart: false, has_realtime: false },
    ],
    skipped_files: [],
    file_edges: [],
    unresolved_imports: [],
    opaque_edges: [],
    entry_points: [
      {
        route_id: "POST /api/ext/runs::src/app/api/ext/runs/route.ts::POST",
        framework: "nextjs_app",
        method: "POST",
        path: "/api/ext/runs",
        file_path: "src/app/api/ext/runs/route.ts",
        middlewares: [],
        guards: ["verifyPartnerToken"],
        guard_details: [{ name: "verifyPartnerToken", guard_source: "config", guard_kind: "api_key_bearer" }],
        validators: [],
        body_mode: "json",
        db_reads: [],
        db_writes: [],
        traced_symbols: [],
        has_multipart: false,
        has_realtime: false,
      },
      {
        route_id: "GET /api/ext/runs::src/app/api/ext/runs/route.ts::GET",
        framework: "nextjs_app",
        method: "GET",
        path: "/api/ext/runs",
        file_path: "src/app/api/ext/runs/route.ts",
        middlewares: [],
        guards: ["verifyPartnerToken"],
        guard_details: [{ name: "verifyPartnerToken", guard_source: "config", guard_kind: "api_key_bearer" }],
        validators: [],
        body_mode: "none",
        db_reads: [],
        db_writes: [],
        traced_symbols: [],
        has_multipart: false,
        has_realtime: false,
      },
      {
        route_id: "POST /api/tasks/purge::src/app/api/tasks/purge/route.ts::POST",
        framework: "nextjs_app",
        method: "POST",
        path: "/api/tasks/purge",
        file_path: "src/app/api/tasks/purge/route.ts",
        middlewares: [],
        guards: ["checkSchedulerSecret"],
        guard_details: [{ name: "checkSchedulerSecret", guard_source: "config", guard_kind: "secret_bearer" }],
        validators: [],
        body_mode: "none",
        db_reads: [],
        db_writes: [],
        traced_symbols: [],
        has_multipart: false,
        has_realtime: false,
      },
      {
        route_id: "GET /api/catalog/items::src/app/api/catalog/items/route.ts::GET",
        framework: "nextjs_app",
        method: "GET",
        path: "/api/catalog/items",
        file_path: "src/app/api/catalog/items/route.ts",
        middlewares: [],
        guards: [],
        guard_details: [],
        validators: [],
        body_mode: "none",
        db_reads: [],
        db_writes: [],
        traced_symbols: [],
        has_multipart: false,
        has_realtime: false,
      },
      {
        route_id: "POST /api/mixed/action::src/app/api/mixed/action/route.ts::POST",
        framework: "nextjs_app",
        method: "POST",
        path: "/api/mixed/action",
        file_path: "src/app/api/mixed/action/route.ts",
        middlewares: [],
        guards: ["verifyPartnerToken", "requireSession"],
        guard_details: [
          { name: "verifyPartnerToken", guard_source: "config", guard_kind: "api_key_bearer" },
          { name: "requireSession", guard_source: "builtin", guard_kind: "session" },
        ],
        validators: [],
        body_mode: "json",
        db_reads: [],
        db_writes: [],
        traced_symbols: [],
        has_multipart: false,
        has_realtime: false,
      },
      {
        route_id: "POST /api/unguarded/v1/echo::src/app/api/unguarded/v1/echo/route.ts::POST",
        framework: "nextjs_app",
        method: "POST",
        path: "/api/unguarded/v1/echo",
        file_path: "src/app/api/unguarded/v1/echo/route.ts",
        middlewares: [],
        guards: [],
        guard_details: [],
        validators: [],
        body_mode: "json",
        db_reads: [],
        db_writes: [],
        traced_symbols: [],
        has_multipart: false,
        has_realtime: false,
      },
    ],
    next_middlewares: [],
    prisma_models: [],
    sql_tables: [],
    sql_policies: [],
    external_sdk_calls: [],
    env_vars: [],
    env_vars_dynamic: [],
    lockfile_dependencies: [
      { ecosystem: "npm", name: "next", version: "15.0.0", is_direct: true },
    ],
    ...overrides,
  };
  return parseEngine1StructuralMap(JSON.stringify(raw));
}

describe("E2-06 — api_key_bearer, cron_secret_bearer, U3-04 bearer exclusion & route_overrides", () => {
  it("classifies api_key_bearer and cron_secret_bearer on positive guard_details, excludes bearer-only from U3-04, keeps mixed session+bearer in U3-04, and keeps F7-05 cron binding", () => {
    const loaded = makeLoaded({});
    const outNoOverride = compileSecurityArchitecture(loaded, { levelOverride: "L2" });
    expect(ArchitectureOutputSchema.safeParse(outNoOverride).success).toBe(true);

    const byRoute = new Map(
      outNoOverride.route_auth_classifications.map((r) => [r.route_id, r]),
    );
    expect(byRoute.get("POST /api/ext/runs::src/app/api/ext/runs/route.ts::POST")?.auth_class).toBe("api_key_bearer");
    expect(byRoute.get("GET /api/ext/runs::src/app/api/ext/runs/route.ts::GET")?.auth_class).toBe("api_key_bearer");
    expect(byRoute.get("POST /api/tasks/purge::src/app/api/tasks/purge/route.ts::POST")?.auth_class).toBe("cron_secret_bearer");
    // Mixed session + api_key_bearer must keep session protection & CSRF binding
    expect(byRoute.get("POST /api/mixed/action::src/app/api/mixed/action/route.ts::POST")?.auth_class).toBe("session_protected_required");
    // Unguarded paths without positive guard evidence stay fail-closed
    expect(byRoute.get("GET /api/catalog/items::src/app/api/catalog/items/route.ts::GET")?.auth_class).toBe("session_protected_required");
    expect(byRoute.get("POST /api/unguarded/v1/echo::src/app/api/unguarded/v1/echo/route.ts::POST")?.auth_class).toBe("session_protected_required");

    const u304 = outNoOverride.requirements.find((r) => r.id === "U3-04")!;
    expect(u304.targets.route_ids).toEqual([
      "POST /api/mixed/action::src/app/api/mixed/action/route.ts::POST",
      "POST /api/unguarded/v1/echo::src/app/api/unguarded/v1/echo/route.ts::POST",
    ]);

    const f705 = outNoOverride.requirements.find((r) => r.id === "F7-05")!;
    expect(f705.targets.route_ids).toEqual([
      "POST /api/tasks/purge::src/app/api/tasks/purge/route.ts::POST",
    ]);

    const u101 = outNoOverride.requirements.find((r) => r.id === "U1-01")!;
    expect(u101.targets.route_ids).toContain("POST /api/ext/runs::src/app/api/ext/runs/route.ts::POST");
    expect(u101.targets.route_ids).toContain("POST /api/tasks/purge::src/app/api/tasks/purge/route.ts::POST");
  });

  it("supports --config route_overrides returning public_catalog with class_source=override, and falls back to session_protected_required when removed", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "e2-06-cfg-"));
    try {
      const secplanDir = path.join(tmp, ".secplan");
      fs.mkdirSync(secplanDir);
      const loaded = makeLoaded({});
      fs.writeFileSync(
        path.join(secplanDir, "structural-map.json"),
        JSON.stringify(loaded.map),
        "utf8",
      );
      const cfgPath = path.join(tmp, "engine2.config.json");
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          engine2: {
            route_overrides: {
              "GET /api/catalog/items": {
                class: "public_catalog",
                reason: "Unauthenticated read-only item catalog.",
              },
            },
          },
        }),
        "utf8",
      );

      const withCfg = spawnSync(
        process.execPath,
        [cliPath, "--repo", tmp, "--level", "L2", "--config", cfgPath],
        { encoding: "utf8" },
      );
      expect(withCfg.status, withCfg.stderr).toBe(0);
      const outCfg = JSON.parse(
        fs.readFileSync(path.join(secplanDir, "security-architecture.json"), "utf8"),
      );
      const catEntry = outCfg.route_auth_classifications.find(
        (r: { raw_path: string }) => r.raw_path === "/api/catalog/items",
      );
      expect(catEntry.auth_class).toBe("public_catalog");
      expect(catEntry.class_source).toBe("override");
      expect(catEntry.override_reason).toBe("Unauthenticated read-only item catalog.");

      const u101Cfg = outCfg.requirements.find((r: { id: string }) => r.id === "U1-01");
      expect(u101Cfg.targets.route_ids).not.toContain(catEntry.route_id);

      // Re-run WITHOUT --config -> returns cleanly to session_protected_required
      const withoutCfg = spawnSync(
        process.execPath,
        [cliPath, "--repo", tmp, "--level", "L2"],
        { encoding: "utf8" },
      );
      expect(withoutCfg.status, withoutCfg.stderr).toBe(0);
      const outNoCfg = JSON.parse(
        fs.readFileSync(path.join(secplanDir, "security-architecture.json"), "utf8"),
      );
      const noCfgEntry = outNoCfg.route_auth_classifications.find(
        (r: { raw_path: string }) => r.raw_path === "/api/catalog/items",
      );
      expect(noCfgEntry.auth_class).toBe("session_protected_required");
      expect(noCfgEntry.class_source).toBeUndefined();

      // Missing --config exits 1 with single-line stderr
      const missingCfg = spawnSync(
        process.execPath,
        [cliPath, "--repo", tmp, "--config", path.join(tmp, "missing.json")],
        { encoding: "utf8" },
      );
      expect(missingCfg.status).toBe(1);
      expect(missingCfg.stderr.trim()).toContain("CONFIG_LOAD_ERROR");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
