import { describe, expect, it } from "vitest";
import {
  ArchitectureOutputSchema,
  compileSecurityArchitecture,
  parseEngine1StructuralMap,
} from "../src/index.js";

function makeLoaded(overrides: Record<string, unknown>) {
  const raw = {
    schema_version: "1.2.0",
    packages: [{ root_dir: ".", ecosystem: "npm", framework: "nextjs" }],
    files: [
      { path: "src/app/api/login/route.ts", directives: [], has_multipart: false, has_realtime: false },
    ],
    skipped_files: [],
    file_edges: [],
    unresolved_imports: [],
    opaque_edges: [],
    entry_points: [
      {
        route_id: "POST /api/login::src/app/api/login/route.ts::POST",
        framework: "nextjs_app",
        method: "POST",
        path: "/api/login",
        file_path: "src/app/api/login/route.ts",
        middlewares: [],
        guards: [],
        validators: [],
        body_mode: "json",
        db_reads: ["users"],
        db_writes: ["auth_rate_limit_events"],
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

describe("E2-04 — Dialect-aware SQLite + Postgres table binding", () => {
  it("preserves sql_table_targets with dialect, binds users & auth_rate_limit_events across dialect-agnostic findings, and excludes sqlite from postgres-only F2-02", () => {
    const loaded = makeLoaded({
      sql_tables: [
        {
          dialect: "postgres",
          name: "shared_mail_accounts",
          columns: [
            { name: "id" },
            { name: "encrypted_refresh_token", sensitive_hint: "encryption_key" },
          ],
          rls_enabled: true,
          rls_forced: false,
          file_path: "supabase/migrations/001.sql",
        },
        {
          dialect: "postgres",
          name: "audit_snapshots",
          columns: [{ name: "id" }, { name: "payload" }],
          rls_enabled: true,
          rls_forced: false,
          file_path: "supabase/migrations/001.sql",
        },
        {
          dialect: "sqlite",
          name: "shared_mail_accounts",
          columns: [
            { name: "id" },
            { name: "encrypted_refresh_token", sensitive_hint: "encryption_key" },
          ],
          rls_enabled: false,
          rls_forced: false,
          file_path: "src/lib/db.ts",
        },
        {
          dialect: "sqlite",
          name: "audit_snapshots",
          columns: [{ name: "id" }, { name: "payload" }],
          rls_enabled: false,
          rls_forced: false,
          file_path: "src/lib/db.ts",
        },
        {
          dialect: "sqlite",
          name: "users",
          columns: [
            { name: "id" },
            { name: "email" },
            { name: "password_hash", sensitive_hint: "password" },
            { name: "role" },
          ],
          rls_enabled: false,
          rls_forced: false,
          file_path: "src/lib/db.ts",
        },
        {
          dialect: "sqlite",
          name: "auth_rate_limit_events",
          columns: [{ name: "id" }, { name: "action" }, { name: "identifier_value" }],
          rls_enabled: false,
          rls_forced: false,
          file_path: "src/lib/db.ts",
        },
        {
          dialect: "sqlite",
          name: "local_idf_tokens",
          columns: [{ name: "token" }, { name: "doc_freq" }],
          rls_enabled: false,
          rls_forced: false,
          file_path: "src/lib/db.ts",
        },
      ],
      sql_policies: [
        {
          name: "audit_snapshots_owner",
          table: "audit_snapshots",
          roles: ["authenticated"],
        },
      ],
    });

    const out = compileSecurityArchitecture(loaded, { levelOverride: "L3" });
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    const getTableTargets = (id: string) =>
      (
        out.requirements.find((r) => r.id === id)?.targets as unknown as {
          sql_table_targets?: Array<{ dialect: string; name: string }>;
        }
      )?.sql_table_targets;

    const allDialectTargets = [
      { dialect: "postgres", name: "audit_snapshots" },
      { dialect: "postgres", name: "shared_mail_accounts" },
      { dialect: "sqlite", name: "audit_snapshots" },
      { dialect: "sqlite", name: "auth_rate_limit_events" },
      { dialect: "sqlite", name: "local_idf_tokens" },
      { dialect: "sqlite", name: "shared_mail_accounts" },
      { dialect: "sqlite", name: "users" },
    ];

    // Dialect-agnostic all-table findings (U1-*, U2-*, F2-01, F2-03) bind EVERY (dialect, name)
    for (const reqId of ["U1-01", "U1-02", "U1-03", "U2-01", "U2-02", "F2-01", "F2-03"]) {
      expect(getTableTargets(reqId), reqId).toEqual(allDialectTargets);
    }

    // F1-01..05 bind both postgres+sqlite auth/account/rate-limit tables (and never local_idf_tokens)
    for (const reqId of ["F1-01", "F1-02", "F1-03", "F1-04", "F1-05"]) {
      const req = out.requirements.find((r) => r.id === reqId)!;
      expect(req.targets.sql_tables, reqId).toEqual([
        "auth_rate_limit_events",
        "shared_mail_accounts",
        "users",
      ]);
      expect(getTableTargets(reqId), reqId).toEqual([
        { dialect: "postgres", name: "shared_mail_accounts" },
        { dialect: "sqlite", name: "auth_rate_limit_events" },
        { dialect: "sqlite", name: "shared_mail_accounts" },
        { dialect: "sqlite", name: "users" },
      ]);
    }

    // Property check: every dialect-agnostic finding's bound table set equals ALL matching (dialect, name) pairs across BOTH dialects
    const agnosticChecks: Array<{
      id: string;
      predicate: (t: (typeof loaded.map.sql_tables)[number]) => boolean;
    }> = [
      { id: "U1-01", predicate: () => true },
      { id: "U2-02", predicate: () => true },
      { id: "F2-01", predicate: () => true },
      { id: "F2-03", predicate: () => true },
      {
        id: "F1-01",
        predicate: (t) =>
          ["users", "shared_mail_accounts", "auth_rate_limit_events"].includes(t.name),
      },
      {
        id: "F9-01",
        predicate: (t) =>
          (t.dialect !== "sqlite" && Boolean(t.rls_enabled)) ||
          t.columns.some((c) => c.name === "role"),
      },
      {
        id: "F12-01",
        predicate: (t) =>
          t.columns.some((c) => c.name.startsWith("encrypted_")),
      },
    ];
    for (const chk of agnosticChecks) {
      const expectedPairs = loaded.map.sql_tables
        .filter(chk.predicate)
        .map((t) => ({ dialect: t.dialect ?? "postgres", name: t.name }))
        .sort(
          (a, b) =>
            a.dialect.localeCompare(b.dialect) || a.name.localeCompare(b.name),
        );
      expect(getTableTargets(chk.id), `property ${chk.id}`).toEqual(expectedPairs);
    }

    // postgres-only F2-02 binds ZERO SQLite tables
    const f202 = out.requirements.find((r) => r.id === "F2-02")!;
    expect(f202.targets.sql_tables).toEqual(["audit_snapshots", "shared_mail_accounts"]);
    expect(getTableTargets("F2-02")).toEqual([
      { dialect: "postgres", name: "audit_snapshots" },
      { dialect: "postgres", name: "shared_mail_accounts" },
    ]);
    for (const t of getTableTargets("F2-02") ?? []) {
      expect(t.dialect).toBe("postgres");
    }

    // F9-01: RLS applies strictly to postgres tables, while `role` column binds sqlite `users` (NOT sqlite `audit_snapshots`!)
    const f901 = out.requirements.find((r) => r.id === "F9-01")!;
    expect(f901.targets.sql_tables).toEqual(["audit_snapshots", "shared_mail_accounts", "users"]);
    expect(getTableTargets("F9-01")).toEqual([
      { dialect: "postgres", name: "audit_snapshots" },
      { dialect: "postgres", name: "shared_mail_accounts" },
      { dialect: "sqlite", name: "users" },
    ]);

    // F12-01..03 bind BOTH postgres and sqlite shared_mail_accounts, keeping B-09 sql_tables intact
    const f1201 = out.requirements.find((r) => r.id === "F12-01")!;
    expect(f1201.targets.sql_tables).toEqual(["shared_mail_accounts"]);
    expect(getTableTargets("F12-01")).toEqual([
      { dialect: "postgres", name: "shared_mail_accounts" },
      { dialect: "sqlite", name: "shared_mail_accounts" },
    ]);
  });
});
