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
    files: [],
    skipped_files: [],
    file_edges: [],
    unresolved_imports: [],
    opaque_edges: [],
    entry_points: [],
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

describe("Engine 2 binding & wording precision", () => {
  it("scopes F1-01..04 cleanly between session, credential/OAuth/MFA, JWT, and opaque api_key_bearer routes", () => {
    const loaded = makeLoaded({
      files: [
        { path: "src/app/api/auth/login/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/auth/oauth/callback/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/auth/mfa/verify/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/auth/logout/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/orders/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/v1/runs/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/v1/jwt-protected/route.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      entry_points: [
        {
          route_id: "POST /api/auth/login::src/app/api/auth/login/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/auth/login",
          file_path: "src/app/api/auth/login/route.ts",
          handler_symbol_id: "src/app/api/auth/login/route.ts::POST",
          body_mode: "json",
          middlewares: [],
          guards: [],
          validators: [],
          db_reads: [],
          db_writes: [],
          traced_symbols: ["src/app/api/auth/login/route.ts::POST"],
          auth_sdk_calls: [{ method: "signInWithPassword", file: "src/app/api/auth/login/route.ts", line: 3, receiver_origin: "tracked", affects: ["auth.users"] }],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "GET /api/auth/oauth/callback::src/app/api/auth/oauth/callback/route.ts::GET",
          framework: "nextjs_app",
          method: "GET",
          path: "/api/auth/oauth/callback",
          file_path: "src/app/api/auth/oauth/callback/route.ts",
          handler_symbol_id: "src/app/api/auth/oauth/callback/route.ts::GET",
          body_mode: "none",
          middlewares: [],
          guards: [],
          validators: [],
          db_reads: [],
          db_writes: [],
          traced_symbols: ["src/app/api/auth/oauth/callback/route.ts::GET"],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "POST /api/auth/mfa/verify::src/app/api/auth/mfa/verify/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/auth/mfa/verify",
          file_path: "src/app/api/auth/mfa/verify/route.ts",
          handler_symbol_id: "src/app/api/auth/mfa/verify/route.ts::POST",
          body_mode: "json",
          middlewares: [],
          guards: ["getAuthenticatedUser"],
          validators: [],
          db_reads: [],
          db_writes: [],
          traced_symbols: ["src/app/api/auth/mfa/verify/route.ts::POST"],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "POST /api/auth/logout::src/app/api/auth/logout/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/auth/logout",
          file_path: "src/app/api/auth/logout/route.ts",
          handler_symbol_id: "src/app/api/auth/logout/route.ts::POST",
          body_mode: "none",
          middlewares: [],
          guards: ["getAuthenticatedUser"],
          validators: [],
          db_reads: [],
          db_writes: [],
          traced_symbols: ["src/app/api/auth/logout/route.ts::POST"],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "GET /api/orders::src/app/api/orders/route.ts::GET",
          framework: "nextjs_app",
          method: "GET",
          path: "/api/orders",
          file_path: "src/app/api/orders/route.ts",
          handler_symbol_id: "src/app/api/orders/route.ts::GET",
          body_mode: "none",
          middlewares: [],
          guards: ["getAuthenticatedUser"],
          validators: [],
          db_reads: [],
          db_writes: [],
          traced_symbols: ["src/app/api/orders/route.ts::GET"],
          auth_sdk_calls: [{ method: "getUser", file: "src/app/api/orders/route.ts", line: 5, receiver_origin: "tracked", affects: ["auth.users"] }],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "POST /v1/runs::src/app/v1/runs/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/v1/runs",
          file_path: "src/app/v1/runs/route.ts",
          handler_symbol_id: "src/app/v1/runs/route.ts::POST",
          body_mode: "json",
          middlewares: [],
          guards: ["requireBearer"],
          guard_details: [{ name: "requireBearer", guard_source: "inferred", guard_kind: "api_key_bearer" }],
          validators: [],
          db_reads: [],
          db_writes: [],
          traced_symbols: ["src/app/v1/runs/route.ts::POST"],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "POST /v1/jwt-protected::src/app/v1/jwt-protected/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/v1/jwt-protected",
          file_path: "src/app/v1/jwt-protected/route.ts",
          handler_symbol_id: "src/app/v1/jwt-protected/route.ts::POST",
          body_mode: "json",
          middlewares: [],
          guards: ["verifyJwtToken"],
          guard_details: [{ name: "verifyJwtToken", guard_source: "inferred", guard_kind: "api_key_bearer" }],
          validators: [],
          db_reads: [],
          db_writes: [],
          traced_symbols: ["src/app/v1/jwt-protected/route.ts::POST"],
          has_multipart: false,
          has_realtime: false,
        },
      ],
    });

    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    const byId = new Map(out.requirements.map((r) => [r.id, r]));
    // F1-01 includes both session routes and opaque api_key_bearer
    expect(byId.get("F1-01")!.targets.route_ids).toContain("POST /v1/runs::src/app/v1/runs/route.ts::POST");
    // F1-03 (session cookies & Cache-Control) excludes stateless api_key_bearer
    expect(byId.get("F1-03")!.targets.route_ids).not.toContain("POST /v1/runs::src/app/v1/runs/route.ts::POST");
    expect(byId.get("F1-03")!.targets.route_ids).toContain("GET /api/orders::src/app/api/orders/route.ts::GET");
    // F1-02 excludes opaque API key bearer while keeping JWT-guarded bearer and session routes
    expect(byId.get("F1-02")!.targets.route_ids).not.toContain("POST /v1/runs::src/app/v1/runs/route.ts::POST");
    expect(byId.get("F1-02")!.targets.route_ids).toContain("POST /v1/jwt-protected::src/app/v1/jwt-protected/route.ts::POST");
    // F1-04 targets credential/OAuth/MFA endpoints, excluding logout, CRUD orders, and bearer endpoints
    expect(byId.get("F1-04")!.targets.route_ids).toEqual([
      "GET /api/auth/oauth/callback::src/app/api/auth/oauth/callback/route.ts::GET",
      "POST /api/auth/login::src/app/api/auth/login/route.ts::POST",
      "POST /api/auth/mfa/verify::src/app/api/auth/mfa/verify/route.ts::POST",
    ]);
  });

  it("filters F6 AI routes to traced AI SDK callers, execution endpoints, and non-JS/TS agent routes while excluding /agent/* CRUD metadata", () => {
    const loaded = makeLoaded({
      lockfile_dependencies: [
        { ecosystem: "npm", name: "next", version: "15.0.0", is_direct: true },
        { ecosystem: "npm", name: "openai", version: "4.70.0", is_direct: true },
      ],
      env_vars: [
        { name: "OPENAI_API_KEY", sources: [{ file_path: "src/lib/llm.ts", kind: "code", start_line: 3 }] },
      ],
      sql_tables: [
        { dialect: "postgres", name: "users", columns: [{ name: "id" }], rls_enabled: true, rls_forced: false },
      ],
      files: [
        { path: "src/app/api/agent/history/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/agent/email-connection/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/agent/execute/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/developer/agents/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/support/answer/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/lib/llm.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      external_sdk_calls: [
        {
          provider: "openai",
          sdk_package: "openai",
          call_expression: "openai.chat.completions.create",
          file_path: "src/lib/llm.ts",
          enclosing_symbol_id: "src/lib/llm.ts::callModel",
          start_line: 10,
        },
      ],
      entry_points: [
        {
          route_id: "GET /api/agent/history::src/app/api/agent/history/route.ts::GET",
          framework: "nextjs_app",
          method: "GET",
          path: "/api/agent/history",
          file_path: "src/app/api/agent/history/route.ts",
          handler_symbol_id: "src/app/api/agent/history/route.ts::GET",
          body_mode: "none",
          middlewares: [],
          guards: [],
          validators: [],
          db_reads: ["agent_task_history"],
          db_writes: [],
          traced_symbols: ["src/app/api/agent/history/route.ts::GET"],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "POST /api/agent/email-connection::src/app/api/agent/email-connection/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/agent/email-connection",
          file_path: "src/app/api/agent/email-connection/route.ts",
          handler_symbol_id: "src/app/api/agent/email-connection/route.ts::POST",
          body_mode: "json",
          middlewares: [],
          guards: [],
          validators: [],
          db_reads: [],
          db_writes: ["agent_email_connections"],
          traced_symbols: ["src/app/api/agent/email-connection/route.ts::POST"],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "GET /api/developer/agents::src/app/api/developer/agents/route.ts::GET",
          framework: "nextjs_app",
          method: "GET",
          path: "/api/developer/agents",
          file_path: "src/app/api/developer/agents/route.ts",
          handler_symbol_id: "src/app/api/developer/agents/route.ts::GET",
          body_mode: "none",
          middlewares: [],
          guards: [],
          validators: [],
          db_reads: [],
          db_writes: [],
          traced_symbols: ["src/app/api/developer/agents/route.ts::GET"],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "POST /api/agent/execute::src/app/api/agent/execute/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/agent/execute",
          file_path: "src/app/api/agent/execute/route.ts",
          handler_symbol_id: "src/app/api/agent/execute/route.ts::POST",
          body_mode: "json",
          middlewares: [],
          guards: [],
          validators: [],
          db_reads: [],
          db_writes: [],
          traced_symbols: ["src/app/api/agent/execute/route.ts::POST"],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "POST /api/support/answer::src/app/api/support/answer/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/support/answer",
          file_path: "src/app/api/support/answer/route.ts",
          handler_symbol_id: "src/app/api/support/answer/route.ts::POST",
          body_mode: "json",
          middlewares: [],
          guards: [],
          validators: [],
          db_reads: [],
          db_writes: [],
          traced_symbols: [
            "src/app/api/support/answer/route.ts::POST",
            "src/lib/llm.ts::callModel",
          ],
          has_multipart: false,
          has_realtime: false,
        },
      ],
    });

    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);
    const f601 = out.requirements.find((r) => r.id === "F6-01")!;
    expect(f601.targets.route_ids).toEqual([
      "POST /api/agent/execute::src/app/api/agent/execute/route.ts::POST",
      "POST /api/support/answer::src/app/api/support/answer/route.ts::POST",
    ]);
  });

  it("refines F12-01 vs F12-02 table columns (key_hash & PII contact fields) and excludes public/external API keys from F12 crypto envs", () => {
    const loaded = makeLoaded({
      files: [{ path: "src/lib/crypto.ts", directives: [], has_multipart: false, has_realtime: false }],
      sql_tables: [
        {
          dialect: "postgres",
          name: "shared_mail_accounts",
          columns: [{ name: "encrypted_refresh_token", sensitive_hint: "encryption_key" }],
          rls_enabled: true,
          rls_forced: false,
        },
        {
          dialect: "sqlite",
          name: "api_keys",
          columns: [{ name: "key_hash" }],
          rls_enabled: false,
          rls_forced: false,
        },
        {
          dialect: "sqlite",
          name: "users",
          columns: [{ name: "email" }, { name: "password_hash", sensitive_hint: "password" }],
          rls_enabled: false,
          rls_forced: false,
        },
        {
          dialect: "postgres",
          name: "contacts",
          columns: [{ name: "phone_e164" }],
          rls_enabled: true,
          rls_forced: false,
        },
      ],
      env_vars: [
        { name: "TOKEN_ENCRYPTION_KEY", sources: [{ file_path: "src/lib/crypto.ts", kind: "code", start_line: 1 }] },
        { name: "SERPER_CACHE_HMAC_SECRET", sources: [{ file_path: "src/lib/crypto.ts", kind: "code", start_line: 2 }] },
        { name: "NEXT_PUBLIC_SUPABASE_ANON_KEY", sources: [{ file_path: "src/lib/crypto.ts", kind: "code", start_line: 3 }] },
        { name: "VITE_PUBLIC_KEY", sources: [{ file_path: "src/lib/crypto.ts", kind: "code", start_line: 4 }] },
        { name: "SERPER_API_KEY", sources: [{ file_path: "src/lib/crypto.ts", kind: "code", start_line: 5 }] },
        { name: "GROQ_API_KEY", sources: [{ file_path: "src/lib/crypto.ts", kind: "code", start_line: 6 }] },
      ],
    });

    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);
    const f1201 = out.requirements.find((r) => r.id === "F12-01")!;
    const f1202 = out.requirements.find((r) => r.id === "F12-02")!;

    expect(f1201.targets.env_vars).toEqual(["SERPER_CACHE_HMAC_SECRET", "TOKEN_ENCRYPTION_KEY"]);
    expect(f1202.targets.env_vars).toEqual(["SERPER_CACHE_HMAC_SECRET", "TOKEN_ENCRYPTION_KEY"]);

    // F12-01 binds encrypted + API-key hash tables, NOT users/contacts email/phone
    expect(f1201.targets.sql_tables).toEqual(["api_keys", "shared_mail_accounts"]);
    // F12-02 additionally binds PII contact tables (phone_e164, email)
    expect(f1202.targets.sql_tables).toEqual([
      "api_keys",
      "contacts",
      "shared_mail_accounts",
      "users",
    ]);
  });

  it("clarifies external bare dynamic imports as external lazy imports without claiming static resolution", () => {
    const loaded = makeLoaded({
      files: [{ path: "src/lib/browser.ts", directives: [], has_multipart: false, has_realtime: false }],
      opaque_edges: [
        {
          src_path: "src/lib/browser.ts",
          kind: "dynamic_import",
          specifier: "playwright",
          raw_expression: "\"playwright\"",
          start_line: 12,
        },
      ],
    });

    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);
    const w = out.unmapped_surface_warnings.find((x) => x.code === "OPAQUE_DYNAMIC_EDGE");
    expect(w).toBeDefined();
    expect(w!.severity).toBe("info");
    expect(w!.reason).toBe("lazy_import_resolved");
    expect(w!.message).toContain("External lazy import");
    expect(w!.message).toContain("no internal repository target expected");
    expect(w!.message).not.toContain("resolved statically");
  });
});
