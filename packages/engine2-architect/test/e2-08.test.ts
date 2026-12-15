import { describe, expect, it } from "vitest";
import {
  ArchitectureOutputSchema,
  compileSecurityArchitecture,
  parseEngine1StructuralMap,
  renderArchitectureMarkdown,
} from "../src/index.js";

function makeLoaded(overrides: Record<string, unknown>) {
  const raw = {
    schema_version: "1.2.0",
    packages: [{ root_dir: ".", ecosystem: "npm", framework: "nextjs" }],
    files: [
      { path: "src/lib/stores.ts", directives: [], has_multipart: false, has_realtime: false },
      { path: "src/app/api/items/route.ts", directives: [], has_multipart: false, has_realtime: false },
      { path: "audit/seed.ts", directives: [], has_multipart: false, has_realtime: false, non_runtime: true },
    ],
    skipped_files: [],
    file_edges: [],
    unresolved_imports: [],
    opaque_edges: [],
    symbols: [],
    call_graph: [],
    entry_points: [],
    next_middlewares: [],
    direct_db_operations: [],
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

describe("E2-08 — Additive top-level tables[] RLS contract metadata", () => {
  it("classifies deny_all_service_role_only (with instantiated & zero-site classes), enabled_no_policies_unverified (anon/unknown), policies, disabled, and ignores un-instantiated classes & non-runtime scripts", () => {
    const loaded = makeLoaded({
      lockfile_dependencies: [
        { ecosystem: "npm", name: "next", version: "15.0.0", is_direct: true },
        { ecosystem: "npm", name: "@supabase/supabase-js", version: "2.49.0", is_direct: true },
      ],
      symbols: [
        {
          symbol_id: "src/lib/stores.ts::ActiveServiceStore",
          name: "ActiveServiceStore",
          qualified_name: "ActiveServiceStore",
          kind: "class",
          start_line: 10,
          end_line: 30,
          file_path: "src/lib/stores.ts",
        },
        {
          symbol_id: "src/lib/stores.ts::DeadUnusedStore",
          name: "DeadUnusedStore",
          qualified_name: "DeadUnusedStore",
          kind: "class",
          start_line: 35,
          end_line: 55,
          file_path: "src/lib/stores.ts",
        },
      ],
      call_graph: [
        // Runtime route instantiates/calls ActiveServiceStore
        {
          caller_symbol_id: "src/app/api/items/route.ts::POST",
          callee_symbol_id: "src/lib/stores.ts::ActiveServiceStore",
          src_path: "src/app/api/items/route.ts",
          dst_path: "src/lib/stores.ts",
          call_expression: "new ActiveServiceStore",
          start_line: 8,
          start_col: 12,
        },
        // Intra-class call inside DeadUnusedStore must NOT count as runtime instantiation
        {
          caller_symbol_id: "src/lib/stores.ts::DeadUnusedStore.save",
          callee_symbol_id: "src/lib/stores.ts::DeadUnusedStore.helper",
          src_path: "src/lib/stores.ts",
          dst_path: "src/lib/stores.ts",
          call_expression: "this.helper",
          start_line: 40,
          start_col: 4,
        },
        // Non-runtime audit script instantiating DeadUnusedStore must NOT count as runtime
        {
          caller_symbol_id: "audit/seed.ts::run",
          callee_symbol_id: "src/lib/stores.ts::DeadUnusedStore",
          src_path: "audit/seed.ts",
          dst_path: "src/lib/stores.ts",
          call_expression: "new DeadUnusedStore",
          start_line: 12,
          start_col: 10,
        },
      ],
      direct_db_operations: [
        {
          symbol_id: "src/lib/stores.ts::ActiveServiceStore.write",
          file_path: "src/lib/stores.ts",
          orm: "supabase",
          operation: "write",
          target: "supabase:item_events",
          start_line: 20,
          kind: "table",
          client_role: "service_role",
        },
        // Un-instantiated DeadUnusedStore accessing dead_feature_usage with unknown client -> must be ignored!
        {
          symbol_id: "src/lib/stores.ts::DeadUnusedStore.save",
          file_path: "src/lib/stores.ts",
          orm: "supabase",
          operation: "write",
          target: "supabase:dead_feature_usage",
          start_line: 45,
          kind: "rpc",
        },
        // Instantiated anon access to public_leak_risk with 0 policies -> enabled_no_policies_unverified
        {
          symbol_id: "src/app/api/items/route.ts::POST",
          file_path: "src/app/api/items/route.ts",
          orm: "supabase",
          operation: "read",
          target: "supabase:public_leak_risk",
          start_line: 15,
          kind: "table",
          client_role: "anon",
        },
        // Non-runtime audit access with unknown role must NOT poison item_events
        {
          symbol_id: "audit/seed.ts::run",
          file_path: "audit/seed.ts",
          orm: "supabase",
          operation: "read",
          target: "supabase:item_events",
          start_line: 18,
          kind: "table",
        },
      ],
      sql_tables: [
        { dialect: "postgres", name: "item_events", columns: [{ name: "id" }], rls_enabled: true, rls_forced: false },
        { dialect: "postgres", name: "dead_feature_usage", columns: [{ name: "id" }], rls_enabled: true, rls_forced: false },
        { dialect: "postgres", name: "public_leak_risk", columns: [{ name: "id" }], rls_enabled: true, rls_forced: false },
        { dialect: "postgres", name: "user_profiles", columns: [{ name: "id" }], rls_enabled: true, rls_forced: false },
        { dialect: "postgres", name: "app_settings", columns: [{ name: "id" }], rls_enabled: false, rls_forced: false },
        { dialect: "sqlite", name: "local_cache", columns: [{ name: "key" }], rls_enabled: false, rls_forced: false },
      ],
      sql_policies: [
        { name: "profiles_read", table: "user_profiles", roles: ["authenticated"] },
        { name: "profiles_write", table: "user_profiles", roles: ["authenticated"] },
      ],
    });

    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    const tables = (
      out as unknown as {
        tables?: Array<{
          dialect: string;
          name: string;
          rls?: {
            enabled: boolean;
            policy_count: number;
            pattern: string;
            access_clients: string[];
          };
        }>;
      }
    ).tables;
    expect(tables).toBeDefined();

    const byKey = new Map(tables!.map((t) => [`${t.dialect}:${t.name}`, t]));
    expect(byKey.get("postgres:item_events")?.rls).toEqual({
      enabled: true,
      policy_count: 0,
      pattern: "deny_all_service_role_only",
      access_clients: ["service_role"],
    });
    expect(byKey.get("postgres:dead_feature_usage")?.rls).toEqual({
      enabled: true,
      policy_count: 0,
      pattern: "deny_all_service_role_only",
      access_clients: [],
    });
    expect(byKey.get("postgres:public_leak_risk")?.rls).toEqual({
      enabled: true,
      policy_count: 0,
      pattern: "enabled_no_policies_unverified",
      access_clients: ["anon"],
    });
    expect(byKey.get("postgres:user_profiles")?.rls).toEqual({
      enabled: true,
      policy_count: 2,
      pattern: "policies",
      access_clients: [],
    });
    expect(byKey.get("postgres:app_settings")?.rls).toEqual({
      enabled: false,
      policy_count: 0,
      pattern: "disabled",
      access_clients: [],
    });
    expect(byKey.get("sqlite:local_cache")?.rls).toBeUndefined();

    const md = renderArchitectureMarkdown(out);
    expect(md).toContain("deny_all_service_role_only");
    expect(md).toContain("enabled_no_policies_unverified");
  });

  it("emits enabled_no_policies on generic Postgres without Supabase/PostgREST role separation", () => {
    const loaded = makeLoaded({
      lockfile_dependencies: [
        { ecosystem: "npm", name: "pg", version: "8.13.0", is_direct: true },
      ],
      sql_tables: [
        { dialect: "postgres", name: "ledgers", columns: [{ name: "id" }], rls_enabled: true, rls_forced: false },
      ],
      sql_policies: [],
    });

    const out = compileSecurityArchitecture(loaded);
    const tables = (
      out as unknown as {
        tables?: Array<{ dialect: string; name: string; rls?: { pattern: string } }>;
      }
    ).tables;
    expect(tables).toEqual([
      {
        dialect: "postgres",
        name: "ledgers",
        rls: {
          enabled: true,
          policy_count: 0,
          pattern: "enabled_no_policies",
          access_clients: [],
        },
      },
    ]);
  });
});
