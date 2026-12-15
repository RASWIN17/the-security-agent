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
      { path: "src/app/api/tools/run/route.ts", directives: [], has_multipart: false, has_realtime: false },
      { path: "src/app/api/health/route.ts", directives: [], has_multipart: false, has_realtime: false },
      { path: "audit/eval/runner.ts", directives: [], has_multipart: false, has_realtime: false, non_runtime: true },
    ],
    skipped_files: [],
    file_edges: [],
    unresolved_imports: [],
    opaque_edges: [],
    entry_points: [],
    next_middlewares: [],
    prisma_models: [],
    sql_tables: [
      { dialect: "postgres", name: "job_runs", columns: [{ name: "id" }], rls_enabled: false, rls_forced: false },
      { dialect: "postgres", name: "unrelated_invoices", columns: [{ name: "id" }], rls_enabled: false, rls_forced: false },
    ],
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

describe("E2-05 — Targeted OS command injection sinks on U2-02 (U2-03 XXE untouched)", () => {
  it("binds only runtime OS command sink routes/files on U2-02 with evidence and touched tables, keeping U2-03 untouched", () => {
    const loaded = makeLoaded({
      entry_points: [
        {
          route_id: "POST /api/tools/run::src/app/api/tools/run/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/tools/run",
          file_path: "src/app/api/tools/run/route.ts",
          middlewares: [],
          guards: ["requireBearer"],
          validators: [],
          body_mode: "json",
          db_reads: ["job_runs"],
          db_writes: ["supabase:job_runs"],
          traced_symbols: ["src/lib/execHelper.ts::runWorker"],
          has_multipart: false,
          has_realtime: false,
          os_command_calls: [
            {
              api: "spawn",
              file: "src/lib/execHelper.ts",
              line: 27,
              command: null,
              command_dynamic: true,
              command_snippet: "toolBin",
              args_dynamic: true,
              shell: "conditional",
              shell_expr: "process.platform === 'win32'",
              implicit_shell: false,
            },
          ],
        },
        {
          route_id: "GET /api/health::src/app/api/health/route.ts::GET",
          framework: "nextjs_app",
          method: "GET",
          path: "/api/health",
          file_path: "src/app/api/health/route.ts",
          middlewares: [],
          guards: [],
          validators: [],
          body_mode: "none",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
      ],
      os_command_calls: [
        // Already attributed via route above
        {
          api: "spawn",
          file: "src/lib/execHelper.ts",
          line: 27,
          command: null,
          command_dynamic: true,
          args_dynamic: true,
          shell: "conditional",
          shell_expr: "process.platform === 'win32'",
          implicit_shell: false,
        },
        // Non-runtime audit script -> must NOT appear in U2-02.os_command_sinks
        {
          api: "execSync",
          file: "audit/eval/runner.ts",
          line: 44,
          command: "npx vitest",
          command_dynamic: false,
          args_dynamic: false,
          shell: "unset",
          shell_expr: null,
          implicit_shell: true,
        },
      ],
    });

    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    const u202 = out.requirements.find((r) => r.id === "U2-02")!;
    const u203 = out.requirements.find((r) => r.id === "U2-03")!;
    expect(u202).toBeDefined();
    expect(u203).toBeDefined();
    expect(u203.standards.cwe).toEqual(["CWE-611"]);
    expect(
      (u203.targets as unknown as { os_command_sinks?: unknown }).os_command_sinks,
    ).toBeUndefined();

    const sinks = (
      u202.targets as unknown as {
        os_command_sinks?: Array<{
          route_id: string | null;
          file: string;
          line: number;
          location: string;
          api: string;
          command_dynamic: boolean;
          shell: boolean | "conditional" | "unset";
          shell_expr: string | null;
          guard_status: string;
          guards: string[];
          sql_tables: string[];
        }>;
      }
    ).os_command_sinks;

    expect(sinks).toEqual([
      {
        route_id: "POST /api/tools/run::src/app/api/tools/run/route.ts::POST",
        file: "src/lib/execHelper.ts",
        line: 27,
        location: "src/lib/execHelper.ts:27",
        api: "spawn",
        command_dynamic: true,
        shell: "conditional",
        shell_expr: "process.platform === 'win32'",
        guard_status: "guarded",
        guards: ["requireBearer"],
        sql_tables: ["job_runs"],
      },
    ]);

    const md = renderArchitectureMarkdown(out);
    expect(md).toContain("src/lib/execHelper.ts:27");
    expect(md).not.toContain("audit/eval/runner.ts:44");
  });

  it("keeps U2-02 and U2-03 active with zero os_command_sinks when os_command_calls is empty", () => {
    const loaded = makeLoaded({
      packages: [{ root_dir: ".", ecosystem: "pypi", framework: "fastapi" }],
      files: [
        { path: "app/main.py", directives: [], has_multipart: false, has_realtime: false },
      ],
      entry_points: [
        {
          route_id: "GET /items::app/main.py::list_items",
          framework: "fastapi",
          method: "GET",
          path: "/items",
          file_path: "app/main.py",
          middlewares: [],
          guards: [],
          validators: [],
          body_mode: "none",
          db_reads: ["job_runs"],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
      ],
      os_command_calls: [],
    });

    const out = compileSecurityArchitecture(loaded);
    const u202 = out.requirements.find((r) => r.id === "U2-02");
    const u203 = out.requirements.find((r) => r.id === "U2-03");
    expect(u202).toBeDefined();
    expect(u203).toBeDefined();
    expect(
      (u202!.targets as unknown as { os_command_sinks?: unknown }).os_command_sinks,
    ).toBeUndefined();
  });
});
