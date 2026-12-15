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

describe("E2-02 — Runtime-only unmapped_surface_warnings, non_runtime_summary & lazy import downgrade", () => {
  it("aggregates non-runtime blind spots into non_runtime_summary and downgrades resolved static dynamic imports to info", () => {
    const loaded = makeLoaded({
      files: [
        { path: "src/app/page.tsx", directives: ["use client"], has_multipart: false, has_realtime: false },
        { path: "src/components/Panel.tsx", directives: ["use client"], has_multipart: false, has_realtime: false },
        { path: "src/lib/loader.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/lib/dyn.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "audit/bench.ts", directives: [], has_multipart: false, has_realtime: false, non_runtime: true },
      ],
      file_edges: [
        { src_path: "src/app/page.tsx", dst_path: "src/components/Panel.tsx" },
      ],
      env_vars_dynamic: [
        // Runtime dynamic env -> stays warn
        { file_path: "src/lib/dyn.ts", expression: "process.env[k]", start_line: 10 },
        // Non-runtime dynamic env -> aggregated in non_runtime_summary["audit"]
        { file_path: "audit/bench.ts", expression: "process.env[k]", start_line: 4 },
      ],
      opaque_edges: [
        // Local lazy import with resolved_target -> info + lazy_import_resolved
        {
          src_path: "src/app/page.tsx",
          kind: "dynamic_import",
          specifier: "@/components/Panel",
          raw_expression: "\"@/components/Panel\"",
          resolved_target: "src/components/Panel.tsx",
          start_line: 5,
        },
        // External package static dynamic import (not in unresolved_imports) -> info + lazy_import_resolved
        {
          src_path: "src/lib/loader.ts",
          kind: "dynamic_import",
          specifier: "@acme/sdk",
          raw_expression: "\"@acme/sdk\"",
          resolved_target: null,
          start_line: 8,
        },
        // Builtin static dynamic import (not in unresolved_imports) -> info + lazy_import_resolved
        {
          src_path: "src/lib/loader.ts",
          kind: "dynamic_import",
          specifier: "node:fs",
          raw_expression: "\"node:fs\"",
          resolved_target: null,
          start_line: 9,
        },
        // Non-literal dynamic import -> stays warn
        {
          src_path: "src/lib/loader.ts",
          kind: "dynamic_import",
          specifier: null,
          raw_expression: "pluginName",
          resolved_target: null,
          start_line: 14,
        },
        // Broken local static dynamic import (also in unresolved_imports) -> stays warn
        {
          src_path: "src/lib/loader.ts",
          kind: "dynamic_import",
          specifier: "./missing",
          raw_expression: "\"./missing\"",
          resolved_target: null,
          start_line: 18,
        },
        // Non-runtime dynamic import -> aggregated in non_runtime_summary["audit"]
        {
          src_path: "audit/bench.ts",
          kind: "dynamic_import",
          specifier: null,
          raw_expression: "dynTarget",
          resolved_target: null,
          start_line: 11,
        },
      ],
      unresolved_imports: [
        { src_path: "src/lib/loader.ts", specifier: "./missing" },
        { src_path: "scripts/old.ts", specifier: "../gone" },
      ],
      skipped_files: [
        { path: "public/hero.webp", reason: "binary" },
        { path: "public/logo.svg", reason: "binary" },
        { path: "audit/dump.json", reason: "oversized" },
        { path: ".agents/icon.png", reason: "binary" },
        { path: "src/generated/huge.js", reason: "minified" },
      ],
    });

    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    // Non-runtime entries must NOT appear individually in unmapped_surface_warnings
    for (const w of out.unmapped_surface_warnings) {
      expect(w.source).not.toMatch(/^(?:audit|scripts|public|\.agents)\//);
    }

    const summary = (out as unknown as { non_runtime_summary?: Record<string, number> }).non_runtime_summary;
    expect(summary).toEqual({
      ".agents": 1,
      audit: 3,
      public: 2,
      scripts: 1,
    });

    const warns = out.unmapped_surface_warnings.filter((w) => (w as { severity?: string }).severity === "warn");
    const infos = out.unmapped_surface_warnings.filter((w) => (w as { severity?: string }).severity === "info");

    // Runtime warns: dyn.ts env lookup, loader.ts pluginName, loader.ts ./missing edge + unresolved, huge.js skipped = 5
    expect(warns).toHaveLength(5);
    expect(warns.some((w) => w.source === "src/lib/dyn.ts" && w.code === "DYNAMIC_ENV_LOOKUP")).toBe(true);
    expect(warns.some((w) => w.source === "src/lib/loader.ts" && w.message.includes("pluginName"))).toBe(true);
    expect(warns.some((w) => w.source === "src/generated/huge.js" && w.code === "SKIPPED_FILE")).toBe(true);

    // Runtime info: Panel, @acme/sdk, node:fs = 3
    expect(infos).toHaveLength(3);
    for (const info of infos) {
      expect((info as { reason?: string }).reason).toBe("lazy_import_resolved");
    }

    // Total reconciliation: 5 warn + 3 info + 7 non_runtime_summary = 15 total Engine 1 blind spots (2 + 6 + 2 + 5)
    const sumNonRuntime = Object.values(summary!).reduce((a, b) => a + b, 0);
    expect(warns.length + infos.length + sumNonRuntime).toBe(15);

    const md = renderArchitectureMarkdown(out);
    expect(md).toContain("## 6. Unmapped Surface Warnings (5)");
    expect(md).toContain("Non-Runtime Blind Spots Summary");
  });

  it("downgrades local relative dynamic import when resolved via file_edges even if resolved_target is absent", () => {
    const loaded = makeLoaded({
      files: [
        { path: "src/app/page.tsx", directives: ["use client"], has_multipart: false, has_realtime: false },
        { path: "src/app/Child.tsx", directives: ["use client"], has_multipart: false, has_realtime: false },
      ],
      file_edges: [
        { src_path: "src/app/page.tsx", dst_path: "src/app/Child.tsx" },
      ],
      opaque_edges: [
        {
          src_path: "src/app/page.tsx",
          kind: "dynamic_import",
          specifier: "./Child",
          raw_expression: "\"./Child\"",
          start_line: 4,
        },
      ],
    });

    const out = compileSecurityArchitecture(loaded);
    expect(out.unmapped_surface_warnings).toHaveLength(1);
    expect((out.unmapped_surface_warnings[0] as { severity?: string }).severity).toBe("info");
    expect((out.unmapped_surface_warnings[0] as { reason?: string }).reason).toBe("lazy_import_resolved");
  });

  it("classifies .aider-desk, baselines, and data dataset artifacts into non_runtime_summary while keeping data/*.ts runtime", () => {
    const loaded = makeLoaded({
      files: [
        { path: "src/data/repo.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "data/runtime-helper.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      skipped_files: [
        { path: ".aider-desk/skills/doc", reason: "symlink_loop" },
        { path: "baselines/run1.json", reason: "oversized" },
        { path: "data/cache.db", reason: "oversized" },
        { path: "data/cache.db.bak-2026-01-01", reason: "oversized" },
        { path: "data/prior.v1.json", reason: "minified" },
        { path: "src/data/huge.ts", reason: "oversized" },
        { path: "data/runtime-helper.ts", reason: "minified" },
      ],
    });
    const out = compileSecurityArchitecture(loaded);
    expect(out.non_runtime_summary).toEqual({
      ".aider-desk": 1,
      baselines: 1,
      data: 3,
    });
    expect(out.unmapped_surface_warnings.map((w) => w.source)).toEqual([
      "data/runtime-helper.ts",
      "src/data/huge.ts",
    ]);
  });
});
