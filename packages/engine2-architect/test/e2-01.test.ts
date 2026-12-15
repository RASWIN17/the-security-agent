import { describe, expect, it } from "vitest";
import {
  compileSecurityArchitecture,
  detectFeatures,
  ArchitectureOutputSchema,
  parseEngine1StructuralMap,
  renderArchitectureMarkdown,
  type Engine1StructuralMap,
} from "../src/index.js";

function makeLoaded(overrides: Record<string, unknown>) {
  const raw = {
    schema_version: "1.2.0",
    packages: [{ root_dir: ".", ecosystem: "npm", framework: "nextjs" }],
    files: [],
    skipped_files: [],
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

describe("E2-01 — Non-runtime env vars filtering & non_runtime_env_vars[] attribution", () => {
  it("excludes non-runtime code vars and dotenv-only vars from F8-01/F12-01/F12-02 while surfacing non_runtime_env_vars[]", () => {
    const loaded = makeLoaded({
      files: [
        { path: "src/app/api/orders/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/lib/cipher.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "audit/bench/runner.ts", directives: [], has_multipart: false, has_realtime: false, non_runtime: true },
        { path: "custom/excluded-helper.ts", directives: [], has_multipart: false, has_realtime: false, non_runtime: true },
        { path: ".env.example", directives: [], has_multipart: false, has_realtime: false },
      ],
      sql_tables: [
        { name: "mail_tokens", columns: [{ name: "encrypted_refresh" }], rls_enabled: false, rls_forced: false },
      ],
      env_vars: [
        // Runtime code only (non-secret URL config) -> stays bound in F8-01, not F12-01
        { name: "APP_RUNTIME_URL", sources: [{ file_path: "src/app/api/orders/route.ts", kind: "code", start_line: 4 }] },
        // Mixed runtime + non-runtime -> stays bound (not in non_runtime_env_vars), only runtime evidence retained
        {
          name: "MIXED_ENCRYPTION_KEY",
          sources: [
            { file_path: "src/lib/cipher.ts", kind: "code", start_line: 3 },
            { file_path: "audit/bench/runner.ts", kind: "code", start_line: 9 },
            { file_path: ".env.example", kind: "dotenv" },
          ],
        },
        // Non-runtime code only (1.1.0 path scope AND 1.2.0 non_runtime tag) -> excluded from F8/F12
        { name: "BENCH_MAPS_KEY", sources: [{ file_path: "audit/bench/runner.ts", kind: "code", start_line: 14 }] },
        { name: "TAGGED_NON_RUNTIME_TOKEN", sources: [{ file_path: "custom/excluded-helper.ts", kind: "code", start_line: 2 }] },
        // dotenv-only example key -> excluded from F8/F12
        { name: "PUBLIC_EXAMPLE_BANNER", sources: [{ file_path: ".env.example", kind: "dotenv" }] },
        // Encrypted-sounding var ONLY in non-runtime script + dotenv -> must NOT activate or bind F12
        {
          name: "BENCH_ENCRYPTION_KEY",
          sources: [
            { file_path: "audit/bench/runner.ts", kind: "code", start_line: 21 },
            { file_path: ".env", kind: "dotenv" },
          ],
        },
      ],
    });

    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    const f801 = out.requirements.find((r) => r.id === "F8-01");
    expect(f801).toBeDefined();
    expect(f801!.targets.env_vars).toEqual(["APP_RUNTIME_URL", "MIXED_ENCRYPTION_KEY"]);

    const f1201 = out.requirements.find((r) => r.id === "F12-01");
    expect(f1201).toBeDefined();
    expect(f1201!.targets.env_vars).toEqual(["MIXED_ENCRYPTION_KEY"]);

    expect((out as unknown as { non_runtime_env_vars?: unknown }).non_runtime_env_vars).toEqual([
      { name: "BENCH_ENCRYPTION_KEY", files: [".env", "audit/bench/runner.ts"] },
      { name: "BENCH_MAPS_KEY", files: ["audit/bench/runner.ts"] },
      { name: "PUBLIC_EXAMPLE_BANNER", files: [".env.example"] },
      { name: "TAGGED_NON_RUNTIME_TOKEN", files: ["custom/excluded-helper.ts"] },
    ]);

    // Check mixed var keeps only runtime sources inside feature detection evidence
    const feat = detectFeatures(loaded.map);
    const mixedEvidence = (feat as unknown as {
      runtime_env_vars?: Array<{ name: string; sources: Array<{ file_path: string; kind: string }> }>;
    }).runtime_env_vars?.find((e) => e.name === "MIXED_ENCRYPTION_KEY");
    expect(mixedEvidence?.sources).toEqual([
      { file_path: "src/lib/cipher.ts", kind: "code", start_line: 3 },
    ]);

    const md = renderArchitectureMarkdown(out);
    expect(md).toContain("BENCH_MAPS_KEY");
    expect(md).toContain("PUBLIC_EXAMPLE_BANNER");
  });

  it("handles Engine 1 1.1.0 maps without files[].non_runtime by falling back to file-scope non_runtime rules", () => {
    const loaded110 = makeLoaded({
      schema_version: "1.1.0",
      files: [
        { path: "src/lib/service.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: ".agents/skills/run.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "audit/seed.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      env_vars: [
        { name: "LIVE_URL", sources: [{ file_path: "src/lib/service.ts", kind: "code", start_line: 1 }] },
        { name: "SKILL_TMP", sources: [{ file_path: ".agents/skills/run.ts", kind: "code", start_line: 2 }] },
        { name: "AUDIT_PORT", sources: [{ file_path: "audit/seed.ts", kind: "code", start_line: 3 }] },
      ],
    });

    const out = compileSecurityArchitecture(loaded110, { levelOverride: "L2" });
    const f801 = out.requirements.find((r) => r.id === "F8-01");
    expect(f801!.targets.env_vars).toEqual(["LIVE_URL"]);
    expect((out as unknown as { non_runtime_env_vars?: unknown }).non_runtime_env_vars).toEqual([
      { name: "AUDIT_PORT", files: ["audit/seed.ts"] },
      { name: "SKILL_TMP", files: [".agents/skills/run.ts"] },
    ]);
  });

  it("does not activate F6/F8/F10/domain signals from dotenv-only or audit-only env vars", () => {
    const map: Engine1StructuralMap = makeLoaded({
      files: [
        { path: "audit/eval.ts", directives: [], has_multipart: false, has_realtime: false, non_runtime: true },
        { path: "src/app/page.tsx", directives: ["use client"], has_multipart: false, has_realtime: false },
      ],
      env_vars: [
        { name: "OPENAI_API_KEY", sources: [{ file_path: "audit/eval.ts", kind: "code", start_line: 1 }] },
        { name: "STRIPE_WEBHOOK_SECRET", sources: [{ file_path: ".env.example", kind: "dotenv" }] },
      ],
    }).map;

    const feat = detectFeatures(map);
    expect(feat.active_categories).not.toContain("F6_AI_LLM_AGENTS");
    expect(feat.active_categories).not.toContain("F8_SECRETS_ENV_CONFIG");
    expect(feat.active_categories).not.toContain("F10_WEBHOOKS_ASYNC");
  });
});
