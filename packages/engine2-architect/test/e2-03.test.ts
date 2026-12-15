import { describe, expect, it } from "vitest";
import {
  ArchitectureOutputSchema,
  compileSecurityArchitecture,
  lintArchitectureProse,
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

describe("E2-03 — F14_REALTIME_STREAMING activation & binding for realtime/NDJSON/route_config routes", () => {
  it("activates and binds F14 with kind, max_duration_s, proxy_buffering_disabled evidence and stream controls", () => {
    const loaded = makeLoaded({
      files: [
        { path: "src/app/api/jobs/run-stream/route.ts", directives: [], has_multipart: false, has_realtime: true },
        { path: "src/app/api/events/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/health/route.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      entry_points: [
        {
          route_id: "POST /api/jobs/run-stream::src/app/api/jobs/run-stream/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/jobs/run-stream",
          file_path: "src/app/api/jobs/run-stream/route.ts",
          middlewares: [],
          guards: ["requireSession"],
          validators: [],
          body_mode: "json",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
          realtime: [
            {
              kind: "ndjson",
              content_type: "application/x-ndjson; charset=utf-8",
              file: "src/app/api/jobs/run-stream/route.ts",
              line: 88,
            },
          ],
          proxy_buffering_disabled: true,
          route_config: {
            max_duration_s: 300,
            runtime: "nodejs",
            dynamic: "force-dynamic",
          },
        },
        {
          route_id: "GET /api/events::src/app/api/events/route.ts::GET",
          framework: "nextjs_app",
          method: "GET",
          path: "/api/events",
          file_path: "src/app/api/events/route.ts",
          middlewares: [],
          guards: [],
          validators: [],
          body_mode: "none",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: true,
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
    });

    const out = compileSecurityArchitecture(loaded, { levelOverride: "L2" });
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);
    expect(out.active_categories).toContain("F14_REALTIME_STREAMING");

    const f14_02 = out.requirements.find((r) => r.id === "F14-02");
    expect(f14_02).toBeDefined();
    expect(f14_02!.targets.route_ids).toEqual([
      "GET /api/events::src/app/api/events/route.ts::GET",
      "POST /api/jobs/run-stream::src/app/api/jobs/run-stream/route.ts::POST",
    ]);

    const streamTargets = (
      f14_02!.targets as unknown as {
        realtime_streams?: Array<{
          route_id: string;
          kinds: string[];
          max_duration_s?: number | null;
          proxy_buffering_disabled?: boolean;
        }>;
      }
    ).realtime_streams;
    expect(streamTargets).toBeDefined();
    const ndjsonTarget = streamTargets!.find((s) =>
      s.route_id.includes("/api/jobs/run-stream"),
    );
    expect(ndjsonTarget).toEqual({
      route_id: "POST /api/jobs/run-stream::src/app/api/jobs/run-stream/route.ts::POST",
      kinds: ["ndjson"],
      max_duration_s: 300,
      proxy_buffering_disabled: true,
    });

    // Requirement text & evidence checks
    const combinedText = `${f14_02!.statement} ${f14_02!.verification_intent}`;
    expect(combinedText).toMatch(/concurrency cap/i);
    expect(combinedText).toMatch(/timeout/i);
    expect(combinedText).toMatch(/abort/i);
    expect(combinedText).toMatch(/backpressure/i);
    expect(combinedText).toMatch(/authenticat/i);
    expect(combinedText).toMatch(/per-user rate limit/i);
    expect(combinedText).toContain("ndjson");
    expect(combinedText).toContain("300");
    expect(combinedText).toContain("proxy_buffering_disabled");
    expect(lintArchitectureProse(f14_02!.statement).ok).toBe(true);

    const md = renderArchitectureMarkdown(out);
    expect(md).toContain("max_duration_s=300");
    expect(md).toContain("proxy_buffering_disabled=true");
  });
});
