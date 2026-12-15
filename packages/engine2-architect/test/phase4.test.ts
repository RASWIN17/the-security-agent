import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ALL_CATEGORY_IDS,
  ArchitectureOutputSchema,
  CWE_NAMES,
  OWASP_2025_NAMES,
  OWASP_API_2023_NAMES,
  OWASP_ASI_2026_NAMES,
  REQUIREMENT_CATALOG,
  StandardsSchema,
  assuranceLevelRank,
  compileSecurityArchitecture,
  lintArchitectureProse,
  loadAsvsCatalog,
  loadEngine1StructuralMap,
  parseEngine1StructuralMap,
  type AssuranceLevel,
  type Engine1StructuralMap,
  type Requirement,
} from "../src/index.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const fixturesDir = path.join(currentDir, "fixtures");

function countTargets(req: Requirement): number {
  return (
    req.targets.route_ids.length +
    req.targets.sql_tables.length +
    req.targets.env_vars.length +
    req.targets.sdk_calls.length +
    req.targets.files.length
  );
}

function assertNoEmptyBoundTargets(requirements: readonly Requirement[]): void {
  for (const req of requirements) {
    if (req.target_scope === "bound_targets") {
      expect(
        countTargets(req),
        `Requirement ${req.id} has target_scope="bound_targets" with zero bound targets`,
      ).toBeGreaterThan(0);
    }
  }
}

function makeMinimalLoaded(overrides: Partial<Engine1StructuralMap> = {}) {
  const raw: Engine1StructuralMap = {
    schema_version: "1.1.0",
    packages: [],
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
    lockfile_dependencies: [],
    ...overrides,
  };
  return parseEngine1StructuralMap(JSON.stringify(raw));
}

describe("Phase 4.1 — Declarative Catalog Integrity (ASVS 5.0.0, Standards & Prose Linter)", () => {
  it("covers all 18 frozen categories with unique IDs", () => {
    const seenIds = new Set<string>();
    const coveredCategories = new Set<string>();

    for (const req of REQUIREMENT_CATALOG) {
      expect(seenIds.has(req.id), `Duplicate requirement ID: ${req.id}`).toBe(false);
      seenIds.add(req.id);
      coveredCategories.add(req.category);
    }

    expect([...coveredCategories].sort()).toEqual([...ALL_CATEGORY_IDS].sort());
  });

  it("verifies every non-empty ASVS 5.0.0 ID exists in data/asvs-5.0.0.json and asvs_level equals lowest mapped L", () => {
    const asvs = loadAsvsCatalog();
    const levelFromRank: Record<number, AssuranceLevel> = { 1: "L1", 2: "L2", 3: "L3" };

    for (const req of REQUIREMENT_CATALOG) {
      expect(["L1", "L2", "L3"]).toContain(req.asvs_level);

      if (req.standards.asvs5.length > 0) {
        let lowestRank = Infinity;
        for (const asvsId of req.standards.asvs5) {
          const entry = asvs.byId.get(asvsId);
          expect(entry, `Unknown ASVS 5.0.0 ID ${asvsId} in ${req.id}`).toBeDefined();
          const rank = assuranceLevelRank(entry!.level);
          if (rank < lowestRank) lowestRank = rank;
        }
        expect(
          req.asvs_level,
          `Requirement ${req.id} asvs_level mismatch against lowest ASVS 5.0.0 L (${req.standards.asvs5.join(", ")})`,
        ).toBe(levelFromRank[lowestRank]);
      }
    }
  });

  it("verifies every OWASP 2025, OWASP API, OWASP ASI 2026, and CWE ID matches regex and has a canonical title", () => {
    for (const req of REQUIREMENT_CATALOG) {
      const parsed = StandardsSchema.safeParse(req.standards);
      expect(parsed.success, `Invalid standards in ${req.id}`).toBe(true);

      for (const id of req.standards.owasp_2025) {
        expect(OWASP_2025_NAMES[id], `Missing OWASP 2025 name for ${id}`).toBeDefined();
      }
      for (const id of req.standards.owasp_api) {
        expect(OWASP_API_2023_NAMES[id], `Missing OWASP API name for ${id}`).toBeDefined();
      }
      for (const id of req.standards.owasp_asi_2026) {
        expect(OWASP_ASI_2026_NAMES[id], `Missing OWASP ASI name for ${id}`).toBeDefined();
      }
      for (const id of req.standards.cwe) {
        expect(CWE_NAMES[id], `Missing CWE name for ${id}`).toBeDefined();
      }
    }
  });

  it("verifies every catalog requirement passes lintArchitectureProse and U1-01 uses default-deny wording", () => {
    for (const req of REQUIREMENT_CATALOG) {
      const res = lintArchitectureProse(req.statement);
      expect(
        res.ok,
        `Prose linter failed on ${req.id}: ${JSON.stringify(res.violations)}`,
      ).toBe(true);
    }

    const u101 = REQUIREMENT_CATALOG.find((r) => r.id === "U1-01");
    expect(u101).toBeDefined();
    expect(u101!.statement).toContain(
      "MUST require authentication and authorization unless explicitly documented as a public endpoint",
    );
  });
});

describe("Phase 4.2 — Target Binding Matrix, Gating & Zero-Target Demotion", () => {
  it("demotes bound_targets requirements to repo_wide when zero targets resolve across all 5 arrays", () => {
    // Activate F4 via direct `multer` dependency with zero upload routes and zero S3/AWS env vars
    const loaded = makeMinimalLoaded({
      packages: [{ root_dir: ".", ecosystem: "npm", framework: "express" }],
      files: [{ path: "src/app.ts", directives: [], has_multipart: false, has_realtime: false }],
      lockfile_dependencies: [
        { ecosystem: "npm", name: "multer", version: "1.4.5", is_direct: true },
      ],
    });

    const out = compileSecurityArchitecture(loaded);
    expect(out.active_categories).toContain("F4_FILE_UPLOAD_STORAGE");

    const f4Reqs = out.requirements.filter((r) => r.category === "F4_FILE_UPLOAD_STORAGE");
    expect(f4Reqs.length).toBeGreaterThan(0);
    for (const r of f4Reqs) {
      expect(r.target_scope).toBe("repo_wide");
      expect(countTargets(r)).toBe(0);
    }
    assertNoEmptyBoundTargets(out.requirements);
  });

  it("gates CSRF requirements on F1 OR (F15 AND routes.length > 0), and emits Next.js middleware advisory only for Next.js + F1", () => {
    // 1. F15 + routes.length > 0 without F1 -> CSRF emitted, Next.js advisory NOT emitted
    const frontendWithRoute = makeMinimalLoaded({
      packages: [{ root_dir: ".", ecosystem: "npm", framework: "express" }],
      files: [
        { path: "views/form.ejs", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/server.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      entry_points: [
        {
          route_id: "POST /submit::src/server.ts::submit",
          framework: "express",
          method: "POST",
          path: "/submit",
          file_path: "src/server.ts",
          middlewares: [],
          guards: [],
          validators: [],
          body_mode: "urlencoded",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
      ],
    });
    const frontOut = compileSecurityArchitecture(frontendWithRoute);
    expect(frontOut.active_categories).not.toContain("F1_AUTH_SESSIONS");
    expect(frontOut.active_categories).toContain("F15_FRONTEND_TEMPLATES");
    expect(frontOut.requirements.some((r) => r.id === "U3-04")).toBe(true);
    expect(frontOut.requirements.some((r) => r.id === "F1-06")).toBe(false);

    // 2. Next.js + F1 -> emits F1-06 advisory referencing CVE-2025-29927 and binds middleware file
    const sampleLoaded = loadEngine1StructuralMap(
      path.join(fixturesDir, "sample-structural-map.json"),
    );
    const sampleOut = compileSecurityArchitecture(sampleLoaded);
    const nextAdvisory = sampleOut.requirements.find((r) => r.id === "F1-06");
    expect(nextAdvisory).toBeDefined();
    expect(nextAdvisory!.verification_intent).toContain("CVE-2025-29927");
    expect(nextAdvisory!.targets.files).toContain("src/middleware.ts");
    expect(sampleOut.requirements.some((r) => r.id === "F7-03")).toBe(false); // no GraphQL route
    assertNoEmptyBoundTargets(sampleOut.requirements);

    // 3. GraphQL endpoint activates F7-03 bound specifically to the GraphQL route
    const gqlLoaded = makeMinimalLoaded({
      packages: [{ root_dir: ".", ecosystem: "npm", framework: "express" }],
      files: [{ path: "src/gql.ts", directives: [], has_multipart: false, has_realtime: false }],
      entry_points: [
        {
          route_id: "POST /graphql::src/gql.ts::handler",
          framework: "express",
          method: "POST",
          path: "/graphql",
          file_path: "src/gql.ts",
          middlewares: [],
          guards: [],
          validators: [],
          body_mode: "json",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
      ],
    });
    const gqlOut = compileSecurityArchitecture(gqlLoaded, { levelOverride: "L2" });
    const f703 = gqlOut.requirements.find((r) => r.id === "F7-03");
    expect(f703).toBeDefined();
    expect(f703!.targets.route_ids).toEqual(["POST /graphql::src/gql.ts::handler"]);
  });

  it("binds F1-07 strictly to public_auth_endpoint, gates F7-05 on cron/jobs/tasks/worker/queue routes, and gates F11-04 on container/CI-CD/IaC infra files", () => {
    // 1. Catalog now has 64 requirements (61 original + F1-07, F7-05, F11-04)
    expect(REQUIREMENT_CATALOG).toHaveLength(64);

    // 2. Sample fixture only has password login (`POST /api/auth/login`) with zero recovery/callback evidence ->
    //    E2-07 demotes F1-07 to repo_wide on it, while binding recovery/callback public_auth_endpoint routes directly,
    //    and sample has NO cron routes and NO Docker/CI/k8s/tf files -> F7-05 and F11-04 NOT emitted!
    const sampleOut = compileSecurityArchitecture(
      loadEngine1StructuralMap(path.join(fixturesDir, "sample-structural-map.json")),
    );
    const f107Sample = sampleOut.requirements.find((r) => r.id === "F1-07");
    expect(f107Sample).toBeDefined();
    expect(f107Sample!.target_scope).toBe("repo_wide");
    expect(f107Sample!.targets.route_ids).toEqual([]);
    expect(sampleOut.requirements.some((r) => r.id === "F7-05")).toBe(false);
    expect(sampleOut.requirements.some((r) => r.id === "F11-04")).toBe(false);

    // Confirm callback public_auth_endpoint binds F1-07 with target_scope="bound_targets"
    const callbackOut = compileSecurityArchitecture(
      makeMinimalLoaded({
        files: [
          { path: "src/app/api/auth/callback/route.ts", directives: [], has_multipart: false, has_realtime: false },
        ],
        entry_points: [
          {
            route_id: "GET /api/auth/callback::src/app/api/auth/callback/route.ts::GET",
            framework: "nextjs_app",
            method: "GET",
            path: "/api/auth/callback",
            file_path: "src/app/api/auth/callback/route.ts",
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
      }),
      { levelOverride: "L2" },
    );
    const f107Callback = callbackOut.requirements.find((r) => r.id === "F1-07");
    expect(f107Callback).toBeDefined();
    expect(f107Callback!.target_scope).toBe("bound_targets");
    expect(f107Callback!.targets.route_ids).toEqual([
      "GET /api/auth/callback::src/app/api/auth/callback/route.ts::GET",
    ]);

    // 3. Cron/job routes + container/CI-CD/IaC infra files activate F7-05 and F11-04 with exact target binding
    const opsLoaded = makeMinimalLoaded({
      packages: [{ root_dir: ".", ecosystem: "npm", framework: "nextjs" }],
      files: [
        { path: "package.json", directives: [], has_multipart: false, has_realtime: false },
        { path: "Dockerfile", directives: [], has_multipart: false, has_realtime: false },
        { path: "docker-compose.prod.yml", directives: [], has_multipart: false, has_realtime: false },
        { path: ".github/workflows/deploy.yml", directives: [], has_multipart: false, has_realtime: false },
        { path: "infra/main.tf", directives: [], has_multipart: false, has_realtime: false },
        { path: "k8s/deployment.yaml", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/cron/cleanup/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/jobs/sync/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/health/route.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      entry_points: [
        {
          route_id: "GET /api/cron/cleanup::src/app/api/cron/cleanup/route.ts::GET",
          framework: "nextjs_app",
          method: "GET",
          path: "/api/cron/cleanup",
          file_path: "src/app/api/cron/cleanup/route.ts",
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
        {
          route_id: "POST /api/jobs/sync::src/app/api/jobs/sync/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/jobs/sync",
          file_path: "src/app/api/jobs/sync/route.ts",
          middlewares: [],
          guards: [],
          validators: [],
          body_mode: "json",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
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
    const opsOut = compileSecurityArchitecture(opsLoaded, { levelOverride: "L2" });

    const f705 = opsOut.requirements.find((r) => r.id === "F7-05");
    expect(f705).toBeDefined();
    expect(f705!.target_scope).toBe("bound_targets");
    expect(f705!.targets.route_ids).toEqual([
      "GET /api/cron/cleanup::src/app/api/cron/cleanup/route.ts::GET",
      "POST /api/jobs/sync::src/app/api/jobs/sync/route.ts::POST",
    ]);

    const f1104 = opsOut.requirements.find((r) => r.id === "F11-04");
    expect(f1104).toBeDefined();
    expect(f1104!.target_scope).toBe("bound_targets");
    // Must bind ONLY container/CI-CD/IaC files, NOT package.json
    expect(f1104!.targets.files).toEqual([
      ".github/workflows/deploy.yml",
      "Dockerfile",
      "docker-compose.prod.yml",
      "infra/main.tf",
      "k8s/deployment.yaml",
    ]);
    assertNoEmptyBoundTargets(opsOut.requirements);
  });

  it("binds F12_* directly to SQL tables and Prisma models with encrypted columns, binds POST /api/auth/resend-verification to F1-07, and excludes GET/HEAD/OPTIONS from U3-04 CSRF", () => {
    // 1. SQL encrypted_refresh_token binds table target (not repo_wide)
    const sqlCryptoOut = compileSecurityArchitecture(
      makeMinimalLoaded({
        sql_tables: [
          {
            name: "agent_email_connections",
            columns: [{ name: "encrypted_refresh_token" }],
            rls_enabled: false,
            rls_forced: false,
          },
        ],
      }),
    );
    expect(ArchitectureOutputSchema.safeParse(sqlCryptoOut).success).toBe(true);
    expect(sqlCryptoOut.active_categories).toContain("F12_CRYPTO_PII");
    const sqlF12Reqs = sqlCryptoOut.requirements.filter(
      (r) => r.category === "F12_CRYPTO_PII",
    );
    expect(sqlF12Reqs.length).toBeGreaterThanOrEqual(2);
    for (const r of sqlF12Reqs) {
      expect(r.target_scope).toBe("bound_targets");
      expect(r.targets.sql_tables).toEqual(["agent_email_connections"]);
    }

    // 2. Prisma camelCase encryptedRefreshToken binds model target (not repo_wide)
    const prismaCryptoOut = compileSecurityArchitecture(
      makeMinimalLoaded({
        prisma_models: [
          {
            name: "AgentEmailConnection",
            fields: [{ name: "encryptedRefreshToken", type: "String" }],
          },
        ],
      }),
    );
    expect(ArchitectureOutputSchema.safeParse(prismaCryptoOut).success).toBe(true);
    expect(prismaCryptoOut.active_categories).toContain("F12_CRYPTO_PII");
    const prismaF12Reqs = prismaCryptoOut.requirements.filter(
      (r) => r.category === "F12_CRYPTO_PII",
    );
    expect(prismaF12Reqs.length).toBeGreaterThanOrEqual(2);
    for (const r of prismaF12Reqs) {
      expect(r.target_scope).toBe("bound_targets");
      expect(r.targets.sql_tables).toEqual(["AgentEmailConnection"]);
    }

    // 3. POST /api/auth/resend-verification binds F1-07, and U3-04 binds POST/PUT/PATCH/DELETE/ANY while excluding GET/HEAD/OPTIONS
    const mkRoute = (method: string, routePath: string) => ({
      route_id: `${method} ${routePath}::src/routes.ts::${method.toLowerCase()}`,
      framework: "express",
      method,
      path: routePath,
      file_path: "src/routes.ts",
      middlewares: [],
      guards: [],
      validators: [],
      body_mode: "json",
      db_reads: [],
      db_writes: [],
      traced_symbols: [],
      has_multipart: false,
      has_realtime: false,
    });

    const csrfLoaded = makeMinimalLoaded({
      packages: [{ root_dir: ".", ecosystem: "npm", framework: "express" }],
      files: [{ path: "src/routes.ts", directives: [], has_multipart: false, has_realtime: false }],
      entry_points: [
        mkRoute("POST", "/api/auth/resend-verification"),
        mkRoute("GET", "/api/auth/me"),
        mkRoute("HEAD", "/api/orders"),
        mkRoute("OPTIONS", "/api/orders"),
        mkRoute("PUT", "/api/orders/[id]"),
        mkRoute("PATCH", "/api/orders/[id]"),
        mkRoute("DELETE", "/api/orders/[id]"),
        mkRoute("ANY", "/api/orders"),
      ],
    });
    const csrfOut = compileSecurityArchitecture(csrfLoaded);
    expect(ArchitectureOutputSchema.safeParse(csrfOut).success).toBe(true);

    // F1-07 binds POST /api/auth/resend-verification
    const f107 = csrfOut.requirements.find((r) => r.id === "F1-07");
    expect(f107).toBeDefined();
    expect(f107!.targets.route_ids).toEqual([
      "POST /api/auth/resend-verification::src/routes.ts::post",
    ]);

    // U3-04 binds POST, PUT, PATCH, DELETE, ANY and ZERO GET, HEAD, OPTIONS
    const u304 = csrfOut.requirements.find((r) => r.id === "U3-04");
    expect(u304).toBeDefined();
    expect(u304!.target_scope).toBe("bound_targets");
    expect(u304!.targets.route_ids).toEqual([
      "ANY /api/orders::src/routes.ts::any",
      "DELETE /api/orders/[id]::src/routes.ts::delete",
      "PATCH /api/orders/[id]::src/routes.ts::patch",
      "POST /api/auth/resend-verification::src/routes.ts::post",
      "PUT /api/orders/[id]::src/routes.ts::put",
    ]);
    for (const rid of u304!.targets.route_ids) {
      expect(rid).not.toMatch(/^(?:GET|HEAD|OPTIONS)\b/i);
    }

    // 4. Repo with ONLY GET/HEAD/OPTIONS routes demotes U3-04 cleanly to repo_wide
    const safeOnlyOut = compileSecurityArchitecture(
      makeMinimalLoaded({
        packages: [{ root_dir: ".", ecosystem: "npm", framework: "express" }],
        files: [{ path: "src/routes.ts", directives: [], has_multipart: false, has_realtime: false }],
        sql_tables: [
          { name: "users", columns: [{ name: "id" }], rls_enabled: false, rls_forced: false },
        ],
        entry_points: [
          mkRoute("GET", "/api/auth/me"),
          mkRoute("HEAD", "/api/orders"),
          mkRoute("OPTIONS", "/api/orders"),
        ],
      }),
    );
    expect(ArchitectureOutputSchema.safeParse(safeOnlyOut).success).toBe(true);
    const safeU304 = safeOnlyOut.requirements.find((r) => r.id === "U3-04");
    expect(safeU304).toBeDefined();
    expect(safeU304!.target_scope).toBe("repo_wide");
    expect(safeU304!.targets.route_ids).toEqual([]);
    assertNoEmptyBoundTargets(safeOnlyOut.requirements);
  });
});

describe("Phase 4.3 — 4 Multi-Language Benchmark Fixtures", () => {
  it("bench-static-site: content_marketing_static (L1), excludes F1/F2/F3/F6/F9/F12, zero CSRF, L1-only requirements", () => {
    const loaded = loadEngine1StructuralMap(
      path.join(fixturesDir, "bench-static-site.json"),
    );
    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    expect(out.domain_classification.primary_domain).toBe("content_marketing_static");
    expect(out.domain_classification.assurance_level).toBe("L1");

    for (const excludedCat of [
      "F1_AUTH_SESSIONS",
      "F2_DATABASE_SQL_ORM",
      "F3_PAYMENTS_BILLING",
      "F6_AI_LLM_AGENTS",
      "F9_MULTITENANCY_RBAC",
      "F12_CRYPTO_PII",
    ]) {
      expect(out.active_categories).not.toContain(excludedCat);
      expect(out.excluded_categories.some((e) => e.category === excludedCat)).toBe(true);
    }

    // Zero CSRF requirements when zero routes
    expect(out.requirements.some((r) => r.id === "U3-04")).toBe(false);
    expect(
      out.requirements.some((r) => /\bCSRF\b/i.test(r.statement)),
    ).toBe(false);

    // Strictly L1 requirements only
    expect(out.requirements.length).toBeGreaterThan(0);
    for (const req of out.requirements) {
      expect(req.asvs_level).toBe("L1");
    }
    assertNoEmptyBoundTargets(out.requirements);
  });

  it("bench-banking-core: banking_fintech (L3), emits L1, L2, and L3 requirements", () => {
    const loaded = loadEngine1StructuralMap(
      path.join(fixturesDir, "bench-banking-core.json"),
    );
    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    expect(out.domain_classification.primary_domain).toBe("banking_fintech");
    expect(out.domain_classification.assurance_level).toBe("L3");
    expect(out.domain_classification.escalation_reason).toBe("l3_domain_threshold_met");

    const levels = new Set(out.requirements.map((r) => r.asvs_level));
    expect(levels).toEqual(new Set(["L1", "L2", "L3"]));

    // Verify key banking target bindings
    const f12Req = out.requirements.find((r) => r.id === "F12-03");
    expect(f12Req).toBeDefined();
    expect(f12Req!.targets.sql_tables).toContain("bank_accounts");
    expect(f12Req!.targets.env_vars).toContain("KMS_ENCRYPTION_KEY");

    assertNoEmptyBoundTargets(out.requirements);
  });

  it("bench-ai-agent: @modelcontextprotocol/sdk -> ai_agent (L2), F6 active with all ASI01–ASI10 requirements", () => {
    const loaded = loadEngine1StructuralMap(
      path.join(fixturesDir, "bench-ai-agent.json"),
    );
    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    expect(out.domain_classification.primary_domain).toBe("ai_agent");
    expect(out.domain_classification.assurance_level).toBe("L2");
    expect(out.active_categories).toContain("F6_AI_LLM_AGENTS");

    const f6Reqs = out.requirements.filter((r) => r.category === "F6_AI_LLM_AGENTS");
    expect(f6Reqs.length).toBeGreaterThanOrEqual(5);

    const emittedAsi = new Set(
      f6Reqs.flatMap((r) => r.standards.owasp_asi_2026),
    );
    expect(emittedAsi).toEqual(
      new Set([
        "ASI01:2026",
        "ASI02:2026",
        "ASI03:2026",
        "ASI04:2026",
        "ASI05:2026",
        "ASI06:2026",
        "ASI07:2026",
        "ASI08:2026",
        "ASI09:2026",
        "ASI10:2026",
      ]),
    );

    // No L3 requirements emitted for L2 repo
    expect(out.requirements.some((r) => r.asvs_level === "L3")).toBe(false);
    assertNoEmptyBoundTargets(out.requirements);
  });

  it("bench-laravel-ecommerce: Composer stripe/stripe-php + laravel/sanctum + .blade.php -> ecommerce_marketplace (L2), F1/F3/F15 active", () => {
    const loaded = loadEngine1StructuralMap(
      path.join(fixturesDir, "bench-laravel-ecommerce.json"),
    );
    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    expect(out.domain_classification.primary_domain).toBe("ecommerce_marketplace");
    expect(out.domain_classification.assurance_level).toBe("L2");
    expect(out.active_categories).toEqual(
      expect.arrayContaining([
        "F1_AUTH_SESSIONS",
        "F3_PAYMENTS_BILLING",
        "F15_FRONTEND_TEMPLATES",
      ]),
    );

    // Next.js advisory must NOT be emitted for Laravel
    expect(out.requirements.some((r) => r.id === "F1-06")).toBe(false);

    // F15 binds to the Blade template file
    const f1501 = out.requirements.find((r) => r.id === "F15-01");
    expect(f1501).toBeDefined();
    expect(f1501!.target_scope).toBe("bound_targets");
    expect(f1501!.targets.files).toEqual(["resources/views/orders/show.blade.php"]);

    // No L3 requirements emitted for L2 repo
    expect(out.requirements.some((r) => r.asvs_level === "L3")).toBe(false);
    assertNoEmptyBoundTargets(out.requirements);
  });

  it("produces deterministic architecture_hash across repeated compilations of sample-structural-map.json", () => {
    const loaded1 = loadEngine1StructuralMap(
      path.join(fixturesDir, "sample-structural-map.json"),
    );
    const loaded2 = loadEngine1StructuralMap(
      path.join(fixturesDir, "sample-structural-map.json"),
    );
    const out1 = compileSecurityArchitecture(loaded1);
    const out2 = compileSecurityArchitecture(loaded2);

    expect(out1.architecture_hash).toBe(out2.architecture_hash);
    expect(out1.catalog_fingerprint).toBe(out2.catalog_fingerprint);
    expect(out1.source_structural_hash).toBe(out2.source_structural_hash);
    expect(JSON.stringify(out1)).toBe(JSON.stringify(out2));
  });
});
