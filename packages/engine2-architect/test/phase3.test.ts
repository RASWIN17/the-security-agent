import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  classifyDomain,
  detectFeatures,
  loadEngine1StructuralMap,
  type Engine1StructuralMap,
} from "../src/index.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const sampleFixturePath = path.join(currentDir, "fixtures", "sample-structural-map.json");

function makeMinimalMap(
  overrides: Partial<Engine1StructuralMap> = {},
): Engine1StructuralMap {
  return {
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
}

describe("Phase 3 — Domain Classifier & Assurance Level Engine (L1 / L2 / L3)", () => {
  it("scores Go github.com/google/wire + transfers table as 1 (no L3 and NO BELOW_L3_THRESHOLD warning)", () => {
    const map = makeMinimalMap({
      packages: [{ root_dir: ".", ecosystem: "go", framework: "go_api" }],
      files: [
        { path: "main.go", directives: [], has_multipart: false, has_realtime: false },
      ],
      lockfile_dependencies: [
        {
          ecosystem: "go",
          name: "github.com/google/wire",
          version: "0.6.0",
          is_direct: true,
        },
      ],
      sql_tables: [
        {
          name: "transfers",
          columns: [{ name: "id" }, { name: "amount" }],
          rls_enabled: false,
          rls_forced: false,
        },
      ],
    });

    const features = detectFeatures(map);
    const out = classifyDomain(map, features);

    expect(out.domain_scores.banking_fintech).toBe(1);
    expect(out.domain_classification.primary_domain).toBe("content_marketing_static");
    expect(out.domain_classification.assurance_level).toBe("L1");
    expect(out.domain_classification.confidence).toBe("low");
    expect(out.below_l3_warnings).toHaveLength(0);
    expect(
      out.domain_classification.matched_signals.some((s) => s.group === "wire_transfer"),
    ).toBe(false);
    expect(
      out.domain_classification.matched_signals.some(
        (s) => s.domain === "banking_fintech" && s.group === "transfer" && s.weight === 1,
      ),
    ).toBe(true);
  });

  it("enforces per-term deduplication: patients + /patient/{id} = 3 (BELOW_L3_THRESHOLD), patients + prescriptions = 6 (healthcare_phi L3)", () => {
    // 1. Same canonical term `patient` across table + route + file path deduplicates to 3 (< 6)
    const singleTermMap = makeMinimalMap({
      files: [
        { path: "src/patients/service.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      sql_tables: [
        { name: "patients", columns: [{ name: "id" }], rls_enabled: false, rls_forced: false },
      ],
      entry_points: [
        {
          route_id: "GET /api/patients/[id]::getPatient",
          framework: "nextjs",
          method: "GET",
          path: "/api/patients/[id]",
          file_path: "src/patients/service.ts",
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

    const singleFeatures = detectFeatures(singleTermMap);
    const singleOut = classifyDomain(singleTermMap, singleFeatures);
    expect(singleOut.domain_scores.healthcare_phi).toBe(3);
    expect(singleOut.domain_classification.primary_domain).not.toBe("healthcare_phi");
    expect(singleOut.domain_classification.assurance_level).toBe("L2"); // F12 PII floor (`patient` table) -> L2, NOT L3!
    expect(singleOut.below_l3_warnings).toHaveLength(1);
    expect(singleOut.below_l3_warnings[0]?.code).toBe("BELOW_L3_THRESHOLD");
    expect(singleOut.below_l3_warnings[0]?.source).toBe("healthcare_phi");

    // 2. Two distinct canonical terms (`patient` + `prescription`) score 3 + 3 = 6 -> healthcare_phi L3
    const twoTermMap = makeMinimalMap({
      sql_tables: [
        { name: "patients", columns: [{ name: "id" }], rls_enabled: false, rls_forced: false },
        { name: "prescriptions", columns: [{ name: "id" }], rls_enabled: false, rls_forced: false },
      ],
    });

    const twoFeatures = detectFeatures(twoTermMap);
    const twoOut = classifyDomain(twoTermMap, twoFeatures);
    expect(twoOut.domain_scores.healthcare_phi).toBe(6);
    expect(twoOut.domain_classification.primary_domain).toBe("healthcare_phi");
    expect(twoOut.domain_classification.assurance_level).toBe("L3");
    expect(twoOut.domain_classification.confidence).toBe("high");
    expect(twoOut.domain_classification.escalation_reason).toBe("l3_domain_threshold_met");
    expect(twoOut.below_l3_warnings).toHaveLength(0);
  });

  it("singularizes irregular plural `diagnoses` to `diagnosis` (+2 healthcare_phi)", () => {
    const map = makeMinimalMap({
      sql_tables: [
        { name: "patients", columns: [{ name: "id" }], rls_enabled: false, rls_forced: false },
        { name: "diagnoses", columns: [{ name: "code" }], rls_enabled: false, rls_forced: false },
      ],
    });
    const features = detectFeatures(map);
    const out = classifyDomain(map, features);

    expect(out.domain_scores.healthcare_phi).toBe(5); // patient(3) + diagnosis(2)
    expect(
      out.domain_classification.matched_signals.some(
        (s) => s.domain === "healthcare_phi" && s.group === "diagnosis" && s.weight === 2,
      ),
    ).toBe(true);
    // 3 <= 5 < 6 -> emits BELOW_L3_THRESHOLD and does NOT activate L3
    expect(out.domain_classification.assurance_level).not.toBe("L3");
    expect(out.below_l3_warnings).toHaveLength(1);
    expect(out.below_l3_warnings[0]?.code).toBe("BELOW_L3_THRESHOLD");
  });

  it("classifies @modelcontextprotocol/sdk direct dependency as ai_agent (L2) without double-counting scoped packages", () => {
    const mcpMap = makeMinimalMap({
      files: [{ path: "src/server.ts", directives: [], has_multipart: false, has_realtime: false }],
      lockfile_dependencies: [
        {
          ecosystem: "npm",
          name: "@modelcontextprotocol/sdk",
          version: "1.12.0",
          is_direct: true,
        },
      ],
    });
    const mcpFeatures = detectFeatures(mcpMap);
    const mcpOut = classifyDomain(mcpMap, mcpFeatures);

    expect(mcpOut.domain_scores.ai_agent).toBe(3);
    expect(mcpOut.domain_classification.primary_domain).toBe("ai_agent");
    expect(mcpOut.domain_classification.assurance_level).toBe("L2");
    expect(mcpOut.domain_classification.confidence).toBe("medium");
    expect(mcpOut.domain_classification.matched_signals).toEqual([
      {
        domain: "ai_agent",
        group: "@modelcontextprotocol/sdk",
        signal: "npm:@modelcontextprotocol/sdk",
        weight: 3,
        source_field: "lockfile_dependencies",
      },
    ]);

    // Verify @anthropic-ai/sdk alone scores 2 (NOT 6 from splitting into anthropic + ai)
    const anthropicOnlyMap = makeMinimalMap({
      lockfile_dependencies: [
        {
          ecosystem: "npm",
          name: "@anthropic-ai/sdk",
          version: "0.39.0",
          is_direct: true,
        },
      ],
    });
    const anthropicOut = classifyDomain(anthropicOnlyMap, detectFeatures(anthropicOnlyMap));
    expect(anthropicOut.domain_scores.ai_agent).toBe(2);
  });

  it("enforces the unconditional L2 floor for F1, F9, and F12 even when --level L1 is passed", () => {
    // Case 1: F1_AUTH_SESSIONS via users table (no domain meets threshold)
    const f1Map = makeMinimalMap({
      sql_tables: [
        { name: "users", columns: [{ name: "id" }], rls_enabled: false, rls_forced: false },
      ],
    });
    const f1Features = detectFeatures(f1Map);
    expect(f1Features.active_categories).toContain("F1_AUTH_SESSIONS");

    const f1Base = classifyDomain(f1Map, f1Features);
    expect(f1Base.domain_classification.primary_domain).toBe("content_marketing_static");
    expect(f1Base.domain_classification.assurance_level).toBe("L2");
    expect(f1Base.domain_classification.escalation_reason).toBe(
      "l2_floor_auth_multitenant_or_pii",
    );

    const f1WithL1 = classifyDomain(f1Map, f1Features, { levelOverride: "L1" });
    expect(f1WithL1.domain_classification.assurance_level).toBe("L2");
    expect(f1WithL1.domain_classification.override_applied).toBe(true);

    // Case 2: F9_MULTITENANCY_RBAC via RLS policy alone
    const f9Map = makeMinimalMap({
      sql_tables: [
        { name: "documents", columns: [{ name: "id" }], rls_enabled: true, rls_forced: true },
      ],
    });
    const f9Features = detectFeatures(f9Map);
    expect(f9Features.active_categories).toContain("F9_MULTITENANCY_RBAC");
    expect(
      classifyDomain(f9Map, f9Features, { levelOverride: "L1" }).domain_classification
        .assurance_level,
    ).toBe("L2");

    // Case 3: F12_CRYPTO_PII via bcrypt direct package
    const f12Map = makeMinimalMap({
      lockfile_dependencies: [
        { ecosystem: "npm", name: "bcrypt", version: "5.1.1", is_direct: true },
      ],
    });
    const f12Features = detectFeatures(f12Map);
    expect(f12Features.active_categories).toContain("F12_CRYPTO_PII");
    expect(
      classifyDomain(f12Map, f12Features, { levelOverride: "L1" }).domain_classification
        .assurance_level,
    ).toBe("L2");
  });

  it("applies exact tie-break order (banking_fintech > healthcare_phi > ai_agent > ecommerce_marketplace > saas_b2b)", () => {
    // 1. L3 tie: banking_fintech (6) vs healthcare_phi (6)
    const l3Tie = makeMinimalMap({
      sql_tables: [
        { name: "wire_transfers", columns: [], rls_enabled: false, rls_forced: false },
        { name: "bank_accounts", columns: [], rls_enabled: false, rls_forced: false },
        { name: "patients", columns: [], rls_enabled: false, rls_forced: false },
        { name: "prescriptions", columns: [], rls_enabled: false, rls_forced: false },
      ],
    });
    const l3Res = classifyDomain(l3Tie, detectFeatures(l3Tie));
    expect(l3Res.domain_scores.banking_fintech).toBe(6);
    expect(l3Res.domain_scores.healthcare_phi).toBe(6);
    expect(l3Res.domain_classification.primary_domain).toBe("banking_fintech");
    expect(l3Res.domain_classification.secondary_domains).toEqual(["healthcare_phi"]);

    // 2. L2 three-way tie: ai_agent (3) vs ecommerce_marketplace (3) vs saas_b2b (3)
    const l2Tie = makeMinimalMap({
      sql_tables: [
        { name: "agent_runs", columns: [], rls_enabled: false, rls_forced: false },
        { name: "carts", columns: [], rls_enabled: false, rls_forced: false },
        { name: "tenants", columns: [], rls_enabled: false, rls_forced: false },
      ],
    });
    const l2Res = classifyDomain(l2Tie, detectFeatures(l2Tie));
    expect(l2Res.domain_scores.ai_agent).toBe(3);
    expect(l2Res.domain_scores.ecommerce_marketplace).toBe(3);
    expect(l2Res.domain_scores.saas_b2b).toBe(3);
    expect(l2Res.domain_classification.primary_domain).toBe("ai_agent");
    // Secondary domains sorted in byte order
    expect(l2Res.domain_classification.secondary_domains).toEqual([
      "ecommerce_marketplace",
      "saas_b2b",
    ]);

    // 3. ecommerce_marketplace (3) vs saas_b2b (3)
    const ecomVsSaas = makeMinimalMap({
      sql_tables: [
        { name: "carts", columns: [], rls_enabled: false, rls_forced: false },
        { name: "tenants", columns: [], rls_enabled: false, rls_forced: false },
      ],
    });
    const esRes = classifyDomain(ecomVsSaas, detectFeatures(ecomVsSaas));
    expect(esRes.domain_classification.primary_domain).toBe("ecommerce_marketplace");
    expect(esRes.domain_classification.secondary_domains).toEqual(["saas_b2b"]);
  });

  it("handles --domain and --level CLI overrides while preserving matched_signals", () => {
    const map = makeMinimalMap({
      sql_tables: [
        { name: "tenants", columns: [], rls_enabled: false, rls_forced: false },
      ],
    });
    const features = detectFeatures(map);

    const domainOverridden = classifyDomain(map, features, {
      domainOverride: "banking_fintech",
    });
    expect(domainOverridden.domain_classification.primary_domain).toBe("banking_fintech");
    expect(domainOverridden.domain_classification.secondary_domains).toEqual(["saas_b2b"]);
    expect(domainOverridden.domain_classification.assurance_level).toBe("L3");
    expect(domainOverridden.domain_classification.confidence).toBe("high");
    expect(domainOverridden.domain_classification.override_applied).toBe(true);
    expect(domainOverridden.domain_classification.escalation_reason).toBe(
      "cli_domain_override",
    );
    expect(
      domainOverridden.domain_classification.matched_signals.some(
        (s) => s.domain === "saas_b2b" && s.group === "tenant",
      ),
    ).toBe(true);

    const levelOverridden = classifyDomain(map, features, {
      levelOverride: "L3",
    });
    expect(levelOverridden.domain_classification.primary_domain).toBe("saas_b2b");
    expect(levelOverridden.domain_classification.assurance_level).toBe("L3");
    expect(levelOverridden.domain_classification.override_applied).toBe(true);
    expect(levelOverridden.domain_classification.escalation_reason).toBe(
      "cli_level_override",
    );
  });

  it("ignores non_runtime files, infra_config files, and transitive dependencies during domain scoring", () => {
    const map = makeMinimalMap({
      files: [
        { path: "tests/patients_prescriptions.test.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "e2e/wire_transfer_iban.spec.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "Dockerfile", directives: [], has_multipart: false, has_realtime: false },
      ],
      lockfile_dependencies: [
        {
          ecosystem: "npm",
          name: "@modelcontextprotocol/sdk",
          version: "1.0.0",
          is_direct: false,
        },
        {
          ecosystem: "npm",
          name: "stripe",
          version: "16.0.0",
          is_direct: false,
        },
      ],
    });
    const features = detectFeatures(map);
    const out = classifyDomain(map, features);

    expect(out.domain_classification.primary_domain).toBe("content_marketing_static");
    expect(out.domain_classification.matched_signals).toHaveLength(0);
    expect(out.domain_classification.assurance_level).toBe("L1");
  });

  it("classifies the grounded sample fixture deterministically", () => {
    const { map } = loadEngine1StructuralMap(sampleFixturePath);
    const features = detectFeatures(map);
    const out = classifyDomain(map, features);

    expect(out.domain_classification.primary_domain).toBe("ecommerce_marketplace");
    expect(out.domain_scores.ecommerce_marketplace).toBe(8); // stripe(3) + order(2) + checkout(3)
    expect(out.domain_scores.saas_b2b).toBe(2); // webhook(2) < 3
    expect(out.domain_classification.secondary_domains).toEqual([]);
    expect(out.domain_classification.assurance_level).toBe("L2");
    expect(out.domain_classification.confidence).toBe("high");
    expect(out.domain_classification.override_applied).toBe(false);
  });
});
