import type {
  AssuranceLevel,
  CategoryId,
  Confidence,
  DomainClassification,
  DomainId,
  EscalationReason,
  MatchedSignal,
  UnmappedSurfaceWarning,
} from "../schemas/architecture-output.js";
import type { Engine1StructuralMap } from "../schemas/engine1-input.js";
import type { FeatureDetectionResult } from "../detectors/features.js";
import {
  canonicalizeIdentifier,
  matchesPackagePattern,
  normalizePackageName,
} from "../utils/canonicalize.js";
import {
  byteCompare,
  sortMatchedSignals,
  sortStrings,
  sortUnmappedSurfaceWarnings,
} from "../utils/hash.js";
import { stripControlChars } from "../utils/sanitize.js";

export interface DomainSignalDefinition {
  term: string;
  weight: 1 | 2 | 3;
  /** True when the term is an explicit scoped/wildcard package pattern (e.g. `@langchain/*`). */
  isPackagePattern?: boolean;
}

export const DOMAIN_DEFAULT_LEVEL: Readonly<Record<DomainId, AssuranceLevel>> = {
  banking_fintech: "L3",
  healthcare_phi: "L3",
  ai_agent: "L2",
  ecommerce_marketplace: "L2",
  saas_b2b: "L2",
  web_api_service: "L1",
  content_marketing_static: "L1",
};

/**
 * Activation thresholds: L3 domains require >= 6 (NO shortcut);
 * L2 domains and `web_api_service` require >= 3; fallback `content_marketing_static` requires 0.
 */
export const DOMAIN_ACTIVATION_THRESHOLD: Readonly<Record<DomainId, number>> = {
  banking_fintech: 6,
  healthcare_phi: 6,
  ai_agent: 3,
  ecommerce_marketplace: 3,
  saas_b2b: 3,
  web_api_service: 3,
  content_marketing_static: 0,
};

/**
 * Deterministic tie-break order (highest risk first).
 */
export const DOMAIN_TIE_BREAK_RANK: Readonly<Record<DomainId, number>> = {
  banking_fintech: 0,
  healthcare_phi: 1,
  ai_agent: 2,
  ecommerce_marketplace: 3,
  saas_b2b: 4,
  web_api_service: 5,
  content_marketing_static: 6,
};

const LEVEL_RANK: Readonly<Record<AssuranceLevel, number>> = {
  L1: 1,
  L2: 2,
  L3: 3,
};

export function assuranceLevelRank(level: AssuranceLevel): number {
  return LEVEL_RANK[level];
}

function maxAssuranceLevel(a: AssuranceLevel, b: AssuranceLevel): AssuranceLevel {
  return LEVEL_RANK[a] >= LEVEL_RANK[b] ? a : b;
}

const SCORED_DOMAINS: readonly Exclude<
  DomainId,
  "web_api_service" | "content_marketing_static"
>[] = [
  "banking_fintech",
  "healthcare_phi",
  "ai_agent",
  "ecommerce_marketplace",
  "saas_b2b",
];

const L3_DOMAINS: readonly Exclude<
  DomainId,
  "web_api_service" | "content_marketing_static"
>[] = [
  "banking_fintech",
  "healthcare_phi",
];

export const DOMAIN_SIGNAL_DEFINITIONS: Readonly<
  Record<
    Exclude<DomainId, "web_api_service" | "content_marketing_static">,
    readonly DomainSignalDefinition[]
  >
> = {
  banking_fintech: [
    // Weight 3 (NEVER bare `wire`)
    { term: "wire_transfer", weight: 3 },
    { term: "swift", weight: 3 },
    { term: "iban", weight: 3 },
    { term: "ach_transfer", weight: 3 },
    { term: "clearing_house", weight: 3 },
    { term: "bank_account", weight: 3 },
    { term: "plaid", weight: 3 },
    { term: "dwolla", weight: 3 },
    { term: "modern_treasury", weight: 3 },
    // Weight 2
    { term: "ledger_entry", weight: 2 },
    { term: "kyc", weight: 2 },
    { term: "aml", weight: 2 },
    { term: "escrow", weight: 2 },
    { term: "settlement", weight: 2 },
    { term: "disbursement", weight: 2 },
    // Weight 1
    { term: "transfer", weight: 1 },
    { term: "balance", weight: 1 },
    { term: "withdrawal", weight: 1 },
    { term: "deposit", weight: 1 },
  ],

  healthcare_phi: [
    // Weight 3
    { term: "patient", weight: 3 },
    { term: "prescription", weight: 3 },
    { term: "fhir", weight: 3 },
    { term: "hl7", weight: 3 },
    { term: "ehr", weight: 3 },
    { term: "emr", weight: 3 },
    { term: "hipaa", weight: 3 },
    { term: "dicom", weight: 3 },
    { term: "medical_record", weight: 3 },
    // Weight 2
    { term: "diagnosis", weight: 2 },
    { term: "encounter", weight: 2 },
    { term: "clinical_note", weight: 2 },
    { term: "lab_result", weight: 2 },
    { term: "allergy", weight: 2 },
    { term: "pharmacy", weight: 2 },
  ],

  ai_agent: [
    // Weight 3
    { term: "@modelcontextprotocol/sdk", weight: 3, isPackagePattern: true },
    { term: "mcp", weight: 3 },
    { term: "langchain", weight: 3 },
    { term: "@langchain/*", weight: 3, isPackagePattern: true },
    { term: "langgraph", weight: 3 },
    { term: "crewai", weight: 3 },
    { term: "autogen", weight: 3 },
    { term: "tool_execution", weight: 3 },
    { term: "agent_run", weight: 3 },
    // Weight 2
    { term: "openai", weight: 2 },
    { term: "@anthropic-ai/sdk", weight: 2, isPackagePattern: true },
    { term: "anthropic", weight: 2 },
    { term: "@google/genai", weight: 2, isPackagePattern: true },
    { term: "ai", weight: 2 },
    { term: "prompt", weight: 2 },
    { term: "embedding", weight: 2 },
    { term: "rag", weight: 2 },
    { term: "vector_store", weight: 2 },
  ],

  ecommerce_marketplace: [
    // Weight 3
    { term: "checkout", weight: 3 },
    { term: "stripe", weight: 3 },
    { term: "shopify", weight: 3 },
    { term: "cart", weight: 3 },
    // Weight 2
    { term: "order", weight: 2 },
    { term: "sku", weight: 2 },
    { term: "inventory", weight: 2 },
    { term: "refund", weight: 2 },
    { term: "shipping", weight: 2 },
    { term: "storefront", weight: 2 },
    { term: "merchant", weight: 2 },
  ],

  saas_b2b: [
    // Weight 3
    { term: "tenant", weight: 3 },
    { term: "organization", weight: 3 },
    { term: "sso", weight: 3 },
    { term: "saml", weight: 3 },
    // Weight 2
    { term: "workspace", weight: 2 },
    { term: "subscription", weight: 2 },
    { term: "seat", weight: 2 },
    { term: "rbac", weight: 2 },
    { term: "webhook", weight: 2 },
    { term: "api_key", weight: 2 },
  ],
};

const L2_FLOOR_CATEGORIES: readonly CategoryId[] = [
  "F1_AUTH_SESSIONS",
  "F9_MULTITENANCY_RBAC",
  "F12_CRYPTO_PII",
];

export interface ClassifyDomainOptions {
  domainOverride?: DomainId;
  levelOverride?: AssuranceLevel;
}

export interface DomainClassificationOutput {
  domain_classification: DomainClassification;
  domain_scores: Record<DomainId, number>;
  below_l3_warnings: UnmappedSurfaceWarning[];
}

const CONFIG_LOADER_DEPENDENCY_EXCLUSIONS = new Set<string>([
  "clap",
  "figment",
  "envy",
  "dotenvy",
  "dotenv",
  "dotenv-safe",
  "dotenv-expand",
  "dotenv-rails",
  "viper",
  "github.com/spf13/viper",
  "envconfig",
  "github.com/kelseyhightower/envconfig",
  "github.com/caarlos0/env",
  "godotenv",
  "github.com/joho/godotenv",
  "pydantic-settings",
  "python-dotenv",
  "dynaconf",
  "environs",
  "django-environ",
  "vlucas/phpdotenv",
  "symfony/dotenv",
  "figaro",
  "anyway_config",
  "envalid",
  "convict",
  "@nestjs/config",
  "org.springframework.boot:spring-boot-configuration-processor",
  "io.github.cdimascio:dotenv-java",
  "me.paulschwarz:spring-dotenv",
  "dotnetenv",
]);

const NON_AI_PROMPT_AND_BROWSER_TEST_PACKAGES = new Set<string>([
  "playwright",
  "laravel/prompts",
  "prompts",
  "enquirer",
  "inquirer",
  "questionary",
  "prompt-toolkit",
  "prompt_toolkit",
  "tty-prompt",
]);

function shouldSkipDependencyForDomain(ecosystem: string, pkgName: string): boolean {
  const lower = pkgName.toLowerCase();
  if (CONFIG_LOADER_DEPENDENCY_EXCLUSIONS.has(lower)) return true;
  if (lower.startsWith("github.com/caarlos0/env/")) return true;
  if (lower.startsWith("@t3-oss/env-")) return true;
  if (
    lower === "microsoft.extensions.configuration" ||
    lower.startsWith("microsoft.extensions.configuration.") ||
    lower === "microsoft.extensions.options" ||
    lower.startsWith("microsoft.extensions.options.")
  ) {
    return true;
  }
  if (lower.startsWith("@playwright/") || lower.startsWith("playwright-")) return true;
  if (lower.startsWith("@inquirer/")) return true;
  if (NON_AI_PROMPT_AND_BROWSER_TEST_PACKAGES.has(lower)) return true;
  const norm = normalizePackageName(ecosystem, pkgName).toLowerCase();
  return (
    CONFIG_LOADER_DEPENDENCY_EXCLUSIONS.has(norm) ||
    NON_AI_PROMPT_AND_BROWSER_TEST_PACKAGES.has(norm)
  );
}

const NON_COMMERCE_ORDER_COMPOUND_REGEX =
  /(?:sort|display|playlist|assignment|confidence|priority|tab|key|i18n|migration|execution|column|rank|menu|field|track|step|render|evaluation|processing|natural|reverse|alphabetical|byte|insertion|iteration|traversal)_?orders?(?:[^a-z]|$)/i;

const COMMERCE_ORDER_COMPOUND_REGEX =
  /(?:order_?(?:item|line|status|number|total|id|history|detail|service|controller|model|repository)|(?:purchase|sales|customer|shop|store|cart)_?orders?(?:[^a-z]|$))/i;

function isValidCommerceOrderIdentifier(rawValue: string, sourceField: string): boolean {
  if (NON_COMMERCE_ORDER_COMPOUND_REGEX.test(rawValue)) return false;
  if (/^ordering$/i.test(rawValue.trim())) return false;
  if (sourceField === "sql_tables.columns") {
    return COMMERCE_ORDER_COMPOUND_REGEX.test(rawValue);
  }
  if (sourceField === "routes.normalized_path") {
    return /(?:^|\/)orders?(?:\/|$)/i.test(rawValue);
  }
  if (sourceField === "sql_tables.name") {
    const cleanTable = rawValue.includes(".") ? rawValue.split(".").pop()! : rawValue;
    return /^(?:orders?|.*_orders)$/i.test(cleanTable) || COMMERCE_ORDER_COMPOUND_REGEX.test(cleanTable);
  }
  return /(?:^|[\/_.-])orders(?:$|[\/_.-])/i.test(rawValue) || COMMERCE_ORDER_COMPOUND_REGEX.test(rawValue);
}

const NON_AI_PROMPT_UI_REGEX =
  /(?:use_?prompt|confirm_?prompt|link_?prompt|dialog_?prompt|modal_?prompt|alert_?prompt|password_?prompt|auth_?prompt|exit_?prompt|leave_?prompt|navigation_?prompt|prompt_?dialog|prompt_?modal|unverified_?link_?prompt|\/(?:usePrompt|[^/]*(?:Confirm|Link|Modal|Dialog|Alert|Navigation)Prompt)\.[^/]+$)/i;

function isValidAiPromptIdentifier(rawValue: string, sourceField: string): boolean {
  if (NON_AI_PROMPT_UI_REGEX.test(rawValue)) return false;
  if (sourceField === "files.path" && /(?:^|\/)usePrompt(?:\/|$|\.)/i.test(rawValue)) {
    return false;
  }
  return true;
}

const BACKEND_SERVICE_FRAMEWORKS = new Set<string>([
  "nextjs",
  "express",
  "nestjs",
  "fastapi",
  "django",
  "flask",
  "go_api",
  "spring_boot",
  "laravel",
  "rails",
  "aspnet_core",
  "axum",
  "actix_web",
  "rocket",
]);

function isBackendApiService(
  map: Engine1StructuralMap,
  features: FeatureDetectionResult,
): boolean {
  if (map.entry_points.length === 0) return false;
  if (map.packages.some((p) => !p.is_test && BACKEND_SERVICE_FRAMEWORKS.has(p.framework))) {
    return true;
  }
  if (features.tables.length > 0 || map.prisma_models.length > 0) {
    return true;
  }
  const active = new Set<CategoryId>(features.active_categories);
  return (
    active.has("F1_AUTH_SESSIONS") ||
    active.has("F9_MULTITENANCY_RBAC") ||
    active.has("F12_CRYPTO_PII") ||
    active.has("F14_REALTIME_STREAMING")
  );
}

/**
 * Classifies the repository's primary/secondary domain and target ASVS 5.0.0
 * assurance level (`L1` / `L2` / `L3`).
 *
 * Scans ONLY:
 * - `sql_tables[].name` & `sql_tables[].columns[]` (and Prisma equivalents)
 * - `routes[].normalized_path`
 * - `env_vars[]`
 * - direct `lockfile_dependencies[]` (`is_direct === true`)
 * - `runtime_server` and `runtime_client` file paths (NEVER `non_runtime` or `infra_config`)
 */
export function classifyDomain(
  map: Engine1StructuralMap,
  features: FeatureDetectionResult,
  options: ClassifyDomainOptions = {},
): DomainClassificationOutput {
  // Per-term deduplication map: key = `${domain}::${group}` (where group === canonicalTerm)
  const dedupMatched = new Map<string, MatchedSignal>();

  const recordMatch = (
    domain: Exclude<DomainId, "content_marketing_static">,
    term: string,
    weight: number,
    rawSignal: string,
    sourceField: string,
  ): void => {
    const key = `${domain}::${term}`;
    if (dedupMatched.has(key)) return;
    dedupMatched.set(key, {
      domain,
      group: term,
      signal: stripControlChars(rawSignal) || term,
      weight,
      source_field: sourceField,
    });
  };

  const scanIdentifierTokens = (
    rawValue: string,
    sourceField: string,
  ): void => {
    const clean = stripControlChars(rawValue);
    if (!clean) return;
    const tokens = canonicalizeIdentifier(clean).all;
    for (const domain of SCORED_DOMAINS) {
      const defs = DOMAIN_SIGNAL_DEFINITIONS[domain];
      const consumedSubwords = new Set<string>();

      // Pass 1: multi-word terms (e.g. `wire_transfer`, `ach_transfer`) first so a single
      // identifier like `wire_transfers` does not ALSO double-count its subword `transfer`.
      for (const def of defs) {
        if (def.isPackagePattern || !def.term.includes("_")) continue;
        if (tokens.has(def.term)) {
          recordMatch(domain, def.term, def.weight, clean, sourceField);
          for (const part of def.term.split("_")) {
            consumedSubwords.add(part);
          }
        }
      }

      // Pass 2: single-word terms (skipping subwords already consumed by a multi-word match
      // from this exact same identifier in this domain).
      for (const def of defs) {
        if (def.isPackagePattern || def.term.includes("_")) continue;
        if (consumedSubwords.has(def.term)) continue;
        if (tokens.has(def.term)) {
          if (
            domain === "ecommerce_marketplace" &&
            def.term === "order" &&
            !isValidCommerceOrderIdentifier(clean, sourceField)
          ) {
            continue;
          }
          if (
            domain === "ai_agent" &&
            def.term === "prompt" &&
            !isValidAiPromptIdentifier(clean, sourceField)
          ) {
            continue;
          }
          recordMatch(domain, def.term, def.weight, clean, sourceField);
        }
      }
    }
  };

  // 1. Direct lockfile_dependencies[] (sorted in byte order for determinism)
  const directDeps = map.lockfile_dependencies
    .filter((d) => d.is_direct)
    .slice()
    .sort(
      (a, b) =>
        byteCompare(a.ecosystem, b.ecosystem) || byteCompare(a.name, b.name),
    );

  for (const dep of directDeps) {
    const cleanName = stripControlChars(dep.name);
    if (!cleanName) continue;
    if (shouldSkipDependencyForDomain(dep.ecosystem, cleanName)) continue;
    const normPkg = normalizePackageName(dep.ecosystem, cleanName);
    const tokens = canonicalizeIdentifier(cleanName).all;

    for (const domain of SCORED_DOMAINS) {
      const defs = DOMAIN_SIGNAL_DEFINITIONS[domain];

      // Check explicit scoped/wildcard package patterns first so e.g.
      // `@anthropic-ai/sdk` records `@anthropic-ai/sdk` (+2) once rather than
      // also splitting into `anthropic` (+2) + `ai` (+2) from the same package name.
      let matchedExplicitPattern = false;
      for (const def of defs) {
        if (!def.isPackagePattern) continue;
        if (matchesPackagePattern(dep.ecosystem, cleanName, def.term)) {
          recordMatch(
            domain,
            def.term,
            def.weight,
            `${dep.ecosystem}:${cleanName}`,
            "lockfile_dependencies",
          );
          matchedExplicitPattern = true;
        }
      }
      if (matchedExplicitPattern) continue;

      for (const def of defs) {
        if (def.isPackagePattern) continue;
        if (normPkg === def.term || tokens.has(def.term)) {
          if (
            domain === "ecommerce_marketplace" &&
            def.term === "order" &&
            !isValidCommerceOrderIdentifier(cleanName, "lockfile_dependencies")
          ) {
            continue;
          }
          if (
            domain === "ai_agent" &&
            def.term === "prompt" &&
            !isValidAiPromptIdentifier(cleanName, "lockfile_dependencies")
          ) {
            continue;
          }
          recordMatch(
            domain,
            def.term,
            def.weight,
            `${dep.ecosystem}:${cleanName}`,
            "lockfile_dependencies",
          );
        }
      }
    }
  }

  // 2. sql_tables[].name & sql_tables[].columns[] (sorted in byte order)
  const sortedTables = features.tables
    .slice()
    .sort((a, b) => byteCompare(a.name, b.name));

  for (const tbl of sortedTables) {
    scanIdentifierTokens(tbl.name, "sql_tables.name");
  }
  for (const tbl of sortedTables) {
    const sortedCols = sortStrings(tbl.columns);
    for (const col of sortedCols) {
      scanIdentifierTokens(col, "sql_tables.columns");
    }
  }

  // 3. routes[].normalized_path (already sorted by route_id)
  for (const route of features.route_auth_classifications) {
    scanIdentifierTokens(route.normalized_path, "routes.normalized_path");
  }

  // 4. runtime env_vars[] (sorted by name; excludes non-runtime/dotenv-only env vars per E2-01)
  const sortedEnvNames = sortStrings(features.runtime_env_vars.map((e) => e.name));
  for (const envName of sortedEnvNames) {
    scanIdentifierTokens(envName, "env_vars");
  }

  // 5. runtime_server & runtime_client file paths ONLY (NEVER non_runtime or infra_config)
  const runtimeFiles = sortStrings([
    ...features.runtime_server_files,
    ...features.runtime_client_files,
  ]);
  for (const filePath of runtimeFiles) {
    scanIdentifierTokens(filePath, "files.path");
  }

  // Aggregate per-domain scores from deduplicated matched signals
  const domainScores: Record<DomainId, number> = {
    banking_fintech: 0,
    healthcare_phi: 0,
    ai_agent: 0,
    ecommerce_marketplace: 0,
    saas_b2b: 0,
    web_api_service: 0,
    content_marketing_static: 0,
  };

  for (const sig of dedupMatched.values()) {
    domainScores[sig.domain] += sig.weight;
  }

  // Determine qualifying specialized domains
  const qualifying = SCORED_DOMAINS.filter(
    (d) => domainScores[d] >= DOMAIN_ACTIVATION_THRESHOLD[d],
  ).sort(
    (a, b) =>
      domainScores[b] - domainScores[a] ||
      DOMAIN_TIE_BREAK_RANK[a] - DOMAIN_TIE_BREAK_RANK[b],
  );

  let autoPrimaryDomain: DomainId = qualifying[0] ?? "content_marketing_static";
  if (qualifying.length === 0 && isBackendApiService(map, features)) {
    autoPrimaryDomain = "web_api_service";
    domainScores.web_api_service = 3;
    recordMatch(
      "web_api_service",
      "backend_api_routes",
      3,
      `${map.entry_points.length}_routes`,
      "entry_points",
    );
  }
  const autoSecondaryDomains: DomainId[] = sortStrings(
    qualifying.slice(1),
  ) as DomainId[];

  const activeCategorySet = new Set<CategoryId>(features.active_categories);
  const hasL2Floor = L2_FLOOR_CATEGORIES.some((cat) =>
    activeCategorySet.has(cat),
  );
  const minFloorLevel: AssuranceLevel = hasL2Floor ? "L2" : "L1";

  // Base assurance level from auto-classified domain
  let assuranceLevel: AssuranceLevel = DOMAIN_DEFAULT_LEVEL[autoPrimaryDomain];
  let escalationReason: EscalationReason =
    assuranceLevel === "L3" ? "l3_domain_threshold_met" : null;

  // Apply unconditional L2 floor
  if (hasL2Floor && LEVEL_RANK[assuranceLevel] < LEVEL_RANK.L2) {
    assuranceLevel = "L2";
    escalationReason = "l2_floor_auth_multitenant_or_pii";
  }

  // Apply optional CLI overrides (`--domain`, `--level`)
  let primaryDomain: DomainId = autoPrimaryDomain;
  let secondaryDomains: DomainId[] = autoSecondaryDomains;
  let overrideApplied = false;

  if (options.domainOverride !== undefined) {
    overrideApplied = true;
    primaryDomain = options.domainOverride;
    secondaryDomains = sortStrings(
      qualifying.filter((d) => d !== options.domainOverride),
    ) as DomainId[];

    const domainTargetLevel = DOMAIN_DEFAULT_LEVEL[options.domainOverride];
    const nextLevel = maxAssuranceLevel(
      maxAssuranceLevel(domainTargetLevel, assuranceLevel),
      minFloorLevel,
    );
    if (LEVEL_RANK[nextLevel] > LEVEL_RANK[assuranceLevel]) {
      escalationReason = "cli_domain_override";
    }
    assuranceLevel = nextLevel;
  }

  if (options.levelOverride !== undefined) {
    overrideApplied = true;
    const requestedLevel = maxAssuranceLevel(
      options.levelOverride,
      minFloorLevel,
    );
    if (LEVEL_RANK[requestedLevel] > LEVEL_RANK[assuranceLevel]) {
      assuranceLevel = requestedLevel;
      escalationReason = "cli_level_override";
    }
  }

  // Confidence formula:
  // "high" if primaryScore >= 6 (or --domain override);
  // "medium" if 3 <= primaryScore < 6;
  // "low" if primaryScore < 3.
  const primaryScore = domainScores[primaryDomain];
  const confidence: Confidence =
    options.domainOverride !== undefined || primaryScore >= 6
      ? "high"
      : primaryScore >= 3
        ? "medium"
        : "low";

  // Emit BELOW_L3_THRESHOLD warnings for any L3 domain with 3 <= score < 6
  // (when not explicitly activated via --domain override)
  const belowL3Warnings: UnmappedSurfaceWarning[] = [];
  for (const l3Domain of L3_DOMAINS) {
    const score = domainScores[l3Domain];
    if (score >= 3 && score < 6 && primaryDomain !== l3Domain) {
      belowL3Warnings.push({
        code: "BELOW_L3_THRESHOLD",
        source: l3Domain,
        message: `Domain ${l3Domain} scored ${score} (3 <= score < 6, below L3 activation threshold); L3 assurance was not automatically activated.`,
        severity: "warn",
      });
    }
  }

  const matchedSignals = sortMatchedSignals([...dedupMatched.values()]);

  return {
    domain_classification: {
      primary_domain: primaryDomain,
      secondary_domains: secondaryDomains,
      assurance_level: assuranceLevel,
      confidence,
      override_applied: overrideApplied,
      escalation_reason: escalationReason,
      matched_signals: matchedSignals,
    },
    domain_scores: domainScores,
    below_l3_warnings: sortUnmappedSurfaceWarnings(belowL3Warnings),
  };
}
