import path from "node:path";
import {
  ALL_CATEGORY_IDS,
  type ArchitectureTableMetadata,
  type CategoryId,
  type ExcludedCategory,
  type NonRuntimeEnvVar,
  type RouteAuthClassification,
  type SqlDialect,
  type TableRlsPattern,
  type UnmappedSurfaceWarning,
} from "../schemas/architecture-output.js";
import type { Engine1StructuralMap } from "../schemas/engine1-input.js";
import {
  classifyFileScope,
  normalizeRepoFilePath,
  resolveFrameworkForFile,
  type FileScope,
} from "../classifiers/file-scope.js";
import { classifyAllRoutes } from "../classifiers/route-auth.js";
import type { RouteOverridesMap } from "../config.js";
import { findMatchingDirectPackages } from "../data/ecosystem-packages.js";
import {
  canonicalizeIdentifier,
  singularizeWord,
} from "../utils/canonicalize.js";
import {
  byteCompare,
  sortExcludedCategories,
  sortNonRuntimeEnvVars,
  sortStrings,
  sortUniqueStrings,
  sortUnmappedSurfaceWarnings,
} from "../utils/hash.js";
import { stripControlChars } from "../utils/sanitize.js";

const AUTH_TABLE_TERMS = new Set(["user", "session", "account"]);

const PAYMENT_TABLE_TERMS = new Set([
  "payment",
  "invoice",
  "subscription",
  "billing",
  "checkout",
  "payout",
  "ledger",
]);

const PAYMENT_ROUTE_SEGMENTS = new Set([
  "billing",
  "checkout",
  "payment",
  "invoice",
  "subscription",
  "payout",
]);

const UPLOAD_ROUTE_SEGMENTS = new Set([
  "upload",
  "file",
  "media",
  "attachment",
  "avatar",
  "import",
]);

const AI_ENV_VAR_NAMES = new Set([
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "GEMINI_API_KEY",
  "GOOGLE_GENERATIVE_AI_API_KEY",
  "GOOGLE_AI_API_KEY",
  "GROQ_API_KEY",
  "OPENROUTER_API_KEY",
  "DEEPSEEK_API_KEY",
  "MISTRAL_API_KEY",
  "COHERE_API_KEY",
]);

const MULTITENANCY_RBAC_TERMS = new Set([
  "tenant",
  "organization",
  "org",
  "workspace",
  "team",
  "role",
  "permission",
  "membership",
]);

const MULTITENANCY_ROUTE_SEGMENTS = new Set([
  "tenant",
  "organization",
  "org",
  "workspace",
]);

const WEBHOOK_ENV_VAR_REGEX =
  /^(?:[A-Z0-9_]+_)?WEBHOOK(?:_[A-Z0-9_]+)?_SECRET$|^WEBHOOK_SECRET$|^SVIX_SECRET$/i;

const PII_TABLE_OR_COLUMN_TERMS = new Set([
  "ssn",
  "national_id",
  "passport",
  "dob",
  "date_of_birth",
  "credit_card",
  "tax_id",
  "medical_record",
  "patient",
  "health_record",
  "phone_number",
  "home_address",
]);

const ENCRYPTED_COLUMN_PREFIX_REGEX =
  /^(?:encrypted_|cipher_|ciphertext|kms_|dek_|kek_)/i;
const ENCRYPTED_COLUMN_SUFFIX_REGEX =
  /(?:_ciphertext|_encrypted|_auth_tag)$/i;
const RUNTIME_ENCRYPTION_ENV_REGEX =
  /(?:^|_)(?:ENCRYPTION_KEY|CIPHER_KEY|KMS_KEY(?:_ID|_ARN)?|(?:ENCRYPTION|DATA|KMS)_MASTER_KEY|AES_KEY)$/i;

/**
 * Normalizes camelCase / PascalCase / hyphenated column or field names to snake_case.
 */
export function normalizeColumnToSnakeCase(name: string): string {
  return name
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/[-\s]+/g, "_")
    .toLowerCase();
}

/**
 * Returns true if a SQL column or Prisma field indicates app-level encrypted/ciphertext storage.
 */
export function isEncryptedColumnName(name: string): boolean {
  const snake = normalizeColumnToSnakeCase(name);
  if (!snake) return false;
  return (
    ENCRYPTED_COLUMN_PREFIX_REGEX.test(snake) ||
    ENCRYPTED_COLUMN_SUFFIX_REGEX.test(snake)
  );
}

const REALTIME_ROUTE_SEGMENTS = new Set(["stream", "events", "ws", "socket"]);

function hasAnyToken(tokens: ReadonlySet<string>, targetTerms: ReadonlySet<string>): boolean {
  for (const t of tokens) {
    if (targetTerms.has(t)) return true;
  }
  return false;
}

function getNormalizedRouteSegments(normalizedPath: string): string[] {
  return normalizedPath
    .split("/")
    .filter((s) => s.length > 0 && !(s.startsWith("{") && s.endsWith("}")));
}

function routeHasSegment(
  routes: readonly RouteAuthClassification[],
  targetSegments: ReadonlySet<string>,
  singularize: boolean,
): boolean {
  for (const r of routes) {
    for (const seg of getNormalizedRouteSegments(r.normalized_path)) {
      const lower = seg.toLowerCase();
      if (targetSegments.has(lower)) return true;
      if (singularize && targetSegments.has(singularizeWord(lower))) return true;
    }
  }
  return false;
}

export type SqlTableDialect = SqlDialect;

export interface TableColumnRecord {
  name: string;
  sensitive_hint?: string;
}

export interface TableRecord {
  dialect: SqlTableDialect;
  name: string;
  columns: string[];
  column_records?: TableColumnRecord[];
  rls_enabled?: boolean;
}

export interface PartitionedEnvVar {
  name: string;
  sources: Engine1StructuralMap["env_vars"][number]["sources"];
}

export interface FeatureDetectionResult {
  file_scopes: ReadonlyMap<string, FileScope>;
  runtime_server_files: string[];
  runtime_client_files: string[];
  infra_config_files: string[];
  non_runtime_files: string[];
  route_auth_classifications: RouteAuthClassification[];
  active_categories: CategoryId[];
  excluded_categories: ExcludedCategory[];
  unmapped_surface_warnings: UnmappedSurfaceWarning[];
  non_runtime_summary: Record<string, number>;
  runtime_env_vars: PartitionedEnvVar[];
  non_runtime_env_vars: NonRuntimeEnvVar[];
  tables: TableRecord[];
  table_metadata: ArchitectureTableMetadata[];
}

function buildScopeLookup(map: Engine1StructuralMap): (rawPath: string) => FileScope {
  const fileScopes = new Map<string, FileScope>();
  for (const file of map.files) {
    const normPath = normalizeRepoFilePath(stripControlChars(file.path));
    const framework = resolveFrameworkForFile(normPath, map.packages);
    const classifiedScope = classifyFileScope({
      path: normPath,
      directives: file.directives,
      framework,
    });
    const scope: FileScope =
      file.non_runtime === true && classifiedScope !== "infra_config"
        ? "non_runtime"
        : classifiedScope;
    fileScopes.set(normPath, scope);
    fileScopes.set(file.path, scope);
  }
  return (rawPath: string): FileScope => {
    const norm = normalizeRepoFilePath(stripControlChars(rawPath));
    const cached = fileScopes.get(norm) ?? fileScopes.get(rawPath);
    if (cached) return cached;
    const framework = resolveFrameworkForFile(norm, map.packages);
    return classifyFileScope({ path: norm, directives: [], framework });
  };
}

function getNonRuntimeDirBucket(rawPath: string): string {
  const norm = normalizeRepoFilePath(stripControlChars(rawPath));
  if (!norm) return "(root)";
  const slashIdx = norm.indexOf("/");
  return slashIdx > 0 ? norm.slice(0, slashIdx) : "(root)";
}

function matchesCandidateModulePath(dstPath: string, candidateNoExt: string): boolean {
  const cleanCandidate = normalizeRepoFilePath(candidateNoExt).replace(/\/+$/, "");
  if (!cleanCandidate) return false;
  return (
    dstPath === cleanCandidate ||
    dstPath.startsWith(`${cleanCandidate}.`) ||
    dstPath.startsWith(`${cleanCandidate}/index.`)
  );
}

function classifyDynamicImportResolution(
  edge: Engine1StructuralMap["opaque_edges"][number],
  edgesBySrc: ReadonlyMap<string, readonly string[]>,
  unresolvedKeys: ReadonlySet<string>,
): "explicit" | "external" | false {
  const spec = edge.specifier ? stripControlChars(edge.specifier).trim() : "";
  if (!spec) {
    // Non-literal specifier (e.g. import(varName)) stays severity:"warn"
    return false;
  }

  const normSrc = normalizeRepoFilePath(stripControlChars(edge.src_path));
  if (unresolvedKeys.has(`${normSrc}::${spec}`)) {
    return false;
  }

  if (edge.resolved_target && stripControlChars(edge.resolved_target).trim().length > 0) {
    return "explicit";
  }

  const isLocalSpecifier =
    spec.startsWith(".") ||
    spec.startsWith("/") ||
    spec.startsWith("@/") ||
    spec.startsWith("~/") ||
    spec.startsWith("#");

  if (!isLocalSpecifier) {
    // Static-string bare package / builtin import resolved as external by Engine 1
    return "external";
  }

  const dsts = edgesBySrc.get(normSrc) ?? [];
  if (dsts.length === 0) return false;

  const candidates: string[] = [];
  if (spec.startsWith(".")) {
    const srcDir = path.posix.dirname(normSrc);
    candidates.push(
      path.posix.normalize(
        srcDir === "." ? spec : path.posix.join(srcDir, spec),
      ),
    );
  } else if (spec.startsWith("/")) {
    candidates.push(spec.slice(1));
  } else if (spec.startsWith("@/") || spec.startsWith("~/")) {
    const tail = spec.slice(2);
    candidates.push(tail, `src/${tail}`);
  }

  for (const cand of candidates) {
    for (const dst of dsts) {
      if (matchesCandidateModulePath(dst, cand)) return "explicit";
    }
  }
  return false;
}

function findOwningPackageForPath(
  filePath: string,
  packages: Engine1StructuralMap["packages"],
): { root_dir: string; ecosystem: string; framework: string } | null {
  const normFile = normalizeRepoFilePath(stripControlChars(filePath));
  let best: { root_dir: string; ecosystem: string; framework: string } | null = null;
  let bestLen = -1;
  for (const pkg of packages) {
    const rawRoot = normalizeRepoFilePath(stripControlChars(pkg.root_dir)).replace(/\/+$/, "");
    const isRoot = rawRoot === "" || rawRoot === ".";
    if (isRoot) {
      if (bestLen < 0) {
        best = {
          root_dir: ".",
          ecosystem: pkg.ecosystem,
          framework: pkg.framework,
        };
        bestLen = 0;
      }
      continue;
    }
    if (normFile === rawRoot || normFile.startsWith(`${rawRoot}/`)) {
      if (rawRoot.length > bestLen) {
        best = {
          root_dir: rawRoot,
          ecosystem: pkg.ecosystem,
          framework: pkg.framework,
        };
        bestLen = rawRoot.length;
      }
    }
  }
  return best;
}

/**
 * Extracts runtime-only Engine 1 blind spots (`warnings[]`) and aggregates
 * non-runtime blind spots by top-level directory (`non_runtime_summary`).
 * Resolved static-string dynamic imports are downgraded to `severity: "info"`
 * with `reason: "lazy_import_resolved"`.
 */
export function collectEngine1BlindSpotWarningsAndSummary(
  map: Engine1StructuralMap,
  getScopeForPath: (rawPath: string) => FileScope = buildScopeLookup(map),
  overriddenRouteIds?: ReadonlySet<string>,
): {
  warnings: UnmappedSurfaceWarning[];
  non_runtime_summary: Record<string, number>;
} {
  const warnings: UnmappedSurfaceWarning[] = [];
  const nonRuntimeCounts = new Map<string, number>();

  const edgesBySrc = new Map<string, string[]>();
  for (const edge of map.file_edges ?? []) {
    const src = normalizeRepoFilePath(stripControlChars(edge.src_path));
    const dst = normalizeRepoFilePath(stripControlChars(edge.dst_path));
    const list = edgesBySrc.get(src) ?? [];
    list.push(dst);
    edgesBySrc.set(src, list);
  }

  const unresolvedKeys = new Set<string>();
  for (const unres of map.unresolved_imports) {
    const src = normalizeRepoFilePath(stripControlChars(unres.src_path));
    const spec = stripControlChars(unres.specifier).trim();
    unresolvedKeys.add(`${src}::${spec}`);
  }

  const isRuntimeFile = (rawPath: string): boolean => {
    const scope = getScopeForPath(rawPath);
    return scope === "runtime_server" || scope === "runtime_client";
  };

  const bumpNonRuntime = (rawPath: string): void => {
    const bucket = getNonRuntimeDirBucket(rawPath);
    nonRuntimeCounts.set(bucket, (nonRuntimeCounts.get(bucket) ?? 0) + 1);
  };

  for (const dyn of map.env_vars_dynamic) {
    if (!isRuntimeFile(dyn.file_path)) {
      bumpNonRuntime(dyn.file_path);
      continue;
    }
    const src = stripControlChars(dyn.file_path) || "unknown";
    const expr = stripControlChars(dyn.expression) || "dynamic_env";
    const linePart = dyn.start_line !== undefined ? ` (line ${dyn.start_line})` : "";
    warnings.push({
      code: "DYNAMIC_ENV_LOOKUP",
      source: src,
      message: stripControlChars(
        `Dynamic environment variable lookup \`${expr}\`${linePart} could not be statically resolved.`,
      ),
      severity: "warn",
    });
  }

  for (const edge of map.opaque_edges) {
    if (!isRuntimeFile(edge.src_path)) {
      bumpNonRuntime(edge.src_path);
      continue;
    }
    const src = stripControlChars(edge.src_path) || "unknown";
    const kind = stripControlChars(edge.kind) || "dynamic_import";
    const expr = stripControlChars(edge.raw_expression) || "unknown";
    const linePart = edge.start_line !== undefined ? ` (line ${edge.start_line})` : "";
    const resolvedKind = classifyDynamicImportResolution(edge, edgesBySrc, unresolvedKeys);
    if (resolvedKind) {
      const msg =
        resolvedKind === "external"
          ? `External lazy import (${kind}) \`${expr}\`${linePart}; no internal repository target expected.`
          : `Dynamic edge (${kind}) \`${expr}\`${linePart} resolved statically.`;
      warnings.push({
        code: "OPAQUE_DYNAMIC_EDGE",
        source: src,
        message: stripControlChars(msg),
        severity: "info",
        reason: "lazy_import_resolved",
      });
    } else {
      warnings.push({
        code: "OPAQUE_DYNAMIC_EDGE",
        source: src,
        message: stripControlChars(
          `Opaque dynamic edge (${kind}) \`${expr}\`${linePart} could not be statically resolved.`,
        ),
        severity: "warn",
      });
    }
  }

  for (const unres of map.unresolved_imports) {
    if (!isRuntimeFile(unres.src_path)) {
      bumpNonRuntime(unres.src_path);
      continue;
    }
    const src = stripControlChars(unres.src_path) || "unknown";
    const spec = stripControlChars(unres.specifier) || "unknown";
    const reason = unres.reason ? stripControlChars(unres.reason) : "";
    warnings.push({
      code: "UNRESOLVED_IMPORT",
      source: src,
      message: stripControlChars(
        `Unresolved import specifier \`${spec}\` in structural map.`,
      ),
      severity: "warn",
      ...(reason ? { reason } : {}),
    });
  }

  for (const skipped of map.skipped_files) {
    if (!isRuntimeFile(skipped.path)) {
      bumpNonRuntime(skipped.path);
      continue;
    }
    const src = stripControlChars(skipped.path) || "unknown";
    const reason = stripControlChars(skipped.reason) || "unknown";
    warnings.push({
      code: "SKIPPED_FILE",
      source: src,
      message: stripControlChars(`File skipped by Engine 1 (reason: ${reason}).`),
      severity: "warn",
    });
  }

  // Surface unresolved dynamic route guards (`UNRESOLVED_DYNAMIC_GUARD`) with noise-control grouping:
  // - `adapter_guard_pass_pending`: 1 summary warning per owning package (until Phase C completes that language).
  // - Code-level unresolved reasons: per-route up to 25 routes per (file, reason), or 1 grouped file warning above 25.
  const pendingByPackage = new Map<
    string,
    { root_dir: string; ecosystem: string; framework: string; count: number }
  >();
  const codeUnresolvedByFileReason = new Map<
    string,
    { filePath: string; reason: string; routeIds: string[] }
  >();

  for (const ep of map.entry_points) {
    if (ep.guard_status !== "unresolved_dynamic") continue;
    const cleanRouteId = stripControlChars(ep.route_id) || "unknown";
    if (overriddenRouteIds?.has(cleanRouteId)) continue;
    if (!isRuntimeFile(ep.file_path)) {
      bumpNonRuntime(ep.file_path);
      continue;
    }
    const cleanReason =
      stripControlChars(ep.guard_unresolved_reason ?? "unresolved_dynamic").trim() ||
      "unresolved_dynamic";
    if (cleanReason === "adapter_guard_pass_pending") {
      const owningPkg = findOwningPackageForPath(ep.file_path, map.packages);
      const pkgKey = owningPkg
        ? `${owningPkg.root_dir}\0${owningPkg.framework}\0${owningPkg.ecosystem}`
        : `${getNonRuntimeDirBucket(ep.file_path)}\0unknown\0unknown`;
      const existing = pendingByPackage.get(pkgKey);
      if (existing) {
        existing.count += 1;
      } else {
        pendingByPackage.set(pkgKey, {
          root_dir: owningPkg?.root_dir ?? getNonRuntimeDirBucket(ep.file_path),
          ecosystem: owningPkg?.ecosystem ?? "unknown",
          framework: owningPkg?.framework ?? stripControlChars(ep.framework),
          count: 1,
        });
      }
    } else {
      const cleanFile =
        normalizeRepoFilePath(stripControlChars(ep.file_path)) || "unknown";
      const key = `${cleanFile}\0${cleanReason}`;
      let bucket = codeUnresolvedByFileReason.get(key);
      if (!bucket) {
        bucket = { filePath: cleanFile, reason: cleanReason, routeIds: [] };
        codeUnresolvedByFileReason.set(key, bucket);
      }
      bucket.routeIds.push(cleanRouteId);
    }
  }

  for (const pkgEntry of pendingByPackage.values()) {
    warnings.push({
      code: "UNRESOLVED_DYNAMIC_GUARD",
      source: stripControlChars(pkgEntry.root_dir) || ".",
      reason: "adapter_guard_pass_pending",
      message: stripControlChars(
        `${pkgEntry.count} runtime route(s) in package \`${pkgEntry.root_dir}\` (${pkgEntry.framework}/${pkgEntry.ecosystem}) report guard_status \`unresolved_dynamic\` pending language adapter guard pass.`,
      ),
      severity: "warn",
    });
  }

  const MAX_PER_FILE_ROUTE_GUARD_WARNINGS = 25;
  for (const bucket of codeUnresolvedByFileReason.values()) {
    const sortedIds = sortUniqueStrings(bucket.routeIds);
    if (sortedIds.length > MAX_PER_FILE_ROUTE_GUARD_WARNINGS) {
      warnings.push({
        code: "UNRESOLVED_DYNAMIC_GUARD",
        source: bucket.filePath,
        reason: bucket.reason,
        message: stripControlChars(
          `${sortedIds.length} routes in \`${bucket.filePath}\` share guard_status \`unresolved_dynamic\` (${bucket.reason}).`,
        ),
        severity: "warn",
      });
    } else {
      for (const routeId of sortedIds) {
        warnings.push({
          code: "UNRESOLVED_DYNAMIC_GUARD",
          source: routeId,
          reason: bucket.reason,
          message: stripControlChars(
            `Route \`${routeId}\` reports guard_status \`unresolved_dynamic\` (${bucket.reason}).`,
          ),
          severity: "warn",
        });
      }
    }
  }

  const nonRuntimeSummary: Record<string, number> = {};
  for (const key of sortStrings([...nonRuntimeCounts.keys()])) {
    nonRuntimeSummary[key] = nonRuntimeCounts.get(key) ?? 0;
  }

  return {
    warnings: sortUnmappedSurfaceWarnings(warnings),
    non_runtime_summary: nonRuntimeSummary,
  };
}

/**
 * Extracts Engine 1's four static blind-spot categories (runtime-filtered and
 * downgraded where lazy imports resolve) into sorted, sanitized
 * `unmapped_surface_warnings[]`.
 */
export function collectEngine1BlindSpotWarnings(
  map: Engine1StructuralMap,
): UnmappedSurfaceWarning[] {
  return collectEngine1BlindSpotWarningsAndSummary(map).warnings;
}

export interface DetectFeaturesOptions {
  routeOverrides?: RouteOverridesMap;
}

/**
 * Classifies all files (4-class scope), classifies all routes (auth classes + overrides),
 * detects active universal (`U1–U3`) and feature (`F1–F15`) categories with
 * exact factual exclusion reasons, and surfaces all 4 Engine 1 static blind spots.
 */
export function detectFeatures(
  map: Engine1StructuralMap,
  options: DetectFeaturesOptions = {},
): FeatureDetectionResult {
  // 1. Classify every file into one of 4 scopes
  const fileScopes = new Map<string, FileScope>();
  const runtimeServerFiles: string[] = [];
  const runtimeClientFiles: string[] = [];
  const infraConfigFiles: string[] = [];
  const nonRuntimeFiles: string[] = [];

  for (const file of map.files) {
    const normPath = normalizeRepoFilePath(stripControlChars(file.path));
    const framework = resolveFrameworkForFile(normPath, map.packages);
    const classifiedScope = classifyFileScope({
      path: normPath,
      directives: file.directives,
      framework,
    });
    const scope: FileScope =
      file.non_runtime === true && classifiedScope !== "infra_config"
        ? "non_runtime"
        : classifiedScope;
    fileScopes.set(normPath, scope);
    fileScopes.set(file.path, scope);

    if (scope === "runtime_server") runtimeServerFiles.push(normPath);
    else if (scope === "runtime_client") runtimeClientFiles.push(normPath);
    else if (scope === "infra_config") infraConfigFiles.push(normPath);
    else nonRuntimeFiles.push(normPath);
  }

  const getScopeForPath = (rawPath: string): FileScope => {
    const norm = normalizeRepoFilePath(stripControlChars(rawPath));
    const cached = fileScopes.get(norm) ?? fileScopes.get(rawPath);
    if (cached) return cached;
    const framework = resolveFrameworkForFile(norm, map.packages);
    return classifyFileScope({ path: norm, directives: [], framework });
  };

  // 1b. Partition env_vars into runtime code env vars vs non-runtime / dotenv-only env vars
  const runtimeEnvVars: PartitionedEnvVar[] = [];
  const rawNonRuntimeEnvVars: NonRuntimeEnvVar[] = [];
  for (const ev of map.env_vars) {
    const cleanName = stripControlChars(ev.name).trim();
    if (!cleanName) continue;
    const runtimeCodeSources = ev.sources.filter((src) => {
      if (src.kind !== "code") return false;
      const scope = getScopeForPath(src.file_path);
      return scope === "runtime_server" || scope === "runtime_client";
    });
    if (runtimeCodeSources.length > 0) {
      runtimeEnvVars.push({ name: cleanName, sources: runtimeCodeSources });
    } else {
      const files = sortUniqueStrings(
        ev.sources
          .map((src) => normalizeRepoFilePath(stripControlChars(src.file_path)))
          .filter(Boolean),
      );
      if (files.length > 0) {
        rawNonRuntimeEnvVars.push({ name: cleanName, files });
      }
    }
  }
  const nonRuntimeEnvVars = sortNonRuntimeEnvVars(rawNonRuntimeEnvVars);
  const runtimeDynamicEnvLookups = map.env_vars_dynamic.filter((dyn) => {
    const scope = getScopeForPath(dyn.file_path);
    return scope === "runtime_server" || scope === "runtime_client";
  });

  // 2. Classify all entry points (routes)
  const routeAuthClassifications = classifyAllRoutes(
    map.entry_points,
    options.routeOverrides,
  );

  // 3. Collect unified table + column records from sql_tables[] and prisma_models[],
  //    keyed by (dialect, name) so dual-DB Postgres and SQLite tables stay distinct.
  const tableMap = new Map<string, TableRecord>();
  const addTableRecord = (
    dialect: SqlTableDialect,
    name: string,
    cols: readonly TableColumnRecord[],
    rlsEnabled?: boolean,
  ): void => {
    const cleanName = stripControlChars(name);
    if (!cleanName) return;
    const key = `${dialect}::${cleanName}`;
    const existing = tableMap.get(key);
    const mergedCols = existing ? [...(existing.column_records ?? [])] : [];
    const seenCol = new Set(mergedCols.map((c) => c.name));
    for (const c of cols) {
      const colName = stripControlChars(c.name);
      if (!colName) continue;
      if (!seenCol.has(colName)) {
        seenCol.add(colName);
        mergedCols.push({
          name: colName,
          ...(c.sensitive_hint ? { sensitive_hint: stripControlChars(c.sensitive_hint) } : {}),
        });
      }
    }
    tableMap.set(key, {
      dialect,
      name: cleanName,
      columns: sortUniqueStrings(mergedCols.map((c) => c.name)),
      column_records: [...mergedCols].sort((a, b) => byteCompare(a.name, b.name)),
      rls_enabled: Boolean(existing?.rls_enabled || rlsEnabled),
    });
  };

  for (const t of map.sql_tables) {
    const dialect: SqlTableDialect = t.dialect === "sqlite" ? "sqlite" : "postgres";
    addTableRecord(
      dialect,
      t.name,
      t.columns.map((c) => ({ name: c.name, sensitive_hint: c.sensitive_hint })),
      dialect === "postgres" && t.rls_enabled,
    );
  }
  for (const pm of map.prisma_models) {
    const tableName = pm.mapped_table || pm.name;
    addTableRecord(
      "postgres",
      tableName,
      pm.fields.map((f) => ({ name: f.name })),
      false,
    );
  }
  const tables: TableRecord[] = [...tableMap.values()].sort(
    (a, b) => byteCompare(a.dialect, b.dialect) || byteCompare(a.name, b.name),
  );

  const tableNameTokens = new Set<string>();
  const tableAndColumnTokens = new Set<string>();
  for (const tbl of tables) {
    for (const tok of canonicalizeIdentifier(tbl.name).all) {
      tableNameTokens.add(tok);
      tableAndColumnTokens.add(tok);
    }
    for (const col of tbl.columns) {
      for (const tok of canonicalizeIdentifier(col).all) {
        tableAndColumnTokens.add(tok);
      }
    }
  }

  const deps = map.lockfile_dependencies;
  const hasServerFiles = runtimeServerFiles.length > 0;

  // 4. Evaluate each of the 18 frozen categories
  const activeSet = new Set<CategoryId>();
  const excluded: ExcludedCategory[] = [];

  const recordCategory = (
    id: CategoryId,
    isActive: boolean,
    exclusionReason: string,
  ): void => {
    if (isActive) {
      activeSet.add(id);
    } else {
      excluded.push({ category: id, reason: exclusionReason });
    }
  };

  // U1_ACCESS_CONTROL
  recordCategory(
    "U1_ACCESS_CONTROL",
    map.entry_points.length > 0 || tables.length > 0,
    "No entry_points and no sql_tables/prisma_models present in structural-map.json.",
  );

  // U2_INPUT_VALIDATION_INJECTION (Always active)
  recordCategory("U2_INPUT_VALIDATION_INJECTION", true, "");

  // U3_TRANSPORT_HEADERS_CONFIG (Always active)
  recordCategory("U3_TRANSPORT_HEADERS_CONFIG", true, "");

  // F1_AUTH_SESSIONS
  const f1Pkgs = findMatchingDirectPackages("F1_AUTH_SESSIONS", deps);
  const f1AuthRoutes = routeAuthClassifications.some(
    (r) => r.auth_class === "public_auth_endpoint",
  );
  const f1AuthTables = hasAnyToken(tableNameTokens, AUTH_TABLE_TERMS);
  recordCategory(
    "F1_AUTH_SESSIONS",
    f1Pkgs.length > 0 || f1AuthRoutes || f1AuthTables,
    "No direct auth/JWT/session packages, no public_auth_endpoint routes, and no user/session/account SQL tables detected.",
  );

  // F2_DATABASE_SQL_ORM
  const f2Pkgs = findMatchingDirectPackages("F2_DATABASE_SQL_ORM", deps);
  recordCategory(
    "F2_DATABASE_SQL_ORM",
    tables.length > 0 || f2Pkgs.length > 0,
    "No sql_tables/prisma_models and no direct database/ORM packages detected.",
  );

  // F3_PAYMENTS_BILLING
  const f3Pkgs = findMatchingDirectPackages("F3_PAYMENTS_BILLING", deps);
  const f3Tables = hasAnyToken(tableNameTokens, PAYMENT_TABLE_TERMS);
  const f3Routes = routeHasSegment(
    routeAuthClassifications,
    PAYMENT_ROUTE_SEGMENTS,
    true,
  );
  recordCategory(
    "F3_PAYMENTS_BILLING",
    f3Pkgs.length > 0 || f3Tables || f3Routes,
    "No direct payment SDK packages, no payment/billing/ledger SQL tables, and no billing/checkout routes detected.",
  );

  // F4_FILE_UPLOAD_STORAGE
  const f4MultipartEntryPoint = map.entry_points.some(
    (ep) => ep.has_multipart || ep.body_mode.toLowerCase() === "multipart",
  );
  const f4MultipartFile = map.files.some((f) => {
    if (!f.has_multipart) return false;
    const scope = getScopeForPath(f.path);
    return scope === "runtime_server" || scope === "runtime_client";
  });
  const f4Pkgs = findMatchingDirectPackages("F4_FILE_UPLOAD_STORAGE", deps);
  const f4Routes = routeHasSegment(
    routeAuthClassifications,
    UPLOAD_ROUTE_SEGMENTS,
    true,
  );
  recordCategory(
    "F4_FILE_UPLOAD_STORAGE",
    f4MultipartEntryPoint || f4MultipartFile || f4Pkgs.length > 0 || f4Routes,
    "No multipart signals in entry_points/files, no direct upload/storage SDK packages, and no upload/file/media routes detected.",
  );

  // F5_OUTBOUND_HTTP_SSRF (runtime_server ONLY)
  const f5ServerCalls = map.external_sdk_calls.some(
    (c) => getScopeForPath(c.file_path) === "runtime_server",
  );
  const f5Pkgs = hasServerFiles
    ? findMatchingDirectPackages("F5_OUTBOUND_HTTP_SSRF", deps)
    : [];
  recordCategory(
    "F5_OUTBOUND_HTTP_SSRF",
    f5ServerCalls || f5Pkgs.length > 0,
    "No external_sdk_calls in runtime_server files and no direct HTTP client packages paired with runtime_server code detected.",
  );

  // F6_AI_LLM_AGENTS
  const f6Pkgs = findMatchingDirectPackages("F6_AI_LLM_AGENTS", deps);
  const f6Env = runtimeEnvVars.some((ev) =>
    AI_ENV_VAR_NAMES.has(ev.name.trim().toUpperCase()),
  );
  recordCategory(
    "F6_AI_LLM_AGENTS",
    f6Pkgs.length > 0 || f6Env,
    "No direct AI/LLM/MCP SDK packages and no runtime AI provider API key env_vars detected.",
  );

  // F7_PUBLIC_API_GRAPHQL
  const f7Graphql = routeAuthClassifications.some(
    (r) => r.auth_class === "graphql_endpoint",
  );
  recordCategory(
    "F7_PUBLIC_API_GRAPHQL",
    map.entry_points.length > 0 || f7Graphql,
    "No entry_points or GraphQL endpoints detected in structural-map.json.",
  );

  // F8_SECRETS_ENV_CONFIG
  recordCategory(
    "F8_SECRETS_ENV_CONFIG",
    runtimeEnvVars.length > 0 || runtimeDynamicEnvLookups.length > 0,
    "No runtime code env_vars and no runtime env_vars_dynamic entries detected in structural-map.json.",
  );

  // F9_MULTITENANCY_RBAC
  const f9TablesOrCols = hasAnyToken(
    tableAndColumnTokens,
    MULTITENANCY_RBAC_TERMS,
  );
  const f9Rls =
    map.sql_policies.length > 0 ||
    map.sql_tables.some((t) => t.dialect !== "sqlite" && t.rls_enabled);
  const f9Routes = routeHasSegment(
    routeAuthClassifications,
    MULTITENANCY_ROUTE_SEGMENTS,
    true,
  );
  recordCategory(
    "F9_MULTITENANCY_RBAC",
    f9TablesOrCols || f9Rls || f9Routes,
    "No tenant/org/workspace/role/permission SQL tables or columns, no sql_policies/rls_enabled tables, and no tenant/org/workspace routes detected.",
  );

  // F10_WEBHOOKS_ASYNC
  const f10WebhookRoutes = routeAuthClassifications.some(
    (r) => r.auth_class === "public_webhook_signature_required",
  );
  const f10Pkgs = findMatchingDirectPackages("F10_WEBHOOKS_ASYNC", deps);
  const f10Env = runtimeEnvVars.some((ev) =>
    WEBHOOK_ENV_VAR_REGEX.test(ev.name.trim()),
  );
  recordCategory(
    "F10_WEBHOOKS_ASYNC",
    f10WebhookRoutes || f10Pkgs.length > 0 || f10Env,
    "No public_webhook_signature_required routes, no direct webhook verification SDKs, and no runtime webhook secret env_vars detected.",
  );

  // F11_SUPPLY_CHAIN_DEPS
  recordCategory(
    "F11_SUPPLY_CHAIN_DEPS",
    deps.length > 0 || infraConfigFiles.length > 0,
    "No lockfile_dependencies and no infra_config manifest/lockfile files detected in structural-map.json.",
  );

  // F12_CRYPTO_PII
  const f12Pkgs = findMatchingDirectPackages("F12_CRYPTO_PII", deps);
  const f12PiiTablesOrCols =
    hasAnyToken(tableAndColumnTokens, PII_TABLE_OR_COLUMN_TERMS) ||
    tables.some((t) =>
      (t.column_records ?? []).some((cr) => cr.sensitive_hint === "pii"),
    );
  const f12EncryptedCols = tables.some(
    (t) =>
      t.columns.some(isEncryptedColumnName) ||
      (t.column_records ?? []).some(
        (cr) => cr.sensitive_hint === "encryption_key",
      ),
  );
  const f12RuntimeEncryptionEnv = runtimeEnvVars.some((ev) =>
    RUNTIME_ENCRYPTION_ENV_REGEX.test(ev.name.trim()),
  );
  recordCategory(
    "F12_CRYPTO_PII",
    f12Pkgs.length > 0 ||
      f12PiiTablesOrCols ||
      f12EncryptedCols ||
      f12RuntimeEncryptionEnv,
    "No direct crypto/KMS packages, no PII/PHI or encrypted/ciphertext SQL tables or columns, and no runtime encryption key env_vars detected.",
  );

  // F13_LOGGING_AUDIT_ERRORS (runtime_server OR entry_points ONLY; NOT infra_config or non_runtime alone)
  recordCategory(
    "F13_LOGGING_AUDIT_ERRORS",
    hasServerFiles || map.entry_points.length > 0,
    "No runtime_server files and no entry_points detected (infra_config and non_runtime files alone do not activate server logging controls).",
  );

  // F14_REALTIME_STREAMING
  const f14RealtimeEntry = map.entry_points.some(
    (ep) => ep.has_realtime || (ep.realtime?.length ?? 0) > 0,
  );
  const f14RealtimeFile = map.files.some((f) => {
    if (!f.has_realtime) return false;
    const scope = getScopeForPath(f.path);
    return scope === "runtime_server" || scope === "runtime_client";
  });
  const f14Pkgs = findMatchingDirectPackages("F14_REALTIME_STREAMING", deps);
  const f14Routes = routeHasSegment(
    routeAuthClassifications,
    REALTIME_ROUTE_SEGMENTS,
    false,
  );
  recordCategory(
    "F14_REALTIME_STREAMING",
    f14RealtimeEntry || f14RealtimeFile || f14Pkgs.length > 0 || f14Routes,
    "No has_realtime signals in entry_points/files, no direct WebSocket/SSE packages, and no /stream|/events|/ws|/socket routes detected.",
  );

  // F15_FRONTEND_TEMPLATES
  const f15Pkgs = findMatchingDirectPackages("F15_FRONTEND_TEMPLATES", deps);
  recordCategory(
    "F15_FRONTEND_TEMPLATES",
    runtimeClientFiles.length > 0 || f15Pkgs.length > 0,
    "No runtime_client source/template files and no direct frontend framework npm packages detected.",
  );

  // Sanity: every frozen category is either active or excluded
  const activeCategories = sortStrings([...activeSet]) as CategoryId[];
  const excludedCategories = sortExcludedCategories(excluded);
  if (activeCategories.length + excludedCategories.length !== ALL_CATEGORY_IDS.length) {
    throw new Error("Internal invariant error: category partition mismatch");
  }

function detectSupabaseRoleSeparation(map: Engine1StructuralMap): boolean {
  if (
    map.lockfile_dependencies.some((d) =>
      /(?:^|\/)@?supabase\b|postgrest/i.test(stripControlChars(d.name)),
    )
  ) {
    return true;
  }
  if (
    map.env_vars.some((e) => /SUPABASE_/i.test(stripControlChars(e.name)))
  ) {
    return true;
  }
  if (
    (map.direct_db_operations ?? []).some(
      (op) =>
        stripControlChars(op.orm).toLowerCase() === "supabase" ||
        stripControlChars(op.target).startsWith("supabase:"),
    )
  ) {
    return true;
  }
  return map.sql_policies.some((p) =>
    p.roles.some((r) => /^(?:anon|authenticated|service_role)$/i.test(stripControlChars(r))),
  );
}

function buildTableMetadata(
  map: Engine1StructuralMap,
  tables: readonly TableRecord[],
  getScopeForPath: (rawPath: string) => FileScope,
): ArchitectureTableMetadata[] {
  if (tables.length === 0) return [];

  const supabaseRoleSep = detectSupabaseRoleSeparation(map);
  const policyCountByTable = new Map<string, number>();
  for (const pol of map.sql_policies) {
    const cleanTable = stripControlChars(pol.table).trim();
    if (!cleanTable) continue;
    policyCountByTable.set(cleanTable, (policyCountByTable.get(cleanTable) ?? 0) + 1);
  }

  // Track classes & whether each class is actually instantiated/called from runtime code outside itself
  const classIds = new Set<string>();
  for (const sym of map.symbols ?? []) {
    if (stripControlChars(sym.kind) === "class") {
      const sid = stripControlChars(sym.symbol_id).trim();
      if (sid) classIds.add(sid);
    }
  }

  const getOwningClassId = (symbolId: string): string | null => {
    const clean = stripControlChars(symbolId).trim();
    const sepIdx = clean.indexOf("::");
    if (sepIdx < 0) return null;
    const filePrefix = clean.slice(0, sepIdx);
    const qual = clean.slice(sepIdx + 2);
    const dotIdx = qual.indexOf(".");
    const hashIdx = qual.indexOf("#");
    const splitIdx =
      dotIdx >= 0 && hashIdx >= 0
        ? Math.min(dotIdx, hashIdx)
        : Math.max(dotIdx, hashIdx);
    const className = splitIdx >= 0 ? qual.slice(0, splitIdx) : qual;
    const candidate = `${filePrefix}::${className}`;
    return classIds.has(candidate) ? candidate : null;
  };

  const instantiatedClasses = new Set<string>();
  for (const edge of map.call_graph ?? []) {
    const callerSym = stripControlChars(edge.caller_symbol_id).trim();
    const calleeSym = stripControlChars(edge.callee_symbol_id).trim();
    const callerFile =
      stripControlChars(edge.src_path ?? "") ||
      (callerSym.includes("::") ? callerSym.slice(0, callerSym.indexOf("::")) : "");
    const scope = callerFile ? getScopeForPath(callerFile) : "non_runtime";
    if (scope !== "runtime_server" && scope !== "runtime_client") continue;

    const calleeOwner = getOwningClassId(calleeSym);
    if (!calleeOwner) continue;
    const callerOwner = getOwningClassId(callerSym);
    if (callerOwner === calleeOwner) continue;
    instantiatedClasses.add(calleeOwner);
  }

  const accessClientsByPgTable = new Map<string, Set<string>>();
  const recordPgClient = (tableName: string, clientRole: string): void => {
    const cleanTable = stripControlChars(tableName).trim();
    if (!cleanTable) return;
    let set = accessClientsByPgTable.get(cleanTable);
    if (!set) {
      set = new Set<string>();
      accessClientsByPgTable.set(cleanTable, set);
    }
    set.add(clientRole);
  };

  for (const op of map.direct_db_operations ?? []) {
    const ormLower = stripControlChars(op.orm).toLowerCase();
    const rawTarget = stripControlChars(op.target).trim();
    if (ormLower === "sqlite" || rawTarget === "sqlite:dynamic") continue;
    const scope = getScopeForPath(op.file_path);
    if (scope !== "runtime_server" && scope !== "runtime_client") continue;

    const owningClass = getOwningClassId(op.symbol_id);
    if (owningClass !== null && !instantiatedClasses.has(owningClass)) {
      // Un-instantiated class access sites are excluded from live runtime role aggregation
      continue;
    }

    const targetTable = rawTarget.startsWith("supabase:")
      ? rawTarget.slice("supabase:".length)
      : rawTarget.startsWith("supabase_rpc:")
        ? ""
        : rawTarget;
    if (!targetTable) continue;
    const role = op.client_role ? stripControlChars(op.client_role).trim() || "unknown" : "unknown";
    recordPgClient(targetTable, role);
  }

  for (const ep of map.entry_points) {
    const epScope = getScopeForPath(ep.file_path);
    if (epScope !== "runtime_server" && epScope !== "runtime_client") continue;
    for (const det of [...(ep.db_read_details ?? []), ...(ep.db_write_details ?? [])]) {
      const rawTarget = stripControlChars(det.target).trim();
      if (!rawTarget || rawTarget === "sqlite:dynamic" || rawTarget.startsWith("supabase_rpc:")) {
        continue;
      }
      if (!rawTarget.startsWith("supabase:") && !det.client_role) continue;
      const targetTable = rawTarget.startsWith("supabase:")
        ? rawTarget.slice("supabase:".length)
        : rawTarget;
      const role = det.client_role ? stripControlChars(det.client_role).trim() || "unknown" : "unknown";
      recordPgClient(targetTable, role);
    }
  }

  return tables.map((t) => {
    if (t.dialect !== "postgres") {
      return { dialect: t.dialect, name: t.name };
    }
    const enabled = Boolean(t.rls_enabled);
    const policy_count = policyCountByTable.get(t.name) ?? 0;
    const access_clients = sortUniqueStrings([
      ...(accessClientsByPgTable.get(t.name) ?? []),
    ]);

    let pattern: TableRlsPattern;
    if (policy_count > 0) {
      pattern = "policies";
    } else if (!enabled) {
      pattern = "disabled";
    } else if (!supabaseRoleSep) {
      pattern = "enabled_no_policies";
    } else if (access_clients.every((c) => c === "service_role")) {
      pattern = "deny_all_service_role_only";
    } else {
      pattern = "enabled_no_policies_unverified";
    }

    return {
      dialect: t.dialect,
      name: t.name,
      rls: {
        enabled,
        policy_count,
        pattern,
        access_clients,
      },
    };
  });
}

  const overriddenRouteIds = new Set<string>(
    routeAuthClassifications
      .filter((r) => r.class_source === "override")
      .map((r) => r.route_id),
  );
  const blindSpots = collectEngine1BlindSpotWarningsAndSummary(
    map,
    getScopeForPath,
    overriddenRouteIds,
  );
  const tableMetadata = buildTableMetadata(map, tables, getScopeForPath);

  return {
    file_scopes: fileScopes,
    runtime_server_files: sortStrings(runtimeServerFiles),
    runtime_client_files: sortStrings(runtimeClientFiles),
    infra_config_files: sortStrings(infraConfigFiles),
    non_runtime_files: sortStrings(nonRuntimeFiles),
    route_auth_classifications: routeAuthClassifications,
    active_categories: activeCategories,
    excluded_categories: excludedCategories,
    unmapped_surface_warnings: blindSpots.warnings,
    non_runtime_summary: blindSpots.non_runtime_summary,
    runtime_env_vars: runtimeEnvVars,
    non_runtime_env_vars: nonRuntimeEnvVars,
    tables,
    table_metadata: tableMetadata,
  };
}
