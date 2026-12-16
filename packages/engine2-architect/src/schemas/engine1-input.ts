import fs from "node:fs";
import { z } from "zod";
import { computeSourceStructuralHash } from "../utils/hash.js";

export const MAX_STRUCTURAL_MAP_BYTES = 50 * 1024 * 1024; // 50 MB

export type Engine1InputErrorCode =
  | "FILE_NOT_FOUND"
  | "FILE_UNREADABLE"
  | "FILE_TOO_LARGE"
  | "MALFORMED_JSON"
  | "INCOMPATIBLE_SCHEMA"
  | "MISSING_REQUIRED_FIELDS";

export class Engine1InputError extends Error {
  public readonly code: Engine1InputErrorCode;

  constructor(code: Engine1InputErrorCode, message: string) {
    // Guarantee single-line structured error messages (no embedded newlines)
    super(message.replace(/[\r\n]+/g, " ").trim());
    this.name = "Engine1InputError";
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export const KNOWN_ECOSYSTEMS = [
  "npm",
  "pypi",
  "go",
  "maven",
  "gradle",
  "composer",
  "bundler",
  "nuget",
  "cargo",
  "unknown",
] as const;

export type Engine1Ecosystem = (typeof KNOWN_ECOSYSTEMS)[number];

/**
 * Forward-compatible ecosystem pipe: requires key to be present as a string
 * (so missing `ecosystem` fails validation with "re-run Engine 1"), while
 * unknown future 1.x ecosystem string values map safely to `"unknown"`.
 */
export const Engine1EcosystemSchema = z
  .string()
  .pipe(z.enum(KNOWN_ECOSYSTEMS).catch("unknown"));

export const KNOWN_FRAMEWORKS = [
  "nextjs",
  "vite_spa",
  "cra_spa",
  "angular_spa",
  "vue_spa",
  "svelte_spa",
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
  "unknown",
] as const;

export type Engine1Framework = (typeof KNOWN_FRAMEWORKS)[number];

/**
 * Forward-compatible framework pipe: requires key to be present as a string,
 * mapping any unknown future 1.x framework value safely to `"unknown"`.
 */
export const Engine1FrameworkSchema = z
  .string()
  .pipe(z.enum(KNOWN_FRAMEWORKS).catch("unknown"));

export const Engine1PackageSchema = z.object({
  root_dir: z.string(),
  ecosystem: Engine1EcosystemSchema,
  framework: Engine1FrameworkSchema,
  is_test: z.boolean().optional(),
});

export const Engine1FileSchema = z.object({
  path: z.string(),
  size: z.number().optional(),
  content_hash: z.string().optional(),
  language: z.string().nullable().optional(),
  is_env_file: z.boolean().optional(),
  non_runtime: z.boolean().optional(),
  directives: z.array(z.string()),
  has_multipart: z.boolean().default(false),
  has_realtime: z.boolean().default(false),
});

export const Engine1LockfileDependencySchema = z.object({
  name: z.string(),
  version: z.string(),
  ecosystem: Engine1EcosystemSchema,
  is_direct: z.boolean(),
});

export const Engine1OsCommandCallSchema = z.object({
  api: z.string(),
  file: z.string(),
  line: z.number(),
  command: z.string().nullable().optional(),
  command_dynamic: z.boolean().default(false),
  command_snippet: z.string().optional(),
  args_dynamic: z.boolean().default(false),
  shell: z
    .union([z.boolean(), z.literal("conditional"), z.literal("unset")])
    .default("unset"),
  shell_expr: z.string().nullable().optional(),
  implicit_shell: z.boolean().default(false),
});

export const Engine1EntryPointSchema = z.object({
  route_id: z.string(),
  framework: z.string(),
  method: z.string(),
  path: z.string(),
  file_path: z.string(),
  handler_symbol_id: z.string().optional(),
  start_line: z.number().optional(),
  middlewares: z.array(z.string()).default([]),
  guards: z.array(z.string()).default([]),
  guard_status: z
    .enum(["resolved", "verified_none", "unresolved_dynamic"])
    .optional(),
  guard_unresolved_reason: z.string().optional(),
  guard_details: z
    .array(
      z.object({
        name: z.string(),
        guard_source: z.enum(["builtin", "config", "inferred"]).optional(),
        guard_kind: z
          .enum(["session", "api_key_bearer", "secret_bearer", "unknown"])
          .optional(),
      }),
    )
    .default([]),
  auth_sdk_calls: z
    .array(
      z.object({
        method: z.string(),
        receiver_origin: z.string().optional(),
        file: z.string().optional(),
        line: z.number().optional(),
        affects: z.array(z.string()).default([]),
      }),
    )
    .default([]),
  validators: z.array(z.string()).default([]),
  body_mode: z.string().default("none"),
  db_reads: z.array(z.string()).default([]),
  db_writes: z.array(z.string()).default([]),
  db_read_details: z
    .array(
      z.object({
        target: z.string(),
        kind: z.string().optional(),
        client_role: z.string().optional(),
      }),
    )
    .default([]),
  db_write_details: z
    .array(
      z.object({
        target: z.string(),
        kind: z.string().optional(),
        client_role: z.string().optional(),
      }),
    )
    .default([]),
  traced_symbols: z.array(z.string()).default([]),
  has_multipart: z.boolean().default(false),
  has_realtime: z.boolean().default(false),
  realtime: z
    .array(
      z.object({
        kind: z.string(),
        content_type: z.string().optional(),
        file: z.string().optional(),
        line: z.number().optional(),
      }),
    )
    .default([]),
  proxy_buffering_disabled: z.boolean().optional(),
  route_config: z
    .object({
      max_duration_s: z.number().optional(),
      runtime: z.string().optional(),
      dynamic: z.string().optional(),
    })
    .optional(),
  os_command_calls: z.array(Engine1OsCommandCallSchema).default([]),
});

export const Engine1SqlColumnSchema = z.object({
  name: z.string(),
  type: z.string().optional(),
  nullable: z.boolean().optional(),
  not_null: z.boolean().optional(),
  unique: z.boolean().optional(),
  primary_key: z.boolean().optional(),
  references: z.string().nullable().optional(),
  sensitive_hint: z.string().optional(),
});

export const Engine1SqlTableSchema = z.object({
  dialect: z.string().optional(),
  name: z.string(),
  schema: z.string().nullable().optional(),
  columns: z.array(Engine1SqlColumnSchema).default([]),
  rls_enabled: z.boolean().default(false),
  rls_forced: z.boolean().default(false),
  source_kind: z.string().optional(),
  temporary: z.boolean().optional(),
  file_path: z.string().optional(),
});

export const Engine1SqlPolicySchema = z.object({
  name: z.string(),
  table: z.string(),
  schema: z.string().nullable().optional(),
  command: z.string().optional(),
  permissive: z.boolean().optional(),
  roles: z.array(z.string()).default([]),
  has_using: z.boolean().optional(),
  has_with_check: z.boolean().optional(),
  file_path: z.string().optional(),
});

export const Engine1PrismaModelSchema = z.object({
  name: z.string(),
  mapped_table: z.string().nullable().optional(),
  file_path: z.string().optional(),
  fields: z
    .array(
      z.object({
        name: z.string(),
        type: z.string().optional(),
      }),
    )
    .default([]),
});

export const Engine1ExternalSdkCallSchema = z.object({
  provider: z.string(),
  sdk_package: z.string(),
  call_expression: z.string(),
  file_path: z.string(),
  enclosing_symbol_id: z.string().nullable().optional(),
  start_line: z.number().optional(),
});

export const Engine1EnvVarSourceSchema = z.object({
  file_path: z.string(),
  kind: z.string(),
  start_line: z.number().optional(),
});

export const Engine1EnvVarSchema = z.object({
  name: z.string(),
  sources: z.array(Engine1EnvVarSourceSchema).default([]),
});

export const Engine1DynamicEnvLookupSchema = z.object({
  file_path: z.string(),
  expression: z.string(),
  enclosing_symbol_id: z.string().nullable().optional(),
  start_line: z.number().optional(),
  start_col: z.number().optional(),
});

export const Engine1OpaqueEdgeSchema = z.object({
  src_path: z.string(),
  kind: z.string(),
  specifier: z.string().nullable().optional(),
  raw_expression: z.string(),
  resolved_target: z.string().nullable().optional(),
  start_line: z.number().optional(),
  start_col: z.number().optional(),
});

export const Engine1UnresolvedImportSchema = z.object({
  src_path: z.string(),
  specifier: z.string(),
  reason: z.string().optional(),
});

export const Engine1SkippedFileSchema = z.object({
  path: z.string(),
  reason: z.string(),
});

export const Engine1NextMiddlewareSchema = z.object({
  kind: z.string(),
  file_path: z.string(),
  matchers: z.array(z.string()).default([]),
  exported_symbol_id: z.string().nullable().optional(),
});

/**
 * Grounded Engine 1 `1.x` (`1.1.0+`) `structural-map.json` schema.
 * Field names match Engine 1's actual `1.1.0` output 1-to-1:
 * - routes -> `entry_points[]`
 * - dynamic env lookups -> `env_vars_dynamic[]`
 * - opaque dynamic edges -> `opaque_edges[]`
 * - outbound HTTP/SDK calls -> `external_sdk_calls[]`
 * - RLS policies -> `sql_policies[]` (+ `sql_tables[].rls_enabled`)
 * - multipart/realtime signals -> `files[].has_multipart/has_realtime`, `entry_points[].has_multipart/has_realtime/body_mode`
 */
export const Engine1StructuralMapSchema = z.object({
  schema_version: z.string().regex(/^1\.\d+\.\d+$/, {
    message: "Unsupported Engine 1 schema_version (expected 1.x.x); re-run Engine 1",
  }),
  structural_hash: z.string().optional(),
  resolver_config_hash: z.string().optional(),
  packages: z.array(Engine1PackageSchema),
  files: z.array(Engine1FileSchema),
  skipped_files: z.array(Engine1SkippedFileSchema).default([]),
  file_edges: z
    .array(z.object({ src_path: z.string(), dst_path: z.string() }))
    .default([]),
  unresolved_imports: z.array(Engine1UnresolvedImportSchema).default([]),
  opaque_edges: z.array(Engine1OpaqueEdgeSchema).default([]),
  entry_points: z.array(Engine1EntryPointSchema).default([]),
  next_middlewares: z.array(Engine1NextMiddlewareSchema).default([]),
  symbols: z
    .array(
      z.object({
        symbol_id: z.string(),
        kind: z.string(),
        file_path: z.string().optional(),
      }),
    )
    .default([]),
  call_graph: z
    .array(
      z.object({
        caller_symbol_id: z.string(),
        callee_symbol_id: z.string(),
        src_path: z.string().optional(),
        dst_path: z.string().optional(),
        resolution: z.enum(["exact", "over_approx"]).optional(),
        confidence: z.enum(["resolved", "heuristic", "ambiguous"]).optional(),
      }),
    )
    .default([]),
  ambiguous_dispatches_skipped: z
    .array(
      z.object({
        caller_symbol_id: z.string(),
        src_path: z.string(),
        call_expression: z.string(),
        start_line: z.number().optional(),
        candidate_count: z.number(),
      }),
    )
    .default([]),
  direct_db_operations: z
    .array(
      z.object({
        symbol_id: z.string(),
        file_path: z.string(),
        orm: z.string(),
        operation: z.string(),
        target: z.string(),
        start_line: z.number().optional(),
        kind: z.string().optional(),
        client_role: z.string().optional(),
      }),
    )
    .default([]),
  prisma_models: z.array(Engine1PrismaModelSchema).default([]),
  sql_tables: z.array(Engine1SqlTableSchema).default([]),
  sql_policies: z.array(Engine1SqlPolicySchema).default([]),
  external_sdk_calls: z.array(Engine1ExternalSdkCallSchema).default([]),
  os_command_calls: z.array(Engine1OsCommandCallSchema).default([]),
  env_vars: z.array(Engine1EnvVarSchema).default([]),
  env_vars_dynamic: z.array(Engine1DynamicEnvLookupSchema).default([]),
  config_loaders: z
    .array(
      z.object({
        loader: z.string(),
        ecosystem: z.string(),
        file_path: z.string(),
        start_line: z.number().int().positive(),
        detection_source: z.enum(["dependency", "code_pattern"]),
        binding_target: z.string().optional(),
      }),
    )
    .optional(),
  lockfile_dependencies: z.array(Engine1LockfileDependencySchema),
});

export type Engine1StructuralMap = z.infer<typeof Engine1StructuralMapSchema>;

export interface LoadedEngine1Map {
  map: Engine1StructuralMap;
  sourceStructuralHash: string;
}

export function isLegacyEngine1SchemaVersion(schemaVersion: string): boolean {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(schemaVersion);
  if (!m) return false;
  const major = Number.parseInt(m[1]!, 10);
  const minor = Number.parseInt(m[2]!, 10);
  return major === 1 && minor < 2;
}

export function getEngine1CompatibilityWarnings(schemaVersion: string): string[] {
  if (!isLegacyEngine1SchemaVersion(schemaVersion)) {
    return [];
  }
  return [
    `Input Engine 1 structural-map schema_version ${schemaVersion} is older than 1.2.0; running in degraded compatibility mode without Engine 1 1.2.0 additive metadata (non_runtime flags, SQL dialect/columns, guard_details, direct_db_operations, os_command_calls, realtime, auth_sdk_calls).`,
  ];
}

const REQUIRED_UPGRADE_KEYS = new Set([
  "directives",
  "packages",
  "is_direct",
  "ecosystem",
  "lockfile_dependencies",
]);

function formatZodFailure(err: z.ZodError): Engine1InputError {
  const first = err.issues[0];
  const pathStr = first ? first.path.join(".") : "root";
  const involvesSchemaVersion = first?.path[0] === "schema_version";
  const involvesRequiredField = err.issues.some((issue) =>
    issue.path.some((seg) => REQUIRED_UPGRADE_KEYS.has(String(seg))),
  );

  if (involvesSchemaVersion) {
    return new Engine1InputError(
      "INCOMPATIBLE_SCHEMA",
      `Incompatible Engine 1 schema_version at "${pathStr}": ${first?.message ?? "invalid version"}`,
    );
  }
  if (involvesRequiredField) {
    return new Engine1InputError(
      "MISSING_REQUIRED_FIELDS",
      `Engine 1 structural-map.json is missing required v1.1.0 field "${pathStr}" (${first?.message ?? "invalid"}); please re-run Engine 1 (v3.1+, schema 1.1.0).`,
    );
  }
  return new Engine1InputError(
    "INCOMPATIBLE_SCHEMA",
    `Invalid Engine 1 structural-map.json at "${pathStr}": ${first?.message ?? "validation failed"}; please re-run Engine 1.`,
  );
}

/**
 * Parses and validates raw JSON text of Engine 1's `structural-map.json`.
 * Computes `source_structural_hash` on the raw `JSON.parse()` object BEFORE
 * Zod strips any unknown keys.
 */
export function parseEngine1StructuralMap(rawJsonText: string): LoadedEngine1Map {
  let rawParsed: unknown;
  try {
    rawParsed = JSON.parse(rawJsonText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Engine1InputError(
      "MALFORMED_JSON",
      `Malformed JSON in structural-map.json: ${msg}`,
    );
  }

  if (!rawParsed || typeof rawParsed !== "object" || Array.isArray(rawParsed)) {
    throw new Engine1InputError(
      "INCOMPATIBLE_SCHEMA",
      `Expected JSON object at root of structural-map.json; please re-run Engine 1.`,
    );
  }

  // Compute source_structural_hash BEFORE Zod strips unknown keys
  const sourceStructuralHash = computeSourceStructuralHash(rawParsed);

  const parsed = Engine1StructuralMapSchema.safeParse(rawParsed);
  if (!parsed.success) {
    throw formatZodFailure(parsed.error);
  }

  return {
    map: parsed.data,
    sourceStructuralHash,
  };
}

/**
 * Reads and validates Engine 1's `structural-map.json` from disk with an explicit
 * 50 MB size check BEFORE `JSON.parse`.
 */
export function loadEngine1StructuralMap(
  filePath: string,
  maxBytes: number = MAX_STRUCTURAL_MAP_BYTES,
): LoadedEngine1Map {
  let st: fs.Stats;
  try {
    st = fs.statSync(filePath);
  } catch (err) {
    const code =
      err && typeof err === "object" && "code" in err
        ? String((err as { code?: unknown }).code)
        : "";
    if (code === "ENOENT") {
      throw new Engine1InputError(
        "FILE_NOT_FOUND",
        `structural-map.json not found at ${filePath}; please re-run Engine 1.`,
      );
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new Engine1InputError(
      "FILE_UNREADABLE",
      `Unable to stat structural-map.json at ${filePath}: ${msg}`,
    );
  }

  if (!st.isFile()) {
    throw new Engine1InputError(
      "FILE_UNREADABLE",
      `structural-map.json path is not a regular file: ${filePath}`,
    );
  }

  if (st.size > maxBytes) {
    throw new Engine1InputError(
      "FILE_TOO_LARGE",
      `structural-map.json exceeds maximum allowed size of ${maxBytes} bytes (actual: ${st.size} bytes)`,
    );
  }

  let rawText: string;
  try {
    rawText = fs.readFileSync(filePath, "utf8");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Engine1InputError(
      "FILE_UNREADABLE",
      `Unable to read structural-map.json at ${filePath}: ${msg}`,
    );
  }

  return parseEngine1StructuralMap(rawText);
}
