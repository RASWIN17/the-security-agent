import fs from "node:fs";
import path from "node:path";
import type {
  FileEdgeRow,
  ImportAliasRow,
  UnresolvedImportRow,
} from "./cache.js";
import type { Engine1Config, ExcludedEntry, MapWarning } from "./config.js";
import {
  extractDataAccessAndSchemas,
  type AuthSdkCall,
  type DbDynamicRecord,
  type DirectDbOperation,
  type ExternalSdkCall,
  type PrismaModel,
  type RouteDbAccessDetail,
  type RouteRpcCall,
  type SchemaDdlRecord,
  type SqlPolicy,
  type SqlTable,
} from "./extractors/data.js";
import {
  extractEnvAndConfigs,
  extractJsTsEnvLookupsFromRoot,
  type DockerComposeService,
  type DockerfileConfig,
  type DynamicEnvLookup,
  type EnvVarRecord,
  type EnvVarSource,
  type GithubWorkflowConfig,
  type K8sManifestConfig,
  type LockfileDependency,
} from "./extractors/env-and-configs.js";
import {
  extractJsBodyReadData,
  resolveHandlerBodyModes,
  type FunctionBodyReadSummary,
} from "./extractors/body-mode.js";
import {
  extractJsGuardInferenceData,
  inferGuardsForHandler,
  mergeRouteGuardDetails,
  type HandlerGuardGateCandidate,
  type SymbolGuardFacts,
} from "./extractors/guard-inference.js";
import {
  extractJsOsCommandCalls,
  resolveOsCommandModules,
  sortOsCommandCalls,
  type OsCommandCall,
} from "./extractors/os-commands.js";
import {
  extractJsRealtimeAndRouteConfig,
  sortRealtimeSignals,
  type RouteConfigRecord,
  type RouteRealtimeSignal,
} from "./extractors/realtime.js";
import {
  doesNextMiddlewareCoverRoute,
  extractRoutesAndGuards,
  type NextMiddlewareRecord,
  type RouteEntryPoint,
  type RouteGuardStatus,
  type UnresolvedGuardReason,
} from "./extractors/routes.js";
import type { ExtractedSymbol } from "./extractors/symbols.js";
import {
  extractConfigLoaders,
  extractConfigLoadersFromAst,
  type ConfigLoaderRecord,
} from "./extractors/config-loaders.js";
import { createWorkspaceJail, type WorkspaceJail } from "./jail.js";
import type {
  AdapterWorkspaceFile,
  DirectiveKind,
  Engine2DependencyRecord,
  ExtractedNamespaceDecl,
  ExtractedTypeRelation,
  ExtractedValueAlias,
  PackageRecord,
  RepoFileInput,
  SymbolAuthFact,
} from "./languages/adapter.js";
import {
  getAdapterForLanguage,
  getRegisteredAdapters,
} from "./languages/registry.js";
import {
  createCodeParser,
  detectLanguage,
  type CodeParser,
  type SupportedLanguage,
} from "./parser.js";
import {
  buildWorkspaceGraph,
  type CallEdge,
  type OpaqueEdge,
  type WorkspaceGraph,
} from "./resolver.js";
import {
  WorkspaceSymbolIndex,
  type AmbiguousDispatchSkip,
  type SymbolFileContribution,
} from "./symbols/workspace-symbol-index.js";
import {
  hashContent,
  normalizeLF,
  sortUtf8,
  stableStringify,
  utf8Compare,
} from "./utils/determinism.js";
import type { SkippedFile } from "./walker.js";

export const STRUCTURAL_MAP_SCHEMA_VERSION = "1.4.0" as const;

export const FORBIDDEN_PROSE_REGEX =
  /\b(should|insecure|recommended|missing|fix|vulnerable)\b/i;

export class ProseLintError extends Error {
  public readonly code = "PROSE_LINT_ERROR" as const;
  public readonly matches: string[];

  constructor(matches: string[]) {
    super(
      `Advisory language detected in generated report prose: ${matches.join(", ")}`,
    );
    this.name = "ProseLintError";
    this.matches = matches;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface StructuralMapFileRecord {
  path: string;
  size: number;
  content_hash: string;
  language: SupportedLanguage | null;
  is_env_file: boolean;
  directives: DirectiveKind[];
  has_multipart: boolean;
  has_realtime: boolean;
  non_runtime?: boolean;
}

export interface StructuralMapSymbolRecord
  extends Omit<ExtractedSymbol, "skeleton"> {
  file_path: string;
}

export interface StructuralMapEntryPoint extends RouteEntryPoint {
  db_reads: string[];
  db_writes: string[];
  db_rpc?: RouteRpcCall[];
  db_read_details?: RouteDbAccessDetail[];
  db_write_details?: RouteDbAccessDetail[];
  db_ddl?: SchemaDdlRecord[];
  db_dynamic?: DbDynamicRecord[];
  traced_symbols: string[];
  has_multipart: boolean;
  has_realtime: boolean;
  realtime?: RouteRealtimeSignal[];
  proxy_buffering_disabled?: boolean;
  route_config?: RouteConfigRecord;
  os_command_calls?: OsCommandCall[];
  auth_sdk_calls: AuthSdkCall[];
}

export interface StructuralMapBody {
  schema_version: typeof STRUCTURAL_MAP_SCHEMA_VERSION;
  resolver_config_hash: string;
  packages: PackageRecord[];
  files: StructuralMapFileRecord[];
  skipped_files: SkippedFile[];
  excluded?: ExcludedEntry[];
  warnings?: MapWarning[];
  symbols: StructuralMapSymbolRecord[];
  file_edges: FileEdgeRow[];
  unresolved_imports: UnresolvedImportRow[];
  import_aliases: ImportAliasRow[];
  opaque_edges: OpaqueEdge[];
  call_graph: CallEdge[];
  ambiguous_dispatches_skipped?: AmbiguousDispatchSkip[];
  entry_points: StructuralMapEntryPoint[];
  next_middlewares: NextMiddlewareRecord[];
  direct_db_operations: DirectDbOperation[];
  schema_ddl?: SchemaDdlRecord[];
  db_dynamic?: DbDynamicRecord[];
  prisma_models: PrismaModel[];
  sql_tables: SqlTable[];
  sql_policies: SqlPolicy[];
  external_sdk_calls: ExternalSdkCall[];
  os_command_calls?: OsCommandCall[];
  env_vars: EnvVarRecord[];
  env_vars_dynamic: DynamicEnvLookup[];
  config_loaders?: ConfigLoaderRecord[];
  docker_compose_services: DockerComposeService[];
  github_workflows: GithubWorkflowConfig[];
  k8s_manifests: K8sManifestConfig[];
  dockerfiles: DockerfileConfig[];
  dependencies: LockfileDependency[];
  lockfile_dependencies: Engine2DependencyRecord[];
}

export interface StructuralMap extends StructuralMapBody {
  structural_hash: string;
}

export interface CompileCodebaseOptions {
  codeParser?: CodeParser;
  engineFingerprint?: string;
  queriesDir?: string;
  writeOutputs?: boolean;
  config?: Engine1Config;
}

export interface CompileCodebaseResult {
  map: StructuralMap;
  mapJson: string;
  reportMarkdown: string;
  mapPath: string | null;
  reportPath: string | null;
  graph: WorkspaceGraph;
}

/**
 * Strips Markdown fenced code blocks (``` or ~~~) and inline backtick code spans
 * so prose linting evaluates strictly natural-language report prose.
 */
export function stripMarkdownCode(markdown: string): string {
  const normalized = normalizeLF(markdown);
  const lines = normalized.split("\n");
  const proseLines: string[] = [];

  let fenceChar: "`" | "~" | null = null;
  let fenceLen = 0;

  for (const line of lines) {
    const trimmed = line.trimStart();
    if (fenceChar === null) {
      const openMatch = /^(`{3,}|~{3,})/.exec(trimmed);
      if (openMatch && openMatch[1]) {
        fenceChar = openMatch[1][0] as "`" | "~";
        fenceLen = openMatch[1].length;
        proseLines.push("");
        continue;
      }
      proseLines.push(stripInlineBackticks(line));
    } else {
      const closeRegex = new RegExp(`^${fenceChar}{${fenceLen},}\\s*$`);
      if (closeRegex.test(trimmed)) {
        fenceChar = null;
        fenceLen = 0;
      }
      proseLines.push("");
    }
  }

  return proseLines.join("\n");
}

function stripInlineBackticks(line: string): string {
  let out = "";
  let i = 0;
  const n = line.length;

  while (i < n) {
    if (line[i] === "`") {
      let tickCount = 0;
      while (i + tickCount < n && line[i + tickCount] === "`") {
        tickCount++;
      }
      const closeMarker = "`".repeat(tickCount);
      const searchStart = i + tickCount;
      let closeIdx = line.indexOf(closeMarker, searchStart);
      while (closeIdx !== -1) {
        const beforeOk = closeIdx === 0 || line[closeIdx - 1] !== "`";
        const afterOk =
          closeIdx + tickCount >= n || line[closeIdx + tickCount] !== "`";
        if (beforeOk && afterOk) {
          break;
        }
        closeIdx = line.indexOf(closeMarker, closeIdx + 1);
      }

      if (closeIdx !== -1) {
        out += " ";
        i = closeIdx + tickCount;
        continue;
      }
      out += closeMarker;
      i += tickCount;
      continue;
    }

    out += line[i]!;
    i++;
  }

  return out;
}

/**
 * Enforces Invariant #1 (Zero Suggestions):
 * Strips fenced code blocks and inline backticks, then asserts that
 * `/\b(should|insecure|recommended|missing|fix|vulnerable)\b/i` does NOT match.
 */
export function lintReportProse(md: string): void {
  const prose = stripMarkdownCode(md);
  const globalRegex = new RegExp(FORBIDDEN_PROSE_REGEX.source, "gi");
  const matches: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = globalRegex.exec(prose)) !== null) {
    matches.push(match[0]);
  }
  if (matches.length > 0) {
    throw new ProseLintError(matches);
  }
}

/**
 * Atomically writes `content` to `relTargetPath` via `*.tmp` + `fs.renameSync`,
 * validating parent directory, tmp file, and final target through `assertSafeWritePath`.
 */
export function writeAtomicSafe(
  jail: WorkspaceJail,
  relTargetPath: string,
  content: string,
): string {
  const relDir = path.posix.dirname(relTargetPath);
  const tmpRelPath = `${relTargetPath}.tmp`;

  const absDir =
    relDir && relDir !== "." ? jail.assertSafeWritePath(relDir) : jail.rootReal;
  jail.assertSafeWritePath(tmpRelPath);
  jail.assertSafeWritePath(relTargetPath);

  fs.mkdirSync(absDir, { recursive: true });

  const safeTmpAbs = jail.assertSafeWritePath(tmpRelPath);
  const safeFinalAbs = jail.assertSafeWritePath(relTargetPath);

  fs.writeFileSync(safeTmpAbs, content, "utf8");
  fs.renameSync(safeTmpAbs, safeFinalAbs);

  return safeFinalAbs;
}

function inlineCode(value: string): string {
  const sanitized = value.replace(/\r?\n/g, " ");
  if (!sanitized.includes("`")) {
    return `\`${sanitized}\``;
  }
  return `\`\` ${sanitized} \`\``;
}

function escapeCell(value: string): string {
  return value.replace(/\|/g, "\\|");
}

function formatCodeList(items: readonly string[]): string {
  if (items.length === 0) return "none";
  return items.map((item) => escapeCell(inlineCode(item))).join(", ");
}

/**
 * Renders `.secplan/codebase-report.md` using strictly factual, observable data.
 * Every identifier and path is wrapped in inline backticks, and the rendered
 * document is validated with `lintReportProse`.
 */
export function renderCodebaseReport(map: StructuralMap): string {
  const lines: string[] = [];

  lines.push("# Codebase Structural Map Report");
  lines.push("");
  lines.push("## Overview");
  lines.push("");
  lines.push(`- Schema Version: ${inlineCode(map.schema_version)}`);
  lines.push(`- Structural Hash: ${inlineCode(map.structural_hash)}`);
  lines.push(`- Resolver Config Hash: ${inlineCode(map.resolver_config_hash)}`);
  lines.push(`- Packages Detected: ${map.packages.length}`);
  lines.push(`- Files Indexed: ${map.files.length}`);
  lines.push(`- Symbols Extracted: ${map.symbols.length}`);
  lines.push(`- File Edges: ${map.file_edges.length}`);
  lines.push(`- Call Graph Edges: ${map.call_graph.length}`);
  lines.push(`- Entry Points: ${map.entry_points.length}`);
  lines.push(`- Next.js Proxy/Middleware Files: ${map.next_middlewares.length}`);
  lines.push(`- Prisma Models: ${map.prisma_models.length}`);
  lines.push(`- SQL Tables: ${map.sql_tables.length}`);
  lines.push(`- SQL Policies: ${map.sql_policies.length}`);
  lines.push(`- External SDK Calls: ${map.external_sdk_calls.length}`);
  lines.push(`- Environment Variable Keys: ${map.env_vars.length}`);
  lines.push(`- Dynamic Environment Lookups: ${map.env_vars_dynamic.length}`);
  lines.push(`- Config Loaders: ${map.config_loaders?.length ?? 0}`);
  lines.push(`- Skipped Files: ${map.skipped_files.length}`);
  lines.push(`- Excluded Entries: ${map.excluded?.length ?? 0}`);
  lines.push(`- Opaque Dynamic Edges: ${map.opaque_edges.length}`);
  lines.push(`- Unresolved Imports: ${map.unresolved_imports.length}`);
  lines.push(`- Lockfile Dependencies: ${map.lockfile_dependencies.length}`);
  lines.push("");

  // Packages
  if (map.packages.length > 0) {
    lines.push("## Packages");
    lines.push("");
    lines.push("| Root Directory | Ecosystem | Framework |");
    lines.push("| --- | --- | --- |");
    for (const pkg of map.packages) {
      lines.push(
        `| ${escapeCell(inlineCode(pkg.root_dir))} | ${inlineCode(pkg.ecosystem)} | ${inlineCode(pkg.framework)} |`,
      );
    }
    lines.push("");
  }

  // Entry Points
  lines.push("## Entry Points");
  lines.push("");
  if (map.entry_points.length === 0) {
    lines.push("No HTTP routes or server actions observed.");
  } else {
    lines.push(
      "| Route ID | Framework | Guard Status | Body Mode | Middlewares | Guards | Validators | DB Reads | DB Writes |",
    );
    lines.push("| --- | --- | --- | --- | --- | --- | --- | --- | --- |");
    for (const ep of map.entry_points) {
      const gStatus = ep.guard_status
        ? ep.guard_unresolved_reason
          ? `${inlineCode(ep.guard_status)} (${inlineCode(ep.guard_unresolved_reason)})`
          : inlineCode(ep.guard_status)
        : "none";
      lines.push(
        `| ${escapeCell(inlineCode(ep.route_id))} | ${inlineCode(ep.framework)} | ${gStatus} | ${inlineCode(ep.body_mode)} | ${formatCodeList(ep.middlewares)} | ${formatCodeList(ep.guards)} | ${formatCodeList(ep.validators)} | ${formatCodeList(ep.db_reads)} | ${formatCodeList(ep.db_writes)} |`,
      );
    }
  }
  lines.push("");

  // Next.js Proxy & Middleware
  if (map.next_middlewares.length > 0) {
    lines.push("## Next.js Proxy and Middleware");
    lines.push("");
    lines.push("| Kind | File | Matchers | Exported Symbol |");
    lines.push("| --- | --- | --- | --- |");
    for (const mw of map.next_middlewares) {
      lines.push(
        `| ${inlineCode(mw.kind)} | ${escapeCell(inlineCode(mw.file_path))} | ${formatCodeList(mw.matchers)} | ${mw.exported_symbol_id ? escapeCell(inlineCode(mw.exported_symbol_id)) : "none"} |`,
      );
    }
    lines.push("");
  }

  // Database Schemas & RLS
  lines.push("## Database Schemas and Row Level Security");
  lines.push("");
  if (map.prisma_models.length > 0) {
    lines.push("### Prisma Models");
    lines.push("");
    lines.push("| Model | Mapped Table | Fields | File |");
    lines.push("| --- | --- | --- | --- |");
    for (const m of map.prisma_models) {
      const fieldNames = m.fields.map((f) => `${f.name}:${f.type}`);
      lines.push(
        `| ${inlineCode(m.name)} | ${m.mapped_table ? inlineCode(m.mapped_table) : "none"} | ${formatCodeList(fieldNames)} | ${escapeCell(inlineCode(m.file_path))} |`,
      );
    }
    lines.push("");
  }

  if (map.sql_tables.length > 0) {
    lines.push("### SQL Tables");
    lines.push("");
    lines.push("| Table | Schema | RLS Enabled | RLS Forced | Columns | File |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const t of map.sql_tables) {
      const cols = t.columns.map((c) => `${c.name}:${c.type}`);
      lines.push(
        `| ${inlineCode(t.name)} | ${t.schema ? inlineCode(t.schema) : "default"} | ${t.rls_enabled} | ${t.rls_forced} | ${formatCodeList(cols)} | ${escapeCell(inlineCode(t.file_path))} |`,
      );
    }
    lines.push("");
  }

  if (map.sql_policies.length > 0) {
    lines.push("### SQL Policies");
    lines.push("");
    lines.push(
      "| Policy | Table | Command | Permissive | Roles | Using | With Check | File |",
    );
    lines.push("| --- | --- | --- | --- | --- | --- | --- | --- |");
    for (const p of map.sql_policies) {
      lines.push(
        `| ${inlineCode(p.name)} | ${inlineCode(p.table)} | ${inlineCode(p.command)} | ${p.permissive} | ${formatCodeList(p.roles)} | ${p.has_using} | ${p.has_with_check} | ${escapeCell(inlineCode(p.file_path))} |`,
      );
    }
    lines.push("");
  }

  if (
    map.prisma_models.length === 0 &&
    map.sql_tables.length === 0 &&
    map.sql_policies.length === 0
  ) {
    lines.push("No Prisma schemas or SQL DDL tables observed.");
    lines.push("");
  }

  // External SDK Calls
  lines.push("## External SDK Calls");
  lines.push("");
  if (map.external_sdk_calls.length === 0) {
    lines.push("No external SDK calls observed.");
  } else {
    lines.push("| Provider | Package | Call | File | Line |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const call of map.external_sdk_calls) {
      lines.push(
        `| ${inlineCode(call.provider)} | ${escapeCell(inlineCode(call.sdk_package))} | ${escapeCell(inlineCode(call.call_expression))} | ${escapeCell(inlineCode(call.file_path))} | ${call.start_line} |`,
      );
    }
  }
  lines.push("");

  // Environment Variables (Keys Only)
  lines.push("## Environment Variables (Keys Only)");
  lines.push("");
  if (map.env_vars.length === 0) {
    lines.push("No static environment variable keys observed.");
  } else {
    lines.push("| Key Name | Sources |");
    lines.push("| --- | --- |");
    for (const ev of map.env_vars) {
      const srcs = ev.sources.map((s) =>
        s.start_line !== undefined
          ? `${s.file_path}:${s.start_line} (${s.kind})`
          : `${s.file_path} (${s.kind})`,
      );
      lines.push(`| ${escapeCell(inlineCode(ev.name))} | ${formatCodeList(srcs)} |`);
    }
  }
  lines.push("");

  if (map.env_vars_dynamic.length > 0) {
    lines.push("### Dynamic Environment Lookups");
    lines.push("");
    lines.push("| File | Line | Expression | Enclosing Symbol |");
    lines.push("| --- | --- | --- | --- |");
    for (const d of map.env_vars_dynamic) {
      lines.push(
        `| ${escapeCell(inlineCode(d.file_path))} | ${d.start_line} | ${escapeCell(inlineCode(d.expression))} | ${d.enclosing_symbol_id ? escapeCell(inlineCode(d.enclosing_symbol_id)) : "none"} |`,
      );
    }
    lines.push("");
  }

  if (map.config_loaders && map.config_loaders.length > 0) {
    lines.push("### Config and Environment Loaders");
    lines.push("");
    lines.push("| Ecosystem | Loader | Detection Source | File | Line | Binding Target |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const cl of map.config_loaders) {
      lines.push(
        `| ${inlineCode(cl.ecosystem)} | ${escapeCell(inlineCode(cl.loader))} | ${inlineCode(cl.detection_source)} | ${escapeCell(inlineCode(cl.file_path))} | ${cl.start_line} | ${cl.binding_target ? escapeCell(inlineCode(cl.binding_target)) : "none"} |`,
      );
    }
    lines.push("");
  }

  // Infrastructure & Container Configuration
  if (
    map.dockerfiles.length > 0 ||
    map.docker_compose_services.length > 0 ||
    map.github_workflows.length > 0 ||
    map.k8s_manifests.length > 0
  ) {
    lines.push("## Infrastructure and Container Configuration");
    lines.push("");
    if (map.dockerfiles.length > 0) {
      lines.push("### Dockerfiles");
      lines.push("");
      for (const df of map.dockerfiles) {
        const stageList = df.stages.map((s) =>
          s.alias ? `${s.image} AS ${s.alias}` : s.image,
        );
        const userList = df.users.map((u) => u.user);
        lines.push(
          `- ${inlineCode(df.file_path)}: stages=${formatCodeList(stageList)}; users=${formatCodeList(userList)}; ports=${formatCodeList(df.exposed_ports)}`,
        );
      }
      lines.push("");
    }
    if (map.docker_compose_services.length > 0) {
      lines.push("### Docker Compose Services");
      lines.push("");
      for (const svc of map.docker_compose_services) {
        lines.push(
          `- ${inlineCode(svc.name)} (${inlineCode(svc.file_path)}): image=${svc.image ? inlineCode(svc.image) : "none"}; privileged=${svc.privileged}; user=${svc.user ? inlineCode(svc.user) : "none"}; ports=${formatCodeList(svc.ports)}`,
        );
      }
      lines.push("");
    }
    if (map.github_workflows.length > 0) {
      lines.push("### GitHub Workflows");
      lines.push("");
      for (const wf of map.github_workflows) {
        lines.push(
          `- ${inlineCode(wf.file_path)}: triggers=${formatCodeList(wf.triggers)}; jobs=${formatCodeList(wf.jobs.map((j) => j.id))}`,
        );
      }
      lines.push("");
    }
    if (map.k8s_manifests.length > 0) {
      lines.push("### Kubernetes Manifests");
      lines.push("");
      for (const k of map.k8s_manifests) {
        lines.push(
          `- ${inlineCode(k.kind)} ${inlineCode(k.name ?? "unnamed")} (${inlineCode(k.file_path)}): containers=${formatCodeList(k.containers.map((c) => c.name))}`,
        );
      }
      lines.push("");
    }
  }

  // Dependencies
  if (map.lockfile_dependencies.length > 0) {
    lines.push("## Lockfile Dependencies");
    lines.push("");
    lines.push("| Ecosystem | Package | Version | Direct |");
    lines.push("| --- | --- | --- | --- |");
    for (const dep of map.lockfile_dependencies) {
      lines.push(
        `| ${inlineCode(dep.ecosystem)} | ${escapeCell(inlineCode(dep.name))} | ${escapeCell(inlineCode(dep.version))} | ${dep.is_direct} |`,
      );
    }
    lines.push("");
  }

  // Blind Spots & Unresolved References
  lines.push("## Blind Spots and Unresolved References");
  lines.push("");
  if (map.skipped_files.length > 0) {
    lines.push("### Skipped Files");
    lines.push("");
    lines.push("| Path | Reason |");
    lines.push("| --- | --- |");
    for (const sf of map.skipped_files) {
      lines.push(
        `| ${escapeCell(inlineCode(sf.path))} | ${inlineCode(sf.reason)} |`,
      );
    }
    lines.push("");
  }
  if (map.opaque_edges.length > 0) {
    lines.push("### Opaque Dynamic Edges");
    lines.push("");
    lines.push("| Source | Line | Kind | Expression | Resolved Target |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const oe of map.opaque_edges) {
      lines.push(
        `| ${escapeCell(inlineCode(oe.src_path))} | ${oe.start_line} | ${inlineCode(oe.kind)} | ${escapeCell(inlineCode(oe.raw_expression))} | ${oe.resolved_target ? escapeCell(inlineCode(oe.resolved_target)) : "none"} |`,
      );
    }
    lines.push("");
  }
  if (map.unresolved_imports.length > 0) {
    lines.push("### Unresolved Imports");
    lines.push("");
    lines.push("| Source | Specifier | Reason |");
    lines.push("| --- | --- | --- |");
    for (const ui of map.unresolved_imports) {
      lines.push(
        `| ${escapeCell(inlineCode(ui.src_path))} | ${escapeCell(inlineCode(ui.specifier))} | ${ui.reason ? inlineCode(ui.reason) : "none"} |`,
      );
    }
    lines.push("");
  }
  if (map.ambiguous_dispatches_skipped && map.ambiguous_dispatches_skipped.length > 0) {
    lines.push("### Ambiguous Dispatches Skipped");
    lines.push("");
    lines.push("| Source | Line | Caller | Expression | Candidates |");
    lines.push("| --- | --- | --- | --- | --- |");
    for (const ad of map.ambiguous_dispatches_skipped) {
      lines.push(
        `| ${escapeCell(inlineCode(ad.src_path))} | ${ad.start_line} | ${escapeCell(inlineCode(ad.caller_symbol_id))} | ${escapeCell(inlineCode(ad.call_expression))} | ${ad.candidate_count} |`,
      );
    }
    lines.push("");
  }
  if (
    map.skipped_files.length === 0 &&
    map.opaque_edges.length === 0 &&
    map.unresolved_imports.length === 0 &&
    !(map.ambiguous_dispatches_skipped && map.ambiguous_dispatches_skipped.length > 0)
  ) {
    lines.push("No skipped files, opaque edges, or unresolved imports observed.");
    lines.push("");
  }

  const report = lines.join("\n");
  lintReportProse(report);
  return report;
}

/**
 * Runs the complete deterministic Engine 1 pipeline, compiles `.secplan/structural-map.json`
 * (`schema_version: "1.2.0"`) and `.secplan/codebase-report.md`, validates prose with
 * `lintReportProse`, and writes outputs atomically via `assertSafeWritePath`.
 */
export async function compileCodebaseMap(
  fixedRootOrJail: string | WorkspaceJail,
  options: CompileCodebaseOptions = {},
): Promise<CompileCodebaseResult> {
  const jail =
    typeof fixedRootOrJail === "string"
      ? createWorkspaceJail(fixedRootOrJail)
      : fixedRootOrJail;

  const ownsParser = !options.codeParser;
  const codeParser =
    options.codeParser ?? createCodeParser({ queriesDir: options.queriesDir });

  try {
    const graph = await buildWorkspaceGraph(jail, {
      codeParser,
      engineFingerprint: options.engineFingerprint,
      queriesDir: options.queriesDir,
      config: options.config,
    });

    const sourceTextCache = new Map<string, string>();
    const walkedEnvSet = new Set(
      graph.files.filter((f) => f.isEnvFile).map((f) => f.path),
    );
    const readSourceText = (relPath: string): string => {
      let cached = sourceTextCache.get(relPath);
      if (cached === undefined) {
        const safeAbs = jail.assertExistingInsideJail(relPath);
        cached = fs.readFileSync(safeAbs, "utf8");
        if (!walkedEnvSet.has(relPath)) {
          sourceTextCache.set(relPath, cached);
        }
      }
      return cached;
    };

    const routes = await extractRoutesAndGuards(graph, jail, codeParser, {
      config: options.config,
      readSource: readSourceText,
    });

    // Precompute route-reachable symbols/files from graph.call_graph for targeted guard-inference & body-mode extraction
    const preCallAdj = new Map<string, string[]>();
    for (const edge of graph.call_graph) {
      let list = preCallAdj.get(edge.caller_symbol_id);
      if (!list) {
        list = [];
        preCallAdj.set(edge.caller_symbol_id, list);
      }
      list.push(edge.callee_symbol_id);
    }
    const candidateHandlerIds = new Set<string>();
    const guardNeededSymbolIds = new Set<string>();
    const bodyModeNeededFiles = new Set<string>();
    const symFileById = new Map<string, string>();
    for (const pf of graph.parsed_files) {
      for (const s of pf.symbols) symFileById.set(s.symbol_id, pf.path);
    }
    for (const ep of routes.entry_points) {
      candidateHandlerIds.add(ep.handler_symbol_id);
      // Guard inference examines handler + up to 3 call hops (1 to guard + 2 inside guard)
      const gSeen = new Map<string, number>([[ep.handler_symbol_id, 0]]);
      const gQueue: Array<{ id: string; d: number }> = [
        { id: ep.handler_symbol_id, d: 0 },
      ];
      while (gQueue.length > 0) {
        const cur = gQueue.shift()!;
        guardNeededSymbolIds.add(cur.id);
        if (cur.d >= 3) continue;
        for (const nxt of preCallAdj.get(cur.id) ?? []) {
          if (!gSeen.has(nxt)) {
            gSeen.set(nxt, cur.d + 1);
            gQueue.push({ id: nxt, d: cur.d + 1 });
          }
        }
      }
      if (ep.framework === "nextjs_app") {
        bodyModeNeededFiles.add(ep.file_path);
        if (ep.reexport_of) bodyModeNeededFiles.add(ep.reexport_of.file);
        const bSeen = new Set<string>([ep.handler_symbol_id]);
        const bStack = [ep.handler_symbol_id];
        while (bStack.length > 0) {
          const cur = bStack.pop()!;
          const fPath = symFileById.get(cur);
          if (fPath) bodyModeNeededFiles.add(fPath);
          for (const nxt of preCallAdj.get(cur) ?? []) {
            if (!bSeen.has(nxt)) {
              bSeen.add(nxt);
              bStack.push(nxt);
            }
          }
        }
      }
    }

    // State populated directly during data.ts's shared JS/TS AST pass
    const fileMetaByPath = new Map<
      string,
      { directives: DirectiveKind[]; hasMultipart: boolean; hasRealtime: boolean }
    >();
    const parsedSymbolsByPath = new Map(
      graph.parsed_files.map((pf) => [pf.path, pf.symbols]),
    );
    const realtimeSignalsBySymbol = new Map<string, RouteRealtimeSignal[]>();
    const proxyBufferingDisabledSymbols = new Set<string>();
    const moduleRealtimeSignalsByFile = new Map<string, RouteRealtimeSignal[]>();
    const routeConfigByFile = new Map<string, RouteConfigRecord>();
    const allowedOsCommandModules = resolveOsCommandModules(options.config);
    const allOsCommandCalls: OsCommandCall[] = [];
    const osCommandCallsBySymbol = new Map<string, OsCommandCall[]>();
    const guardFactsBySymbol = new Map<string, SymbolGuardFacts>();
    const gateCandidatesByHandler = new Map<string, HandlerGuardGateCandidate[]>();
    const bodyReadSummariesBySymbol = new Map<string, FunctionBodyReadSummary>();
    const processedJsTsFiles = new Set<string>();
    const walkedNonRuntimeSet = new Set(
      graph.files.filter((f) => f.nonRuntime).map((f) => f.path),
    );
    const preExtractedCodeLoaders: ConfigLoaderRecord[] = [];
    const preEnvFilesProcessed = new Set<string>();
    const preEnvOccurrences: Array<{ name: string; source: EnvVarSource }> = [];
    const preEnvDynamicLookups: DynamicEnvLookup[] = [];

    const data = await extractDataAccessAndSchemas(
      graph,
      routes.entry_points,
      jail,
      codeParser,
      {
        config: options.config,
        readSource: readSourceText,
        onJsTsTree: (pf, tree, normSrc) => {
          processedJsTsFiles.add(pf.path);
          preEnvFilesProcessed.add(pf.path);
          extractJsTsEnvLookupsFromRoot(
            tree.rootNode,
            normSrc,
            pf,
            (keyName, src) => preEnvOccurrences.push({ name: keyName, source: src }),
            preEnvDynamicLookups,
          );
          if (!walkedNonRuntimeSet.has(pf.path)) {
            preExtractedCodeLoaders.push(
              ...extractConfigLoadersFromAst(tree, pf.path, pf.language),
            );
          }

          const rt = extractJsRealtimeAndRouteConfig(
            tree.rootNode,
            pf.path,
            pf.symbols,
          );
          for (const [symId, sigs] of rt.signalsBySymbol.entries()) {
            realtimeSignalsBySymbol.set(symId, sigs);
          }
          for (const symId of rt.proxyBufferingDisabledSymbols) {
            proxyBufferingDisabledSymbols.add(symId);
          }
          if (rt.moduleRuntimeSignals.length > 0) {
            moduleRealtimeSignalsByFile.set(pf.path, rt.moduleRuntimeSignals);
          }
          if (rt.routeConfig) {
            routeConfigByFile.set(pf.path, rt.routeConfig);
          }

          const osCmd = extractJsOsCommandCalls(
            tree.rootNode,
            pf.path,
            pf.symbols,
            allowedOsCommandModules,
          );
          if (osCmd.calls.length > 0) {
            allOsCommandCalls.push(...osCmd.calls);
            for (const [symId, list] of osCmd.callsBySymbol.entries()) {
              let existing = osCommandCallsBySymbol.get(symId);
              if (!existing) {
                existing = [];
                osCommandCallsBySymbol.set(symId, existing);
              }
              existing.push(...list);
            }
          }

          if (guardNeededSymbolIds.size > 0) {
            const gInf = extractJsGuardInferenceData(
              tree.rootNode,
              pf.path,
              pf.symbols,
              { candidateHandlerIds, neededSymbolIds: guardNeededSymbolIds },
            );
            for (const [symId, facts] of gInf.factsBySymbol.entries()) {
              guardFactsBySymbol.set(symId, facts);
            }
            for (const [hId, cands] of gInf.gateCandidatesByHandler.entries()) {
              gateCandidatesByHandler.set(hId, cands);
            }
          }

          if (bodyModeNeededFiles.has(pf.path)) {
            const bodyReads = extractJsBodyReadData(
              tree.rootNode,
              pf.path,
              pf.symbols,
            );
            for (const [symId, summary] of bodyReads.entries()) {
              bodyReadSummariesBySymbol.set(symId, summary);
            }
          }

          const jsAdapter = getAdapterForLanguage(pf.language);
          if (jsAdapter) {
            const adapterRes = jsAdapter.parseFile(tree, normSrc, pf.path, {
              language: pf.language,
              hasRealtimeOverride: rt.hasFileRealtime,
            });
            if (typeof (adapterRes as Promise<unknown>).then === "function") {
              throw new Error("JavaScript adapter parseFile unexpectedly returned a Promise");
            }
            const syncRes = adapterRes as Awaited<typeof adapterRes>;
            fileMetaByPath.set(pf.path, {
              directives: sortUtf8([...new Set(syncRes.directives)]) as DirectiveKind[],
              hasMultipart: syncRes.hasMultipart,
              hasRealtime: rt.hasFileRealtime,
            });
          } else {
            fileMetaByPath.set(pf.path, {
              directives: [],
              hasMultipart: false,
              hasRealtime: rt.hasFileRealtime,
            });
          }
        },
      },
    );
    const envAndConfigs = await extractEnvAndConfigs(graph, jail, codeParser, {
      readSource: readSourceText,
      preExtractedJsTsEnv: {
        filesProcessed: preEnvFilesProcessed,
        envOccurrences: preEnvOccurrences,
        dynamicLookups: preEnvDynamicLookups,
      },
    });

    // Prepare lazy content reader over walked non-env, non-skipParse files (never exposes .env values)
    const repoFiles: RepoFileInput[] = graph.files
      .filter((f) => !f.isEnvFile && !f.skipParse)
      .map((f) => ({
        path: f.path,
        absPath: f.absPath,
        readContent: () => readSourceText(f.path),
      }));

    // Collect packages[], lockfile_dependencies[], and warnings[] across all registered LanguageAdapters
    const packageMap = new Map<string, PackageRecord>();
    const depMap = new Map<string, Engine2DependencyRecord>();
    const rawWarnings: MapWarning[] = [...routes.warnings, ...data.warnings];
    const adapters = getRegisteredAdapters();

    for (const adapter of adapters) {
      const manifestRes = await adapter.parseManifests(repoFiles);
      if (manifestRes.warnings) {
        rawWarnings.push(...manifestRes.warnings);
      }
      for (const pkg of manifestRes.packages) {
        const key = `${pkg.root_dir}\0${pkg.ecosystem}`;
        const existing = packageMap.get(key);
        if (!existing || (existing.framework === "unknown" && pkg.framework !== "unknown")) {
          packageMap.set(key, {
            ...pkg,
            ...(existing?.is_test || pkg.is_test ? { is_test: true } : {}),
          });
        } else if (pkg.is_test && !existing.is_test) {
          packageMap.set(key, { ...existing, is_test: true });
        }
      }
      for (const dep of manifestRes.dependencies) {
        const key = `${dep.ecosystem}\0${dep.name}\0${dep.version}`;
        const existing = depMap.get(key);
        if (existing) {
          if (dep.is_direct) {
            existing.is_direct = true;
            delete existing.nested_under;
          } else if (!existing.is_direct && dep.nested_under && !existing.nested_under) {
            existing.nested_under = dep.nested_under;
          }
        } else {
          depMap.set(key, { ...dep });
        }
      }
    }

    // Per-file adapter pass for remaining non-JS/TS languages (JS/TS already processed in data.ts shared AST pass)
    const extraSymbolsById = new Map<string, StructuralMapSymbolRecord>();
    const authoritativeLanguages = new Set<SupportedLanguage>();
    const adapterEntryPoints: RouteEntryPoint[] = [];
    const adapterDirectDbOps: DirectDbOperation[] = [];
    const adapterSqlTables: SqlTable[] = [];
    const adapterSqlPolicies: SqlPolicy[] = [];
    const adapterSdkCalls: ExternalSdkCall[] = [];
    const adapterEnvVars: Array<{ name: string; source: EnvVarSource }> = [];
    const adapterDynamicEnvs: DynamicEnvLookup[] = [];
    const adapterExtraContributions: Array<{
      file_path: string;
      symbols: ExtractedSymbol[];
      imports: import("./extractors/symbols.js").ExtractedImport[];
      call_sites: import("./extractors/symbols.js").ExtractedCallSite[];
      type_relations?: ExtractedTypeRelation[];
      value_aliases?: ExtractedValueAlias[];
      namespace_decl?: ExtractedNamespaceDecl;
      symbol_auth_facts?: ReadonlyMap<string, SymbolAuthFact>;
    }> = [];

    // Group files per authoritative adapter that implements extractWorkspaceRoutes
    const workspaceFilesByAdapterId = new Map<
      string,
      Array<{ path: string; source: string; language: SupportedLanguage }>
    >();

    for (const f of graph.files) {
      if (f.isEnvFile || f.skipParse) continue;
      if (processedJsTsFiles.has(f.path)) continue;
      const lang = detectLanguage(f.path);
      if (!lang) continue;
      const adapter = getAdapterForLanguage(lang);
      if (!adapter) continue;

      const source = readSourceText(f.path);

      if (adapter.authoritativeExtractor) {
        authoritativeLanguages.add(lang);
        if (adapter.extractWorkspaceRoutes) {
          let list = workspaceFilesByAdapterId.get(adapter.id);
          if (!list) {
            list = [];
            workspaceFilesByAdapterId.set(adapter.id, list);
          }
          list.push({ path: f.path, source, language: lang });
        }
      }

      const isJsTs =
        lang === "typescript" || lang === "tsx" || lang === "javascript";
      let jsRtHasRealtime: boolean | null = null;

      const adapterRes = await codeParser.withParsedAst(
        source,
        lang,
        (parsed) => {
          if (isJsTs) {
            const rt = extractJsRealtimeAndRouteConfig(
              parsed.tree.rootNode,
              f.path,
              parsedSymbolsByPath.get(f.path) ?? [],
            );
            jsRtHasRealtime = rt.hasFileRealtime;
            for (const [symId, sigs] of rt.signalsBySymbol.entries()) {
              realtimeSignalsBySymbol.set(symId, sigs);
            }
            for (const symId of rt.proxyBufferingDisabledSymbols) {
              proxyBufferingDisabledSymbols.add(symId);
            }
            if (rt.moduleRuntimeSignals.length > 0) {
              moduleRealtimeSignalsByFile.set(f.path, rt.moduleRuntimeSignals);
            }
            if (rt.routeConfig) {
              routeConfigByFile.set(f.path, rt.routeConfig);
            }
            const osCmd = extractJsOsCommandCalls(
              parsed.tree.rootNode,
              f.path,
              parsedSymbolsByPath.get(f.path) ?? [],
              allowedOsCommandModules,
            );
            if (osCmd.calls.length > 0) {
              allOsCommandCalls.push(...osCmd.calls);
              for (const [symId, list] of osCmd.callsBySymbol.entries()) {
                let existing = osCommandCallsBySymbol.get(symId);
                if (!existing) {
                  existing = [];
                  osCommandCallsBySymbol.set(symId, existing);
                }
                existing.push(...list);
              }
            }
            const gInf = extractJsGuardInferenceData(
              parsed.tree.rootNode,
              f.path,
              parsedSymbolsByPath.get(f.path) ?? [],
              { candidateHandlerIds, neededSymbolIds: guardNeededSymbolIds },
            );
            for (const [symId, facts] of gInf.factsBySymbol.entries()) {
              guardFactsBySymbol.set(symId, facts);
            }
            for (const [hId, cands] of gInf.gateCandidatesByHandler.entries()) {
              gateCandidatesByHandler.set(hId, cands);
            }
            if (bodyModeNeededFiles.has(f.path)) {
              const bodyReads = extractJsBodyReadData(
                parsed.tree.rootNode,
                f.path,
                parsedSymbolsByPath.get(f.path) ?? [],
              );
              for (const [symId, summary] of bodyReads.entries()) {
                bodyReadSummariesBySymbol.set(symId, summary);
              }
            }
          }
          if (!f.nonRuntime) {
            preExtractedCodeLoaders.push(
              ...extractConfigLoadersFromAst(parsed.tree, f.path, lang, {
                packages: [...packageMap.values()],
              }),
            );
          }
          return adapter.parseFile(parsed.tree, parsed.normalizedSource, f.path, {
            language: lang,
            ...(jsRtHasRealtime !== null ? { hasRealtimeOverride: jsRtHasRealtime } : {}),
          });
        },
      );

      fileMetaByPath.set(f.path, {
        directives: sortUtf8([...new Set(adapterRes.directives)]) as DirectiveKind[],
        hasMultipart: adapterRes.hasMultipart,
        hasRealtime: jsRtHasRealtime ?? adapterRes.hasRealtime,
      });

      if (adapter.authoritativeExtractor) {
        for (const sym of adapterRes.symbols) {
          const { skeleton: _sk, ...rest } = sym;
          extraSymbolsById.set(sym.symbol_id, { ...rest, file_path: f.path });
        }
        let authFactsMap: Map<string, SymbolAuthFact> | undefined;
        if (adapterRes.symbol_auth_facts && adapterRes.symbol_auth_facts.length > 0) {
          authFactsMap = new Map();
          for (const fact of adapterRes.symbol_auth_facts) {
            authFactsMap.set(fact.symbol_id, fact);
          }
        }
        adapterExtraContributions.push({
          file_path: f.path,
          symbols: adapterRes.symbols,
          imports: adapterRes.imports,
          call_sites: adapterRes.call_sites,
          ...(adapterRes.type_relations ? { type_relations: adapterRes.type_relations } : {}),
          ...(adapterRes.value_aliases ? { value_aliases: adapterRes.value_aliases } : {}),
          ...(adapterRes.namespace_decl ? { namespace_decl: adapterRes.namespace_decl } : {}),
          ...(authFactsMap ? { symbol_auth_facts: authFactsMap } : {}),
        });
        adapterEntryPoints.push(...adapterRes.entryPoints);
        adapterDirectDbOps.push(...adapterRes.directDbOperations);
        adapterSqlTables.push(...adapterRes.sqlTables);
        adapterSqlPolicies.push(...adapterRes.sqlPolicies);
        adapterSdkCalls.push(...adapterRes.externalSdkCalls);
        for (const ev of adapterRes.envVars) {
          adapterEnvVars.push({
            name: ev.name,
            source: {
              file_path: f.path,
              kind: "code",
              ...(ev.start_line !== undefined ? { start_line: ev.start_line } : {}),
            },
          });
        }
        adapterDynamicEnvs.push(...adapterRes.dynamicEnvLookups);
      }
    }

    // Build shared cross-file symbol, inheritance & value-alias index and merge adapter call edges
    // BEFORE running workspace-level route extractors so authoritative adapters can resolve guards cross-file.
    const extraContribByFile = new Map(
      adapterExtraContributions.map((c) => [c.file_path, c]),
    );
    const parsedFilePathSet = new Set(graph.parsed_files.map((pf) => pf.path));
    const graphParsedHasCalls = new Set<string>();
    const indexContributions: SymbolFileContribution[] = [];
    for (const pf of graph.parsed_files) {
      const extra = extraContribByFile.get(pf.path);
      if (pf.call_sites.length > 0) {
        graphParsedHasCalls.add(pf.path);
      }
      let mergedFileSymbols = pf.symbols;
      if (extra && extra.symbols.length > 0) {
        if (pf.symbols.length === 0) {
          mergedFileSymbols = extra.symbols;
        } else {
          const seenSymIds = new Set(pf.symbols.map((s) => s.symbol_id));
          const additional = extra.symbols.filter((s) => !seenSymIds.has(s.symbol_id));
          mergedFileSymbols = additional.length > 0 ? [...pf.symbols, ...additional] : pf.symbols;
        }
      }
      const useAdapterCalls = Boolean(extra && extra.call_sites.length > 0);
      const mergedFileImports =
        pf.imports.length > 0 || !extra ? pf.imports : extra.imports;
      const mergedFileCalls = useAdapterCalls ? extra!.call_sites : pf.call_sites;
      indexContributions.push({
        file_path: pf.path,
        symbols: mergedFileSymbols,
        imports: mergedFileImports,
        call_sites: mergedFileCalls,
        generate_call_edges: useAdapterCalls,
        ...(extra?.type_relations ? { type_relations: extra.type_relations } : {}),
        ...(extra?.value_aliases ? { value_aliases: extra.value_aliases } : {}),
        ...(extra?.namespace_decl ? { namespace_decl: extra.namespace_decl } : {}),
        ...(extra?.symbol_auth_facts ? { symbol_auth_facts: extra.symbol_auth_facts } : {}),
      });
    }
    for (const extra of adapterExtraContributions) {
      if (parsedFilePathSet.has(extra.file_path)) continue;
      indexContributions.push({
        file_path: extra.file_path,
        symbols: extra.symbols,
        imports: extra.imports,
        call_sites: extra.call_sites,
        generate_call_edges: true,
        ...(extra.type_relations ? { type_relations: extra.type_relations } : {}),
        ...(extra.value_aliases ? { value_aliases: extra.value_aliases } : {}),
        ...(extra.namespace_decl ? { namespace_decl: extra.namespace_decl } : {}),
        ...(extra.symbol_auth_facts ? { symbol_auth_facts: extra.symbol_auth_facts } : {}),
      });
    }
    const configGuardNames = new Set(
      (options.config?.auth_guards ?? []).map((g) => g.name),
    );
    const symbolIndex = new WorkspaceSymbolIndex({
      contributions: indexContributions,
      import_aliases: graph.import_aliases,
      unresolved_imports: graph.unresolved_imports,
      existing_call_edges: graph.call_graph,
      config_guard_names: configGuardNames,
    });
    const adapterCallBuild =
      adapterExtraContributions.some((c) => c.call_sites.length > 0)
        ? symbolIndex.buildAdapterCallEdges()
        : { edges: [] as CallEdge[], ambiguous_dispatches_skipped: [] as AmbiguousDispatchSkip[] };

    // Emit call edges from authoritative adapters whose call_sites populate WorkspaceSymbolIndex
    const authoritativeNonGraphFiles = new Set(
      adapterExtraContributions
        .filter((c) => c.call_sites.length > 0)
        .map((c) => c.file_path),
    );
    void graphParsedHasCalls;
    const filteredAdapterEdges = adapterCallBuild.edges.filter((e) =>
      authoritativeNonGraphFiles.has(e.src_path),
    );
    const filteredAmbiguousSkips = adapterCallBuild.ambiguous_dispatches_skipped.filter((s) =>
      authoritativeNonGraphFiles.has(s.src_path),
    );

    const callGraphDedup = new Map<string, CallEdge>();
    for (const edge of [...graph.call_graph, ...filteredAdapterEdges]) {
      const k = `${edge.caller_symbol_id}\0${edge.callee_symbol_id}\0${edge.start_line}\0${edge.start_col}\0${edge.call_expression}`;
      if (!callGraphDedup.has(k)) {
        callGraphDedup.set(k, {
          ...edge,
          confidence:
            edge.confidence ??
            (edge.resolution === "over_approx" ? "heuristic" : "resolved"),
        });
      }
    }
    const mergedCallGraph: CallEdge[] = [...callGraphDedup.values()].sort(
      (a, b) =>
        utf8Compare(a.caller_symbol_id, b.caller_symbol_id) ||
        utf8Compare(a.callee_symbol_id, b.callee_symbol_id) ||
        a.start_line - b.start_line ||
        a.start_col - b.start_col ||
        utf8Compare(a.call_expression, b.call_expression),
    );

    // Run workspace-level route extractors for authoritative multi-language adapters
    for (const adapter of adapters) {
      if (!adapter.authoritativeExtractor || !adapter.extractWorkspaceRoutes) {
        continue;
      }
      const pending = workspaceFilesByAdapterId.get(adapter.id);
      if (!pending || pending.length === 0) continue;

      const parsedBundle: AdapterWorkspaceFile[] = [];
      try {
        for (const item of pending) {
          const parsed = await codeParser.parse(item.source, item.language);
          parsedBundle.push({
            path: item.path,
            source: parsed.normalizedSource,
            tree: parsed.tree,
            language: item.language,
          });
        }
        const wsRoutes = adapter.extractWorkspaceRoutes(parsedBundle, repoFiles, {
          symbolIndex,
          config: options.config,
          unresolvedImports: graph.unresolved_imports,
        });
        adapterEntryPoints.push(...wsRoutes);
      } finally {
        for (const item of parsedBundle) {
          item.tree.delete();
        }
      }
    }

    // Build files[] with directives + multipart/realtime flags
    const files: StructuralMapFileRecord[] = graph.files.map((f) => {
      const meta = fileMetaByPath.get(f.path);
      return {
        path: f.path,
        size: f.size,
        content_hash: f.contentHash,
        language: detectLanguage(f.path),
        is_env_file: f.isEnvFile,
        directives: meta?.directives ?? [],
        has_multipart: meta?.hasMultipart ?? false,
        has_realtime: meta?.hasRealtime ?? false,
        ...(f.nonRuntime ? { non_runtime: true } : {}),
      };
    });

    // Merge symbols (base graph symbols + authoritative adapter symbols)
    const mergedSymbolsById = new Map<string, StructuralMapSymbolRecord>();
    for (const pf of graph.parsed_files) {
      for (const sym of pf.symbols) {
        const { skeleton: _skeleton, ...rest } = sym;
        mergedSymbolsById.set(sym.symbol_id, {
          ...rest,
          file_path: pf.path,
        });
      }
    }
    for (const [id, sym] of extraSymbolsById.entries()) {
      if (!mergedSymbolsById.has(id)) {
        mergedSymbolsById.set(id, sym);
      }
    }
    const symbols = [...mergedSymbolsById.values()].sort((a, b) =>
      utf8Compare(a.symbol_id, b.symbol_id),
    );

    // Merge direct DB ops
    const directDbOpsMap = new Map<string, DirectDbOperation>();
    for (const op of [...data.direct_db_operations, ...adapterDirectDbOps]) {
      const key = `${op.symbol_id}\0${op.orm}\0${op.operation}\0${op.target}\0${op.start_line}\0${op.kind ?? ""}\0${op.client_role ?? ""}`;
      if (!directDbOpsMap.has(key)) directDbOpsMap.set(key, op);
    }
    const directDbOperations = [...directDbOpsMap.values()].sort(
      (a, b) =>
        utf8Compare(a.file_path, b.file_path) ||
        utf8Compare(a.symbol_id, b.symbol_id) ||
        a.start_line - b.start_line ||
        utf8Compare(a.operation, b.operation) ||
        utf8Compare(a.target, b.target),
    );

    // Build transitive DB trace map including adapter direct ops
    const traceByRouteId = new Map(
      data.entry_point_traces.map((t) => [t.route_id, t]),
    );
    const callAdj = new Map<string, string[]>();
    const callEdgesByCaller = new Map<string, CallEdge[]>();
    for (const edge of mergedCallGraph) {
      let list = callAdj.get(edge.caller_symbol_id);
      if (!list) {
        list = [];
        callAdj.set(edge.caller_symbol_id, list);
      }
      list.push(edge.callee_symbol_id);
      let eList = callEdgesByCaller.get(edge.caller_symbol_id);
      if (!eList) {
        eList = [];
        callEdgesByCaller.set(edge.caller_symbol_id, eList);
      }
      eList.push(edge);
    }
    const traceReachableSymbols = (startId: string): string[] => {
      const visited = new Set<string>([startId]);
      const queue = [startId];
      while (queue.length > 0) {
        const cur = queue.shift()!;
        for (const next of callAdj.get(cur) ?? []) {
          if (!visited.has(next)) {
            visited.add(next);
            queue.push(next);
          }
        }
      }
      return sortUtf8([...visited]);
    };

    const directOpsBySymbol = new Map<string, DirectDbOperation[]>();
    for (const op of directDbOperations) {
      let sList = directOpsBySymbol.get(op.symbol_id);
      if (!sList) {
        sList = [];
        directOpsBySymbol.set(op.symbol_id, sList);
      }
      sList.push(op);
    }

    // Merge entry points: keep non-authoritative legacy routes (JS/TS) + authoritative adapter routes
    const mergedRouteMap = new Map<string, RouteEntryPoint>();
    for (const ep of routes.entry_points) {
      const lang = detectLanguage(ep.file_path);
      if (lang && authoritativeLanguages.has(lang)) {
        // Authoritative language adapter handles this language with full prefixes & {name} params
        continue;
      }
      mergedRouteMap.set(ep.route_id, ep);
    }
    for (const ep of adapterEntryPoints) {
      if (!mergedRouteMap.has(ep.route_id)) {
        mergedRouteMap.set(ep.route_id, ep);
      }
    }

    const entryPoints: StructuralMapEntryPoint[] = [...mergedRouteMap.values()].map(
      (ep) => {
        const trace = traceByRouteId.get(ep.route_id);
        const reads = new Set<string>(trace?.db_reads ?? []);
        const writes = new Set<string>(trace?.db_writes ?? []);
        const traced = trace?.traced_symbols ?? traceReachableSymbols(ep.handler_symbol_id);

        for (const symId of traced) {
          for (const op of directOpsBySymbol.get(symId) ?? []) {
            if (op.operation === "read") reads.add(op.target);
            else writes.add(op.target);
          }
        }
        // Also attach module-level DB ops for authoritative adapters when handler_symbol_id matches file
        const lang = detectLanguage(ep.file_path);
        if (lang && authoritativeLanguages.has(lang)) {
          for (const op of directOpsBySymbol.get(`${ep.file_path}::<module>`) ?? []) {
            if (op.operation === "read") reads.add(op.target);
            else writes.add(op.target);
          }
        }

        const fileMeta = fileMetaByPath.get(ep.file_path);
        const targetFileMeta = ep.reexport_of
          ? fileMetaByPath.get(ep.reexport_of.file)
          : undefined;

        const isJsTsRoute =
          lang === "typescript" || lang === "tsx" || lang === "javascript";

        let resolvedBodyMode = ep.body_mode;
        let resolvedBodyModes: string[] | undefined = ep.body_modes;
        if (ep.framework === "nextjs_app") {
          const bm = resolveHandlerBodyModes(
            ep.handler_symbol_id,
            bodyReadSummariesBySymbol,
            callEdgesByCaller,
          );
          resolvedBodyMode = bm.bodyMode;
          resolvedBodyModes = bm.bodyModes;
        }

        const hasMultipart =
          resolvedBodyMode === "multipart" ||
          resolvedBodyMode === "form" ||
          (resolvedBodyModes?.includes("form") ?? false) ||
          (fileMeta?.hasMultipart ?? false) ||
          (targetFileMeta?.hasMultipart ?? false);

        const finalBodyMode =
          ep.framework !== "nextjs_app" &&
          resolvedBodyMode === "none" &&
          hasMultipart
            ? "multipart"
            : resolvedBodyMode;

        let routeRealtimeSignals: RouteRealtimeSignal[] = [];
        let proxyBufferingDisabled = false;
        let routeConfig: RouteConfigRecord | undefined;
        let routeOsCommandCalls: OsCommandCall[] = [];

        if (isJsTsRoute) {
          const rtDedup = new Map<string, RouteRealtimeSignal>();
          const osDedup = new Map<string, OsCommandCall>();
          for (const symId of traced) {
            for (const sig of realtimeSignalsBySymbol.get(symId) ?? []) {
              const k = `${sig.file}\0${sig.line}\0${sig.kind}\0${sig.content_type ?? ""}`;
              if (!rtDedup.has(k)) rtDedup.set(k, sig);
            }
            if (proxyBufferingDisabledSymbols.has(symId)) {
              proxyBufferingDisabled = true;
            }
            for (const oc of osCommandCallsBySymbol.get(symId) ?? []) {
              const ok = `${oc.file}\0${oc.line}\0${oc.api}\0${oc.command ?? ""}\0${oc.command_snippet ?? ""}`;
              if (!osDedup.has(ok)) osDedup.set(ok, oc);
            }
          }
          routeOsCommandCalls = sortOsCommandCalls([...osDedup.values()]);
          for (const modFile of [
            ep.file_path,
            ...(ep.reexport_of ? [ep.reexport_of.file] : []),
          ]) {
            for (const sig of moduleRealtimeSignalsByFile.get(modFile) ?? []) {
              const k = `${sig.file}\0${sig.line}\0${sig.kind}\0${sig.content_type ?? ""}`;
              if (!rtDedup.has(k)) rtDedup.set(k, sig);
            }
            if (proxyBufferingDisabledSymbols.has(`${modFile}::<module>`)) {
              proxyBufferingDisabled = true;
            }
          }
          routeRealtimeSignals = sortRealtimeSignals([...rtDedup.values()]);

          const ownCfg = routeConfigByFile.get(ep.file_path);
          const targetCfg = ep.reexport_of
            ? routeConfigByFile.get(ep.reexport_of.file)
            : undefined;
          if (ownCfg || targetCfg) {
            routeConfig = {
              ...(targetCfg ?? {}),
              ...(ownCfg ?? {}),
            };
          }
        }

        const hasRealtime = isJsTsRoute
          ? routeRealtimeSignals.length > 0
          : (fileMeta?.hasRealtime ?? false) ||
            (targetFileMeta?.hasRealtime ?? false);

        const inferredGuardDetails = isJsTsRoute
          ? inferGuardsForHandler(
              ep.handler_symbol_id,
              gateCandidatesByHandler,
              guardFactsBySymbol,
              callEdgesByCaller,
              directOpsBySymbol,
              options.config,
            )
          : [];
        const mergedGuards = mergeRouteGuardDetails(
          ep.guards,
          inferredGuardDetails,
          options.config,
        );

        // Compute tri-state guard_status ("resolved" | "verified_none" | "unresolved_dynamic")
        const routeAdapter = lang ? getAdapterForLanguage(lang) : null;
        const supportsVerifiedNone =
          routeAdapter?.supportsVerifiedNoneGuards ?? isJsTsRoute;
        const crossedAmbiguousInGuardTrace = symbolIndex.traceFromSymbol(
          ep.handler_symbol_id,
          "guard",
        ).crossed_ambiguous_edge;

        let guardStatus: RouteGuardStatus;
        let guardUnresolvedReason: UnresolvedGuardReason | undefined;

        if (mergedGuards.guards.length > 0) {
          guardStatus = "resolved";
        } else if (!supportsVerifiedNone) {
          guardStatus = "unresolved_dynamic";
          guardUnresolvedReason = "adapter_guard_pass_pending";
        } else if (
          ep.guard_status === "unresolved_dynamic" &&
          ep.guard_unresolved_reason
        ) {
          guardStatus = "unresolved_dynamic";
          guardUnresolvedReason = ep.guard_unresolved_reason;
        } else if (crossedAmbiguousInGuardTrace) {
          guardStatus = "unresolved_dynamic";
          guardUnresolvedReason = "ambiguous_dispatch";
        } else if (
          isJsTsRoute &&
          (ep.framework === "nextjs_app" ||
            ep.framework === "nextjs_pages" ||
            ep.framework === "nextjs_server_action") &&
          doesNextMiddlewareCoverRoute(ep.path, routes.next_middlewares)
        ) {
          guardStatus = "unresolved_dynamic";
          guardUnresolvedReason = "global_filter_unparsed";
        } else {
          guardStatus = "verified_none";
        }

        const {
          guard_status: _origGuardStatus,
          guard_unresolved_reason: _origGuardReason,
          ...epRest
        } = ep;

        return {
          ...epRest,
          guards: mergedGuards.guards,
          guard_status: guardStatus,
          ...(guardUnresolvedReason
            ? { guard_unresolved_reason: guardUnresolvedReason }
            : {}),
          ...(mergedGuards.guard_details.length > 0
            ? { guard_details: mergedGuards.guard_details }
            : {}),
          body_mode: finalBodyMode,
          ...(resolvedBodyModes !== undefined
            ? { body_modes: resolvedBodyModes }
            : {}),
          db_reads: sortUtf8([...reads]),
          db_writes: sortUtf8([...writes]),
          ...(trace?.db_rpc && trace.db_rpc.length > 0 ? { db_rpc: trace.db_rpc } : {}),
          ...(trace?.db_read_details && trace.db_read_details.length > 0
            ? { db_read_details: trace.db_read_details }
            : {}),
          ...(trace?.db_write_details && trace.db_write_details.length > 0
            ? { db_write_details: trace.db_write_details }
            : {}),
          ...(trace?.db_ddl && trace.db_ddl.length > 0 ? { db_ddl: trace.db_ddl } : {}),
          ...(trace?.db_dynamic && trace.db_dynamic.length > 0
            ? { db_dynamic: trace.db_dynamic }
            : {}),
          traced_symbols: traced,
          has_multipart: hasMultipart,
          has_realtime: hasRealtime,
          ...(routeRealtimeSignals.length > 0
            ? { realtime: routeRealtimeSignals }
            : {}),
          ...(proxyBufferingDisabled ? { proxy_buffering_disabled: true } : {}),
          ...(routeConfig ? { route_config: routeConfig } : {}),
          ...(routeOsCommandCalls.length > 0
            ? { os_command_calls: routeOsCommandCalls }
            : {}),
          auth_sdk_calls: trace?.auth_sdk_calls ?? [],
        };
      },
    );
    entryPoints.sort((a, b) => utf8Compare(a.route_id, b.route_id));

    // Merge SQL tables & policies (keyed by (dialect, schema, name) so Postgres & SQLite tables coexist)
    const sqlTablesMap = new Map<string, SqlTable>();
    for (const t of [...data.sql_tables, ...adapterSqlTables]) {
      const key = `${t.dialect ?? "postgres"}\0${t.schema ?? ""}\0${t.name}`;
      if (!sqlTablesMap.has(key)) {
        sqlTablesMap.set(key, t);
      }
    }
    const sqlTables = [...sqlTablesMap.values()].sort(
      (a, b) =>
        utf8Compare(a.dialect ?? "postgres", b.dialect ?? "postgres") ||
        utf8Compare(a.schema ?? "", b.schema ?? "") ||
        utf8Compare(a.name, b.name),
    );

    const sqlPoliciesMap = new Map<string, SqlPolicy>();
    for (const p of [...data.sql_policies, ...adapterSqlPolicies]) {
      const key = `${p.table}\0${p.name}\0${p.file_path}`;
      if (!sqlPoliciesMap.has(key)) sqlPoliciesMap.set(key, p);
    }
    const sqlPolicies = [...sqlPoliciesMap.values()].sort(
      (a, b) =>
        utf8Compare(a.table, b.table) ||
        utf8Compare(a.name, b.name) ||
        utf8Compare(a.file_path, b.file_path),
    );

    // Merge External SDK calls
    const sdkMap = new Map<string, ExternalSdkCall>();
    for (const c of [...data.external_sdk_calls, ...adapterSdkCalls]) {
      const key = `${c.file_path}\0${c.start_line}\0${c.provider}\0${c.sdk_package}\0${c.call_expression}`;
      if (!sdkMap.has(key)) sdkMap.set(key, c);
    }
    const externalSdkCalls = [...sdkMap.values()].sort(
      (a, b) =>
        utf8Compare(a.provider, b.provider) ||
        utf8Compare(a.file_path, b.file_path) ||
        a.start_line - b.start_line ||
        utf8Compare(a.call_expression, b.call_expression),
    );

    // Merge env_vars
    const envVarSourcesByName = new Map<string, EnvVarSource[]>();
    for (const ev of envAndConfigs.env_vars) {
      envVarSourcesByName.set(ev.name, [...ev.sources]);
    }
    for (const item of adapterEnvVars) {
      let list = envVarSourcesByName.get(item.name);
      if (!list) {
        list = [];
        envVarSourcesByName.set(item.name, list);
      }
      list.push(item.source);
    }
    const envVars: EnvVarRecord[] = [...envVarSourcesByName.entries()]
      .sort(([a], [b]) => utf8Compare(a, b))
      .map(([name, sources]) => {
        const dedup = new Map<string, EnvVarSource>();
        for (const s of sources) {
          const key = `${s.file_path}\0${s.kind}\0${s.start_line ?? -1}`;
          if (!dedup.has(key)) dedup.set(key, s);
        }
        const sortedSources = [...dedup.values()].sort(
          (a, b) =>
            utf8Compare(a.file_path, b.file_path) ||
            utf8Compare(a.kind, b.kind) ||
            (a.start_line ?? 0) - (b.start_line ?? 0),
        );
        return { name, sources: sortedSources };
      });

    // Merge env_vars_dynamic
    const dynEnvMap = new Map<string, DynamicEnvLookup>();
    for (const d of [...envAndConfigs.env_vars_dynamic, ...adapterDynamicEnvs]) {
      const key = `${d.file_path}\0${d.start_line}\0${d.start_col}\0${d.expression}`;
      if (!dynEnvMap.has(key)) dynEnvMap.set(key, d);
    }
    const envVarsDynamic = [...dynEnvMap.values()].sort(
      (a, b) =>
        utf8Compare(a.file_path, b.file_path) ||
        a.start_line - b.start_line ||
        a.start_col - b.start_col ||
        utf8Compare(a.expression, b.expression),
    );

    // Final sorted packages[] and lockfile_dependencies[]
    const packages = [...packageMap.values()].sort(
      (a, b) =>
        utf8Compare(a.root_dir, b.root_dir) ||
        utf8Compare(a.ecosystem, b.ecosystem),
    );

    const lockfileDependencies = [...depMap.values()].sort(
      (a, b) =>
        utf8Compare(a.ecosystem, b.ecosystem) ||
        utf8Compare(a.name, b.name) ||
        utf8Compare(a.version, b.version),
    );

    const configLoaders = await extractConfigLoaders({
      lockfileDependencies,
      files: graph.files,
      readSource: readSourceText,
      packages,
      preExtractedCodeLoaders,
    });

    const excluded: ExcludedEntry[] = [...graph.excluded, ...data.excluded].sort(
      (a, b) =>
        utf8Compare(a.reason, b.reason) ||
        utf8Compare(a.path ?? "", b.path ?? "") ||
        utf8Compare(a.dir ?? "", b.dir ?? ""),
    );

    const warnDedup = new Map<string, MapWarning>();
    for (const w of rawWarnings) {
      const k = `${w.code}\0${w.file_path ?? ""}\0${w.line ?? 0}\0${w.message}`;
      if (!warnDedup.has(k)) warnDedup.set(k, w);
    }
    const warnings: MapWarning[] = [...warnDedup.values()].sort(
      (a, b) =>
        utf8Compare(a.code, b.code) ||
        utf8Compare(a.file_path ?? "", b.file_path ?? "") ||
        (a.line ?? 0) - (b.line ?? 0) ||
        utf8Compare(a.message, b.message),
    );

    const osCommandDedup = new Map<string, OsCommandCall>();
    for (const oc of allOsCommandCalls) {
      const k = `${oc.file}\0${oc.line}\0${oc.api}\0${oc.command ?? ""}\0${oc.command_snippet ?? ""}`;
      if (!osCommandDedup.has(k)) osCommandDedup.set(k, oc);
    }
    const osCommandCalls = sortOsCommandCalls([...osCommandDedup.values()]);

    const body: StructuralMapBody = {
      schema_version: STRUCTURAL_MAP_SCHEMA_VERSION,
      resolver_config_hash: graph.resolver_config_hash,
      packages,
      files,
      skipped_files: graph.skipped_files,
      excluded,
      ...(warnings.length > 0 ? { warnings } : {}),
      symbols,
      file_edges: graph.file_edges,
      unresolved_imports: graph.unresolved_imports,
      import_aliases: graph.import_aliases,
      opaque_edges: graph.opaque_edges,
      call_graph: mergedCallGraph,
      ...(filteredAmbiguousSkips.length > 0
        ? { ambiguous_dispatches_skipped: filteredAmbiguousSkips }
        : {}),
      entry_points: entryPoints,
      next_middlewares: routes.next_middlewares,
      direct_db_operations: directDbOperations,
      ...(data.schema_ddl.length > 0 ? { schema_ddl: data.schema_ddl } : {}),
      ...(data.db_dynamic.length > 0 ? { db_dynamic: data.db_dynamic } : {}),
      prisma_models: data.prisma_models,
      sql_tables: sqlTables,
      sql_policies: sqlPolicies,
      external_sdk_calls: externalSdkCalls,
      ...(osCommandCalls.length > 0 ? { os_command_calls: osCommandCalls } : {}),
      env_vars: envVars,
      env_vars_dynamic: envVarsDynamic,
      ...(configLoaders.length > 0 ? { config_loaders: configLoaders } : {}),
      docker_compose_services: envAndConfigs.docker_compose_services,
      github_workflows: envAndConfigs.github_workflows,
      k8s_manifests: envAndConfigs.k8s_manifests,
      dockerfiles: envAndConfigs.dockerfiles,
      dependencies: envAndConfigs.dependencies,
      lockfile_dependencies: lockfileDependencies,
    };

    const structural_hash = hashContent(stableStringify(body));
    const map: StructuralMap = {
      schema_version: body.schema_version,
      structural_hash,
      resolver_config_hash: body.resolver_config_hash,
      packages: body.packages,
      files: body.files,
      skipped_files: body.skipped_files,
      excluded: body.excluded,
      ...(body.warnings ? { warnings: body.warnings } : {}),
      symbols: body.symbols,
      file_edges: body.file_edges,
      unresolved_imports: body.unresolved_imports,
      import_aliases: body.import_aliases,
      opaque_edges: body.opaque_edges,
      call_graph: body.call_graph,
      ...(body.ambiguous_dispatches_skipped
        ? { ambiguous_dispatches_skipped: body.ambiguous_dispatches_skipped }
        : {}),
      entry_points: body.entry_points,
      next_middlewares: body.next_middlewares,
      direct_db_operations: body.direct_db_operations,
      ...(body.schema_ddl ? { schema_ddl: body.schema_ddl } : {}),
      ...(body.db_dynamic ? { db_dynamic: body.db_dynamic } : {}),
      prisma_models: body.prisma_models,
      sql_tables: body.sql_tables,
      sql_policies: body.sql_policies,
      external_sdk_calls: body.external_sdk_calls,
      ...(body.os_command_calls ? { os_command_calls: body.os_command_calls } : {}),
      env_vars: body.env_vars,
      env_vars_dynamic: body.env_vars_dynamic,
      ...(body.config_loaders ? { config_loaders: body.config_loaders } : {}),
      docker_compose_services: body.docker_compose_services,
      github_workflows: body.github_workflows,
      k8s_manifests: body.k8s_manifests,
      dockerfiles: body.dockerfiles,
      dependencies: body.dependencies,
      lockfile_dependencies: body.lockfile_dependencies,
    };

    const mapJson = JSON.stringify(map, null, 2) + "\n";
    const reportMarkdown = renderCodebaseReport(map);

    let mapPath: string | null = null;
    let reportPath: string | null = null;
    if (options.writeOutputs !== false) {
      mapPath = writeAtomicSafe(jail, ".secplan/structural-map.json", mapJson);
      reportPath = writeAtomicSafe(
        jail,
        ".secplan/codebase-report.md",
        reportMarkdown,
      );
    }

    return {
      map,
      mapJson,
      reportMarkdown,
      mapPath,
      reportPath,
      graph,
    };
  } finally {
    if (ownsParser) {
      codeParser.dispose();
    }
  }
}
