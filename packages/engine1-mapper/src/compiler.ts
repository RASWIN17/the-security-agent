import fs from "node:fs";
import path from "node:path";
import type {
  FileEdgeRow,
  ImportAliasRow,
  UnresolvedImportRow,
} from "./cache.js";
import {
  extractDataAccessAndSchemas,
  type DirectDbOperation,
  type ExternalSdkCall,
  type PrismaModel,
  type SqlPolicy,
  type SqlTable,
} from "./extractors/data.js";
import {
  extractEnvAndConfigs,
  type DockerComposeService,
  type DockerfileConfig,
  type DynamicEnvLookup,
  type EnvVarRecord,
  type GithubWorkflowConfig,
  type K8sManifestConfig,
  type LockfileDependency,
} from "./extractors/env-and-configs.js";
import {
  extractRoutesAndGuards,
  type NextMiddlewareRecord,
  type RouteEntryPoint,
} from "./extractors/routes.js";
import type { ExtractedSymbol } from "./extractors/symbols.js";
import { createWorkspaceJail, type WorkspaceJail } from "./jail.js";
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
  hashContent,
  normalizeLF,
  stableStringify,
  utf8Compare,
} from "./utils/determinism.js";
import type { SkippedFile } from "./walker.js";

export const STRUCTURAL_MAP_SCHEMA_VERSION = "1.0.0" as const;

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
}

export interface StructuralMapSymbolRecord
  extends Omit<ExtractedSymbol, "skeleton"> {
  file_path: string;
}

export interface StructuralMapEntryPoint extends RouteEntryPoint {
  db_reads: string[];
  db_writes: string[];
  traced_symbols: string[];
}

export interface StructuralMapBody {
  schema_version: typeof STRUCTURAL_MAP_SCHEMA_VERSION;
  resolver_config_hash: string;
  files: StructuralMapFileRecord[];
  skipped_files: SkippedFile[];
  symbols: StructuralMapSymbolRecord[];
  file_edges: FileEdgeRow[];
  unresolved_imports: UnresolvedImportRow[];
  import_aliases: ImportAliasRow[];
  opaque_edges: OpaqueEdge[];
  call_graph: CallEdge[];
  entry_points: StructuralMapEntryPoint[];
  next_middlewares: NextMiddlewareRecord[];
  direct_db_operations: DirectDbOperation[];
  prisma_models: PrismaModel[];
  sql_tables: SqlTable[];
  sql_policies: SqlPolicy[];
  external_sdk_calls: ExternalSdkCall[];
  env_vars: EnvVarRecord[];
  env_vars_dynamic: DynamicEnvLookup[];
  docker_compose_services: DockerComposeService[];
  github_workflows: GithubWorkflowConfig[];
  k8s_manifests: K8sManifestConfig[];
  dockerfiles: DockerfileConfig[];
  dependencies: LockfileDependency[];
}

export interface StructuralMap extends StructuralMapBody {
  structural_hash: string;
}

export interface CompileCodebaseOptions {
  codeParser?: CodeParser;
  engineFingerprint?: string;
  queriesDir?: string;
  writeOutputs?: boolean;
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
      // Ensure closing delimiter has exact length `tickCount`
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
      // Unclosed backticks — treat literally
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

  // Re-validate after directory creation before writing and renaming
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
  lines.push(`- Skipped Files: ${map.skipped_files.length}`);
  lines.push(`- Opaque Dynamic Edges: ${map.opaque_edges.length}`);
  lines.push(`- Unresolved Imports: ${map.unresolved_imports.length}`);
  lines.push(`- Lockfile Dependencies: ${map.dependencies.length}`);
  lines.push("");

  // Entry Points
  lines.push("## Entry Points");
  lines.push("");
  if (map.entry_points.length === 0) {
    lines.push("No HTTP routes or server actions observed.");
  } else {
    lines.push(
      "| Route ID | Framework | Body Mode | Middlewares | Guards | Validators | DB Reads | DB Writes |",
    );
    lines.push("| --- | --- | --- | --- | --- | --- | --- | --- |");
    for (const ep of map.entry_points) {
      lines.push(
        `| ${escapeCell(inlineCode(ep.route_id))} | ${inlineCode(ep.framework)} | ${inlineCode(ep.body_mode)} | ${formatCodeList(ep.middlewares)} | ${formatCodeList(ep.guards)} | ${formatCodeList(ep.validators)} | ${formatCodeList(ep.db_reads)} | ${formatCodeList(ep.db_writes)} |`,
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
  if (map.dependencies.length > 0) {
    lines.push("## Lockfile Dependencies");
    lines.push("");
    lines.push("| Ecosystem | Package | Lockfile |");
    lines.push("| --- | --- | --- |");
    for (const dep of map.dependencies) {
      lines.push(
        `| ${inlineCode(dep.ecosystem)} | ${escapeCell(inlineCode(dep.id))} | ${escapeCell(inlineCode(dep.lockfile))} |`,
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
    lines.push("| Source | Specifier |");
    lines.push("| --- | --- |");
    for (const ui of map.unresolved_imports) {
      lines.push(
        `| ${escapeCell(inlineCode(ui.src_path))} | ${escapeCell(inlineCode(ui.specifier))} |`,
      );
    }
    lines.push("");
  }
  if (
    map.skipped_files.length === 0 &&
    map.opaque_edges.length === 0 &&
    map.unresolved_imports.length === 0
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
 * and `.secplan/codebase-report.md`, validates prose with `lintReportProse`, and writes
 * outputs atomically via `assertSafeWritePath`.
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
    });

    const routes = await extractRoutesAndGuards(graph, jail, codeParser);
    const data = await extractDataAccessAndSchemas(
      graph,
      routes.entry_points,
      jail,
      codeParser,
    );
    const envAndConfigs = await extractEnvAndConfigs(graph, jail, codeParser);

    const traceByRouteId = new Map(
      data.entry_point_traces.map((t) => [t.route_id, t]),
    );

    const files: StructuralMapFileRecord[] = graph.files.map((f) => ({
      path: f.path,
      size: f.size,
      content_hash: f.contentHash,
      language: detectLanguage(f.path),
      is_env_file: f.isEnvFile,
    }));

    const symbols: StructuralMapSymbolRecord[] = [];
    for (const pf of graph.parsed_files) {
      for (const sym of pf.symbols) {
        const { skeleton: _skeleton, ...rest } = sym;
        symbols.push({
          ...rest,
          file_path: pf.path,
        });
      }
    }
    symbols.sort((a, b) => utf8Compare(a.symbol_id, b.symbol_id));

    const entryPoints: StructuralMapEntryPoint[] = routes.entry_points.map(
      (ep) => {
        const trace = traceByRouteId.get(ep.route_id);
        return {
          ...ep,
          db_reads: trace?.db_reads ?? [],
          db_writes: trace?.db_writes ?? [],
          traced_symbols: trace?.traced_symbols ?? [ep.handler_symbol_id],
        };
      },
    );
    entryPoints.sort((a, b) => utf8Compare(a.route_id, b.route_id));

    const body: StructuralMapBody = {
      schema_version: STRUCTURAL_MAP_SCHEMA_VERSION,
      resolver_config_hash: graph.resolver_config_hash,
      files,
      skipped_files: graph.skipped_files,
      symbols,
      file_edges: graph.file_edges,
      unresolved_imports: graph.unresolved_imports,
      import_aliases: graph.import_aliases,
      opaque_edges: graph.opaque_edges,
      call_graph: graph.call_graph,
      entry_points: entryPoints,
      next_middlewares: routes.next_middlewares,
      direct_db_operations: data.direct_db_operations,
      prisma_models: data.prisma_models,
      sql_tables: data.sql_tables,
      sql_policies: data.sql_policies,
      external_sdk_calls: data.external_sdk_calls,
      env_vars: envAndConfigs.env_vars,
      env_vars_dynamic: envAndConfigs.env_vars_dynamic,
      docker_compose_services: envAndConfigs.docker_compose_services,
      github_workflows: envAndConfigs.github_workflows,
      k8s_manifests: envAndConfigs.k8s_manifests,
      dockerfiles: envAndConfigs.dockerfiles,
      dependencies: envAndConfigs.dependencies,
    };

    const structural_hash = hashContent(stableStringify(body));
    const map: StructuralMap = {
      schema_version: body.schema_version,
      structural_hash,
      resolver_config_hash: body.resolver_config_hash,
      files: body.files,
      skipped_files: body.skipped_files,
      symbols: body.symbols,
      file_edges: body.file_edges,
      unresolved_imports: body.unresolved_imports,
      import_aliases: body.import_aliases,
      opaque_edges: body.opaque_edges,
      call_graph: body.call_graph,
      entry_points: body.entry_points,
      next_middlewares: body.next_middlewares,
      direct_db_operations: body.direct_db_operations,
      prisma_models: body.prisma_models,
      sql_tables: body.sql_tables,
      sql_policies: body.sql_policies,
      external_sdk_calls: body.external_sdk_calls,
      env_vars: body.env_vars,
      env_vars_dynamic: body.env_vars_dynamic,
      docker_compose_services: body.docker_compose_services,
      github_workflows: body.github_workflows,
      k8s_manifests: body.k8s_manifests,
      dockerfiles: body.dockerfiles,
      dependencies: body.dependencies,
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
