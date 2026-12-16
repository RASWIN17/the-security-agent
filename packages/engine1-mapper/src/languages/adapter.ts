import type { Tree } from "web-tree-sitter";
import type { MapWarning } from "../config.js";
import type {
  DirectDbOperation,
  ExternalSdkCall,
  SqlPolicy,
  SqlTable,
} from "../extractors/data.js";
import type { DynamicEnvLookup } from "../extractors/env-and-configs.js";
import type { RouteEntryPoint } from "../extractors/routes.js";
import type {
  ExtractedCallSite,
  ExtractedExport,
  ExtractedImport,
  ExtractedSymbol,
} from "../extractors/symbols.js";
import type { SupportedLanguage } from "../parser.js";

export type DirectiveKind = "use client" | "use server";

export type PackageEcosystem =
  | "npm"
  | "pypi"
  | "go"
  | "maven"
  | "gradle"
  | "composer"
  | "bundler"
  | "nuget"
  | "cargo";

export type PackageFramework =
  | "nextjs"
  | "vite_spa"
  | "cra_spa"
  | "angular_spa"
  | "vue_spa"
  | "svelte_spa"
  | "express"
  | "nestjs"
  | "fastapi"
  | "django"
  | "flask"
  | "go_api"
  | "spring_boot"
  | "laravel"
  | "rails"
  | "aspnet_core"
  | "axum"
  | "actix_web"
  | "rocket"
  | "unknown";

export interface PackageRecord {
  root_dir: string;
  ecosystem: PackageEcosystem;
  framework: PackageFramework;
  is_test?: boolean;
}

export interface Engine2DependencyRecord {
  name: string;
  version: string;
  ecosystem: PackageEcosystem;
  is_direct: boolean;
  nested_under?: string;
}

export interface AdapterEnvVarOccurrence {
  name: string;
  start_line?: number;
}

export type TypeRelationKind =
  | "extends"
  | "implements"
  | "includes_concern"
  | "trait_impl";

export interface ExtractedTypeRelation {
  child_symbol_id: string;
  parent_ref: string;
  relation: TypeRelationKind;
  file_path: string;
  start_line: number;
}

export type ValueAliasKind =
  | "type_alias"
  | "const_binding"
  | "di_binding"
  | "middleware_alias";

export interface ExtractedValueAlias {
  symbol_id: string;
  file_path: string;
  name: string;
  exported: boolean;
  kind: ValueAliasKind;
  target_refs: string[];
  auth_primitive?: string;
  has_cred_read?: boolean;
  has_unauth_outcome?: boolean;
  start_line: number;
}

export type AutoloadConvention =
  | "zeitwerk"
  | "psr4"
  | "jvm"
  | "clr"
  | "rust_mod";

export interface ExtractedNamespaceDecl {
  package_or_namespace: string;
  autoload_convention?: AutoloadConvention;
}

export interface SymbolAuthFact {
  symbol_id: string;
  auth_primitive?: string;
  has_cred_read?: boolean;
  has_unauth_outcome?: boolean;
  dep_refs?: string[];
}

export interface AdapterWorkspaceContext {
  symbolIndex?: import("../symbols/workspace-symbol-index.js").WorkspaceSymbolIndex;
  config?: import("../config.js").Engine1Config;
  unresolvedImports?: readonly import("../cache.js").UnresolvedImportRow[];
}

export interface AdapterFileResult {
  symbols: ExtractedSymbol[];
  imports: ExtractedImport[];
  exports: ExtractedExport[];
  call_sites: ExtractedCallSite[];
  type_relations?: ExtractedTypeRelation[];
  value_aliases?: ExtractedValueAlias[];
  namespace_decl?: ExtractedNamespaceDecl;
  symbol_auth_facts?: SymbolAuthFact[];
  entryPoints: RouteEntryPoint[];
  envVars: AdapterEnvVarOccurrence[];
  dynamicEnvLookups: DynamicEnvLookup[];
  externalSdkCalls: ExternalSdkCall[];
  sqlTables: SqlTable[];
  sqlPolicies: SqlPolicy[];
  directDbOperations: DirectDbOperation[];
  directives: DirectiveKind[];
  hasMultipart: boolean;
  hasRealtime: boolean;
}

export interface RepoFileInput {
  path: string;
  absPath: string;
  readContent: () => string;
}

export interface AdapterManifestResult {
  packages: PackageRecord[];
  dependencies: Engine2DependencyRecord[];
  warnings?: MapWarning[];
}

export interface AdapterWorkspaceFile {
  path: string;
  source: string;
  tree: Tree;
  language: SupportedLanguage;
}

export interface LanguageAdapter {
  readonly id: string;
  readonly languages: readonly SupportedLanguage[];
  readonly extensions: readonly string[];
  /**
   * When true, `compileCodebaseMap` uses the adapter's per-file and
   * workspace-level results as the authoritative extractor for this language
   * (used by Python, Go, Java, C#, PHP, Ruby, Rust adapters).
   * When false (JS/TS wrapper), existing Engine 1 JS/TS/SQL extractors remain
   * wrapped without rewriting, while the adapter enriches directives,
   * manifests, multipart/realtime signals, etc.
   */
  readonly authoritativeExtractor?: boolean;
  /**
   * When true, routes in this language with `guards.length === 0` and zero
   * unresolved wrappers/middlewares/superclasses/global filters are emitted as
   * `guard_status: "verified_none"`. Kept false until the language's dedicated
   * Phase C route + guard oracle passes at >= 99%.
   */
  readonly supportsVerifiedNoneGuards?: boolean;
  parseFile(
    ast: Tree | null,
    source: string,
    filePath: string,
    options?: { language?: SupportedLanguage; hasRealtimeOverride?: boolean },
  ): AdapterFileResult | Promise<AdapterFileResult>;
  parseManifests(
    repoFiles: readonly RepoFileInput[],
  ): AdapterManifestResult | Promise<AdapterManifestResult>;
  extractWorkspaceRoutes?(
    files: readonly AdapterWorkspaceFile[],
    repoFiles?: readonly RepoFileInput[],
    context?: AdapterWorkspaceContext,
  ): RouteEntryPoint[];
}

export function emptyAdapterFileResult(): AdapterFileResult {
  return {
    symbols: [],
    imports: [],
    exports: [],
    call_sites: [],
    entryPoints: [],
    envVars: [],
    dynamicEnvLookups: [],
    externalSdkCalls: [],
    sqlTables: [],
    sqlPolicies: [],
    directDbOperations: [],
    directives: [],
    hasMultipart: false,
    hasRealtime: false,
  };
}

/**
 * Joins a route prefix and path segment into a clean canonical POSIX route path
 * starting with `/` and without trailing slashes (except root `/`).
 */
export function joinRoutePath(prefix: string, routePath: string): string {
  const parts = [prefix, routePath]
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== "/");
  if (parts.length === 0) return "/";
  const joined = parts
    .map((p) => p.replace(/^\/+|\/+$/g, ""))
    .filter(Boolean)
    .join("/");
  return joined.length === 0 ? "/" : "/" + joined;
}

/**
 * Normalizes dynamic route parameters into canonical `{name}` format for
 * non-JS/TS languages (Python, Go, Java, C#, PHP, Ruby, Rust).
 *
 * IMPORTANT (Override #1): NEVER call this on JS/TS routes (`:id`, `[id]`,
 * `[...nextauth]` MUST keep their original syntax).
 */
export function normalizeNonJsRouteParams(rawPath: string): string {
  let p = rawPath.trim();
  if (!p) return "/";

  // Strip regex anchors from Django re_path / Rails regex paths
  if (p.startsWith("^")) p = p.slice(1);
  if (p.endsWith("$")) p = p.slice(0, -1);

  // Convert Python/Django regex named groups `(?P<name>...)` -> `{name}`
  p = p.replace(/\(\?P<([A-Za-z_][A-Za-z0-9_]*)>[^)]*\)/g, "{$1}");

  // Convert Flask/Django/Rocket angle-bracket params `<int:id>`, `<uuid:pk>`, `<path..>`, `<id?>`, `<id>` -> `{id}`, `{pk}`, `{path}`
  p = p.replace(
    /<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)(?:\.\.|\?)?>/g,
    "{$1}",
  );

  // Convert typed/optional brace params `{id:int}`, `{id?}`, `{*path}`, `{id:regex(...)}` -> `{id}`, `{path}`
  p = p.replace(/\{\*?([A-Za-z_][A-Za-z0-9_]*)(?:[?:][^}]*)?\}/g, "{$1}");

  // Split by `/` to safely normalize `:param` / `*param` segments (Gin, Echo, Fiber, Rails, Axum)
  const segments = p
    .split("/")
    .map((seg) => {
      if (!seg) return "";
      if (seg.startsWith(":") && seg.length > 1) {
        const clean = seg.slice(1).replace(/[?*+]+$/, "").split("(")[0] ?? "";
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(clean)) {
          return `{${clean}}`;
        }
      }
      if (seg.startsWith("*") && seg.length > 1) {
        const clean = seg.slice(1).replace(/[?*+]+$/, "");
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(clean)) {
          return `{${clean}}`;
        }
      }
      return seg;
    })
    .filter(Boolean);

  return segments.length === 0 ? "/" : "/" + segments.join("/");
}
