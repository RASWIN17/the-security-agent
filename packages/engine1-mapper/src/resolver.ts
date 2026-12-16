import fs from "node:fs";
import { builtinModules } from "node:module";
import path from "node:path";
import { ResolverFactory } from "oxc-resolver";
import {
  openMapCache,
  type FileEdgeRow,
  type ImportAliasRow,
  type MapCache,
  type UnresolvedImportReason,
  type UnresolvedImportRow,
} from "./cache.js";
import type { Engine1Config, ExcludedEntry } from "./config.js";
import {
  extractFileSymbols,
  type ExtractedCallSite,
  type ExtractedFactoryBinding,
  type ExtractedFactoryInfo,
  type ExtractedImport,
  type ExtractedTargetRef,
  type FileParseResult,
} from "./extractors/symbols.js";
import {
  createWorkspaceJail,
  JailEscapeError,
  type WorkspaceJail,
} from "./jail.js";
import {
  CodeParser,
  createCodeParser,
  detectLanguage,
  type SupportedLanguage,
} from "./parser.js";
import { normalizeLF, sortUtf8, toPosix, utf8Compare } from "./utils/determinism.js";
import {
  extractViteAliasesForWorkspace,
  type ViteAliasEntry,
} from "./vite-aliases.js";
import {
  walkWorkspace,
  type SkippedFile,
  type WalkedFile,
} from "./walker.js";

export interface OpaqueEdge {
  src_path: string;
  kind: "dynamic_import" | "dynamic_require";
  specifier: string | null;
  raw_expression: string;
  resolved_target: string | null;
  start_line: number;
  start_col: number;
}

export type CallEdgeConfidence = "resolved" | "heuristic" | "ambiguous";

export interface CallEdge {
  caller_symbol_id: string;
  callee_symbol_id: string;
  src_path: string;
  dst_path: string;
  call_expression: string;
  start_line: number;
  start_col: number;
  resolution?: "exact" | "over_approx";
  confidence?: CallEdgeConfidence;
}

export interface ResolvedExportTarget {
  symbol_id: string;
  file_path: string;
  local_name: string;
}

export interface BarrelExportEntry {
  target?: ResolvedExportTarget;
  namespace_file?: string;
}

export type ModuleResolutionResult =
  | { status: "resolved"; dstPaths: string[]; aliasTarget: string; resolvedAsModule?: boolean }
  | { status: "external"; reason: "builtin" | "stdlib" | "package" }
  | { status: "unresolved"; reason?: UnresolvedImportReason };

export interface WorkspaceGraphStats {
  total_walked_files: number;
  total_code_files: number;
  parsed_files_count: number;
  cached_files_count: number;
  cache_was_wiped: boolean;
}

export interface WorkspaceGraph {
  rootReal: string;
  resolver_config_hash: string;
  files: WalkedFile[];
  skipped_files: SkippedFile[];
  excluded: ExcludedEntry[];
  parsed_files: FileParseResult[];
  file_edges: FileEdgeRow[];
  unresolved_imports: UnresolvedImportRow[];
  import_aliases: ImportAliasRow[];
  opaque_edges: OpaqueEdge[];
  call_graph: CallEdge[];
  stats: WorkspaceGraphStats;
}

export interface BuildWorkspaceGraphOptions {
  codeParser?: CodeParser;
  engineFingerprint?: string;
  queriesDir?: string;
  config?: Engine1Config;
}

const NODE_BUILTINS: ReadonlySet<string> = (() => {
  const set = new Set<string>();
  for (const m of builtinModules) {
    set.add(m);
    if (!m.startsWith("node:")) {
      set.add(`node:${m}`);
    }
  }
  return set;
})();

const JS_TS_EXTENSIONS = [
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".json",
] as const;

const VITE_ALIAS_EXTENSIONS = [
  ...JS_TS_EXTENSIONS,
  ".vue",
  ".svelte",
] as const;

interface ParsedPackageJson {
  dirPosix: string;
  name: string | null;
  main: string | null;
  module: string | null;
  exportsField: unknown;
  declaredDeps: Map<string, string>;
}

function stripQueryAndFragment(specifier: string): string {
  const qIdx = specifier.indexOf("?");
  // Preserve `#subpath` imports when `#` is at index 0
  const hIdx = specifier.indexOf("#", 1);
  let end = specifier.length;
  if (qIdx > 0 && qIdx < end) end = qIdx;
  if (hIdx > 0 && hIdx < end) end = hIdx;
  return specifier.slice(0, end);
}

/**
 * Parses an exact npm package root from a bare JS/TS module specifier.
 * Returns `null` for relative, absolute, `#subpath`, `~`, URL/protocol,
 * and non-scoped `@/` specifiers. Never performs prefix matching.
 */
export function parseNpmPackageName(
  specifier: string,
): { pkgName: string; subpath: string } | null {
  if (!specifier) return null;
  if (
    specifier.startsWith(".") ||
    specifier.startsWith("/") ||
    specifier.startsWith("#") ||
    specifier.startsWith("~")
  ) {
    return null;
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(specifier)) {
    return null;
  }
  if (specifier.startsWith("@")) {
    const parts = specifier.split("/");
    if (parts.length < 2 || !parts[0] || !parts[1] || parts[0].length < 2) {
      return null;
    }
    const scope = parts[0];
    const name = parts[1];
    if (!/^@[a-zA-Z0-9._-]+$/.test(scope) || !/^[a-zA-Z0-9._-]+$/.test(name)) {
      return null;
    }
    return {
      pkgName: `${scope}/${name}`,
      subpath: parts.slice(2).join("/"),
    };
  }
  const slashIdx = specifier.indexOf("/");
  const pkgName = slashIdx === -1 ? specifier : specifier.slice(0, slashIdx);
  if (!/^[a-zA-Z0-9._-]+$/.test(pkgName)) {
    return null;
  }
  return {
    pkgName,
    subpath: slashIdx === -1 ? "" : specifier.slice(slashIdx + 1),
  };
}

function toDefinitelyTypedName(pkgName: string): string {
  if (pkgName.startsWith("@")) {
    return `@types/${pkgName.slice(1).replace("/", "__")}`;
  }
  return `@types/${pkgName}`;
}

function stripJsonCommentsAndTrailingCommas(text: string): string {
  let out = "";
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      while (i < text.length && text[i] !== "\n") {
        i++;
      }
      if (i < text.length) out += "\n";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) {
        i++;
      }
      i++;
      continue;
    }
    out += ch;
  }
  // Remove trailing commas before `}` or `]` outside strings
  let cleaned = "";
  inString = false;
  escaped = false;
  for (let i = 0; i < out.length; i++) {
    const ch = out[i]!;
    if (inString) {
      cleaned += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < out.length && /\s/.test(out[j]!)) j++;
      if (out[j] === "}" || out[j] === "]") {
        continue;
      }
    }
    cleaned += ch;
  }
  return cleaned;
}

function matchesTsconfigPathPattern(specifier: string, pattern: string): boolean {
  if (pattern === "*") return false;
  const starIdx = pattern.indexOf("*");
  if (starIdx === -1) {
    return specifier === pattern;
  }
  const prefix = pattern.slice(0, starIdx);
  const suffix = pattern.slice(starIdx + 1);
  if (prefix.length === 0 && suffix.length === 0) return false;
  return (
    specifier.length >= prefix.length + suffix.length &&
    specifier.startsWith(prefix) &&
    specifier.endsWith(suffix)
  );
}

function parsePackageJsonManifest(
  relPath: string,
  content: string,
): ParsedPackageJson | null {
  let doc: unknown;
  try {
    doc = JSON.parse(normalizeLF(content));
  } catch {
    return null;
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return null;
  }
  const rec = doc as Record<string, unknown>;
  const declaredDeps = new Map<string, string>();
  const sections = [
    "optionalDependencies",
    "peerDependencies",
    "devDependencies",
    "dependencies",
  ] as const;
  for (const sec of sections) {
    const block = rec[sec];
    if (!block || typeof block !== "object" || Array.isArray(block)) continue;
    for (const [k, v] of Object.entries(block as Record<string, unknown>)) {
      if (typeof v === "string") {
        declaredDeps.set(k, v);
      }
    }
  }
  return {
    dirPosix: dirnamePosix(relPath),
    name: typeof rec["name"] === "string" && rec["name"].trim() ? rec["name"].trim() : null,
    main: typeof rec["main"] === "string" && rec["main"].trim() ? rec["main"].trim() : null,
    module:
      typeof rec["module"] === "string" && rec["module"].trim()
        ? rec["module"].trim()
        : null,
    exportsField: rec["exports"],
    declaredDeps,
  };
}

function extractExportEntryStrings(exportsField: unknown, subpath: string): string[] {
  const out: string[] = [];
  const collectTarget = (val: unknown): void => {
    if (typeof val === "string") {
      out.push(val);
    } else if (Array.isArray(val)) {
      for (const item of val) collectTarget(item);
    } else if (val && typeof val === "object") {
      const obj = val as Record<string, unknown>;
      for (const cond of ["types", "import", "module", "require", "node", "default"]) {
        if (cond in obj) collectTarget(obj[cond]);
      }
    }
  };

  if (typeof exportsField === "string") {
    if (!subpath) out.push(exportsField);
    return out;
  }
  if (!exportsField || typeof exportsField !== "object" || Array.isArray(exportsField)) {
    return out;
  }
  const obj = exportsField as Record<string, unknown>;
  const targetKey = subpath ? `./${subpath}` : ".";
  if (targetKey in obj) {
    collectTarget(obj[targetKey]);
  } else if (!subpath && !Object.keys(obj).some((k) => k.startsWith("."))) {
    collectTarget(obj);
  }
  return out;
}

const PYTHON_STDLIB_MODULES = new Set([
  "abc", "argparse", "array", "ast", "asyncio", "base64", "bisect", "builtins",
  "calendar", "cmath", "codecs", "collections", "colorsys", "concurrent",
  "configparser", "contextlib", "contextvars", "copy", "csv", "ctypes",
  "dataclasses", "datetime", "decimal", "difflib", "dis", "email", "enum",
  "errno", "faulthandler", "fcntl", "filecmp", "fileinput", "fnmatch",
  "fractions", "ftplib", "functools", "gc", "getopt", "getpass", "gettext",
  "glob", "graphlib", "gzip", "hashlib", "heapq", "hmac", "html", "http",
  "imaplib", "importlib", "inspect", "io", "ipaddress", "itertools", "json",
  "keyword", "linecache", "locale", "logging", "lzma", "marshal", "math",
  "mimetypes", "mmap", "multiprocessing", "netrc", "numbers", "operator", "os",
  "pathlib", "pdb", "pickle", "pkgutil", "platform", "plistlib", "poplib",
  "posixpath", "pprint", "profile", "pstats", "queue", "quopri", "random", "re",
  "readline", "reprlib", "resource", "rlcompleter", "runpy", "sched", "secrets",
  "select", "selectors", "shelve", "shlex", "shutil", "signal", "site",
  "smtplib", "socket", "socketserver", "sqlite3", "ssl", "stat", "statistics",
  "string", "struct", "subprocess", "sys", "sysconfig", "syslog", "tarfile",
  "tempfile", "termios", "test", "textwrap", "threading", "time", "timeit",
  "tkinter", "token", "tokenize", "tomllib", "trace", "traceback", "tracemalloc",
  "tty", "turtle", "types", "typing", "unicodedata", "unittest", "urllib",
  "uuid", "venv", "warnings", "wave", "weakref", "webbrowser", "winreg",
  "winsound", "wsgiref", "xml", "xmlrpc", "zipapp", "zipfile", "zipimport",
  "zlib", "zoneinfo", "__future__",
]);

const PYPI_IMPORT_MODULE_ALIASES: Readonly<Record<string, readonly string[]>> = {
  pyjwt: ["jwt"],
  python_jose: ["jose"],
  pillow: ["pil"],
  pyyaml: ["yaml"],
  ruamel_yaml: ["ruamel"],
  beautifulsoup4: ["bs4"],
  python_multipart: ["multipart"],
  scikit_learn: ["sklearn"],
  opencv_python: ["cv2"],
  opencv_python_headless: ["cv2"],
  python_dotenv: ["dotenv"],
  pycryptodome: ["crypto", "cryptodome"],
  pycryptodomex: ["cryptodome"],
  psycopg2_binary: ["psycopg2"],
  psycopg_binary: ["psycopg"],
  attrs: ["attr"],
  google_generativeai: ["google"],
  google_genai: ["google"],
  google_auth: ["google"],
  pydantic_core: ["pydantic_core"],
};

function addNormalizedPyPkg(set: Set<string>, rawName: string): void {
  const norm = rawName.trim().toLowerCase().replace(/[-_.]+/g, "_");
  if (!norm) return;
  set.add(norm);
  const aliases = PYPI_IMPORT_MODULE_ALIASES[norm];
  if (aliases) {
    for (const a of aliases) set.add(a);
  }
}

function collectPythonExternalPackages(relPath: string, content: string, out: Set<string>): void {
  const base = path.posix.basename(relPath).toLowerCase();
  const lines = normalizeLF(content).split("\n");

  if (/^requirements.*\.txt$/.test(base)) {
    for (const raw of lines) {
      const line = raw.replace(/#.*$/, "").trim();
      if (!line || line.startsWith("-")) continue;
      const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(line);
      if (m?.[1]) addNormalizedPyPkg(out, m[1]);
    }
    return;
  }

  if (base === "uv.lock" || base === "poetry.lock") {
    let inPkg = false;
    for (const raw of lines) {
      const trimmed = raw.trim();
      if (trimmed === "[[package]]") {
        inPkg = true;
        continue;
      }
      if (inPkg) {
        const m = /^name\s*=\s*["']([^"']+)["']/.exec(trimmed);
        if (m?.[1]) {
          addNormalizedPyPkg(out, m[1]);
          inPkg = false;
        }
      }
    }
    return;
  }

  if (base === "pyproject.toml") {
    let section = "";
    let inArrayDeps = false;
    for (const raw of lines) {
      const line = raw.replace(/#.*$/, "").trim();
      if (!line) continue;
      if (line.startsWith("[") && line.endsWith("]")) {
        section = line.slice(1, -1).trim();
        inArrayDeps = false;
        continue;
      }
      if (
        /^(?:dependencies|dev|optional-dependencies)\s*=\s*\[/.test(line) ||
        (section.startsWith("project.optional-dependencies") && line.includes("[")) ||
        (section === "dependency-groups" && line.includes("["))
      ) {
        for (const qm of line.matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*)/g)) {
          if (qm[1]) addNormalizedPyPkg(out, qm[1]);
        }
        inArrayDeps = !line.includes("]");
        continue;
      }
      if (inArrayDeps) {
        for (const qm of line.matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*)/g)) {
          if (qm[1]) addNormalizedPyPkg(out, qm[1]);
        }
        if (line.includes("]")) inArrayDeps = false;
        continue;
      }
      if (section === "tool.poetry.dependencies" || section.startsWith("tool.poetry.group.")) {
        const km = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=/.exec(line);
        if (km?.[1] && km[1].toLowerCase() !== "python") {
          addNormalizedPyPkg(out, km[1]);
        }
      }
    }
  }
}

interface GoModuleInfo {
  modulePath: string;
  dirPosix: string;
  replaces: Map<string, string>; // oldModulePath -> target dirPosix inside root
}

function joinPosix(dir: string, rel: string): string {
  if (!dir || dir === ".") return rel;
  if (!rel || rel === ".") return dir;
  return `${dir}/${rel}`;
}

function dirnamePosix(p: string): string {
  const dir = path.posix.dirname(p);
  return dir === "." ? "" : dir;
}

function parseGoModFile(
  goModRelPosix: string,
  content: string,
  rootReal: string,
): GoModuleInfo | null {
  const dirPosix = dirnamePosix(goModRelPosix);
  const lines = normalizeLF(content).split("\n");
  let modulePath: string | null = null;
  const replaces = new Map<string, string>();
  let inReplaceBlock = false;

  for (const rawLine of lines) {
    const commentIdx = rawLine.indexOf("//");
    const line = (commentIdx >= 0 ? rawLine.slice(0, commentIdx) : rawLine).trim();
    if (!line) continue;

    if (line.startsWith("module ")) {
      const rest = line.slice("module ".length).trim();
      modulePath = rest.replace(/^"|"$/g, "");
      continue;
    }

    if (line === "replace (" || line.startsWith("replace (")) {
      inReplaceBlock = true;
      continue;
    }
    if (inReplaceBlock && line === ")") {
      inReplaceBlock = false;
      continue;
    }

    const replaceBody = inReplaceBlock
      ? line
      : line.startsWith("replace ")
        ? line.slice("replace ".length).trim()
        : null;

    if (replaceBody) {
      const arrowIdx = replaceBody.indexOf("=>");
      if (arrowIdx > 0) {
        const lhs = replaceBody.slice(0, arrowIdx).trim().split(/\s+/)[0];
        const rhs = replaceBody.slice(arrowIdx + 2).trim().split(/\s+/)[0];
        if (lhs && rhs && (rhs.startsWith("./") || rhs.startsWith("../"))) {
          const baseAbs = path.resolve(rootReal, dirPosix);
          const targetAbs = path.resolve(baseAbs, rhs);
          const relFromRoot = toPosix(path.relative(rootReal, targetAbs));
          if (!relFromRoot.startsWith("..") && !path.isAbsolute(relFromRoot)) {
            replaces.set(lhs, relFromRoot === "." ? "" : relFromRoot);
          }
        }
      }
    }
  }

  if (!modulePath) return null;
  return { modulePath, dirPosix, replaces };
}

export interface WorkspaceResolverOptions {
  viteAliasesByDir?: ReadonlyMap<string, readonly ViteAliasEntry[]>;
}

/**
 * Multi-language module resolver:
 * - JS/TS/TSX via `oxc-resolver` with nearest in-jail `tsconfig.json`/`jsconfig.json`
 * - Python native relative and search-root package resolution
 * - Go native `go.mod` module & package-directory resolution
 */
export class WorkspaceResolver {
  private readonly jail: WorkspaceJail;
  private readonly workspaceFileSet: Set<string>;
  private readonly nearestTsconfigCache = new Map<string, string | null>();
  private readonly tsconfigPathsCache = new Map<string, string[]>();
  private readonly oxcResolvers = new Map<string, ResolverFactory>();
  private readonly packageJsonByDir = new Map<string, ParsedPackageJson>();
  private readonly workspacePkgByName = new Map<string, ParsedPackageJson>();
  private readonly ancestorDeclaredDepsCache = new Map<
    string,
    Map<string, { spec: string; declaringDir: string }>
  >();
  private readonly owningPackageDirCache = new Map<string, string | null>();
  private readonly viteAliasesByDir: ReadonlyMap<string, readonly ViteAliasEntry[]>;
  private readonly ancestorViteAliasesCache = new Map<string, readonly ViteAliasEntry[]>();
  private manifestCacheHits = 0;
  private manifestCacheMisses = 0;
  private readonly pythonSearchRoots: string[];
  private readonly pythonExternalPkgs: Set<string>;
  private readonly goModules: GoModuleInfo[];
  private readonly goFilesByDir = new Map<string, string[]>();

  constructor(
    jail: WorkspaceJail,
    walkedFiles: readonly WalkedFile[],
    options: WorkspaceResolverOptions = {},
  ) {
    this.jail = jail;
    this.workspaceFileSet = new Set(walkedFiles.map((f) => f.path));
    this.viteAliasesByDir = options.viteAliasesByDir ?? new Map();

    // Discover Python search roots (repo root, `src`, plus any `pyproject.toml` dirs and their `src/`)
    // and declared PyPI external packages (so third-party imports resolve as external, not unresolved).
    const pyRoots = new Set<string>(["", "src"]);
    const pyExternalPkgs = new Set<string>();
    const goMods: GoModuleInfo[] = [];

    for (const f of walkedFiles) {
      const base = path.posix.basename(f.path);
      const baseLower = base.toLowerCase();
      if (base === "package.json") {
        try {
          const text = fs.readFileSync(f.absPath, "utf8");
          const parsedPkg = parsePackageJsonManifest(f.path, text);
          if (parsedPkg) {
            this.packageJsonByDir.set(parsedPkg.dirPosix, parsedPkg);
            if (parsedPkg.name && !this.workspacePkgByName.has(parsedPkg.name)) {
              this.workspacePkgByName.set(parsedPkg.name, parsedPkg);
            }
          }
        } catch {
          // ignore unreadable package.json
        }
      } else if (
        baseLower === "pyproject.toml" ||
        baseLower === "uv.lock" ||
        baseLower === "poetry.lock" ||
        /^requirements.*\.txt$/.test(baseLower)
      ) {
        if (baseLower === "pyproject.toml") {
          const dir = dirnamePosix(f.path);
          pyRoots.add(dir);
          pyRoots.add(joinPosix(dir, "src"));
        }
        try {
          const text = fs.readFileSync(f.absPath, "utf8");
          collectPythonExternalPackages(f.path, text, pyExternalPkgs);
        } catch {
          // ignore unreadable Python manifest
        }
      } else if (base === "go.mod") {
        try {
          const text = fs.readFileSync(f.absPath, "utf8");
          const mod = parseGoModFile(f.path, text, jail.rootReal);
          if (mod) {
            goMods.push(mod);
          }
        } catch {
          // ignore unreadable go.mod
        }
      } else if (f.path.endsWith(".go") && !f.path.endsWith("_test.go")) {
        const dir = dirnamePosix(f.path);
        let list = this.goFilesByDir.get(dir);
        if (!list) {
          list = [];
          this.goFilesByDir.set(dir, list);
        }
        list.push(f.path);
      }
    }

    for (const [dir, list] of this.goFilesByDir.entries()) {
      this.goFilesByDir.set(dir, sortUtf8(list));
    }

    this.pythonSearchRoots = sortUtf8([...pyRoots]);
    this.pythonExternalPkgs = pyExternalPkgs;
    // Longest modulePath first for monorepo nested go.mod precedence
    this.goModules = goMods.sort(
      (a, b) =>
        b.modulePath.length - a.modulePath.length ||
        utf8Compare(a.dirPosix, b.dirPosix),
    );
  }

  /**
   * Finds the nearest `tsconfig.json` (or `jsconfig.json`) walking upward from
   * `dirAbs`, strictly bounded at `jail.rootReal`.
   */
  public findNearestTsconfig(dirAbs: string): string | null {
    const normDir = path.resolve(dirAbs);
    if (this.nearestTsconfigCache.has(normDir)) {
      return this.nearestTsconfigCache.get(normDir) ?? null;
    }

    const rootNorm =
      process.platform === "win32"
        ? this.jail.rootReal.toLowerCase()
        : this.jail.rootReal;

    const visitedDirs: string[] = [];
    let current = normDir;
    let found: string | null = null;

    for (;;) {
      const curCmp =
        process.platform === "win32" ? current.toLowerCase() : current;
      const rootPrefix = rootNorm.endsWith(path.sep)
        ? rootNorm
        : rootNorm + path.sep;
      if (curCmp !== rootNorm && !curCmp.startsWith(rootPrefix)) {
        break;
      }

      if (this.nearestTsconfigCache.has(current)) {
        found = this.nearestTsconfigCache.get(current) ?? null;
        break;
      }

      visitedDirs.push(current);

      const tsconfigCandidate = path.join(current, "tsconfig.json");
      if (fs.existsSync(tsconfigCandidate)) {
        try {
          found = this.jail.assertExistingInsideJail(tsconfigCandidate);
          break;
        } catch {
          // Outside jail symlink — ignore
        }
      }

      const jsconfigCandidate = path.join(current, "jsconfig.json");
      if (fs.existsSync(jsconfigCandidate)) {
        try {
          found = this.jail.assertExistingInsideJail(jsconfigCandidate);
          break;
        } catch {
          // Outside jail symlink — ignore
        }
      }

      if (curCmp === rootNorm) {
        break;
      }
      const parent = path.dirname(current);
      if (parent === current) {
        break;
      }
      current = parent;
    }

    for (const d of visitedDirs) {
      this.nearestTsconfigCache.set(d, found);
    }
    return found;
  }

  private getOxcResolver(tsconfigPath: string | null): ResolverFactory {
    const key = tsconfigPath ?? "__NO_TSCONFIG__";
    let factory = this.oxcResolvers.get(key);
    if (!factory) {
      factory = new ResolverFactory({
        ...(tsconfigPath
          ? { tsconfig: { configFile: tsconfigPath, references: "auto" } }
          : {}),
        extensions: [
          ".ts",
          ".tsx",
          ".mts",
          ".cts",
          ".js",
          ".jsx",
          ".mjs",
          ".cjs",
          ".json",
        ],
        extensionAlias: {
          ".js": [".ts", ".tsx", ".js", ".jsx"],
          ".jsx": [".tsx", ".jsx"],
          ".mjs": [".mts", ".mjs"],
          ".cjs": [".cts", ".cjs"],
        },
        conditionNames: ["types", "import", "require", "node", "default"],
        mainFields: ["types", "module", "main"],
        exportsFields: [["exports"]],
        importsFields: [["imports"]],
        builtinModules: true,
        nodePath: false,
        symlinks: true,
      });
      this.oxcResolvers.set(key, factory);
    }
    return factory;
  }

  public getManifestCacheStats(): {
    hits: number;
    misses: number;
    manifestsIndexed: number;
  } {
    return {
      hits: this.manifestCacheHits,
      misses: this.manifestCacheMisses,
      manifestsIndexed: this.packageJsonByDir.size,
    };
  }

  private getAncestorDeclaredDeps(
    dirPosix: string,
  ): Map<string, { spec: string; declaringDir: string }> {
    const cached = this.ancestorDeclaredDepsCache.get(dirPosix);
    if (cached) {
      this.manifestCacheHits++;
      return cached;
    }
    this.manifestCacheMisses++;
    const parentMerged =
      dirPosix === ""
        ? null
        : this.getAncestorDeclaredDeps(dirnamePosix(dirPosix));
    const ownPkg = this.packageJsonByDir.get(dirPosix);
    let result: Map<string, { spec: string; declaringDir: string }>;
    if (!ownPkg && parentMerged) {
      result = parentMerged;
    } else {
      result = new Map<string, { spec: string; declaringDir: string }>(
        parentMerged ?? [],
      );
      if (ownPkg) {
        for (const [depName, depSpec] of ownPkg.declaredDeps.entries()) {
          result.set(depName, { spec: depSpec, declaringDir: dirPosix });
        }
      }
    }
    this.ancestorDeclaredDepsCache.set(dirPosix, result);
    return result;
  }

  private findOwningPackageDir(dirPosix: string): string | null {
    if (this.owningPackageDirCache.has(dirPosix)) {
      return this.owningPackageDirCache.get(dirPosix) ?? null;
    }
    let found: string | null = null;
    if (this.packageJsonByDir.has(dirPosix)) {
      found = dirPosix;
    } else if (dirPosix !== "") {
      found = this.findOwningPackageDir(dirnamePosix(dirPosix));
    }
    this.owningPackageDirCache.set(dirPosix, found);
    return found;
  }

  private getTsconfigPathsPatterns(tsconfigPath: string): string[] {
    const cached = this.tsconfigPathsCache.get(tsconfigPath);
    if (cached) return cached;

    const patterns = new Set<string>();
    const visited = new Set<string>();

    const collect = (cfgAbs: string): void => {
      let safeCfg: string;
      try {
        safeCfg = this.jail.assertExistingInsideJail(cfgAbs);
      } catch {
        return;
      }
      if (visited.has(safeCfg)) return;
      visited.add(safeCfg);

      let raw: string;
      try {
        raw = fs.readFileSync(safeCfg, "utf8");
      } catch {
        return;
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(stripJsonCommentsAndTrailingCommas(normalizeLF(raw)));
      } catch {
        return;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return;
      }
      const rec = parsed as Record<string, unknown>;
      const cfgDir = path.dirname(safeCfg);

      const compilerOptions = rec["compilerOptions"];
      if (
        compilerOptions &&
        typeof compilerOptions === "object" &&
        !Array.isArray(compilerOptions)
      ) {
        const pathsObj = (compilerOptions as Record<string, unknown>)["paths"];
        if (pathsObj && typeof pathsObj === "object" && !Array.isArray(pathsObj)) {
          for (const key of Object.keys(pathsObj as Record<string, unknown>)) {
            if (key && key !== "*") {
              patterns.add(key);
            }
          }
        }
      }

      const resolveRelConfig = (relRef: string): string | null => {
        if (!relRef.startsWith(".") && !relRef.startsWith("/")) return null;
        const absBase = path.resolve(cfgDir, relRef);
        const candidates = [
          absBase,
          `${absBase}.json`,
          path.join(absBase, "tsconfig.json"),
        ];
        for (const c of candidates) {
          if (fs.existsSync(c)) {
            try {
              if (fs.statSync(c).isFile()) return c;
            } catch {
              // ignore
            }
          }
        }
        return null;
      };

      const ext = rec["extends"];
      if (typeof ext === "string") {
        const extTarget = resolveRelConfig(ext);
        if (extTarget) collect(extTarget);
      } else if (Array.isArray(ext)) {
        for (const item of ext) {
          if (typeof item === "string") {
            const extTarget = resolveRelConfig(item);
            if (extTarget) collect(extTarget);
          }
        }
      }

      const refs = rec["references"];
      if (Array.isArray(refs)) {
        for (const ref of refs) {
          if (ref && typeof ref === "object" && !Array.isArray(ref)) {
            const refPath = (ref as Record<string, unknown>)["path"];
            if (typeof refPath === "string") {
              const refTarget = resolveRelConfig(refPath);
              if (refTarget) collect(refTarget);
            }
          }
        }
      }
    };

    collect(tsconfigPath);
    const sorted = sortUtf8([...patterns]);
    this.tsconfigPathsCache.set(tsconfigPath, sorted);
    return sorted;
  }

  private tryResolveWorkspacePackageTarget(
    targetDirPosix: string,
    subpath: string,
    pkg: ParsedPackageJson | null,
  ): string | null {
    const tryCandidatePath = (relFromPkg: string): string | null => {
      const cleanRel = relFromPkg.replace(/^\.\//, "").replace(/^\/+/, "");
      const joined = joinPosix(targetDirPosix, cleanRel);
      const candidates: string[] = [];
      if (joined) {
        candidates.push(joined);
        // Handle TypeScript `.js` -> `.ts`/`.tsx` extension alias in package main/exports
        if (joined.endsWith(".js")) {
          const stem = joined.slice(0, -3);
          candidates.push(`${stem}.ts`, `${stem}.tsx`);
        }
        for (const ext of JS_TS_EXTENSIONS) {
          candidates.push(`${joined}${ext}`);
        }
        for (const ext of JS_TS_EXTENSIONS) {
          candidates.push(`${joined}/index${ext}`);
        }
      } else {
        for (const ext of JS_TS_EXTENSIONS) {
          candidates.push(`index${ext}`);
        }
      }
      for (const c of candidates) {
        if (this.workspaceFileSet.has(c)) {
          try {
            const resolvedInside = this.jail.assertExistingInsideJail(c);
            return toPosix(path.relative(this.jail.rootReal, resolvedInside));
          } catch {
            // Outside jail
          }
        }
      }
      return null;
    };

    if (pkg?.exportsField !== undefined) {
      for (const entry of extractExportEntryStrings(pkg.exportsField, subpath)) {
        const hit = tryCandidatePath(entry);
        if (hit) return hit;
      }
    }

    if (subpath) {
      const direct = tryCandidatePath(subpath);
      if (direct) return direct;
      const underSrc = tryCandidatePath(`src/${subpath}`);
      if (underSrc) return underSrc;
      return null;
    }

    if (pkg?.module) {
      const hit = tryCandidatePath(pkg.module);
      if (hit) return hit;
    }
    if (pkg?.main) {
      const hit = tryCandidatePath(pkg.main);
      if (hit) return hit;
    }
    for (const fallback of ["src/index", "index"]) {
      const hit = tryCandidatePath(fallback);
      if (hit) return hit;
    }
    return null;
  }

  private getAncestorViteAliases(dirPosix: string): readonly ViteAliasEntry[] {
    if (this.viteAliasesByDir.size === 0) return [];
    const cached = this.ancestorViteAliasesCache.get(dirPosix);
    if (cached) return cached;

    const parentAliases =
      dirPosix === "" ? [] : this.getAncestorViteAliases(dirnamePosix(dirPosix));
    const ownAliases = this.viteAliasesByDir.get(dirPosix);
    let result: readonly ViteAliasEntry[];
    if (!ownAliases || ownAliases.length === 0) {
      result = parentAliases;
    } else if (parentAliases.length === 0) {
      result = ownAliases;
    } else {
      const merged = new Map<string, string>();
      for (const a of parentAliases) merged.set(a.find, a.targetPosix);
      for (const a of ownAliases) merged.set(a.find, a.targetPosix);
      result = [...merged.entries()]
        .map(([find, targetPosix]) => ({ find, targetPosix }))
        .sort(
          (a, b) =>
            b.find.length - a.find.length || utf8Compare(a.find, b.find),
        );
    }
    this.ancestorViteAliasesCache.set(dirPosix, result);
    return result;
  }

  private tryResolveLocalAliasTarget(targetPosix: string): string | null {
    const clean = targetPosix.replace(/^\.\//, "").replace(/^\/+/, "");
    if (!clean) return null;
    const candidates: string[] = [clean];
    if (clean.endsWith(".js") || clean.endsWith(".mjs") || clean.endsWith(".cjs")) {
      const stem = clean.replace(/\.[mc]?js$/, "");
      candidates.push(`${stem}.ts`, `${stem}.tsx`, `${stem}.mts`, `${stem}.cts`);
    }
    for (const ext of VITE_ALIAS_EXTENSIONS) {
      candidates.push(`${clean}${ext}`);
    }
    for (const ext of VITE_ALIAS_EXTENSIONS) {
      candidates.push(`${clean}/index${ext}`);
    }

    for (const c of candidates) {
      if (this.workspaceFileSet.has(c)) {
        try {
          const resolvedInside = this.jail.assertExistingInsideJail(c);
          return toPosix(path.relative(this.jail.rootReal, resolvedInside));
        } catch {
          // Outside jail
        }
      }
    }
    // Check on-disk in-jail files (e.g. static assets or files skipped due to size/minification)
    for (const c of candidates) {
      const abs = path.resolve(this.jail.rootReal, c);
      if (!fs.existsSync(abs)) continue;
      try {
        const resolvedInside = this.jail.assertExistingInsideJail(abs);
        if (fs.statSync(resolvedInside).isFile()) {
          return toPosix(path.relative(this.jail.rootReal, resolvedInside));
        }
      } catch {
        // Outside jail
      }
    }
    return null;
  }

  public resolveImport(
    srcRelPosix: string,
    language: SupportedLanguage,
    imp: ExtractedImport,
  ): ModuleResolutionResult {
    if (!imp.specifier) {
      return { status: "unresolved", reason: "unresolved" };
    }

    if (
      language === "typescript" ||
      language === "tsx" ||
      language === "javascript"
    ) {
      return this.resolveJsTs(srcRelPosix, imp.specifier, imp.is_type_only);
    }
    if (language === "python") {
      return this.resolvePython(srcRelPosix, imp.specifier, imp.imported_name);
    }
    if (language === "go") {
      return this.resolveGo(srcRelPosix, imp.specifier);
    }
    return { status: "unresolved", reason: "unresolved" };
  }

  private resolveJsTs(
    srcRelPosix: string,
    specifier: string,
    isTypeOnly: boolean,
  ): ModuleResolutionResult {
    const absFile = path.resolve(this.jail.rootReal, srcRelPosix);
    const absDir = path.dirname(absFile);
    const nearestTsconfig = this.findNearestTsconfig(absDir);
    const resolver = this.getOxcResolver(nearestTsconfig);
    const result = resolver.sync(absDir, specifier);

    if (result.builtin) {
      return { status: "external", reason: "builtin" };
    }

    if (result.path) {
      let candidatePath = result.path;
      const qIdx = candidatePath.search(/[?#]/);
      if (qIdx > 0 && !fs.existsSync(candidatePath)) {
        // Vite/Webpack query or fragment imports (`./file?raw`, `./icon.svg?react`)
        candidatePath = candidatePath.slice(0, qIdx);
      }

      let resolvedInside: string;
      try {
        resolvedInside = this.jail.assertExistingInsideJail(candidatePath);
      } catch (err) {
        const code =
          err && typeof err === "object" && "code" in err
            ? (err as { code?: unknown }).code
            : undefined;
        if (err instanceof JailEscapeError || code === "ENOENT" || code === "ENOTDIR") {
          return { status: "unresolved", reason: "missing_local_target" };
        }
        throw err;
      }

      const relPosix = toPosix(path.relative(this.jail.rootReal, resolvedInside));
      if (relPosix.split("/").includes("node_modules")) {
        return { status: "external", reason: "package" };
      }

      return { status: "resolved", dstPaths: [relPosix], aliasTarget: relPosix };
    }

    // Fallback when `node_modules` is absent or incomplete:
    // 1. Built-in Node modules
    const cleanSpec = stripQueryAndFragment(specifier);
    if (NODE_BUILTINS.has(cleanSpec)) {
      return { status: "external", reason: "builtin" };
    }

    // 2. Relative, absolute, `#subpath`, or URL/protocol specifiers are local/special targets
    if (
      cleanSpec.startsWith(".") ||
      cleanSpec.startsWith("/") ||
      cleanSpec.startsWith("#") ||
      /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(cleanSpec)
    ) {
      return { status: "unresolved", reason: "missing_local_target" };
    }

    // 3. Check tsconfig/jsconfig `paths` aliases BEFORE declared-dependency check
    if (nearestTsconfig) {
      const patterns = this.getTsconfigPathsPatterns(nearestTsconfig);
      for (const pat of patterns) {
        if (matchesTsconfigPathPattern(cleanSpec, pat)) {
          return { status: "unresolved", reason: "missing_local_target" };
        }
      }
    }

    const srcDirPosix = dirnamePosix(srcRelPosix);

    // 4. Check static `vite.config.*` / `vitest.config.*` `resolve.alias` BEFORE declared-dependency check
    const viteAliases = this.getAncestorViteAliases(srcDirPosix);
    if (viteAliases.length > 0) {
      for (const alias of viteAliases) {
        let mappedTarget: string | null = null;
        if (cleanSpec === alias.find) {
          mappedTarget = alias.targetPosix;
        } else if (alias.find.endsWith("/") && cleanSpec.startsWith(alias.find)) {
          mappedTarget = joinPosix(
            alias.targetPosix,
            cleanSpec.slice(alias.find.length),
          );
        } else if (
          !alias.find.endsWith("/") &&
          cleanSpec.startsWith(`${alias.find}/`)
        ) {
          mappedTarget = joinPosix(
            alias.targetPosix,
            cleanSpec.slice(alias.find.length + 1),
          );
        }
        if (mappedTarget !== null) {
          const hit = this.tryResolveLocalAliasTarget(mappedTarget);
          if (hit) {
            return { status: "resolved", dstPaths: [hit], aliasTarget: hit };
          }
          return { status: "unresolved", reason: "missing_local_target" };
        }
      }
    }

    if (cleanSpec.startsWith("~")) {
      return { status: "unresolved", reason: "missing_local_target" };
    }

    // 5. Parse exact npm package root (never prefix match)
    const parsedPkg = parseNpmPackageName(cleanSpec);
    if (!parsedPkg) {
      return { status: "unresolved", reason: "missing_local_target" };
    }

    const srcPkgDir = this.findOwningPackageDir(srcDirPosix);
    const ancestorDeps = this.getAncestorDeclaredDeps(srcDirPosix);
    const declaredEntry = ancestorDeps.get(parsedPkg.pkgName);
    const isLocalProtocol =
      declaredEntry !== undefined &&
      /^(?:workspace|link|file):/i.test(declaredEntry.spec.trim());
    const wsPkg = this.workspacePkgByName.get(parsedPkg.pkgName);
    const isSiblingWorkspacePkg =
      wsPkg !== undefined && wsPkg.dirPosix !== srcPkgDir;

    // 5. Internal workspace packages and `workspace:`/`link:`/`file:` protocols are NEVER external
    if (isSiblingWorkspacePkg || isLocalProtocol) {
      let targetDirPosix: string | null = wsPkg?.dirPosix ?? null;
      if (targetDirPosix === null && declaredEntry) {
        const trimmedSpec = declaredEntry.spec.trim();
        const protoMatch = /^(?:file|link):(.+)$/i.exec(trimmedSpec);
        if (protoMatch?.[1]) {
          const baseAbs = path.resolve(
            this.jail.rootReal,
            declaredEntry.declaringDir,
          );
          const candidateAbs = path.resolve(baseAbs, protoMatch[1].trim());
          try {
            const safeAbs = this.jail.assertExistingInsideJail(candidateAbs);
            const relDir = toPosix(path.relative(this.jail.rootReal, safeAbs));
            targetDirPosix = relDir === "." ? "" : relDir;
          } catch {
            targetDirPosix = null;
          }
        }
      }
      if (targetDirPosix !== null) {
        const targetManifest =
          wsPkg ?? this.packageJsonByDir.get(targetDirPosix) ?? null;
        const resolvedRel = this.tryResolveWorkspacePackageTarget(
          targetDirPosix,
          parsedPkg.subpath,
          targetManifest,
        );
        if (resolvedRel) {
          return {
            status: "resolved",
            dstPaths: [resolvedRel],
            aliasTarget: resolvedRel,
          };
        }
      }
      return { status: "unresolved", reason: "missing_local_target" };
    }

    // 6. Declared external npm package in owning/ancestor `package.json`
    if (declaredEntry !== undefined) {
      return { status: "external", reason: "package" };
    }

    // 7. `@types/*`-only declarations satisfy `import type` ONLY
    if (isTypeOnly && ancestorDeps.has(toDefinitelyTypedName(parsedPkg.pkgName))) {
      return { status: "external", reason: "package" };
    }

    // 8. Undeclared bare package remains flagged with explicit reason
    return { status: "unresolved", reason: "undeclared_dependency" };
  }

  private resolvePythonCandidate(basePosix: string): string | null {
    const cleanBase = basePosix.replace(/^\/+|\/+$/g, "");
    const candidates = cleanBase
      ? [
          `${cleanBase}.py`,
          `${cleanBase}.pyi`,
          `${cleanBase}/__init__.py`,
          `${cleanBase}/__init__.pyi`,
        ]
      : ["__init__.py", "__init__.pyi"];

    for (const candidate of candidates) {
      if (this.workspaceFileSet.has(candidate)) {
        return candidate;
      }
    }
    return null;
  }

  private resolvePython(
    srcRelPosix: string,
    specifier: string,
    importedName: string | null,
  ): ModuleResolutionResult {
    // Relative import: `.`, `..`, `.foo`, `..bar.baz`
    if (specifier.startsWith(".")) {
      let dots = 0;
      while (dots < specifier.length && specifier[dots] === ".") {
        dots++;
      }
      const remainder = specifier.slice(dots);
      const srcDir = dirnamePosix(srcRelPosix);
      const parts = srcDir ? srcDir.split("/") : [];
      const levelsUp = dots - 1;
      if (levelsUp > parts.length) {
        return { status: "unresolved", reason: "missing_local_target" };
      }
      const baseDir = parts.slice(0, parts.length - levelsUp).join("/");
      const modRelPath = remainder ? remainder.split(".").join("/") : "";
      const targetBase = joinPosix(baseDir, modRelPath);

      // Handle `from . import submod` or `from .pkg import submod`
      if (importedName && importedName !== "*") {
        const submodHit = this.resolvePythonCandidate(
          joinPosix(targetBase, importedName),
        );
        if (submodHit) {
          return {
            status: "resolved",
            dstPaths: [submodHit],
            aliasTarget: submodHit,
            resolvedAsModule: true,
          };
        }
      }

      const directHit = this.resolvePythonCandidate(targetBase);
      if (directHit) {
        return { status: "resolved", dstPaths: [directHit], aliasTarget: directHit };
      }
      return { status: "unresolved", reason: "missing_local_target" };
    }

    // Absolute / package import
    const segments = specifier.split(".").filter(Boolean);
    const modRelPath = segments.join("/");

    for (const root of this.pythonSearchRoots) {
      const targetBase = joinPosix(root, modRelPath);

      if (importedName && importedName !== "*") {
        const submodHit = this.resolvePythonCandidate(
          joinPosix(targetBase, importedName),
        );
        if (submodHit) {
          return {
            status: "resolved",
            dstPaths: [submodHit],
            aliasTarget: submodHit,
            resolvedAsModule: true,
          };
        }
      }

      const directHit = this.resolvePythonCandidate(targetBase);
      if (directHit) {
        return { status: "resolved", dstPaths: [directHit], aliasTarget: directHit };
      }
    }

    const topPkg = segments[0] ?? "";
    if (PYTHON_STDLIB_MODULES.has(topPkg)) {
      return { status: "external", reason: "stdlib" };
    }
    const normTopPkg = topPkg.toLowerCase().replace(/[-_.]+/g, "_");
    if (normTopPkg && this.pythonExternalPkgs.has(normTopPkg)) {
      return { status: "external", reason: "package" };
    }

    return { status: "unresolved", reason: "undeclared_dependency" };
  }

  private resolveGo(srcRelPosix: string, specifier: string): ModuleResolutionResult {
    // Rare relative Go import
    if (specifier.startsWith("./") || specifier.startsWith("../")) {
      const baseAbs = path.resolve(this.jail.rootReal, dirnamePosix(srcRelPosix));
      const targetAbs = path.resolve(baseAbs, specifier);
      const relDir = toPosix(path.relative(this.jail.rootReal, targetAbs));
      if (!relDir.startsWith("..")) {
        const cleanDir = relDir === "." ? "" : relDir;
        const files = this.goFilesByDir.get(cleanDir);
        if (files && files.length > 0) {
          const aliasTarget = files.length === 1 ? files[0]! : cleanDir;
          return { status: "resolved", dstPaths: files, aliasTarget };
        }
      }
      return { status: "unresolved", reason: "missing_local_target" };
    }

    // Match against discovered go.mod modules & local replace directives
    for (const mod of this.goModules) {
      for (const [oldMod, replaceDir] of mod.replaces.entries()) {
        if (specifier === oldMod || specifier.startsWith(`${oldMod}/`)) {
          const suffix =
            specifier === oldMod ? "" : specifier.slice(oldMod.length + 1);
          const targetDir = joinPosix(replaceDir, suffix);
          const files = this.goFilesByDir.get(targetDir);
          if (files && files.length > 0) {
            const aliasTarget = files.length === 1 ? files[0]! : targetDir;
            return { status: "resolved", dstPaths: files, aliasTarget };
          }
          return { status: "unresolved", reason: "missing_local_target" };
        }
      }

      if (
        specifier === mod.modulePath ||
        specifier.startsWith(`${mod.modulePath}/`)
      ) {
        const suffix =
          specifier === mod.modulePath
            ? ""
            : specifier.slice(mod.modulePath.length + 1);
        const targetDir = joinPosix(mod.dirPosix, suffix);
        const files = this.goFilesByDir.get(targetDir);
        if (files && files.length > 0) {
          const aliasTarget = files.length === 1 ? files[0]! : targetDir;
          return { status: "resolved", dstPaths: files, aliasTarget };
        }
        return { status: "unresolved", reason: "missing_local_target" };
      }
    }

    // Go stdlib packages have no '.' in their first path element
    const firstSeg = specifier.split("/")[0] ?? "";
    if (!firstSeg.includes(".")) {
      return { status: "external", reason: "stdlib" };
    }

    return { status: "external", reason: "package" };
  }

  public getGoFilesInPackage(dirPosix: string): string[] {
    return this.goFilesByDir.get(dirPosix) ?? [];
  }
}

/**
 * Cycle-safe barrel flattener for `export *`, `export * as ns`, and
 * `export { a as b } from ...` re-export chains.
 */
export class BarrelExportResolver {
  private readonly parsedMap: Map<string, FileParseResult>;
  private readonly resolver: WorkspaceResolver;
  private readonly aliasMapByFile: Map<string, Map<string, ImportAliasRow>>;
  private readonly cleanCache = new Map<string, Map<string, BarrelExportEntry>>();

  constructor(
    parsedMap: Map<string, FileParseResult>,
    resolver: WorkspaceResolver,
    importAliases: readonly ImportAliasRow[],
  ) {
    this.parsedMap = parsedMap;
    this.resolver = resolver;
    this.aliasMapByFile = new Map();
    for (const alias of importAliases) {
      let byLocal = this.aliasMapByFile.get(alias.src_path);
      if (!byLocal) {
        byLocal = new Map();
        this.aliasMapByFile.set(alias.src_path, byLocal);
      }
      byLocal.set(alias.local_name, alias);
    }
  }

  /**
   * Returns flattened exported symbol map for `filePath`, safely breaking any
   * `export *` or re-export cycles via `visited: Set<string>`.
   */
  public getFlattenedExports(
    filePath: string,
    visited: Set<string> = new Set(),
  ): Map<string, BarrelExportEntry> {
    if (visited.size === 0) {
      const cached = this.cleanCache.get(filePath);
      if (cached) return cached;
    }

    const { exportsMap, hitCycle } = this.collectExportsInternal(filePath, visited);
    if (visited.size === 0 && !hitCycle) {
      this.cleanCache.set(filePath, exportsMap);
    }
    return exportsMap;
  }

  private collectExportsInternal(
    filePath: string,
    visited: Set<string>,
  ): { exportsMap: Map<string, BarrelExportEntry>; hitCycle: boolean } {
    if (visited.has(filePath)) {
      return { exportsMap: new Map(), hitCycle: true };
    }

    const parsed = this.parsedMap.get(filePath);
    if (!parsed) {
      return { exportsMap: new Map(), hitCycle: false };
    }

    const nextVisited = new Set(visited);
    nextVisited.add(filePath);

    const exportsMap = new Map<string, BarrelExportEntry>();
    let hitCycle = false;

    const localAliasMap = this.aliasMapByFile.get(filePath);

    // 1. Direct local exports take highest precedence
    for (const exp of parsed.exports) {
      if (exp.source !== null) continue;

      if (exp.kind === "default" || exp.kind === "cjs_default") {
        if (exp.symbol_id) {
          exportsMap.set("default", {
            target: {
              symbol_id: exp.symbol_id,
              file_path: filePath,
              local_name: exp.local_name ?? "default",
            },
          });
        } else if (exp.local_name && localAliasMap) {
          // `import x from "./a"; export default x;`
          const alias = localAliasMap.get(exp.local_name);
          if (alias) {
            const sub = this.collectExportsInternal(alias.dst_path, nextVisited);
            if (sub.hitCycle) hitCycle = true;
            const entry = sub.exportsMap.get(alias.imported_name);
            if (entry) {
              exportsMap.set("default", entry);
            }
          }
        }
        continue;
      }

      if (exp.exported_name) {
        if (exp.symbol_id) {
          exportsMap.set(exp.exported_name, {
            target: {
              symbol_id: exp.symbol_id,
              file_path: filePath,
              local_name: exp.local_name ?? exp.exported_name,
            },
          });
        } else if (exp.local_name && localAliasMap) {
          // `import { x } from "./a"; export { x as y };`
          const alias = localAliasMap.get(exp.local_name);
          if (alias) {
            if (alias.imported_name === "*") {
              exportsMap.set(exp.exported_name, {
                namespace_file: alias.dst_path,
              });
            } else {
              const sub = this.collectExportsInternal(alias.dst_path, nextVisited);
              if (sub.hitCycle) hitCycle = true;
              const entry = sub.exportsMap.get(alias.imported_name);
              if (entry) {
                exportsMap.set(exp.exported_name, entry);
              }
            }
          }
        }
      }
    }

    // 2. Named re-exports (`export { a as b } from "./mod"`)
    for (const exp of parsed.exports) {
      if (exp.kind !== "reexport_named" || !exp.source || !exp.exported_name) {
        continue;
      }
      if (exportsMap.has(exp.exported_name)) continue;

      const resolved = this.resolver.resolveImport(filePath, parsed.language, {
        specifier: exp.source,
        is_dynamic: false,
        kind: "reexport_named",
        imported_name: exp.local_name,
        local_name: exp.exported_name,
        is_type_only: false,
        start_line: exp.start_line,
        start_col: exp.start_col,
      });
      if (resolved.status !== "resolved") continue;

      const sub = this.collectExportsInternal(resolved.aliasTarget, nextVisited);
      if (sub.hitCycle) hitCycle = true;
      const lookupName = exp.local_name ?? exp.exported_name;
      const entry = sub.exportsMap.get(lookupName);
      if (entry) {
        exportsMap.set(exp.exported_name, entry);
      }
    }

    // 3. Namespace re-exports (`export * as ns from "./mod"`)
    for (const exp of parsed.exports) {
      if (exp.kind !== "export_namespace" || !exp.source || !exp.exported_name) {
        continue;
      }
      if (exportsMap.has(exp.exported_name)) continue;

      const resolved = this.resolver.resolveImport(filePath, parsed.language, {
        specifier: exp.source,
        is_dynamic: false,
        kind: "export_namespace",
        imported_name: "*",
        local_name: exp.exported_name,
        is_type_only: false,
        start_line: exp.start_line,
        start_col: exp.start_col,
      });
      if (resolved.status === "resolved") {
        exportsMap.set(exp.exported_name, {
          namespace_file: resolved.aliasTarget,
        });
      }
    }

    // 4. Wildcard re-exports (`export * from "./mod"`) — does NOT re-export `default`
    for (const exp of parsed.exports) {
      if (exp.kind !== "export_all" || !exp.source) {
        continue;
      }
      const resolved = this.resolver.resolveImport(filePath, parsed.language, {
        specifier: exp.source,
        is_dynamic: false,
        kind: "export_all",
        imported_name: "*",
        local_name: null,
        is_type_only: false,
        start_line: exp.start_line,
        start_col: exp.start_col,
      });
      if (resolved.status !== "resolved") continue;

      const sub = this.collectExportsInternal(resolved.aliasTarget, nextVisited);
      if (sub.hitCycle) hitCycle = true;
      for (const [expName, entry] of sub.exportsMap.entries()) {
        if (expName === "default") continue;
        if (!exportsMap.has(expName)) {
          exportsMap.set(expName, entry);
        }
      }
    }

    return { exportsMap, hitCycle };
  }
}

function resolveGoPackageExport(
  targetPathOrDir: string,
  symbolName: string,
  parsedMap: Map<string, FileParseResult>,
  resolver: WorkspaceResolver,
): ResolvedExportTarget | null {
  const candidateFiles = targetPathOrDir.endsWith(".go")
    ? [targetPathOrDir]
    : resolver.getGoFilesInPackage(targetPathOrDir);

  for (const file of candidateFiles) {
    const parsed = parsedMap.get(file);
    if (!parsed) continue;
    for (const sym of parsed.symbols) {
      if (sym.exported && sym.name === symbolName && sym.kind !== "method") {
        return {
          symbol_id: sym.symbol_id,
          file_path: file,
          local_name: sym.name,
        };
      }
    }
  }
  return null;
}

const TEST_OR_FIXTURE_FILE_RE =
  /(?:^|\/)(?:tests?|__tests__|__mocks__|fixtures)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i;

function getScopeChain(enclosingSymId: string): string[] {
  const chain = [enclosingSymId];
  const sep = enclosingSymId.indexOf("::");
  if (sep < 0) return chain;
  const filePart = enclosingSymId.slice(0, sep);
  let qual = enclosingSymId.slice(sep + 2);
  while (qual.includes("#") || qual.includes(".")) {
    const idx = Math.max(qual.lastIndexOf("#"), qual.lastIndexOf("."));
    qual = qual.slice(0, idx);
    if (qual.length > 0) {
      chain.push(`${filePart}::${qual}`);
    }
  }
  const modScope = `${filePart}::<module>`;
  if (!chain.includes(modScope)) {
    chain.push(modScope);
  }
  return chain;
}

function mergeTargetSet(dst: Set<string>, src: Iterable<string>): boolean {
  let changed = false;
  for (const v of src) {
    if (!dst.has(v)) {
      dst.add(v);
      changed = true;
    }
  }
  return changed;
}

function getOrCreateNestedSet(
  outer: Map<string, Map<string, Set<string>>>,
  k1: string,
  k2: string,
): Set<string> {
  let inner = outer.get(k1);
  if (!inner) {
    inner = new Map();
    outer.set(k1, inner);
  }
  let s = inner.get(k2);
  if (!s) {
    s = new Set();
    inner.set(k2, s);
  }
  return s;
}

function getOrCreatePropMap(
  outer: Map<string, Map<string, Map<string, Set<string>>>>,
  k1: string,
  k2: string,
): Map<string, Set<string>> {
  let mid = outer.get(k1);
  if (!mid) {
    mid = new Map();
    outer.set(k1, mid);
  }
  let propMap = mid.get(k2);
  if (!propMap) {
    propMap = new Map();
    mid.set(k2, propMap);
  }
  return propMap;
}

function buildCallGraph(
  parsedFiles: readonly FileParseResult[],
  parsedMap: Map<string, FileParseResult>,
  importAliases: readonly ImportAliasRow[],
  barrelResolver: BarrelExportResolver,
  resolver: WorkspaceResolver,
  nonRuntimeOrTestFiles?: ReadonlySet<string>,
): CallEdge[] {
  const aliasByFile = new Map<string, Map<string, ImportAliasRow>>();
  const wildcardAliasesByFile = new Map<string, ImportAliasRow[]>();

  for (const alias of importAliases) {
    if (alias.local_name === "*" || alias.local_name === ".") {
      let list = wildcardAliasesByFile.get(alias.src_path);
      if (!list) {
        list = [];
        wildcardAliasesByFile.set(alias.src_path, list);
      }
      list.push(alias);
      continue;
    }
    let map = aliasByFile.get(alias.src_path);
    if (!map) {
      map = new Map();
      aliasByFile.set(alias.src_path, map);
    }
    map.set(alias.local_name, alias);
  }

  // Index local symbols per file for O(1) lookup
  const symbolsByQualifiedPerFile = new Map<string, Map<string, string>>();
  const topLevelSymbolsPerFile = new Map<string, Map<string, string>>();
  const factoriesById = new Map<string, { pf: FileParseResult; info: ExtractedFactoryInfo }>();
  const classMethodsByClassId = new Map<
    string,
    Map<string, { symbol_id: string; file_path: string; method_name: string }>
  >();
  const functionParamsById = new Map<string, string[]>();
  const callSitesByEnclosing = new Map<
    string,
    Array<{ pf: FileParseResult; cs: ExtractedCallSite }>
  >();

  for (const pf of parsedFiles) {
    const byQual = new Map<string, string>();
    const byTop = new Map<string, string>();
    const classIdsByName = new Map<string, string>();
    for (const sym of pf.symbols) {
      if (!byQual.has(sym.qualified_name)) {
        byQual.set(sym.qualified_name, sym.symbol_id);
      }
      if (!sym.qualified_name.includes(".") && !sym.qualified_name.includes("#") && !byTop.has(sym.name)) {
        byTop.set(sym.name, sym.symbol_id);
      }
      if (sym.kind === "class") {
        classIdsByName.set(sym.qualified_name, sym.symbol_id);
        if (!classMethodsByClassId.has(sym.symbol_id)) {
          classMethodsByClassId.set(sym.symbol_id, new Map());
        }
      }
    }
    for (const sym of pf.symbols) {
      if (sym.kind === "method" && sym.qualified_name.includes(".")) {
        const dotIdx = sym.qualified_name.lastIndexOf(".");
        const clsQual = sym.qualified_name.slice(0, dotIdx);
        const clsId = classIdsByName.get(clsQual);
        if (clsId) {
          classMethodsByClassId.get(clsId)?.set(sym.name, {
            symbol_id: sym.symbol_id,
            file_path: pf.path,
            method_name: sym.name,
          });
        }
      }
    }
    symbolsByQualifiedPerFile.set(pf.path, byQual);
    topLevelSymbolsPerFile.set(pf.path, byTop);

    for (const fac of pf.factories ?? []) {
      factoriesById.set(fac.factory_symbol_id, { pf, info: fac });
    }
    for (const fp of pf.function_params ?? []) {
      functionParamsById.set(fp.symbol_id, fp.params);
    }
    for (const cs of pf.call_sites) {
      const enc = cs.enclosing_symbol_id ?? `${pf.path}::<module>`;
      let list = callSitesByEnclosing.get(enc);
      if (!list) {
        list = [];
        callSitesByEnclosing.set(enc, list);
      }
      list.push({ pf, cs });
    }
  }

  const edges: CallEdge[] = [];
  const dedup = new Set<string>();

  function addEdge(edge: CallEdge): void {
    const key = `${edge.caller_symbol_id}\0${edge.callee_symbol_id}\0${edge.start_line}\0${edge.start_col}\0${edge.call_expression}`;
    if (dedup.has(key)) return;
    dedup.add(key);
    edges.push({
      ...edge,
      confidence:
        edge.confidence ??
        (edge.resolution === "over_approx" ? "heuristic" : "resolved"),
    });
  }

  function resolveLocalBareInScope(
    pf: FileParseResult,
    callee: string,
    callerSymbolId?: string,
  ): ResolvedExportTarget | null {
    const localQual = symbolsByQualifiedPerFile.get(pf.path)!;
    if (callerSymbolId) {
      for (const sc of getScopeChain(callerSymbolId)) {
        if (sc === `${pf.path}::<module>`) break;
        const sep = sc.indexOf("::");
        if (sep < 0) continue;
        const qual = sc.slice(sep + 2);
        const nestedSymId =
          localQual.get(`${qual}.${callee}`) ??
          localQual.get(`${qual}#${callee}`);
        if (nestedSymId) {
          return {
            symbol_id: nestedSymId,
            file_path: pf.path,
            local_name: `${qual}.${callee}`,
          };
        }
      }
    }
    const localTop = topLevelSymbolsPerFile.get(pf.path)!;
    const localSymId = localTop.get(callee);
    if (localSymId) {
      return { symbol_id: localSymId, file_path: pf.path, local_name: callee };
    }
    return null;
  }

  function resolveSymbolRefInFile(
    pf: FileParseResult,
    callee: string,
    receiver: string | null,
    property: string | null,
    callerSymbolId?: string,
  ): ResolvedExportTarget | null {
    const localQual = symbolsByQualifiedPerFile.get(pf.path)!;
    const fileAliases = aliasByFile.get(pf.path);
    const wildcardAliases = wildcardAliasesByFile.get(pf.path);

    if (receiver === null) {
      const localHit = resolveLocalBareInScope(pf, callee, callerSymbolId);
      if (localHit) {
        return localHit;
      }
      if (fileAliases) {
        const alias = fileAliases.get(callee);
        if (alias) {
          if (pf.language === "go") {
            return resolveGoPackageExport(alias.dst_path, alias.imported_name, parsedMap, resolver);
          }
          const exportsMap = barrelResolver.getFlattenedExports(alias.dst_path);
          const lookupName = alias.imported_name === "*" ? "default" : alias.imported_name;
          const entry = exportsMap.get(lookupName);
          if (entry?.target) return entry.target;
        }
      }
      if (wildcardAliases) {
        for (const wa of wildcardAliases) {
          if (pf.language === "go") {
            const hit = resolveGoPackageExport(wa.dst_path, callee, parsedMap, resolver);
            if (hit) return hit;
          } else {
            const exportsMap = barrelResolver.getFlattenedExports(wa.dst_path);
            const entry = exportsMap.get(callee);
            if (entry?.target) return entry.target;
          }
        }
      }
      return null;
    }

    if (property !== null) {
      const sameFileMember = localQual.get(`${receiver}.${property}`);
      if (sameFileMember) {
        return {
          symbol_id: sameFileMember,
          file_path: pf.path,
          local_name: `${receiver}.${property}`,
        };
      }
      if (fileAliases) {
        const receiverSegments = receiver.split(".");
        const rootAliasName = receiverSegments[0];
        const alias = rootAliasName ? fileAliases.get(rootAliasName) : undefined;
        if (alias) {
          if (alias.imported_name === "*") {
            let currentFile: string | null = alias.dst_path;
            let ok = true;
            for (let i = 1; i < receiverSegments.length; i++) {
              const seg = receiverSegments[i]!;
              const exportsMap = barrelResolver.getFlattenedExports(currentFile!);
              const nextEntry = exportsMap.get(seg);
              if (nextEntry?.namespace_file) {
                currentFile = nextEntry.namespace_file;
              } else {
                ok = false;
                break;
              }
            }
            if (ok && currentFile) {
              const exportsMap = barrelResolver.getFlattenedExports(currentFile);
              const hit = exportsMap.get(property);
              if (hit?.target) return hit.target;
            }
          } else if (alias.imported_name === "default" && receiverSegments.length === 1) {
            const exportsMap = barrelResolver.getFlattenedExports(alias.dst_path);
            const directNamed = exportsMap.get(property);
            if (directNamed?.target) return directNamed.target;
          } else if (receiverSegments.length === 1) {
            const exportsMap = barrelResolver.getFlattenedExports(alias.dst_path);
            const namedEntry = exportsMap.get(alias.imported_name);
            if (namedEntry?.namespace_file) {
              const subExports = barrelResolver.getFlattenedExports(namedEntry.namespace_file);
              const hit = subExports.get(property);
              if (hit?.target) return hit.target;
            }
          }
        }
      }
    }
    return null;
  }

  function resolveReturnedClassIds(
    facPf: FileParseResult,
    returnedClasses: readonly string[] | undefined,
  ): string[] {
    if (!returnedClasses || returnedClasses.length === 0) return [];
    const out: string[] = [];
    for (const clsName of returnedClasses) {
      const target = resolveSymbolRefInFile(facPf, clsName, null, null);
      if (target && classMethodsByClassId.has(target.symbol_id)) {
        out.push(target.symbol_id);
      }
    }
    return out;
  }

  // Propagate returned classes, returned properties, and delegated factory targets through wrapper calls
  const factoryReturnedClasses = new Map<string, Set<string>>();
  const forwardedFactoryIds = new Map<string, Set<string>>();
  for (const [facId, { pf, info }] of factoriesById.entries()) {
    const clsIds = resolveReturnedClassIds(pf, info.returned_classes);
    if (clsIds.length > 0) {
      factoryReturnedClasses.set(facId, new Set(clsIds));
    }
  }
  for (let round = 0; round < 6; round++) {
    let changed = false;
    for (const [facId, { pf, info }] of factoriesById.entries()) {
      for (const rc of info.returned_calls ?? []) {
        const ref = resolveSymbolRefInFile(
          pf,
          rc.callee,
          rc.receiver,
          rc.property,
          facId,
        );
        if (!ref || ref.symbol_id === facId) continue;
        const dstClasses = factoryReturnedClasses.get(ref.symbol_id);
        if (dstClasses && dstClasses.size > 0) {
          let s = factoryReturnedClasses.get(facId);
          if (!s) {
            s = new Set();
            factoryReturnedClasses.set(facId, s);
          }
          if (mergeTargetSet(s, dstClasses)) changed = true;
        }
        if (factoriesById.has(ref.symbol_id)) {
          let fwd = forwardedFactoryIds.get(facId);
          if (!fwd) {
            fwd = new Set();
            forwardedFactoryIds.set(facId, fwd);
          }
          if (!fwd.has(ref.symbol_id)) {
            fwd.add(ref.symbol_id);
            changed = true;
          }
          const subFwd = forwardedFactoryIds.get(ref.symbol_id);
          if (subFwd && mergeTargetSet(fwd, subFwd)) {
            changed = true;
          }
        }
      }
    }
    if (!changed) break;
  }

  function expandTargetSymIds(targetSymId: string): string[] {
    const out = [targetSymId];
    const extra = forwardedFactoryIds.get(targetSymId);
    if (extra) {
      for (const id of extra) {
        if (id !== targetSymId) out.push(id);
      }
    }
    return out;
  }

  function resolveMethodsOnTarget(
    targetSymId: string,
    methodName: string,
  ): Array<{ symbol_id: string; file_path: string }> {
    const out: Array<{ symbol_id: string; file_path: string }> = [];
    const seen = new Set<string>();

    for (const tid of expandTargetSymIds(targetSymId)) {
      const facEntry = factoriesById.get(tid);
      if (facEntry) {
        for (const m of facEntry.info.methods) {
          if (m.method_name === methodName && !seen.has(m.symbol_id)) {
            seen.add(m.symbol_id);
            out.push({ symbol_id: m.symbol_id, file_path: facEntry.pf.path });
          }
        }
        for (const clsId of factoryReturnedClasses.get(tid) ?? []) {
          const cm = classMethodsByClassId.get(clsId)?.get(methodName);
          if (cm && !seen.has(cm.symbol_id)) {
            seen.add(cm.symbol_id);
            out.push({ symbol_id: cm.symbol_id, file_path: cm.file_path });
          }
        }
      }

      const clsMap = classMethodsByClassId.get(tid);
      if (clsMap) {
        const cm = clsMap.get(methodName);
        if (cm && !seen.has(cm.symbol_id)) {
          seen.add(cm.symbol_id);
          out.push({ symbol_id: cm.symbol_id, file_path: cm.file_path });
        }
      }
    }
    return out;
  }

  function resolveAllMethodsOnTarget(
    targetSymId: string,
  ): Array<{ symbol_id: string; file_path: string }> {
    const out: Array<{ symbol_id: string; file_path: string }> = [];
    const seen = new Set<string>();

    for (const tid of expandTargetSymIds(targetSymId)) {
      const facEntry = factoriesById.get(tid);
      if (facEntry) {
        for (const m of facEntry.info.methods) {
          if (!seen.has(m.symbol_id)) {
            seen.add(m.symbol_id);
            out.push({ symbol_id: m.symbol_id, file_path: facEntry.pf.path });
          }
        }
        for (const clsId of factoryReturnedClasses.get(tid) ?? []) {
          for (const cm of classMethodsByClassId.get(clsId)?.values() ?? []) {
            if (!seen.has(cm.symbol_id)) {
              seen.add(cm.symbol_id);
              out.push({ symbol_id: cm.symbol_id, file_path: cm.file_path });
            }
          }
        }
      }

      const clsMap = classMethodsByClassId.get(tid);
      if (clsMap) {
        for (const cm of clsMap.values()) {
          if (!seen.has(cm.symbol_id)) {
            seen.add(cm.symbol_id);
            out.push({ symbol_id: cm.symbol_id, file_path: cm.file_path });
          }
        }
      }
    }
    return out;
  }

  const isRuntimeParseFile = (filePath: string): boolean =>
    nonRuntimeOrTestFiles
      ? !nonRuntimeOrTestFiles.has(filePath)
      : !TEST_OR_FIXTURE_FILE_RE.test(filePath);

  // E1-03 / Points-To: Build scoped variable, object-property, parameter-property,
  // and runtime class-field target maps
  const varTargetsByScope = new Map<string, Map<string, Set<string>>>();
  const varPropTargetsByScope = new Map<
    string,
    Map<string, Map<string, Set<string>>>
  >();
  const paramPropTargetsByScope = new Map<
    string,
    Map<string, Map<string, Set<string>>>
  >();
  const positionalClassParamTargets = new Map<
    string,
    Map<number, Set<string>>
  >();
  const classFieldTargets = new Map<string, Map<string, Set<string>>>();
  const destructuredByScope = new Map<
    string,
    Map<string, Array<{ targetSymId: string; propName: string }>>
  >();

  // Helper lookups along lexical scope chain (+ imported module-level singletons / objects)
  const resolveImportedModuleVars = (
    srcFile: string,
    varName: string,
  ): Array<{ filePath: string; localName: string }> => {
    const alias = aliasByFile.get(srcFile)?.get(varName);
    if (!alias || alias.imported_name === "*") return [];

    const out: Array<{ filePath: string; localName: string }> = [];
    const seen = new Set<string>();
    const visit = (filePath: string, exportName: string, depth: number): void => {
      if (depth > 4) return;
      const key = `${filePath}\0${exportName}`;
      if (seen.has(key)) return;
      seen.add(key);

      const pfDst = parsedMap.get(filePath);
      if (!pfDst) return;

      let matchedLocal = false;
      for (const exp of pfDst.exports) {
        if (exp.exported_name !== exportName) continue;
        if (exp.source && exp.kind === "reexport_named") {
          const targetFile = resolver.resolveImport(filePath, pfDst.language, {
            specifier: exp.source,
            is_dynamic: false,
            kind: "reexport_named",
            imported_name: exp.local_name ?? exportName,
            local_name: exportName,
            is_type_only: false,
            start_line: exp.start_line,
            start_col: exp.start_col,
          });
          if (targetFile.status === "resolved") {
            visit(targetFile.aliasTarget, exp.local_name ?? exportName, depth + 1);
          }
          matchedLocal = true;
        } else if (!exp.source && exp.local_name) {
          out.push({ filePath, localName: exp.local_name });
          matchedLocal = true;
        }
      }

      if (!matchedLocal) {
        out.push({ filePath, localName: exportName });
        for (const exp of pfDst.exports) {
          if (exp.kind !== "export_all" || !exp.source) continue;
          const targetFile = resolver.resolveImport(filePath, pfDst.language, {
            specifier: exp.source,
            is_dynamic: false,
            kind: "export_all",
            imported_name: "*",
            local_name: null,
            is_type_only: false,
            start_line: exp.start_line,
            start_col: exp.start_col,
          });
          if (targetFile.status === "resolved") {
            visit(targetFile.aliasTarget, exportName, depth + 1);
          }
        }
      }
    };

    visit(alias.dst_path, alias.imported_name, 0);
    return out;
  };

  const lookupScopedVarTargets = (enclosingSymId: string, varName: string): string[] => {
    const out = new Set<string>();
    for (const sc of getScopeChain(enclosingSymId)) {
      const hits = varTargetsByScope.get(sc)?.get(varName);
      if (hits && hits.size > 0) {
        for (const h of hits) out.add(h);
        break;
      }
    }
    if (out.size === 0) {
      const sep = enclosingSymId.indexOf("::");
      const srcFile = sep >= 0 ? enclosingSymId.slice(0, sep) : enclosingSymId;
      for (const imp of resolveImportedModuleVars(srcFile, varName)) {
        const hits = varTargetsByScope.get(`${imp.filePath}::<module>`)?.get(imp.localName);
        if (hits && hits.size > 0) {
          for (const h of hits) out.add(h);
        }
      }
    }
    return [...out];
  };

  const lookupScopedDestructured = (
    enclosingSymId: string,
    localName: string,
  ): Array<{ targetSymId: string; propName: string }> => {
    for (const sc of getScopeChain(enclosingSymId)) {
      const hits = destructuredByScope.get(sc)?.get(localName);
      if (hits && hits.length > 0) return hits;
    }
    return [];
  };

  const resolveEnclosingClassSymId = (
    pf: FileParseResult,
    enclosingSymId: string,
  ): string | null => {
    const localQual = symbolsByQualifiedPerFile.get(pf.path);
    if (!localQual) return null;
    for (const sc of getScopeChain(enclosingSymId)) {
      const sep = sc.indexOf("::");
      if (sep < 0) continue;
      const qual = sc.slice(sep + 2);
      const candId = localQual.get(qual) ?? localQual.get(qual.split(".")[0] ?? "");
      if (candId && classMethodsByClassId.has(candId)) {
        return candId;
      }
    }
    return null;
  };

  const lookupScopedObjPropMap = (
    pf: FileParseResult,
    enclosingSymId: string,
    varName: string,
  ): Map<string, Set<string>> | null => {
    for (const sc of getScopeChain(enclosingSymId)) {
      const vp = varPropTargetsByScope.get(sc)?.get(varName);
      if (vp && vp.size > 0) return vp;
      const pp = paramPropTargetsByScope.get(sc)?.get(varName);
      if (pp && pp.size > 0) return pp;
    }
    const sep = enclosingSymId.indexOf("::");
    const srcFile = sep >= 0 ? enclosingSymId.slice(0, sep) : enclosingSymId;
    for (const imp of resolveImportedModuleVars(srcFile, varName)) {
      const vp = varPropTargetsByScope.get(`${imp.filePath}::<module>`)?.get(imp.localName);
      if (vp && vp.size > 0) return vp;
    }
    // Check if destructured / factory var itself points to a factory returning props (`returned_props`)
    const vt = lookupScopedVarTargets(enclosingSymId, varName);
    if (vt.length > 0) {
      const merged = new Map<string, Set<string>>();
      for (const tid of vt) {
        for (const subId of expandTargetSymIds(tid)) {
          const rProps = resolvedFactoryPropsById.get(subId);
          if (!rProps) continue;
          for (const [pn, targets] of rProps.entries()) {
            let s = merged.get(pn);
            if (!s) {
              s = new Set();
              merged.set(pn, s);
            }
            mergeTargetSet(s, targets);
          }
        }
      }
      if (merged.size > 0) return merged;
    }
    void pf;
    return null;
  };

  const lookupScopedMemberPath = (
    pf: FileParseResult,
    enclosingSymId: string,
    rootVar: string,
    propPath: readonly string[],
  ): { targets: Set<string>; subProps: Map<string, Set<string>> } => {
    const targets = new Set<string>();
    const subProps = new Map<string, Set<string>>();
    if (propPath.length === 0) {
      mergeTargetSet(targets, lookupScopedVarTargets(enclosingSymId, rootVar));
      const directMap = lookupScopedObjPropMap(pf, enclosingSymId, rootVar);
      if (directMap) {
        for (const [k, v] of directMap.entries()) {
          let s = subProps.get(k);
          if (!s) {
            s = new Set();
            subProps.set(k, s);
          }
          mergeTargetSet(s, v);
        }
      }
      return { targets, subProps };
    }
    if (rootVar === "this" && propPath.length === 1) {
      const clsId = resolveEnclosingClassSymId(pf, enclosingSymId);
      if (clsId) {
        const cf = classFieldTargets.get(clsId)?.get(propPath[0]!);
        if (cf) mergeTargetSet(targets, cf);
      }
      return { targets, subProps };
    }
    const joined = propPath.join(".");
    const propMap = lookupScopedObjPropMap(pf, enclosingSymId, rootVar);
    if (propMap) {
      const exact = propMap.get(joined);
      if (exact) mergeTargetSet(targets, exact);
      const prefix = `${joined}.`;
      for (const [k, v] of propMap.entries()) {
        if (k.startsWith(prefix)) {
          const tail = k.slice(prefix.length);
          let s = subProps.get(tail);
          if (!s) {
            s = new Set();
            subProps.set(tail, s);
          }
          mergeTargetSet(s, v);
        }
      }
    }
    return { targets, subProps };
  };

  // Pre-resolve direct `returned_props` on factories (propagating through returned_calls too)
  const resolvedFactoryPropsById = new Map<string, Map<string, Set<string>>>();
  const resolveTargetRef = (
    pf: FileParseResult,
    enclosingSymId: string,
    ref: ExtractedTargetRef,
  ): { targets: Set<string>; subProps: Map<string, Set<string>> } => {
    const targets = new Set<string>();
    const subProps = new Map<string, Set<string>>();
    if (ref.kind === "call" && ref.callee) {
      const resolved = resolveSymbolRefInFile(
        pf,
        ref.callee,
        ref.receiver ?? null,
        ref.property ?? null,
        enclosingSymId,
      );
      if (
        resolved &&
        (factoriesById.has(resolved.symbol_id) ||
          classMethodsByClassId.has(resolved.symbol_id))
      ) {
        targets.add(resolved.symbol_id);
        for (const subId of expandTargetSymIds(resolved.symbol_id)) {
          const rProps = resolvedFactoryPropsById.get(subId);
          if (rProps) {
            for (const [k, v] of rProps.entries()) {
              let s = subProps.get(k);
              if (!s) {
                s = new Set();
                subProps.set(k, s);
              }
              mergeTargetSet(s, v);
            }
          }
        }
      }
    } else if (ref.kind === "var_ref" && ref.var_name) {
      const res = lookupScopedMemberPath(
        pf,
        enclosingSymId,
        ref.var_name,
        ref.prop_path ?? [],
      );
      mergeTargetSet(targets, res.targets);
      for (const [k, v] of res.subProps.entries()) {
        let s = subProps.get(k);
        if (!s) {
          s = new Set();
          subProps.set(k, s);
        }
        mergeTargetSet(s, v);
      }
    }
    return { targets, subProps };
  };

  // Pass 0: seed factory returned_props (static direct calls inside factory) + direct bindings
  for (const [facId, { pf, info }] of factoriesById.entries()) {
    for (const rp of info.returned_props ?? []) {
      const propSet = getOrCreateNestedSet(resolvedFactoryPropsById, facId, rp.prop_name);
      for (const ref of rp.refs) {
        if (ref.kind === "call" && ref.callee) {
          const resolved = resolveSymbolRefInFile(
            pf,
            ref.callee,
            ref.receiver ?? null,
            ref.property ?? null,
            facId,
          );
          if (
            resolved &&
            (factoriesById.has(resolved.symbol_id) ||
              classMethodsByClassId.has(resolved.symbol_id))
          ) {
            propSet.add(resolved.symbol_id);
          }
        }
      }
    }
  }
  for (const [facId, extraSet] of forwardedFactoryIds.entries()) {
    for (const dstId of extraSet) {
      const dstProps = resolvedFactoryPropsById.get(dstId);
      if (!dstProps) continue;
      for (const [pn, targets] of dstProps.entries()) {
        mergeTargetSet(getOrCreateNestedSet(resolvedFactoryPropsById, facId, pn), targets);
      }
    }
  }

  for (const pf of parsedFiles) {
    for (const b of pf.factory_bindings ?? []) {
      if (b.kind === "var" && b.var_name && b.factory_callee) {
        const resolved = resolveSymbolRefInFile(
          pf,
          b.factory_callee,
          b.factory_receiver ?? null,
          b.factory_property ?? null,
          b.enclosing_symbol_id,
        );
        if (
          resolved &&
          (factoriesById.has(resolved.symbol_id) ||
            classMethodsByClassId.has(resolved.symbol_id))
        ) {
          getOrCreateNestedSet(
            varTargetsByScope,
            b.enclosing_symbol_id,
            b.var_name,
          ).add(resolved.symbol_id);
        }
      } else if (
        b.kind === "destructured" &&
        b.local_name &&
        b.prop_name &&
        b.factory_callee
      ) {
        const resolved = resolveSymbolRefInFile(
          pf,
          b.factory_callee,
          b.factory_receiver ?? null,
          b.factory_property ?? null,
          b.enclosing_symbol_id,
        );
        if (
          resolved &&
          (factoriesById.has(resolved.symbol_id) ||
            classMethodsByClassId.has(resolved.symbol_id))
        ) {
          let scopeMap = destructuredByScope.get(b.enclosing_symbol_id);
          if (!scopeMap) {
            scopeMap = new Map();
            destructuredByScope.set(b.enclosing_symbol_id, scopeMap);
          }
          let list = scopeMap.get(b.local_name);
          if (!list) {
            list = [];
            scopeMap.set(b.local_name, list);
          }
          list.push({ targetSymId: resolved.symbol_id, propName: b.prop_name });
        }
      } else if (
        b.kind === "chained_call" &&
        b.method_name &&
        b.factory_callee
      ) {
        const resolved = resolveSymbolRefInFile(
          pf,
          b.factory_callee,
          b.factory_receiver ?? null,
          b.factory_property ?? null,
          b.enclosing_symbol_id,
        );
        if (resolved) {
          for (const hit of resolveMethodsOnTarget(resolved.symbol_id, b.method_name)) {
            addEdge({
              caller_symbol_id: b.enclosing_symbol_id,
              callee_symbol_id: hit.symbol_id,
              src_path: pf.path,
              dst_path: hit.file_path,
              call_expression: b.call_expression ?? `${b.factory_callee}().${b.method_name}`,
              start_line: b.start_line,
              start_col: b.start_col,
              resolution: "exact",
            });
          }
        }
      }
    }
  }

  // Bounded fixpoint propagation for `var_alias`, `obj_var`, object-bag `arg_pass`, and runtime `class_fields`
  const applyObjSpecToPropMap = (
    pf: FileParseResult,
    enclosingSymId: string,
    targetPropMap: Map<string, Set<string>>,
    binding: Pick<ExtractedFactoryBinding, "obj_props" | "obj_spreads">,
  ): boolean => {
    let changed = false;
    for (const sp of binding.obj_spreads ?? []) {
      const spRes = lookupScopedMemberPath(
        pf,
        enclosingSymId,
        sp.var_name,
        sp.prop_path ?? [],
      );
      for (const [k, v] of spRes.subProps.entries()) {
        let s = targetPropMap.get(k);
        if (!s) {
          s = new Set();
          targetPropMap.set(k, s);
        }
        if (mergeTargetSet(s, v)) changed = true;
      }
    }
    for (const propSpec of binding.obj_props ?? []) {
      for (const ref of propSpec.refs) {
        const res = resolveTargetRef(pf, enclosingSymId, ref);
        if (res.targets.size > 0) {
          let s = targetPropMap.get(propSpec.prop_name);
          if (!s) {
            s = new Set();
            targetPropMap.set(propSpec.prop_name, s);
          }
          if (mergeTargetSet(s, res.targets)) changed = true;
        }
        for (const [subK, subV] of res.subProps.entries()) {
          const fullKey = `${propSpec.prop_name}.${subK}`;
          let s = targetPropMap.get(fullKey);
          if (!s) {
            s = new Set();
            targetPropMap.set(fullKey, s);
          }
          if (mergeTargetSet(s, subV)) changed = true;
        }
      }
    }
    return changed;
  };

  for (let round = 0; round < 6; round++) {
    let changed = false;

    for (const pf of parsedFiles) {
      const runtimeCaller = isRuntimeParseFile(pf.path);

      // Class field defaults (`direct_refs` and constructor assignments from params)
      for (const cf of pf.class_fields ?? []) {
        if (cf.direct_refs && cf.direct_refs.length > 0) {
          for (const ref of cf.direct_refs) {
            const res = resolveTargetRef(pf, cf.class_symbol_id, ref);
            if (
              res.targets.size > 0 &&
              mergeTargetSet(
                getOrCreateNestedSet(classFieldTargets, cf.class_symbol_id, cf.field_name),
                res.targets,
              )
            ) {
              changed = true;
            }
          }
        }
        if (cf.param_index !== undefined) {
          const clsParams = functionParamsById.get(cf.class_symbol_id);
          const paramName = clsParams?.[cf.param_index];
          if (cf.param_prop_path && cf.param_prop_path.length > 0 && paramName) {
            const pMap = paramPropTargetsByScope.get(cf.class_symbol_id)?.get(paramName);
            const pTargets = pMap?.get(cf.param_prop_path.join("."));
            if (
              pTargets &&
              pTargets.size > 0 &&
              mergeTargetSet(
                getOrCreateNestedSet(classFieldTargets, cf.class_symbol_id, cf.field_name),
                pTargets,
              )
            ) {
              changed = true;
            }
          } else if (!cf.param_prop_path || cf.param_prop_path.length === 0) {
            const posSet = positionalClassParamTargets
              .get(cf.class_symbol_id)
              ?.get(cf.param_index);
            if (
              posSet &&
              posSet.size > 0 &&
              mergeTargetSet(
                getOrCreateNestedSet(classFieldTargets, cf.class_symbol_id, cf.field_name),
                posSet,
              )
            ) {
              changed = true;
            }
          }
        }
      }

      for (const b of pf.factory_bindings ?? []) {
        if (b.kind === "var_alias" && b.var_name && b.source_var) {
          const srcRes = lookupScopedMemberPath(
            pf,
            b.enclosing_symbol_id,
            b.source_var,
            b.source_prop_path ?? [],
          );
          if (
            srcRes.targets.size > 0 &&
            mergeTargetSet(
              getOrCreateNestedSet(varTargetsByScope, b.enclosing_symbol_id, b.var_name),
              srcRes.targets,
            )
          ) {
            changed = true;
          }
          if (srcRes.subProps.size > 0) {
            const vpMap = getOrCreatePropMap(
              varPropTargetsByScope,
              b.enclosing_symbol_id,
              b.var_name,
            );
            for (const [k, v] of srcRes.subProps.entries()) {
              let s = vpMap.get(k);
              if (!s) {
                s = new Set();
                vpMap.set(k, s);
              }
              if (mergeTargetSet(s, v)) changed = true;
            }
          }
        } else if (b.kind === "obj_var" && b.var_name) {
          const vpMap = getOrCreatePropMap(
            varPropTargetsByScope,
            b.enclosing_symbol_id,
            b.var_name,
          );
          if (applyObjSpecToPropMap(pf, b.enclosing_symbol_id, vpMap, b)) {
            changed = true;
          }
        } else if (
          b.kind === "arg_pass" &&
          b.target_callee &&
          b.arg_index !== undefined &&
          (b.obj_props || b.obj_spreads || b.arg_prop_path || b.target_is_new || (b.arg_var_name && lookupScopedObjPropMap(pf, b.enclosing_symbol_id, b.arg_var_name)))
        ) {
          const calleeFn = resolveSymbolRefInFile(
            pf,
            b.target_callee,
            b.target_receiver ?? null,
            b.target_property ?? null,
            b.enclosing_symbol_id,
          );
          if (!calleeFn) continue;
          const isClassTarget = classMethodsByClassId.has(calleeFn.symbol_id);
          if ((b.target_is_new || isClassTarget) && !runtimeCaller) {
            // Respect E1-04 rule: test/non-runtime class instantiations must NOT bind runtime class fields
            continue;
          }
          if (b.target_is_new && isClassTarget) {
            if (b.factory_callee) {
              const fRes = resolveSymbolRefInFile(
                pf,
                b.factory_callee,
                b.factory_receiver ?? null,
                b.factory_property ?? null,
                b.enclosing_symbol_id,
              );
              if (
                fRes &&
                (factoriesById.has(fRes.symbol_id) ||
                  classMethodsByClassId.has(fRes.symbol_id))
              ) {
                let pm = positionalClassParamTargets.get(calleeFn.symbol_id);
                if (!pm) {
                  pm = new Map();
                  positionalClassParamTargets.set(calleeFn.symbol_id, pm);
                }
                let ps = pm.get(b.arg_index);
                if (!ps) {
                  ps = new Set();
                  pm.set(b.arg_index, ps);
                }
                if (!ps.has(fRes.symbol_id)) {
                  ps.add(fRes.symbol_id);
                  changed = true;
                }
              }
            } else if (b.arg_var_name) {
              const res = lookupScopedMemberPath(
                pf,
                b.enclosing_symbol_id,
                b.arg_var_name,
                b.arg_prop_path ?? [],
              );
              if (res.targets.size > 0) {
                let pm = positionalClassParamTargets.get(calleeFn.symbol_id);
                if (!pm) {
                  pm = new Map();
                  positionalClassParamTargets.set(calleeFn.symbol_id, pm);
                }
                let ps = pm.get(b.arg_index);
                if (!ps) {
                  ps = new Set();
                  pm.set(b.arg_index, ps);
                }
                if (mergeTargetSet(ps, res.targets)) changed = true;
              }
            }
          }

          const params = functionParamsById.get(calleeFn.symbol_id);
          const paramName = params?.[b.arg_index];
          if (!paramName) continue;
          const ppMap = getOrCreatePropMap(
            paramPropTargetsByScope,
            calleeFn.symbol_id,
            paramName,
          );
          if (b.obj_props || b.obj_spreads) {
            if (applyObjSpecToPropMap(pf, b.enclosing_symbol_id, ppMap, b)) {
              changed = true;
            }
          } else if (b.arg_var_name) {
            const res = lookupScopedMemberPath(
              pf,
              b.enclosing_symbol_id,
              b.arg_var_name,
              b.arg_prop_path ?? [],
            );
            for (const [k, v] of res.subProps.entries()) {
              let s = ppMap.get(k);
              if (!s) {
                s = new Set();
                ppMap.set(k, s);
              }
              if (mergeTargetSet(s, v)) changed = true;
            }
          }
        }
      }
    }

    if (!changed) break;
  }

  for (const pf of parsedFiles) {
    const fileAliases = aliasByFile.get(pf.path);
    const wildcardAliases = wildcardAliasesByFile.get(pf.path);

    for (const cs of pf.call_sites) {
      const callerSymbolId = cs.enclosing_symbol_id ?? `${pf.path}::<module>`;
      let target: ResolvedExportTarget | null = null;

      if (cs.receiver === null) {
        // Bare call: `fn()` or `new Foo()` — check lexical enclosing scopes before module top-level
        target = resolveLocalBareInScope(pf, cs.callee, callerSymbolId);
        if (!target && fileAliases) {
          const alias = fileAliases.get(cs.callee);
          if (alias) {
            if (pf.language === "go") {
              target = resolveGoPackageExport(
                alias.dst_path,
                alias.imported_name,
                parsedMap,
                resolver,
              );
            } else {
              const exportsMap = barrelResolver.getFlattenedExports(alias.dst_path);
              const lookupName =
                alias.imported_name === "*" ? "default" : alias.imported_name;
              const entry = exportsMap.get(lookupName);
              if (entry?.target) {
                target = entry.target;
              }
            }
          }
        }

        // Check wildcard/dot imports (`from .mod import *`, Go `import . "pkg"`)
        if (!target && wildcardAliases) {
          for (const wa of wildcardAliases) {
            if (pf.language === "go") {
              target = resolveGoPackageExport(
                wa.dst_path,
                cs.callee,
                parsedMap,
                resolver,
              );
            } else {
              const exportsMap = barrelResolver.getFlattenedExports(wa.dst_path);
              const entry = exportsMap.get(cs.callee);
              if (entry?.target) {
                target = entry.target;
              }
            }
            if (target) break;
          }
        }
      } else if (cs.property !== null) {
        // Member call: `receiver.property(...)` or `a.b.property(...)` or `this.field.property(...)`
        const localQual = symbolsByQualifiedPerFile.get(pf.path)!;
        // 1. `this.method()` / `self.method()` inside a class method
        if (
          (cs.receiver === "this" || cs.receiver === "self") &&
          cs.enclosing_symbol_id
        ) {
          const sepIdx = cs.enclosing_symbol_id.indexOf("::");
          if (sepIdx >= 0) {
            const enclosingQual = cs.enclosing_symbol_id.slice(sepIdx + 2);
            const dotIdx = enclosingQual.indexOf(".");
            if (dotIdx > 0) {
              const className = enclosingQual.slice(0, dotIdx);
              const methodSymId = localQual.get(`${className}.${cs.property}`);
              if (methodSymId) {
                target = {
                  symbol_id: methodSymId,
                  file_path: pf.path,
                  local_name: `${className}.${cs.property}`,
                };
              }
            }
          }
        }

        // 2. Same-file static/class method call: `MyClass.method()`
        if (!target) {
          const sameFileMember = localQual.get(`${cs.receiver}.${cs.property}`);
          if (sameFileMember) {
            target = {
              symbol_id: sameFileMember,
              file_path: pf.path,
              local_name: `${cs.receiver}.${cs.property}`,
            };
          }
        }

        // 3. Imported namespace (`ns.fn()`, `barrelNs.sub.fn()`), default/CJS (`mod.fn()`),
        //    or imported class static call (`UserService.create()`)
        if (!target && fileAliases) {
          const receiverSegments = cs.receiver.split(".");
          const rootAliasName = receiverSegments[0];
          const alias = rootAliasName ? fileAliases.get(rootAliasName) : undefined;

          if (alias) {
            if (pf.language === "go" && receiverSegments.length === 1) {
              target = resolveGoPackageExport(
                alias.dst_path,
                cs.property,
                parsedMap,
                resolver,
              );
            } else {
              // Follow chained namespace re-exports if `receiverSegments.length > 1`
              let currentFile: string | null = alias.dst_path;
              let resolvedToTarget: ResolvedExportTarget | null = null;

              if (alias.imported_name === "*") {
                // `import * as ns from "./mod"` -> follow remaining receiver segments then cs.property
                let ok = true;
                for (let i = 1; i < receiverSegments.length; i++) {
                  const seg = receiverSegments[i]!;
                  const exportsMap = barrelResolver.getFlattenedExports(currentFile!);
                  const nextEntry = exportsMap.get(seg);
                  if (nextEntry?.namespace_file) {
                    currentFile = nextEntry.namespace_file;
                  } else {
                    ok = false;
                    break;
                  }
                }
                if (ok && currentFile) {
                  const exportsMap = barrelResolver.getFlattenedExports(currentFile);
                  const hit = exportsMap.get(cs.property);
                  if (hit?.target) {
                    resolvedToTarget = hit.target;
                  }
                }
              } else if (alias.imported_name === "default" && receiverSegments.length === 1) {
                // CJS `const lib = require("./lib"); lib.fn()` or default-exported class `Svc.run()`
                const exportsMap = barrelResolver.getFlattenedExports(alias.dst_path);
                const directNamed = exportsMap.get(cs.property);
                if (directNamed?.target) {
                  resolvedToTarget = directNamed.target;
                } else {
                  const defEntry = exportsMap.get("default");
                  if (defEntry?.target) {
                    const dstQualMap = symbolsByQualifiedPerFile.get(defEntry.target.file_path);
                    const staticMember = dstQualMap?.get(
                      `${defEntry.target.local_name}.${cs.property}`,
                    );
                    if (staticMember) {
                      resolvedToTarget = {
                        symbol_id: staticMember,
                        file_path: defEntry.target.file_path,
                        local_name: `${defEntry.target.local_name}.${cs.property}`,
                      };
                    }
                  }
                }
              } else if (receiverSegments.length === 1) {
                // Named import: either `export * as sub` namespace re-export OR imported class static method
                const exportsMap = barrelResolver.getFlattenedExports(alias.dst_path);
                const namedEntry = exportsMap.get(alias.imported_name);
                if (namedEntry?.namespace_file) {
                  const subExports = barrelResolver.getFlattenedExports(
                    namedEntry.namespace_file,
                  );
                  const hit = subExports.get(cs.property);
                  if (hit?.target) {
                    resolvedToTarget = hit.target;
                  }
                } else if (namedEntry?.target) {
                  const dstQualMap = symbolsByQualifiedPerFile.get(namedEntry.target.file_path);
                  const staticMember = dstQualMap?.get(
                    `${namedEntry.target.local_name}.${cs.property}`,
                  );
                  if (staticMember) {
                    resolvedToTarget = {
                      symbol_id: staticMember,
                      file_path: namedEntry.target.file_path,
                      local_name: `${namedEntry.target.local_name}.${cs.property}`,
                    };
                  }
                }
              }

              target = resolvedToTarget;
            }
          }
        }
      }

      if (target) {
        addEdge({
          caller_symbol_id: callerSymbolId,
          callee_symbol_id: target.symbol_id,
          src_path: pf.path,
          dst_path: target.file_path,
          call_expression: cs.callee,
          start_line: cs.start_line,
          start_col: cs.start_col,
        });
      } else if (cs.receiver === null) {
        // E1-03: Destructured factory method call (`const { m } = F(); m()`)
        for (const d of lookupScopedDestructured(callerSymbolId, cs.callee)) {
          for (const hit of resolveMethodsOnTarget(d.targetSymId, d.propName)) {
            addEdge({
              caller_symbol_id: callerSymbolId,
              callee_symbol_id: hit.symbol_id,
              src_path: pf.path,
              dst_path: hit.file_path,
              call_expression: cs.callee,
              start_line: cs.start_line,
              start_col: cs.start_col,
              resolution: "exact",
            });
          }
        }
      } else if (cs.property !== null && cs.receiver) {
        // E1-03 / Points-To: Member call on `this.<field>.m()`, `opts.<prop>.m()`, or scoped var `a.m()`
        let resolvedMember = false;
        if (cs.receiver.includes(".")) {
          const parts = cs.receiver.split(".");
          const rootVar = parts[0]!;
          const propPath = parts.slice(1);
          const hitSet = lookupScopedMemberPath(
            pf,
            callerSymbolId,
            rootVar,
            propPath,
          ).targets;
          for (const targetSymId of hitSet) {
            for (const hit of resolveMethodsOnTarget(targetSymId, cs.property)) {
              resolvedMember = true;
              addEdge({
                caller_symbol_id: callerSymbolId,
                callee_symbol_id: hit.symbol_id,
                src_path: pf.path,
                dst_path: hit.file_path,
                call_expression: cs.callee,
                start_line: cs.start_line,
                start_col: cs.start_col,
                resolution: "exact",
              });
            }
          }
        }
        if (!resolvedMember) {
          for (const targetSymId of lookupScopedVarTargets(callerSymbolId, cs.receiver)) {
            for (const hit of resolveMethodsOnTarget(targetSymId, cs.property)) {
              addEdge({
                caller_symbol_id: callerSymbolId,
                callee_symbol_id: hit.symbol_id,
                src_path: pf.path,
                dst_path: hit.file_path,
                call_expression: cs.callee,
                start_line: cs.start_line,
                start_col: cs.start_col,
                resolution: "exact",
              });
            }
          }
        }
      }
    }
  }

  // Link shorthand / local-identifier factory methods `Factory#m -> localFn`
  for (const { pf, info } of factoriesById.values()) {
    const localQual = symbolsByQualifiedPerFile.get(pf.path)!;
    for (const m of info.methods) {
      if (!m.target_local_name) continue;
      let target: ResolvedExportTarget | null = null;
      if (m.target_parent_qual) {
        const nestedId = localQual.get(`${m.target_parent_qual}.${m.target_local_name}`);
        if (nestedId) {
          target = {
            symbol_id: nestedId,
            file_path: pf.path,
            local_name: `${m.target_parent_qual}.${m.target_local_name}`,
          };
        }
      }
      if (!target) {
        target = resolveSymbolRefInFile(pf, m.target_local_name, null, null, m.symbol_id);
      }
      if (target && target.symbol_id !== m.symbol_id) {
        addEdge({
          caller_symbol_id: m.symbol_id,
          callee_symbol_id: target.symbol_id,
          src_path: pf.path,
          dst_path: target.file_path,
          call_expression: m.target_local_name,
          start_line: m.start_line,
          start_col: m.start_col,
          resolution: "exact",
        });
      }
    }
  }

  // E1-03 step 3: Passed factory argument `run(F())` / `run(a)` where `run(p)` calls `p.m()` -> `resolution: "over_approx"`
  for (const pf of parsedFiles) {
    for (const b of pf.factory_bindings ?? []) {
      if (b.kind !== "arg_pass" || !b.target_callee || b.arg_index === undefined || b.target_is_new) continue;

      const passedFactoryIds = new Set<string>();
      if (b.factory_callee) {
        const fRes = resolveSymbolRefInFile(
          pf,
          b.factory_callee,
          b.factory_receiver ?? null,
          b.factory_property ?? null,
          b.enclosing_symbol_id,
        );
        if (
          fRes &&
          (factoriesById.has(fRes.symbol_id) ||
            classMethodsByClassId.has(fRes.symbol_id))
        ) {
          passedFactoryIds.add(fRes.symbol_id);
        }
      } else if (b.arg_var_name) {
        for (const tid of lookupScopedMemberPath(
          pf,
          b.enclosing_symbol_id,
          b.arg_var_name,
          b.arg_prop_path ?? [],
        ).targets) {
          passedFactoryIds.add(tid);
        }
      }
      if (passedFactoryIds.size === 0) continue;

      const calleeFn = resolveSymbolRefInFile(
        pf,
        b.target_callee,
        b.target_receiver ?? null,
        b.target_property ?? null,
        b.enclosing_symbol_id,
      );
      if (!calleeFn) continue;

      const params = functionParamsById.get(calleeFn.symbol_id);
      const paramName = params?.[b.arg_index];
      if (!paramName) continue;

      // Verify the parameter is actually called as a receiver inside `calleeFn` (`p.m()`)
      const calleeCalls = callSitesByEnclosing.get(calleeFn.symbol_id) ?? [];
      const paramMemberCall = calleeCalls.find(
        (item) => item.cs.receiver === paramName && item.cs.property !== null,
      );
      if (!paramMemberCall) continue;

      for (const fSymId of passedFactoryIds) {
        for (const hit of resolveAllMethodsOnTarget(fSymId)) {
          addEdge({
            caller_symbol_id: calleeFn.symbol_id,
            callee_symbol_id: hit.symbol_id,
            src_path: paramMemberCall.pf.path,
            dst_path: hit.file_path,
            call_expression: paramMemberCall.cs.callee,
            start_line: paramMemberCall.cs.start_line,
            start_col: paramMemberCall.cs.start_col,
            resolution: "over_approx",
          });
        }
      }
    }
  }

  edges.sort(
    (a, b) =>
      utf8Compare(a.caller_symbol_id, b.caller_symbol_id) ||
      utf8Compare(a.callee_symbol_id, b.callee_symbol_id) ||
      a.start_line - b.start_line ||
      a.start_col - b.start_col ||
      utf8Compare(a.call_expression, b.call_expression),
  );

  return edges;
}

function isFileParseResult(obj: unknown): obj is FileParseResult {
  return (
    obj !== null &&
    typeof obj === "object" &&
    "symbols" in obj &&
    "imports" in obj &&
    "exports" in obj &&
    "call_sites" in obj
  );
}

/**
 * Full incremental workspace mapping pipeline (Phases 1 + 2 + 3):
 * Walks workspace, syncs SQLite WAL cache with incremental invalidation,
 * parses only dirty code files via WASM Tree-Sitter, resolves imports & barrels,
 * persists `file_edges`, `unresolved_imports`, and `import_aliases`,
 * records dynamic imports in `opaque_edges[]`, and constructs the symbol call graph.
 */
export async function buildWorkspaceGraph(
  fixedRootOrJail: string | WorkspaceJail,
  options: BuildWorkspaceGraphOptions = {},
): Promise<WorkspaceGraph> {
  const jail =
    typeof fixedRootOrJail === "string"
      ? createWorkspaceJail(fixedRootOrJail)
      : fixedRootOrJail;

  const walkResult = walkWorkspace(jail, { config: options.config });
  const walkedByPath = new Map(walkResult.files.map((f) => [f.path, f]));

  const ownsParser = !options.codeParser;
  const codeParser = options.codeParser ?? createCodeParser({ queriesDir: options.queriesDir });

  const cache: MapCache = openMapCache(jail, {
    resolverConfigHash: walkResult.resolver_config_hash,
    engineFingerprint: options.engineFingerprint,
    queriesDir: options.queriesDir,
  });

  try {
    const plan = cache.applyIncrementalInvalidation(
      walkResult.files.map((f) => ({ path: f.path, contentHash: f.contentHash })),
    );

    const dirtySet = new Set<string>(plan.dirtyFiles);

    // If a new `.go` file was added to an existing Go package directory,
    // also invalidate any Go importers of sibling `.go` files in that package dir.
    const existingGoSiblings: string[] = [];
    for (const added of plan.addedFiles) {
      if (added.endsWith(".go") && !added.endsWith("_test.go")) {
        const addedDir = dirnamePosix(added);
        for (const f of walkResult.files) {
          if (
            f.path !== added &&
            f.path.endsWith(".go") &&
            !f.path.endsWith("_test.go") &&
            dirnamePosix(f.path) === addedDir
          ) {
            existingGoSiblings.push(f.path);
          }
        }
      }
    }
    if (existingGoSiblings.length > 0) {
      for (const revDep of cache.getReverseDependents(existingGoSiblings)) {
        if (walkedByPath.has(revDep)) {
          dirtySet.add(revDep);
        }
      }
    }

    const dirtyFiles = sortUtf8([...dirtySet]);
    let parsedFilesCount = 0;

    // 1. Parse only dirty files and persist into SQLite `files` table (single batch transaction)
    const pendingUpserts: Array<{ path: string; contentHash: string; parsedJson: string }> = [];
    for (const relPath of dirtyFiles) {
      const walked = walkedByPath.get(relPath);
      if (!walked) continue;

      const lang = detectLanguage(relPath);
      if (!lang || walked.isEnvFile || walked.skipParse) {
        pendingUpserts.push({
          path: relPath,
          contentHash: walked.contentHash,
          parsedJson: walked.skipParse ? '{"skip_parse":true}' : '{"non_code":true}',
        });
        continue;
      }

      const absSafe = jail.assertExistingInsideJail(relPath);
      const sourceText = fs.readFileSync(absSafe, "utf8");
      const parsed = await extractFileSymbols(relPath, sourceText, codeParser, lang);
      pendingUpserts.push({
        path: relPath,
        contentHash: walked.contentHash,
        parsedJson: JSON.stringify(parsed),
      });
      parsedFilesCount++;
    }
    if (pendingUpserts.length > 0) {
      cache.runInTransaction(() => {
        for (const item of pendingUpserts) {
          cache.upsertFile(item.path, item.contentHash, item.parsedJson);
        }
      });
    }

    // 2. Load all current parsed code files from SQLite
    const allCachedRows = cache.getAllFiles();
    const parsedMap = new Map<string, FileParseResult>();
    for (const row of allCachedRows) {
      const walked = walkedByPath.get(row.path);
      if (!walked || walked.skipParse) continue;
      const parsedObj: unknown = JSON.parse(row.parsed_json);
      if (isFileParseResult(parsedObj)) {
        parsedMap.set(row.path, parsedObj);
      }
    }

    const parsedFiles = [...parsedMap.values()].sort((a, b) =>
      utf8Compare(a.path, b.path),
    );

    // 3. Resolve imports for dirty code files and persist file_edges, unresolved_imports, import_aliases
    const viteAliasesByDir = await extractViteAliasesForWorkspace(
      jail,
      walkResult.files,
      codeParser,
    );
    const resolver = new WorkspaceResolver(jail, walkResult.files, {
      viteAliasesByDir,
    });

    cache.runInTransaction(() => {
      for (const relPath of dirtyFiles) {
        const parsed = parsedMap.get(relPath);
        if (!parsed) {
          cache.replaceFileEdges(relPath, []);
          cache.replaceUnresolvedImports(relPath, []);
          cache.replaceImportAliases(relPath, []);
          continue;
        }

        const edgesForFile = new Set<string>();
        const unresolvedForFile = new Map<string, UnresolvedImportReason | undefined>();
        const aliasesForFile = new Map<string, Omit<ImportAliasRow, "src_path">>();

        const recordUnresolved = (
          specifier: string,
          reason: UnresolvedImportReason | undefined,
        ): void => {
          const prev = unresolvedForFile.get(specifier);
          if (
            prev === undefined ||
            (prev === "unresolved" && reason !== undefined && reason !== "unresolved")
          ) {
            unresolvedForFile.set(specifier, reason);
          }
        };

        for (const imp of parsed.imports) {
          if (imp.is_dynamic) {
            // Static string inside dynamic import("./x") still resolves edges/unresolved
            if (imp.specifier) {
              const res = resolver.resolveImport(relPath, parsed.language, imp);
              if (res.status === "resolved") {
                for (const dst of res.dstPaths) {
                  edgesForFile.add(dst);
                }
              } else if (res.status === "unresolved") {
                recordUnresolved(imp.specifier, res.reason);
              }
            }
            continue;
          }

          if (!imp.specifier) continue;

          const res = resolver.resolveImport(relPath, parsed.language, imp);
          if (res.status === "resolved") {
            for (const dst of res.dstPaths) {
              edgesForFile.add(dst);
            }

            // Persist import_aliases for local bindings (not re-exports)
            if (
              imp.local_name &&
              imp.kind !== "export_all" &&
              imp.kind !== "export_namespace" &&
              imp.kind !== "reexport_named" &&
              imp.kind !== "side_effect"
            ) {
              const importedName =
                imp.kind === "namespace" || res.resolvedAsModule
                  ? "*"
                  : imp.kind === "default" || imp.kind === "require"
                    ? "default"
                    : (imp.imported_name ?? imp.local_name);

              aliasesForFile.set(imp.local_name, {
                local_name: imp.local_name,
                imported_name: importedName,
                dst_path: res.aliasTarget,
              });
            }
          } else if (res.status === "unresolved") {
            recordUnresolved(imp.specifier, res.reason);
          }
        }

        cache.replaceFileEdges(relPath, [...edgesForFile]);
        cache.replaceUnresolvedImports(
          relPath,
          [...unresolvedForFile.entries()].map(([specifier, reason]) =>
            reason ? { specifier, reason } : { specifier },
          ),
        );
        cache.replaceImportAliases(relPath, [...aliasesForFile.values()]);
      }
    });

    // 4. Read canonical sorted tables from SQLite
    const fileEdges = cache.getFileEdges();
    const unresolvedImports = cache.getUnresolvedImports();
    const importAliases = cache.getImportAliases();

    // 5. Collect opaque_edges[] deterministically from all parsed files' dynamic imports
    const opaqueEdges: OpaqueEdge[] = [];
    for (const pf of parsedFiles) {
      for (const imp of pf.imports) {
        if (!imp.is_dynamic) continue;
        let resolvedTarget: string | null = null;
        if (imp.specifier) {
          const res = resolver.resolveImport(pf.path, pf.language, imp);
          if (res.status === "resolved") {
            resolvedTarget = res.aliasTarget;
          }
        }
        opaqueEdges.push({
          src_path: pf.path,
          kind: imp.kind === "require" ? "dynamic_require" : "dynamic_import",
          specifier: imp.specifier,
          raw_expression:
            imp.raw_specifier_expr ??
            (imp.specifier !== null ? JSON.stringify(imp.specifier) : ""),
          resolved_target: resolvedTarget,
          start_line: imp.start_line,
          start_col: imp.start_col,
        });
      }
    }
    opaqueEdges.sort(
      (a, b) =>
        utf8Compare(a.src_path, b.src_path) ||
        a.start_line - b.start_line ||
        a.start_col - b.start_col ||
        utf8Compare(a.raw_expression, b.raw_expression),
    );

    // 6. Flatten barrels & construct call graph
    const barrelResolver = new BarrelExportResolver(
      parsedMap,
      resolver,
      importAliases,
    );
    const nonRuntimeOrTestFiles = new Set<string>(
      walkResult.files
        .filter((f) => f.nonRuntime || TEST_OR_FIXTURE_FILE_RE.test(f.path))
        .map((f) => f.path),
    );
    const callGraph = buildCallGraph(
      parsedFiles,
      parsedMap,
      importAliases,
      barrelResolver,
      resolver,
      nonRuntimeOrTestFiles,
    );

    const cachedFilesCount = parsedFiles.length - parsedFilesCount;

    return {
      rootReal: walkResult.rootReal,
      resolver_config_hash: walkResult.resolver_config_hash,
      files: walkResult.files,
      skipped_files: walkResult.skipped_files,
      excluded: walkResult.excluded,
      parsed_files: parsedFiles,
      file_edges: fileEdges,
      unresolved_imports: unresolvedImports,
      import_aliases: importAliases,
      opaque_edges: opaqueEdges,
      call_graph: callGraph,
      stats: {
        total_walked_files: walkResult.files.length,
        total_code_files: parsedFiles.length,
        parsed_files_count: parsedFilesCount,
        cached_files_count: cachedFilesCount,
        cache_was_wiped: cache.wasWiped,
      },
    };
  } finally {
    cache.close();
    if (ownsParser) {
      codeParser.dispose();
    }
  }
}
