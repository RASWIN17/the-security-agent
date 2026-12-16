import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type { MapWarning } from "../config.js";
import {
  parsePackageLockDetailed,
  parsePnpmLockYaml,
} from "../extractors/env-and-configs.js";
import { extractJsRealtimeAndRouteConfig } from "../extractors/realtime.js";
import { sortUtf8, utf8Compare } from "../utils/determinism.js";
import {
  emptyAdapterFileResult,
  type AdapterFileResult,
  type AdapterManifestResult,
  type DirectiveKind,
  type Engine2DependencyRecord,
  type LanguageAdapter,
  type PackageFramework,
  type PackageRecord,
  type RepoFileInput,
} from "./adapter.js";
import YAML from "yaml";
import { normalizeLF } from "../utils/determinism.js";
import type { SupportedLanguage } from "../parser.js";

const MULTIPART_PACKAGES = new Set([
  "multer",
  "busboy",
  "formidable",
  "@fastify/multipart",
  "multiparty",
  "express-fileupload",
]);

function unquoteJsString(node: Node): string | null {
  if (node.type === "string") {
    const t = node.text;
    if (t.length >= 2) {
      const a = t[0];
      const b = t[t.length - 1];
      if ((a === '"' && b === '"') || (a === "'" && b === "'")) {
        return t.slice(1, -1);
      }
    }
  } else if (node.type === "template_string") {
    // Only static template literal without interpolations
    if (!node.namedChildren.some((c) => c?.type === "template_substitution")) {
      const t = node.text;
      if (t.length >= 2 && t.startsWith("`") && t.endsWith("`")) {
        return t.slice(1, -1);
      }
    }
  }
  return null;
}

/**
 * Extracts React/Next.js `"use client"` and `"use server"` directives from a
 * JS/TS/JSX/TSX AST without matching ordinary string literals.
 */
export function extractJsDirectivesFromTree(rootNode: Node): DirectiveKind[] {
  const directives = new Set<DirectiveKind>();

  // 1. Module prologue directives (leading expression statements before non-directive code)
  for (const child of rootNode.namedChildren) {
    if (!child) continue;
    if (child.type === "comment" || child.type === "hash_bang_line") continue;
    if (child.type === "expression_statement") {
      const expr = child.namedChildren.find((c): c is Node => c !== null);
      const val = expr ? unquoteJsString(expr) : null;
      if (val === "use client" || val === "use server") {
        directives.add(val);
        continue;
      }
    }
    break;
  }

  // 2. Inline function-level `"use server"` directive prologues
  if (!directives.has("use server")) {
    const blocks = rootNode.descendantsOfType("statement_block");
    for (const block of blocks) {
      if (!block) continue;
      for (const child of block.namedChildren) {
        if (!child) continue;
        if (child.type === "comment") continue;
        if (child.type === "expression_statement") {
          const expr = child.namedChildren.find((c): c is Node => c !== null);
          if (expr && unquoteJsString(expr) === "use server") {
            directives.add("use server");
          }
        }
        break;
      }
      if (directives.has("use server")) break;
    }
  }

  return sortUtf8([...directives]) as DirectiveKind[];
}

/**
 * Inspects a JS/TS/JSX/TSX AST for multipart upload signals and SSE/WebSocket
 * realtime signals (zero regex on source code).
 */
export function detectJsMultipartAndRealtime(
  rootNode: Node,
  options: { hasRealtimeOverride?: boolean } = {},
): {
  hasMultipart: boolean;
  hasRealtime: boolean;
} {
  let hasMultipart = false;

  const cursor = rootNode.walk();
  try {
    let visiting = true;
    while (visiting) {
      const node = cursor.currentNode;

      if (node.type === "import_statement") {
        const src = node.childForFieldName("source");
        const spec = src ? unquoteJsString(src) : null;
        if (spec && MULTIPART_PACKAGES.has(spec)) {
          hasMultipart = true;
        }
      } else if (node.type === "call_expression") {
        const fn = node.childForFieldName("function");
        const args = node.childForFieldName("arguments");
        if (fn?.type === "identifier") {
          if (fn.text === "require" && args) {
            const first = args.namedChildren.find((c): c is Node => c !== null);
            const spec = first ? unquoteJsString(first) : null;
            if (spec && MULTIPART_PACKAGES.has(spec)) {
              hasMultipart = true;
            }
          } else if (MULTIPART_PACKAGES.has(fn.text)) {
            hasMultipart = true;
          }
        } else if (fn?.type === "member_expression") {
          const prop = fn.childForFieldName("property")?.text;
          if (prop === "formData") {
            hasMultipart = true;
          }
        }
      } else if (node.type === "new_expression") {
        const ctor = node.childForFieldName("constructor")?.text ?? "";
        const leaf = ctor.split(".").pop() ?? ctor;
        if (leaf === "FormData" || leaf === "Busboy" || leaf === "IncomingForm") {
          hasMultipart = true;
        }
      } else if (node.type === "string" || node.type === "template_string") {
        const strVal = unquoteJsString(node);
        if (strVal !== null && strVal.toLowerCase().includes("multipart/form-data")) {
          hasMultipart = true;
        }
      }

      if (hasMultipart) {
        break;
      }

      if (cursor.gotoFirstChild()) continue;
      while (!cursor.gotoNextSibling()) {
        if (!cursor.gotoParent()) {
          visiting = false;
          break;
        }
      }
    }
  } finally {
    cursor.delete();
  }

  const hasRealtime =
    options.hasRealtimeOverride !== undefined
      ? options.hasRealtimeOverride
      : extractJsRealtimeAndRouteConfig(rootNode, "").hasFileRealtime;
  return { hasMultipart, hasRealtime };
}

function extractDirectivesAndMultipartSinglePass(
  rootNode: Node,
  hasRealtimeOverride?: boolean,
): {
  directives: DirectiveKind[];
  hasMultipart: boolean;
  hasRealtime: boolean;
} {
  const directives = new Set<DirectiveKind>();
  let hasMultipart = false;

  // 1. Module prologue directives
  for (const child of rootNode.namedChildren) {
    if (!child) continue;
    if (child.type === "comment" || child.type === "hash_bang_line") continue;
    if (child.type === "expression_statement") {
      const expr = child.namedChildren.find((c): c is Node => c !== null);
      const val = expr ? unquoteJsString(expr) : null;
      if (val === "use client" || val === "use server") {
        directives.add(val);
        continue;
      }
    }
    break;
  }

  // 2. Single AST walk for both inline `"use server"` statement blocks and multipart signals
  const cursor = rootNode.walk();
  try {
    let visiting = true;
    while (visiting) {
      const node = cursor.currentNode;
      if (!directives.has("use server") && node.type === "statement_block") {
        for (const child of node.namedChildren) {
          if (!child) continue;
          if (child.type === "comment") continue;
          if (child.type === "expression_statement") {
            const expr = child.namedChildren.find((c): c is Node => c !== null);
            if (expr && unquoteJsString(expr) === "use server") {
              directives.add("use server");
            }
          }
          break;
        }
      } else if (!hasMultipart) {
        if (node.type === "import_statement") {
          const src = node.childForFieldName("source");
          const spec = src ? unquoteJsString(src) : null;
          if (spec && MULTIPART_PACKAGES.has(spec)) {
            hasMultipart = true;
          }
        } else if (node.type === "call_expression") {
          const fn = node.childForFieldName("function");
          const args = node.childForFieldName("arguments");
          if (fn?.type === "identifier") {
            if (fn.text === "require" && args) {
              const first = args.namedChildren.find((c): c is Node => c !== null);
              const spec = first ? unquoteJsString(first) : null;
              if (spec && MULTIPART_PACKAGES.has(spec)) {
                hasMultipart = true;
              }
            } else if (MULTIPART_PACKAGES.has(fn.text)) {
              hasMultipart = true;
            }
          } else if (fn?.type === "member_expression") {
            const prop = fn.childForFieldName("property")?.text;
            if (prop === "formData") {
              hasMultipart = true;
            }
          }
        } else if (node.type === "new_expression") {
          const ctor = node.childForFieldName("constructor")?.text ?? "";
          const leaf = ctor.split(".").pop() ?? ctor;
          if (leaf === "FormData" || leaf === "Busboy" || leaf === "IncomingForm") {
            hasMultipart = true;
          }
        } else if (node.type === "string" || node.type === "template_string") {
          const strVal = unquoteJsString(node);
          if (strVal !== null && strVal.toLowerCase().includes("multipart/form-data")) {
            hasMultipart = true;
          }
        }
      }

      if (directives.has("use server") && hasMultipart) {
        break;
      }

      if (cursor.gotoFirstChild()) continue;
      while (!cursor.gotoNextSibling()) {
        if (!cursor.gotoParent()) {
          visiting = false;
          break;
        }
      }
    }
  } finally {
    cursor.delete();
  }

  const hasRealtime =
    hasRealtimeOverride !== undefined
      ? hasRealtimeOverride
      : extractJsRealtimeAndRouteConfig(rootNode, "").hasFileRealtime;
  return {
    directives: sortUtf8([...directives]) as DirectiveKind[],
    hasMultipart,
    hasRealtime,
  };
}

function detectNpmFramework(allDepNames: ReadonlySet<string>): PackageFramework {
  if (allDepNames.has("next")) return "nextjs";
  if (allDepNames.has("@nestjs/core") || allDepNames.has("@nestjs/common")) {
    return "nestjs";
  }
  if (allDepNames.has("@angular/core")) return "angular_spa";
  if (allDepNames.has("svelte") || allDepNames.has("@sveltejs/kit")) {
    return "svelte_spa";
  }
  if (allDepNames.has("vue") || allDepNames.has("nuxt")) return "vue_spa";
  if (allDepNames.has("react-scripts")) return "cra_spa";
  if (allDepNames.has("vite")) return "vite_spa";
  if (allDepNames.has("express")) return "express";
  return "unknown";
}

function collectDirectDepRangesFromPkgJson(
  pkg: Record<string, unknown>,
): Map<string, string> {
  const ranges = new Map<string, string>();
  const sections = [
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
  ] as const;
  for (const sec of sections) {
    const obj = pkg[sec];
    if (obj && typeof obj === "object" && !Array.isArray(obj)) {
      for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
        if (typeof v === "string" && !ranges.has(k)) {
          ranges.set(k, v);
        }
      }
    }
  }
  return ranges;
}

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

function parseSemverVersion(raw: string): ParsedSemver | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/.exec(
    raw.trim(),
  );
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ? m[4].split(".") : [],
  };
}

function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i++) {
    const pa = a.prerelease[i];
    const pb = b.prerelease[i];
    if (pa === undefined) return -1;
    if (pb === undefined) return 1;
    if (pa === pb) continue;
    const na = /^\d+$/.test(pa) ? Number(pa) : null;
    const nb = /^\d+$/.test(pb) ? Number(pb) : null;
    if (na !== null && nb !== null) return na - nb;
    if (na !== null) return -1;
    if (nb !== null) return 1;
    return pa < pb ? -1 : 1;
  }
  return 0;
}

interface PartialSemver {
  major: number | null;
  minor: number | null;
  patch: number | null;
  prerelease: string[];
}

function parsePartialSemver(raw: string): PartialSemver | null {
  const trimmed = raw.trim().replace(/^v/, "");
  if (trimmed === "*" || trimmed === "x" || trimmed === "X") {
    return { major: null, minor: null, patch: null, prerelease: [] };
  }
  const m =
    /^(\d+|x|X|\*)(?:\.(\d+|x|X|\*)(?:\.(\d+|x|X|\*)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?)?)?$/.exec(
      trimmed,
    );
  if (!m) return null;
  const toNum = (s: string | undefined): number | null =>
    s !== undefined && /^\d+$/.test(s) ? Number(s) : null;
  return {
    major: toNum(m[1]),
    minor: toNum(m[2]),
    patch: toNum(m[3]),
    prerelease: m[4] ? m[4].split(".") : [],
  };
}

function cmpOp(
  installed: ParsedSemver,
  op: ">=" | "<=" | ">" | "<" | "=",
  bound: ParsedSemver,
): boolean {
  const c = compareSemver(installed, bound);
  switch (op) {
    case ">=":
      return c >= 0;
    case "<=":
      return c <= 0;
    case ">":
      return c > 0;
    case "<":
      return c < 0;
    case "=":
      return c === 0;
  }
}

function checkSimpleComparator(
  installed: ParsedSemver,
  token: string,
): boolean | null {
  const t = token.trim();
  if (!t || t === "*" || t === "x" || t === "X") return true;

  const caretMatch = /^\^(.+)$/.exec(t);
  if (caretMatch && caretMatch[1]) {
    const p = parsePartialSemver(caretMatch[1]);
    if (!p || p.major === null) return null;
    const lo: ParsedSemver = {
      major: p.major,
      minor: p.minor ?? 0,
      patch: p.patch ?? 0,
      prerelease: p.prerelease,
    };
    let hi: ParsedSemver;
    if (p.major > 0) {
      hi = { major: p.major + 1, minor: 0, patch: 0, prerelease: [] };
    } else if (p.minor !== null && p.minor > 0) {
      hi = { major: 0, minor: p.minor + 1, patch: 0, prerelease: [] };
    } else if (p.minor === null) {
      hi = { major: 1, minor: 0, patch: 0, prerelease: [] };
    } else if (p.patch !== null) {
      hi = { major: 0, minor: 0, patch: p.patch + 1, prerelease: [] };
    } else {
      hi = { major: 0, minor: 1, patch: 0, prerelease: [] };
    }
    return cmpOp(installed, ">=", lo) && cmpOp(installed, "<", hi);
  }

  const tildeMatch = /^~(.+)$/.exec(t);
  if (tildeMatch && tildeMatch[1]) {
    const p = parsePartialSemver(tildeMatch[1]);
    if (!p || p.major === null) return null;
    const lo: ParsedSemver = {
      major: p.major,
      minor: p.minor ?? 0,
      patch: p.patch ?? 0,
      prerelease: p.prerelease,
    };
    const hi: ParsedSemver =
      p.minor === null
        ? { major: p.major + 1, minor: 0, patch: 0, prerelease: [] }
        : { major: p.major, minor: p.minor + 1, patch: 0, prerelease: [] };
    return cmpOp(installed, ">=", lo) && cmpOp(installed, "<", hi);
  }

  const opMatch = /^(>=|<=|>|<|=)(.+)$/.exec(t);
  if (opMatch && opMatch[1] && opMatch[2]) {
    const op = opMatch[1] as ">=" | "<=" | ">" | "<" | "=";
    const p = parsePartialSemver(opMatch[2]);
    if (!p || p.major === null) return null;
    if (op === "<=" && (p.minor === null || p.patch === null)) {
      const hi: ParsedSemver =
        p.minor === null
          ? { major: p.major + 1, minor: 0, patch: 0, prerelease: [] }
          : { major: p.major, minor: p.minor + 1, patch: 0, prerelease: [] };
      return cmpOp(installed, "<", hi);
    }
    if (op === ">" && (p.minor === null || p.patch === null)) {
      const lo: ParsedSemver =
        p.minor === null
          ? { major: p.major + 1, minor: 0, patch: 0, prerelease: [] }
          : { major: p.major, minor: p.minor + 1, patch: 0, prerelease: [] };
      return cmpOp(installed, ">=", lo);
    }
    const bound: ParsedSemver = {
      major: p.major,
      minor: p.minor ?? 0,
      patch: p.patch ?? 0,
      prerelease: p.prerelease,
    };
    return cmpOp(installed, op, bound);
  }

  // Bare version or X-range (`1.2.3`, `1.2`, `1`, `1.x`, `1.2.x`)
  const p = parsePartialSemver(t);
  if (!p) return null;
  if (p.major === null) return true;
  if (p.minor === null) {
    return (
      cmpOp(installed, ">=", { major: p.major, minor: 0, patch: 0, prerelease: [] }) &&
      cmpOp(installed, "<", { major: p.major + 1, minor: 0, patch: 0, prerelease: [] })
    );
  }
  if (p.patch === null) {
    return (
      cmpOp(installed, ">=", {
        major: p.major,
        minor: p.minor,
        patch: 0,
        prerelease: [],
      }) &&
      cmpOp(installed, "<", {
        major: p.major,
        minor: p.minor + 1,
        patch: 0,
        prerelease: [],
      })
    );
  }
  return (
    compareSemver(installed, {
      major: p.major,
      minor: p.minor,
      patch: p.patch,
      prerelease: p.prerelease,
    }) === 0
  );
}

/**
 * Zero-dependency npm semver range evaluator. Returns `null` for non-semver
 * specifiers (`workspace:*`, `file:`, `git+`, URLs, dist-tags) so callers only
 * emit warnings on concrete semver mismatches.
 */
export function satisfiesSemverRange(
  versionStr: string,
  rangeStr: string,
): boolean | null {
  const installed = parseSemverVersion(versionStr);
  if (!installed) return null;
  const trimmed = rangeStr.trim();
  if (!trimmed || trimmed === "*" || trimmed === "x" || trimmed === "X") {
    return true;
  }
  if (
    /^(?:workspace:|file:|link:|portal:|patch:|npm:|catalog:|git\+|https?:|ssh:|github:|gitlab:|bitbucket:|latest$|next$|canary$|beta$|alpha$|rc$)/i.test(
      trimmed,
    )
  ) {
    return null;
  }

  const branches = trimmed.split("||");
  let anyUnparseable = false;

  for (const rawBranch of branches) {
    const branch = rawBranch.trim();
    if (!branch) continue;

    // Hyphen range `A - B`
    const hyphenParts = branch.split(/\s+-\s+/);
    if (hyphenParts.length === 2 && hyphenParts[0] && hyphenParts[1]) {
      const loOk = checkSimpleComparator(installed, `>=${hyphenParts[0].trim()}`);
      const hiOk = checkSimpleComparator(installed, `<=${hyphenParts[1].trim()}`);
      if (loOk === null || hiOk === null) {
        anyUnparseable = true;
        continue;
      }
      if (loOk && hiOk) return true;
      continue;
    }

    // Normalize space after operators (`>= 1.0.0` -> `>=1.0.0`)
    const compact = branch.replace(/(>=|<=|>|<|=|\^|~)\s+/g, "$1");
    const tokens = compact.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;

    let branchOk = true;
    let branchValid = true;
    for (const tok of tokens) {
      const res = checkSimpleComparator(installed, tok);
      if (res === null) {
        branchValid = false;
        anyUnparseable = true;
        break;
      }
      if (!res) {
        branchOk = false;
      }
    }
    if (branchValid && branchOk) {
      return true;
    }
  }

  return anyUnparseable ? null : false;
}

function collectDirectDepNamesFromPkgJson(pkg: Record<string, unknown>): Set<string> {
  const names = new Set<string>();
  const sections = [
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
  ] as const;
  for (const sec of sections) {
    const obj = pkg[sec];
    if (obj && typeof obj === "object" && !Array.isArray(obj)) {
      for (const k of Object.keys(obj as Record<string, unknown>)) {
        names.add(k);
      }
    }
  }
  return names;
}

function collectDirectNamesFromPnpmLock(content: string): Set<string> {
  const names = new Set<string>();
  try {
    const doc = YAML.parse(normalizeLF(content)) as Record<string, unknown> | null;
    if (!doc || typeof doc !== "object") return names;
    const collectSection = (obj: unknown): void => {
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) return;
      for (const k of Object.keys(obj as Record<string, unknown>)) {
        names.add(k);
      }
    };
    collectSection(doc["dependencies"]);
    collectSection(doc["devDependencies"]);
    collectSection(doc["optionalDependencies"]);
    const importers = doc["importers"];
    if (importers && typeof importers === "object" && !Array.isArray(importers)) {
      for (const imp of Object.values(importers as Record<string, unknown>)) {
        if (!imp || typeof imp !== "object") continue;
        const rec = imp as Record<string, unknown>;
        collectSection(rec["dependencies"]);
        collectSection(rec["devDependencies"]);
        collectSection(rec["optionalDependencies"]);
      }
    }
  } catch {
    // Ignore malformed yaml
  }
  return names;
}

function collectDirectNamesFromPackageLock(content: string): Set<string> {
  const names = new Set<string>();
  try {
    const doc = JSON.parse(normalizeLF(content)) as Record<string, unknown>;
    const pkgs = doc["packages"];
    if (pkgs && typeof pkgs === "object" && !Array.isArray(pkgs)) {
      for (const [pkgKey, rawInfo] of Object.entries(
        pkgs as Record<string, unknown>,
      )) {
        // Root ("") and workspace entries (do not contain "node_modules/") list direct deps
        if (pkgKey.includes("node_modules/")) continue;
        if (!rawInfo || typeof rawInfo !== "object") continue;
        for (const k of collectDirectDepNamesFromPkgJson(
          rawInfo as Record<string, unknown>,
        )) {
          names.add(k);
        }
      }
    }
  } catch {
    // Ignore malformed json
  }
  return names;
}

/**
 * Wraps Engine 1's existing JS/TS/TSX parsing & lockfile extraction behind the
 * `LanguageAdapter` interface and provides Engine 2 contract metadata
 * (`directives`, `packages[]`, `is_direct` lockfile dependencies, multipart &
 * realtime signals).
 */
export class JavaScriptLanguageAdapter implements LanguageAdapter {
  public readonly id = "javascript";
  public readonly languages = ["typescript", "tsx", "javascript"] as const;
  public readonly extensions = [
    ".ts",
    ".mts",
    ".cts",
    ".tsx",
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
  ] as const;
  public readonly authoritativeExtractor = false;
  public readonly supportsVerifiedNoneGuards = true;

  public parseFile(
    ast: Tree | null,
    _source: string,
    _filePath: string,
    options?: { language?: SupportedLanguage; hasRealtimeOverride?: boolean },
  ): AdapterFileResult {
    const result = emptyAdapterFileResult();
    if (!ast) return result;
    const single = extractDirectivesAndMultipartSinglePass(
      ast.rootNode,
      options?.hasRealtimeOverride,
    );
    result.directives = single.directives;
    result.hasMultipart = single.hasMultipart;
    result.hasRealtime = single.hasRealtime;
    return result;
  }

  public parseManifests(repoFiles: readonly RepoFileInput[]): AdapterManifestResult {
    const packages: PackageRecord[] = [];
    const directDepNames = new Set<string>();
    const rootDeclaredRanges = new Map<string, string>();
    const depMap = new Map<string, Engine2DependencyRecord>();
    const warnings: MapWarning[] = [];

    // Pass 1: Read all package.json manifests for packages[], direct dep names, and root declared ranges
    for (const file of repoFiles) {
      const base = path.posix.basename(file.path);
      if (base !== "package.json") continue;
      let parsed: unknown;
      try {
        parsed = JSON.parse(normalizeLF(file.readContent()));
      } catch {
        continue;
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
      const pkg = parsed as Record<string, unknown>;
      const direct = collectDirectDepNamesFromPkgJson(pkg);
      for (const name of direct) {
        directDepNames.add(name);
      }

      const dir = path.posix.dirname(file.path);
      const rootDir = dir === "." ? "." : dir;
      if (rootDir === ".") {
        for (const [k, v] of collectDirectDepRangesFromPkgJson(pkg).entries()) {
          rootDeclaredRanges.set(k, v);
        }
      }
      packages.push({
        root_dir: rootDir,
        ecosystem: "npm",
        framework: detectNpmFramework(direct),
      });
    }

    // Pass 2: Read npm lockfiles (`package-lock.json`, `pnpm-lock.yaml`) and cross-reference `is_direct`
    const lockfileContents: Array<{ kind: "npm" | "pnpm"; path: string; content: string }> = [];
    for (const file of repoFiles) {
      const base = path.posix.basename(file.path);
      if (base === "package-lock.json") {
        const content = file.readContent();
        lockfileContents.push({ kind: "npm", path: file.path, content });
        for (const k of collectDirectNamesFromPackageLock(content)) {
          directDepNames.add(k);
        }
        // Fallback declared ranges from lockfile root entry `packages[""]` when root package.json absent
        if (rootDeclaredRanges.size === 0) {
          try {
            const doc = JSON.parse(normalizeLF(content)) as Record<string, unknown>;
            const pkgs = doc["packages"];
            if (pkgs && typeof pkgs === "object" && !Array.isArray(pkgs)) {
              const rootEntry = (pkgs as Record<string, unknown>)[""];
              if (rootEntry && typeof rootEntry === "object" && !Array.isArray(rootEntry)) {
                for (const [k, v] of collectDirectDepRangesFromPkgJson(
                  rootEntry as Record<string, unknown>,
                ).entries()) {
                  rootDeclaredRanges.set(k, v);
                }
              }
            }
          } catch {
            // Ignore malformed json
          }
        }
      } else if (base === "pnpm-lock.yaml") {
        const content = file.readContent();
        lockfileContents.push({ kind: "pnpm", path: file.path, content });
        for (const k of collectDirectNamesFromPnpmLock(content)) {
          directDepNames.add(k);
        }
      }
    }

    for (const lf of lockfileContents) {
      if (lf.kind === "npm") {
        const detailed = parsePackageLockDetailed(lf.content);
        for (const entry of detailed) {
          const isDirect = entry.isTopLevel && directDepNames.has(entry.name);
          const key = `npm\0${entry.name}\0${entry.version}`;

          if (isDirect) {
            const declaredRange = rootDeclaredRanges.get(entry.name);
            if (declaredRange !== undefined) {
              const ok = satisfiesSemverRange(entry.version, declaredRange);
              if (ok === false) {
                warnings.push({
                  code: "lockfile_version_mismatch",
                  file_path: lf.path,
                  message: `Root lockfile version ${entry.name}@${entry.version} does not satisfy declared range "${declaredRange}"`,
                });
              }
            }
          }

          const existing = depMap.get(key);
          if (existing) {
            if (isDirect) {
              existing.is_direct = true;
              delete existing.nested_under;
            } else if (!existing.is_direct && entry.nestedUnder && !existing.nested_under) {
              existing.nested_under = entry.nestedUnder;
            }
          } else {
            depMap.set(key, {
              name: entry.name,
              version: entry.version,
              ecosystem: "npm",
              is_direct: isDirect,
              ...(!isDirect && entry.nestedUnder
                ? { nested_under: entry.nestedUnder }
                : {}),
            });
          }
        }
      } else {
        const parsedDeps = parsePnpmLockYaml(lf.path, lf.content);
        for (const d of parsedDeps) {
          const key = `npm\0${d.name}\0${d.version}`;
          const isDirect = directDepNames.has(d.name);
          const existing = depMap.get(key);
          if (existing) {
            if (isDirect) existing.is_direct = true;
          } else {
            depMap.set(key, {
              name: d.name,
              version: d.version,
              ecosystem: "npm",
              is_direct: isDirect,
            });
          }
        }
      }
    }

    packages.sort(
      (a, b) =>
        utf8Compare(a.root_dir, b.root_dir) ||
        utf8Compare(a.ecosystem, b.ecosystem),
    );
    const dependencies = [...depMap.values()].sort(
      (a, b) =>
        utf8Compare(a.ecosystem, b.ecosystem) ||
        utf8Compare(a.name, b.name) ||
        utf8Compare(a.version, b.version),
    );

    return {
      packages,
      dependencies,
      ...(warnings.length > 0 ? { warnings } : {}),
    };
  }
}

export const javascriptAdapter = new JavaScriptLanguageAdapter();
