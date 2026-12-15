import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import {
  parsePackageLockJson,
  parsePnpmLockYaml,
} from "../extractors/env-and-configs.js";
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

const MULTIPART_PACKAGES = new Set([
  "multer",
  "busboy",
  "formidable",
  "@fastify/multipart",
  "multiparty",
  "express-fileupload",
]);

const REALTIME_PACKAGES = new Set([
  "ws",
  "socket.io",
  "socket.io-client",
  "uWebSockets.js",
  "express-ws",
  "@fastify/websocket",
  "eventsource",
  "sse.js",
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
export function detectJsMultipartAndRealtime(rootNode: Node): {
  hasMultipart: boolean;
  hasRealtime: boolean;
} {
  let hasMultipart = false;
  let hasRealtime = false;

  const cursor = rootNode.walk();
  try {
    let visiting = true;
    while (visiting) {
      const node = cursor.currentNode;

      if (node.type === "import_statement") {
        const src = node.childForFieldName("source");
        const spec = src ? unquoteJsString(src) : null;
        if (spec) {
          if (MULTIPART_PACKAGES.has(spec)) hasMultipart = true;
          if (REALTIME_PACKAGES.has(spec)) hasRealtime = true;
        }
      } else if (node.type === "call_expression") {
        const fn = node.childForFieldName("function");
        const args = node.childForFieldName("arguments");
        if (fn?.type === "identifier") {
          if (fn.text === "require" && args) {
            const first = args.namedChildren.find((c): c is Node => c !== null);
            const spec = first ? unquoteJsString(first) : null;
            if (spec) {
              if (MULTIPART_PACKAGES.has(spec)) hasMultipart = true;
              if (REALTIME_PACKAGES.has(spec)) hasRealtime = true;
            }
          } else if (MULTIPART_PACKAGES.has(fn.text)) {
            hasMultipart = true;
          }
        } else if (fn?.type === "member_expression") {
          const prop = fn.childForFieldName("property")?.text;
          if (prop === "formData") {
            hasMultipart = true;
          } else if (prop === "ws") {
            // express-ws `app.ws(...)`
            hasRealtime = true;
          }
        }
      } else if (node.type === "new_expression") {
        const ctor = node.childForFieldName("constructor")?.text ?? "";
        const leaf = ctor.split(".").pop() ?? ctor;
        if (
          leaf === "WebSocket" ||
          leaf === "WebSocketServer" ||
          leaf === "EventSource" ||
          leaf === "Server" && rootNode.text.includes("socket.io")
        ) {
          hasRealtime = true;
        } else if (leaf === "FormData" || leaf === "Busboy" || leaf === "IncomingForm") {
          hasMultipart = true;
        }
      } else if (node.type === "string" || node.type === "template_string") {
        const strVal = unquoteJsString(node);
        if (strVal !== null) {
          const lower = strVal.toLowerCase();
          if (lower.includes("multipart/form-data")) {
            hasMultipart = true;
          }
          if (lower.includes("text/event-stream")) {
            hasRealtime = true;
          }
        }
      }

      if (hasMultipart && hasRealtime) {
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

  return { hasMultipart, hasRealtime };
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

  public parseFile(
    ast: Tree | null,
    _source: string,
    _filePath: string,
  ): AdapterFileResult {
    const result = emptyAdapterFileResult();
    if (!ast) return result;
    const root = ast.rootNode;
    result.directives = extractJsDirectivesFromTree(root);
    const signals = detectJsMultipartAndRealtime(root);
    result.hasMultipart = signals.hasMultipart;
    result.hasRealtime = signals.hasRealtime;
    return result;
  }

  public parseManifests(repoFiles: readonly RepoFileInput[]): AdapterManifestResult {
    const packages: PackageRecord[] = [];
    const directDepNames = new Set<string>();
    const depMap = new Map<string, Engine2DependencyRecord>();

    // Pass 1: Read all package.json manifests for packages[] and direct dep names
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
      } else if (base === "pnpm-lock.yaml") {
        const content = file.readContent();
        lockfileContents.push({ kind: "pnpm", path: file.path, content });
        for (const k of collectDirectNamesFromPnpmLock(content)) {
          directDepNames.add(k);
        }
      }
    }

    for (const lf of lockfileContents) {
      const parsedDeps =
        lf.kind === "npm"
          ? parsePackageLockJson(lf.path, lf.content)
          : parsePnpmLockYaml(lf.path, lf.content);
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

    return { packages, dependencies };
  }
}

export const javascriptAdapter = new JavaScriptLanguageAdapter();
