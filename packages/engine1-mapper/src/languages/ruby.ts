import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type { SqlColumn, SqlTable } from "../extractors/data.js";
import type { RouteEntryPoint } from "../extractors/routes.js";
import { buildAstSkeleton } from "../extractors/symbols.js";
import {
  hashContent,
  normalizeLF,
  sortUtf8,
  utf8Compare,
} from "../utils/determinism.js";
import {
  emptyAdapterFileResult,
  joinRoutePath,
  normalizeNonJsRouteParams,
  type AdapterFileResult,
  type AdapterManifestResult,
  type Engine2DependencyRecord,
  type LanguageAdapter,
  type PackageFramework,
  type PackageRecord,
  type RepoFileInput,
} from "./adapter.js";
import { extractRawSqlTargets } from "./sql-helpers.js";

const RAILS_HTTP_METHODS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "options",
  "head",
  "match",
]);

interface RailsResourceSpec {
  action: string;
  method: string;
  suffix: string;
}

const RAILS_PLURAL_RESOURCE_ACTIONS: readonly RailsResourceSpec[] = [
  { action: "index", method: "GET", suffix: "" },
  { action: "new", method: "GET", suffix: "/new" },
  { action: "create", method: "POST", suffix: "" },
  { action: "show", method: "GET", suffix: "/{id}" },
  { action: "edit", method: "GET", suffix: "/{id}/edit" },
  { action: "update", method: "PATCH", suffix: "/{id}" },
  { action: "update", method: "PUT", suffix: "/{id}" },
  { action: "destroy", method: "DELETE", suffix: "/{id}" },
];

const RAILS_SINGULAR_RESOURCE_ACTIONS: readonly RailsResourceSpec[] = [
  { action: "new", method: "GET", suffix: "/new" },
  { action: "create", method: "POST", suffix: "" },
  { action: "show", method: "GET", suffix: "" },
  { action: "edit", method: "GET", suffix: "/edit" },
  { action: "update", method: "PATCH", suffix: "" },
  { action: "update", method: "PUT", suffix: "" },
  { action: "destroy", method: "DELETE", suffix: "" },
];

const RUBY_HTTP_PACKAGES = new Set([
  "Net::HTTP",
  "Faraday",
  "HTTParty",
  "RestClient",
]);

function unquoteRubyStringOrSymbol(node: Node): string | null {
  if (node.type === "simple_symbol") {
    return node.text.startsWith(":") ? node.text.slice(1) : node.text;
  }
  if (node.type === "hash_key_symbol") {
    return node.text.replace(/:$/, "");
  }
  if (node.type === "string") {
    if (node.namedChildren.some((c) => c?.type === "interpolation")) {
      return null;
    }
    const content = node.namedChildren
      .filter((c): c is Node => c !== null && c.type === "string_content")
      .map((c) => c.text)
      .join("");
    if (content.length > 0 || node.text === '""' || node.text === "''") {
      return content;
    }
    const t = node.text;
    if (t.length >= 2) {
      const a = t[0];
      const b = t[t.length - 1];
      if ((a === '"' && b === '"') || (a === "'" && b === "'")) {
        return t.slice(1, -1);
      }
    }
  }
  return null;
}

function extractRubySymbolOrStringList(node: Node | undefined): string[] {
  if (!node) return [];
  const single = unquoteRubyStringOrSymbol(node);
  if (single !== null) return [single];
  if (node.type === "array") {
    const out: string[] = [];
    for (const child of node.namedChildren) {
      const val = child ? unquoteRubyStringOrSymbol(child) : null;
      if (val !== null) out.push(val);
    }
    return out;
  }
  if (node.type === "string_array" || node.type === "symbol_array") {
    // %i[index create] or %w[index create]
    return node.namedChildren
      .filter((c): c is Node => c !== null)
      .map((c) => c.text.trim())
      .filter(Boolean);
  }
  return [];
}

function extractRubyCallPairs(argsNode: Node | null): {
  posArgs: Node[];
  pairs: Map<string, Node>;
} {
  const posArgs: Node[] = [];
  const pairs = new Map<string, Node>();
  if (!argsNode) return { posArgs, pairs };

  for (const child of argsNode.namedChildren) {
    if (!child) continue;
    if (child.type === "pair") {
      const kNode = child.childForFieldName("key");
      const vNode = child.childForFieldName("value");
      const k = kNode ? unquoteRubyStringOrSymbol(kNode) : null;
      if (k && vNode) pairs.set(k, vNode);
    } else if (child.type === "hash") {
      for (const p of child.namedChildren) {
        if (!p || p.type !== "pair") continue;
        const kNode = p.childForFieldName("key");
        const vNode = p.childForFieldName("value");
        const k = kNode ? unquoteRubyStringOrSymbol(kNode) : null;
        if (k && vNode) pairs.set(k, vNode);
      }
    } else {
      posArgs.push(child);
    }
  }
  return { posArgs, pairs };
}

function toSnakeCase(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

function singularizeSimple(name: string): string {
  if (name.endsWith("ies") && name.length > 3) {
    return name.slice(0, -3) + "y";
  }
  if (name.endsWith("s") && name.length > 1) {
    return name.slice(0, -1);
  }
  return name;
}

function findEnclosingRubySymbolId(node: Node, filePath: string): string {
  const parts: string[] = [];
  let cur: Node | null = node.parent;
  while (cur) {
    if (
      cur.type === "method" ||
      cur.type === "singleton_method" ||
      cur.type === "class" ||
      cur.type === "module"
    ) {
      const n = cur.childForFieldName("name")?.text;
      if (n) parts.unshift(n);
    }
    cur = cur.parent;
  }
  return parts.length > 0 ? `${filePath}::${parts.join(".")}` : `${filePath}::<module>`;
}

function parseGemfileDirectDeps(content: string): Set<string> {
  const direct = new Set<string>();
  for (const rawLine of normalizeLF(content).split("\n")) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const m = /^gem\s*\(?\s*["']([^"']+)["']/.exec(line);
    if (m && m[1]) {
      direct.add(m[1]);
    }
  }
  return direct;
}

function parseGemfileLock(content: string): {
  specs: Array<{ name: string; version: string }>;
  lockDirect: Set<string>;
} {
  const specs: Array<{ name: string; version: string }> = [];
  const lockDirect = new Set<string>();
  const lines = normalizeLF(content).split("\n");

  let section = "";
  let inSpecs = false;

  for (const rawLine of lines) {
    if (/^[A-Z]+$/.test(rawLine.trim()) && !rawLine.startsWith(" ")) {
      section = rawLine.trim();
      inSpecs = false;
      continue;
    }

    if (section === "GEM") {
      if (rawLine === "  specs:") {
        inSpecs = true;
        continue;
      }
      if (inSpecs) {
        // Exact 4-space indentation indicates a resolved gem spec (6 spaces are sub-dependencies)
        const m = /^    ([A-Za-z0-9_.-]+)\s+\(([^)\s]+)\)/.exec(rawLine);
        if (m && m[1] && m[2]) {
          specs.push({ name: m[1], version: m[2] });
        }
      }
    } else if (section === "DEPENDENCIES") {
      const m = /^  ([A-Za-z0-9_.-]+)/.exec(rawLine);
      if (m && m[1]) {
        lockDirect.add(m[1]);
      }
    }
  }

  return { specs, lockDirect };
}

/**
 * Ruby (`Rails`) LanguageAdapter:
 * - Manifests: `Gemfile` (direct), `Gemfile.lock`
 * - Routes (`config/routes.rb`): `namespace`/`scope` prefixes + `get/post/put/patch/delete/match/root` +
 *   `resources`/`resource` expansion honouring `only:` / `except:` (Override #2)
 * - SQL/ORM: ActiveRecord models (`ApplicationRecord`, `self.table_name`), `db/schema.rb` `create_table`
 * - Env vars: `ENV[...]`, `ENV.fetch(...)`
 * - Outbound HTTP (`Net::HTTP`, `Faraday`, `HTTParty`, `RestClient`), `ActiveStorage`/multipart, `ActionCable`/`text/event-stream`
 */
export class RubyLanguageAdapter implements LanguageAdapter {
  public readonly id = "ruby";
  public readonly languages = ["ruby"] as const;
  public readonly extensions = [".rb", ".rake", ".gemspec"] as const;
  public readonly authoritativeExtractor = true;

  public parseFile(
    ast: Tree | null,
    source: string,
    filePath: string,
  ): AdapterFileResult {
    const res = emptyAdapterFileResult();
    if (!ast) return res;

    const root = ast.rootNode;

    // 1. Classes, modules, methods & ActiveRecord models
    for (const cls of root.descendantsOfType(["class", "module"])) {
      if (!cls) continue;
      const clsName = cls.childForFieldName("name")?.text;
      if (!clsName) continue;
      const skel = buildAstSkeleton(cls, source);
      res.symbols.push({
        symbol_id: `${filePath}::${clsName}`,
        name: clsName,
        qualified_name: clsName,
        kind: "class",
        start_line: cls.startPosition.row + 1,
        end_line: cls.endPosition.row + 1,
        start_col: cls.startPosition.column,
        exported: true,
        decorators: [],
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });

      const superNode = cls.childForFieldName("superclass");
      const superText = superNode?.text ?? "";

      if (superText.includes("ActionCable") || superText.includes("ApplicationCable")) {
        res.hasRealtime = true;
      }

      if (
        superText.includes("ApplicationRecord") ||
        superText.includes("ActiveRecord::Base")
      ) {
        let explicitTable: string | null = null;
        for (const assign of cls.descendantsOfType("assignment")) {
          if (!assign) continue;
          if (assign.childForFieldName("left")?.text === "self.table_name") {
            const rhs = assign.childForFieldName("right");
            const tbl = rhs ? unquoteRubyStringOrSymbol(rhs) : null;
            if (tbl) explicitTable = tbl;
          }
        }
        const tblName = explicitTable ?? `${toSnakeCase(clsName.split("::").pop() ?? clsName)}s`;
        if (!res.sqlTables.some((t) => t.name === tblName)) {
          res.sqlTables.push({
            name: tblName,
            schema: null,
            columns: [],
            rls_enabled: false,
            rls_forced: false,
            file_path: filePath,
          });
        }
      }
    }

    for (const m of root.descendantsOfType(["method", "singleton_method"])) {
      if (!m) continue;
      const mName = m.childForFieldName("name")?.text;
      if (!mName) continue;
      const qual = findEnclosingRubySymbolId(m, filePath);
      const symId = qual.endsWith(`::<module>`)
        ? `${filePath}::${mName}`
        : `${qual}.${mName}`;
      const skel = buildAstSkeleton(m, source);
      res.symbols.push({
        symbol_id: symId,
        name: mName,
        qualified_name: symId.slice(filePath.length + 2),
        kind: qual.endsWith(`::<module>`) ? "function" : "method",
        start_line: m.startPosition.row + 1,
        end_line: m.endPosition.row + 1,
        start_col: m.startPosition.column,
        exported: true,
        decorators: [],
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });
    }

    // 2. Rails routes walker (`config/routes.rb` or `routes.draw`)
    const walkRailsBlock = (
      bodyNode: Node,
      accPrefix: string,
      accNamespace: string[],
    ): void => {
      for (const stmt of bodyNode.namedChildren) {
        if (!stmt || stmt.type !== "call") continue;
        const methodName = stmt.childForFieldName("method")?.text ?? "";
        const argsNode = stmt.childForFieldName("arguments");
        const blockNode = stmt.childForFieldName("block");
        const blockBody = blockNode?.childForFieldName("body") ?? null;
        const { posArgs, pairs } = extractRubyCallPairs(argsNode);
        const startLine = stmt.startPosition.row + 1;

        if (methodName === "namespace" && blockBody) {
          const nsName = posArgs[0] ? unquoteRubyStringOrSymbol(posArgs[0]) : null;
          if (nsName) {
            const pathOverride = pairs.get("path")
              ? unquoteRubyStringOrSymbol(pairs.get("path")!)
              : null;
            const nextPrefix = joinRoutePath(accPrefix, pathOverride ?? nsName);
            walkRailsBlock(blockBody, nextPrefix, [...accNamespace, nsName]);
          }
          continue;
        }

        if (methodName === "scope" && blockBody) {
          const scopeStr =
            (posArgs[0] ? unquoteRubyStringOrSymbol(posArgs[0]) : null) ??
            (pairs.get("path") ? unquoteRubyStringOrSymbol(pairs.get("path")!) : null) ??
            "";
          const modName = pairs.get("module")
            ? unquoteRubyStringOrSymbol(pairs.get("module")!)
            : null;
          const nextPrefix = scopeStr
            ? joinRoutePath(accPrefix, scopeStr)
            : accPrefix;
          walkRailsBlock(
            blockBody,
            nextPrefix,
            modName ? [...accNamespace, modName] : accNamespace,
          );
          continue;
        }

        if ((methodName === "resources" || methodName === "resource") && posArgs.length > 0) {
          const isPlural = methodName === "resources";
          const onlyList = extractRubySymbolOrStringList(pairs.get("only"));
          const exceptList = extractRubySymbolOrStringList(pairs.get("except"));
          const onlySet = onlyList.length > 0 ? new Set(onlyList) : null;
          const exceptSet = exceptList.length > 0 ? new Set(exceptList) : null;
          const pathOverride = pairs.get("path")
            ? unquoteRubyStringOrSymbol(pairs.get("path")!)
            : null;
          const ctrlOverride = pairs.get("controller")
            ? unquoteRubyStringOrSymbol(pairs.get("controller")!)
            : null;

          const specs = isPlural
            ? RAILS_PLURAL_RESOURCE_ACTIONS
            : RAILS_SINGULAR_RESOURCE_ACTIONS;

          for (const resArg of posArgs) {
            const resName = unquoteRubyStringOrSymbol(resArg);
            if (!resName) continue;
            const basePath = joinRoutePath(accPrefix, pathOverride ?? resName);
            const ctrl = ctrlOverride ?? [...accNamespace, resName].join("/");

            for (const spec of specs) {
              if (onlySet && !onlySet.has(spec.action)) continue;
              if (exceptSet && exceptSet.has(spec.action)) continue;
              const fullPath = normalizeNonJsRouteParams(
                joinRoutePath(basePath, spec.suffix),
              );
              const handlerId = `${filePath}::${ctrl}#${spec.action}`;
              res.entryPoints.push({
                route_id: `${spec.method} ${fullPath}::${handlerId}`,
                framework: "rails",
                method: spec.method,
                path: fullPath,
                file_path: filePath,
                handler_symbol_id: handlerId,
                start_line: startLine,
                middlewares: [],
                guards: [],
                validators: [],
                body_mode: "none",
              });
            }

            if (blockBody) {
              const nestedPrefix = isPlural
                ? joinRoutePath(basePath, `{${singularizeSimple(resName)}_id}`)
                : basePath;
              walkRailsBlock(blockBody, nestedPrefix, accNamespace);
            }
          }
          continue;
        }

        if (methodName === "root") {
          const toTarget =
            (pairs.get("to") ? unquoteRubyStringOrSymbol(pairs.get("to")!) : null) ??
            (posArgs[0] ? unquoteRubyStringOrSymbol(posArgs[0]) : null) ??
            "root#index";
          const fullPath = normalizeNonJsRouteParams(joinRoutePath(accPrefix, "/"));
          const handlerId = `${filePath}::${toTarget}`;
          res.entryPoints.push({
            route_id: `GET ${fullPath}::${handlerId}`,
            framework: "rails",
            method: "GET",
            path: fullPath,
            file_path: filePath,
            handler_symbol_id: handlerId,
            start_line: startLine,
            middlewares: [],
            guards: [],
            validators: [],
            body_mode: "none",
          });
          continue;
        }

        if (RAILS_HTTP_METHODS.has(methodName)) {
          const rawPath = posArgs[0] ? unquoteRubyStringOrSymbol(posArgs[0]) : null;
          if (rawPath === null) continue;
          const fullPath = normalizeNonJsRouteParams(
            joinRoutePath(accPrefix, rawPath),
          );
          const toTarget = pairs.get("to")
            ? unquoteRubyStringOrSymbol(pairs.get("to")!)
            : null;
          const targetLabel =
            toTarget ?? [...accNamespace, rawPath.replace(/^\/+/, "")].join("/");
          const handlerId = `${filePath}::${targetLabel}`;

          let methods: string[];
          if (methodName === "match") {
            const via = extractRubySymbolOrStringList(pairs.get("via")).map((v) =>
              v.toUpperCase(),
            );
            methods =
              via.length === 0 || via.includes("ALL") ? ["ANY"] : via;
          } else {
            methods = [methodName.toUpperCase()];
          }

          for (const m of methods) {
            res.entryPoints.push({
              route_id: `${m} ${fullPath}::${handlerId}`,
              framework: "rails",
              method: m,
              path: fullPath,
              file_path: filePath,
              handler_symbol_id: handlerId,
              start_line: startLine,
              middlewares: [],
              guards: [],
              validators: [],
              body_mode: "none",
            });
          }
          continue;
        }

        if (methodName === "mount" && stmt.text.includes("ActionCable")) {
          res.hasRealtime = true;
        }
      }
    };

    // Find `Rails.application.routes.draw do ... end`
    for (const call of root.descendantsOfType("call")) {
      if (!call) continue;
      const mName = call.childForFieldName("method")?.text ?? "";
      const recv = call.childForFieldName("receiver")?.text ?? "";
      const argsNode = call.childForFieldName("arguments");
      const blockNode = call.childForFieldName("block");
      const startLine = call.startPosition.row + 1;
      const enclosing = findEnclosingRubySymbolId(call, filePath);

      if (mName === "draw" && recv.includes("routes") && blockNode) {
        const body = blockNode.childForFieldName("body");
        if (body) walkRailsBlock(body, "", []);
        continue;
      }

      // `db/schema.rb`: `create_table "orders" do |t| ... end`
      if (mName === "create_table" && argsNode) {
        const { posArgs } = extractRubyCallPairs(argsNode);
        const tblName = posArgs[0] ? unquoteRubyStringOrSymbol(posArgs[0]) : null;
        if (tblName) {
          const cols: SqlColumn[] = [];
          const body = blockNode?.childForFieldName("body");
          if (body) {
            for (const tCall of body.descendantsOfType("call")) {
              if (!tCall) continue;
              const tRecv = tCall.childForFieldName("receiver")?.text;
              const tType = tCall.childForFieldName("method")?.text ?? "";
              if (tRecv !== "t" || tType === "index" || tType === "timestamps") continue;
              const tArgs = extractRubyCallPairs(tCall.childForFieldName("arguments"));
              const colName = tArgs.posArgs[0]
                ? unquoteRubyStringOrSymbol(tArgs.posArgs[0])
                : null;
              if (colName) {
                const nullPair = tArgs.pairs.get("null");
                cols.push({
                  name: colName,
                  type: tType,
                  nullable: nullPair?.text !== "false",
                  primary_key: false,
                });
              }
            }
          }
          if (!res.sqlTables.some((t) => t.name === tblName)) {
            res.sqlTables.push({
              name: tblName,
              schema: null,
              columns: cols,
              rls_enabled: false,
              rls_forced: false,
              file_path: filePath,
            });
          }
        }
        continue;
      }

      // `ENV.fetch("KEY")` / `ENV.fetch(dyn)`
      if (recv === "ENV" && (mName === "fetch" || mName === "[]")) {
        const { posArgs } = extractRubyCallPairs(argsNode);
        const first = posArgs[0];
        if (first) {
          const key = unquoteRubyStringOrSymbol(first);
          if (key !== null) {
            res.envVars.push({ name: key, start_line: startLine });
          } else {
            res.dynamicEnvLookups.push({
              file_path: filePath,
              expression: buildAstSkeleton(call, source),
              enclosing_symbol_id: enclosing,
              start_line: startLine,
              start_col: call.startPosition.column,
            });
          }
        }
        continue;
      }

      // ActiveStorage / Multipart signals
      if (mName === "has_one_attached" || mName === "has_many_attached") {
        res.hasMultipart = true;
      }

      // ActionCable / SSE signals
      if (
        recv.includes("ActionCable") ||
        (mName === "include" && call.text.includes("ActionController::Live"))
      ) {
        res.hasRealtime = true;
      }

      // Outbound HTTP (`Net::HTTP`, `Faraday`, `HTTParty`, `RestClient`)
      if (RUBY_HTTP_PACKAGES.has(recv)) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: recv,
          call_expression: `${recv}.${mName}`,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      }

      // Raw SQL (`execute`, `exec_query`, `find_by_sql`)
      if (mName === "execute" || mName === "exec_query" || mName === "find_by_sql") {
        const { posArgs } = extractRubyCallPairs(argsNode);
        const rawSql = posArgs[0] ? unquoteRubyStringOrSymbol(posArgs[0]) : null;
        if (rawSql) {
          const targets = extractRawSqlTargets(rawSql);
          for (const r of targets.reads) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm: "activerecord",
              operation: "read",
              target: r,
              start_line: startLine,
            });
          }
          for (const w of targets.writes) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm: "activerecord",
              operation: "write",
              target: w,
              start_line: startLine,
            });
          }
        }
      }
    }

    // 3. `ENV["KEY"]` element_reference (static & dynamic)
    for (const el of root.descendantsOfType("element_reference")) {
      if (!el) continue;
      const obj = el.childForFieldName("object");
      if (obj?.text !== "ENV") continue;
      const idx = el.namedChildren.find((c): c is Node => c !== null && c.id !== obj.id);
      if (!idx) continue;
      const key = unquoteRubyStringOrSymbol(idx);
      const startLine = el.startPosition.row + 1;
      if (key !== null) {
        res.envVars.push({ name: key, start_line: startLine });
      } else {
        res.dynamicEnvLookups.push({
          file_path: filePath,
          expression: buildAstSkeleton(el, source),
          enclosing_symbol_id: findEnclosingRubySymbolId(el, filePath),
          start_line: startLine,
          start_col: el.startPosition.column,
        });
      }
    }

    // 4. String literals & constants for SSE / multipart / ActiveStorage
    for (const s of root.descendantsOfType("string")) {
      if (!s) continue;
      const val = unquoteRubyStringOrSymbol(s);
      if (val === null) continue;
      const lower = val.toLowerCase();
      if (lower.includes("text/event-stream")) res.hasRealtime = true;
      if (lower.includes("multipart/form-data")) res.hasMultipart = true;
    }
    for (const c of root.descendantsOfType("scope_resolution")) {
      if (!c) continue;
      if (c.text.includes("ActiveStorage")) res.hasMultipart = true;
      if (c.text.includes("ActionCable") || c.text.includes("ActionController::Live")) {
        res.hasRealtime = true;
      }
    }

    return res;
  }

  public parseManifests(repoFiles: readonly RepoFileInput[]): AdapterManifestResult {
    const packagesByDir = new Map<string, PackageRecord>();
    const directGemsAll = new Set<string>();
    const lockSpecs: Array<{ name: string; version: string }> = [];

    for (const file of repoFiles) {
      const base = path.posix.basename(file.path);
      const dir = path.posix.dirname(file.path);
      const rootDir = dir === "." ? "." : dir;

      if (base === "Gemfile") {
        const direct = parseGemfileDirectDeps(file.readContent());
        for (const g of direct) directGemsAll.add(g);
        const fw: PackageFramework =
          direct.has("rails") || direct.has("railties") || direct.has("actionpack")
            ? "rails"
            : "unknown";
        packagesByDir.set(rootDir, {
          root_dir: rootDir,
          ecosystem: "bundler",
          framework: fw,
        });
      } else if (base === "Gemfile.lock") {
        const parsed = parseGemfileLock(file.readContent());
        for (const d of parsed.lockDirect) directGemsAll.add(d);
        lockSpecs.push(...parsed.specs);
        if (!packagesByDir.has(rootDir)) {
          const fw: PackageFramework =
            parsed.lockDirect.has("rails") || parsed.specs.some((s) => s.name === "rails")
              ? "rails"
              : "unknown";
          packagesByDir.set(rootDir, {
            root_dir: rootDir,
            ecosystem: "bundler",
            framework: fw,
          });
        }
      }
    }

    const depMap = new Map<string, Engine2DependencyRecord>();
    for (const s of lockSpecs) {
      const isDirect = directGemsAll.has(s.name);
      const key = `bundler\0${s.name}\0${s.version}`;
      const existing = depMap.get(key);
      if (existing) {
        if (isDirect) existing.is_direct = true;
      } else {
        depMap.set(key, {
          name: s.name,
          version: s.version,
          ecosystem: "bundler",
          is_direct: isDirect,
        });
      }
    }

    const packages = [...packagesByDir.values()].sort((a, b) =>
      utf8Compare(a.root_dir, b.root_dir),
    );
    const dependencies = [...depMap.values()].sort(
      (a, b) =>
        utf8Compare(a.name, b.name) || utf8Compare(a.version, b.version),
    );

    return { packages, dependencies };
  }
}

export const rubyAdapter = new RubyLanguageAdapter();
