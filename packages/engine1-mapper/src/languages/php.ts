import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type { SqlColumn, SqlTable } from "../extractors/data.js";
import type { HttpBodyMode, RouteEntryPoint } from "../extractors/routes.js";
import {
  buildAstSkeleton,
  type ExtractedSymbol,
} from "../extractors/symbols.js";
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

const LARAVEL_HTTP_METHODS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "options",
  "any",
]);

interface ResourceActionSpec {
  action: string;
  method: string;
  suffix: string;
}

const LARAVEL_RESOURCE_ACTIONS: readonly ResourceActionSpec[] = [
  { action: "index", method: "GET", suffix: "" },
  { action: "create", method: "GET", suffix: "/create" },
  { action: "store", method: "POST", suffix: "" },
  { action: "show", method: "GET", suffix: "/{id}" },
  { action: "edit", method: "GET", suffix: "/{id}/edit" },
  { action: "update", method: "PUT", suffix: "/{id}" },
  { action: "update", method: "PATCH", suffix: "/{id}" },
  { action: "destroy", method: "DELETE", suffix: "/{id}" },
];

const LARAVEL_API_RESOURCE_ACTIONS: readonly ResourceActionSpec[] = [
  { action: "index", method: "GET", suffix: "" },
  { action: "store", method: "POST", suffix: "" },
  { action: "show", method: "GET", suffix: "/{id}" },
  { action: "update", method: "PUT", suffix: "/{id}" },
  { action: "update", method: "PATCH", suffix: "/{id}" },
  { action: "destroy", method: "DELETE", suffix: "/{id}" },
];

const PHP_HTTP_METHODS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "head",
  "send",
  "request",
  "requestAsync",
  "getAsync",
  "postAsync",
]);

function unquotePhpString(node: Node): string | null {
  if (node.type === "string" || node.type === "encapsed_string") {
    // Reject encapsed_string containing variable interpolations
    if (
      node.type === "encapsed_string" &&
      node.namedChildren.some(
        (c) =>
          c !== null &&
          c.type !== "string_content" &&
          c.type !== "escape_sequence",
      )
    ) {
      return null;
    }
    const content = node.namedChildren
      .filter((c): c is Node => c !== null && c.type === "string_content")
      .map((c) => c.text)
      .join("");
    if (content.length > 0 || node.text === "''" || node.text === '""') {
      return content;
    }
    const t = node.text;
    if (t.length >= 2) {
      const a = t[0];
      const b = t[t.length - 1];
      if ((a === "'" && b === "'") || (a === '"' && b === '"')) {
        return t.slice(1, -1);
      }
    }
  }
  return null;
}

function getPhpCallArgExprs(callNode: Node): Node[] {
  const argsNode = callNode.childForFieldName("arguments");
  if (!argsNode) return [];
  const out: Node[] = [];
  for (const child of argsNode.namedChildren) {
    if (!child) continue;
    if (child.type === "argument") {
      // Skip optional named argument label; value is last named child
      const named = child.namedChildren.filter((c): c is Node => c !== null);
      const val = named[named.length - 1];
      if (val) out.push(val);
    } else {
      out.push(child);
    }
  }
  return out;
}

function extractPhpStringList(node: Node | undefined): string[] {
  if (!node) return [];
  const single = unquotePhpString(node);
  if (single !== null) return [single];
  if (node.type === "array_creation_expression") {
    const out: string[] = [];
    for (const elem of node.namedChildren) {
      if (!elem || elem.type !== "array_element_initializer") continue;
      const val = elem.namedChildren[elem.namedChildren.length - 1];
      const s = val ? unquotePhpString(val) : null;
      if (s !== null) out.push(s);
    }
    return out;
  }
  return [];
}

function extractPhpAssocMap(node: Node | undefined): Map<string, Node> {
  const map = new Map<string, Node>();
  if (!node || node.type !== "array_creation_expression") return map;
  for (const elem of node.namedChildren) {
    if (!elem || elem.type !== "array_element_initializer") continue;
    const parts = elem.namedChildren.filter((c): c is Node => c !== null);
    if (parts.length >= 2) {
      const key = unquotePhpString(parts[0]!);
      if (key !== null) map.set(key, parts[1]!);
    }
  }
  return map;
}

function toSnakeCase(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

function extractPhpControllerLabel(node: Node | undefined, filePath: string, line: number): string {
  if (!node) return `${filePath}::<anonymous>@L${line}`;
  const s = unquotePhpString(node);
  if (s !== null) return `${filePath}::${s.replace("@", ".")}`;
  if (node.type === "class_constant_access_expression") {
    const cls = node.namedChildren[0]?.text ?? "Controller";
    return `${filePath}::${cls}`;
  }
  if (node.type === "array_creation_expression") {
    const elems = node.namedChildren.filter(
      (c): c is Node => c !== null && c.type === "array_element_initializer",
    );
    const first = elems[0]?.namedChildren[0];
    const second = elems[1]?.namedChildren[0];
    const clsName =
      first?.type === "class_constant_access_expression"
        ? (first.namedChildren[0]?.text ?? first.text)
        : (first ? (unquotePhpString(first) ?? first.text) : "Controller");
    const method = second ? (unquotePhpString(second) ?? second.text) : "handle";
    return `${filePath}::${clsName}.${method}`;
  }
  return `${filePath}::<anonymous>@L${line}`;
}

function isPhpGuardMiddleware(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower === "auth" ||
    lower.startsWith("auth:") ||
    lower.includes("sanctum") ||
    lower.includes("verified") ||
    lower.includes("can:") ||
    lower.includes("role") ||
    lower.includes("permission") ||
    lower.includes("admin")
  );
}

interface PhpChainLink {
  method: string;
  args: Node[];
  node: Node;
}

function flattenPhpRouteChain(expr: Node): {
  isRouteRoot: boolean;
  links: PhpChainLink[];
} {
  const links: PhpChainLink[] = [];
  let cur: Node | null = expr;

  while (cur) {
    if (cur.type === "member_call_expression") {
      const obj = cur.childForFieldName("object");
      const name = cur.childForFieldName("name")?.text ?? "";
      links.unshift({ method: name, args: getPhpCallArgExprs(cur), node: cur });
      cur = obj;
      continue;
    }
    if (cur.type === "scoped_call_expression") {
      const scope = cur.childForFieldName("scope")?.text ?? "";
      const name = cur.childForFieldName("name")?.text ?? "";
      const scopeLeaf = scope.split("\\").pop() ?? scope;
      links.unshift({ method: name, args: getPhpCallArgExprs(cur), node: cur });
      return { isRouteRoot: scopeLeaf === "Route", links };
    }
    break;
  }

  return { isRouteRoot: false, links };
}

function findEnclosingPhpSymbolId(node: Node, filePath: string): string {
  const parts: string[] = [];
  let cur: Node | null = node.parent;
  while (cur) {
    if (
      cur.type === "method_declaration" ||
      cur.type === "function_definition" ||
      cur.type === "class_declaration"
    ) {
      const n = cur.childForFieldName("name")?.text;
      if (n) parts.unshift(n);
    }
    cur = cur.parent;
  }
  return parts.length > 0 ? `${filePath}::${parts.join(".")}` : `${filePath}::<module>`;
}

/**
 * PHP (`Laravel`) LanguageAdapter:
 * - Manifests: `composer.json` (`vendor/name` direct), `composer.lock`
 * - Routes: `Route::prefix(...)` / `Route::group(...)` + `get/post/put/delete/patch/any/match` +
 *   `resource`/`apiResource` expansion honouring `only()` / `except()` (Override #2)
 * - SQL/ORM: Eloquent `$table`, `Schema::create(...)`, `DB::` raw SQL
 * - Env vars: `env(...)`, `getenv(...)`, `$_ENV[...]`
 * - Outbound HTTP (`Http::get/post`, `GuzzleHttp\Client`, `curl_exec`), `$request->file(...)`, `text/event-stream` / WebSockets
 */
export class PhpLanguageAdapter implements LanguageAdapter {
  public readonly id = "php";
  public readonly languages = ["php"] as const;
  public readonly extensions = [".php", ".phtml"] as const;
  public readonly authoritativeExtractor = true;

  public parseFile(
    ast: Tree | null,
    source: string,
    filePath: string,
  ): AdapterFileResult {
    const res = emptyAdapterFileResult();
    if (!ast) return res;

    const root = ast.rootNode;
    const guzzleVars = new Set<string>();

    // Check `use` declarations for Guzzle, Broadcast/WebSocket, UploadedFile
    for (const useDecl of root.descendantsOfType("namespace_use_declaration")) {
      if (!useDecl) continue;
      const t = useDecl.text;
      if (t.includes("ShouldBroadcast") || t.includes("Ratchet") || t.includes("WebSocket")) {
        res.hasRealtime = true;
      }
      if (t.includes("UploadedFile")) {
        res.hasMultipart = true;
      }
    }

    // Track `$client = new Client(...)` / `new \GuzzleHttp\Client(...)`
    for (const assign of root.descendantsOfType("assignment_expression")) {
      if (!assign) continue;
      const lhs = assign.childForFieldName("left");
      const rhs = assign.childForFieldName("right");
      if (lhs?.type === "variable_name" && rhs?.type === "object_creation_expression") {
        const clsText = rhs.namedChildren[0]?.text ?? rhs.text;
        if (clsText.includes("GuzzleHttp") || /\bClient\b/.test(clsText)) {
          guzzleVars.add(lhs.text);
        }
      }
    }

    // 1. Classes, interfaces, traits, functions & Eloquent `$table`
    for (const cls of root.descendantsOfType([
      "class_declaration",
      "interface_declaration",
      "trait_declaration",
    ])) {
      if (!cls) continue;
      const clsName = cls.childForFieldName("name")?.text;
      if (!clsName) continue;
      const skel = buildAstSkeleton(cls, source);
      res.symbols.push({
        symbol_id: `${filePath}::${clsName}`,
        name: clsName,
        qualified_name: clsName,
        kind: cls.type === "interface_declaration" ? "interface" : "class",
        start_line: cls.startPosition.row + 1,
        end_line: cls.endPosition.row + 1,
        start_col: cls.startPosition.column,
        exported: true,
        decorators: [],
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });

      const baseClause = cls.namedChildren.find((c) => c?.type === "base_clause");
      const isEloquentModel = /\bModel\b/.test(baseClause?.text ?? "");
      const body = cls.childForFieldName("body");

      let explicitTable: string | null = null;
      if (body) {
        for (const prop of body.descendantsOfType("property_declaration")) {
          if (!prop) continue;
          for (const elem of prop.descendantsOfType("property_element")) {
            if (!elem) continue;
            const varNode = elem.namedChildren.find((c) => c?.type === "variable_name");
            if (varNode?.text === "$table") {
              const init = elem.descendantsOfType("string")[0];
              const tbl = init ? unquotePhpString(init) : null;
              if (tbl) explicitTable = tbl;
            }
          }
        }

        for (const method of body.namedChildren) {
          if (!method || method.type !== "method_declaration") continue;
          const mName = method.childForFieldName("name")?.text;
          if (!mName) continue;
          const mSkel = buildAstSkeleton(method, source);
          res.symbols.push({
            symbol_id: `${filePath}::${clsName}.${mName}`,
            name: mName,
            qualified_name: `${clsName}.${mName}`,
            kind: "method",
            start_line: method.startPosition.row + 1,
            end_line: method.endPosition.row + 1,
            start_col: method.startPosition.column,
            exported: method.text.includes("public "),
            decorators: [],
            skeleton: mSkel,
            skeleton_hash: hashContent(mSkel),
          });
        }
      }

      if (explicitTable || isEloquentModel) {
        const tblName = explicitTable ?? `${toSnakeCase(clsName)}s`;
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

    for (const fn of root.descendantsOfType("function_definition")) {
      if (!fn) continue;
      const fnName = fn.childForFieldName("name")?.text;
      if (!fnName) continue;
      const skel = buildAstSkeleton(fn, source);
      res.symbols.push({
        symbol_id: `${filePath}::${fnName}`,
        name: fnName,
        qualified_name: fnName,
        kind: "function",
        start_line: fn.startPosition.row + 1,
        end_line: fn.endPosition.row + 1,
        start_col: fn.startPosition.column,
        exported: true,
        decorators: [],
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });
    }

    // 2. Laravel routes recursive AST walker (handles nested Route::prefix/middleware/group & resource only/except)
    const walkRouteStatements = (
      container: Node,
      accPrefix: string,
      accMiddlewares: readonly string[],
    ): void => {
      for (const stmt of container.namedChildren) {
        if (!stmt || stmt.type !== "expression_statement") continue;
        const expr = stmt.namedChildren.find((c): c is Node => c !== null);
        if (!expr) continue;

        const chain = flattenPhpRouteChain(expr);
        if (!chain.isRouteRoot || chain.links.length === 0) continue;

        let localPrefix = accPrefix;
        const localMws = [...accMiddlewares];
        let onlyActions: Set<string> | null = null;
        let exceptActions: Set<string> | null = null;

        // Collect modifiers across the fluent chain (`prefix`, `middleware`, `only`, `except`)
        for (const link of chain.links) {
          const m = link.method.toLowerCase();
          if (m === "prefix") {
            const p = link.args[0] ? unquotePhpString(link.args[0]) : null;
            if (p !== null) localPrefix = joinRoutePath(localPrefix, p);
          } else if (m === "middleware") {
            for (const arg of link.args) {
              localMws.push(...extractPhpStringList(arg));
            }
          } else if (m === "only") {
            const list = link.args.flatMap((a) => extractPhpStringList(a));
            if (list.length > 0) onlyActions = new Set(list);
          } else if (m === "except") {
            const list = link.args.flatMap((a) => extractPhpStringList(a));
            if (list.length > 0) exceptActions = new Set(list);
          }
        }

        // Check for `group(...)` link
        const groupLink = chain.links.find((l) => l.method.toLowerCase() === "group");
        if (groupLink) {
          let cbNode: Node | undefined;
          if (groupLink.args.length === 1) {
            cbNode = groupLink.args[0];
          } else if (groupLink.args.length >= 2) {
            // `Route::group(['prefix' => 'admin', 'middleware' => ['auth']], function () { ... })`
            const opts = extractPhpAssocMap(groupLink.args[0]);
            const pNode = opts.get("prefix");
            const pStr = pNode ? unquotePhpString(pNode) : null;
            if (pStr !== null) localPrefix = joinRoutePath(localPrefix, pStr);
            const mwNode = opts.get("middleware");
            if (mwNode) localMws.push(...extractPhpStringList(mwNode));
            cbNode = groupLink.args[1];
          }
          const cbBody = cbNode?.childForFieldName("body");
          if (cbBody) {
            walkRouteStatements(cbBody, localPrefix, localMws);
          }
          continue;
        }

        // Check leaf HTTP route or resource/apiResource declaration
        const routeLink = chain.links.find((l) => {
          const m = l.method.toLowerCase();
          return (
            LARAVEL_HTTP_METHODS.has(m) ||
            m === "match" ||
            m === "resource" ||
            m === "apiresource"
          );
        });
        if (!routeLink) continue;

        const rMethod = routeLink.method.toLowerCase();
        const dedupMws = sortUtf8([...new Set(localMws)]);
        const guards = sortUtf8(dedupMws.filter(isPhpGuardMiddleware));
        const startLine = routeLink.node.startPosition.row + 1;

        if (rMethod === "resource" || rMethod === "apiresource") {
          const resName = routeLink.args[0]
            ? unquotePhpString(routeLink.args[0])
            : null;
          if (resName === null) continue;
          const ctrlBase = extractPhpControllerLabel(
            routeLink.args[1],
            filePath,
            startLine,
          );

          // Also support Laravel 3rd-arg options `['only' => [...], 'except' => [...]]`
          if (routeLink.args[2]) {
            const opts = extractPhpAssocMap(routeLink.args[2]);
            const onlyOpt = extractPhpStringList(opts.get("only"));
            if (onlyOpt.length > 0 && !onlyActions) {
              onlyActions = new Set(onlyOpt);
            }
            const exceptOpt = extractPhpStringList(opts.get("except"));
            if (exceptOpt.length > 0 && !exceptActions) {
              exceptActions = new Set(exceptOpt);
            }
          }

          const baseActions =
            rMethod === "apiresource"
              ? LARAVEL_API_RESOURCE_ACTIONS
              : LARAVEL_RESOURCE_ACTIONS;
          const resPath = joinRoutePath(localPrefix, resName);

          for (const spec of baseActions) {
            if (onlyActions && !onlyActions.has(spec.action)) continue;
            if (exceptActions && exceptActions.has(spec.action)) continue;

            const fullPath = normalizeNonJsRouteParams(
              joinRoutePath(resPath, spec.suffix),
            );
            const handlerId = `${ctrlBase}.${spec.action}`;
            res.entryPoints.push({
              route_id: `${spec.method} ${fullPath}::${handlerId}`,
              framework: "laravel",
              method: spec.method,
              path: fullPath,
              file_path: filePath,
              handler_symbol_id: handlerId,
              start_line: startLine,
              middlewares: dedupMws,
              guards,
              validators: [],
              body_mode: "none",
            });
          }
          continue;
        }

        if (rMethod === "match") {
          const methods = extractPhpStringList(routeLink.args[0]).map((x) =>
            x.toUpperCase(),
          );
          const rawPath = routeLink.args[1]
            ? unquotePhpString(routeLink.args[1])
            : null;
          if (rawPath === null) continue;
          const fullPath = normalizeNonJsRouteParams(
            joinRoutePath(localPrefix, rawPath),
          );
          const handlerId = extractPhpControllerLabel(
            routeLink.args[2],
            filePath,
            startLine,
          );
          for (const m of methods.length > 0 ? methods : ["ANY"]) {
            res.entryPoints.push({
              route_id: `${m} ${fullPath}::${handlerId}`,
              framework: "laravel",
              method: m,
              path: fullPath,
              file_path: filePath,
              handler_symbol_id: handlerId,
              start_line: startLine,
              middlewares: dedupMws,
              guards,
              validators: [],
              body_mode: "none",
            });
          }
          continue;
        }

        // Standard HTTP method: Route::get/post/put/patch/delete/options/any
        const rawPath = routeLink.args[0]
          ? unquotePhpString(routeLink.args[0])
          : null;
        if (rawPath === null) continue;
        const fullPath = normalizeNonJsRouteParams(
          joinRoutePath(localPrefix, rawPath),
        );
        const handlerId = extractPhpControllerLabel(
          routeLink.args[1],
          filePath,
          startLine,
        );
        const httpMethod = rMethod.toUpperCase();
        res.entryPoints.push({
          route_id: `${httpMethod} ${fullPath}::${handlerId}`,
          framework: "laravel",
          method: httpMethod,
          path: fullPath,
          file_path: filePath,
          handler_symbol_id: handlerId,
          start_line: startLine,
          middlewares: dedupMws,
          guards,
          validators: [],
          body_mode: "none",
        });
      }
    };

    walkRouteStatements(root, "", []);

    // 3. Static calls: Schema::create, Http::*, DB::*, Broadcast::*
    for (const sc of root.descendantsOfType("scoped_call_expression")) {
      if (!sc) continue;
      const scope = sc.childForFieldName("scope")?.text ?? "";
      const scopeLeaf = scope.split("\\").pop() ?? scope;
      const name = sc.childForFieldName("name")?.text ?? "";
      const args = getPhpCallArgExprs(sc);
      const startLine = sc.startPosition.row + 1;
      const enclosing = findEnclosingPhpSymbolId(sc, filePath);

      if (scopeLeaf === "Schema" && name === "create") {
        const tblName = args[0] ? unquotePhpString(args[0]) : null;
        if (tblName) {
          const cols: SqlColumn[] = [];
          const cb = args[1];
          if (cb) {
            for (const mc of cb.descendantsOfType("member_call_expression")) {
              if (!mc) continue;
              const obj = mc.childForFieldName("object")?.text;
              const colType = mc.childForFieldName("name")?.text ?? "";
              if (obj !== "$table") continue;
              if (colType === "id") {
                cols.push({ name: "id", type: "id", nullable: false, primary_key: true });
                continue;
              }
              const colArgs = getPhpCallArgExprs(mc);
              const colName = colArgs[0] ? unquotePhpString(colArgs[0]) : null;
              if (colName) {
                cols.push({
                  name: colName,
                  type: colType,
                  nullable: false,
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
      } else if (scopeLeaf === "Http" && PHP_HTTP_METHODS.has(name.toLowerCase())) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: "Illuminate\\Support\\Facades\\Http",
          call_expression: `Http::${name}`,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      } else if (scopeLeaf === "DB") {
        const firstStr = args[0] ? unquotePhpString(args[0]) : null;
        if (name === "table" && firstStr) {
          res.directDbOperations.push({
            symbol_id: enclosing,
            file_path: filePath,
            orm: "eloquent",
            operation: "read",
            target: firstStr,
            start_line: startLine,
          });
        } else if (firstStr) {
          const targets = extractRawSqlTargets(firstStr);
          for (const r of targets.reads) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm: "raw_sql",
              operation: "read",
              target: r,
              start_line: startLine,
            });
          }
          for (const w of targets.writes) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm: "raw_sql",
              operation: "write",
              target: w,
              start_line: startLine,
            });
          }
        }
      } else if (scopeLeaf === "Broadcast") {
        res.hasRealtime = true;
      }
    }

    // 4. Function calls: env(...), getenv(...), curl_exec(...)
    for (const fc of root.descendantsOfType("function_call_expression")) {
      if (!fc) continue;
      const fnName = fc.childForFieldName("function")?.text ?? "";
      const fnLeaf = fnName.split("\\").pop()?.toLowerCase() ?? fnName.toLowerCase();
      const args = getPhpCallArgExprs(fc);
      const startLine = fc.startPosition.row + 1;
      const enclosing = findEnclosingPhpSymbolId(fc, filePath);

      if (fnLeaf === "env" || fnLeaf === "getenv") {
        const first = args[0];
        if (first) {
          const key = unquotePhpString(first);
          if (key !== null) {
            res.envVars.push({ name: key, start_line: startLine });
          } else {
            res.dynamicEnvLookups.push({
              file_path: filePath,
              expression: buildAstSkeleton(fc, source),
              enclosing_symbol_id: enclosing,
              start_line: startLine,
              start_col: fc.startPosition.column,
            });
          }
        }
      } else if (fnLeaf === "curl_exec" || fnLeaf === "curl_init") {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: "curl",
          call_expression: fnLeaf,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      }
    }

    // 5. Member calls: GuzzleHttp\Client calls & `$request->file(...)`
    for (const mc of root.descendantsOfType("member_call_expression")) {
      if (!mc) continue;
      const obj = mc.childForFieldName("object")?.text ?? "";
      const mName = mc.childForFieldName("name")?.text ?? "";
      const startLine = mc.startPosition.row + 1;
      const enclosing = findEnclosingPhpSymbolId(mc, filePath);

      if (mName === "file" || mName === "hasFile" || mName === "allFiles") {
        res.hasMultipart = true;
      }
      if (guzzleVars.has(obj) && PHP_HTTP_METHODS.has(mName.toLowerCase())) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: "guzzlehttp/guzzle",
          call_expression: `${obj}->${mName}`,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      }
    }

    // 6. Subscripts: `$_ENV['KEY']`, `$_FILES[...]`
    for (const sub of root.descendantsOfType("subscript_expression")) {
      if (!sub) continue;
      const named = sub.namedChildren.filter((c): c is Node => c !== null);
      const target = named[0];
      const idx = named[1];
      if (!target) continue;
      if (target.text === "$_FILES") {
        res.hasMultipart = true;
        continue;
      }
      if (target.text === "$_ENV" && idx) {
        const key = unquotePhpString(idx);
        const startLine = sub.startPosition.row + 1;
        if (key !== null) {
          res.envVars.push({ name: key, start_line: startLine });
        } else {
          res.dynamicEnvLookups.push({
            file_path: filePath,
            expression: buildAstSkeleton(sub, source),
            enclosing_symbol_id: findEnclosingPhpSymbolId(sub, filePath),
            start_line: startLine,
            start_col: sub.startPosition.column,
          });
        }
      }
    }

    // 7. Object creations (`new \GuzzleHttp\Client()`) & string literals (`text/event-stream`)
    for (const oc of root.descendantsOfType("object_creation_expression")) {
      if (!oc) continue;
      const clsText = oc.namedChildren[0]?.text ?? "";
      if (clsText.includes("GuzzleHttp")) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: "guzzlehttp/guzzle",
          call_expression: `new ${clsText}`,
          file_path: filePath,
          enclosing_symbol_id: findEnclosingPhpSymbolId(oc, filePath),
          start_line: oc.startPosition.row + 1,
        });
      }
    }
    for (const s of root.descendantsOfType(["string", "encapsed_string"])) {
      if (!s) continue;
      const val = unquotePhpString(s);
      if (val === null) continue;
      const lower = val.toLowerCase();
      if (lower.includes("text/event-stream")) res.hasRealtime = true;
      if (lower.includes("multipart/form-data")) res.hasMultipart = true;
    }

    return res;
  }

  public parseManifests(repoFiles: readonly RepoFileInput[]): AdapterManifestResult {
    const packagesByDir = new Map<string, PackageRecord>();
    const directNamesAll = new Set<string>();
    const manifestDepsByDir = new Map<string, Engine2DependencyRecord[]>();
    const lockDepsByDir = new Map<string, Array<{ name: string; version: string }>>();

    for (const file of repoFiles) {
      const base = path.posix.basename(file.path);
      const dir = path.posix.dirname(file.path);
      const rootDir = dir === "." ? "." : dir;

      if (base === "composer.json") {
        let doc: Record<string, unknown>;
        try {
          doc = JSON.parse(normalizeLF(file.readContent())) as Record<string, unknown>;
        } catch {
          continue;
        }
        const deps: Engine2DependencyRecord[] = [];
        let fw: PackageFramework = "unknown";
        for (const section of ["require", "require-dev"] as const) {
          const obj = doc[section];
          if (!obj || typeof obj !== "object" || Array.isArray(obj)) continue;
          for (const [name, ver] of Object.entries(obj as Record<string, unknown>)) {
            if (name === "php" || name.startsWith("ext-") || name.startsWith("lib-")) {
              continue;
            }
            if (typeof ver !== "string") continue;
            directNamesAll.add(name);
            if (name === "laravel/framework" || name === "laravel/lumen-framework") {
              fw = "laravel";
            }
            deps.push({
              name,
              version: ver,
              ecosystem: "composer",
              is_direct: true,
            });
          }
        }
        packagesByDir.set(rootDir, {
          root_dir: rootDir,
          ecosystem: "composer",
          framework: fw,
        });
        manifestDepsByDir.set(rootDir, deps);
      } else if (base === "composer.lock") {
        let doc: Record<string, unknown>;
        try {
          doc = JSON.parse(normalizeLF(file.readContent())) as Record<string, unknown>;
        } catch {
          continue;
        }
        const entries: Array<{ name: string; version: string }> = [];
        for (const section of ["packages", "packages-dev"] as const) {
          const arr = doc[section];
          if (!Array.isArray(arr)) continue;
          for (const item of arr) {
            if (!item || typeof item !== "object") continue;
            const rec = item as Record<string, unknown>;
            if (typeof rec["name"] === "string" && typeof rec["version"] === "string") {
              entries.push({ name: rec["name"], version: rec["version"] });
            }
          }
        }
        lockDepsByDir.set(rootDir, entries);
      }
    }

    const depMap = new Map<string, Engine2DependencyRecord>();
    if (lockDepsByDir.size > 0) {
      for (const entries of lockDepsByDir.values()) {
        for (const e of entries) {
          const isDirect = directNamesAll.has(e.name);
          const key = `composer\0${e.name}\0${e.version}`;
          const existing = depMap.get(key);
          if (existing) {
            if (isDirect) existing.is_direct = true;
          } else {
            depMap.set(key, {
              name: e.name,
              version: e.version,
              ecosystem: "composer",
              is_direct: isDirect,
            });
          }
        }
      }
    } else {
      for (const deps of manifestDepsByDir.values()) {
        for (const d of deps) {
          const key = `composer\0${d.name}\0${d.version}`;
          if (!depMap.has(key)) depMap.set(key, d);
        }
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

export const phpAdapter = new PhpLanguageAdapter();
