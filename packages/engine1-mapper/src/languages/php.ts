import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type { SqlColumn, SqlTable } from "../extractors/data.js";
import type {
  HttpBodyMode,
  RouteEntryPoint,
  RouteGuardStatus,
  UnresolvedGuardReason,
} from "../extractors/routes.js";
import {
  buildAstSkeleton,
  type ExtractedCallSite,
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
  type AdapterWorkspaceContext,
  type AdapterWorkspaceFile,
  type Engine2DependencyRecord,
  type LanguageAdapter,
  type PackageFramework,
  type PackageRecord,
  type RepoFileInput,
} from "./adapter.js";
import {
  extractLaravelBootstrapAndKernelConfig,
  extractPhpClassAuthFacts,
  extractPhpControllerMetadata,
  extractPhpImports,
  extractPhpNamespace,
  extractPhpStringOrClassList,
  extractPhpTypeRelations,
  getPhpArgExprs,
  isPhpBuiltInAuthMiddleware,
  PHP_SAFE_FRAMEWORK_MIDDLEWARES,
  type ControllerMiddlewareRule,
  type ParsedPhpControllerInfo,
} from "./php-helpers.js";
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
  return isPhpBuiltInAuthMiddleware(name);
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
  public readonly supportsVerifiedNoneGuards = true;

  public parseFile(
    ast: Tree | null,
    source: string,
    filePath: string,
  ): AdapterFileResult {
    const res = emptyAdapterFileResult();
    if (!ast) return res;

    const root = ast.rootNode;
    const guzzleVars = new Set<string>();
    const ownNamespace = extractPhpNamespace(root);
    const { imports, useAliasMap } = extractPhpImports(root);

    if (ownNamespace) {
      res.namespace_decl = {
        package_or_namespace: ownNamespace,
        autoload_convention: "psr4",
      };
    }
    res.imports = imports;
    const phpTypeRels = extractPhpTypeRelations(root, filePath, ownNamespace, useAliasMap);
    if (phpTypeRels.length > 0) res.type_relations = phpTypeRels;
    const phpAuthFacts = extractPhpClassAuthFacts(root, filePath);
    if (phpAuthFacts.length > 0) res.symbol_auth_facts = phpAuthFacts;

    const resolveClassFqcn = (raw: string): string => {
      const clean = raw.trim().replace(/^\\+/, "");
      const firstSeg = clean.split("\\")[0] ?? clean;
      if (useAliasMap.has(firstSeg)) {
        return `${useAliasMap.get(firstSeg)!}${clean.slice(firstSeg.length)}`;
      }
      return ownNamespace ? `${ownNamespace}\\${clean}` : clean;
    };

    const classAuthFactsByClass = new Map(
      phpAuthFacts.map((f) => [f.symbol_id.split("::").pop() ?? "", f]),
    );
    const callSites: ExtractedCallSite[] = [];
    const callDedup = new Set<string>();
    const addCallSite = (callerId: string, calleeText: string, node: Node, isNew = false): void => {
      const k = `${callerId}\0${calleeText}\0${node.startPosition.row}`;
      if (callDedup.has(k)) return;
      callDedup.add(k);
      let receiver: string | null = null;
      let property: string | null = null;
      const arrowIdx = calleeText.lastIndexOf("->");
      const scopeIdx = calleeText.lastIndexOf("::");
      if (arrowIdx >= 0) {
        const rawRecv = calleeText.slice(0, arrowIdx).trim();
        receiver = rawRecv === "parent" ? "super" : rawRecv || null;
        property = calleeText.slice(arrowIdx + 2).trim() || null;
      } else if (scopeIdx >= 0) {
        const rawScope = calleeText.slice(0, scopeIdx).trim();
        const scopeLeaf = rawScope.split("\\").pop() ?? rawScope;
        if (scopeLeaf === "parent") receiver = "super";
        else if (scopeLeaf === "self" || scopeLeaf === "static") receiver = "self";
        else receiver = rawScope || null;
        property = calleeText.slice(scopeIdx + 2).trim() || null;
      }
      callSites.push({
        callee: calleeText,
        receiver,
        property,
        enclosing_symbol_id: callerId,
        is_new: isNew,
        start_line: node.startPosition.row + 1,
        start_col: node.startPosition.column,
      });
    };
    void classAuthFactsByClass;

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

    // Laravel per-file routes are resolved with full bootstrap/Kernel/Controller/HasMiddleware inheritance
    // in `extractWorkspaceRoutes`; `parseFile` focuses on symbols, imports, call sites, SQL/ORM, env & SDKs.
    const eloquentReadMethods = new Set(["find", "findOrFail", "first", "firstOrFail", "where", "all", "get", "paginate"]);
    const eloquentWriteMethods = new Set(["create", "insert", "update", "upsert", "destroy", "firstOrCreate", "updateOrCreate"]);

    for (const fc of root.descendantsOfType("function_call_expression")) {
      if (!fc) continue;
      const fnText = fc.childForFieldName("function")?.text ?? "";
      const enclosing = findEnclosingPhpSymbolId(fc, filePath);
      if (fnText) addCallSite(enclosing, fnText, fc);
    }

    // 3. Static calls: Schema::create, Http::*, DB::*, Eloquent::*, Broadcast::*
    for (const sc of root.descendantsOfType("scoped_call_expression")) {
      if (!sc) continue;
      const scope = sc.childForFieldName("scope")?.text ?? "";
      const scopeLeaf = scope.split("\\").pop() ?? scope;
      const name = sc.childForFieldName("name")?.text ?? "";
      const args = getPhpCallArgExprs(sc);
      const startLine = sc.startPosition.row + 1;
      const enclosing = findEnclosingPhpSymbolId(sc, filePath);
      if (scopeLeaf && name && scopeLeaf !== "Route" && scopeLeaf !== "Schema") {
        addCallSite(enclosing, `${resolveClassFqcn(scope)}::${name}`, sc);
      }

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
      } else if (
        scopeLeaf !== "Route" &&
        scopeLeaf !== "Auth" &&
        scopeLeaf !== "Gate" &&
        scopeLeaf !== "Config" &&
        scopeLeaf !== "Cache" &&
        scopeLeaf !== "Log" &&
        scopeLeaf !== "Response" &&
        scopeLeaf !== "App" &&
        /^[A-Z]/.test(scopeLeaf)
      ) {
        if (eloquentWriteMethods.has(name)) {
          res.directDbOperations.push({
            symbol_id: enclosing,
            file_path: filePath,
            orm: "eloquent",
            operation: "write",
            target: `${toSnakeCase(scopeLeaf)}s`,
            start_line: startLine,
          });
        } else if (eloquentReadMethods.has(name)) {
          res.directDbOperations.push({
            symbol_id: enclosing,
            file_path: filePath,
            orm: "eloquent",
            operation: "read",
            target: `${toSnakeCase(scopeLeaf)}s`,
            start_line: startLine,
          });
        }
      } else if (scopeLeaf === "Broadcast") {
        res.hasRealtime = true;
      }
    }

    res.call_sites = callSites;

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

      if (obj && mName) {
        addCallSite(enclosing, `${obj}->${mName}`, mc);
      }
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

  public extractWorkspaceRoutes(
    files: readonly AdapterWorkspaceFile[],
    _repoFiles?: readonly RepoFileInput[],
    context?: AdapterWorkspaceContext,
  ): RouteEntryPoint[] {
    const symbolIndex = context?.symbolIndex;
    const configGuardNames = new Set(
      (context?.config?.auth_guards ?? []).map((g) => g.name),
    );
    const allFileSet = new Set(files.map((f) => f.path));

    const parsedMeta = new Map<
      string,
      {
        ownNamespace: string;
        useAliasMap: Map<string, string>;
        authFactsByClass: Map<string, ReturnType<typeof extractPhpClassAuthFacts>[number]>;
      }
    >();
    const ctrlByFqcn = new Map<string, ParsedPhpControllerInfo>();
    const ctrlByShortName = new Map<string, ParsedPhpControllerInfo[]>();
    const ctrlBySymbolId = new Map<string, ParsedPhpControllerInfo>();
    const authFactsByFqcn = new Map<string, ReturnType<typeof extractPhpClassAuthFacts>[number]>();
    const authFactsByShort = new Map<string, ReturnType<typeof extractPhpClassAuthFacts>[number][]>();

    for (const file of files) {
      const root = file.tree.rootNode;
      const ownNs = extractPhpNamespace(root);
      const { useAliasMap } = extractPhpImports(root);
      const authFacts = extractPhpClassAuthFacts(root, file.path);
      const authMap = new Map(
        authFacts.map((f) => [f.symbol_id.split("::").pop() ?? "", f]),
      );
      parsedMeta.set(file.path, {
        ownNamespace: ownNs,
        useAliasMap,
        authFactsByClass: authMap,
      });

      for (const f of authFacts) {
        const clsName = f.symbol_id.split("::").pop() ?? "";
        const fqcn = ownNs ? `${ownNs}\\${clsName}` : clsName;
        authFactsByFqcn.set(fqcn, f);
        const list = authFactsByShort.get(clsName) ?? [];
        list.push(f);
        authFactsByShort.set(clsName, list);
      }

      for (const ctrl of extractPhpControllerMetadata(root, file.path, ownNs, useAliasMap)) {
        ctrlByFqcn.set(ctrl.fqcn, ctrl);
        ctrlBySymbolId.set(ctrl.symbolId, ctrl);
        const list = ctrlByShortName.get(ctrl.className) ?? [];
        list.push(ctrl);
        ctrlByShortName.set(ctrl.className, list);
      }
    }

    const bootstrapCfg = extractLaravelBootstrapAndKernelConfig(
      files.map((f) => ({ path: f.path, rootNode: f.tree.rootNode })),
      joinRoutePath,
    );

    // Build deduplicated route file mounts from RouteServiceProvider / bootstrap/app.php
    const mountByRouteFile = new Map<string, { prefix: string; middlewares: string[] }>();
    for (const m of bootstrapCfg.routeFileMounts) {
      const existing = mountByRouteFile.get(m.routeFilePath);
      if (!existing) {
        mountByRouteFile.set(m.routeFilePath, {
          prefix: m.prefix,
          middlewares: [...m.middlewares],
        });
      } else {
        // RouteServiceProvider explicit prefix/middlewares win over default bootstrap entry
        mountByRouteFile.set(m.routeFilePath, {
          prefix: m.prefix || existing.prefix,
          middlewares: sortUtf8([...new Set([...existing.middlewares, ...m.middlewares])]),
        });
      }
    }

    // Helper: expand middleware groups & aliases honoring excludedMiddlewares (`withoutMiddleware`)
    const evaluateMiddlewareTokens = (
      rawTokens: readonly string[],
      excludedTokens: ReadonlySet<string>,
    ): {
      middlewares: string[];
      guards: string[];
      unresolvedReason?: UnresolvedGuardReason;
    } => {
      const effectiveRaw: string[] = [];
      const queue = [...rawTokens];
      const expanded = new Set<string>();
      let hasDynamicClosure = false;

      // Also expand global HTTP middlewares that inspect/block auth
      for (const gm of bootstrapCfg.globalMiddlewares) {
        if (!queue.includes(gm)) {
          const leaf = gm.split("\\").pop() ?? gm;
          if (!PHP_SAFE_FRAMEWORK_MIDDLEWARES.has(leaf)) {
            queue.push(gm);
          }
        }
      }

      const isExcluded = (tok: string): boolean => {
        if (excludedTokens.has(tok)) return true;
        const leaf = tok.split("\\").pop() ?? tok;
        return excludedTokens.has(leaf);
      };

      while (queue.length > 0) {
        const tok = queue.shift()!.trim();
        if (!tok) continue;
        if (tok === "<closure>") {
          hasDynamicClosure = true;
          continue;
        }
        if (isExcluded(tok) || expanded.has(tok)) continue;
        expanded.add(tok);

        // If `tok` names a Laravel middleware group ('web', 'api', or custom group) expand its members
        const groupMembers = bootstrapCfg.groups.get(tok);
        if (groupMembers && groupMembers.length > 0) {
          for (const gm of groupMembers) {
            if (!isExcluded(gm)) queue.push(gm);
          }
          continue;
        }

        // If `tok` is an alias in `bootstrap/app.php` or `Kernel.php`, also push its resolved target class
        const aliasBase = tok.split(":")[0] ?? tok;
        const aliasedCls = bootstrapCfg.aliases.get(tok) ?? bootstrapCfg.aliases.get(aliasBase);
        if (aliasedCls && !isExcluded(aliasedCls)) {
          queue.push(aliasedCls);
        }

        effectiveRaw.push(tok);
      }

      const guards = new Set<string>();
      for (const tok of effectiveRaw) {
        if (isPhpBuiltInAuthMiddleware(tok) || configGuardNames.has(tok)) {
          guards.add(tok);
          continue;
        }
        const leaf = tok.split("\\").pop() ?? tok;
        if (PHP_SAFE_FRAMEWORK_MIDDLEWARES.has(leaf)) continue;

        const fact =
          authFactsByFqcn.get(tok.replace(/^\\+/, "")) ??
          (authFactsByShort.get(leaf)?.length === 1
            ? authFactsByShort.get(leaf)![0]
            : undefined);
        if (fact?.has_cred_read && fact?.has_unauth_outcome) {
          guards.add(leaf);
        }
      }

      return {
        middlewares: sortUtf8([...new Set(effectiveRaw.filter((t) => !t.includes("\\") || guards.has(t.split("\\").pop() ?? t) || !PHP_SAFE_FRAMEWORK_MIDDLEWARES.has(t.split("\\").pop() ?? t)))]),
        guards: sortUtf8([...guards]),
        ...(guards.size === 0 && hasDynamicClosure
          ? { unresolvedReason: "dynamic_wrapper_or_middleware" as UnresolvedGuardReason }
          : {}),
      };
    };

    const resolveControllerTarget = (
      routeFile: string,
      exprNode: Node | undefined,
      activeGroupController: string | null,
      fallbackAction: string | null,
      startLine: number,
    ): {
      ctrlInfo: ParsedPhpControllerInfo | null;
      actionName: string;
      handlerSymbolId: string;
      handlerFilePath: string;
    } => {
      const meta = parsedMeta.get(routeFile);
      const resolveFqcn = (raw: string): string => {
        const clean = raw.trim().replace(/^\\+/, "");
        if (!clean) return clean;
        const firstSeg = clean.split("\\")[0] ?? clean;
        if (meta?.useAliasMap.has(firstSeg)) {
          return `${meta.useAliasMap.get(firstSeg)!}${clean.slice(firstSeg.length)}`;
        }
        return meta?.ownNamespace ? `${meta.ownNamespace}\\${clean}` : clean;
      };

      const lookupCtrl = (rawCls: string): ParsedPhpControllerInfo | null => {
        const fqcn = resolveFqcn(rawCls);
        const exact = ctrlByFqcn.get(fqcn);
        if (exact) return exact;
        const leaf = rawCls.split("\\").pop() ?? rawCls;
        const shorts = ctrlByShortName.get(leaf) ?? [];
        if (shorts.length === 1) return shorts[0]!;
        // Match suffix (`Api\OrderItemsController`)
        const cleanSuffix = rawCls.replace(/^\\+/, "");
        const suffixHit = [...ctrlByFqcn.values()].find((c) => c.fqcn.endsWith(`\\${cleanSuffix}`) || c.fqcn === cleanSuffix);
        return suffixHit ?? null;
      };

      // Case A: `[AdminController::class, 'store']`
      if (exprNode?.type === "array_creation_expression") {
        const elems = exprNode.namedChildren.filter(
          (c): c is Node => c !== null && c.type === "array_element_initializer",
        );
        const first = elems[0]?.namedChildren[0];
        const second = elems[1]?.namedChildren[0];
        const rawCls =
          first?.type === "class_constant_access_expression"
            ? (first.namedChildren[0]?.text ?? first.text)
            : (first ? (unquotePhpString(first) ?? first.text) : "Controller");
        const act = fallbackAction ?? (second ? (unquotePhpString(second) ?? second.text) : "handle");
        const ctrl = lookupCtrl(rawCls);
        const symId = ctrl
          ? `${ctrl.filePath}::${ctrl.className}.${act}`
          : `${routeFile}::${rawCls.split("\\").pop() ?? rawCls}.${act}`;
        return {
          ctrlInfo: ctrl,
          actionName: act,
          handlerSymbolId: symId,
          handlerFilePath: ctrl?.filePath ?? routeFile,
        };
      }

      // Case B: `AdminController::class` (invokable `__invoke` or `Route::resource(..., AdminController::class)`)
      if (exprNode?.type === "class_constant_access_expression") {
        const rawCls = exprNode.namedChildren[0]?.text ?? "Controller";
        const act = fallbackAction ?? "__invoke";
        const ctrl = lookupCtrl(rawCls);
        const symId = ctrl
          ? `${ctrl.filePath}::${ctrl.className}.${act}`
          : `${routeFile}::${rawCls.split("\\").pop() ?? rawCls}.${act}`;
        return {
          ctrlInfo: ctrl,
          actionName: act,
          handlerSymbolId: symId,
          handlerFilePath: ctrl?.filePath ?? routeFile,
        };
      }

      // Case C: `'AdminController@store'` or `'index'` with `Route::controller(...)`
      const strVal = exprNode ? unquotePhpString(exprNode) : null;
      if (strVal !== null) {
        if (strVal.includes("@")) {
          const [rawCls, act] = strVal.split("@", 2) as [string, string];
          const ctrl = lookupCtrl(rawCls);
          const symId = ctrl
            ? `${ctrl.filePath}::${ctrl.className}.${act}`
            : `${routeFile}::${rawCls.split("\\").pop() ?? rawCls}.${act}`;
          return {
            ctrlInfo: ctrl,
            actionName: act,
            handlerSymbolId: symId,
            handlerFilePath: ctrl?.filePath ?? routeFile,
          };
        }
        if (activeGroupController) {
          const act = fallbackAction ?? strVal;
          const ctrl = lookupCtrl(activeGroupController);
          const symId = ctrl
            ? `${ctrl.filePath}::${ctrl.className}.${act}`
            : `${routeFile}::${activeGroupController.split("\\").pop() ?? activeGroupController}.${act}`;
          return {
            ctrlInfo: ctrl,
            actionName: act,
            handlerSymbolId: symId,
            handlerFilePath: ctrl?.filePath ?? routeFile,
          };
        }
      }

      return {
        ctrlInfo: null,
        actionName: fallbackAction ?? "<closure>",
        handlerSymbolId: `${routeFile}::<anonymous>@L${startLine}`,
        handlerFilePath: routeFile,
      };
    };

    const collectControllerGuardsAndMeta = (
      ctrlInfo: ParsedPhpControllerInfo | null,
      actionName: string,
    ): {
      mwTokens: string[];
      extraDirectGuards: string[];
      validators: string[];
      bodyMode: HttpBodyMode;
      hasClosureMiddleware: boolean;
      unresolvedAncestor: boolean;
    } => {
      if (!ctrlInfo) {
        return {
          mwTokens: [],
          extraDirectGuards: [],
          validators: [],
          bodyMode: "none",
          hasClosureMiddleware: false,
          unresolvedAncestor: false,
        };
      }

      const chainCtrls: ParsedPhpControllerInfo[] = [ctrlInfo];
      let unresolvedAncestor = false;

      if (symbolIndex) {
        const chain = symbolIndex.resolveInheritanceChain(ctrlInfo.symbolId);
        for (const anc of chain.ancestors) {
          const ancCtrl = ctrlBySymbolId.get(anc.symbol_id);
          if (ancCtrl) chainCtrls.push(ancCtrl);
        }
        if (chain.has_unresolved_ancestor) {
          const nonFrameworkMissing = chain.unresolved_refs.filter((r) => {
            const leaf = r.split("\\").pop() ?? r;
            return (
              leaf !== "Controller" &&
              leaf !== "BaseController" &&
              !r.startsWith("Illuminate\\") &&
              !r.startsWith("Laravel\\")
            );
          });
          if (nonFrameworkMissing.length > 0) unresolvedAncestor = true;
        }
      }

      const mwTokens: string[] = [];
      let hasClosureMiddleware = false;
      const matchesAction = (rule: ControllerMiddlewareRule): boolean => {
        if (rule.only && !rule.only.has(actionName)) return false;
        if (rule.except && rule.except.has(actionName)) return false;
        return true;
      };

      for (const c of chainCtrls) {
        for (const rule of [...c.constructorRules, ...c.hasMiddlewareRules]) {
          if (!matchesAction(rule)) continue;
          if (rule.isClosure) hasClosureMiddleware = true;
          else mwTokens.push(rule.token);
        }
      }

      const extraDirectGuards = ctrlInfo.methodAuthorizeGuards.get(actionName) ?? [];
      const formReqs = ctrlInfo.methodFormRequests.get(actionName) ?? [];
      const validators = formReqs.map(
        (fr) => `laravel:${fr.split("\\").pop() ?? fr}`,
      );
      const isMultipart = ctrlInfo.methodMultipart.get(actionName) ?? false;
      const isJson = ctrlInfo.methodJsonBody.get(actionName) ?? false;
      const bodyMode: HttpBodyMode = isMultipart
        ? "multipart"
        : isJson
          ? "json"
          : "none";

      return {
        mwTokens,
        extraDirectGuards,
        validators: sortUtf8(validators),
        bodyMode,
        hasClosureMiddleware,
        unresolvedAncestor,
      };
    };

    const fileByPath = new Map(files.map((f) => [f.path, f]));
    const entryPointMap = new Map<string, RouteEntryPoint>();

    const pushEntryPoint = (ep: RouteEntryPoint): void => {
      if (!entryPointMap.has(ep.route_id)) {
        entryPointMap.set(ep.route_id, ep);
      }
    };

    // Walk route definitions across files (supporting nested require_path, control-flow blocks, Route::controller, withoutMiddleware)
    const walkRouteAstFile = (
      currentFilePath: string,
      container: Node,
      accPrefix: string,
      accMiddlewares: readonly string[],
      accExcluded: ReadonlySet<string>,
      accController: string | null,
      visitedFiles: Set<string>,
    ): void => {
      const resolveRequiredRouteFile = (argNode: Node): string | null => {
        const strs =
          argNode.type === "string"
            ? [argNode]
            : argNode.descendantsOfType("string");
        for (const s of strs) {
          const val = s ? unquotePhpString(s) : null;
          if (!val) continue;
          const clean = val.replace(/^\/+/, "");
          if (allFileSet.has(clean)) return clean;
          const relFromDir = path.posix.normalize(
            path.posix.join(path.posix.dirname(currentFilePath), val.replace(/^\/+/, "")),
          );
          if (allFileSet.has(relFromDir)) return relFromDir;
          const idx = val.indexOf("routes/");
          if (idx >= 0 && allFileSet.has(val.slice(idx))) return val.slice(idx);
        }
        return null;
      };

      for (const stmt of container.namedChildren) {
        if (!stmt) continue;

        // Descend into `if (...) { Route::... }` or block wrappers inside route files
        if (
          stmt.type === "if_statement" ||
          stmt.type === "else_clause" ||
          stmt.type === "else_if_clause" ||
          stmt.type === "compound_statement" ||
          stmt.type === "foreach_statement"
        ) {
          for (const child of stmt.namedChildren) {
            if (child && child.type === "compound_statement") {
              walkRouteAstFile(
                currentFilePath,
                child,
                accPrefix,
                accMiddlewares,
                accExcluded,
                accController,
                visitedFiles,
              );
            }
          }
          continue;
        }

        // Handle top-level `require base_path('routes/...')` / `require __DIR__ . '/auth.php'`
        if (
          stmt.type === "expression_statement" &&
          stmt.descendantsOfType("require_expression").length +
            stmt.descendantsOfType("require_once_expression").length >
            0
        ) {
          const reqFile = resolveRequiredRouteFile(stmt);
          if (reqFile && !visitedFiles.has(reqFile)) {
            const target = fileByPath.get(reqFile);
            if (target) {
              const nextVisited = new Set(visitedFiles);
              nextVisited.add(reqFile);
              walkRouteAstFile(
                reqFile,
                target.tree.rootNode,
                accPrefix,
                accMiddlewares,
                accExcluded,
                accController,
                nextVisited,
              );
            }
          }
          continue;
        }

        if (stmt.type !== "expression_statement") continue;
        const expr = stmt.namedChildren.find((c): c is Node => c !== null);
        if (!expr) continue;

        const chain = flattenPhpRouteChain(expr);
        if (!chain.isRouteRoot || chain.links.length === 0) continue;

        let localPrefix = accPrefix;
        const localMws = [...accMiddlewares];
        const localExcluded = new Set(accExcluded);
        let localController = accController;
        let onlyActions: Set<string> | null = null;
        let exceptActions: Set<string> | null = null;

        for (const link of chain.links) {
          const m = link.method.toLowerCase();
          if (m === "prefix") {
            const p = link.args[0] ? unquotePhpString(link.args[0]) : null;
            if (p !== null) localPrefix = joinRoutePath(localPrefix, p);
          } else if (m === "middleware") {
            for (const arg of link.args) {
              localMws.push(...extractPhpStringOrClassList(arg, true));
            }
          } else if (m === "withoutmiddleware") {
            for (const arg of link.args) {
              for (const rem of extractPhpStringOrClassList(arg)) {
                localExcluded.add(rem);
              }
            }
          } else if (m === "controller" && link.args[0]) {
            const c = extractPhpStringOrClassList(link.args[0])[0];
            if (c) localController = c;
          } else if (m === "only") {
            const list = link.args.flatMap((a) => extractPhpStringOrClassList(a));
            if (list.length > 0) onlyActions = new Set(list);
          } else if (m === "except") {
            const list = link.args.flatMap((a) => extractPhpStringOrClassList(a));
            if (list.length > 0) exceptActions = new Set(list);
          }
        }

        const groupLink = chain.links.find((l) => l.method.toLowerCase() === "group");
        if (groupLink) {
          let cbNode: Node | undefined;
          if (groupLink.args.length === 1) {
            cbNode = groupLink.args[0];
          } else if (groupLink.args.length >= 2) {
            const opts = extractPhpAssocMap(groupLink.args[0]);
            const pNode = opts.get("prefix");
            const pStr = pNode ? unquotePhpString(pNode) : null;
            if (pStr !== null) localPrefix = joinRoutePath(localPrefix, pStr);
            const mwNode = opts.get("middleware");
            if (mwNode) localMws.push(...extractPhpStringOrClassList(mwNode, true));
            const woNode = opts.get("withoutMiddleware");
            if (woNode) {
              for (const rem of extractPhpStringOrClassList(woNode)) {
                localExcluded.add(rem);
              }
            }
            cbNode = groupLink.args[1];
          }
          if (cbNode) {
            const cbBody = cbNode.childForFieldName("body");
            if (cbBody) {
              walkRouteAstFile(
                currentFilePath,
                cbBody,
                localPrefix,
                localMws,
                localExcluded,
                localController,
                visitedFiles,
              );
            } else {
              // Handle `Route::group(base_path('routes/admin.php'))`
              const reqFile = resolveRequiredRouteFile(cbNode);
              if (reqFile && !visitedFiles.has(reqFile)) {
                const target = fileByPath.get(reqFile);
                if (target) {
                  const nextVisited = new Set(visitedFiles);
                  nextVisited.add(reqFile);
                  walkRouteAstFile(
                    reqFile,
                    target.tree.rootNode,
                    localPrefix,
                    localMws,
                    localExcluded,
                    localController,
                    nextVisited,
                  );
                }
              }
            }
          }
          continue;
        }

        const routeLink = chain.links.find((l) => {
          const m = l.method.toLowerCase();
          return (
            LARAVEL_HTTP_METHODS.has(m) ||
            m === "match" ||
            m === "resource" ||
            m === "apiresource" ||
            m === "view" ||
            m === "redirect"
          );
        });
        if (!routeLink) continue;

        const rMethod = routeLink.method.toLowerCase();
        const startLine = routeLink.node.startPosition.row + 1;

        const emitLaravelEndpoint = (
          httpMethod: string,
          rawRoutePath: string,
          targetExpr: Node | undefined,
          fallbackAction: string | null,
        ): void => {
          const fullPath = normalizeNonJsRouteParams(
            joinRoutePath(localPrefix, rawRoutePath),
          );
          const resolvedCtrl = resolveControllerTarget(
            currentFilePath,
            targetExpr,
            localController,
            fallbackAction,
            startLine,
          );
          const ctrlMeta = collectControllerGuardsAndMeta(
            resolvedCtrl.ctrlInfo,
            resolvedCtrl.actionName,
          );
          const mwEval = evaluateMiddlewareTokens(
            [...localMws, ...ctrlMeta.mwTokens],
            localExcluded,
          );
          const allGuards = sortUtf8([
            ...new Set([...mwEval.guards, ...ctrlMeta.extraDirectGuards]),
          ]);

          let guardStatus: RouteGuardStatus = "verified_none";
          let guardUnresolvedReason: UnresolvedGuardReason | undefined;
          if (allGuards.length > 0) {
            guardStatus = "resolved";
          } else if (ctrlMeta.hasClosureMiddleware || mwEval.unresolvedReason) {
            guardStatus = "unresolved_dynamic";
            guardUnresolvedReason =
              mwEval.unresolvedReason ?? "dynamic_wrapper_or_middleware";
          } else if (ctrlMeta.unresolvedAncestor) {
            guardStatus = "unresolved_dynamic";
            guardUnresolvedReason = "unresolved_superclass_or_concern";
          }

          pushEntryPoint({
            route_id: `${httpMethod} ${fullPath}::${resolvedCtrl.handlerSymbolId}`,
            framework: "laravel",
            method: httpMethod,
            path: fullPath,
            file_path: resolvedCtrl.handlerFilePath,
            handler_symbol_id: resolvedCtrl.handlerSymbolId,
            start_line: startLine,
            middlewares: mwEval.middlewares,
            guards: allGuards,
            guard_status: guardStatus,
            ...(guardUnresolvedReason
              ? { guard_unresolved_reason: guardUnresolvedReason }
              : {}),
            validators: ctrlMeta.validators,
            body_mode: ctrlMeta.bodyMode,
          });
        };

        if (rMethod === "resource" || rMethod === "apiresource") {
          const resName = routeLink.args[0] ? unquotePhpString(routeLink.args[0]) : null;
          if (resName === null) continue;
          if (routeLink.args[2]) {
            const opts = extractPhpAssocMap(routeLink.args[2]);
            const onlyOpt = extractPhpStringList(opts.get("only"));
            if (onlyOpt.length > 0 && !onlyActions) onlyActions = new Set(onlyOpt);
            const exceptOpt = extractPhpStringList(opts.get("except"));
            if (exceptOpt.length > 0 && !exceptActions) exceptActions = new Set(exceptOpt);
            const mwOpt = opts.get("middleware");
            if (mwOpt) localMws.push(...extractPhpStringOrClassList(mwOpt, true));
            const woOpt = opts.get("withoutMiddleware");
            if (woOpt) {
              for (const rem of extractPhpStringOrClassList(woOpt)) {
                localExcluded.add(rem);
              }
            }
          }

          const baseActions =
            rMethod === "apiresource"
              ? LARAVEL_API_RESOURCE_ACTIONS
              : LARAVEL_RESOURCE_ACTIONS;
          for (const spec of baseActions) {
            if (onlyActions && !onlyActions.has(spec.action)) continue;
            if (exceptActions && exceptActions.has(spec.action)) continue;
            const subPath = joinRoutePath(resName, spec.suffix);
            emitLaravelEndpoint(spec.method, subPath, routeLink.args[1], spec.action);
          }
          continue;
        }

        if (rMethod === "match") {
          const methods = extractPhpStringList(routeLink.args[0]).map((x) =>
            x.toUpperCase(),
          );
          const rawPath = routeLink.args[1] ? unquotePhpString(routeLink.args[1]) : null;
          if (rawPath === null) continue;
          for (const m of methods.length > 0 ? methods : ["ANY"]) {
            emitLaravelEndpoint(m, rawPath, routeLink.args[2], null);
          }
          continue;
        }

        if (rMethod === "view" || rMethod === "redirect") {
          const rawPath = routeLink.args[0] ? unquotePhpString(routeLink.args[0]) : null;
          if (rawPath === null) continue;
          emitLaravelEndpoint("GET", rawPath, undefined, null);
          continue;
        }

        const rawPath = routeLink.args[0] ? unquotePhpString(routeLink.args[0]) : null;
        if (rawPath === null) continue;
        emitLaravelEndpoint(rMethod.toUpperCase(), rawPath, routeLink.args[1], null);
      }
    };

    for (const file of files) {
      const mount = mountByRouteFile.get(file.path);
      const normPath = file.path.replace(/^\/+/, "");
      // Skip non-route provider/bootstrap files so RouteServiceProvider's own `require` group declarations aren't double-walked
      if (
        normPath.endsWith("RouteServiceProvider.php") ||
        normPath.endsWith("bootstrap/app.php")
      ) {
        continue;
      }
      walkRouteAstFile(
        file.path,
        file.tree.rootNode,
        mount?.prefix ?? "",
        mount?.middlewares ?? [],
        new Set<string>(),
        null,
        new Set([file.path]),
      );
    }

    if (bootstrapCfg.healthRoute) {
      const hr = bootstrapCfg.healthRoute;
      const hrEval = evaluateMiddlewareTokens([], new Set<string>());
      pushEntryPoint({
        route_id: `GET ${hr.path}::${hr.filePath}::<anonymous>@withRouting`,
        framework: "laravel",
        method: "GET",
        path: hr.path,
        file_path: hr.filePath,
        handler_symbol_id: `${hr.filePath}::<anonymous>@withRouting`,
        start_line: hr.line,
        middlewares: hrEval.middlewares,
        guards: hrEval.guards,
        guard_status: hrEval.guards.length > 0 ? "resolved" : "verified_none",
        validators: [],
        body_mode: "none",
      });
    }

    return [...entryPointMap.values()].sort((a, b) =>
      utf8Compare(a.route_id, b.route_id),
    );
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
