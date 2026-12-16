import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type { SqlColumn } from "../extractors/data.js";
import { parseGoSum } from "../extractors/env-and-configs.js";
import type {
  FrameworkKind,
  RouteEntryPoint,
  RouteGuardStatus,
  UnresolvedGuardReason,
} from "../extractors/routes.js";
import { buildAstSkeleton } from "../extractors/symbols.js";
import { hashContent, normalizeLF, sortUtf8, utf8Compare } from "../utils/determinism.js";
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
  type PackageRecord,
  type RepoFileInput,
  type SymbolAuthFact,
} from "./adapter.js";
import {
  extractGoSymbolsRelationsCallsAndFacts,
  GO_SAFE_FRAMEWORK_MIDDLEWARES,
  isGoBuiltInAuthToken,
} from "./go-helpers.js";
import { extractRawSqlTargets } from "./sql-helpers.js";

const GO_HTTP_CLIENT_FUNCS = new Set([
  "Get",
  "Post",
  "PostForm",
  "Head",
  "NewRequest",
  "NewRequestWithContext",
  "Do",
]);

const GO_SQL_QUERY_METHODS = new Set([
  "Query",
  "QueryRow",
  "QueryContext",
  "QueryRowContext",
  "Exec",
  "ExecContext",
  "Raw",
]);

const GORM_READ_METHODS = new Set([
  "Find",
  "First",
  "Last",
  "Take",
  "Count",
  "Scan",
  "Pluck",
]);

const GORM_WRITE_METHODS = new Set([
  "Create",
  "CreateInBatches",
  "Save",
  "Update",
  "Updates",
  "UpdateColumn",
  "Delete",
]);

const GO_ROUTE_METHOD_MAP: Record<string, string> = {
  get: "GET",
  post: "POST",
  put: "PUT",
  patch: "PATCH",
  delete: "DELETE",
  options: "OPTIONS",
  head: "HEAD",
  any: "ANY",
  all: "ANY",
};

function unquoteGoString(node: Node): string | null {
  if (
    node.type === "interpreted_string_literal" ||
    node.type === "raw_string_literal"
  ) {
    const t = node.text;
    if (t.length >= 2) {
      const a = t[0];
      const b = t[t.length - 1];
      if ((a === '"' && b === '"') || (a === "`" && b === "`")) {
        return t.slice(1, -1);
      }
    }
  }
  return null;
}

function extractGoRoutePrefix(node: Node): string {
  const lit = unquoteGoString(node);
  if (lit !== null) return lit;
  if (node.type === "parenthesized_expression" && node.namedChildren[0]) {
    return extractGoRoutePrefix(node.namedChildren[0]);
  }
  if (node.type === "binary_expression") {
    const left = node.childForFieldName("left");
    const right = node.childForFieldName("right");
    const lVal = left ? extractGoRoutePrefix(left) : "";
    const rVal = right ? extractGoRoutePrefix(right) : "";
    return `${lVal}${rVal}`;
  }
  return "";
}

function toSnakeCase(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

function findEnclosingGoSymbolId(node: Node, filePath: string): string {
  let cur: Node | null = node.parent;
  while (cur) {
    if (cur.type === "func_literal" && cur.parent?.type === "argument_list") {
      return `${filePath}::<anonymous>@L${cur.startPosition.row + 1}`;
    } else if (cur.type === "function_declaration") {
      const name = cur.childForFieldName("name")?.text;
      if (name) return `${filePath}::${name}`;
    } else if (cur.type === "method_declaration") {
      const name = cur.childForFieldName("name")?.text;
      const recv = cur.childForFieldName("receiver");
      const recvType = recv?.descendantsOfType("type_identifier")[0]?.text;
      if (name) {
        return recvType
          ? `${filePath}::${recvType}.${name}`
          : `${filePath}::${name}`;
      }
    }
    cur = cur.parent;
  }
  return `${filePath}::<module>`;
}

interface ParsedGoModRequire {
  name: string;
  version: string;
  isDirect: boolean;
}

function parseGoModRequires(content: string): {
  modulePath: string | null;
  requires: ParsedGoModRequire[];
} {
  const lines = normalizeLF(content).split("\n");
  let modulePath: string | null = null;
  const requires: ParsedGoModRequire[] = [];
  let inRequireBlock = false;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("//")) continue;

    const isIndirect = /\/\/\s*indirect\b/.test(rawLine);
    const codePart = rawLine.replace(/\/\/.*$/, "").trim();
    if (!codePart) continue;

    if (codePart.startsWith("module ")) {
      modulePath = codePart.slice("module ".length).trim().replace(/^"|"$/g, "");
      continue;
    }

    if (codePart === "require (" || codePart.startsWith("require (")) {
      inRequireBlock = true;
      continue;
    }
    if (inRequireBlock && codePart === ")") {
      inRequireBlock = false;
      continue;
    }

    const reqLine = inRequireBlock
      ? codePart
      : codePart.startsWith("require ")
        ? codePart.slice("require ".length).trim()
        : null;

    if (reqLine) {
      const parts = reqLine.split(/\s+/).filter(Boolean);
      if (parts.length >= 2) {
        const modName = parts[0]!.replace(/^"|"$/g, "");
        const version = parts[1]!;
        requires.push({ name: modName, version, isDirect: !isIndirect });
      }
    }
  }

  return { modulePath, requires };
}

function parseGoImports(rootNode: Node): Map<string, string> {
  const map = new Map<string, string>();
  for (const spec of rootNode.descendantsOfType("import_spec")) {
    if (!spec) continue;
    const pathNode = spec.childForFieldName("path");
    const nameNode = spec.childForFieldName("name");
    const importPath = pathNode ? unquoteGoString(pathNode) : null;
    if (!importPath) continue;
    const alias =
      nameNode?.text ??
      importPath.split("/").pop() ??
      importPath;
    if (alias !== "_") {
      map.set(alias, importPath);
    }
  }
  return map;
}

interface GoRouterVar {
  framework: FrameworkKind;
  prefix: string;
  guards: string[];
  middlewares: string[];
  hasDynamicMw: boolean;
}

function detectGoRouterFrameworkFromType(typeText: string): FrameworkKind | null {
  if (
    typeText.includes("gin.Engine") ||
    typeText.includes("gin.RouterGroup") ||
    typeText.includes("gin.IRouter") ||
    typeText.includes("gin.IRoutes")
  ) {
    return "go_gin";
  }
  if (typeText.includes("echo.Echo") || typeText.includes("echo.Group")) {
    return "go_echo";
  }
  if (typeText.includes("chi.Router") || typeText.includes("chi.Mux")) {
    return "go_chi";
  }
  if (typeText.includes("fiber.App") || typeText.includes("fiber.Router")) {
    return "go_fiber";
  }
  if (typeText.includes("mux.Router") || typeText.includes("http.ServeMux")) {
    return "go_net_http";
  }
  return null;
}

function detectGoRouterFrameworkFromInit(
  rhs: Node,
  imports: ReadonlyMap<string, string>,
): FrameworkKind | null {
  if (rhs.type !== "call_expression") return null;
  const fn = rhs.childForFieldName("function");
  if (!fn || fn.type !== "selector_expression") return null;
  const op = fn.childForFieldName("operand")?.text ?? "";
  const field = fn.childForFieldName("field")?.text ?? "";
  const pkgPath = imports.get(op) ?? "";

  if (pkgPath.includes("gin-gonic/gin") || (op === "gin" && (field === "Default" || field === "New"))) {
    return "go_gin";
  }
  if (pkgPath.includes("labstack/echo") || (op === "echo" && field === "New")) {
    return "go_echo";
  }
  if (pkgPath.includes("go-chi/chi") || (op === "chi" && (field === "NewRouter" || field === "NewMux"))) {
    return "go_chi";
  }
  if (pkgPath.includes("gofiber/fiber") || (op === "fiber" && field === "New")) {
    return "go_fiber";
  }
  if (
    pkgPath.includes("gorilla/mux") ||
    (op === "mux" && field === "NewRouter") ||
    (pkgPath === "net/http" && field === "NewServeMux") ||
    (op === "http" && field === "NewServeMux")
  ) {
    return "go_net_http";
  }
  return null;
}

function parseNetHttpPattern(rawPattern: string): { method: string; path: string } {
  const trimmed = rawPattern.trim();
  const spaceIdx = trimmed.indexOf(" ");
  if (spaceIdx > 0) {
    const maybeMethod = trimmed.slice(0, spaceIdx).toUpperCase();
    if (
      maybeMethod === "GET" ||
      maybeMethod === "POST" ||
      maybeMethod === "PUT" ||
      maybeMethod === "PATCH" ||
      maybeMethod === "DELETE" ||
      maybeMethod === "HEAD" ||
      maybeMethod === "OPTIONS"
    ) {
      return {
        method: maybeMethod,
        path: trimmed.slice(spaceIdx + 1).trim(),
      };
    }
  }
  return { method: "ANY", path: trimmed };
}

/**
 * Go LanguageAdapter covering net/http, gorilla/mux, Gin, Echo, Chi, Fiber:
 * - Manifests: `go.mod` (`// indirect` + full module path), `go.sum`
 * - Cross-file symbols & guards: package `namespace_decl`, `imports`, embedded struct `type_relations`,
 *   `call_sites` with struct field types, middleware & handler body `symbol_auth_facts`,
 *   single-pass source-ordered `.Use(...)` scoping, Chi `.With(...)` & `.Route(...)` / `.Mount(...)`,
 *   cross-file helper registration `RegisterRoutes(group)`, `net/http` handler wrapper detection, and tri-state `guard_status`
 * - SQL/ORM: GORM structs/`TableName()`, `pgx`, `database/sql`
 * - Env vars: `os.Getenv`, `os.LookupEnv`
 * - Outbound HTTP & SMTP, multipart, SSE / WebSocket
 */
export class GoLanguageAdapter implements LanguageAdapter {
  public readonly id = "go";
  public readonly languages = ["go"] as const;
  public readonly extensions = [".go"] as const;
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
    const imports = parseGoImports(root);

    const symData = extractGoSymbolsRelationsCallsAndFacts(
      root,
      filePath,
      findEnclosingGoSymbolId,
    );
    res.imports = symData.imports;
    if (symData.typeRelations.length > 0) res.type_relations = symData.typeRelations;
    res.call_sites = symData.callSites;
    if (symData.authFacts.length > 0) res.symbol_auth_facts = symData.authFacts;

    // Emit function & method symbols so cross-file call graph & WorkspaceSymbolIndex match adapters consistently
    for (const fn of root.descendantsOfType("function_declaration")) {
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
        exported: /^[A-Z]/.test(fnName),
        decorators: [],
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });
    }
    for (const method of root.descendantsOfType("method_declaration")) {
      if (!method) continue;
      const mName = method.childForFieldName("name")?.text;
      const recv = method.childForFieldName("receiver");
      const recvType = recv?.descendantsOfType("type_identifier")[0]?.text;
      if (!mName) continue;
      const qual = recvType ? `${recvType}.${mName}` : mName;
      const skel = buildAstSkeleton(method, source);
      res.symbols.push({
        symbol_id: `${filePath}::${qual}`,
        name: mName,
        qualified_name: qual,
        kind: "method",
        start_line: method.startPosition.row + 1,
        end_line: method.endPosition.row + 1,
        start_col: method.startPosition.column,
        exported: /^[A-Z]/.test(mName),
        decorators: [],
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });
    }
    for (const fl of root.descendantsOfType("func_literal")) {
      if (!fl || fl.parent?.type !== "argument_list") continue;
      const anonName = `<anonymous>@L${fl.startPosition.row + 1}`;
      const skel = buildAstSkeleton(fl, source);
      res.symbols.push({
        symbol_id: `${filePath}::${anonName}`,
        name: anonName,
        qualified_name: anonName,
        kind: "function",
        start_line: fl.startPosition.row + 1,
        end_line: fl.endPosition.row + 1,
        start_col: fl.startPosition.column,
        exported: false,
        decorators: [],
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });
    }

    const httpClientVars = new Set<string>();
    let hasNetHttp = false;
    let hasNetSmtp = false;

    for (const [alias, pkgPath] of imports.entries()) {
      if (pkgPath === "net/http") {
        hasNetHttp = true;
        httpClientVars.add(alias);
      } else if (pkgPath === "net/smtp") {
        hasNetSmtp = true;
      } else if (pkgPath === "mime/multipart") {
        res.hasMultipart = true;
      } else if (
        pkgPath.includes("gorilla/websocket") ||
        pkgPath.includes("nhooyr.io/websocket") ||
        pkgPath.includes("coder/websocket") ||
        pkgPath === "golang.org/x/net/websocket"
      ) {
        res.hasRealtime = true;
      }
    }

    for (const decl of root.descendantsOfType(["short_var_declaration", "var_spec"])) {
      if (!decl) continue;
      const text = decl.text;
      if (text.includes("http.Client") || text.includes("http.DefaultClient")) {
        const left = decl.childForFieldName("left") ?? decl.childForFieldName("name");
        const varIdent = left?.descendantsOfType("identifier")[0]?.text ?? left?.text;
        if (varIdent) httpClientVars.add(varIdent);
      }
    }

    // 1. GORM TableName() methods & GORM model structs
    const customTableNames = new Map<string, string>();
    for (const method of root.descendantsOfType("method_declaration")) {
      if (!method) continue;
      if (method.childForFieldName("name")?.text !== "TableName") continue;
      const recv = method.childForFieldName("receiver");
      const recvType = recv?.descendantsOfType("type_identifier")[0]?.text;
      const body = method.childForFieldName("body");
      if (!recvType || !body) continue;
      for (const ret of body.descendantsOfType("return_statement")) {
        if (!ret) continue;
        const strNode = ret.descendantsOfType([
          "interpreted_string_literal",
          "raw_string_literal",
        ])[0];
        const tbl = strNode ? unquoteGoString(strNode) : null;
        if (tbl) customTableNames.set(recvType, tbl);
      }
    }

    for (const ts of root.descendantsOfType("type_spec")) {
      if (!ts) continue;
      const structName = ts.childForFieldName("name")?.text;
      const typeNode = ts.childForFieldName("type");
      if (!structName || typeNode?.type !== "struct_type") continue;

      const skel = buildAstSkeleton(ts, source);
      res.symbols.push({
        symbol_id: `${filePath}::${structName}`,
        name: structName,
        qualified_name: structName,
        kind: "class",
        start_line: ts.startPosition.row + 1,
        end_line: ts.endPosition.row + 1,
        start_col: ts.startPosition.column,
        exported: /^[A-Z]/.test(structName),
        decorators: [],
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });

      const structText = typeNode.text;
      const isGormStruct =
        structText.includes("gorm.Model") ||
        structText.includes('gorm:"') ||
        customTableNames.has(structName);
      if (!isGormStruct) continue;

      const columns: SqlColumn[] = [];
      for (const fd of typeNode.descendantsOfType("field_declaration")) {
        if (!fd) continue;
        const fName = fd.childForFieldName("name")?.text;
        const fType = fd.childForFieldName("type")?.text ?? "unknown";
        if (!fName) continue;
        const tagText = fd.childForFieldName("tag")?.text ?? "";
        const pk =
          tagText.includes("primaryKey") ||
          tagText.includes("primary_key") ||
          fName === "ID";
        columns.push({
          name: toSnakeCase(fName),
          type: fType,
          nullable: fType.startsWith("*") || !tagText.includes("not null"),
          primary_key: pk,
        });
      }

      const tableName =
        customTableNames.get(structName) ?? `${toSnakeCase(structName)}s`;
      res.sqlTables.push({
        name: tableName,
        schema: null,
        columns,
        rls_enabled: false,
        rls_forced: false,
        file_path: filePath,
      });
    }

    // 2. Inspect calls: os.Getenv, outbound net/http & net/smtp, sql/pgx/GORM, multipart, realtime
    for (const call of root.descendantsOfType("call_expression")) {
      if (!call) continue;
      const fn = call.childForFieldName("function");
      const args = call.childForFieldName("arguments");
      if (!fn || fn.type !== "selector_expression") continue;

      const operand = fn.childForFieldName("operand")?.text ?? "";
      const field = fn.childForFieldName("field")?.text ?? "";
      const startLine = call.startPosition.row + 1;
      const enclosing = findEnclosingGoSymbolId(call, filePath);
      const argNodes = args
        ? args.namedChildren.filter((c): c is Node => c !== null)
        : [];

      if (operand === "os" && (field === "Getenv" || field === "LookupEnv")) {
        const firstArg = argNodes[0];
        if (firstArg) {
          const staticKey = unquoteGoString(firstArg);
          if (staticKey !== null) {
            res.envVars.push({ name: staticKey, start_line: startLine });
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

      if (
        field === "ParseMultipartForm" ||
        field === "FormFile" ||
        field === "MultipartForm" ||
        field === "MultipartReader"
      ) {
        res.hasMultipart = true;
      }

      if (field === "SSEvent" || field === "Upgrade") {
        res.hasRealtime = true;
      }

      const opLeaf = operand.split(".").pop() ?? operand;
      if (
        (hasNetHttp && httpClientVars.has(opLeaf) && GO_HTTP_CLIENT_FUNCS.has(field)) ||
        (operand === "http.DefaultClient" && GO_HTTP_CLIENT_FUNCS.has(field))
      ) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: "net/http",
          call_expression: `${operand}.${field}`,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      }

      if (
        hasNetSmtp &&
        (imports.get(opLeaf) === "net/smtp" || opLeaf === "smtp") &&
        (field === "SendMail" || field === "Dial" || field === "NewClient")
      ) {
        res.externalSdkCalls.push({
          provider: "smtp",
          sdk_package: "net/smtp",
          call_expression: `${operand}.${field}`,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      }

      if (GO_SQL_QUERY_METHODS.has(field)) {
        const sqlArg = argNodes.find(
          (a) =>
            a.type === "interpreted_string_literal" ||
            a.type === "raw_string_literal",
        );
        const rawSql = sqlArg ? unquoteGoString(sqlArg) : null;
        if (rawSql) {
          const targets = extractRawSqlTargets(rawSql);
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
          for (const tbl of targets.createdTables) {
            if (!res.sqlTables.some((t) => t.name === tbl)) {
              res.sqlTables.push({
                name: tbl,
                schema: null,
                columns: [],
                rls_enabled: false,
                rls_forced: false,
                file_path: filePath,
              });
            }
          }
        }
      }

      if (GORM_READ_METHODS.has(field) || GORM_WRITE_METHODS.has(field)) {
        const lowerOp = operand.toLowerCase();
        if (
          lowerOp === "db" ||
          lowerOp.endsWith(".db") ||
          lowerOp.includes("gorm") ||
          lowerOp.includes("tx") ||
          lowerOp.includes(".table(") ||
          lowerOp.includes(".model(") ||
          lowerOp.includes(".where(")
        ) {
          let target = "gorm_model";
          const tblMatch = /\.Table\("([^"]+)"\)/.exec(operand);
          if (tblMatch && tblMatch[1]) {
            target = tblMatch[1];
          } else if (argNodes[0]) {
            const cleaned = argNodes[0].text.replace(/^[&*]+/, "").replace(/\{.*\}$/, "");
            if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(cleaned)) {
              target = toSnakeCase(cleaned);
            }
          }
          res.directDbOperations.push({
            symbol_id: enclosing,
            file_path: filePath,
            orm: "gorm",
            operation: GORM_READ_METHODS.has(field) ? "read" : "write",
            target,
            start_line: startLine,
          });
        }
      }
    }

    for (const s of root.descendantsOfType([
      "interpreted_string_literal",
      "raw_string_literal",
    ])) {
      if (!s) continue;
      const val = unquoteGoString(s);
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
    const runtimeFiles = files.filter((f) => !f.path.endsWith("_test.go"));

    // Index auth facts by full symbol ID & function leaf name
    const authFactsByLeaf = new Map<string, SymbolAuthFact[]>();
    const authFactsBySymId = new Map<string, SymbolAuthFact>();
    const varTypesByFile = new Map<string, Map<string, string>>();

    for (const file of runtimeFiles) {
      const symData = extractGoSymbolsRelationsCallsAndFacts(
        file.tree.rootNode,
        file.path,
        findEnclosingGoSymbolId,
      );
      varTypesByFile.set(file.path, symData.varTypes);
      for (const f of symData.authFacts) {
        authFactsBySymId.set(f.symbol_id, f);
        const leaf = f.symbol_id.split("::").pop()?.split(".").pop() ?? "";
        if (leaf) {
          const list = authFactsByLeaf.get(leaf) ?? [];
          list.push(f);
          authFactsByLeaf.set(leaf, list);
        }
      }
    }

    const isMiddlewareTokenAuth = (tok: string): { isAuth: boolean; isOpaque: boolean } => {
      const clean = tok.trim();
      const leaf = clean.split(".").pop()?.replace(/\(\)$/, "") ?? clean;
      if (!clean || GO_SAFE_FRAMEWORK_MIDDLEWARES.has(leaf)) {
        return { isAuth: false, isOpaque: false };
      }
      if (configGuardNames.has(clean) || configGuardNames.has(leaf)) {
        return { isAuth: true, isOpaque: false };
      }
      const hits = authFactsByLeaf.get(leaf) ?? [];
      if (hits.some((f) => f.has_cred_read && f.has_unauth_outcome)) {
        return { isAuth: true, isOpaque: false };
      }
      // If all parsed definitions with real credential-reading bodies pass through via Next() without 401/403/Abort,
      // do not misclassify optional context loaders (`Auth()`) as enforcing guards via name heuristics.
      if (hits.length > 0 && hits.every((f) => f.has_cred_read && !f.has_unauth_outcome)) {
        return { isAuth: false, isOpaque: false };
      }
      if (isGoBuiltInAuthToken(clean)) {
        return { isAuth: true, isOpaque: false };
      }
      if (symbolIndex) {
        for (const f of hits) {
          const role = symbolIndex.classifyDependencyAuthRole(
            f.symbol_id.split("::")[0] ?? "",
            leaf,
          );
          if (role.role === "auth_guard") return { isAuth: true, isOpaque: false };
        }
      }
      return { isAuth: false, isOpaque: false };
    };

    const evaluateMiddlewareArgNode = (
      node: Node,
    ): { label: string; guardLabel: string; isAuth: boolean; isOpaque: boolean } => {
      if (node.type === "func_literal") {
        const bodyTxt = node.text;
        const hasCred =
          /\b(?:GetHeader\s*\(\s*["']Authorization["']|Header\.Get\s*\(\s*["']Authorization["']|BasicAuth|Bearer|X-API-Key|session|claims|jwt)\b/i.test(
            bodyTxt,
          );
        const hasReject =
          /\b(?:401|403|StatusUnauthorized|StatusForbidden|AbortWithStatus|NewHTTPError|ErrUnauthorized)\b/.test(
            bodyTxt,
          );
        if (hasCred && hasReject) {
          const lbl = `inlineAuth@L${node.startPosition.row + 1}`;
          return {
            label: lbl,
            guardLabel: lbl,
            isAuth: true,
            isOpaque: false,
          };
        }
        const lbl = `<closure@L${node.startPosition.row + 1}>`;
        return {
          label: lbl,
          guardLabel: lbl,
          isAuth: false,
          isOpaque: true,
        };
      }
      // Strip call parens like `AuthMiddleware()` or `authSvc.RequireAuth()`
      let cleanLabel = node.text.trim();
      if (node.type === "call_expression") {
        const fn = node.childForFieldName("function");
        if (fn) cleanLabel = fn.text;
      }
      const ev = isMiddlewareTokenAuth(cleanLabel);
      const leaf = cleanLabel.split(".").pop()?.replace(/\(\)$/, "") ?? cleanLabel;
      const guardLabel = !/^(?:New|WithConfig|Default|Middleware|Handler|Func)$/i.test(leaf)
        ? leaf
        : cleanLabel;
      return { label: cleanLabel, guardLabel, ...ev };
    };

    // Index Go router helper functions across all files (`func RegisterX(r *gin.RouterGroup)`, etc.)
    interface GoRouterHelperSpec {
      filePath: string;
      fnName: string;
      receiverType: string | null;
      routerParamName: string;
      framework: FrameworkKind;
      extraMwParams: string[];
      bodyNode: Node;
      imports: ReadonlyMap<string, string>;
    }

    const helperFnsByName = new Map<string, GoRouterHelperSpec[]>();
    const helperCallsInMain = new Set<string>(); // Track invocations made via caller so helper isn't walked standalone with empty scope if already entered from caller

    for (const file of runtimeFiles) {
      const imports = parseGoImports(file.tree.rootNode);
      for (const fnNode of file.tree.rootNode.descendantsOfType([
        "function_declaration",
        "method_declaration",
      ])) {
        if (!fnNode) continue;
        const fnName = fnNode.childForFieldName("name")?.text;
        const params = fnNode.childForFieldName("parameters");
        const bodyNode = fnNode.childForFieldName("body");
        if (!fnName || !params || !bodyNode) continue;

        let routerParamName: string | null = null;
        let framework: FrameworkKind | null = null;
        const extraMwParams: string[] = [];

        for (const p of params.namedChildren) {
          if (!p || p.type !== "parameter_declaration") continue;
          const pType = p.childForFieldName("type")?.text ?? "";
          const nameNodes = p.childrenForFieldName("name").map((n) => n?.text).filter(Boolean) as string[];
          const pName = nameNodes[0] ?? "";
          const fw = detectGoRouterFrameworkFromType(pType);
          if (fw && !routerParamName && pName) {
            routerParamName = pName;
            framework = fw;
          } else if (
            pName &&
            (pType.includes("HandlerFunc") ||
              pType.includes("Middleware") ||
              pType.includes("func("))
          ) {
            extraMwParams.push(pName);
          }
        }

        if (routerParamName && framework) {
          let receiverType: string | null = null;
          if (fnNode.type === "method_declaration") {
            const recv = fnNode.childForFieldName("receiver");
            receiverType = recv?.descendantsOfType("type_identifier")[0]?.text ?? null;
          }
          const list = helperFnsByName.get(fnName) ?? [];
          list.push({
            filePath: file.path,
            fnName,
            receiverType,
            routerParamName,
            framework,
            extraMwParams,
            bodyNode,
            imports,
          });
          helperFnsByName.set(fnName, list);
        }
      }
    }

    const entryPointMap = new Map<string, RouteEntryPoint>();
    const pushRoute = (ep: RouteEntryPoint): void => {
      if (!entryPointMap.has(ep.route_id)) {
        entryPointMap.set(ep.route_id, ep);
      }
    };

    const unwrapHttpHandlerChain = (
      handlerNode: Node,
      filePath: string,
    ): {
      wrapperMws: string[];
      wrapperGuards: string[];
      hasOpaqueWrapper: boolean;
      leafNode: Node;
    } => {
      const wrapperMws: string[] = [];
      const wrapperGuards: string[] = [];
      let hasOpaqueWrapper = false;
      let cur = handlerNode;
      let depth = 0;

      while (cur.type === "call_expression" && depth < 6) {
        depth++;
        const fn = cur.childForFieldName("function");
        const args = cur.childForFieldName("arguments")?.namedChildren.filter(
          (c): c is Node => c !== null,
        ) ?? [];
        const fnLabel = fn?.text ?? "";
        const leaf = fnLabel.split(".").pop() ?? fnLabel;

        // Adapters like `http.HandlerFunc(h)` or `httphandler.GET(h, ...)` wrap an inner handler
        if (fnLabel === "http.HandlerFunc" || leaf === "HandlerFunc") {
          if (args[0]) {
            cur = args[0];
            continue;
          }
        }
        const innerHandlerArg = args.find(
          (a) =>
            a.type === "identifier" ||
            a.type === "selector_expression" ||
            a.type === "call_expression" ||
            a.type === "func_literal",
        );
        if (!innerHandlerArg || args.length === 0) break;

        wrapperMws.push(fnLabel);
        const ev = isMiddlewareTokenAuth(fnLabel);
        if (ev.isAuth) {
          wrapperGuards.push(leaf);
        } else if (
          !/^(?:GET|POST|PUT|DELETE|PATCH|Func|New|Recover|TimeoutHandler|StripPrefix|CORS)/i.test(leaf)
        ) {
          const hits = authFactsByLeaf.get(leaf) ?? [];
          if (hits.some((f) => f.has_cred_read && f.has_unauth_outcome)) {
            wrapperGuards.push(leaf);
          } else {
            hasOpaqueWrapper = true;
          }
        }
        if (args.length === 1) {
          cur = args[0]!;
        } else if (fnLabel.startsWith("httphandler.")) {
          cur = args[0]!;
        } else {
          break;
        }
        void filePath;
      }

      return {
        wrapperMws,
        wrapperGuards,
        hasOpaqueWrapper,
        leafNode: cur,
      };
    };

    const resolveHandlerSymbolInfo = (
      handlerNode: Node,
      filePath: string,
    ): { handlerId: string; handlerHasAuth: boolean; handlerFactName: string | null } => {
      if (handlerNode.type === "identifier") {
        const hName = handlerNode.text;
        const fact = authFactsBySymId.get(`${filePath}::${hName}`);
        const hasAuth = Boolean(fact?.has_cred_read && fact?.has_unauth_outcome);
        return {
          handlerId: `${filePath}::${hName}`,
          handlerHasAuth: hasAuth,
          handlerFactName: hasAuth ? hName : null,
        };
      }
      if (handlerNode.type === "selector_expression") {
        const text = handlerNode.text;
        const leaf = text.split(".").pop() ?? text;
        const hits = authFactsByLeaf.get(leaf) ?? [];
        const hasAuth = hits.some((f) => f.has_cred_read && f.has_unauth_outcome);
        return {
          handlerId: `${filePath}::${text}`,
          handlerHasAuth: hasAuth,
          handlerFactName: hasAuth ? leaf : null,
        };
      }
      return {
        handlerId: `${filePath}::<anonymous>@L${handlerNode.startPosition.row + 1}`,
        handlerHasAuth: false,
        handlerFactName: null,
      };
    };

    // Walk a block/function body in EXACT sequential statement order!
    const walkBlockSequential = (
      filePath: string,
      blockNode: Node,
      imports: ReadonlyMap<string, string>,
      routerScope: Map<string, GoRouterVar>,
      visitedHelpers: Set<string>,
    ): void => {
      const helperBodyKey = (fp: string, body: Node): string =>
        `${fp}\0${body.startIndex}\0${body.endIndex}`;
      const processCallExpr = (call: Node): void => {
        const fn = call.childForFieldName("function");
        const argsNode = call.childForFieldName("arguments");
        if (!fn || !argsNode) return;
        const argNodes = argsNode.namedChildren.filter((c): c is Node => c !== null);

        // Check cross-file helper router registration (`RegisterAdminRoutes(admin, AuthMw)` or `s.RegisterRoutes(mux)`)
        const calledName =
          fn.type === "identifier"
            ? fn.text
            : fn.type === "selector_expression"
              ? (fn.childForFieldName("field")?.text ?? "")
              : "";
        const callerRecvType =
          fn.type === "selector_expression"
            ? varTypesByFile.get(filePath)?.get(fn.childForFieldName("operand")?.text ?? "")
            : undefined;
        const helperSpecs = calledName ? helperFnsByName.get(calledName) : undefined;
        if (helperSpecs && helperSpecs.length > 0 && argNodes.length >= 1) {
          for (const spec of helperSpecs) {
            if (
              callerRecvType &&
              spec.receiverType &&
              callerRecvType !== spec.receiverType
            ) {
              continue;
            }
            const routerArg = argNodes.find((a) => routerScope.has(a.text));
            if (!routerArg) continue;
            const passedRouter = routerScope.get(routerArg.text)!;
            const callVisitKey = `${spec.filePath}::${spec.fnName}:${passedRouter.prefix}:${passedRouter.guards.join(",")}`;
            if (visitedHelpers.has(callVisitKey)) continue;
            visitedHelpers.add(callVisitKey);
            helperCallsInMain.add(helperBodyKey(spec.filePath, spec.bodyNode));

            const helperScope = new Map<string, GoRouterVar>();
            const inheritedGuards = [...passedRouter.guards];
            const inheritedMws = [...passedRouter.middlewares];
            let helperHasOpaque = passedRouter.hasDynamicMw;

            for (const extraArg of argNodes) {
              if (extraArg.id === routerArg.id) continue;
              const ev = evaluateMiddlewareArgNode(extraArg);
              if (extraArg.type === "identifier" || extraArg.type === "selector_expression") {
                inheritedMws.push(ev.label);
                if (ev.isAuth) inheritedGuards.push(ev.guardLabel);
                else if (ev.isOpaque) helperHasOpaque = true;
              }
            }

            helperScope.set(spec.routerParamName, {
              framework: passedRouter.framework,
              prefix: passedRouter.prefix,
              guards: inheritedGuards,
              middlewares: inheritedMws,
              hasDynamicMw: helperHasOpaque,
            });
            walkBlockSequential(
              spec.filePath,
              spec.bodyNode,
              spec.imports,
              helperScope,
              visitedHelpers,
            );
          }
          return;
        }

        if (fn.type !== "selector_expression") return;
        const operand = fn.childForFieldName("operand");
        const field = fn.childForFieldName("field")?.text ?? "";
        if (!operand) return;

        // Unwrap gorilla/mux `.Methods(...)` / `.Headers(...)` / `.Schemes(...)` / `.Queries(...)` chained onto `.HandleFunc(...)` / `.Handle(...)`
        if (
          (field === "Methods" ||
            field === "Headers" ||
            field === "Schemes" ||
            field === "Queries") &&
          operand.type === "call_expression"
        ) {
          processCallExpr(operand);
          return;
        }

        // Check Chi inline `.With(mw1, mw2).Get("/path", handler)` fluent call
        let activeRouter: GoRouterVar | undefined = routerScope.get(operand.text);
        if (!activeRouter && operand.type === "call_expression") {
          const innerFn = operand.childForFieldName("function");
          const innerArgs = operand.childForFieldName("arguments")?.namedChildren.filter(
            (c): c is Node => c !== null,
          ) ?? [];
          if (
            innerFn?.type === "selector_expression" &&
            innerFn.childForFieldName("field")?.text === "With"
          ) {
            const baseName = innerFn.childForFieldName("operand")?.text ?? "";
            const baseR = routerScope.get(baseName);
            if (baseR) {
              const wGuards = [...baseR.guards];
              const wMws = [...baseR.middlewares];
              let wDyn = baseR.hasDynamicMw;
              for (const ma of innerArgs) {
                const ev = evaluateMiddlewareArgNode(ma);
                wMws.push(ev.label);
                if (ev.isAuth) wGuards.push(ev.guardLabel);
                else if (ev.isOpaque) wDyn = true;
              }
              activeRouter = {
                framework: baseR.framework,
                prefix: baseR.prefix,
                guards: wGuards,
                middlewares: wMws,
                hasDynamicMw: wDyn,
              };
            }
          }
        }

        // 1. Source-ordered `.Use(mw...)` updates router state at THIS point in the function!
        if (activeRouter && field === "Use") {
          for (const a of argNodes) {
            const ev = evaluateMiddlewareArgNode(a);
            activeRouter.middlewares.push(ev.label);
            if (ev.isAuth) {
              activeRouter.guards.push(ev.guardLabel);
            } else if (ev.isOpaque) {
              activeRouter.hasDynamicMw = true;
            }
          }
          return;
        }

        // 2. Chi `r.Route("/prefix", func(sub chi.Router) { ... })`
        if (activeRouter && field === "Route" && argNodes.length >= 2) {
          const prefix = unquoteGoString(argNodes[0]!);
          const cb = argNodes[1]!;
          if (prefix !== null && cb.type === "func_literal") {
            const params = cb.childForFieldName("parameters");
            const paramName = params?.descendantsOfType("identifier")[0]?.text ?? operand.text;
            const childScope = new Map(routerScope);
            childScope.set(paramName, {
              framework: activeRouter.framework,
              prefix: joinRoutePath(activeRouter.prefix, prefix),
              guards: [...activeRouter.guards],
              middlewares: [...activeRouter.middlewares],
              hasDynamicMw: activeRouter.hasDynamicMw,
            });
            const cbBody = cb.childForFieldName("body");
            if (cbBody) walkBlockSequential(filePath, cbBody, imports, childScope, visitedHelpers);
          }
          return;
        }

        // 3. Chi `r.Mount("/prefix", subRouter)`
        if (activeRouter && field === "Mount" && argNodes.length >= 2) {
          const prefix = unquoteGoString(argNodes[0]!);
          const subVar = argNodes[1]?.text;
          if (prefix !== null && subVar && routerScope.has(subVar)) {
            const sub = routerScope.get(subVar)!;
            sub.prefix = joinRoutePath(joinRoutePath(activeRouter.prefix, prefix), sub.prefix);
            sub.guards = [...activeRouter.guards, ...sub.guards];
            sub.middlewares = [...activeRouter.middlewares, ...sub.middlewares];
            sub.hasDynamicMw = activeRouter.hasDynamicMw || sub.hasDynamicMw;
          }
          return;
        }

        // 4. `http.HandleFunc`, `http.Handle`, `mux.HandleFunc`, `r.Handle`
        if (field === "HandleFunc" || field === "Handle") {
          const isStdHttp =
            operand.text === "http" || imports.get(operand.text) === "net/http";
          const targetRouter =
            activeRouter ??
            (isStdHttp
              ? {
                  framework: "go_net_http" as FrameworkKind,
                  prefix: "",
                  guards: [],
                  middlewares: [],
                  hasDynamicMw: false,
                }
              : null);
          if (!targetRouter || argNodes.length < 2) return;

          const rawPattern = unquoteGoString(argNodes[0]!);
          if (rawPattern === null) return;
          const parsedPat = parseNetHttpPattern(rawPattern);
          const wrapRes = unwrapHttpHandlerChain(argNodes[argNodes.length - 1]!, filePath);
          const symInfo = resolveHandlerSymbolInfo(wrapRes.leafNode, filePath);

          let methods = [parsedPat.method];
          if (
            call.parent?.type === "selector_expression" &&
            call.parent.childForFieldName("field")?.text === "Methods" &&
            call.parent.parent?.type === "call_expression"
          ) {
            const mArgs = call.parent.parent.childForFieldName("arguments");
            if (mArgs) {
              const explicit: string[] = [];
              for (const ma of mArgs.namedChildren) {
                const s = ma ? unquoteGoString(ma) : null;
                if (s) explicit.push(s.toUpperCase());
              }
              if (explicit.length > 0) methods = explicit;
            }
          }

          const allGuards = sortUtf8([
            ...new Set([
              ...targetRouter.guards,
              ...wrapRes.wrapperGuards,
              ...(symInfo.handlerFactName ? [symInfo.handlerFactName] : []),
            ]),
          ]);
          const allMws = sortUtf8([
            ...new Set([...targetRouter.middlewares, ...wrapRes.wrapperMws]),
          ]);

          let guardStatus: RouteGuardStatus = "verified_none";
          let guardUnresolvedReason: UnresolvedGuardReason | undefined;
          if (allGuards.length > 0) {
            guardStatus = "resolved";
          } else if (targetRouter.hasDynamicMw || wrapRes.hasOpaqueWrapper) {
            guardStatus = "unresolved_dynamic";
            guardUnresolvedReason = "dynamic_wrapper_or_middleware";
          }

          const fullPath = normalizeNonJsRouteParams(
            joinRoutePath(targetRouter.prefix, parsedPat.path),
          );
          for (const m of methods) {
            pushRoute({
              route_id: `${m} ${fullPath}::${symInfo.handlerId}`,
              framework: targetRouter.framework,
              method: m,
              path: fullPath,
              file_path: filePath,
              handler_symbol_id: symInfo.handlerId,
              start_line: call.startPosition.row + 1,
              middlewares: allMws,
              guards: allGuards,
              guard_status: guardStatus,
              ...(guardUnresolvedReason
                ? { guard_unresolved_reason: guardUnresolvedReason }
                : {}),
              validators: [],
              body_mode: "none",
            });
          }
          return;
        }

        // 5. Gin / Echo / Chi / Fiber HTTP methods (`.GET`, `.Post`, etc.)
        const mappedMethod = GO_ROUTE_METHOD_MAP[field.toLowerCase()];
        if (activeRouter && mappedMethod && argNodes.length >= 2) {
          const rawPath = unquoteGoString(argNodes[0]!);
          if (rawPath === null) return;

          const isEcho = activeRouter.framework === "go_echo";
          const handlerNode = isEcho ? argNodes[1]! : argNodes[argNodes.length - 1]!;
          const routeMwNodes = isEcho ? argNodes.slice(2) : argNodes.slice(1, -1);

          const routeMws: string[] = [];
          const routeGuards: string[] = [];
          let hasOpaqueRouteMw = false;
          for (const n of routeMwNodes) {
            const ev = evaluateMiddlewareArgNode(n);
            routeMws.push(ev.label);
            if (ev.isAuth) routeGuards.push(ev.guardLabel);
            else if (ev.isOpaque) hasOpaqueRouteMw = true;
          }

          const symInfo = resolveHandlerSymbolInfo(handlerNode, filePath);
          const allGuards = sortUtf8([
            ...new Set([
              ...activeRouter.guards,
              ...routeGuards,
              ...(symInfo.handlerFactName ? [symInfo.handlerFactName] : []),
            ]),
          ]);
          const allMws = sortUtf8([
            ...new Set([...activeRouter.middlewares, ...routeMws]),
          ]);

          let guardStatus: RouteGuardStatus = "verified_none";
          let guardUnresolvedReason: UnresolvedGuardReason | undefined;
          if (allGuards.length > 0) {
            guardStatus = "resolved";
          } else if (activeRouter.hasDynamicMw || hasOpaqueRouteMw) {
            guardStatus = "unresolved_dynamic";
            guardUnresolvedReason = "dynamic_wrapper_or_middleware";
          }

          const fullPath = normalizeNonJsRouteParams(
            joinRoutePath(activeRouter.prefix, rawPath),
          );
          pushRoute({
            route_id: `${mappedMethod} ${fullPath}::${symInfo.handlerId}`,
            framework: activeRouter.framework,
            method: mappedMethod,
            path: fullPath,
            file_path: filePath,
            handler_symbol_id: symInfo.handlerId,
            start_line: call.startPosition.row + 1,
            middlewares: allMws,
            guards: allGuards,
            guard_status: guardStatus,
            ...(guardUnresolvedReason
              ? { guard_unresolved_reason: guardUnresolvedReason }
              : {}),
            validators: [],
            body_mode: "none",
          });
        }
      };

      const walkStmtNode = (node: Node): void => {
        if (
          node.type === "short_var_declaration" ||
          node.type === "var_spec" ||
          node.type === "assignment_statement"
        ) {
          const leftNode = node.childForFieldName("left") ?? node.childForFieldName("name");
          const rightNode = node.childForFieldName("right") ?? node.childForFieldName("value");
          if (leftNode && rightNode) {
            const varName =
              leftNode.type === "identifier"
                ? leftNode.text
                : leftNode.namedChildren[0]?.text;
            const rhsExpr =
              rightNode.type === "expression_list"
                ? rightNode.namedChildren[0]
                : rightNode;
            if (varName && rhsExpr) {
              const initFw = detectGoRouterFrameworkFromInit(rhsExpr, imports);
              if (initFw) {
                routerScope.set(varName, {
                  framework: initFw,
                  prefix: "",
                  guards: [],
                  middlewares: [],
                  hasDynamicMw: false,
                });
                return;
              }
              if (rhsExpr.type === "call_expression") {
                const fn = rhsExpr.childForFieldName("function");
                const args = rhsExpr.childForFieldName("arguments")?.namedChildren.filter(
                  (c): c is Node => c !== null,
                ) ?? [];
                if (fn?.type === "selector_expression") {
                  const parentObj = fn.childForFieldName("operand");
                  const method = fn.childForFieldName("field")?.text ?? "";
                  if (method === "Group" && parentObj && args.length >= 1) {
                    const parentRouter = routerScope.get(parentObj.text);
                    const prefix = args[0] ? extractGoRoutePrefix(args[0]) : "";
                    if (parentRouter) {
                      const extraMws: string[] = [];
                      const extraGuards: string[] = [];
                      let extraDyn = parentRouter.hasDynamicMw;
                      for (const a of args.slice(1)) {
                        const ev = evaluateMiddlewareArgNode(a);
                        extraMws.push(ev.label);
                        if (ev.isAuth) extraGuards.push(ev.guardLabel);
                        else if (ev.isOpaque) extraDyn = true;
                      }
                      routerScope.set(varName, {
                        framework: parentRouter.framework,
                        prefix: joinRoutePath(parentRouter.prefix, prefix),
                        guards: [...parentRouter.guards, ...extraGuards],
                        middlewares: [...parentRouter.middlewares, ...extraMws],
                        hasDynamicMw: extraDyn,
                      });
                      return;
                    }
                  } else if (method === "Subrouter" && parentObj?.type === "call_expression") {
                    const innerFn = parentObj.childForFieldName("function");
                    const innerArgs = parentObj.childForFieldName("arguments")?.namedChildren.filter(
                      (c): c is Node => c !== null,
                    ) ?? [];
                    if (
                      innerFn?.type === "selector_expression" &&
                      innerFn.childForFieldName("field")?.text === "PathPrefix"
                    ) {
                      const rootVar = innerFn.childForFieldName("operand")?.text ?? "";
                      const parentRouter = routerScope.get(rootVar);
                      const prefix = innerArgs[0] ? extractGoRoutePrefix(innerArgs[0]) : null;
                      if (parentRouter && prefix !== null) {
                        routerScope.set(varName, {
                          framework: "go_net_http",
                          prefix: joinRoutePath(parentRouter.prefix, prefix),
                          guards: [...parentRouter.guards],
                          middlewares: [...parentRouter.middlewares],
                          hasDynamicMw: parentRouter.hasDynamicMw,
                        });
                        return;
                      }
                    }
                  }
                }
              }
            }
          }
        }

        if (node.type === "expression_statement") {
          const innerCall = node.namedChildren.find((c) => c?.type === "call_expression");
          if (innerCall) {
            processCallExpr(innerCall);
            return;
          }
        }

        if (node.type === "call_expression") {
          processCallExpr(node);
          return;
        }

        for (const ch of node.namedChildren) {
          if (ch) walkStmtNode(ch);
        }
      };

      for (const ch of blockNode.namedChildren) {
        if (ch) walkStmtNode(ch);
      }
    };

    const visitedHelpers = new Set<string>();
    // First walk non-helper functions (like `main`, `NewServer`, `setupRouter`, `mountAll`)
    // so cross-file helper router registrations receive caller prefix/middleware state!
    const allFnEntries: Array<{
      filePath: string;
      fnNode: Node;
      bodyNode: Node;
      imports: ReadonlyMap<string, string>;
      isHelper: boolean;
    }> = [];

    for (const file of runtimeFiles) {
      const imports = parseGoImports(file.tree.rootNode);
      for (const fnNode of file.tree.rootNode.descendantsOfType([
        "function_declaration",
        "method_declaration",
      ])) {
        if (!fnNode) continue;
        const fnName = fnNode.childForFieldName("name")?.text ?? "";
        const bodyNode = fnNode.childForFieldName("body");
        if (!bodyNode) continue;
        const isHelper = (helperFnsByName.get(fnName) ?? []).some(
          (h) => h.bodyNode.id === bodyNode.id,
        );
        allFnEntries.push({
          filePath: file.path,
          fnNode,
          bodyNode,
          imports,
          isHelper,
        });
      }
    }

    // Pass 1: Walk root/entry functions (`!isHelper`) sequentially
    for (const entry of allFnEntries) {
      if (entry.isHelper) continue;
      walkBlockSequential(
        entry.filePath,
        entry.bodyNode,
        entry.imports,
        new Map<string, GoRouterVar>(),
        visitedHelpers,
      );
    }

    // Pass 2: Walk any standalone router-parameter functions that were never entered from a caller in Pass 1
    for (const entry of allFnEntries) {
      if (
        !entry.isHelper ||
        helperCallsInMain.has(
          `${entry.filePath}\0${entry.bodyNode.startIndex}\0${entry.bodyNode.endIndex}`,
        )
      ) {
        continue;
      }
      const fnName = entry.fnNode.childForFieldName("name")?.text ?? "";
      const spec = (helperFnsByName.get(fnName) ?? []).find(
        (h) => h.bodyNode.id === entry.bodyNode.id,
      );
      if (!spec) continue;
      const fallbackScope = new Map<string, GoRouterVar>([
        [
          spec.routerParamName,
          {
            framework: spec.framework,
            prefix: "",
            guards: [],
            middlewares: [],
            hasDynamicMw: false,
          },
        ],
      ]);
      walkBlockSequential(
        entry.filePath,
        entry.bodyNode,
        entry.imports,
        fallbackScope,
        visitedHelpers,
      );
    }

    return [...entryPointMap.values()].sort((a, b) =>
      utf8Compare(a.route_id, b.route_id),
    );
  }

  public parseManifests(repoFiles: readonly RepoFileInput[]): AdapterManifestResult {
    const packages: PackageRecord[] = [];
    const directModMap = new Map<string, boolean>();
    const depMap = new Map<string, Engine2DependencyRecord>();

    for (const file of repoFiles) {
      const base = path.posix.basename(file.path);
      if (base !== "go.mod") continue;
      const dir = path.posix.dirname(file.path);
      const rootDir = dir === "." ? "." : dir;
      const parsed = parseGoModRequires(file.readContent());

      let isApi = false;
      for (const req of parsed.requires) {
        if (req.isDirect) {
          directModMap.set(req.name, true);
        } else if (!directModMap.has(req.name)) {
          directModMap.set(req.name, false);
        }
        if (
          req.name.includes("gin-gonic/gin") ||
          req.name.includes("labstack/echo") ||
          req.name.includes("go-chi/chi") ||
          req.name.includes("gofiber/fiber") ||
          req.name.includes("gorilla/mux")
        ) {
          isApi = true;
        }
        const key = `${req.name}\0${req.version}`;
        const existing = depMap.get(key);
        if (existing) {
          if (req.isDirect) existing.is_direct = true;
        } else {
          depMap.set(key, {
            name: req.name,
            version: req.version,
            ecosystem: "go",
            is_direct: req.isDirect,
          });
        }
      }

      if (!isApi) {
        for (const f of repoFiles) {
          if (!f.path.endsWith(".go")) continue;
          if (rootDir === "." || f.path.startsWith(`${rootDir}/`)) {
            if (f.readContent().includes('"net/http"')) {
              isApi = true;
              break;
            }
          }
        }
      }

      packages.push({
        root_dir: rootDir,
        ecosystem: "go",
        framework: isApi ? "go_api" : "unknown",
      });
    }

    for (const file of repoFiles) {
      const base = path.posix.basename(file.path);
      if (base !== "go.sum") continue;
      const sumDeps = parseGoSum(file.path, file.readContent());
      for (const d of sumDeps) {
        const isDirect = directModMap.get(d.name) === true;
        const key = `${d.name}\0${d.version}`;
        const existing = depMap.get(key);
        if (existing) {
          if (isDirect) existing.is_direct = true;
        } else {
          depMap.set(key, {
            name: d.name,
            version: d.version,
            ecosystem: "go",
            is_direct: isDirect,
          });
        }
      }
    }

    packages.sort((a, b) => utf8Compare(a.root_dir, b.root_dir));
    const dependencies = [...depMap.values()].sort(
      (a, b) =>
        utf8Compare(a.name, b.name) || utf8Compare(a.version, b.version),
    );

    return { packages, dependencies };
  }
}

export const goAdapter = new GoLanguageAdapter();
