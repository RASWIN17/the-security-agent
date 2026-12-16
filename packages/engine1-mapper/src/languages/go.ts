import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type {
  ExternalSdkCall,
  SqlColumn,
  SqlTable,
} from "../extractors/data.js";
import { parseGoSum } from "../extractors/env-and-configs.js";
import type {
  FrameworkKind,
  HttpBodyMode,
  RouteEntryPoint,
} from "../extractors/routes.js";
import { buildAstSkeleton } from "../extractors/symbols.js";
import { normalizeLF, sortUtf8, utf8Compare } from "../utils/determinism.js";
import {
  emptyAdapterFileResult,
  joinRoutePath,
  normalizeNonJsRouteParams,
  type AdapterFileResult,
  type AdapterManifestResult,
  type AdapterWorkspaceFile,
  type Engine2DependencyRecord,
  type LanguageAdapter,
  type PackageRecord,
  type RepoFileInput,
} from "./adapter.js";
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

function toSnakeCase(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

function findEnclosingGoSymbolId(node: Node, filePath: string): string {
  let cur: Node | null = node.parent;
  while (cur) {
    if (cur.type === "function_declaration") {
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
  // localAlias -> importPath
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
}

function isGoGuardName(name: string): boolean {
  const leaf = name.split(".").pop() ?? name;
  const lower = leaf.toLowerCase();
  return (
    lower.includes("auth") ||
    lower.includes("guard") ||
    lower.includes("rbac") ||
    lower.includes("jwt") ||
    lower.includes("session") ||
    lower.includes("admin") ||
    lower.includes("role") ||
    lower.includes("perm")
  );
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
 * Go LanguageAdapter covering net/http, gorilla/mux, Gin, Echo, Chi, Fiber,
 * GORM, pgx, database/sql, os.Getenv/LookupEnv, outbound net/http & net/smtp,
 * multipart uploads, and SSE / gorilla/websocket realtime signals.
 */
export class GoLanguageAdapter implements LanguageAdapter {
  public readonly id = "go";
  public readonly languages = ["go"] as const;
  public readonly extensions = [".go"] as const;
  public readonly authoritativeExtractor = true;

  public parseFile(
    ast: Tree | null,
    source: string,
    filePath: string,
  ): AdapterFileResult {
    const res = emptyAdapterFileResult();
    if (!ast) return res;

    const root = ast.rootNode;
    const imports = parseGoImports(root);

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

    // Track `client := &http.Client{}` / `client := http.DefaultClient`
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

    // 2. Inspect calls: os.Getenv / os.LookupEnv, outbound net/http & net/smtp, pgx / database/sql / GORM, multipart, realtime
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

      // Env vars: os.Getenv / os.LookupEnv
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

      // Multipart signals
      if (
        field === "ParseMultipartForm" ||
        field === "FormFile" ||
        field === "MultipartForm" ||
        field === "MultipartReader"
      ) {
        res.hasMultipart = true;
      }

      // Realtime signals
      if (field === "SSEvent" || field === "Upgrade") {
        res.hasRealtime = true;
      }

      // Outbound HTTP (`net/http`)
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

      // Outbound SMTP (`net/smtp`)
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

      // database/sql & pgx raw SQL calls
      if (GO_SQL_QUERY_METHODS.has(field)) {
        // First string literal arg (QueryContext/ExecContext have ctx first, query second)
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

      // GORM reads/writes: `db.Find(&users)`, `db.Create(&user)`, `db.Table("orders").Update(...)`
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

    // 3. String literals for SSE `text/event-stream` & `multipart/form-data`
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
  ): RouteEntryPoint[] {
    const entryPoints: RouteEntryPoint[] = [];

    for (const file of files) {
      // Go unit/integration test files (`*_test.go`) are non-runtime test harnesses, not live HTTP endpoints
      if (file.path.endsWith("_test.go")) continue;
      const root = file.tree.rootNode;
      const imports = parseGoImports(root);

      const routers = new Map<string, GoRouterVar>();

      // Discover router parameters (e.g. `func setup(r *gin.Engine)`, `func mount(r chi.Router)`)
      for (const param of root.descendantsOfType("parameter_declaration")) {
        if (!param) continue;
        const typeText = param.childForFieldName("type")?.text ?? "";
        let paramFw: FrameworkKind | null = null;
        if (typeText.includes("gin.Engine") || typeText.includes("gin.RouterGroup")) {
          paramFw = "go_gin";
        } else if (typeText.includes("echo.Echo") || typeText.includes("echo.Group")) {
          paramFw = "go_echo";
        } else if (typeText.includes("chi.Router") || typeText.includes("chi.Mux")) {
          paramFw = "go_chi";
        } else if (typeText.includes("fiber.App") || typeText.includes("fiber.Router")) {
          paramFw = "go_fiber";
        } else if (typeText.includes("mux.Router") || typeText.includes("http.ServeMux")) {
          paramFw = "go_net_http";
        }
        if (paramFw) {
          const nameNode = param.childForFieldName("name");
          if (nameNode) {
            routers.set(nameNode.text, {
              framework: paramFw,
              prefix: "",
              guards: [],
              middlewares: [],
            });
          }
        }
      }

      // Discover router variables and nested groups in source order
      const statements = root.descendantsOfType([
        "short_var_declaration",
        "var_spec",
        "assignment_statement",
      ]);

      for (const stmt of statements) {
        if (!stmt) continue;
        const leftNode = stmt.childForFieldName("left") ?? stmt.childForFieldName("name");
        const rightNode = stmt.childForFieldName("right") ?? stmt.childForFieldName("value");
        if (!leftNode || !rightNode) continue;

        const varName =
          leftNode.type === "identifier"
            ? leftNode.text
            : leftNode.namedChildren[0]?.text;
        const rhsExpr =
          rightNode.type === "expression_list"
            ? rightNode.namedChildren[0]
            : rightNode;
        if (!varName || !rhsExpr) continue;

        // Direct framework init: gin.Default(), echo.New(), chi.NewRouter(), fiber.New(), mux.NewRouter(), http.NewServeMux()
        const initFw = detectGoRouterFrameworkFromInit(rhsExpr, imports);
        if (initFw) {
          routers.set(varName, {
            framework: initFw,
            prefix: "",
            guards: [],
            middlewares: [],
          });
          continue;
        }

        // Group creation: `admin := r.Group("/admin", AuthMiddleware)`
        if (rhsExpr.type === "call_expression") {
          const fn = rhsExpr.childForFieldName("function");
          const args = rhsExpr.childForFieldName("arguments");
          if (fn?.type === "selector_expression" && args) {
            const parentObj = fn.childForFieldName("operand");
            const method = fn.childForFieldName("field")?.text ?? "";
            const argNodes = args.namedChildren.filter((c): c is Node => c !== null);

            if (method === "Group" && parentObj) {
              const parentRouter = routers.get(parentObj.text);
              const prefix = argNodes[0] ? unquoteGoString(argNodes[0]) : null;
              if (parentRouter && prefix !== null) {
                const extraMws = argNodes.slice(1).map((a) => a.text.replace(/\(\)$/, ""));
                const extraGuards = extraMws.filter(isGoGuardName);
                routers.set(varName, {
                  framework: parentRouter.framework,
                  prefix: joinRoutePath(parentRouter.prefix, prefix),
                  guards: [...parentRouter.guards, ...extraGuards],
                  middlewares: [...parentRouter.middlewares, ...extraMws],
                });
                continue;
              }
            }

            // gorilla/mux: `sub := r.PathPrefix("/admin").Subrouter()`
            if (method === "Subrouter" && parentObj?.type === "call_expression") {
              const innerFn = parentObj.childForFieldName("function");
              const innerArgs = parentObj.childForFieldName("arguments");
              if (
                innerFn?.type === "selector_expression" &&
                innerFn.childForFieldName("field")?.text === "PathPrefix" &&
                innerArgs
              ) {
                const rootVar = innerFn.childForFieldName("operand")?.text ?? "";
                const parentRouter = routers.get(rootVar);
                const firstArg = innerArgs.namedChildren.find((c): c is Node => c !== null);
                const prefix = firstArg ? unquoteGoString(firstArg) : null;
                if (parentRouter && prefix !== null) {
                  routers.set(varName, {
                    framework: "go_net_http",
                    prefix: joinRoutePath(parentRouter.prefix, prefix),
                    guards: [...parentRouter.guards],
                    middlewares: [...parentRouter.middlewares],
                  });
                }
              }
            }
          }
        }
      }

      // Helper to extract routes within a subtree (supports Chi `r.Route("/prefix", func(r chi.Router) { ... })`)
      const walkRouterCalls = (
        container: Node,
        routerScope: Map<string, GoRouterVar>,
      ): void => {
        for (const call of container.descendantsOfType("call_expression")) {
          if (!call) continue;
          // Avoid double-visiting calls already handled inside a nested Chi `r.Route` callback
          const fn = call.childForFieldName("function");
          const args = call.childForFieldName("arguments");
          if (!fn || fn.type !== "selector_expression" || !args) continue;

          const operand = fn.childForFieldName("operand");
          const field = fn.childForFieldName("field")?.text ?? "";
          if (!operand) continue;

          const argNodes = args.namedChildren.filter((c): c is Node => c !== null);

          // Check if this call is nested inside a `r.Route(...)` func_literal that we'll handle with its own scope
          let insideNestedChiRoute = false;
          let anc: Node | null = call.parent;
          while (anc && anc.id !== container.id) {
            if (
              anc.type === "func_literal" &&
              anc.parent?.type === "argument_list" &&
              anc.parent.parent?.type === "call_expression"
            ) {
              const outerFn = anc.parent.parent.childForFieldName("function");
              if (
                outerFn?.type === "selector_expression" &&
                outerFn.childForFieldName("field")?.text === "Route"
              ) {
                insideNestedChiRoute = true;
                break;
              }
            }
            anc = anc.parent;
          }
          if (insideNestedChiRoute) continue;

          // 1. Router `.Use(...)` middlewares/guards
          const rInfo = routerScope.get(operand.text);
          if (rInfo && field === "Use") {
            for (const a of argNodes) {
              const label = a.text.replace(/\(\)$/, "");
              rInfo.middlewares.push(label);
              if (isGoGuardName(label)) rInfo.guards.push(label);
            }
            continue;
          }

          // 2. Chi `r.Route("/admin", func(r chi.Router) { ... })`
          if (rInfo && field === "Route" && argNodes.length >= 2) {
            const prefix = unquoteGoString(argNodes[0]!);
            const cb = argNodes[1]!;
            if (prefix !== null && cb.type === "func_literal") {
              const params = cb.childForFieldName("parameters");
              const paramName =
                params?.descendantsOfType("identifier")[0]?.text ?? operand.text;
              const childScope = new Map(routerScope);
              childScope.set(paramName, {
                framework: rInfo.framework,
                prefix: joinRoutePath(rInfo.prefix, prefix),
                guards: [...rInfo.guards],
                middlewares: [...rInfo.middlewares],
              });
              const cbBody = cb.childForFieldName("body");
              if (cbBody) walkRouterCalls(cbBody, childScope);
            }
            continue;
          }

          // 3. Chi `r.Mount("/admin", subRouter)`
          if (rInfo && field === "Mount" && argNodes.length >= 2) {
            const prefix = unquoteGoString(argNodes[0]!);
            const subVar = argNodes[1]?.text;
            if (prefix !== null && subVar && routerScope.has(subVar)) {
              const sub = routerScope.get(subVar)!;
              sub.prefix = joinRoutePath(joinRoutePath(rInfo.prefix, prefix), sub.prefix);
              sub.guards = [...rInfo.guards, ...sub.guards];
              sub.middlewares = [...rInfo.middlewares, ...sub.middlewares];
            }
            continue;
          }

          // 4. `http.HandleFunc` / `http.Handle` / `mux.HandleFunc` / `r.HandleFunc`
          if (field === "HandleFunc" || field === "Handle") {
            const isStdHttp =
              operand.text === "http" ||
              imports.get(operand.text) === "net/http";
            const targetRouter = rInfo ?? (isStdHttp ? {
              framework: "go_net_http" as FrameworkKind,
              prefix: "",
              guards: [],
              middlewares: [],
            } : null);
            if (!targetRouter || argNodes.length < 2) continue;

            const rawPattern = unquoteGoString(argNodes[0]!);
            if (rawPattern === null) continue;
            const parsedPat = parseNetHttpPattern(rawPattern);
            const handlerNode = argNodes[argNodes.length - 1]!;
            const handlerId =
              handlerNode.type === "identifier" || handlerNode.type === "selector_expression"
                ? `${file.path}::${handlerNode.text}`
                : `${file.path}::<anonymous>@L${handlerNode.startPosition.row + 1}`;

            // Check chained gorilla/mux `.Methods("POST", "GET")`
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

            const fullPath = normalizeNonJsRouteParams(
              joinRoutePath(targetRouter.prefix, parsedPat.path),
            );
            for (const m of methods) {
              entryPoints.push({
                route_id: `${m} ${fullPath}::${handlerId}`,
                framework: targetRouter.framework,
                method: m,
                path: fullPath,
                file_path: file.path,
                handler_symbol_id: handlerId,
                start_line: call.startPosition.row + 1,
                middlewares: sortUtf8([...new Set(targetRouter.middlewares)]),
                guards: sortUtf8([...new Set(targetRouter.guards)]),
                validators: [],
                body_mode: "none",
              });
            }
            continue;
          }

          // 5. Gin / Echo / Chi / Fiber HTTP method routes (`.GET`, `.Get`, `.POST`, `.Post`, etc.)
          const mappedMethod = GO_ROUTE_METHOD_MAP[field.toLowerCase()];
          if (rInfo && mappedMethod && argNodes.length >= 2) {
            const rawPath = unquoteGoString(argNodes[0]!);
            if (rawPath === null) continue;

            // Echo takes `(path, handler, middleware...)`; Gin/Fiber take `(path, middleware..., handler)`
            const isEcho = rInfo.framework === "go_echo";
            const handlerNode = isEcho
              ? argNodes[1]!
              : argNodes[argNodes.length - 1]!;
            const routeMwNodes = isEcho
              ? argNodes.slice(2)
              : argNodes.slice(1, -1);

            const routeMws = routeMwNodes.map((n) => n.text.replace(/\(\)$/, ""));
            const routeGuards = routeMws.filter(isGoGuardName);

            const handlerId =
              handlerNode.type === "identifier" || handlerNode.type === "selector_expression"
                ? `${file.path}::${handlerNode.text}`
                : `${file.path}::<anonymous>@L${handlerNode.startPosition.row + 1}`;

            const fullPath = normalizeNonJsRouteParams(
              joinRoutePath(rInfo.prefix, rawPath),
            );
            entryPoints.push({
              route_id: `${mappedMethod} ${fullPath}::${handlerId}`,
              framework: rInfo.framework,
              method: mappedMethod,
              path: fullPath,
              file_path: file.path,
              handler_symbol_id: handlerId,
              start_line: call.startPosition.row + 1,
              middlewares: sortUtf8([...new Set([...rInfo.middlewares, ...routeMws])]),
              guards: sortUtf8([...new Set([...rInfo.guards, ...routeGuards])]),
              validators: [],
              body_mode: "none",
            });
          }
        }
      };

      walkRouterCalls(root, routers);
    }

    entryPoints.sort((a, b) => utf8Compare(a.route_id, b.route_id));
    return entryPoints;
  }

  public parseManifests(repoFiles: readonly RepoFileInput[]): AdapterManifestResult {
    const packages: PackageRecord[] = [];
    const directModMap = new Map<string, boolean>(); // modulePath -> isDirect
    const depMap = new Map<string, Engine2DependencyRecord>();

    // Pass 1: go.mod (authoritative for direct vs `// indirect` and full module paths)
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

      // Also check if any .go file in this module uses net/http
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

    // Pass 2: go.sum (cross-reference with go.mod `is_direct`; entries not direct in go.mod are indirect)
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
