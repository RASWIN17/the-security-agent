import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type { SqlColumn, SqlTable } from "../extractors/data.js";
import type { HttpBodyMode, RouteEntryPoint } from "../extractors/routes.js";
import {
  buildAstSkeleton,
  type ExtractedDecorator,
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
  type AdapterWorkspaceFile,
  type Engine2DependencyRecord,
  type LanguageAdapter,
  type PackageFramework,
  type PackageRecord,
  type RepoFileInput,
} from "./adapter.js";
import { extractRawSqlTargets } from "./sql-helpers.js";

const RUST_HTTP_METHODS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "head",
  "options",
  "any",
]);

function unquoteRustString(node: Node): string | null {
  if (node.type === "string_literal") {
    const content = node.namedChildren
      .filter((c): c is Node => c !== null && c.type === "string_content")
      .map((c) => c.text)
      .join("");
    if (content.length > 0 || node.text === '""') return content;
    const t = node.text;
    if (t.length >= 2 && t.startsWith('"') && t.endsWith('"')) {
      return t.slice(1, -1);
    }
  } else if (node.type === "raw_string_literal") {
    const m = /^r#*"([\s\S]*?)"#*$/.exec(node.text);
    if (m && m[1] !== undefined) return m[1];
  }
  return null;
}

function findEnclosingRustSymbolId(node: Node, filePath: string): string {
  const parts: string[] = [];
  let cur: Node | null = node.parent;
  while (cur) {
    if (cur.type === "function_item") {
      const n = cur.childForFieldName("name")?.text;
      if (n) parts.unshift(n);
    } else if (cur.type === "impl_item") {
      const t = cur.childForFieldName("type")?.text;
      if (t) parts.unshift(t.split("<")[0] ?? t);
    }
    cur = cur.parent;
  }
  return parts.length > 0 ? `${filePath}::${parts.join(".")}` : `${filePath}::<module>`;
}

interface AxumRouteItem {
  method: string;
  path: string;
  handlerName: string;
  filePath: string;
  startLine: number;
  middlewares: string[];
  guards: string[];
}

interface AxumRouterExprInfo {
  routes: AxumRouteItem[];
  nests: Array<{ prefix: string; targetExpr: string }>;
  middlewares: string[];
}

function extractAxumMethodHandlers(
  handlerExpr: Node,
): Array<{ method: string; handlerName: string }> {
  const results: Array<{ method: string; handlerName: string }> = [];

  const visit = (node: Node): void => {
    if (node.type !== "call_expression") return;
    const fn = node.childForFieldName("function");
    const args = node.childForFieldName("arguments");
    if (!fn || !args) return;
    const firstArg = args.namedChildren.find((c): c is Node => c !== null);

    if (fn.type === "field_expression") {
      // Chained: `post(create_user).get(list_users)`
      const receiver = fn.childForFieldName("value");
      const field = fn.childForFieldName("field")?.text ?? "";
      if (receiver) visit(receiver);
      if (RUST_HTTP_METHODS.has(field.toLowerCase()) && firstArg) {
        results.push({
          method: field.toUpperCase(),
          handlerName: firstArg.text,
        });
      }
      return;
    }

    const fnLeaf = fn.text.split("::").pop() ?? fn.text;
    if (RUST_HTTP_METHODS.has(fnLeaf.toLowerCase()) && firstArg) {
      results.push({
        method: fnLeaf.toUpperCase(),
        handlerName: firstArg.text,
      });
    }
  };

  visit(handlerExpr);
  return results;
}

function collectAxumChainInfo(
  expr: Node,
  filePath: string,
  localRouters: ReadonlyMap<string, AxumRouterExprInfo>,
): AxumRouterExprInfo {
  const info: AxumRouterExprInfo = { routes: [], nests: [], middlewares: [] };

  const walk = (node: Node): void => {
    if (node.type === "identifier") {
      const existing = localRouters.get(node.text);
      if (existing) {
        info.routes.push(...existing.routes);
        info.nests.push(...existing.nests);
        info.middlewares.push(...existing.middlewares);
      }
      return;
    }
    if (node.type !== "call_expression") return;
    const fn = node.childForFieldName("function");
    const args = node.childForFieldName("arguments");
    if (!fn || !args) return;

    const argNodes = args.namedChildren.filter((c): c is Node => c !== null);

    if (fn.type === "field_expression") {
      const receiver = fn.childForFieldName("value");
      const method = fn.childForFieldName("field")?.text ?? "";
      if (receiver) walk(receiver);

      if (method === "route" && argNodes.length >= 2) {
        const routePath = unquoteRustString(argNodes[0]!);
        if (routePath !== null) {
          const handlers = extractAxumMethodHandlers(argNodes[1]!);
          if (handlers.length > 0) {
            for (const h of handlers) {
              info.routes.push({
                method: h.method,
                path: routePath,
                handlerName: h.handlerName,
                filePath,
                startLine: node.startPosition.row + 1,
                middlewares: [...info.middlewares],
                guards: [],
              });
            }
          } else {
            info.routes.push({
              method: "ANY",
              path: routePath,
              handlerName: argNodes[1]!.text,
              filePath,
              startLine: node.startPosition.row + 1,
              middlewares: [...info.middlewares],
              guards: [],
            });
          }
        }
      } else if (method === "nest" && argNodes.length >= 2) {
        const prefix = unquoteRustString(argNodes[0]!);
        const childExpr = argNodes[1]!;
        if (prefix !== null) {
          if (childExpr.type === "call_expression" && childExpr.text.includes("Router::new")) {
            // Inline nested router: `.nest("/admin", Router::new().route(...))`
            const nested = collectAxumChainInfo(childExpr, filePath, localRouters);
            for (const r of nested.routes) {
              info.routes.push({
                ...r,
                path: joinRoutePath(prefix, r.path),
              });
            }
            for (const n of nested.nests) {
              info.nests.push({
                prefix: joinRoutePath(prefix, n.prefix),
                targetExpr: n.targetExpr,
              });
            }
          } else {
            info.nests.push({
              prefix,
              targetExpr: childExpr.text.replace(/\(\)$/, ""),
            });
          }
        }
      } else if (method === "merge" && argNodes.length >= 1) {
        const target = argNodes[0]!;
        if (target.type === "call_expression" && target.text.includes("Router::new")) {
          const merged = collectAxumChainInfo(target, filePath, localRouters);
          info.routes.push(...merged.routes);
          info.nests.push(...merged.nests);
        } else {
          info.nests.push({
            prefix: "",
            targetExpr: target.text.replace(/\(\)$/, ""),
          });
        }
      } else if (method === "layer" || method === "route_layer") {
        if (argNodes[0]) {
          info.middlewares.push(argNodes[0].text);
        }
      }
    }
  };

  walk(expr);
  return info;
}

function parseCargoToml(content: string): {
  pkgName: string | null;
  directDeps: Set<string>;
  framework: PackageFramework;
} {
  const lines = normalizeLF(content).split("\n");
  let section = "";
  let pkgName: string | null = null;
  const directDeps = new Set<string>();

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    if (line.startsWith("[") && line.endsWith("]")) {
      section = line.slice(1, -1).trim();
      continue;
    }
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim().replace(/^["']|["']$/g, "");
    const val = line.slice(eqIdx + 1).trim();

    if (section === "package" && key === "name") {
      pkgName = val.replace(/^["']|["']$/g, "");
      continue;
    }

    if (
      section === "dependencies" ||
      section === "dev-dependencies" ||
      section === "build-dependencies" ||
      section === "workspace.dependencies"
    ) {
      // Handle `pkg_alias = { package = "real-crate", version = "1.0" }`
      const pkgOverride = /package\s*=\s*["']([^"']+)["']/.exec(val);
      directDeps.add(pkgOverride?.[1] ?? key);
    } else if (section.startsWith("dependencies.")) {
      directDeps.add(section.slice("dependencies.".length).split(".")[0] ?? "");
    }
  }

  let framework: PackageFramework = "unknown";
  if (directDeps.has("axum")) framework = "axum";
  else if (directDeps.has("actix-web")) framework = "actix_web";
  else if (directDeps.has("rocket")) framework = "rocket";

  return { pkgName, directDeps, framework };
}

function parseCargoLock(
  content: string,
): Array<{ name: string; version: string; hasSource: boolean }> {
  const out: Array<{ name: string; version: string; hasSource: boolean }> = [];
  const lines = normalizeLF(content).split("\n");
  let inPkg = false;
  let name: string | null = null;
  let version: string | null = null;
  let hasSource = false;

  const flush = (): void => {
    if (name && version) {
      out.push({ name, version, hasSource });
    }
    name = null;
    version = null;
    hasSource = false;
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (trimmed === "[[package]]") {
      flush();
      inPkg = true;
      continue;
    }
    if (trimmed.startsWith("[")) {
      flush();
      inPkg = false;
      continue;
    }
    if (!inPkg) continue;
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) continue;
    const k = trimmed.slice(0, eqIdx).trim();
    const v = trimmed.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, "");
    if (k === "name") name = v;
    else if (k === "version") version = v;
    else if (k === "source") hasSource = true;
  }
  flush();
  return out;
}

/**
 * Rust (`Axum`, `Actix-web`) LanguageAdapter:
 * - Manifests: `Cargo.toml` (direct), `Cargo.lock`
 * - Routes: Axum `.nest("/...", ...)` + `.route("/...", get/post/put/delete(...))`;
 *   Actix `web::scope("/...")` + `#[get/post/put/delete]`
 * - SQL/ORM: Diesel `table!`, SQLx `query!`/`query_as!`, SeaORM `table_name`
 * - Env vars: `std::env::var(...)`, `env!(...)`
 * - Outbound HTTP (`reqwest`, `ureq`, `hyper`), `axum::extract::Multipart`, `Sse` / `WebSocketUpgrade`
 */
function isRustTestPath(filePath: string): boolean {
  return /(?:^|\/)tests\/|(?:_test|tests)\.rs$/i.test(filePath);
}

function isInsideRustCfgTest(node: Node): boolean {
  let cur: Node | null = node;
  while (cur) {
    if (cur.type === "mod_item" || cur.type === "function_item") {
      let prev = cur.previousNamedSibling;
      while (prev && prev.type === "attribute_item") {
        const txt = prev.text;
        if (/cfg\s*\(\s*test\s*\)/.test(txt) || /^\s*#\[\s*test\s*\]/.test(txt)) {
          return true;
        }
        prev = prev.previousNamedSibling;
      }
    }
    cur = cur.parent;
  }
  return false;
}

function extractRocketMountPrefix(expr: Node): string | null {
  const direct = unquoteRustString(expr);
  if (direct !== null) return direct;
  // Support `[basepath, "/api"].concat()` / `[basepath, "/"]` static prefix concatenation
  const strs = expr
    .descendantsOfType(["string_literal", "raw_string_literal"])
    .map((n) => (n ? unquoteRustString(n) : null))
    .filter((s): s is string => s !== null && s.length > 0);
  if (strs.length === 0) return null;
  let joined = "";
  for (const s of strs) {
    joined = joinRoutePath(joined, s);
  }
  return joined;
}

export class RustLanguageAdapter implements LanguageAdapter {
  public readonly id = "rust";
  public readonly languages = ["rust"] as const;
  public readonly extensions = [".rs"] as const;
  public readonly authoritativeExtractor = true;

  public parseFile(
    ast: Tree | null,
    source: string,
    filePath: string,
  ): AdapterFileResult {
    const res = emptyAdapterFileResult();
    if (!ast) return res;

    const root = ast.rootNode;
    const httpClientVars = new Set<string>();
    let hasReqwest = false;
    let hasUreq = false;
    let hasHyper = false;

    // 1. Inspect `use` declarations for HTTP, Multipart, SSE, WebSocket signals
    for (const u of root.descendantsOfType("use_declaration")) {
      if (!u) continue;
      const t = u.text;
      if (t.includes("reqwest")) hasReqwest = true;
      if (t.includes("ureq")) hasUreq = true;
      if (t.includes("hyper")) hasHyper = true;
      if (t.includes("Multipart") || t.includes("actix_multipart")) {
        res.hasMultipart = true;
      }
      if (
        t.includes("Sse") ||
        t.includes("WebSocketUpgrade") ||
        t.includes("actix_ws") ||
        t.includes("tungstenite")
      ) {
        res.hasRealtime = true;
      }
    }

    // Track `let client = reqwest::Client::new()`
    for (const ld of root.descendantsOfType("let_declaration")) {
      if (!ld) continue;
      const pat = ld.childForFieldName("pattern")?.text;
      const val = ld.childForFieldName("value")?.text ?? "";
      if (pat && (val.includes("reqwest::Client") || val.includes("Client::new"))) {
        httpClientVars.add(pat);
      }
    }

    // 2. Symbols: structs, enums, traits, functions, impl methods & SeaORM `table_name`
    for (const item of root.descendantsOfType([
      "struct_item",
      "enum_item",
      "trait_item",
      "function_item",
    ])) {
      if (!item) continue;
      const name = item.childForFieldName("name")?.text;
      if (!name) continue;
      const isPub = item.namedChildren.some(
        (c) => c?.type === "visibility_modifier",
      );

      // Collect preceding sibling attribute_items
      const decorators: ExtractedDecorator[] = [];
      let prev = item.previousNamedSibling;
      while (prev && prev.type === "attribute_item") {
        const attrText = prev.text;
        const innerAttr = prev.namedChildren[0];
        const aName = innerAttr?.namedChildren[0]?.text ?? attrText;
        decorators.unshift({
          name: aName,
          raw_text: attrText,
          start_line: prev.startPosition.row + 1,
          end_line: prev.endPosition.row + 1,
        });

        // SeaORM `#[sea_orm(table_name = "orders")]`
        if (attrText.includes("sea_orm") && attrText.includes("table_name")) {
          const tblMatch = /table_name\s*=\s*"([^"]+)"/.exec(attrText);
          if (tblMatch && tblMatch[1]) {
            if (!res.sqlTables.some((t) => t.name === tblMatch[1])) {
              res.sqlTables.push({
                name: tblMatch[1],
                schema: null,
                columns: [],
                rls_enabled: false,
                rls_forced: false,
                file_path: filePath,
              });
            }
          }
        }
        prev = prev.previousNamedSibling;
      }

      // Check function parameters / return type for Multipart / Sse / WebSocketUpgrade
      if (item.type === "function_item") {
        const sigText = item.text.split("{")[0] ?? "";
        if (sigText.includes("Multipart")) res.hasMultipart = true;
        if (sigText.includes("Sse<") || sigText.includes("WebSocketUpgrade")) {
          res.hasRealtime = true;
        }
      }

      const parentImpl =
        item.parent?.type === "declaration_list" &&
        item.parent.parent?.type === "impl_item"
          ? item.parent.parent.childForFieldName("type")?.text.split("<")[0]
          : null;
      const qual = parentImpl ? `${parentImpl}.${name}` : name;
      const skel = buildAstSkeleton(item, source);

      res.symbols.push({
        symbol_id: `${filePath}::${qual}`,
        name,
        qualified_name: qual,
        kind:
          item.type === "struct_item" || item.type === "enum_item"
            ? "struct"
            : item.type === "trait_item"
              ? "interface"
              : parentImpl
                ? "method"
                : "function",
        start_line: item.startPosition.row + 1,
        end_line: item.endPosition.row + 1,
        start_col: item.startPosition.column,
        exported: isPub,
        decorators,
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });
    }

    // 3. Macro invocations: Diesel `table!`, SQLx `query!` / `query_as!`, `env!` / `option_env!`
    for (const mac of root.descendantsOfType("macro_invocation")) {
      if (!mac) continue;
      const macName = mac.childForFieldName("macro")?.text ?? "";
      const macLeaf = macName.split("::").pop() ?? macName;
      const tt = mac.namedChildren.find((c) => c?.type === "token_tree");
      const startLine = mac.startPosition.row + 1;
      const enclosing = findEnclosingRustSymbolId(mac, filePath);

      if (macLeaf === "env" || macLeaf === "option_env") {
        const strNode = tt?.descendantsOfType(["string_literal", "raw_string_literal"])[0];
        const key = strNode ? unquoteRustString(strNode) : null;
        if (key) {
          res.envVars.push({ name: key, start_line: startLine });
        }
      } else if (macLeaf === "table" && tt) {
        // Diesel `diesel::table! { users (id) { id -> Int4, email -> Varchar, } }`
        const innerText = tt.text.slice(1, -1);
        const tblMatch = /(?:#\[[^\]]*\]\s*)*([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]+)\)\s*\{([\s\S]*?)\}/.exec(
          innerText,
        );
        if (tblMatch && tblMatch[1]) {
          const tblName = tblMatch[1];
          const pkCols = new Set(
            (tblMatch[2] ?? "").split(",").map((s) => s.trim()),
          );
          const colBody = tblMatch[3] ?? "";
          const columns: SqlColumn[] = [];
          for (const cm of colBody.matchAll(
            /([A-Za-z_][A-Za-z0-9_]*)\s*->\s*([A-Za-z0-9_<>:]+)/g,
          )) {
            if (cm[1] && cm[2]) {
              columns.push({
                name: cm[1],
                type: cm[2],
                nullable: cm[2].startsWith("Nullable<"),
                primary_key: pkCols.has(cm[1]),
              });
            }
          }
          if (!res.sqlTables.some((t) => t.name === tblName)) {
            res.sqlTables.push({
              name: tblName,
              schema: null,
              columns,
              rls_enabled: false,
              rls_forced: false,
              file_path: filePath,
            });
          }
        }
      } else if (
        (macLeaf === "query" ||
          macLeaf === "query_as" ||
          macLeaf === "query_scalar" ||
          macLeaf === "query_unchecked") &&
        tt
      ) {
        const strNode = tt.descendantsOfType(["string_literal", "raw_string_literal"])[0];
        const rawSql = strNode ? unquoteRustString(strNode) : null;
        if (rawSql) {
          const targets = extractRawSqlTargets(rawSql);
          for (const r of targets.reads) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm: "sqlx",
              operation: "read",
              target: r,
              start_line: startLine,
            });
          }
          for (const w of targets.writes) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm: "sqlx",
              operation: "write",
              target: w,
              start_line: startLine,
            });
          }
        }
      }
    }

    // 4. Call expressions: `std::env::var`, outbound HTTP (`reqwest`, `ureq`, `hyper`), `sqlx::query("...")`
    for (const call of root.descendantsOfType("call_expression")) {
      if (!call) continue;
      const fn = call.childForFieldName("function");
      const args = call.childForFieldName("arguments");
      if (!fn || !args) continue;

      const fnText = fn.text;
      const argNodes = args.namedChildren.filter((c): c is Node => c !== null);
      const startLine = call.startPosition.row + 1;
      const enclosing = findEnclosingRustSymbolId(call, filePath);

      // `std::env::var("KEY")` / `env::var("KEY")` / `std::env::var_os("KEY")`
      if (
        fnText === "std::env::var" ||
        fnText === "env::var" ||
        fnText === "std::env::var_os" ||
        fnText === "env::var_os"
      ) {
        const first = argNodes[0];
        if (first) {
          const key = unquoteRustString(first);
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

      // Outbound HTTP (`reqwest`, `ureq`, `hyper`)
      if (fnText.startsWith("reqwest::") || (hasReqwest && fnText.startsWith("Client::"))) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: "reqwest",
          call_expression: fnText,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      } else if (fnText.startsWith("ureq::")) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: "ureq",
          call_expression: fnText,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      } else if (fnText.startsWith("hyper::") || (hasHyper && fnText.includes("Client::"))) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: "hyper",
          call_expression: fnText,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      } else if (fn.type === "field_expression") {
        const recv = fn.childForFieldName("value")?.text ?? "";
        const field = fn.childForFieldName("field")?.text ?? "";
        const rootRecv = recv.split(".")[0] ?? recv;
        if (
          httpClientVars.has(rootRecv) &&
          (RUST_HTTP_METHODS.has(field) || field === "send" || field === "request")
        ) {
          res.externalSdkCalls.push({
            provider: "http_client",
            sdk_package: hasReqwest ? "reqwest" : hasUreq ? "ureq" : "http",
            call_expression: `${recv}.${field}`,
            file_path: filePath,
            enclosing_symbol_id: enclosing,
            start_line: startLine,
          });
        }
      }

      // `sqlx::query("SELECT ...")` / `sqlx::query_as("...")`
      if (fnText.startsWith("sqlx::query")) {
        const sqlArg = argNodes.find(
          (a) => a.type === "string_literal" || a.type === "raw_string_literal",
        );
        const rawSql = sqlArg ? unquoteRustString(sqlArg) : null;
        if (rawSql) {
          const targets = extractRawSqlTargets(rawSql);
          for (const r of targets.reads) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm: "sqlx",
              operation: "read",
              target: r,
              start_line: startLine,
            });
          }
          for (const w of targets.writes) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm: "sqlx",
              operation: "write",
              target: w,
              start_line: startLine,
            });
          }
        }
      }
    }

    // 5. String literals (`text/event-stream`, `multipart/form-data`)
    for (const s of root.descendantsOfType(["string_literal", "raw_string_literal"])) {
      if (!s) continue;
      const val = unquoteRustString(s);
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

    // 1. Collect all Actix attribute-macro handlers across files
    const actixAttrHandlers = new Map<
      string,
      Array<{
        method: string;
        path: string;
        filePath: string;
        fnName: string;
        startLine: number;
        bodyMode: HttpBodyMode;
        isRocket: boolean;
        guards: string[];
      }>
    >();

    // Collect Axum router-returning functions & local routers across files
    const axumFnRouters = new Map<string, AxumRouterExprInfo>(); // fnName -> info
    const axumLocalRoutersByFile = new Map<string, Map<string, AxumRouterExprInfo>>();
    const allAxumTopLevelRouters: Array<{
      key: string;
      info: AxumRouterExprInfo;
    }> = [];

    // Map handler function names -> filePath & multipart status
    const fnFileByName = new Map<string, { filePath: string; isMultipart: boolean }>();

    // Collect Rocket route collections (`pub fn routes() -> Vec<Route>`) and `.mount(...)` calls
    const rocketFnCollections = new Map<
      string,
      { filePath: string; macroFns: string[]; subCalls: string[] }
    >();
    const rocketAliases = new Map<string, string>(); // aliasName -> canonical module::fn tail
    const rocketMounts: Array<{ prefix: string; expr: Node; filePath: string }> = [];

    for (const file of files) {
      if (isRustTestPath(file.path)) continue;
      const root = file.tree.rootNode;
      const isRocketFile =
        file.source.includes("rocket::") || /\buse\s+rocket\b/.test(file.source);

      for (const useDecl of root.descendantsOfType("use_as_clause")) {
        if (!useDecl) continue;
        const pNode = useDecl.childForFieldName("path");
        const aNode = useDecl.childForFieldName("alias");
        if (pNode && aNode) {
          rocketAliases.set(aNode.text, pNode.text);
        }
      }

      for (const fnItem of root.descendantsOfType("function_item")) {
        if (!fnItem) continue;
        if (isInsideRustCfgTest(fnItem)) continue;
        const fnName = fnItem.childForFieldName("name")?.text;
        if (!fnName) continue;
        const sigText = fnItem.text.split("{")[0] ?? "";
        const isMultipart =
          sigText.includes("Multipart") || sigText.includes("TempFile");
        const bodyMode: HttpBodyMode = isMultipart
          ? "multipart"
          : sigText.includes("Json<")
            ? "json"
            : sigText.includes("Form<")
              ? "form"
              : "none";
        const rocketGuards: string[] = [];
        if (isRocketFile) {
          const paramsNode = fnItem.childForFieldName("parameters");
          if (paramsNode) {
            for (const p of paramsNode.namedChildren) {
              if (!p || p.type !== "parameter") continue;
              const ty = p.childForFieldName("type")?.text ?? "";
              const baseTy = ty.split("<")[0]?.split("::").pop() ?? "";
              if (
                baseTy &&
                /^(?:Headers|AdminHeaders|HostHeaders|Auth|Admin|Claims|UserGuard|ApiKey|Bearer)/i.test(
                  baseTy,
                )
              ) {
                rocketGuards.push(baseTy);
              }
            }
          }
        }
        fnFileByName.set(fnName, { filePath: file.path, isMultipart });

        // Collect `Vec<Route>` builder functions containing `routes![...]` or `.append(&mut sub::routes())`
        const retText = fnItem.childForFieldName("return_type")?.text ?? "";
        if (retText.includes("Vec<Route>")) {
          const fnKey = `${file.path}::${fnName}`;
          const macroFns: string[] = [];
          const subCalls: string[] = [];
          for (const mac of fnItem.descendantsOfType("macro_invocation")) {
            if (!mac) continue;
            const mName = mac.childForFieldName("macro")?.text;
            if (mName !== "routes") continue;
            const tt = mac.namedChildren.find((c) => c?.type === "token_tree");
            if (!tt) continue;
            for (const ident of tt.descendantsOfType("identifier")) {
              if (ident) macroFns.push(ident.text);
            }
          }
          for (const call of fnItem.descendantsOfType("call_expression")) {
            if (!call) continue;
            const cFn = call.childForFieldName("function")?.text ?? "";
            if (cFn.endsWith("routes") || cFn.includes("::routes")) {
              subCalls.push(cFn);
            }
          }
          rocketFnCollections.set(fnKey, {
            filePath: file.path,
            macroFns,
            subCalls,
          });
        }

        // Check Actix/Rocket route attributes (`#[get("/...")]`, `#[post("/...")]`, `#[actix_web::post("/...")]`, `#[route("/...", method = "...")]`)
        let prev = fnItem.previousNamedSibling;
        while (prev && prev.type === "attribute_item") {
          const innerAttr = prev.namedChildren[0];
          if (innerAttr) {
            const attrPath = innerAttr.namedChildren[0]?.text ?? "";
            const attrLeaf = attrPath.split("::").pop()?.toLowerCase() ?? "";
            const tt = innerAttr.namedChildren.find((c) => c?.type === "token_tree");
            const firstStr = tt?.descendantsOfType(["string_literal", "raw_string_literal"])[0];
            const routePath = firstStr ? unquoteRustString(firstStr) : null;

            if (routePath !== null) {
              let methods: string[] = [];
              if (RUST_HTTP_METHODS.has(attrLeaf)) {
                methods = [attrLeaf.toUpperCase()];
              } else if (attrLeaf === "route" && tt) {
                for (const m of tt.text.matchAll(/method\s*=\s*"([A-Za-z]+)"/g)) {
                  if (m[1]) methods.push(m[1].toUpperCase());
                }
                if (methods.length === 0) methods = ["ANY"];
              }
              if (methods.length > 0) {
                let list = actixAttrHandlers.get(fnName);
                if (!list) {
                  list = [];
                  actixAttrHandlers.set(fnName, list);
                }
                const resolvedBodyMode: HttpBodyMode =
                  bodyMode !== "none"
                    ? bodyMode
                    : tt?.text.includes("data =")
                      ? "json"
                      : "none";
                for (const m of methods) {
                  list.push({
                    method: m,
                    path: routePath,
                    filePath: file.path,
                    fnName,
                    startLine: fnItem.startPosition.row + 1,
                    bodyMode: resolvedBodyMode,
                    isRocket: isRocketFile || attrPath.startsWith("rocket::"),
                    guards: sortUtf8([...new Set(rocketGuards)]),
                  });
                }
              }
            }
          }
          prev = prev.previousNamedSibling;
        }
      }

      // Collect Rocket `.mount(prefix, handlerExpr)` calls
      for (const call of root.descendantsOfType("call_expression")) {
        if (!call) continue;
        const cFn = call.childForFieldName("function");
        const cArgs = call.childForFieldName("arguments");
        if (
          cFn?.type === "field_expression" &&
          cFn.childForFieldName("field")?.text === "mount" &&
          cArgs
        ) {
          const argNodes = cArgs.namedChildren.filter((c): c is Node => c !== null);
          if (argNodes.length >= 2) {
            const pfx = extractRocketMountPrefix(argNodes[0]!);
            if (pfx !== null) {
              rocketMounts.push({ prefix: pfx, expr: argNodes[1]!, filePath: file.path });
            }
          }
        }
      }

      // Collect Axum `let r = Router::new()...` and router-returning functions
      const localMap = new Map<string, AxumRouterExprInfo>();
      axumLocalRoutersByFile.set(file.path, localMap);

      for (const ld of root.descendantsOfType("let_declaration")) {
        if (!ld) continue;
        const pat = ld.childForFieldName("pattern")?.text;
        const val = ld.childForFieldName("value");
        if (!pat || !val) continue;
        if (
          val.text.includes("Router::new") ||
          val.text.includes(".route(") ||
          val.text.includes(".nest(")
        ) {
          const info = collectAxumChainInfo(val, file.path, localMap);
          localMap.set(pat, info);
        }
      }

      for (const fnItem of root.descendantsOfType("function_item")) {
        if (!fnItem) continue;
        const fnName = fnItem.childForFieldName("name")?.text;
        const body = fnItem.childForFieldName("body");
        if (!fnName || !body) continue;

        // Check return expression / final expression of function returning Router
        const retType = fnItem.childForFieldName("return_type")?.text ?? "";
        const bodyChildren = body.namedChildren.filter((c): c is Node => c !== null);
        const lastExpr = bodyChildren[bodyChildren.length - 1];
        const retNode =
          lastExpr?.type === "return_expression"
            ? lastExpr.namedChildren[0]
            : lastExpr;

        if (
          retNode &&
          (retType.includes("Router") ||
            retNode.text.includes("Router::new") ||
            retNode.text.includes(".nest(") ||
            retNode.text.includes(".route("))
        ) {
          const info = collectAxumChainInfo(retNode, file.path, localMap);
          if (info.routes.length > 0 || info.nests.length > 0) {
            axumFnRouters.set(fnName, info);
            allAxumTopLevelRouters.push({ key: `${file.path}::${fnName}`, info });
          }
        }
      }

      // Also capture standalone `let app = Router::new()...` inside `main` when `main` doesn't return Router
      for (const [varName, info] of localMap.entries()) {
        if (info.routes.length > 0 || info.nests.length > 0) {
          allAxumTopLevelRouters.push({
            key: `${file.path}::var:${varName}`,
            info,
          });
        }
      }
    }

    // Resolve Axum `.nest()` graphs cleanly (skip routers mounted as children of another router)
    const mountedAxumTargets = new Set<string>();
    const resolveAxumTarget = (
      fromFile: string,
      targetExpr: string,
    ): { key: string; info: AxumRouterExprInfo } | null => {
      const cleanName = targetExpr.split("::").pop() ?? targetExpr;
      const localMap = axumLocalRoutersByFile.get(fromFile);
      const localHit = localMap?.get(cleanName);
      if (localHit) {
        return { key: `${fromFile}::var:${cleanName}`, info: localHit };
      }
      const fnHit = axumFnRouters.get(cleanName);
      if (fnHit) {
        const matchEntry = allAxumTopLevelRouters.find((x) => x.info === fnHit);
        return {
          key: matchEntry?.key ?? `fn:${cleanName}`,
          info: fnHit,
        };
      }
      return null;
    };

    for (const item of allAxumTopLevelRouters) {
      const fromFile = item.key.split("::")[0] ?? "";
      for (const n of item.info.nests) {
        const target = resolveAxumTarget(fromFile, n.targetExpr);
        if (target) mountedAxumTargets.add(target.key);
      }
    }

    const emitAxumTree = (
      key: string,
      info: AxumRouterExprInfo,
      accPrefix: string,
      accMws: readonly string[],
      visited: Set<string>,
    ): void => {
      if (visited.has(key)) return;
      const nextVisited = new Set(visited);
      nextVisited.add(key);

      const fromFile = key.split("::")[0] ?? "";
      const curMws = [...accMws, ...info.middlewares];

      for (const r of info.routes) {
        const fullPath = normalizeNonJsRouteParams(joinRoutePath(accPrefix, r.path));
        const cleanHandler = r.handlerName.split("::").pop() ?? r.handlerName;
        const fnMeta = fnFileByName.get(cleanHandler);
        const handlerFile = fnMeta?.filePath ?? r.filePath;
        const handlerId = `${handlerFile}::${cleanHandler}`;
        const mws = sortUtf8([...new Set([...curMws, ...r.middlewares])]);
        entryPoints.push({
          route_id: `${r.method} ${fullPath}::${handlerId}`,
          framework: "axum",
          method: r.method,
          path: fullPath,
          file_path: handlerFile,
          handler_symbol_id: handlerId,
          start_line: r.startLine,
          middlewares: mws,
          guards: [],
          validators: [],
          body_mode: fnMeta?.isMultipart ? "multipart" : "none",
        });
      }

      for (const n of info.nests) {
        const target = resolveAxumTarget(fromFile, n.targetExpr);
        if (!target) continue;
        emitAxumTree(
          target.key,
          target.info,
          joinRoutePath(accPrefix, n.prefix),
          curMws,
          nextVisited,
        );
      }
    };

    for (const item of allAxumTopLevelRouters) {
      if (mountedAxumTargets.has(item.key)) continue;
      emitAxumTree(item.key, item.info, "", [], new Set());
    }

    // 2. Resolve Actix `web::scope("/...")` chains + attribute-macro handlers
    const scopedActixHandlers = new Set<string>();

    const walkActixScopeExpr = (
      expr: Node,
      accPrefix: string,
      filePath: string,
    ): void => {
      if (expr.type !== "call_expression") return;
      const fn = expr.childForFieldName("function");
      const args = expr.childForFieldName("arguments");
      if (!fn || !args) return;

      const argNodes = args.namedChildren.filter((c): c is Node => c !== null);

      // Extract `web::scope("/prefix")` at root of a chain
      const extractScopeChain = (
        node: Node,
      ): { prefix: string | null; services: Node[]; routes: Array<{ path: string; method: string; handler: string; line: number }> } => {
        const services: Node[] = [];
        const routes: Array<{ path: string; method: string; handler: string; line: number }> = [];
        let prefix: string | null = null;

        const visitChain = (cur: Node): void => {
          if (cur.type !== "call_expression") return;
          const cFn = cur.childForFieldName("function");
          const cArgs = cur.childForFieldName("arguments");
          if (!cFn || !cArgs) return;
          const cArgNodes = cArgs.namedChildren.filter((c): c is Node => c !== null);

          if (cFn.type === "field_expression") {
            const recv = cFn.childForFieldName("value");
            const method = cFn.childForFieldName("field")?.text ?? "";
            if (recv) visitChain(recv);
            if (method === "service" && cArgNodes[0]) {
              services.push(cArgNodes[0]);
            } else if (method === "route" && cArgNodes.length >= 2) {
              const p = unquoteRustString(cArgNodes[0]!);
              if (p !== null) {
                const hText = cArgNodes[1]!.text;
                const mMatch = /\bweb::(get|post|put|patch|delete|head|options)\b/i.exec(hText);
                const toMatch = /\.to\(\s*([A-Za-z0-9_:]+)\s*\)/.exec(hText);
                routes.push({
                  path: p,
                  method: mMatch?.[1]?.toUpperCase() ?? "ANY",
                  handler: toMatch?.[1] ?? "handler",
                  line: cur.startPosition.row + 1,
                });
              }
            }
          } else if (cFn.text.endsWith("scope") && cArgNodes[0]) {
            prefix = unquoteRustString(cArgNodes[0]);
          }
        };

        visitChain(node);
        return { prefix, services, routes };
      };

      const chain = extractScopeChain(expr);
      if (chain.prefix !== null) {
        const nextPrefix = joinRoutePath(accPrefix, chain.prefix);
        for (const r of chain.routes) {
          const fullPath = normalizeNonJsRouteParams(joinRoutePath(nextPrefix, r.path));
          const cleanH = r.handler.split("::").pop() ?? r.handler;
          const meta = fnFileByName.get(cleanH);
          const hFile = meta?.filePath ?? filePath;
          const handlerId = `${hFile}::${cleanH}`;
          entryPoints.push({
            route_id: `${r.method} ${fullPath}::${handlerId}`,
            framework: "actix_web",
            method: r.method,
            path: fullPath,
            file_path: hFile,
            handler_symbol_id: handlerId,
            start_line: r.line,
            middlewares: [],
            guards: [],
            validators: [],
            body_mode: meta?.isMultipart ? "multipart" : "none",
          });
        }
        for (const svc of chain.services) {
          if (svc.type === "call_expression" && svc.text.includes("scope(")) {
            walkActixScopeExpr(svc, nextPrefix, filePath);
          } else {
            const svcLeaf = svc.text.split("::").pop() ?? svc.text;
            const handlers = actixAttrHandlers.get(svcLeaf);
            if (handlers) {
              scopedActixHandlers.add(svcLeaf);
              for (const h of handlers) {
                const fullPath = normalizeNonJsRouteParams(
                  joinRoutePath(nextPrefix, h.path),
                );
                const handlerId = `${h.filePath}::${h.fnName}`;
                entryPoints.push({
                  route_id: `${h.method} ${fullPath}::${handlerId}`,
                  framework: "actix_web",
                  method: h.method,
                  path: fullPath,
                  file_path: h.filePath,
                  handler_symbol_id: handlerId,
                  start_line: h.startLine,
                  middlewares: [],
                  guards: [],
                  validators: [],
                  body_mode: h.bodyMode,
                });
              }
            }
          }
        }
      }
      void argNodes;
    };

    for (const file of files) {
      const root = file.tree.rootNode;
      for (const call of root.descendantsOfType("call_expression")) {
        if (!call) continue;
        // Process outermost `.service(web::scope(...))` arguments
        const fn = call.childForFieldName("function");
        const args = call.childForFieldName("arguments");
        if (
          fn?.type === "field_expression" &&
          fn.childForFieldName("field")?.text === "service" &&
          args
        ) {
          // Only trigger at top-level app/cfg `.service(web::scope(...))` (not inside another scope chain)
          const recvText = fn.childForFieldName("value")?.text ?? "";
          if (recvText.includes("web::scope")) continue;
          const firstArg = args.namedChildren.find((c): c is Node => c !== null);
          if (firstArg && firstArg.text.includes("scope(")) {
            walkActixScopeExpr(firstArg, "", file.path);
          }
        }
      }
    }

    // 3. Resolve Rocket `.mount(...)` + `routes![...]` handlers
    const mountedRocketFnNames = new Set<string>();
    const resolveRocketCollectionKeys = (callPath: string, fromFile: string): string[] => {
      const clean = callPath.replace(/^crate::/, "");
      const expanded = rocketAliases.get(clean.split("::").pop() ?? "") ?? clean;
      const segs = expanded.replace(/^crate::/, "").split("::").filter(Boolean);
      const targetFn = segs[segs.length - 1] ?? clean;
      const modHint = segs.length >= 2 ? segs.slice(0, -1).join("/") : "";

      const candidates: string[] = [];
      for (const [k, info] of rocketFnCollections.entries()) {
        const fnShort = k.split("::").pop() ?? "";
        if (fnShort !== targetFn) continue;
        if (
          !modHint ||
          info.filePath.includes(`/${modHint}.rs`) ||
          info.filePath.includes(`/${modHint}/mod.rs`) ||
          info.filePath.startsWith(`${modHint}/`) ||
          info.filePath === fromFile
        ) {
          candidates.push(k);
        }
      }
      return candidates;
    };

    const walkRocketMount = (
      fnKey: string,
      accPrefix: string,
      visited: Set<string>,
    ): void => {
      if (visited.has(fnKey)) return;
      const col = rocketFnCollections.get(fnKey);
      if (!col) return;
      const nextVisited = new Set(visited);
      nextVisited.add(fnKey);

      for (const hName of col.macroFns) {
        const handlers = actixAttrHandlers.get(hName);
        if (!handlers) continue;
        mountedRocketFnNames.add(hName);
        for (const h of handlers) {
          const fullPath = normalizeNonJsRouteParams(joinRoutePath(accPrefix, h.path));
          const handlerId = `${h.filePath}::${h.fnName}`;
          entryPoints.push({
            route_id: `${h.method} ${fullPath}::${handlerId}`,
            framework: h.isRocket ? "rocket" : "actix_web",
            method: h.method,
            path: fullPath,
            file_path: h.filePath,
            handler_symbol_id: handlerId,
            start_line: h.startLine,
            middlewares: [],
            guards: h.guards,
            validators: [],
            body_mode: h.bodyMode,
          });
        }
      }
      for (const sub of col.subCalls) {
        for (const nextKey of resolveRocketCollectionKeys(sub, col.filePath)) {
          walkRocketMount(nextKey, accPrefix, nextVisited);
        }
      }
    };

    for (const m of rocketMounts) {
      for (const mac of m.expr.type === "macro_invocation"
        ? [m.expr]
        : m.expr.descendantsOfType("macro_invocation")) {
        if (!mac || mac.childForFieldName("macro")?.text !== "routes") continue;
        const tt = mac.namedChildren.find((c) => c?.type === "token_tree");
        if (!tt) continue;
        for (const ident of tt.descendantsOfType("identifier")) {
          if (!ident) continue;
          const handlers = actixAttrHandlers.get(ident.text);
          if (!handlers) continue;
          mountedRocketFnNames.add(ident.text);
          for (const h of handlers) {
            const fullPath = normalizeNonJsRouteParams(joinRoutePath(m.prefix, h.path));
            const handlerId = `${h.filePath}::${h.fnName}`;
            entryPoints.push({
              route_id: `${h.method} ${fullPath}::${handlerId}`,
              framework: h.isRocket ? "rocket" : "actix_web",
              method: h.method,
              path: fullPath,
              file_path: h.filePath,
              handler_symbol_id: handlerId,
              start_line: h.startLine,
              middlewares: [],
              guards: h.guards,
              validators: [],
              body_mode: h.bodyMode,
            });
          }
        }
      }
      if (m.expr.type === "call_expression") {
        const callPath = m.expr.childForFieldName("function")?.text ?? "";
        if (callPath) {
          for (const k of resolveRocketCollectionKeys(callPath, m.filePath)) {
            walkRocketMount(k, m.prefix, new Set());
          }
        }
      }
    }

    // Emit any remaining unscoped Actix / Rocket attribute-macro handlers
    for (const [fnName, handlers] of actixAttrHandlers.entries()) {
      if (scopedActixHandlers.has(fnName) || mountedRocketFnNames.has(fnName)) continue;
      for (const h of handlers) {
        const fullPath = normalizeNonJsRouteParams(joinRoutePath("", h.path));
        const handlerId = `${h.filePath}::${h.fnName}`;
        entryPoints.push({
          route_id: `${h.method} ${fullPath}::${handlerId}`,
          framework: h.isRocket ? "rocket" : "actix_web",
          method: h.method,
          path: fullPath,
          file_path: h.filePath,
          handler_symbol_id: handlerId,
          start_line: h.startLine,
          middlewares: [],
          guards: h.guards,
          validators: [],
          body_mode: h.bodyMode,
        });
      }
    }

    // Deduplicate by route_id and sort deterministically
    const dedup = new Map<string, RouteEntryPoint>();
    for (const ep of entryPoints) {
      if (!dedup.has(ep.route_id)) dedup.set(ep.route_id, ep);
    }
    return [...dedup.values()].sort((a, b) => utf8Compare(a.route_id, b.route_id));
  }

  public parseManifests(repoFiles: readonly RepoFileInput[]): AdapterManifestResult {
    const packages: PackageRecord[] = [];
    const directCratesAll = new Set<string>();
    const workspacePkgNames = new Set<string>();
    const lockEntries: Array<{ name: string; version: string; hasSource: boolean }> = [];

    for (const file of repoFiles) {
      const base = path.posix.basename(file.path);
      const dir = path.posix.dirname(file.path);
      const rootDir = dir === "." ? "." : dir;

      if (base === "Cargo.toml") {
        const parsed = parseCargoToml(file.readContent());
        if (parsed.pkgName) workspacePkgNames.add(parsed.pkgName);
        for (const d of parsed.directDeps) directCratesAll.add(d);
        packages.push({
          root_dir: rootDir,
          ecosystem: "cargo",
          framework: parsed.framework,
        });
      } else if (base === "Cargo.lock") {
        lockEntries.push(...parseCargoLock(file.readContent()));
      }
    }

    const depMap = new Map<string, Engine2DependencyRecord>();
    for (const e of lockEntries) {
      // Skip local workspace package self-entries (no external registry source)
      if (!e.hasSource && workspacePkgNames.has(e.name)) continue;
      const isDirect = directCratesAll.has(e.name);
      const key = `cargo\0${e.name}\0${e.version}`;
      const existing = depMap.get(key);
      if (existing) {
        if (isDirect) existing.is_direct = true;
      } else {
        depMap.set(key, {
          name: e.name,
          version: e.version,
          ecosystem: "cargo",
          is_direct: isDirect,
        });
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

export const rustAdapter = new RustLanguageAdapter();
