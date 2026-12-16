import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type {
  DirectDbOperation,
  ExternalSdkCall,
  SqlColumn,
  SqlTable,
} from "../extractors/data.js";
import { parseUvLock } from "../extractors/env-and-configs.js";
import type { HttpBodyMode, RouteEntryPoint } from "../extractors/routes.js";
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
  type PackageFramework,
  type PackageRecord,
  type RepoFileInput,
} from "./adapter.js";
import { extractRawSqlTargets } from "./sql-helpers.js";

const PY_HTTP_METHODS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "options",
  "head",
  "trace",
]);

const PY_HTTP_CLIENT_METHODS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "head",
  "options",
  "request",
  "urlopen",
  "Request",
  "Client",
  "AsyncClient",
  "ClientSession",
  "Session",
]);

const DJANGO_READ_METHODS = new Set([
  "all",
  "filter",
  "exclude",
  "get",
  "first",
  "last",
  "count",
  "exists",
  "values",
  "values_list",
  "select_related",
  "prefetch_related",
  "annotate",
  "aggregate",
]);

const DJANGO_WRITE_METHODS = new Set([
  "create",
  "get_or_create",
  "update_or_create",
  "update",
  "delete",
  "bulk_create",
  "bulk_update",
]);

function normalizePypiName(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, "-");
}

function unquotePyString(node: Node): string | null {
  if (node.type === "string") {
    let hasInterpolation = false;
    let content = "";
    let hasStart = false;
    for (const child of node.children) {
      if (!child) continue;
      if (child.type === "string_start") hasStart = true;
      else if (child.type === "interpolation") hasInterpolation = true;
      else if (child.type === "string_content") content += child.text;
    }
    if (hasInterpolation) return null;
    if (hasStart) return content;
    const t = node.text;
    if (t.length >= 2) {
      const q = t[0];
      if ((q === '"' || q === "'") && t[t.length - 1] === q) {
        return t.slice(1, -1);
      }
    }
  }
  return null;
}

function parsePyprojectDirectDeps(content: string): Set<string> {
  const names = new Set<string>();
  const lines = normalizeLF(content).split("\n");
  let section = "";
  let inDepsArray = false;

  const extractDepNameFromSpec = (spec: string): string | null => {
    const cleaned = spec.trim();
    if (!cleaned) return null;
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(cleaned);
    return m && m[1] ? normalizePypiName(m[1]) : null;
  };

  for (const rawLine of lines) {
    const commentStripped = rawLine.replace(/#.*$/, "").trim();
    if (!commentStripped) continue;

    if (commentStripped.startsWith("[") && commentStripped.endsWith("]")) {
      section = commentStripped.slice(1, -1).trim();
      inDepsArray = false;
      continue;
    }

    // PEP 621: [project] dependencies = [ "fastapi>=0.115", ... ]
    if (
      section === "project" ||
      section === "project.optional-dependencies" ||
      section === "dependency-groups"
    ) {
      if (
        !inDepsArray &&
        (section !== "project" || /^dependencies\s*=/.test(commentStripped))
      ) {
        const bracketIdx = commentStripped.indexOf("[");
        if (bracketIdx >= 0) {
          inDepsArray = !commentStripped.includes("]", bracketIdx);
          const inlinePart = commentStripped.slice(bracketIdx);
          for (const m of inlinePart.matchAll(/["']([^"']+)["']/g)) {
            const dep = extractDepNameFromSpec(m[1] ?? "");
            if (dep) names.add(dep);
          }
          continue;
        }
      }
      if (inDepsArray) {
        for (const m of commentStripped.matchAll(/["']([^"']+)["']/g)) {
          const dep = extractDepNameFromSpec(m[1] ?? "");
          if (dep) names.add(dep);
        }
        if (commentStripped.includes("]")) {
          inDepsArray = false;
        }
      }
      continue;
    }

    // Poetry: [tool.poetry.dependencies] / [tool.poetry.group.*.dependencies]
    if (
      section === "tool.poetry.dependencies" ||
      section === "tool.poetry.dev-dependencies" ||
      (section.startsWith("tool.poetry.group.") && section.endsWith(".dependencies"))
    ) {
      const eqIdx = commentStripped.indexOf("=");
      if (eqIdx > 0) {
        const key = commentStripped.slice(0, eqIdx).trim().replace(/^["']|["']$/g, "");
        const norm = normalizePypiName(key);
        if (norm && norm !== "python") {
          names.add(norm);
        }
      }
    }
  }

  return names;
}

function parseRequirementsTxt(
  content: string,
): Array<{ name: string; version: string | null }> {
  const results: Array<{ name: string; version: string | null }> = [];
  const lines = normalizeLF(content).split("\n");
  for (const rawLine of lines) {
    const trimmed = rawLine.replace(/#.*$/, "").trim();
    if (!trimmed || trimmed.startsWith("-")) continue;
    const pinnedMatch = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;,]+)/.exec(
      trimmed,
    );
    if (pinnedMatch && pinnedMatch[1] && pinnedMatch[2]) {
      results.push({
        name: normalizePypiName(pinnedMatch[1]),
        version: pinnedMatch[2],
      });
      continue;
    }
    const nameMatch = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(trimmed);
    if (nameMatch && nameMatch[1]) {
      results.push({ name: normalizePypiName(nameMatch[1]), version: null });
    }
  }
  return results;
}

function parsePoetryLock(
  content: string,
): Array<{ name: string; version: string }> {
  const out: Array<{ name: string; version: string }> = [];
  const lines = normalizeLF(content).split("\n");
  let inPkg = false;
  let name: string | null = null;
  let version: string | null = null;

  const flush = (): void => {
    if (name && version) {
      out.push({ name, version });
    }
    name = null;
    version = null;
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
    let v = trimmed.slice(eqIdx + 1).trim();
    if (
      v.length >= 2 &&
      ((v.startsWith('"') && v.endsWith('"')) ||
        (v.startsWith("'") && v.endsWith("'")))
    ) {
      v = v.slice(1, -1);
    }
    if (k === "name") name = v;
    else if (k === "version") version = v;
  }
  flush();
  return out;
}

function detectPythonFramework(deps: ReadonlySet<string>): PackageFramework {
  if (deps.has("fastapi")) return "fastapi";
  if (deps.has("django")) return "django";
  if (deps.has("flask")) return "flask";
  return "unknown";
}

function findEnclosingPySymbolId(node: Node, filePath: string): string {
  const parts: string[] = [];
  let cur: Node | null = node.parent;
  while (cur) {
    if (cur.type === "function_definition" || cur.type === "class_definition") {
      const nameNode = cur.childForFieldName("name");
      if (nameNode) parts.unshift(nameNode.text);
    }
    cur = cur.parent;
  }
  return parts.length > 0 ? `${filePath}::${parts.join(".")}` : `${filePath}::<module>`;
}

function getPyCallKwarg(argsNode: Node, kwName: string): Node | null {
  for (const child of argsNode.namedChildren) {
    if (!child || child.type !== "keyword_argument") continue;
    if (child.childForFieldName("name")?.text === kwName) {
      return child.childForFieldName("value");
    }
  }
  return null;
}

function getPyPosArgs(argsNode: Node): Node[] {
  return argsNode.namedChildren.filter(
    (c): c is Node => c !== null && c.type !== "keyword_argument",
  );
}

function extractPyDependsGuardsFromNode(node: Node): string[] {
  const guards = new Set<string>();
  for (const call of node.descendantsOfType("call")) {
    if (!call) continue;
    const fn = call.childForFieldName("function")?.text ?? "";
    const leaf = fn.split(".").pop() ?? fn;
    if (leaf === "Depends" || leaf === "Security") {
      const args = call.childForFieldName("arguments");
      const first = args ? getPyPosArgs(args)[0] : undefined;
      guards.add(first ? `${leaf}(${first.text})` : leaf);
    } else if (
      leaf === "login_required" ||
      leaf === "permission_required" ||
      leaf === "require_auth" ||
      leaf === "verify_token" ||
      leaf === "verify_jwt"
    ) {
      guards.add(leaf);
    }
  }
  return sortUtf8([...guards]);
}

function extractPyRouteBodyMode(fnNode: Node): HttpBodyMode {
  const text = fnNode.text;
  if (
    text.includes("UploadFile") ||
    text.includes("File(") ||
    text.includes("request.files") ||
    text.includes("request.FILES")
  ) {
    return "multipart";
  }
  return "none";
}

interface PyRouterDecl {
  filePath: string;
  varName: string;
  framework: "fastapi" | "flask";
  prefix: string;
  guards: string[];
  mounts: Array<{
    targetExpr: string;
    prefix: string | null;
    guards: string[];
  }>;
  routes: Array<{
    method: string;
    path: string;
    handlerSymbolId: string;
    guards: string[];
    validators: string[];
    bodyMode: HttpBodyMode;
    startLine: number;
  }>;
}

interface PyImportMap {
  // localName -> { moduleSpec, importedName }
  bindings: Map<string, { moduleSpec: string; importedName: string | null }>;
}

function parsePyImports(rootNode: Node): PyImportMap {
  const bindings = new Map<
    string,
    { moduleSpec: string; importedName: string | null }
  >();
  for (const imp of rootNode.descendantsOfType("import_statement")) {
    if (!imp) continue;
    for (const child of imp.namedChildren) {
      if (!child) continue;
      if (child.type === "dotted_name") {
        const mod = child.text;
        bindings.set(mod.split(".")[0] ?? mod, {
          moduleSpec: mod,
          importedName: null,
        });
      } else if (child.type === "aliased_import") {
        const n = child.childForFieldName("name")?.text;
        const a = child.childForFieldName("alias")?.text;
        if (n) {
          bindings.set(a ?? n, { moduleSpec: n, importedName: null });
        }
      }
    }
  }
  for (const imp of rootNode.descendantsOfType("import_from_statement")) {
    if (!imp) continue;
    const modNode = imp.childForFieldName("module_name");
    const modSpec = modNode ? modNode.text : "";
    for (const child of imp.namedChildren) {
      if (!child || (modNode && child.id === modNode.id)) continue;
      if (child.type === "dotted_name" || child.type === "identifier") {
        bindings.set(child.text, {
          moduleSpec: modSpec,
          importedName: child.text,
        });
      } else if (child.type === "aliased_import") {
        const n = child.childForFieldName("name")?.text;
        const a = child.childForFieldName("alias")?.text;
        if (n) {
          bindings.set(a ?? n, { moduleSpec: modSpec, importedName: n });
        }
      }
    }
  }
  return { bindings };
}

function resolvePyModulePath(
  fromFile: string,
  moduleSpec: string,
  allFileSet: ReadonlySet<string>,
): string | null {
  if (!moduleSpec) return null;

  const tryCandidates = (base: string): string | null => {
    const clean = base.replace(/^\/+|\/+$/g, "");
    const cands = clean
      ? [`${clean}.py`, `${clean}/__init__.py`]
      : ["__init__.py"];
    for (const c of cands) {
      if (allFileSet.has(c)) return c;
    }
    return null;
  };

  if (moduleSpec.startsWith(".")) {
    let dots = 0;
    while (dots < moduleSpec.length && moduleSpec[dots] === ".") dots++;
    const rem = moduleSpec.slice(dots);
    const dir = path.posix.dirname(fromFile);
    const parts = dir === "." ? [] : dir.split("/");
    const up = dots - 1;
    if (up > parts.length) return null;
    const baseDir = parts.slice(0, parts.length - up).join("/");
    const modRel = rem ? rem.split(".").join("/") : "";
    const target = [baseDir, modRel].filter(Boolean).join("/");
    return tryCandidates(target);
  }

  const modRel = moduleSpec.split(".").join("/");
  return (
    tryCandidates(modRel) ??
    tryCandidates(`src/${modRel}`) ??
    // Also match suffix for nested app directories like `backend/app/urls.py`
    [...allFileSet].find(
      (f) => f.endsWith(`/${modRel}.py`) || f.endsWith(`/${modRel}/__init__.py`),
    ) ??
    null
  );
}

/**
 * Python LanguageAdapter covering FastAPI, Flask, Django, SQLAlchemy,
 * Django ORM, raw SQL / sqlite3, Pydantic BaseSettings, outbound HTTP/SMTP,
 * multipart uploads, and SSE / WebSocket realtime signals.
 */
export class PythonLanguageAdapter implements LanguageAdapter {
  public readonly id = "python";
  public readonly languages = ["python"] as const;
  public readonly extensions = [".py", ".pyi"] as const;
  public readonly authoritativeExtractor = true;

  public parseFile(
    ast: Tree | null,
    source: string,
    filePath: string,
  ): AdapterFileResult {
    const res = emptyAdapterFileResult();
    if (!ast) return res;

    const root = ast.rootNode;
    const importsMap = parsePyImports(root);

    // Collect imported module roots for SDK/ORM/signal detection
    const importedModules = new Set<string>();
    const httpBindings = new Map<string, string>(); // localName -> package
    const smtpBindings = new Set<string>();
    const sqliteBindings = new Set<string>();

    for (const [local, info] of importsMap.bindings.entries()) {
      const fullSpec = info.importedName
        ? `${info.moduleSpec}.${info.importedName}`
        : info.moduleSpec;
      const top = (info.moduleSpec || info.importedName || "").split(".")[0] ?? "";
      importedModules.add(top);
      importedModules.add(info.moduleSpec);
      importedModules.add(fullSpec);

      if (
        top === "requests" ||
        top === "httpx" ||
        top === "aiohttp" ||
        top === "urllib"
      ) {
        httpBindings.set(local, top);
      } else if (top === "smtplib") {
        smtpBindings.add(local);
      } else if (top === "sqlite3") {
        sqliteBindings.add(local);
      }

      if (
        info.importedName === "UploadFile" ||
        info.importedName === "File" ||
        top === "multipart"
      ) {
        res.hasMultipart = true;
      }
      if (
        info.importedName === "StreamingResponse" ||
        info.importedName === "EventSourceResponse" ||
        info.importedName === "WebSocket" ||
        info.importedName === "WebsocketConsumer" ||
        top === "websockets" ||
        top === "socketio" ||
        top === "flask_socketio"
      ) {
        res.hasRealtime = true;
      }
    }

    // Track instances created from HTTP/SQLite clients (`client = httpx.AsyncClient()`, `conn = sqlite3.connect(...)`)
    const sqliteConnVars = new Set<string>();
    for (const assign of root.descendantsOfType("assignment")) {
      if (!assign) continue;
      const lhs = assign.childForFieldName("left");
      const rhs = assign.childForFieldName("right");
      if (lhs?.type === "identifier" && rhs?.type === "call") {
        const fnText = rhs.childForFieldName("function")?.text ?? "";
        const rootIdent = fnText.split(".")[0] ?? "";
        const httpPkg = httpBindings.get(rootIdent);
        if (httpPkg) {
          httpBindings.set(lhs.text, httpPkg);
        }
        if (
          sqliteBindings.has(rootIdent) ||
          sqliteConnVars.has(rootIdent) ||
          fnText.endsWith(".cursor")
        ) {
          sqliteConnVars.add(lhs.text);
        }
      }
    }

    // 1. Inspect classes: SQLAlchemy `__tablename__`, SQLModel `table=True`, Django `models.Model`, Pydantic `BaseSettings`
    const sqlTables: SqlTable[] = [];
    const djangoModelNames = new Set<string>();
    const saModelTableMap = new Map<string, string>();
    const pyClassColumns = new Map<string, SqlColumn[]>();

    for (const cls of root.descendantsOfType("class_definition")) {
      if (!cls) continue;
      const clsName = cls.childForFieldName("name")?.text;
      const superText = cls.childForFieldName("superclasses")?.text ?? "";
      const body = cls.childForFieldName("body");
      if (!clsName || !body) continue;

      // Pydantic BaseSettings -> env vars
      if (superText.includes("BaseSettings")) {
        for (const stmt of body.namedChildren) {
          if (!stmt) continue;
          const inner =
            stmt.type === "expression_statement"
              ? stmt.namedChildren.find((c): c is Node => c !== null)
              : stmt;
          if (!inner) continue;
          if (inner.type === "assignment") {
            const lhs = inner.childForFieldName("left");
            const rhs = inner.childForFieldName("right");
            if (lhs?.type === "identifier") {
              const field = lhs.text;
              if (
                field === "model_config" ||
                field.startsWith("_")
              ) {
                continue;
              }
              let envName = field;
              if (rhs?.type === "call") {
                const args = rhs.childForFieldName("arguments");
                const aliasNode = args
                  ? (getPyCallKwarg(args, "alias") ??
                      getPyCallKwarg(args, "validation_alias"))
                  : null;
                const aliasVal = aliasNode ? unquotePyString(aliasNode) : null;
                if (aliasVal) envName = aliasVal;
              }
              res.envVars.push({
                name: envName,
                start_line: inner.startPosition.row + 1,
              });
            }
          }
        }
      }

      // SQLAlchemy `__tablename__` & SQLModel `table=True` (including base mixins like `class User(UserBase, table=True)`)
      const isSqlModelTable =
        /\btable\s*=\s*True\b/.test(superText) &&
        (/\bSQLModel\b/.test(superText) || importedModules.has("sqlmodel"));
      const isSqlModelOrBase =
        /\bSQLModel\b/.test(superText) || isSqlModelTable;
      let saTableName: string | null = null;
      const saColumns: SqlColumn[] = [];
      for (const superIdent of (cls.childForFieldName("superclasses")?.descendantsOfType("identifier") ?? [])) {
        if (!superIdent) continue;
        const inherited = pyClassColumns.get(superIdent.text);
        if (inherited) {
          for (const col of inherited) {
            if (!saColumns.some((c) => c.name === col.name)) {
              saColumns.push({ ...col });
            }
          }
        }
      }
      for (const stmt of body.namedChildren) {
        if (!stmt) continue;
        const inner =
          stmt.type === "expression_statement"
            ? stmt.namedChildren.find((c): c is Node => c !== null)
            : stmt;
        if (!inner || inner.type !== "assignment") continue;
        const lhs = inner.childForFieldName("left");
        const rhs = inner.childForFieldName("right");
        const typeNode = inner.childForFieldName("type");
        if (lhs?.type !== "identifier") continue;
        if (lhs.text === "__tablename__" && rhs) {
          saTableName = unquotePyString(rhs);
        } else if (rhs?.type === "call") {
          const fnText = rhs.childForFieldName("function")?.text ?? "";
          if (fnText === "Column" || fnText.endsWith(".Column") || fnText === "mapped_column") {
            const args = rhs.childForFieldName("arguments");
            const firstPos = args ? getPyPosArgs(args)[0] : undefined;
            const colType = firstPos ? firstPos.text.split("(")[0] ?? "unknown" : "unknown";
            const pk = rhs.text.includes("primary_key=True");
            const nullable = !rhs.text.includes("nullable=False") && !pk;
            saColumns.push({
              name: lhs.text,
              type: colType,
              nullable,
              primary_key: pk,
            });
          } else if (isSqlModelOrBase && (fnText === "Field" || fnText.endsWith(".Field"))) {
            const colType = typeNode ? typeNode.text : "unknown";
            const pk = rhs.text.includes("primary_key=True");
            const nullable =
              !pk &&
              (rhs.text.includes("nullable=True") ||
                colType.includes("| None") ||
                colType.startsWith("Optional["));
            saColumns.push({
              name: lhs.text,
              type: colType,
              nullable,
              primary_key: pk,
            });
          }
        } else if (isSqlModelOrBase && typeNode && lhs.text !== "model_config") {
          const colType = typeNode.text;
          const nullable = colType.includes("| None") || colType.startsWith("Optional[");
          saColumns.push({
            name: lhs.text,
            type: colType,
            nullable,
            primary_key: false,
          });
        }
      }
      if (isSqlModelOrBase && saColumns.length > 0) {
        pyClassColumns.set(clsName, saColumns);
      }
      const effectiveSaTable =
        saTableName ?? (isSqlModelTable ? clsName.toLowerCase() : null);
      if (effectiveSaTable) {
        saModelTableMap.set(clsName, effectiveSaTable);
        sqlTables.push({
          name: effectiveSaTable,
          schema: null,
          columns: saColumns,
          rls_enabled: false,
          rls_forced: false,
          file_path: filePath,
        });
      }

      // Django models.Model
      if (
        superText.includes("models.Model") ||
        /\bModel\b/.test(superText) && importedModules.has("django")
      ) {
        djangoModelNames.add(clsName);
        let dbTable = clsName.toLowerCase();
        const djCols: SqlColumn[] = [];
        for (const stmt of body.namedChildren) {
          if (!stmt) continue;
          if (stmt.type === "class_definition" && stmt.childForFieldName("name")?.text === "Meta") {
            const metaBody = stmt.childForFieldName("body");
            if (metaBody) {
              for (const mStmt of metaBody.descendantsOfType("assignment")) {
                if (!mStmt) continue;
                if (mStmt.childForFieldName("left")?.text === "db_table") {
                  const val = mStmt.childForFieldName("right");
                  const tbl = val ? unquotePyString(val) : null;
                  if (tbl) dbTable = tbl;
                }
              }
            }
          }
          const inner =
            stmt.type === "expression_statement"
              ? stmt.namedChildren.find((c): c is Node => c !== null)
              : stmt;
          if (inner?.type === "assignment") {
            const lhs = inner.childForFieldName("left");
            const rhs = inner.childForFieldName("right");
            if (lhs?.type === "identifier" && rhs?.type === "call") {
              const fnText = rhs.childForFieldName("function")?.text ?? "";
              if (fnText.includes("Field")) {
                djCols.push({
                  name: lhs.text,
                  type: fnText.split(".").pop() ?? fnText,
                  nullable: rhs.text.includes("null=True"),
                  primary_key: rhs.text.includes("primary_key=True"),
                });
              }
            }
          }
        }
        sqlTables.push({
          name: dbTable,
          schema: null,
          columns: djCols,
          rls_enabled: false,
          rls_forced: false,
          file_path: filePath,
        });
      }
    }
    res.sqlTables = sqlTables;

    // 2. Inspect subscripts (`os.environ[...]`)
    for (const sub of root.descendantsOfType("subscript")) {
      if (!sub) continue;
      const val = sub.childForFieldName("value");
      const keyNode = sub.childForFieldName("subscript");
      if (!val || !keyNode) continue;
      if (val.text === "os.environ" || val.text === "environ") {
        const staticKey = unquotePyString(keyNode);
        if (staticKey !== null) {
          res.envVars.push({
            name: staticKey,
            start_line: sub.startPosition.row + 1,
          });
        } else {
          res.dynamicEnvLookups.push({
            file_path: filePath,
            expression: buildAstSkeleton(sub, source),
            enclosing_symbol_id: findEnclosingPySymbolId(sub, filePath),
            start_line: sub.startPosition.row + 1,
            start_col: sub.startPosition.column,
          });
        }
      }
    }

    // 3. Inspect calls: env vars, outbound HTTP/SMTP, raw SQL/sqlite3, Django ORM, multipart/realtime
    for (const call of root.descendantsOfType("call")) {
      if (!call) continue;
      const fn = call.childForFieldName("function");
      const args = call.childForFieldName("arguments");
      if (!fn) continue;
      const fnText = fn.text;
      const startLine = call.startPosition.row + 1;
      const enclosing = findEnclosingPySymbolId(call, filePath);
      const posArgs = args ? getPyPosArgs(args) : [];

      // Env vars: os.getenv / os.environ.get
      if (
        fnText === "os.getenv" ||
        fnText === "getenv" ||
        fnText === "os.environ.get" ||
        fnText === "environ.get"
      ) {
        const firstArg = posArgs[0];
        if (firstArg) {
          const staticKey = unquotePyString(firstArg);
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

      // Multipart / Realtime constructors
      const fnLeaf = fnText.split(".").pop() ?? fnText;
      if (fnLeaf === "StreamingResponse" || fnLeaf === "EventSourceResponse") {
        res.hasRealtime = true;
      }
      if (fnLeaf === "File" && importedModules.has("fastapi")) {
        res.hasMultipart = true;
      }

      // Outbound HTTP (`requests`, `httpx`, `urllib`, `aiohttp`)
      const rootIdent = fnText.split(".")[0] ?? "";
      const httpPkg = httpBindings.get(rootIdent);
      if (httpPkg && (PY_HTTP_CLIENT_METHODS.has(fnLeaf) || fn.type === "identifier")) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: httpPkg,
          call_expression: fnText,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      }

      // SMTP (`smtplib`)
      if (smtpBindings.has(rootIdent) && (fnLeaf === "SMTP" || fnLeaf === "SMTP_SSL")) {
        res.externalSdkCalls.push({
          provider: "smtp",
          sdk_package: "smtplib",
          call_expression: fnText,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      }

      // Django ORM: `Order.objects.filter(...)` / `Order.objects.create(...)`
      if (fn.type === "attribute") {
        const obj = fn.childForFieldName("object");
        const attr = fn.childForFieldName("attribute")?.text ?? "";
        if (obj?.type === "attribute" && obj.childForFieldName("attribute")?.text === "objects") {
          const modelName = obj.childForFieldName("object")?.text;
          if (modelName) {
            if (DJANGO_READ_METHODS.has(attr)) {
              res.directDbOperations.push({
                symbol_id: enclosing,
                file_path: filePath,
                orm: "django_orm",
                operation: "read",
                target: modelName.toLowerCase(),
                start_line: startLine,
              });
            } else if (DJANGO_WRITE_METHODS.has(attr)) {
              res.directDbOperations.push({
                symbol_id: enclosing,
                file_path: filePath,
                orm: "django_orm",
                operation: "write",
                target: modelName.toLowerCase(),
                start_line: startLine,
              });
            }
          }
        }

        // Raw SQL & sqlite3 (`cursor.execute("SELECT ...")`, `conn.execute(...)`)
        if (attr === "execute" || attr === "executemany" || attr === "executescript") {
          const firstArg = posArgs[0];
          const rawSql = firstArg ? unquotePyString(firstArg) : null;
          const isSqlite =
            importedModules.has("sqlite3") || sqliteConnVars.has(rootIdent);
          if (rawSql) {
            const sqlTargets = extractRawSqlTargets(rawSql);
            const orm = isSqlite ? "sqlite" : "raw_sql";
            for (const r of sqlTargets.reads) {
              res.directDbOperations.push({
                symbol_id: enclosing,
                file_path: filePath,
                orm,
                operation: "read",
                target: r,
                start_line: startLine,
              });
            }
            for (const w of sqlTargets.writes) {
              res.directDbOperations.push({
                symbol_id: enclosing,
                file_path: filePath,
                orm,
                operation: "write",
                target: w,
                start_line: startLine,
              });
            }
            for (const tbl of sqlTargets.createdTables) {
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
      }
    }

    // 4. Inspect string literals & attributes for multipart / SSE / WebSocket signals
    for (const str of root.descendantsOfType("string")) {
      if (!str) continue;
      const val = unquotePyString(str);
      if (val === null) continue;
      const lower = val.toLowerCase();
      if (lower.includes("text/event-stream")) res.hasRealtime = true;
      if (lower.includes("multipart/form-data")) res.hasMultipart = true;
    }
    for (const attr of root.descendantsOfType("attribute")) {
      if (!attr) continue;
      const t = attr.text;
      if (t.endsWith(".files") || t.endsWith(".FILES")) {
        res.hasMultipart = true;
      }
    }

    // Deduplicate direct DB ops & SDK calls
    void djangoModelNames;
    void saModelTableMap;

    return res;
  }

  public extractWorkspaceRoutes(
    files: readonly AdapterWorkspaceFile[],
  ): RouteEntryPoint[] {
    const allFileSet = new Set(files.map((f) => f.path));
    const importsByFile = new Map<string, PyImportMap>();
    const routersByFileVar = new Map<string, PyRouterDecl>();
    const allRouters: PyRouterDecl[] = [];

    // Django metadata across files
    const djangoViewGuards = new Map<string, string[]>();
    const djangoUrlsByFile = new Map<
      string,
      Array<{
        routePath: string;
        targetExpr: string;
        isInclude: boolean;
        includeModuleStr: string | null;
        startLine: number;
      }>
    >();

    for (const file of files) {
      const root = file.tree.rootNode;
      const imports = parsePyImports(root);
      importsByFile.set(file.path, imports);

      // Collect Pydantic BaseModel classes in this file
      const pydanticModels = new Set<string>();
      for (const cls of root.descendantsOfType("class_definition")) {
        if (!cls) continue;
        const name = cls.childForFieldName("name")?.text;
        const supers = cls.childForFieldName("superclasses")?.text ?? "";
        if (name && (supers.includes("BaseModel") || supers.includes("BaseSettings"))) {
          pydanticModels.add(name);
        }
        // Django CBV permission_classes
        if (name) {
          const body = cls.childForFieldName("body");
          if (body) {
            const guards: string[] = [];
            for (const assign of body.descendantsOfType("assignment")) {
              if (!assign) continue;
              if (assign.childForFieldName("left")?.text === "permission_classes") {
                const rhs = assign.childForFieldName("right");
                if (rhs) {
                  for (const id of rhs.descendantsOfType("identifier")) {
                    if (id) guards.push(`permission_classes:${id.text}`);
                  }
                }
              }
            }
            if (guards.length > 0) {
              djangoViewGuards.set(`${file.path}::${name}`, sortUtf8(guards));
            }
          }
        }
      }

      // Discover FastAPI / APIRouter / Flask / Blueprint declarations
      const localRouters = new Map<string, PyRouterDecl>();
      for (const assign of root.descendantsOfType("assignment")) {
        if (!assign) continue;
        const lhs = assign.childForFieldName("left");
        const rhs = assign.childForFieldName("right");
        if (lhs?.type !== "identifier" || rhs?.type !== "call") continue;

        const fnText = rhs.childForFieldName("function")?.text ?? "";
        const fnLeaf = fnText.split(".").pop() ?? fnText;
        const args = rhs.childForFieldName("arguments");

        if (fnLeaf === "FastAPI" || fnLeaf === "APIRouter") {
          const prefixNode = args ? getPyCallKwarg(args, "prefix") : null;
          const depsNode = args ? getPyCallKwarg(args, "dependencies") : null;
          const decl: PyRouterDecl = {
            filePath: file.path,
            varName: lhs.text,
            framework: "fastapi",
            prefix: prefixNode ? (unquotePyString(prefixNode) ?? "") : "",
            guards: depsNode ? extractPyDependsGuardsFromNode(depsNode) : [],
            mounts: [],
            routes: [],
          };
          localRouters.set(lhs.text, decl);
        } else if (fnLeaf === "Flask" || fnLeaf === "Blueprint") {
          const prefixNode = args ? getPyCallKwarg(args, "url_prefix") : null;
          const decl: PyRouterDecl = {
            filePath: file.path,
            varName: lhs.text,
            framework: "flask",
            prefix: prefixNode ? (unquotePyString(prefixNode) ?? "") : "",
            guards: [],
            mounts: [],
            routes: [],
          };
          localRouters.set(lhs.text, decl);
        }
      }

      // Collect include_router & register_blueprint mounts
      for (const call of root.descendantsOfType("call")) {
        if (!call) continue;
        const fn = call.childForFieldName("function");
        const args = call.childForFieldName("arguments");
        if (!fn || fn.type !== "attribute" || !args) continue;
        const obj = fn.childForFieldName("object")?.text;
        const attr = fn.childForFieldName("attribute")?.text;
        if (!obj || !attr) continue;

        const parentRouter = localRouters.get(obj);
        if (!parentRouter) continue;

        if (attr === "include_router" && parentRouter.framework === "fastapi") {
          const posArgs = getPyPosArgs(args);
          const targetArg = posArgs[0] ?? getPyCallKwarg(args, "router");
          if (!targetArg) continue;
          const prefixNode = getPyCallKwarg(args, "prefix");
          const depsNode = getPyCallKwarg(args, "dependencies");
          parentRouter.mounts.push({
            targetExpr: targetArg.text,
            prefix: prefixNode ? (unquotePyString(prefixNode) ?? "") : "",
            guards: depsNode ? extractPyDependsGuardsFromNode(depsNode) : [],
          });
        } else if (attr === "register_blueprint" && parentRouter.framework === "flask") {
          const posArgs = getPyPosArgs(args);
          const targetArg = posArgs[0] ?? getPyCallKwarg(args, "blueprint");
          if (!targetArg) continue;
          const prefixNode = getPyCallKwarg(args, "url_prefix");
          parentRouter.mounts.push({
            targetExpr: targetArg.text,
            prefix: prefixNode ? unquotePyString(prefixNode) : null,
            guards: [],
          });
        }
      }

      // Collect decorated FastAPI/Flask routes AND Django function view decorators
      for (const decorated of root.descendantsOfType("decorated_definition")) {
        if (!decorated) continue;
        const defNode = decorated.childForFieldName("definition");
        if (!defNode || defNode.type !== "function_definition") continue;
        const fnName = defNode.childForFieldName("name")?.text;
        if (!fnName) continue;
        const handlerId = `${file.path}::${fnName}`;

        const decs = decorated.namedChildren.filter(
          (c): c is Node => c !== null && c.type === "decorator",
        );

        const fnGuards = new Set<string>(extractPyDependsGuardsFromNode(defNode));
        const fnValidators = new Set<string>();
        for (const param of defNode.descendantsOfType([
          "typed_parameter",
          "typed_default_parameter",
        ])) {
          if (!param) continue;
          const tText = param.childForFieldName("type")?.text ?? "";
          for (const model of pydanticModels) {
            if (tText === model || tText.includes(`[${model}]`)) {
              fnValidators.add(`pydantic:${model}`);
            }
          }
        }

        // Collect non-route decorator guards (Django @login_required, @permission_required, etc.)
        const routeDecs: Array<{
          router: PyRouterDecl;
          methods: string[];
          routePath: string;
          extraGuards: string[];
        }> = [];

        for (const dec of decs) {
          const expr = dec.namedChildren.find((c): c is Node => c !== null);
          if (!expr) continue;
          if (expr.type === "call") {
            const callFn = expr.childForFieldName("function");
            const callArgs = expr.childForFieldName("arguments");
            if (callFn?.type === "attribute" && callArgs) {
              const objName = callFn.childForFieldName("object")?.text ?? "";
              const methodAttr = callFn.childForFieldName("attribute")?.text ?? "";
              const router = localRouters.get(objName);
              if (router) {
                const posArgs = getPyPosArgs(callArgs);
                const firstPath = posArgs[0] ? unquotePyString(posArgs[0]) : null;
                if (firstPath !== null) {
                  let methods: string[] = [];
                  if (PY_HTTP_METHODS.has(methodAttr)) {
                    methods = [methodAttr.toUpperCase()];
                  } else if (methodAttr === "route" || methodAttr === "api_route") {
                    const methodsKw = getPyCallKwarg(callArgs, "methods");
                    if (methodsKw) {
                      for (const s of methodsKw.descendantsOfType("string")) {
                        const m = s ? unquotePyString(s) : null;
                        if (m) methods.push(m.toUpperCase());
                      }
                    }
                    if (methods.length === 0) {
                      methods = [router.framework === "flask" ? "GET" : "ANY"];
                    }
                  } else if (methodAttr === "websocket") {
                    methods = ["ANY"];
                  }

                  if (methods.length > 0) {
                    const depsKw = getPyCallKwarg(callArgs, "dependencies");
                    routeDecs.push({
                      router,
                      methods,
                      routePath: firstPath,
                      extraGuards: depsKw ? extractPyDependsGuardsFromNode(depsKw) : [],
                    });
                    continue;
                  }
                }
              }
            }
            const decName = (callFn?.text ?? "").split(".").pop() ?? "";
            if (
              decName === "login_required" ||
              decName === "permission_required" ||
              decName === "staff_member_required" ||
              decName === "user_passes_test"
            ) {
              fnGuards.add(decName);
            }
          } else {
            const decName = expr.text.split(".").pop() ?? expr.text;
            if (
              decName === "login_required" ||
              decName === "permission_required" ||
              decName === "staff_member_required" ||
              decName === "user_passes_test"
            ) {
              fnGuards.add(decName);
            }
          }
        }

        if (fnGuards.size > 0) {
          djangoViewGuards.set(handlerId, sortUtf8([...fnGuards]));
        }

        const bodyMode = extractPyRouteBodyMode(defNode);
        for (const rd of routeDecs) {
          const mergedGuards = sortUtf8([...fnGuards, ...rd.extraGuards]);
          for (const method of rd.methods) {
            rd.router.routes.push({
              method,
              path: rd.routePath,
              handlerSymbolId: handlerId,
              guards: mergedGuards,
              validators: sortUtf8([...fnValidators]),
              bodyMode,
              startLine: defNode.startPosition.row + 1,
            });
          }
        }
      }

      for (const [varName, decl] of localRouters.entries()) {
        routersByFileVar.set(`${file.path}::${varName}`, decl);
        allRouters.push(decl);
      }

      // Collect Django `urlpatterns = [...]`
      for (const assign of root.descendantsOfType("assignment")) {
        if (!assign) continue;
        if (assign.childForFieldName("left")?.text !== "urlpatterns") continue;
        const rhs = assign.childForFieldName("right");
        if (!rhs) continue;

        const entries: NonNullable<ReturnType<typeof djangoUrlsByFile.get>> = [];
        for (const call of rhs.descendantsOfType("call")) {
          if (!call) continue;
          const fnText = call.childForFieldName("function")?.text ?? "";
          const leaf = fnText.split(".").pop() ?? fnText;
          if (leaf !== "path" && leaf !== "re_path" && leaf !== "url") continue;
          const args = call.childForFieldName("arguments");
          if (!args) continue;
          const posArgs = getPyPosArgs(args);
          if (posArgs.length < 2) continue;
          const routePath = unquotePyString(posArgs[0]!);
          if (routePath === null) continue;
          const viewArg = posArgs[1]!;

          if (
            viewArg.type === "call" &&
            (viewArg.childForFieldName("function")?.text.split(".").pop() === "include")
          ) {
            const incArgs = viewArg.childForFieldName("arguments");
            const firstInc = incArgs ? getPyPosArgs(incArgs)[0] : undefined;
            const modStr = firstInc ? unquotePyString(firstInc) : null;
            entries.push({
              routePath,
              targetExpr: firstInc?.text ?? "",
              isInclude: true,
              includeModuleStr: modStr,
              startLine: call.startPosition.row + 1,
            });
          } else {
            entries.push({
              routePath,
              targetExpr: viewArg.text,
              isInclude: false,
              includeModuleStr: null,
              startLine: call.startPosition.row + 1,
            });
          }
        }
        if (entries.length > 0) {
          djangoUrlsByFile.set(file.path, entries);
        }
      }
    }

    // Resolve FastAPI & Flask router mounts (cycle-safe)
    const resolveTargetPyRouter = (
      fromFile: string,
      targetExpr: string,
    ): PyRouterDecl | null => {
      // Same-file router
      const localHit = routersByFileVar.get(`${fromFile}::${targetExpr}`);
      if (localHit) return localHit;

      const fileImports = importsByFile.get(fromFile);
      if (!fileImports) return null;

      // Case 1: `items_router` imported via `from .items import router as items_router`
      const directBinding = fileImports.bindings.get(targetExpr);
      if (directBinding) {
        const modFile = resolvePyModulePath(
          fromFile,
          directBinding.moduleSpec,
          allFileSet,
        );
        if (modFile && directBinding.importedName) {
          const hit = routersByFileVar.get(
            `${modFile}::${directBinding.importedName}`,
          );
          if (hit) return hit;
        }
      }

      // Case 2: `admin.router` where `from . import admin` or `import app.admin as admin`
      const parts = targetExpr.split(".");
      if (parts.length === 2) {
        const [modAlias, attrName] = parts as [string, string];
        const binding = fileImports.bindings.get(modAlias);
        if (binding) {
          const spec = binding.importedName
            ? binding.moduleSpec.endsWith(".")
              ? `${binding.moduleSpec}${binding.importedName}`
              : `${binding.moduleSpec}.${binding.importedName}`
            : binding.moduleSpec;
          const modFile = resolvePyModulePath(fromFile, spec, allFileSet);
          if (modFile) {
            const hit = routersByFileVar.get(`${modFile}::${attrName}`);
            if (hit) return hit;
          }
        }
      }

      return null;
    };

    const mountedChildKeys = new Set<string>();
    for (const r of allRouters) {
      for (const m of r.mounts) {
        const child = resolveTargetPyRouter(r.filePath, m.targetExpr);
        if (child) {
          mountedChildKeys.add(`${child.filePath}::${child.varName}`);
        }
      }
    }

    const entryPoints: RouteEntryPoint[] = [];

    const emitPyRouterTree = (
      router: PyRouterDecl,
      accPrefix: string,
      accGuards: readonly string[],
      visited: Set<string>,
    ): void => {
      const key = `${router.filePath}::${router.varName}`;
      if (visited.has(key)) return;
      const nextVisited = new Set(visited);
      nextVisited.add(key);

      const curPrefix = joinRoutePath(accPrefix, router.prefix);
      const curGuards = [...accGuards, ...router.guards];

      for (const rt of router.routes) {
        const fullPath = normalizeNonJsRouteParams(
          joinRoutePath(curPrefix, rt.path),
        );
        const routeId = `${rt.method} ${fullPath}::${rt.handlerSymbolId}`;
        entryPoints.push({
          route_id: routeId,
          framework: router.framework,
          method: rt.method,
          path: fullPath,
          file_path: router.filePath,
          handler_symbol_id: rt.handlerSymbolId,
          start_line: rt.startLine,
          middlewares: [],
          guards: sortUtf8([...new Set([...curGuards, ...rt.guards])]),
          validators: rt.validators,
          body_mode: rt.bodyMode,
        });
      }

      for (const mount of router.mounts) {
        const child = resolveTargetPyRouter(router.filePath, mount.targetExpr);
        if (!child) continue;
        // Flask `register_blueprint(bp, url_prefix="/override")` overrides `bp.url_prefix` if provided
        if (child.framework === "flask" && mount.prefix !== null) {
          const overridden: PyRouterDecl = { ...child, prefix: "" };
          emitPyRouterTree(
            overridden,
            joinRoutePath(curPrefix, mount.prefix),
            [...curGuards, ...mount.guards],
            nextVisited,
          );
        } else {
          emitPyRouterTree(
            child,
            joinRoutePath(curPrefix, mount.prefix ?? ""),
            [...curGuards, ...mount.guards],
            nextVisited,
          );
        }
      }
    };

    for (const r of allRouters) {
      const key = `${r.filePath}::${r.varName}`;
      if (mountedChildKeys.has(key)) continue;
      emitPyRouterTree(r, "", [], new Set());
    }

    // Resolve Django `urlpatterns` with recursive `include()` chains
    const includedDjangoFiles = new Set<string>();
    const resolveDjangoIncludeFile = (
      fromFile: string,
      includeModuleStr: string | null,
      targetExpr: string,
    ): string | null => {
      if (includeModuleStr) {
        return resolvePyModulePath(fromFile, includeModuleStr, allFileSet);
      }
      const imp = importsByFile.get(fromFile)?.bindings.get(targetExpr);
      if (imp) {
        const spec = imp.importedName
          ? imp.moduleSpec.endsWith(".")
            ? `${imp.moduleSpec}${imp.importedName}`
            : `${imp.moduleSpec}.${imp.importedName}`
          : imp.moduleSpec;
        return resolvePyModulePath(fromFile, spec, allFileSet);
      }
      return null;
    };

    for (const [urlFile, entries] of djangoUrlsByFile.entries()) {
      for (const e of entries) {
        if (!e.isInclude) continue;
        const target = resolveDjangoIncludeFile(
          urlFile,
          e.includeModuleStr,
          e.targetExpr,
        );
        if (target) includedDjangoFiles.add(target);
      }
    }

    const resolveDjangoHandler = (
      urlFile: string,
      expr: string,
    ): { handlerId: string; filePath: string } => {
      const cleaned = expr.replace(/\.as_view\(.*\)$/, "").trim();
      const parts = cleaned.split(".");
      const imps = importsByFile.get(urlFile);
      if (parts.length === 2 && imps) {
        const [alias, symName] = parts as [string, string];
        const binding = imps.bindings.get(alias);
        if (binding) {
          const spec = binding.importedName
            ? binding.moduleSpec.endsWith(".")
              ? `${binding.moduleSpec}${binding.importedName}`
              : `${binding.moduleSpec}.${binding.importedName}`
            : binding.moduleSpec;
          const modFile = resolvePyModulePath(urlFile, spec, allFileSet);
          if (modFile) {
            return { handlerId: `${modFile}::${symName}`, filePath: modFile };
          }
        }
      } else if (parts.length === 1 && imps) {
        const binding = imps.bindings.get(cleaned);
        if (binding && binding.importedName) {
          const modFile = resolvePyModulePath(urlFile, binding.moduleSpec, allFileSet);
          if (modFile) {
            return {
              handlerId: `${modFile}::${binding.importedName}`,
              filePath: modFile,
            };
          }
        }
      }
      return { handlerId: `${urlFile}::${cleaned}`, filePath: urlFile };
    };

    const emitDjangoUrls = (
      urlFile: string,
      accPrefix: string,
      visited: Set<string>,
    ): void => {
      if (visited.has(urlFile)) return;
      const nextVisited = new Set(visited);
      nextVisited.add(urlFile);

      const entries = djangoUrlsByFile.get(urlFile) ?? [];
      for (const e of entries) {
        if (e.isInclude) {
          const target = resolveDjangoIncludeFile(
            urlFile,
            e.includeModuleStr,
            e.targetExpr,
          );
          if (target && djangoUrlsByFile.has(target)) {
            emitDjangoUrls(
              target,
              joinRoutePath(accPrefix, e.routePath),
              nextVisited,
            );
          }
          continue;
        }
        const fullPath = normalizeNonJsRouteParams(
          joinRoutePath(accPrefix, e.routePath),
        );
        const resolved = resolveDjangoHandler(urlFile, e.targetExpr);
        const guards = djangoViewGuards.get(resolved.handlerId) ?? [];
        entryPoints.push({
          route_id: `ANY ${fullPath}::${resolved.handlerId}`,
          framework: "django",
          method: "ANY",
          path: fullPath,
          file_path: resolved.filePath,
          handler_symbol_id: resolved.handlerId,
          start_line: e.startLine,
          middlewares: [],
          guards,
          validators: [],
          body_mode: "none",
        });
      }
    };

    for (const urlFile of djangoUrlsByFile.keys()) {
      if (includedDjangoFiles.has(urlFile)) continue;
      emitDjangoUrls(urlFile, "", new Set());
    }

    entryPoints.sort((a, b) => utf8Compare(a.route_id, b.route_id));
    return entryPoints;
  }

  public parseManifests(repoFiles: readonly RepoFileInput[]): AdapterManifestResult {
    const packagesByDir = new Map<string, PackageRecord>();
    const directNamesAll = new Set<string>();
    const directNamesByDir = new Map<string, Set<string>>();
    const reqPinnedDeps: Array<{ name: string; version: string }> = [];
    const lockfileDeps: Array<{ name: string; version: string }> = [];

    const addDirectForDir = (dir: string, depName: string): void => {
      directNamesAll.add(depName);
      let s = directNamesByDir.get(dir);
      if (!s) {
        s = new Set();
        directNamesByDir.set(dir, s);
      }
      s.add(depName);
    };

    for (const file of repoFiles) {
      const base = path.posix.basename(file.path);
      const dir = path.posix.dirname(file.path);
      const rootDir = dir === "." ? "." : dir;

      if (base === "pyproject.toml") {
        const direct = parsePyprojectDirectDeps(file.readContent());
        for (const d of direct) addDirectForDir(rootDir, d);
        if (!packagesByDir.has(rootDir)) {
          packagesByDir.set(rootDir, {
            root_dir: rootDir,
            ecosystem: "pypi",
            framework: "unknown",
          });
        }
      } else if (
        /^requirements(?:[-_.].*)?\.txt$/i.test(base)
      ) {
        const reqs = parseRequirementsTxt(file.readContent());
        for (const r of reqs) {
          addDirectForDir(rootDir, r.name);
          if (r.version) {
            reqPinnedDeps.push({ name: r.name, version: r.version });
          }
        }
        if (!packagesByDir.has(rootDir)) {
          packagesByDir.set(rootDir, {
            root_dir: rootDir,
            ecosystem: "pypi",
            framework: "unknown",
          });
        }
      } else if (base === "uv.lock") {
        const parsed = parseUvLock(file.path, file.readContent());
        for (const d of parsed) {
          lockfileDeps.push({ name: d.name, version: d.version });
        }
      } else if (base === "poetry.lock") {
        const parsed = parsePoetryLock(file.readContent());
        for (const d of parsed) {
          lockfileDeps.push({ name: d.name, version: d.version });
        }
      }
    }

    // Refine framework detection per package root
    for (const [rootDir, pkg] of packagesByDir.entries()) {
      const dirDeps = directNamesByDir.get(rootDir) ?? new Set<string>();
      pkg.framework = detectPythonFramework(dirDeps);
    }

    // Build lockfile_dependencies[]
    const depMap = new Map<string, Engine2DependencyRecord>();
    if (lockfileDeps.length > 0) {
      for (const d of lockfileDeps) {
        const normName = normalizePypiName(d.name);
        const isDirect = directNamesAll.has(normName);
        const key = `${d.name}\0${d.version}`;
        const existing = depMap.get(key);
        if (existing) {
          if (isDirect) existing.is_direct = true;
        } else {
          depMap.set(key, {
            name: d.name,
            version: d.version,
            ecosystem: "pypi",
            is_direct: isDirect,
          });
        }
      }
    } else {
      // Fallback when only pinned requirements.txt exists without uv.lock/poetry.lock
      for (const d of reqPinnedDeps) {
        const key = `${d.name}\0${d.version}`;
        if (!depMap.has(key)) {
          depMap.set(key, {
            name: d.name,
            version: d.version,
            ecosystem: "pypi",
            is_direct: true,
          });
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

export const pythonAdapter = new PythonLanguageAdapter();
