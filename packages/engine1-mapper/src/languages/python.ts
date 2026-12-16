import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type {
  DirectDbOperation,
  ExternalSdkCall,
  SqlColumn,
  SqlTable,
} from "../extractors/data.js";
import { parseUvLock } from "../extractors/env-and-configs.js";
import type {
  HttpBodyMode,
  RouteEntryPoint,
  RouteGuardStatus,
  UnresolvedGuardReason,
} from "../extractors/routes.js";
import { buildAstSkeleton } from "../extractors/symbols.js";
import { normalizeLF, sortUtf8, utf8Compare } from "../utils/determinism.js";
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
  collectWorkspacePydanticModels,
  DJANGO_GUARD_DECORATORS,
  DJANGO_GUARD_MIXINS,
  DRF_BASE_VIEW_CLASSES,
  extractDjangoSettingsInfo,
  extractInlineDjangoAuthGuards,
  extractPyDependsRefsFromNode,
  extractPySymbolAuthFacts,
  extractPyTypeRelations,
  extractPyValueAliases,
  FLASK_GUARD_DECORATORS,
  inspectPyHandlerSignatureAndBody,
  PY_EXPLICIT_AUTH_NAME_RE,
  PY_RESOURCE_PROVIDER_NAME_RE,
  PyStaticStringIndex,
  STARLETTE_BENIGN_MIDDLEWARES,
  stripPyRegexAnchors,
} from "./python-helpers.js";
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

function parsePyprojectDirectDeps(
  content: string,
): Array<{ name: string; version: string }> {
  const specs = new Map<string, string>();
  const lines = normalizeLF(content).split("\n");
  let section = "";
  let inDepsArray = false;

  const recordSpec = (rawSpec: string): void => {
    const cleaned = rawSpec.trim();
    if (!cleaned) return;
    const pinned = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s;,]+)/.exec(
      cleaned,
    );
    if (pinned && pinned[1] && pinned[2]) {
      const name = normalizePypiName(pinned[1]);
      if (name && name !== "python") specs.set(name, pinned[2]);
      return;
    }
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(cleaned);
    if (m && m[1]) {
      const name = normalizePypiName(m[1]);
      if (name && name !== "python" && !specs.has(name)) {
        specs.set(name, "*");
      }
    }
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
            recordSpec(m[1] ?? "");
          }
          continue;
        }
      }
      if (inDepsArray) {
        for (const m of commentStripped.matchAll(/["']([^"']+)["']/g)) {
          recordSpec(m[1] ?? "");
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
        const val = commentStripped.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, "");
        const norm = normalizePypiName(key);
        if (norm && norm !== "python" && !specs.has(norm)) {
          const pin = /^(?:==)?([0-9][A-Za-z0-9._-]*)$/.exec(val)?.[1] ?? "*";
          specs.set(norm, pin);
        }
      }
    }
  }

  return [...specs.entries()].map(([name, version]) => ({ name, version }));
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

interface PyDepRef {
  kind: "depends" | "security" | "alias";
  ref: string;
  isDynamic?: boolean;
}

interface PyRouterDecl {
  filePath: string;
  varName: string;
  framework: "fastapi" | "flask";
  prefix: string;
  depRefs: PyDepRef[];
  hasUnparsedMiddleware: boolean;
  mounts: Array<{
    targetExpr: string;
    prefix: string | null;
    depRefs: PyDepRef[];
  }>;
  routes: Array<{
    method: string;
    path: string;
    handlerSymbolId: string;
    directGuards: string[];
    depRefs: PyDepRef[];
    bareTypeRefs: string[];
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
  public readonly supportsVerifiedNoneGuards = true;

  public parseFile(
    ast: Tree | null,
    source: string,
    filePath: string,
  ): AdapterFileResult {
    const res = emptyAdapterFileResult();
    if (!ast) return res;

    const root = ast.rootNode;
    const importsMap = parsePyImports(root);

    // Emit cross-file type relations, FastAPI Annotated/scheme value aliases, and symbol auth facts
    const pyAliases = extractPyValueAliases(root, filePath);
    if (pyAliases.length > 0) res.value_aliases = pyAliases;
    const pyTypeRels = extractPyTypeRelations(root, filePath);
    if (pyTypeRels.length > 0) res.type_relations = pyTypeRels;
    const pyAuthFacts = extractPySymbolAuthFacts(root, filePath);
    if (pyAuthFacts.facts.length > 0) res.symbol_auth_facts = pyAuthFacts.facts;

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
    _repoFiles?: readonly RepoFileInput[],
    context?: AdapterWorkspaceContext,
  ): RouteEntryPoint[] {
    const symbolIndex = context?.symbolIndex;
    const configGuardNames = new Set(
      (context?.config?.auth_guards ?? []).map((g) => g.name),
    );
    const allFileSet = new Set(files.map((f) => f.path));
    const importsByFile = new Map<string, PyImportMap>();
    const routersByFileVar = new Map<string, PyRouterDecl>();
    const allRouters: PyRouterDecl[] = [];

    // Build unresolved local identifiers map from Engine 1 resolver diagnostics
    const unresSpecsByFile = new Map<string, Set<string>>();
    for (const u of context?.unresolvedImports ?? []) {
      let set = unresSpecsByFile.get(u.src_path);
      if (!set) {
        set = new Set();
        unresSpecsByFile.set(u.src_path, set);
      }
      set.add(u.specifier);
    }

    const parsedRoots = files.map((f) => ({
      path: f.path,
      rootNode: f.tree.rootNode,
    }));
    for (const file of files) {
      importsByFile.set(file.path, parsePyImports(file.tree.rootNode));
    }

    const staticStrings = new PyStaticStringIndex(
      parsedRoots,
      importsByFile,
      (fromFile, spec) => resolvePyModulePath(fromFile, spec, allFileSet),
    );
    const djangoSettings = extractDjangoSettingsInfo(parsedRoots);
    const workspacePydanticModels = collectWorkspacePydanticModels(parsedRoots);

    // Collect DB resource providers (yield Session etc.) & unresolved local import bindings per file
    const resourceProviderIds = new Set<string>();
    const unresolvedLocalsByFile = new Map<string, Set<string>>();
    for (const file of files) {
      const symAuth = extractPySymbolAuthFacts(file.tree.rootNode, file.path);
      for (const id of symAuth.resourceProviderIds) {
        resourceProviderIds.add(id);
      }
      const unresSpecs = unresSpecsByFile.get(file.path);
      const imps = importsByFile.get(file.path);
      if (unresSpecs && imps) {
        const locals = new Set<string>();
        for (const [local, binding] of imps.bindings.entries()) {
          if (unresSpecs.has(binding.moduleSpec)) {
            locals.add(local);
          }
        }
        if (locals.size > 0) unresolvedLocalsByFile.set(file.path, locals);
      }
    }

    const extractPyDepList = (node: Node): PyDepRef[] => {
      const refs: PyDepRef[] = [];
      const extracted = extractPyDependsRefsFromNode(node);
      for (const e of extracted) {
        refs.push({ kind: e.kind, ref: e.ref });
      }
      // Flag dynamic `dependencies=[...]` items such as subscript/lambda if no static Depends extracted
      for (const call of node.descendantsOfType("call")) {
        if (!call) continue;
        const leaf = (call.childForFieldName("function")?.text ?? "").split(".").pop() ?? "";
        if (leaf !== "Depends" && leaf !== "Security") continue;
        const args = call.childForFieldName("arguments");
        const firstArg = args ? getPyPosArgs(args)[0] : undefined;
        if (firstArg && (firstArg.type === "subscript" || firstArg.type === "lambda")) {
          refs.push({ kind: "depends", ref: firstArg.text, isDynamic: true });
        }
      }
      return refs;
    };

    const resolveDepRefsAndBareAliases = (
      fromFile: string,
      depRefs: readonly PyDepRef[],
      bareTypeRefs: readonly string[],
    ): { guards: string[]; unresolvedReason?: UnresolvedGuardReason } => {
      const guards = new Set<string>();
      let unresolvedReason: UnresolvedGuardReason | undefined;

      const setUnresolved = (reason: UnresolvedGuardReason): void => {
        if (!unresolvedReason) unresolvedReason = reason;
      };

      const isKnownResourceTarget = (file: string, ref: string): boolean => {
        const leaf = ref.split(".").pop() ?? ref;
        if (PY_RESOURCE_PROVIDER_NAME_RE.test(leaf)) return true;
        if (symbolIndex) {
          const hit = symbolIndex.resolveSymbolReference(file, ref);
          if (hit.matches.some((m) => resourceProviderIds.has(m.symbol_id))) {
            return true;
          }
        }
        return false;
      };

      for (const dep of depRefs) {
        if (dep.isDynamic) {
          setUnresolved("dynamic_wrapper_or_middleware");
          continue;
        }
        const baseId = dep.ref.split(/[.([]/)[0]?.trim() ?? dep.ref;
        if (
          unresolvedLocalsByFile.get(fromFile)?.has(baseId) ||
          symbolIndex?.isUnresolvedLocalImport(fromFile, dep.ref)
        ) {
          setUnresolved("unresolved_import");
          continue;
        }

        if (dep.kind === "security") {
          guards.add(`Security(${dep.ref})`);
          continue;
        }

        if (symbolIndex) {
          const role = symbolIndex.classifyDependencyAuthRole(fromFile, dep.ref);
          if (role.role === "auth_guard") {
            guards.add(`Depends(${dep.ref})`);
            continue;
          }
          if (role.role === "unresolved_dynamic") {
            setUnresolved(role.reason);
            continue;
          }
          // `non_auth_resource`: allow explicit auth-named helper functions unless they yield DB/cache resources
          const leaf = dep.ref.split(".").pop() ?? dep.ref;
          if (
            !isKnownResourceTarget(fromFile, dep.ref) &&
            (PY_EXPLICIT_AUTH_NAME_RE.test(leaf) ||
              configGuardNames.has(dep.ref) ||
              configGuardNames.has(leaf))
          ) {
            guards.add(`Depends(${dep.ref})`);
          }
        } else {
          const leaf = dep.ref.split(".").pop() ?? dep.ref;
          if (
            !isKnownResourceTarget(fromFile, dep.ref) &&
            (PY_EXPLICIT_AUTH_NAME_RE.test(leaf) || configGuardNames.has(leaf))
          ) {
            guards.add(`Depends(${dep.ref})`);
          }
        }
      }

      for (const bareType of bareTypeRefs) {
        const baseId = bareType.split(/[.([]/)[0]?.trim() ?? bareType;
        if (
          unresolvedLocalsByFile.get(fromFile)?.has(baseId) ||
          symbolIndex?.isUnresolvedLocalImport(fromFile, bareType)
        ) {
          setUnresolved("unresolved_import");
          continue;
        }
        if (symbolIndex) {
          const role = symbolIndex.classifyDependencyAuthRole(fromFile, bareType);
          if (role.role === "auth_guard") {
            for (const g of role.guards) {
              guards.add(`Depends(${g})`);
            }
          } else if (role.role === "unresolved_dynamic") {
            setUnresolved(role.reason);
          }
        }
      }

      return {
        guards: sortUtf8([...guards]),
        ...(unresolvedReason ? { unresolvedReason } : {}),
      };
    };

    // Django metadata across files
    interface DjangoViewInfo {
      guards: string[];
      explicitAllowAny: boolean;
      loginNotRequired: boolean;
      isDrfView: boolean;
      unresolvedReason?: UnresolvedGuardReason;
      bodyMode: HttpBodyMode;
    }
    const djangoViewInfoById = new Map<string, DjangoViewInfo>();
    const djangoUrlsByFile = new Map<
      string,
      Array<{
        routePath: string;
        targetExpr: string;
        isInclude: boolean;
        includeModuleStr: string | null;
        wrapperGuards: string[];
        loginNotRequiredWrapper: boolean;
        wrapperUnresolvedReason?: UnresolvedGuardReason;
        startLine: number;
      }>
    >();
    const drfRoutersByFileVar = new Map<
      string,
      Array<{ prefix: string; viewSetExpr: string; startLine: number }>
    >();

    // Track Flask `@bp.before_request` / `@app.before_request` per router
    const flaskBeforeReqByRouterKey = new Map<
      string,
      Array<{ guards: string[]; isUnparsed: boolean }>
    >();

    // Keep track of Flask/FastAPI function decorators that specify custom class decorators
    for (const file of files) {
      const root = file.tree.rootNode;
      const imports = importsByFile.get(file.path)!;
      const fileUnres = unresolvedLocalsByFile.get(file.path);

      // Inspect Python classes: Django CBV / DRF ViewSet / Mixin inheritance & permission_classes
      for (const cls of root.descendantsOfType("class_definition")) {
        if (!cls) continue;
        const name = cls.childForFieldName("name")?.text;
        const body = cls.childForFieldName("body");
        if (!name || !body) continue;

        const clsSymbolId = `${file.path}::${name}`;
        const directMixins = new Set<string>();
        const supersNode = cls.childForFieldName("superclasses");
        if (supersNode) {
          for (const id of supersNode.descendantsOfType("identifier")) {
            if (id) directMixins.add(id.text);
          }
        }

        const cbvGuards = new Set<string>();
        let explicitAllowAny = false;
        let isDrfView = [...directMixins].some((m) => DRF_BASE_VIEW_CLASSES.has(m));
        let unresolvedReason: UnresolvedGuardReason | undefined;

        for (const m of directMixins) {
          if (DJANGO_GUARD_MIXINS.has(m)) cbvGuards.add(m);
        }

        // Check `@method_decorator(...)` on the class
        if (cls.parent?.type === "decorated_definition") {
          for (const dec of cls.parent.namedChildren) {
            if (!dec || dec.type !== "decorator") continue;
            const decText = dec.text;
            for (const gd of DJANGO_GUARD_DECORATORS) {
              if (decText.includes(gd)) cbvGuards.add(gd);
            }
          }
        }

        // Own permission_classes / authentication_classes on class body
        let hasOwnPermissionClasses = false;
        for (const assign of body.descendantsOfType("assignment")) {
          if (!assign) continue;
          const lhsName = assign.childForFieldName("left")?.text;
          if (lhsName !== "permission_classes" && lhsName !== "authentication_classes") {
            continue;
          }
          if (lhsName === "permission_classes") hasOwnPermissionClasses = true;
          isDrfView = true;
          const rhs = assign.childForFieldName("right");
          if (!rhs) continue;
          for (const id of rhs.descendantsOfType("identifier")) {
            if (!id) continue;
            if (id.text === "AllowAny") {
              explicitAllowAny = true;
            } else if (fileUnres?.has(id.text)) {
              unresolvedReason = unresolvedReason ?? "unresolved_import";
            } else {
              cbvGuards.add(`${lhsName}:${id.text}`);
            }
          }
        }

        // Walk cross-file inheritance chain via WorkspaceSymbolIndex
        if (symbolIndex) {
          const chain = symbolIndex.resolveInheritanceChain(clsSymbolId);
          for (const anc of chain.ancestors) {
            const ancName = anc.symbol_id.split("::").pop() ?? "";
            if (DJANGO_GUARD_MIXINS.has(ancName)) cbvGuards.add(ancName);
            if (DRF_BASE_VIEW_CLASSES.has(ancName)) isDrfView = true;
            const ancInfo = djangoViewInfoById.get(anc.symbol_id);
            if (ancInfo) {
              for (const g of ancInfo.guards) {
                if (!hasOwnPermissionClasses || !g.startsWith("permission_classes:")) {
                  cbvGuards.add(g);
                }
              }
              if (ancInfo.isDrfView) isDrfView = true;
            }
          }
          if (chain.has_unresolved_ancestor) {
            // Check whether unresolved ancestor names are actually known external library types
            // imported via a resolved external library (not in `unresolved_imports`)
            const trulyUnknown = chain.unresolved_refs.filter((ref) => {
              const leaf = ref.split(".").pop() ?? ref;
              if (DJANGO_GUARD_MIXINS.has(leaf) || DRF_BASE_VIEW_CLASSES.has(leaf)) {
                return false;
              }
              const baseRef = ref.split(".")[0] ?? ref;
              if (fileUnres?.has(baseRef)) return true;
              const imp = imports.bindings.get(baseRef);
              if (!imp) return true;
              // External non-unresolved library import is third-party base, not missing local ancestor
              const modFile = resolvePyModulePath(file.path, imp.moduleSpec, allFileSet);
              return modFile !== null;
            });
            if (trulyUnknown.length > 0 && cbvGuards.size === 0) {
              unresolvedReason = unresolvedReason ?? "unresolved_superclass_or_concern";
            }
          }
        }

        // Inspect methods (`get`/`post`/etc.) for inline auth checks or multipart/json body
        let cbvBodyMode: HttpBodyMode = "none";
        for (const fnNode of body.descendantsOfType("function_definition")) {
          if (!fnNode) continue;
          for (const ig of extractInlineDjangoAuthGuards(fnNode)) {
            cbvGuards.add(ig);
          }
          const bm = extractPyRouteBodyMode(fnNode);
          if (bm === "multipart") cbvBodyMode = "multipart";
          else if (cbvBodyMode === "none") {
            const sigBm = inspectPyHandlerSignatureAndBody(
              fnNode,
              ["POST"],
              workspacePydanticModels,
            ).bodyMode;
            if (sigBm) cbvBodyMode = sigBm;
          }
        }

        djangoViewInfoById.set(clsSymbolId, {
          guards: sortUtf8([...cbvGuards]),
          explicitAllowAny,
          loginNotRequired: false,
          isDrfView,
          ...(unresolvedReason ? { unresolvedReason } : {}),
          bodyMode: cbvBodyMode,
        });
      }

      // Discover FastAPI / APIRouter / Flask / Blueprint AND DRF Router declarations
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
          const resolvedPrefix = prefixNode
            ? (staticStrings.resolveStringExpr(file.path, prefixNode) ?? "")
            : "";
          const decl: PyRouterDecl = {
            filePath: file.path,
            varName: lhs.text,
            framework: "fastapi",
            prefix: resolvedPrefix,
            depRefs: depsNode ? extractPyDepList(depsNode) : [],
            hasUnparsedMiddleware: false,
            mounts: [],
            routes: [],
          };
          localRouters.set(lhs.text, decl);
        } else if (fnLeaf === "Flask" || fnLeaf === "Blueprint") {
          const prefixNode = args ? getPyCallKwarg(args, "url_prefix") : null;
          const resolvedPrefix = prefixNode
            ? (staticStrings.resolveStringExpr(file.path, prefixNode) ?? "")
            : "";
          const decl: PyRouterDecl = {
            filePath: file.path,
            varName: lhs.text,
            framework: "flask",
            prefix: resolvedPrefix,
            depRefs: [],
            hasUnparsedMiddleware: false,
            mounts: [],
            routes: [],
          };
          localRouters.set(lhs.text, decl);
        } else if (fnLeaf === "DefaultRouter" || fnLeaf === "SimpleRouter") {
          drfRoutersByFileVar.set(`${file.path}::${lhs.text}`, []);
        }
      }

      // Collect include_router, register_blueprint, add_middleware, and DRF router.register mounts
      for (const call of root.descendantsOfType("call")) {
        if (!call) continue;
        const fn = call.childForFieldName("function");
        const args = call.childForFieldName("arguments");
        if (!fn || fn.type !== "attribute" || !args) continue;
        const obj = fn.childForFieldName("object")?.text;
        const attr = fn.childForFieldName("attribute")?.text;
        if (!obj || !attr) continue;

        const parentRouter = localRouters.get(obj);
        if (parentRouter) {
          if (attr === "include_router" && parentRouter.framework === "fastapi") {
            const posArgs = getPyPosArgs(args);
            const targetArg = posArgs[0] ?? getPyCallKwarg(args, "router");
            if (!targetArg) continue;
            const prefixNode = getPyCallKwarg(args, "prefix");
            const depsNode = getPyCallKwarg(args, "dependencies");
            const resolvedPrefix = prefixNode
              ? (staticStrings.resolveStringExpr(file.path, prefixNode) ?? "")
              : "";
            parentRouter.mounts.push({
              targetExpr: targetArg.text,
              prefix: resolvedPrefix,
              depRefs: depsNode ? extractPyDepList(depsNode) : [],
            });
          } else if (attr === "register_blueprint" && parentRouter.framework === "flask") {
            const posArgs = getPyPosArgs(args);
            const targetArg = posArgs[0] ?? getPyCallKwarg(args, "blueprint");
            if (!targetArg) continue;
            const prefixNode = getPyCallKwarg(args, "url_prefix");
            parentRouter.mounts.push({
              targetExpr: targetArg.text,
              prefix: prefixNode
                ? staticStrings.resolveStringExpr(file.path, prefixNode)
                : null,
              depRefs: [],
            });
          } else if (attr === "add_middleware" && parentRouter.framework === "fastapi") {
            const posArgs = getPyPosArgs(args);
            const mwCls = posArgs[0]?.text.split(".").pop() ?? "";
            if (mwCls && !STARLETTE_BENIGN_MIDDLEWARES.has(mwCls)) {
              parentRouter.hasUnparsedMiddleware = true;
            }
          }
          continue;
        }

        const drfList = drfRoutersByFileVar.get(`${file.path}::${obj}`);
        if (drfList && attr === "register") {
          const posArgs = getPyPosArgs(args);
          const pStr = posArgs[0] ? staticStrings.resolveStringExpr(file.path, posArgs[0]) : null;
          const vsNode = posArgs[1];
          if (pStr !== null && vsNode) {
            drfList.push({
              prefix: pStr,
              viewSetExpr: vsNode.text,
              startLine: call.startPosition.row + 1,
            });
          }
        }
      }

      // Collect non-route standalone Django function views (`def view(request, ...)` with inline checks)
      for (const fnNode of root.descendantsOfType("function_definition")) {
        if (!fnNode) continue;
        if (fnNode.parent?.type === "decorated_definition") continue;
        // Skip class methods (handled in CBV pass)
        let p: Node | null = fnNode.parent;
        let inClass = false;
        while (p) {
          if (p.type === "class_definition") {
            inClass = true;
            break;
          }
          p = p.parent;
        }
        if (inClass) continue;

        const fnName = fnNode.childForFieldName("name")?.text;
        if (!fnName) continue;
        const handlerId = `${file.path}::${fnName}`;
        const inlineGuards = extractInlineDjangoAuthGuards(fnNode);
        const bodyMode = extractPyRouteBodyMode(fnNode);
        djangoViewInfoById.set(handlerId, {
          guards: inlineGuards,
          explicitAllowAny: false,
          loginNotRequired: false,
          isDrfView: false,
          bodyMode,
        });
      }

      // Collect decorated FastAPI/Flask routes, before_request hooks, AND Django function view decorators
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

        // Only collect inline Django auth checks for standalone Django views (not FastAPI/Flask routes,
        // whose auth is declared via Depends/Security/decorators and whose login routes call authenticate()).
        const directGuards = new Set<string>();
        let explicitAllowAny = false;
        let loginNotRequired = false;
        let isDrfApiView = false;
        let decUnresolvedReason: UnresolvedGuardReason | undefined;

        const routeDecs: Array<{
          router: PyRouterDecl;
          methods: string[];
          routePath: string;
          extraDeps: PyDepRef[];
        }> = [];

        const recordFlaskBeforeRequest = (router: PyRouterDecl): void => {
          const hookGuards = new Set<string>(extractInlineDjangoAuthGuards(defNode));
          const hookFacts = extractPySymbolAuthFacts(defNode, file.path).facts.find(
            (f) => f.symbol_id === handlerId,
          );
          if (hookFacts?.has_cred_read && hookFacts?.has_unauth_outcome) {
            hookGuards.add(`before_request:${fnName}`);
          }
          const key = `${router.filePath}::${router.varName}`;
          let list = flaskBeforeReqByRouterKey.get(key);
          if (!list) {
            list = [];
            flaskBeforeReqByRouterKey.set(key, list);
          }
          list.push({
            guards: sortUtf8([...hookGuards]),
            isUnparsed: hookGuards.size === 0,
          });
        };

        for (const dec of decs) {
          const expr = dec.namedChildren.find((c): c is Node => c !== null);
          if (!expr) continue;
          if (expr.type === "call") {
            const callFn = expr.childForFieldName("function");
            const callArgs = expr.childForFieldName("arguments");
            if (callFn?.type === "attribute") {
              const objName = callFn.childForFieldName("object")?.text ?? "";
              const methodAttr = callFn.childForFieldName("attribute")?.text ?? "";
              const router = localRouters.get(objName);
              if (router) {
                if (methodAttr === "before_request" && router.framework === "flask") {
                  recordFlaskBeforeRequest(router);
                  continue;
                }

                if (callArgs) {
                  const posArgs = getPyPosArgs(callArgs);
                  const firstPath = posArgs[0]
                    ? staticStrings.resolveStringExpr(file.path, posArgs[0])
                    : null;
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
                        extraDeps: depsKw ? extractPyDepList(depsKw) : [],
                      });
                      continue;
                    }
                  }
                }
              }
            }

            const decText = callFn?.text ?? "";
            const decBase = decText.split(".")[0]?.trim() ?? decText;
            const decName = decText.split(".").pop() ?? decText;
            if (fileUnres?.has(decBase)) {
              decUnresolvedReason = decUnresolvedReason ?? "unresolved_import";
            }
            if (
              DJANGO_GUARD_DECORATORS.has(decName) ||
              FLASK_GUARD_DECORATORS.has(decName) ||
              configGuardNames.has(decName)
            ) {
              directGuards.add(decName);
            } else if (decName === "api_view") {
              isDrfApiView = true;
            } else if (decName === "permission_classes" && callArgs) {
              isDrfApiView = true;
              for (const id of callArgs.descendantsOfType("identifier")) {
                if (!id) continue;
                if (id.text === "AllowAny") explicitAllowAny = true;
                else if (fileUnres?.has(id.text)) {
                  decUnresolvedReason = decUnresolvedReason ?? "unresolved_import";
                } else {
                  directGuards.add(`permission_classes:${id.text}`);
                }
              }
            } else if (decName === "authentication_classes" && callArgs) {
              isDrfApiView = true;
              for (const id of callArgs.descendantsOfType("identifier")) {
                if (id) directGuards.add(`authentication_classes:${id.text}`);
              }
            }
          } else {
            if (expr.type === "attribute") {
              const objName = expr.childForFieldName("object")?.text ?? "";
              const attrName = expr.childForFieldName("attribute")?.text ?? "";
              const router = localRouters.get(objName);
              if (router && attrName === "before_request" && router.framework === "flask") {
                recordFlaskBeforeRequest(router);
                continue;
              }
            }
            const decText = expr.text;
            const decBase = decText.split(".")[0]?.trim() ?? decText;
            const decName = decText.split(".").pop() ?? decText;
            if (fileUnres?.has(decBase)) {
              decUnresolvedReason = decUnresolvedReason ?? "unresolved_import";
            }
            if (decName === "login_not_required") {
              loginNotRequired = true;
            } else if (
              DJANGO_GUARD_DECORATORS.has(decName) ||
              FLASK_GUARD_DECORATORS.has(decName) ||
              configGuardNames.has(decName)
            ) {
              directGuards.add(decName);
            } else if (decName === "api_view") {
              isDrfApiView = true;
            }
          }
        }

        const routeMethods = routeDecs.flatMap((rd) => rd.methods);
        const sigInfo = inspectPyHandlerSignatureAndBody(
          defNode,
          routeMethods.length > 0 ? routeMethods : ["POST"],
          workspacePydanticModels,
        );
        const fallbackBodyMode = extractPyRouteBodyMode(defNode);
        const bodyMode: HttpBodyMode =
          sigInfo.bodyMode ?? (fallbackBodyMode !== "none" ? fallbackBodyMode : "none");

        // Record Django / Flask non-router view metadata
        djangoViewInfoById.set(handlerId, {
          guards: sortUtf8([...directGuards]),
          explicitAllowAny,
          loginNotRequired,
          isDrfView: isDrfApiView,
          ...(decUnresolvedReason ? { unresolvedReason: decUnresolvedReason } : {}),
          bodyMode,
        });

        for (const rd of routeDecs) {
          for (const method of rd.methods) {
            // Re-evaluate JSON body expectation accurately for specific HTTP method (e.g. GET vs POST)
            const methodSig = inspectPyHandlerSignatureAndBody(
              defNode,
              [method],
              workspacePydanticModels,
            );
            const resolvedBm: HttpBodyMode =
              methodSig.bodyMode ??
              (fallbackBodyMode !== "none" ? fallbackBodyMode : "none");
            rd.router.routes.push({
              method,
              path: rd.routePath,
              handlerSymbolId: handlerId,
              directGuards: sortUtf8([...directGuards]),
              depRefs: [...rd.extraDeps, ...methodSig.paramDeps],
              bareTypeRefs: methodSig.bareTypeRefs,
              validators: methodSig.validators,
              bodyMode: resolvedBm,
              startLine: defNode.startPosition.row + 1,
            });
          }
        }
      }

      for (const [varName, decl] of localRouters.entries()) {
        routersByFileVar.set(`${file.path}::${varName}`, decl);
        allRouters.push(decl);
      }

      // Collect Django `urlpatterns = [...]`, `urlpatterns += [...]`, `urlpatterns.extend([...])`
      const urlListContainers: Node[] = [];
      for (const assign of root.descendantsOfType("assignment")) {
        if (!assign) continue;
        if (assign.childForFieldName("left")?.text !== "urlpatterns") continue;
        const rhs = assign.childForFieldName("right");
        if (rhs) urlListContainers.push(rhs);
      }
      for (const aug of root.descendantsOfType("augmented_assignment")) {
        if (!aug) continue;
        if (aug.childForFieldName("left")?.text !== "urlpatterns") continue;
        const rhs = aug.childForFieldName("right");
        if (rhs) urlListContainers.push(rhs);
      }
      for (const call of root.descendantsOfType("call")) {
        if (!call) continue;
        const fn = call.childForFieldName("function");
        if (
          fn?.type === "attribute" &&
          fn.childForFieldName("object")?.text === "urlpatterns" &&
          fn.childForFieldName("attribute")?.text === "extend"
        ) {
          const args = call.childForFieldName("arguments");
          if (args) urlListContainers.push(args);
        }
      }

      if (urlListContainers.length > 0) {
        const entries: NonNullable<ReturnType<typeof djangoUrlsByFile.get>> =
          djangoUrlsByFile.get(file.path) ?? [];
        const unwrapUrlViewWrapper = (
          node: Node,
        ): {
          targetExpr: string;
          wrapperGuards: string[];
          loginNotRequired: boolean;
          unresolvedReason?: UnresolvedGuardReason;
        } => {
          const wGuards = new Set<string>();
          let loginNotReq = false;
          let cur = node;
          for (let d = 0; d < 6; d++) {
            if (cur.type !== "call") break;
            const cFn = cur.childForFieldName("function");
            const cArgs = cur.childForFieldName("arguments");
            const cFnText = cFn?.text ?? "";
            const cLeaf = cFnText.split(".").pop() ?? cFnText;
            if (cLeaf === "as_view" || cLeaf === "include") break;
            const pos = cArgs ? getPyPosArgs(cArgs) : [];
            if (cLeaf === "login_not_required" && pos[0]) {
              loginNotReq = true;
              cur = pos[0];
              continue;
            }
            if (
              (DJANGO_GUARD_DECORATORS.has(cLeaf) ||
                PY_EXPLICIT_AUTH_NAME_RE.test(cLeaf)) &&
              pos[0]
            ) {
              wGuards.add(cLeaf);
              cur = pos[0];
              continue;
            }
            // Decorator call factory like `permission_required("x")(view)`
            if (cFn?.type === "call" && pos[0]) {
              const innerFnLeaf =
                (cFn.childForFieldName("function")?.text ?? "").split(".").pop() ?? "";
              if (
                DJANGO_GUARD_DECORATORS.has(innerFnLeaf) ||
                PY_EXPLICIT_AUTH_NAME_RE.test(innerFnLeaf)
              ) {
                wGuards.add(innerFnLeaf);
                cur = pos[0];
                continue;
              }
            }
            if (cLeaf === "csrf_exempt" && pos[0]) {
              cur = pos[0];
              continue;
            }
            break;
          }
          return {
            targetExpr: cur.text,
            wrapperGuards: sortUtf8([...wGuards]),
            loginNotRequired: loginNotReq,
          };
        };

        for (const container of urlListContainers) {
          for (const call of container.descendantsOfType("call")) {
            if (!call) continue;
            const fnText = call.childForFieldName("function")?.text ?? "";
            const leaf = fnText.split(".").pop() ?? fnText;
            if (leaf !== "path" && leaf !== "re_path" && leaf !== "url") continue;
            const args = call.childForFieldName("arguments");
            if (!args) continue;
            const posArgs = getPyPosArgs(args);
            if (posArgs.length < 2) continue;
            const rawRoutePath = staticStrings.resolveStringExpr(file.path, posArgs[0]!);
            if (rawRoutePath === null) continue;
            const routePath = stripPyRegexAnchors(rawRoutePath);
            const viewArg = posArgs[1]!;

            if (
              viewArg.type === "call" &&
              viewArg.childForFieldName("function")?.text.split(".").pop() === "include"
            ) {
              const incArgs = viewArg.childForFieldName("arguments");
              const firstInc = incArgs ? getPyPosArgs(incArgs)[0] : undefined;
              // Handle `include((patterns, "namespace"))` or `include("app.urls")` or `include(router.urls)`
              let modStr = firstInc ? unquotePyString(firstInc) : null;
              let targetExpr = firstInc?.text ?? "";
              if (!modStr && firstInc?.type === "tuple") {
                const tupleFirst = firstInc.namedChildren.find((c): c is Node => c !== null);
                if (tupleFirst) {
                  modStr = unquotePyString(tupleFirst);
                  targetExpr = tupleFirst.text;
                }
              }
              entries.push({
                routePath,
                targetExpr,
                isInclude: true,
                includeModuleStr: modStr,
                wrapperGuards: [],
                loginNotRequiredWrapper: false,
                startLine: call.startPosition.row + 1,
              });
            } else {
              const unwrapped = unwrapUrlViewWrapper(viewArg);
              entries.push({
                routePath,
                targetExpr: unwrapped.targetExpr,
                isInclude: false,
                includeModuleStr: null,
                wrapperGuards: unwrapped.wrapperGuards,
                loginNotRequiredWrapper: unwrapped.loginNotRequired,
                ...(unwrapped.unresolvedReason
                  ? { wrapperUnresolvedReason: unwrapped.unresolvedReason }
                  : {}),
                startLine: call.startPosition.row + 1,
              });
            }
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
      const localHit = routersByFileVar.get(`${fromFile}::${targetExpr}`);
      if (localHit) return localHit;

      const fileImports = importsByFile.get(fromFile);
      if (!fileImports) return null;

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
      accDeps: ReadonlyArray<{ filePath: string; depRefs: readonly PyDepRef[] }>,
      accDirectGuards: readonly string[],
      inheritedUnparsedMw: boolean,
      visited: Set<string>,
    ): void => {
      const key = `${router.filePath}::${router.varName}`;
      if (visited.has(key)) return;
      const nextVisited = new Set(visited);
      nextVisited.add(key);

      const curPrefix = joinRoutePath(accPrefix, router.prefix);
      const curDeps: Array<{ filePath: string; depRefs: readonly PyDepRef[] }> = [
        ...accDeps,
        ...(router.depRefs.length > 0
          ? [{ filePath: router.filePath, depRefs: router.depRefs }]
          : []),
      ];

      // Check Flask `@router.before_request` hooks on this router/app
      const beforeHooks = flaskBeforeReqByRouterKey.get(key) ?? [];
      const flaskHookGuards = beforeHooks.flatMap((h) => h.guards);
      const hasUnparsedFlaskHook = beforeHooks.some((h) => h.isUnparsed);
      const curDirectGuards = [...accDirectGuards, ...flaskHookGuards];
      const curUnparsedMw =
        inheritedUnparsedMw || router.hasUnparsedMiddleware || hasUnparsedFlaskHook;

      for (const rt of router.routes) {
        const fullPath = normalizeNonJsRouteParams(
          joinRoutePath(curPrefix, rt.path),
        );
        const routeId = `${rt.method} ${fullPath}::${rt.handlerSymbolId}`;

        const allGuards = new Set<string>([...curDirectGuards, ...rt.directGuards]);
        let unresolvedReason: UnresolvedGuardReason | undefined;

        for (const depGroup of curDeps) {
          const resolved = resolveDepRefsAndBareAliases(
            depGroup.filePath,
            depGroup.depRefs,
            [],
          );
          for (const g of resolved.guards) allGuards.add(g);
          if (!unresolvedReason && resolved.unresolvedReason) {
            unresolvedReason = resolved.unresolvedReason;
          }
        }

        const routeResolved = resolveDepRefsAndBareAliases(
          router.filePath,
          rt.depRefs,
          rt.bareTypeRefs,
        );
        for (const g of routeResolved.guards) allGuards.add(g);
        if (!unresolvedReason && routeResolved.unresolvedReason) {
          unresolvedReason = routeResolved.unresolvedReason;
        }

        const sortedGuards = sortUtf8([...allGuards]);
        let guardStatus: RouteGuardStatus = "verified_none";
        let guardUnresolvedReason: UnresolvedGuardReason | undefined;
        if (sortedGuards.length > 0) {
          guardStatus = "resolved";
        } else if (unresolvedReason) {
          guardStatus = "unresolved_dynamic";
          guardUnresolvedReason = unresolvedReason;
        } else if (curUnparsedMw) {
          guardStatus = "unresolved_dynamic";
          guardUnresolvedReason = "global_filter_unparsed";
        }

        entryPoints.push({
          route_id: routeId,
          framework: router.framework,
          method: rt.method,
          path: fullPath,
          file_path: router.filePath,
          handler_symbol_id: rt.handlerSymbolId,
          start_line: rt.startLine,
          middlewares: [],
          guards: sortedGuards,
          guard_status: guardStatus,
          ...(guardUnresolvedReason
            ? { guard_unresolved_reason: guardUnresolvedReason }
            : {}),
          validators: rt.validators,
          body_mode: rt.bodyMode,
        });
      }

      for (const mount of router.mounts) {
        const child = resolveTargetPyRouter(router.filePath, mount.targetExpr);
        if (!child) continue;
        const nextDeps =
          mount.depRefs.length > 0
            ? [...curDeps, { filePath: router.filePath, depRefs: mount.depRefs }]
            : curDeps;
        // Flask `register_blueprint(bp, url_prefix="/override")` overrides `bp.url_prefix` if provided
        if (child.framework === "flask" && mount.prefix !== null) {
          const overridden: PyRouterDecl = { ...child, prefix: "" };
          emitPyRouterTree(
            overridden,
            joinRoutePath(curPrefix, mount.prefix),
            nextDeps,
            curDirectGuards,
            curUnparsedMw,
            nextVisited,
          );
        } else {
          emitPyRouterTree(
            child,
            joinRoutePath(curPrefix, mount.prefix ?? ""),
            nextDeps,
            curDirectGuards,
            curUnparsedMw,
            nextVisited,
          );
        }
      }
    };

    for (const r of allRouters) {
      const key = `${r.filePath}::${r.varName}`;
      if (mountedChildKeys.has(key)) continue;
      emitPyRouterTree(r, "", [], [], false, new Set());
    }

    // Resolve Django `urlpatterns` with recursive `include()` chains & DRF routers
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
    ): { handlerId: string; filePath: string; isUnresolvedImport: boolean } => {
      const cleaned = expr.replace(/\.as_view\(.*\)$/, "").trim();
      const parts = cleaned.split(".");
      const imps = importsByFile.get(urlFile);
      const urlUnres = unresolvedLocalsByFile.get(urlFile);
      const baseIdent = parts[0] ?? cleaned;
      if (urlUnres?.has(baseIdent)) {
        return {
          handlerId: `${urlFile}::${cleaned}`,
          filePath: urlFile,
          isUnresolvedImport: true,
        };
      }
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
            return {
              handlerId: `${modFile}::${symName}`,
              filePath: modFile,
              isUnresolvedImport: false,
            };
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
              isUnresolvedImport: false,
            };
          }
        }
      }
      return {
        handlerId: `${urlFile}::${cleaned}`,
        filePath: urlFile,
        isUnresolvedImport: false,
      };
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
          // Support DRF `include(router.urls)`
          if (e.targetExpr.endsWith(".urls")) {
            const rName = e.targetExpr.slice(0, -".urls".length);
            const drfRegs = drfRoutersByFileVar.get(`${urlFile}::${rName}`) ?? [];
            const incPrefix = joinRoutePath(accPrefix, e.routePath);
            for (const reg of drfRegs) {
              const vs = resolveDjangoHandler(urlFile, reg.viewSetExpr);
              const vsInfo = djangoViewInfoById.get(vs.handlerId);
              const listPath = normalizeNonJsRouteParams(joinRoutePath(incPrefix, reg.prefix));
              const detailPath = normalizeNonJsRouteParams(
                joinRoutePath(listPath, "{pk}"),
              );
              const pairs: Array<{ method: string; p: string }> = [
                { method: "GET", p: listPath },
                { method: "POST", p: listPath },
                { method: "GET", p: detailPath },
                { method: "PUT", p: detailPath },
                { method: "PATCH", p: detailPath },
                { method: "DELETE", p: detailPath },
              ];
              for (const item of pairs) {
                const effGuards = new Set<string>(vsInfo?.guards ?? []);
                if (
                  !vsInfo?.explicitAllowAny &&
                  djangoSettings.drfDefaultPermissions.length > 0
                ) {
                  for (const g of djangoSettings.drfDefaultPermissions) {
                    effGuards.add(`permission_classes:${g}`);
                  }
                }
                const sorted = sortUtf8([...effGuards]);
                let gStatus: RouteGuardStatus = "verified_none";
                let gReason: UnresolvedGuardReason | undefined;
                if (sorted.length > 0) gStatus = "resolved";
                else if (vs.isUnresolvedImport) {
                  gStatus = "unresolved_dynamic";
                  gReason = "unresolved_import";
                } else if (vsInfo?.unresolvedReason) {
                  gStatus = "unresolved_dynamic";
                  gReason = vsInfo.unresolvedReason;
                } else if (
                  !vsInfo?.explicitAllowAny &&
                  djangoSettings.unparsedMiddlewares.length > 0
                ) {
                  gStatus = "unresolved_dynamic";
                  gReason = "global_filter_unparsed";
                }
                entryPoints.push({
                  route_id: `${item.method} ${item.p}::${vs.handlerId}`,
                  framework: "django",
                  method: item.method,
                  path: item.p,
                  file_path: vs.filePath,
                  handler_symbol_id: vs.handlerId,
                  start_line: reg.startLine,
                  middlewares: [],
                  guards: sorted,
                  guard_status: gStatus,
                  ...(gReason ? { guard_unresolved_reason: gReason } : {}),
                  validators: [],
                  body_mode:
                    item.method === "POST" || item.method === "PUT" || item.method === "PATCH"
                      ? (vsInfo?.bodyMode && vsInfo.bodyMode !== "none" ? vsInfo.bodyMode : "json")
                      : "none",
                });
              }
            }
            continue;
          }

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
        const viewInfo = djangoViewInfoById.get(resolved.handlerId);

        const effGuards = new Set<string>([
          ...(viewInfo?.guards ?? []),
          ...e.wrapperGuards,
        ]);
        const isOptedOut =
          e.loginNotRequiredWrapper ||
          (viewInfo?.loginNotRequired ?? false) ||
          (viewInfo?.explicitAllowAny ?? false);

        if (
          viewInfo?.isDrfView &&
          !viewInfo.explicitAllowAny &&
          djangoSettings.drfDefaultPermissions.length > 0
        ) {
          for (const g of djangoSettings.drfDefaultPermissions) {
            effGuards.add(`permission_classes:${g}`);
          }
        }
        if (djangoSettings.hasLoginRequiredMiddleware && !isOptedOut) {
          effGuards.add("LoginRequiredMiddleware");
        }

        const sortedGuards = sortUtf8([...effGuards]);
        let guardStatus: RouteGuardStatus = "verified_none";
        let guardUnresolvedReason: UnresolvedGuardReason | undefined;
        if (sortedGuards.length > 0) {
          guardStatus = "resolved";
        } else if (resolved.isUnresolvedImport) {
          guardStatus = "unresolved_dynamic";
          guardUnresolvedReason = "unresolved_import";
        } else if (e.wrapperUnresolvedReason) {
          guardStatus = "unresolved_dynamic";
          guardUnresolvedReason = e.wrapperUnresolvedReason;
        } else if (viewInfo?.unresolvedReason) {
          guardStatus = "unresolved_dynamic";
          guardUnresolvedReason = viewInfo.unresolvedReason;
        } else if (!isOptedOut && djangoSettings.unparsedMiddlewares.length > 0) {
          guardStatus = "unresolved_dynamic";
          guardUnresolvedReason = "global_filter_unparsed";
        }

        entryPoints.push({
          route_id: `ANY ${fullPath}::${resolved.handlerId}`,
          framework: "django",
          method: "ANY",
          path: fullPath,
          file_path: resolved.filePath,
          handler_symbol_id: resolved.handlerId,
          start_line: e.startLine,
          middlewares: [],
          guards: sortedGuards,
          guard_status: guardStatus,
          ...(guardUnresolvedReason
            ? { guard_unresolved_reason: guardUnresolvedReason }
            : {}),
          validators: [],
          body_mode: viewInfo?.bodyMode ?? "none",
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
        for (const d of direct) {
          addDirectForDir(rootDir, d.name);
          reqPinnedDeps.push({ name: d.name, version: d.version });
        }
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
          reqPinnedDeps.push({ name: r.name, version: r.version ?? "*" });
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
