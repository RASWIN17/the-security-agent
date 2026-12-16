import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type { SqlColumn } from "../extractors/data.js";
import type { RouteEntryPoint, RouteGuardStatus, UnresolvedGuardReason } from "../extractors/routes.js";
import { buildAstSkeleton, type ExtractedCallSite } from "../extractors/symbols.js";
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
  type SymbolAuthFact,
} from "./adapter.js";
import {
  extractRubyArgsAndKwargs,
  extractRubyControllersAndRelations,
  extractRubyListArg,
  inferZeitwerkNamespace,
  isRubyBuiltInAuthCallback,
  routeKeyToConstName,
  RUBY_KNOWN_EXTERNAL_BASE_CLASSES,
  RUBY_SAFE_FRAMEWORK_CALLBACKS,
  unquoteRubyNodeText,
  type ParsedRubyControllerOrConcern,
  type RubyCallbackRule,
} from "./ruby-helpers.js";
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

const RUBY_MODEL_READ_METHODS = new Set([
  "find",
  "find_by",
  "find_by!",
  "where",
  "all",
  "first",
  "last",
  "pluck",
  "exists?",
]);

const RUBY_MODEL_WRITE_METHODS = new Set([
  "create",
  "create!",
  "update",
  "update!",
  "destroy",
  "destroy_all",
  "delete_all",
  "insert_all",
  "upsert",
  "upsert_all",
]);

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
  let cur: Node | null =
    node.type === "method" || node.type === "singleton_method"
      ? node
      : node.parent;
  while (cur) {
    if (
      cur.type === "method" ||
      cur.type === "singleton_method" ||
      cur.type === "class" ||
      cur.type === "module"
    ) {
      const n = cur.childForFieldName("name")?.text?.replace(/^::/, "");
      if (n) {
        if ((cur.type === "class" || cur.type === "module") && parts.length > 0) {
          // Class/module containers join with `::`; the trailing method joins with `.`
          parts[0] = `${n}::${parts[0]!}`;
        } else {
          parts.unshift(n);
        }
      }
    }
    cur = cur.parent;
  }
  if (parts.length === 0) return `${filePath}::<module>`;
  if (parts.length === 1) return `${filePath}::${parts[0]!}`;
  const last = parts.pop()!;
  return `${filePath}::${parts.join("::")}.${last}`;
}

function findContainerQualifiedName(node: Node): string {
  const stack: string[] = [];
  let cur: Node | null = node;
  while (cur) {
    if (cur.type === "class" || cur.type === "module") {
      const n = cur.childForFieldName("name")?.text?.replace(/^::/, "");
      if (n) stack.unshift(n);
    }
    cur = cur.parent;
  }
  return stack.join("::");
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
 * - Cross-file symbols: Zeitwerk `namespace_decl`, controller inheritance & `ActiveSupport::Concern` mixins,
 *   ordered `before_action` / `prepend_before_action` / `skip_before_action` / `after_action` stacks,
 *   `only:` / `except:` / `if:` / `unless:`, Pundit class-level `after_action :verify_authorized`,
 *   Devise/DeviseTokenAuth callbacks & custom helper `symbol_auth_facts`, and tri-state `guard_status`
 * - Routes (`config/routes.rb` & `config/routes/*.rb`): `namespace`/`scope`/`constraints`/`if`,
 *   `resources`/`resource` with `only:`/`except:`/`param:`/`member`/`collection`/`on:`
 * - SQL/ORM: ActiveRecord models (`ApplicationRecord`, `self.table_name`, model CRUD), `db/schema.rb` `create_table`, raw SQL
 * - Env vars: `ENV[...]`, `ENV.fetch(...)`
 * - Outbound HTTP (`Net::HTTP`, `Faraday`, `HTTParty`, `RestClient`), `ActiveStorage`/multipart, `ActionCable`/`text/event-stream`
 */
export class RubyLanguageAdapter implements LanguageAdapter {
  public readonly id = "ruby";
  public readonly languages = ["ruby"] as const;
  public readonly extensions = [".rb", ".rake", ".gemspec"] as const;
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

    // 0. Namespace, imports, type relations & auth helper facts
    const zwNs = inferZeitwerkNamespace(filePath);
    if (zwNs) {
      res.namespace_decl = {
        package_or_namespace: zwNs,
        autoload_convention: "zeitwerk",
      };
    }

    const ctrlAndRel = extractRubyControllersAndRelations(root, filePath);
    if (ctrlAndRel.imports.length > 0) res.imports = ctrlAndRel.imports;
    if (ctrlAndRel.typeRelations.length > 0) res.type_relations = ctrlAndRel.typeRelations;
    if (ctrlAndRel.authFacts.length > 0) res.symbol_auth_facts = ctrlAndRel.authFacts;

    // 1. Classes, modules, methods & ActiveRecord models
    let hasInlineNamespace = false;
    for (const cls of root.descendantsOfType(["class", "module"])) {
      if (!cls) continue;
      const qualClsName = findContainerQualifiedName(cls);
      const clsName = cls.childForFieldName("name")?.text?.replace(/^::/, "");
      if (!clsName || !qualClsName) continue;
      if (clsName.includes("::") || cls.parent?.type === "module") {
        hasInlineNamespace = true;
      }
      const skel = buildAstSkeleton(cls, source);
      res.symbols.push({
        symbol_id: `${filePath}::${qualClsName}`,
        name: clsName.split("::").pop() ?? clsName,
        qualified_name: qualClsName,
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
            const tbl = rhs ? unquoteRubyNodeText(rhs) : null;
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

    if (hasInlineNamespace && res.namespace_decl) {
      // Inline module/Api::V1 prefix is already baked into `qualified_name`
      delete res.namespace_decl;
    }

    for (const m of root.descendantsOfType(["method", "singleton_method"])) {
      if (!m) continue;
      const mName = m.childForFieldName("name")?.text;
      if (!mName) continue;
      const symId = findEnclosingRubySymbolId(m, filePath);
      const skel = buildAstSkeleton(m, source);
      res.symbols.push({
        symbol_id: symId,
        name: mName,
        qualified_name: symId.slice(filePath.length + 2),
        kind: symId.includes(".") ? "method" : "function",
        start_line: m.startPosition.row + 1,
        end_line: m.endPosition.row + 1,
        start_col: m.startPosition.column,
        exported: true,
        decorators: [],
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });
    }

    // 2. Ruby calls: call_sites, schema.rb, ENV, HTTP, ActiveRecord CRUD, ActiveStorage, ActionCable
    const callSites: ExtractedCallSite[] = [];
    const callDedup = new Set<string>();
    const addCallSite = (
      callerId: string,
      callee: string,
      receiver: string | null,
      property: string | null,
      node: Node,
      isNew = false,
    ): void => {
      const k = `${callerId}\0${callee}\0${node.startPosition.row}`;
      if (callDedup.has(k)) return;
      callDedup.add(k);
      callSites.push({
        callee,
        receiver,
        property,
        enclosing_symbol_id: callerId,
        is_new: isNew,
        start_line: node.startPosition.row + 1,
        start_col: node.startPosition.column,
      });
    };

    const isControllerOrAppFile = !filePath.endsWith("routes.rb") && !filePath.includes("routes/");

    for (const call of root.descendantsOfType("call")) {
      if (!call) continue;
      const mName = call.childForFieldName("method")?.text ?? "";
      const recvNode = call.childForFieldName("receiver");
      const recv = recvNode?.text ?? "";
      const argsNode = call.childForFieldName("arguments");
      const blockNode = call.childForFieldName("block");
      const startLine = call.startPosition.row + 1;
      const enclosing = findEnclosingRubySymbolId(call, filePath);

      if (isControllerOrAppFile && mName && enclosing && !enclosing.endsWith("::<module>")) {
        if (!recv) {
          addCallSite(enclosing, mName, null, null, call);
        } else if (recv === "self" || /^[A-Z][A-Za-z0-9_:]*$/.test(recv)) {
          addCallSite(
            enclosing,
            `${recv}.${mName}`,
            recv === "self" ? "self" : recv,
            mName,
            call,
            mName === "new",
          );
        } else if (mName !== "[]") {
          addCallSite(enclosing, `${recv}.${mName}`, recv, mName, call);
        }
      }

      // `db/schema.rb`: `create_table "orders" do |t| ... end`
      if (mName === "create_table" && argsNode) {
        const { posArgs } = extractRubyArgsAndKwargs(argsNode);
        const tblName = posArgs[0] ? unquoteRubyNodeText(posArgs[0]) : null;
        if (tblName) {
          const cols: SqlColumn[] = [];
          const body = blockNode?.childForFieldName("body");
          if (body) {
            for (const tCall of body.descendantsOfType("call")) {
              if (!tCall) continue;
              const tRecv = tCall.childForFieldName("receiver")?.text;
              const tType = tCall.childForFieldName("method")?.text ?? "";
              if (tRecv !== "t" || tType === "index" || tType === "timestamps") continue;
              const tArgs = extractRubyArgsAndKwargs(tCall.childForFieldName("arguments"));
              const colName = tArgs.posArgs[0]
                ? unquoteRubyNodeText(tArgs.posArgs[0])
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

      // `ENV.fetch("KEY")` / `ENV[...]`
      if (recv === "ENV" && (mName === "fetch" || mName === "[]")) {
        const { posArgs } = extractRubyArgsAndKwargs(argsNode);
        const first = posArgs[0];
        if (first) {
          const key = unquoteRubyNodeText(first);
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
        (mName === "mount" && call.text.includes("ActionCable")) ||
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

      // ActiveRecord Model CRUD (`Account.find_by`, `Order.create!`, ...)
      if (
        /^[A-Z][A-Za-z0-9_]*$/.test(recv) &&
        recv !== "ENV" &&
        recv !== "Rails" &&
        recv !== "ActiveRecord" &&
        recv !== "ActionController"
      ) {
        const tblTarget = `${toSnakeCase(recv)}s`;
        if (RUBY_MODEL_WRITE_METHODS.has(mName)) {
          res.directDbOperations.push({
            symbol_id: enclosing,
            file_path: filePath,
            orm: "activerecord",
            operation: "write",
            target: tblTarget,
            start_line: startLine,
          });
        } else if (RUBY_MODEL_READ_METHODS.has(mName)) {
          res.directDbOperations.push({
            symbol_id: enclosing,
            file_path: filePath,
            orm: "activerecord",
            operation: "read",
            target: tblTarget,
            start_line: startLine,
          });
        }
      }

      // Raw SQL (`execute`, `exec_query`, `find_by_sql`)
      if (mName === "execute" || mName === "exec_query" || mName === "find_by_sql") {
        const { posArgs } = extractRubyArgsAndKwargs(argsNode);
        const rawSql = posArgs[0] ? unquoteRubyNodeText(posArgs[0]) : null;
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

    res.call_sites = callSites;

    // 3. `ENV["KEY"]` element_reference (static & dynamic)
    for (const el of root.descendantsOfType("element_reference")) {
      if (!el) continue;
      const obj = el.childForFieldName("object");
      if (obj?.text !== "ENV") continue;
      const idx = el.namedChildren.find((c): c is Node => c !== null && c.id !== obj.id);
      if (!idx) continue;
      const key = unquoteRubyNodeText(idx);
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
      const val = unquoteRubyNodeText(s);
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

  public extractWorkspaceRoutes(
    files: readonly AdapterWorkspaceFile[],
    _repoFiles?: readonly RepoFileInput[],
    context?: AdapterWorkspaceContext,
  ): RouteEntryPoint[] {
    const symbolIndex = context?.symbolIndex;
    const configGuardNames = new Set(
      (context?.config?.auth_guards ?? []).map((g) => g.name),
    );

    const ctrlByQualified = new Map<string, ParsedRubyControllerOrConcern>();
    const ctrlByRouteKey = new Map<string, ParsedRubyControllerOrConcern>();
    const ctrlBySymbolId = new Map<string, ParsedRubyControllerOrConcern>();
    const authFactsByMethodName = new Map<string, SymbolAuthFact[]>();
    const routeFilesByName = new Map<string, AdapterWorkspaceFile>();

    for (const file of files) {
      if (file.path === "config/routes.rb" || /\/config\/routes\.rb$/.test(file.path)) {
        routeFilesByName.set("routes.rb", file);
      } else if (/config\/routes\/([^/]+)\.rb$/.test(file.path)) {
        const m = /config\/routes\/([^/]+)\.rb$/.exec(file.path);
        if (m && m[1]) routeFilesByName.set(m[1], file);
      }

      const parsed = extractRubyControllersAndRelations(file.tree.rootNode, file.path);
      for (const c of parsed.controllers) {
        ctrlByQualified.set(c.qualifiedName, c);
        ctrlBySymbolId.set(c.symbolId, c);
        if (c.controllerRouteKey && !c.isModuleOrConcern) {
          ctrlByRouteKey.set(c.controllerRouteKey, c);
        }
      }
      for (const f of parsed.authFacts) {
        const mLeaf = f.symbol_id.split("::").pop()?.split(".").pop() ?? "";
        if (mLeaf) {
          const list = authFactsByMethodName.get(mLeaf) ?? [];
          list.push(f);
          authFactsByMethodName.set(mLeaf, list);
        }
      }
    }

    const resolveControllerRef = (
      routeKey: string,
    ): ParsedRubyControllerOrConcern | null => {
      const clean = routeKey.replace(/^\/+|\/+$/g, "");
      const direct = ctrlByRouteKey.get(clean);
      if (direct) return direct;
      const constName = routeKeyToConstName(clean);
      return ctrlByQualified.get(constName) ?? null;
    };

    const evaluateControllerAction = (
      ctrl: ParsedRubyControllerOrConcern | null,
      actionName: string,
    ): {
      middlewares: string[];
      guards: string[];
      guardStatus: RouteGuardStatus;
      unresolvedReason?: UnresolvedGuardReason;
      bodyMode: "json" | "multipart" | "none";
    } => {
      if (!ctrl) {
        return {
          middlewares: [],
          guards: [],
          guardStatus: "unresolved_dynamic",
          unresolvedReason: "unresolved_superclass_or_concern",
          bodyMode: "none",
        };
      }

      // Build inheritance + concern chain in base-to-leaf order
      const chainContainers: ParsedRubyControllerOrConcern[] = [];
      const seenSymIds = new Set<string>();
      let unresolvedAncestor = false;

      if (symbolIndex) {
        const chain = symbolIndex.resolveInheritanceChain(ctrl.symbolId);
        // `resolveInheritanceChain` performs BFS from leaf (`ancestors` goes parent -> grandparent).
        // Reverse `ancestors` so base classes / concerns precede child subclasses.
        for (const anc of [...chain.ancestors].reverse()) {
          const ancObj = ctrlBySymbolId.get(anc.symbol_id);
          if (ancObj && !seenSymIds.has(ancObj.symbolId)) {
            seenSymIds.add(ancObj.symbolId);
            chainContainers.push(ancObj);
          }
        }
        if (chain.has_unresolved_ancestor) {
          const nonFrameworkMissing = chain.unresolved_refs.filter((r) => {
            if (RUBY_KNOWN_EXTERNAL_BASE_CLASSES.has(r)) return false;
            if (
              r.startsWith("ActionController::") ||
              r.startsWith("ActiveSupport::") ||
              r.startsWith("Devise::") ||
              r.startsWith("DeviseTokenAuth::")
            ) {
              return false;
            }
            return true;
          });
          if (nonFrameworkMissing.length > 0) {
            unresolvedAncestor = true;
          }
        }
      }

      if (!seenSymIds.has(ctrl.symbolId)) {
        chainContainers.push(ctrl);
      }

      // Maintain ordered active callback list across inheritance + concerns (`before` / `prepend_before` / `after`)
      interface ActiveRuleEntry {
        token: string;
        ifCond: string | null;
        unlessCond: string | null;
      }

      const activeCallbacks: ActiveRuleEntry[] = [];
      let hasDynamicCallback = false;
      let hasDynamicSkip = false;

      const matchesScope = (rule: RubyCallbackRule): boolean => {
        if (rule.only && !rule.only.has(actionName)) return false;
        if (rule.except && rule.except.has(actionName)) return false;
        return true;
      };

      const isConditionDeviseSkip = (cond: string | null): boolean =>
        cond === "devise_controller?";

      const isCallbackAuth = (tok: string): boolean => {
        if (RUBY_SAFE_FRAMEWORK_CALLBACKS.has(tok)) return false;
        if (isRubyBuiltInAuthCallback(tok) || configGuardNames.has(tok)) return true;

        // Check `symbol_auth_facts` on this controller, ancestors, concerns, or helper modules
        const containerFacts = [
          ...chainContainers.map((c) => `${c.symbolId}.${tok}`),
          ...(authFactsByMethodName.get(tok) ?? []).map((f) => f.symbol_id),
        ];
        for (const sid of containerFacts) {
          const facts = authFactsByMethodName.get(tok);
          if (
            facts?.some(
              (f) => f.symbol_id === sid && f.has_cred_read && f.has_unauth_outcome,
            )
          ) {
            return true;
          }
        }
        if (symbolIndex) {
          for (const c of [...chainContainers].reverse()) {
            const role = symbolIndex.classifyDependencyAuthRole(
              c.filePath,
              `${c.qualifiedName}.${tok}`,
            );
            if (role.role === "auth_guard") return true;
          }
          const matching = authFactsByMethodName.get(tok) ?? [];
          for (const f of matching) {
            const parts = f.symbol_id.split("::");
            const fPath = parts[0] ?? ctrl.filePath;
            const ref = parts[1] ?? tok;
            const role = symbolIndex.classifyDependencyAuthRole(fPath, ref);
            if (role.role === "auth_guard") return true;
          }
        }
        return false;
      };

      for (const container of chainContainers) {
        for (const rule of container.callbacks) {
          if (!matchesScope(rule)) continue;

          if (rule.kind === "skip_before" || rule.kind === "skip_after") {
            const hasCond = Boolean(rule.ifCond || rule.unlessCond);
            for (const tok of rule.tokens) {
              if (hasCond) {
                // If an active auth guard is skipped conditionally (`skip_before_action :authenticate!, if: ...`),
                // conservatively flag unless another unconditional guard remains active.
                if (isCallbackAuth(tok)) {
                  hasDynamicSkip = true;
                }
              } else {
                for (let i = activeCallbacks.length - 1; i >= 0; i--) {
                  if (activeCallbacks[i]!.token === tok) {
                    activeCallbacks.splice(i, 1);
                  }
                }
              }
            }
            continue;
          }

          // `unless: :devise_controller?` evaluates statically against controller kind
          if (isConditionDeviseSkip(rule.unlessCond)) {
            if (ctrl.isDeviseController) continue;
            // On non-Devise controllers `:devise_controller?` is false -> callback runs unconditionally
          }

          if (rule.isLambda && rule.tokens.length === 0) {
            hasDynamicCallback = true;
            continue;
          }

          const effectiveIf =
            isConditionDeviseSkip(rule.unlessCond) ? rule.ifCond : rule.ifCond;
          const effectiveUnless =
            isConditionDeviseSkip(rule.unlessCond) ? null : rule.unlessCond;

          const entries: ActiveRuleEntry[] = rule.tokens.map((tok) => ({
            token: tok,
            ifCond: effectiveIf,
            unlessCond: effectiveUnless,
          }));

          if (rule.kind === "prepend_before") {
            activeCallbacks.unshift(...entries);
          } else {
            activeCallbacks.push(...entries);
          }
        }
      }

      const middlewares = sortUtf8([...new Set(activeCallbacks.map((a) => a.token))]);
      const guards = new Set<string>();
      const conditionalAuthRules: ActiveRuleEntry[] = [];

      for (const entry of activeCallbacks) {
        if (!isCallbackAuth(entry.token)) continue;
        if (!entry.ifCond && !entry.unlessCond) {
          guards.add(entry.token);
        } else {
          conditionalAuthRules.push(entry);
        }
      }

      // Check paired boolean partition (`if: :pred` AND `unless: :pred`) across auth rules
      const ifPreds = new Map<string, ActiveRuleEntry[]>();
      const unlessPreds = new Map<string, ActiveRuleEntry[]>();
      for (const r of conditionalAuthRules) {
        if (r.ifCond && !r.unlessCond) {
          const list = ifPreds.get(r.ifCond) ?? [];
          list.push(r);
          ifPreds.set(r.ifCond, list);
        } else if (r.unlessCond && !r.ifCond) {
          const list = unlessPreds.get(r.unlessCond) ?? [];
          list.push(r);
          unlessPreds.set(r.unlessCond, list);
        }
      }
      let hasUncomplementedConditionalAuth = false;
      for (const r of conditionalAuthRules) {
        if (r.ifCond && !r.unlessCond && unlessPreds.has(r.ifCond)) {
          guards.add(r.token);
        } else if (r.unlessCond && !r.ifCond && ifPreds.has(r.unlessCond)) {
          guards.add(r.token);
        } else {
          hasUncomplementedConditionalAuth = true;
        }
      }

      // Also inspect ONLY this specific action's own body calls for inline auth/Pundit calls
      // (e.g., `def update; check_admin_authorization?; ...` or `authorize(@item)`)
      const ownBodyCalls = ctrl.methodBodyCalls.get(actionName);
      if (ownBodyCalls) {
        for (const cName of ownBodyCalls) {
          if (
            cName === "authorize" ||
            cName === "authenticate_user!" ||
            cName === "authenticate_access_token!" ||
            cName === "doorkeeper_authorize!" ||
            cName === "check_admin_authorization?" ||
            configGuardNames.has(cName)
          ) {
            guards.add(cName);
          } else {
            const factHits = authFactsByMethodName.get(cName);
            if (factHits?.some((f) => f.has_cred_read && f.has_unauth_outcome)) {
              guards.add(cName);
            }
          }
        }
      }

      const sortedGuards = sortUtf8([...guards]);
      let guardStatus: RouteGuardStatus = "verified_none";
      let unresolvedReason: UnresolvedGuardReason | undefined;

      if (sortedGuards.length > 0 && !hasDynamicSkip) {
        guardStatus = "resolved";
      } else if (
        hasDynamicCallback ||
        hasDynamicSkip ||
        hasUncomplementedConditionalAuth
      ) {
        guardStatus = "unresolved_dynamic";
        unresolvedReason = "dynamic_wrapper_or_middleware";
      } else if (unresolvedAncestor) {
        guardStatus = "unresolved_dynamic";
        unresolvedReason = "unresolved_superclass_or_concern";
      }

      const isMultipart = ctrl.methodMultipart.get(actionName) ?? false;
      const isJson = ctrl.methodParams.get(actionName) ?? false;

      return {
        middlewares,
        guards: sortedGuards,
        guardStatus,
        ...(unresolvedReason ? { unresolvedReason } : {}),
        bodyMode: isMultipart ? "multipart" : isJson ? "json" : "none",
      };
    };

    const entryPointMap = new Map<string, RouteEntryPoint>();
    const pushEntry = (ep: RouteEntryPoint): void => {
      if (!entryPointMap.has(ep.route_id)) {
        entryPointMap.set(ep.route_id, ep);
      }
    };

    const visitedRouteFiles = new Set<string>();

    const walkRailsBlock = (
      routeFilePath: string,
      bodyNode: Node,
      accPrefix: string,
      accNamespace: string[],
      activeResourceController: string | null,
      activeMemberPrefix: string | null,
      activeCollectionPrefix: string | null,
    ): void => {
      const recurseContainer = (node: Node): void => {
        for (const child of node.namedChildren) {
          if (!child) continue;
          if (
            child.type === "then" ||
            child.type === "else" ||
            child.type === "elsif" ||
            child.type === "body_statement" ||
            child.type === "when"
          ) {
            walkRailsBlock(
              routeFilePath,
              child,
              accPrefix,
              accNamespace,
              activeResourceController,
              activeMemberPrefix,
              activeCollectionPrefix,
            );
          } else if (child.type === "if" || child.type === "unless" || child.type === "case") {
            recurseContainer(child);
          }
        }
      };

      const emitRailsEndpoint = (
        method: string,
        fullPathRaw: string,
        controllerRouteKey: string,
        actionName: string,
        line: number,
      ): void => {
        const cleanFullPath = normalizeNonJsRouteParams(fullPathRaw);
        const ctrl = resolveControllerRef(controllerRouteKey);
        const evalRes = evaluateControllerAction(ctrl, actionName);
        const handlerId = ctrl
          ? `${ctrl.filePath}::${ctrl.qualifiedName}.${actionName}`
          : `${routeFilePath}::${controllerRouteKey}#${actionName}`;
        const fileForRoute = ctrl?.filePath ?? routeFilePath;

        pushEntry({
          route_id: `${method} ${cleanFullPath}::${handlerId}`,
          framework: "rails",
          method,
          path: cleanFullPath,
          file_path: fileForRoute,
          handler_symbol_id: handlerId,
          start_line: line,
          middlewares: evalRes.middlewares,
          guards: evalRes.guards,
          guard_status: evalRes.guardStatus,
          ...(evalRes.unresolvedReason
            ? { guard_unresolved_reason: evalRes.unresolvedReason }
            : {}),
          validators: [],
          body_mode: evalRes.bodyMode,
        });
      };

      for (const stmt of bodyNode.namedChildren) {
        if (!stmt) continue;
        if (stmt.type === "if" || stmt.type === "unless" || stmt.type === "case") {
          recurseContainer(stmt);
          continue;
        }
        if (stmt.type === "then" || stmt.type === "else" || stmt.type === "elsif" || stmt.type === "body_statement") {
          walkRailsBlock(
            routeFilePath,
            stmt,
            accPrefix,
            accNamespace,
            activeResourceController,
            activeMemberPrefix,
            activeCollectionPrefix,
          );
          continue;
        }
        if (stmt.type !== "call") continue;

        const methodName = stmt.childForFieldName("method")?.text ?? "";
        const argsNode = stmt.childForFieldName("arguments");
        const blockNode = stmt.childForFieldName("block") ?? stmt.childForFieldName("do_block");
        const blockBody = blockNode?.childForFieldName("body") ?? null;
        const { posArgs, pairs } = extractRubyArgsAndKwargs(argsNode);
        const startLine = stmt.startPosition.row + 1;

        if (methodName === "draw" && posArgs[0]) {
          const subName = unquoteRubyNodeText(posArgs[0]);
          const subFile = subName ? routeFilesByName.get(subName) : undefined;
          if (subFile && !visitedRouteFiles.has(subFile.path)) {
            visitedRouteFiles.add(subFile.path);
            walkRailsBlock(
              subFile.path,
              subFile.tree.rootNode,
              accPrefix,
              accNamespace,
              activeResourceController,
              activeMemberPrefix,
              activeCollectionPrefix,
            );
          }
          continue;
        }

        if (methodName === "namespace" && blockBody) {
          const nsName = posArgs[0] ? unquoteRubyNodeText(posArgs[0]) : null;
          if (nsName) {
            const pathOverride = pairs.get("path")
              ? unquoteRubyNodeText(pairs.get("path")!)
              : null;
            const modOverride = pairs.get("module")
              ? unquoteRubyNodeText(pairs.get("module")!)
              : null;
            const nextPrefix = joinRoutePath(accPrefix, pathOverride ?? nsName);
            walkRailsBlock(
              routeFilePath,
              blockBody,
              nextPrefix,
              [...accNamespace, modOverride ?? nsName],
              null,
              null,
              null,
            );
          }
          continue;
        }

        if (methodName === "scope" && blockBody) {
          const scopeStr =
            (posArgs[0] ? unquoteRubyNodeText(posArgs[0]) : null) ??
            (pairs.get("path") ? unquoteRubyNodeText(pairs.get("path")!) : null) ??
            "";
          const modName = pairs.get("module")
            ? unquoteRubyNodeText(pairs.get("module")!)
            : null;
          const nextPrefix = scopeStr ? joinRoutePath(accPrefix, scopeStr) : accPrefix;
          walkRailsBlock(
            routeFilePath,
            blockBody,
            nextPrefix,
            modName ? [...accNamespace, modName] : accNamespace,
            null,
            null,
            null,
          );
          continue;
        }

        if ((methodName === "constraints" || methodName === "defaults") && blockBody) {
          walkRailsBlock(
            routeFilePath,
            blockBody,
            accPrefix,
            accNamespace,
            activeResourceController,
            activeMemberPrefix,
            activeCollectionPrefix,
          );
          continue;
        }

        if (methodName === "member" && blockBody && activeResourceController) {
          walkRailsBlock(
            routeFilePath,
            blockBody,
            activeMemberPrefix ?? accPrefix,
            accNamespace,
            activeResourceController,
            activeMemberPrefix,
            activeCollectionPrefix,
          );
          continue;
        }

        if (methodName === "collection" && blockBody && activeResourceController) {
          walkRailsBlock(
            routeFilePath,
            blockBody,
            activeCollectionPrefix ?? accPrefix,
            accNamespace,
            activeResourceController,
            activeMemberPrefix,
            activeCollectionPrefix,
          );
          continue;
        }

        if (methodName === "concern" && blockBody) {
          // `concern :foo do ... end` is only realized via `concerns :foo`, skip direct emit
          continue;
        }

        if ((methodName === "resources" || methodName === "resource") && posArgs.length > 0) {
          const isPlural = methodName === "resources";
          const onlyList = extractRubyListArg(pairs.get("only"));
          const exceptList = extractRubyListArg(pairs.get("except"));
          const onlySet = onlyList.length > 0 ? new Set(onlyList) : null;
          const exceptSet = exceptList.length > 0 ? new Set(exceptList) : null;
          const pathOverride = pairs.get("path")
            ? unquoteRubyNodeText(pairs.get("path")!)
            : null;
          const ctrlOverride = pairs.get("controller")
            ? unquoteRubyNodeText(pairs.get("controller")!)
            : null;
          const modOverride = pairs.get("module")
            ? unquoteRubyNodeText(pairs.get("module")!)
            : null;
          const paramOverride = pairs.get("param")
            ? unquoteRubyNodeText(pairs.get("param")!)?.replace(/^:/, "") ?? null
            : null;

          const specs = isPlural
            ? RAILS_PLURAL_RESOURCE_ACTIONS
            : RAILS_SINGULAR_RESOURCE_ACTIONS;

          for (const resArg of posArgs) {
            const resName = unquoteRubyNodeText(resArg);
            if (!resName) continue;
            const basePath = joinRoutePath(accPrefix, pathOverride ?? resName);
            const ctrlNs = modOverride ? [...accNamespace, modOverride] : accNamespace;
            const ctrlKey = ctrlOverride
              ? (ctrlOverride.includes("/") ? ctrlOverride : [...ctrlNs, ctrlOverride].join("/"))
              : [...ctrlNs, resName].join("/");

            for (const spec of specs) {
              if (onlySet && !onlySet.has(spec.action)) continue;
              if (exceptSet && exceptSet.has(spec.action)) continue;
              const suffix = paramOverride
                ? spec.suffix.replace("{id}", `{${paramOverride}}`)
                : spec.suffix;
              const fullPath = joinRoutePath(basePath, suffix);
              emitRailsEndpoint(spec.method, fullPath, ctrlKey, spec.action, startLine);
            }

            if (blockBody) {
              const idSeg = paramOverride ?? `${singularizeSimple(resName)}_id`;
              const nestedPrefix = isPlural ? joinRoutePath(basePath, `{${idSeg}}`) : basePath;
              const ownMemberPrefix = isPlural
                ? joinRoutePath(basePath, `{${paramOverride ?? "id"}}`)
                : basePath;
              walkRailsBlock(
                routeFilePath,
                blockBody,
                nestedPrefix,
                accNamespace,
                ctrlKey,
                ownMemberPrefix,
                basePath,
              );
            }
          }
          continue;
        }

        if (methodName === "mount_devise_token_auth_for" || methodName === "devise_for") {
          const atPath =
            (pairs.get("at") ? unquoteRubyNodeText(pairs.get("at")!) : null) ??
            (posArgs[0] ? unquoteRubyNodeText(posArgs[0]) : "auth") ??
            "auth";
          const mountPrefix = joinRoutePath(accPrefix, atPath);
          const ctrlsNode = pairs.get("controllers");
          const ctrlOverrides = new Map<string, string>();
          if (ctrlsNode?.type === "hash") {
            for (const p of ctrlsNode.namedChildren) {
              if (!p || p.type !== "pair") continue;
              const k = p.childForFieldName("key") ? unquoteRubyNodeText(p.childForFieldName("key")!) : null;
              const v = p.childForFieldName("value") ? unquoteRubyNodeText(p.childForFieldName("value")!) : null;
              if (k && v) ctrlOverrides.set(k, v);
            }
          }
          const deviseSpecs: Array<{ m: string; sub: string; ctrlKey: string; act: string }> = [
            { m: "POST", sub: "sign_in", ctrlKey: ctrlOverrides.get("sessions") ?? "devise/sessions", act: "create" },
            { m: "DELETE", sub: "sign_out", ctrlKey: ctrlOverrides.get("sessions") ?? "devise/sessions", act: "destroy" },
            { m: "POST", sub: "password", ctrlKey: ctrlOverrides.get("passwords") ?? "devise/passwords", act: "create" },
            { m: "PUT", sub: "password", ctrlKey: ctrlOverrides.get("passwords") ?? "devise/passwords", act: "update" },
            { m: "GET", sub: "confirmation", ctrlKey: ctrlOverrides.get("confirmations") ?? "devise/confirmations", act: "show" },
          ];
          for (const ds of deviseSpecs) {
            emitRailsEndpoint(ds.m, joinRoutePath(mountPrefix, ds.sub), ds.ctrlKey, ds.act, startLine);
          }
          continue;
        }

        if (methodName === "root") {
          let toTarget =
            (pairs.get("to") ? unquoteRubyNodeText(pairs.get("to")!) : null) ??
            (posArgs[0] ? unquoteRubyNodeText(posArgs[0]) : null) ??
            "root#index";
          if (!toTarget && pairs.size === 1) {
            toTarget = [...pairs.values()][0] ? (unquoteRubyNodeText([...pairs.values()][0]!) ?? "root#index") : "root#index";
          }
          const [cPart, aPart] = toTarget.includes("#")
            ? (toTarget.split("#", 2) as [string, string])
            : [toTarget, "index"];
          const fullPath = joinRoutePath(accPrefix, "/");
          emitRailsEndpoint("GET", fullPath, cPart, aPart, startLine);
          continue;
        }

        if (RAILS_HTTP_METHODS.has(methodName)) {
          let rawPath = posArgs[0] ? unquoteRubyNodeText(posArgs[0]) : null;
          let rocketTarget: string | null = null;
          if (rawPath === null && pairs.size > 0) {
            // Support `get '/foo' => 'bar#baz'` hash rocket pair syntax
            for (const [pk, pv] of pairs.entries()) {
              if (
                pk !== "to" &&
                pk !== "action" &&
                pk !== "controller" &&
                pk !== "via" &&
                pk !== "as" &&
                pk !== "on" &&
                pk !== "format" &&
                pk !== "defaults" &&
                pk !== "constraints"
              ) {
                rawPath = pk;
                rocketTarget = unquoteRubyNodeText(pv);
                break;
              }
            }
          }
          if (rawPath === null) continue;

          const onOpt = pairs.get("on") ? unquoteRubyNodeText(pairs.get("on")!) : null;
          let effPrefix = accPrefix;
          if (onOpt === "member" && activeMemberPrefix) effPrefix = activeMemberPrefix;
          else if (onOpt === "collection" && activeCollectionPrefix) effPrefix = activeCollectionPrefix;

          const fullPath = joinRoutePath(effPrefix, rawPath);
          const toTarget =
            (pairs.get("to") ? unquoteRubyNodeText(pairs.get("to")!) : null) ??
            rocketTarget;
          const actionOpt = pairs.get("action") ? unquoteRubyNodeText(pairs.get("action")!) : null;
          const ctrlOpt = pairs.get("controller") ? unquoteRubyNodeText(pairs.get("controller")!) : null;

          let ctrlRouteKey = "";
          let actionName = "";
          if (toTarget && toTarget.includes("#")) {
            const [c, a] = toTarget.split("#", 2) as [string, string];
            ctrlRouteKey = c.startsWith("/") ? c.slice(1) : (accNamespace.length > 0 && !c.includes("/") ? [...accNamespace, c].join("/") : c);
            actionName = a;
          } else if (ctrlOpt && actionOpt) {
            ctrlRouteKey = ctrlOpt;
            actionName = actionOpt;
          } else if (activeResourceController) {
            ctrlRouteKey = activeResourceController;
            actionName = actionOpt ?? (rawPath.replace(/^\/+/, "").split("/").pop() || "index");
          } else {
            ctrlRouteKey = [...accNamespace, rawPath.replace(/^\/+/, "")].join("/");
            actionName = actionOpt ?? "index";
          }

          let methods: string[];
          if (methodName === "match") {
            const via = extractRubyListArg(pairs.get("via")).map((v) => v.toUpperCase());
            methods = via.length === 0 || via.includes("ALL") ? ["ANY"] : via;
          } else {
            methods = [methodName.toUpperCase()];
          }

          for (const m of methods) {
            emitRailsEndpoint(m, fullPath, ctrlRouteKey, actionName, startLine);
          }
          continue;
        }
      }
    };

    for (const file of files) {
      for (const call of file.tree.rootNode.descendantsOfType("call")) {
        if (!call) continue;
        const mName = call.childForFieldName("method")?.text ?? "";
        const recv = call.childForFieldName("receiver")?.text ?? "";
        const blockNode = call.childForFieldName("block") ?? call.childForFieldName("do_block");
        if (mName === "draw" && recv.includes("routes") && blockNode) {
          const body = blockNode.childForFieldName("body");
          if (body) {
            visitedRouteFiles.add(file.path);
            walkRailsBlock(file.path, body, "", [], null, null, null);
          }
        }
      }
    }

    return [...entryPointMap.values()].sort((a, b) =>
      utf8Compare(a.route_id, b.route_id),
    );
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
