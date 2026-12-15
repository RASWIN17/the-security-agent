import type { Node } from "web-tree-sitter";
import type { MapWarning } from "../config.js";
import type { WorkspaceGraph } from "../resolver.js";
import type { WalkedFile } from "../walker.js";
import type { FileParseResult } from "./symbols.js";

export type SupabaseClientRole = "service_role" | "anon" | "unknown";

export type SupabaseReceiverOrigin =
  | "tracked_client"
  | "helper_client"
  | "ctor_injected"
  | "uninstantiated_class"
  | "untracked";

export interface ResolvedSupabaseReceiver {
  tracked: boolean;
  role: SupabaseClientRole;
  origin: SupabaseReceiverOrigin;
}

export interface DynamicSupabaseWarning {
  file: string;
  line: number;
  symbol_id: string;
  expression: string;
  warning: MapWarning;
}

export const SUPABASE_FACTORY_PACKAGES = new Set([
  "@supabase/supabase-js",
  "@supabase/ssr",
  "@supabase/auth-helpers-nextjs",
]);

export const SUPABASE_FACTORY_FN_NAMES = new Set([
  "createClient",
  "createServerClient",
  "createBrowserClient",
  "createRouteHandlerClient",
  "createMiddlewareClient",
  "createClientComponentClient",
  "createServerComponentClient",
]);

const SERVICE_ROLE_KEY_RE = /SERVICE_ROLE|SERVICE_KEY/i;
const ANON_ROLE_KEY_RE = /ANON|PUBLISHABLE/i;

const TEST_OR_FIXTURE_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|__mocks__|fixtures)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i;

function isRuntimeFile(
  filePath: string,
  walkedByPath: ReadonlyMap<string, WalkedFile>,
): boolean {
  if (walkedByPath.get(filePath)?.nonRuntime) return false;
  return !TEST_OR_FIXTURE_PATH_RE.test(filePath);
}

function unquoteJsLiteral(node: Node | null): string | null {
  if (!node) return null;
  if (node.type === "string") {
    const t = node.text;
    if (t.length >= 2) {
      const a = t[0];
      const b = t[t.length - 1];
      if ((a === '"' && b === '"') || (a === "'" && b === "'")) {
        return t.slice(1, -1);
      }
    }
  } else if (
    node.type === "template_string" &&
    !node.namedChildren.some((c) => c?.type === "template_substitution")
  ) {
    const t = node.text;
    if (t.length >= 2 && t.startsWith("`") && t.endsWith("`")) {
      return t.slice(1, -1);
    }
  }
  return null;
}

function unwrapExpr(node: Node | null): Node | null {
  let cur = node;
  while (cur) {
    if (
      cur.type === "parenthesized_expression" ||
      cur.type === "await_expression" ||
      cur.type === "non_null_expression" ||
      cur.type === "as_expression" ||
      cur.type === "satisfies_expression" ||
      cur.type === "type_assertion"
    ) {
      const inner =
        cur.childForFieldName("expression") ??
        cur.namedChildren.find((c): c is Node => c !== null) ??
        null;
      if (!inner || inner.id === cur.id) break;
      cur = inner;
      continue;
    }
    break;
  }
  return cur;
}

function findVarInitializerInLexicalScope(
  identName: string,
  refNode: Node,
): Node | null {
  let scope: Node | null = refNode.parent;
  while (scope) {
    if (
      scope.type === "statement_block" ||
      scope.type === "program" ||
      scope.type === "switch_case"
    ) {
      for (const stmt of scope.namedChildren) {
        if (!stmt) continue;
        if (scope.type !== "program" && stmt.startIndex >= refNode.startIndex) {
          break;
        }
        const decl =
          stmt.type === "export_statement"
            ? stmt.namedChildren.find(
                (c) =>
                  c?.type === "lexical_declaration" ||
                  c?.type === "variable_declaration",
              ) ?? null
            : stmt.type === "lexical_declaration" ||
                stmt.type === "variable_declaration"
              ? stmt
              : null;
        if (!decl) continue;
        for (const child of decl.namedChildren) {
          if (child?.type !== "variable_declarator") continue;
          const nameNode = child.childForFieldName("name");
          if (nameNode?.type === "identifier" && nameNode.text === identName) {
            return child.childForFieldName("value") ?? null;
          }
        }
      }
    }
    scope = scope.parent;
  }
  return null;
}

function collectKeySignals(
  node: Node | null,
  signals: string[],
  visitedIdents: Set<string>,
  depth = 0,
): void {
  if (!node || depth > 4) return;
  const unwrapped = unwrapExpr(node);
  if (!unwrapped) return;

  if (unwrapped.type === "member_expression") {
    const text = unwrapped.text;
    signals.push(text);
    const prop = unwrapped.childForFieldName("property")?.text;
    if (prop) signals.push(prop);
    const obj = unwrapped.childForFieldName("object");
    if (obj && obj.type === "identifier") {
      signals.push(obj.text);
    }
    return;
  }

  if (unwrapped.type === "subscript_expression") {
    signals.push(unwrapped.text);
    const idx = unwrapped.childForFieldName("index");
    const lit = unquoteJsLiteral(idx);
    if (lit) signals.push(lit);
    return;
  }

  if (unwrapped.type === "identifier") {
    signals.push(unwrapped.text);
    if (!visitedIdents.has(unwrapped.text)) {
      visitedIdents.add(unwrapped.text);
      const init = findVarInitializerInLexicalScope(unwrapped.text, unwrapped);
      if (init) {
        collectKeySignals(init, signals, visitedIdents, depth + 1);
      }
    }
    return;
  }

  for (const child of unwrapped.namedChildren) {
    if (child) {
      collectKeySignals(child, signals, visitedIdents, depth + 1);
    }
  }
}

export function inferSupabaseClientRoleFromKeyNode(
  keyNode: Node | null,
): SupabaseClientRole {
  if (!keyNode) return "unknown";
  const signals: string[] = [];
  collectKeySignals(keyNode, signals, new Set(), 0);

  for (const s of signals) {
    if (SERVICE_ROLE_KEY_RE.test(s)) return "service_role";
  }
  for (const s of signals) {
    if (ANON_ROLE_KEY_RE.test(s)) return "anon";
  }
  return "unknown";
}

function getScopeKeyForNode(node: Node): number {
  let cur: Node | null = node.parent;
  while (cur) {
    if (
      cur.type === "statement_block" ||
      cur.type === "program" ||
      cur.type === "arrow_function" ||
      cur.type === "function_expression" ||
      cur.type === "function_declaration" ||
      cur.type === "method_definition"
    ) {
      return cur.id;
    }
    cur = cur.parent;
  }
  return -1;
}

function getScopeChainNodeIds(node: Node): number[] {
  const ids: number[] = [];
  let cur: Node | null = node;
  while (cur) {
    if (
      cur.type === "statement_block" ||
      cur.type === "program" ||
      cur.type === "arrow_function" ||
      cur.type === "function_expression" ||
      cur.type === "function_declaration" ||
      cur.type === "method_definition"
    ) {
      ids.push(cur.id);
    }
    cur = cur.parent;
  }
  return ids;
}

function findEnclosingSymbolForNode(
  node: Node,
  pf: FileParseResult,
): string {
  const line = node.startPosition.row + 1;
  let bestId: string | null = null;
  let bestSpan = Number.POSITIVE_INFINITY;
  for (const sym of pf.symbols) {
    if (line >= sym.start_line && line <= sym.end_line) {
      const span = sym.end_line - sym.start_line;
      if (span < bestSpan) {
        bestSpan = span;
        bestId = sym.symbol_id;
      }
    }
  }
  return bestId ?? `${pf.path}::<module>`;
}

interface PerFileClientState {
  pf: FileParseResult;
  root: Node;
  // Direct factory function identifiers by scope node ID (e.g. `createClient` from static or dynamic import)
  factoryFnsByScope: Map<number, Set<string>>;
  // Namespace identifiers bound to `@supabase/*` by scope node ID (e.g. `sb` from `await import(...)`)
  factoryNamespacesByScope: Map<number, Set<string>>;
  // Non-literal dynamic import vars (`const dyn = await import(pkg)`)
  dynamicImportVarsByScope: Map<number, Map<string, { line: number; expr: string; symId: string }>>;
  // Tracked client variables by scope node ID -> varName -> { role, origin }
  clientVarsByScope: Map<
    number,
    Map<string, { role: SupabaseClientRole; origin: "tracked_client" | "helper_client" }>
  >;
  // Helper functions in this file that return a Supabase client (symbolId -> role)
  helperReturnRoles: Map<string, SupabaseClientRole>;
  // Constructor metadata per class in this file: className -> { clientParamIndices: Map<idx, propName>, propDefaults: Map<propName, string>, paramPropNames: Map<idx, propName> }
  classMeta: Map<
    string,
    {
      classSymbolId: string;
      paramIndexToProp: Map<number, string>;
      propStringDefaults: Map<string, string>;
    }
  >;
}

export interface SupabaseWorkspaceTracker {
  resolveClientForReceiver(
    filePath: string,
    receiverNode: Node,
    enclosingSymbolId: string,
  ): ResolvedSupabaseReceiver;
  resolveClassTableProp(
    filePath: string,
    className: string,
    propName: string,
  ): string | null;
  isClassRuntimeInstantiated(filePath: string, className: string): boolean;
  dynamicImportWarnings: DynamicSupabaseWarning[];
}

function addToScopeSet(
  map: Map<number, Set<string>>,
  scopeId: number,
  name: string,
): void {
  let set = map.get(scopeId);
  if (!set) {
    set = new Set();
    map.set(scopeId, set);
  }
  set.add(name);
}

function hasInScopeSet(
  map: Map<number, Set<string>>,
  node: Node,
  name: string,
): boolean {
  for (const sid of getScopeChainNodeIds(node)) {
    if (map.get(sid)?.has(name)) return true;
  }
  return false;
}

function setClientVar(
  state: PerFileClientState,
  scopeId: number,
  varName: string,
  role: SupabaseClientRole,
  origin: "tracked_client" | "helper_client",
): void {
  let m = state.clientVarsByScope.get(scopeId);
  if (!m) {
    m = new Map();
    state.clientVarsByScope.set(scopeId, m);
  }
  m.set(varName, { role, origin });
}

function lookupClientVar(
  state: PerFileClientState,
  node: Node,
  varName: string,
): { role: SupabaseClientRole; origin: "tracked_client" | "helper_client" } | null {
  for (const sid of getScopeChainNodeIds(node)) {
    const hit = state.clientVarsByScope.get(sid)?.get(varName);
    if (hit) return hit;
  }
  return null;
}

function isSupabaseFactoryCall(
  callNode: Node,
  state: PerFileClientState,
): { matched: boolean; role: SupabaseClientRole } {
  const fn = callNode.childForFieldName("function");
  const args = callNode.childForFieldName("arguments");
  if (!fn || !args) return { matched: false, role: "unknown" };

  let isFactory = false;
  if (fn.type === "identifier") {
    isFactory = hasInScopeSet(state.factoryFnsByScope, callNode, fn.text);
  } else if (fn.type === "member_expression") {
    const obj = fn.childForFieldName("object");
    const prop = fn.childForFieldName("property")?.text;
    if (
      obj?.type === "identifier" &&
      prop &&
      SUPABASE_FACTORY_FN_NAMES.has(prop) &&
      hasInScopeSet(state.factoryNamespacesByScope, callNode, obj.text)
    ) {
      isFactory = true;
    }
  }

  if (!isFactory) return { matched: false, role: "unknown" };

  const argList = args.namedChildren.filter((c): c is Node => c !== null);
  // Key argument is 2nd arg for `createClient(url, key)` / `createServerClient(url, key, opts)` / `createBrowserClient(url, key)`
  const keyArg = argList[1] ?? argList[0] ?? null;
  const role = inferSupabaseClientRoleFromKeyNode(keyArg);
  return { matched: true, role };
}

function isDynamicImportCall(node: Node): { isImport: boolean; specifier: string | null; argNode: Node | null } {
  if (node.type !== "call_expression") {
    return { isImport: false, specifier: null, argNode: null };
  }
  const fn = node.childForFieldName("function");
  if (!fn || fn.type !== "import") {
    return { isImport: false, specifier: null, argNode: null };
  }
  const args = node.childForFieldName("arguments");
  const first = args?.namedChildren.find((c): c is Node => c !== null) ?? null;
  return {
    isImport: true,
    specifier: unquoteJsLiteral(first),
    argNode: first,
  };
}

function extractCallbackScopeForParam(paramNode: Node): number {
  let cur: Node | null = paramNode.parent;
  while (cur) {
    if (
      cur.type === "arrow_function" ||
      cur.type === "function_expression" ||
      cur.type === "function_declaration"
    ) {
      const body = cur.childForFieldName("body");
      return body ? body.id : cur.id;
    }
    cur = cur.parent;
  }
  return getScopeKeyForNode(paramNode);
}

/**
 * Builds a workspace-wide tracker for static/dynamic `@supabase/*` clients,
 * helper-returned clients (cross-file and same-file), and runtime-instantiated
 * ES6 class constructor-injected clients (`new Store(client)`).
 */
export function buildSupabaseWorkspaceTracker(
  parsedTrees: ReadonlyArray<{ pf: FileParseResult; root: Node }>,
  graph: WorkspaceGraph,
  walkedByPath: ReadonlyMap<string, WalkedFile>,
): SupabaseWorkspaceTracker {
  const statesByPath = new Map<string, PerFileClientState>();
  const dynamicImportWarnings: DynamicSupabaseWarning[] = [];
  const seenWarnKeys = new Set<string>();

  const pushDynWarning = (
    file: string,
    line: number,
    symbolId: string,
    expression: string,
  ): void => {
    const key = `${file}\0${line}\0${expression}`;
    if (seenWarnKeys.has(key)) return;
    seenWarnKeys.add(key);
    dynamicImportWarnings.push({
      file,
      line,
      symbol_id: symbolId,
      expression,
      warning: {
        code: "dynamic_db_import",
        file_path: file,
        line,
        message: `Dynamic non-literal import used for DB client in ${symbolId}: ${expression}`,
      },
    });
  };

  // Build import alias & symbol lookup tables for cross-file helper & class resolution
  const aliasByFile = new Map<string, Map<string, { dst_path: string; imported_name: string }>>();
  for (const a of graph.import_aliases) {
    let m = aliasByFile.get(a.src_path);
    if (!m) {
      m = new Map();
      aliasByFile.set(a.src_path, m);
    }
    m.set(a.local_name, { dst_path: a.dst_path, imported_name: a.imported_name });
  }

  const topSymByFile = new Map<string, Map<string, string>>();
  const exportedSymByFile = new Map<string, Map<string, string>>();
  for (const { pf } of parsedTrees) {
    const topM = new Map<string, string>();
    const expM = new Map<string, string>();
    for (const sym of pf.symbols) {
      if (!sym.qualified_name.includes(".") && !sym.qualified_name.includes("#")) {
        if (!topM.has(sym.name)) topM.set(sym.name, sym.symbol_id);
        if (sym.exported && !expM.has(sym.name)) expM.set(sym.name, sym.symbol_id);
      }
    }
    for (const ex of pf.exports) {
      if (ex.exported_name && ex.symbol_id) {
        expM.set(ex.exported_name, ex.symbol_id);
      }
    }
    topSymByFile.set(pf.path, topM);
    exportedSymByFile.set(pf.path, expM);
  }

  function resolveCalledSymbolId(filePath: string, calleeText: string): string | null {
    // Handle direct ident `foo`
    const localHit = topSymByFile.get(filePath)?.get(calleeText);
    if (localHit) return localHit;

    const alias = aliasByFile.get(filePath)?.get(calleeText);
    if (alias) {
      const dstExp = exportedSymByFile.get(alias.dst_path);
      const lookup = alias.imported_name === "*" ? "default" : alias.imported_name;
      return dstExp?.get(lookup) ?? topSymByFile.get(alias.dst_path)?.get(lookup) ?? null;
    }

    // Handle `ns.foo`
    const dot = calleeText.indexOf(".");
    if (dot > 0) {
      const rootName = calleeText.slice(0, dot);
      const prop = calleeText.slice(dot + 1);
      const nsAlias = aliasByFile.get(filePath)?.get(rootName);
      if (nsAlias) {
        return (
          exportedSymByFile.get(nsAlias.dst_path)?.get(prop) ??
          topSymByFile.get(nsAlias.dst_path)?.get(prop) ??
          null
        );
      }
    }

    return null;
  }

  // Pass 1: Per-file static + dynamic imports, direct factory calls, helper return roles, class constructors
  for (const { pf, root } of parsedTrees) {
    if (
      pf.language !== "typescript" &&
      pf.language !== "tsx" &&
      pf.language !== "javascript"
    ) {
      continue;
    }

    const state: PerFileClientState = {
      pf,
      root,
      factoryFnsByScope: new Map(),
      factoryNamespacesByScope: new Map(),
      dynamicImportVarsByScope: new Map(),
      clientVarsByScope: new Map(),
      helperReturnRoles: new Map(),
      classMeta: new Map(),
    };
    statesByPath.set(pf.path, state);

    const progId = root.id;

    // 1a. Static imports from `@supabase/supabase-js` / `@supabase/ssr`
    for (const imp of pf.imports) {
      if (imp.is_dynamic || !imp.specifier || !SUPABASE_FACTORY_PACKAGES.has(imp.specifier)) {
        continue;
      }
      if (imp.kind === "namespace" && imp.local_name) {
        addToScopeSet(state.factoryNamespacesByScope, progId, imp.local_name);
      } else if (imp.local_name) {
        const orig = imp.imported_name ?? imp.local_name;
        if (SUPABASE_FACTORY_FN_NAMES.has(orig) || SUPABASE_FACTORY_FN_NAMES.has(imp.local_name)) {
          addToScopeSet(state.factoryFnsByScope, progId, imp.local_name);
        } else if (imp.kind === "default" || imp.kind === "require") {
          addToScopeSet(state.factoryNamespacesByScope, progId, imp.local_name);
        }
      }
    }

    // 1b. Dynamic imports: `const { createClient } = await import("@supabase/supabase-js")`,
    //     `const m = await import("@supabase/supabase-js")`, and non-literal `const d = await import(pkg)`
    for (const vd of root.descendantsOfType("variable_declarator")) {
      if (!vd) continue;
      const nameNode = vd.childForFieldName("name");
      const valNode = unwrapExpr(vd.childForFieldName("value"));
      if (!nameNode || !valNode) continue;

      const dyn = isDynamicImportCall(valNode);
      if (!dyn.isImport) continue;

      const scopeId = getScopeKeyForNode(vd);
      if (dyn.specifier !== null) {
        if (!SUPABASE_FACTORY_PACKAGES.has(dyn.specifier)) continue;
        if (nameNode.type === "identifier") {
          addToScopeSet(state.factoryNamespacesByScope, scopeId, nameNode.text);
        } else if (nameNode.type === "object_pattern") {
          for (const pat of nameNode.namedChildren) {
            if (!pat) continue;
            if (pat.type === "shorthand_property_identifier_pattern") {
              if (SUPABASE_FACTORY_FN_NAMES.has(pat.text)) {
                addToScopeSet(state.factoryFnsByScope, scopeId, pat.text);
              }
            } else if (pat.type === "pair_pattern") {
              const k = pat.childForFieldName("key")?.text;
              const v = pat.childForFieldName("value")?.text;
              if (k && v && SUPABASE_FACTORY_FN_NAMES.has(k)) {
                addToScopeSet(state.factoryFnsByScope, scopeId, v);
              }
            }
          }
        }
      } else {
        // Non-literal dynamic import specifier
        const line = valNode.startPosition.row + 1;
        const expr = valNode.text.replace(/\s+/g, " ").slice(0, 120);
        const symId = findEnclosingSymbolForNode(valNode, pf);
        if (nameNode.type === "object_pattern") {
          for (const pat of nameNode.namedChildren) {
            if (!pat) continue;
            const k =
              pat.type === "shorthand_property_identifier_pattern"
                ? pat.text
                : pat.childForFieldName("key")?.text;
            if (k && SUPABASE_FACTORY_FN_NAMES.has(k)) {
              pushDynWarning(pf.path, line, symId, expr);
            }
          }
        } else if (nameNode.type === "identifier") {
          let m = state.dynamicImportVarsByScope.get(scopeId);
          if (!m) {
            m = new Map();
            state.dynamicImportVarsByScope.set(scopeId, m);
          }
          m.set(nameNode.text, { line, expr, symId });
        }
      }
    }

    // 1c. `.then(...)` dynamic import form: `import("@supabase/supabase-js").then(({ createClient }) => ...)`
    for (const call of root.descendantsOfType("call_expression")) {
      if (!call) continue;
      const fn = call.childForFieldName("function");
      if (!fn || fn.type !== "member_expression") continue;
      if (fn.childForFieldName("property")?.text !== "then") continue;
      const obj = unwrapExpr(fn.childForFieldName("object"));
      if (!obj) continue;
      const dyn = isDynamicImportCall(obj);
      if (!dyn.isImport) continue;

      const args = call.childForFieldName("arguments");
      const cb = args?.namedChildren.find((c): c is Node => c !== null);
      if (!cb || (cb.type !== "arrow_function" && cb.type !== "function_expression")) {
        continue;
      }

      const paramsNode = cb.childForFieldName("parameters") ?? cb.childForFieldName("parameter");
      const firstParam =
        paramsNode?.type === "identifier"
          ? paramsNode
          : paramsNode?.namedChildren.find((c): c is Node => c !== null) ?? null;
      if (!firstParam) continue;
      const cbScopeId = extractCallbackScopeForParam(firstParam);

      const paramPattern =
        firstParam.type === "required_parameter" || firstParam.type === "optional_parameter"
          ? firstParam.childForFieldName("pattern")
          : firstParam;
      if (!paramPattern) continue;

      if (dyn.specifier !== null && SUPABASE_FACTORY_PACKAGES.has(dyn.specifier)) {
        if (paramPattern.type === "identifier") {
          addToScopeSet(state.factoryNamespacesByScope, cbScopeId, paramPattern.text);
        } else if (paramPattern.type === "object_pattern") {
          for (const pat of paramPattern.namedChildren) {
            if (!pat) continue;
            if (pat.type === "shorthand_property_identifier_pattern") {
              if (SUPABASE_FACTORY_FN_NAMES.has(pat.text)) {
                addToScopeSet(state.factoryFnsByScope, cbScopeId, pat.text);
              }
            } else if (pat.type === "pair_pattern") {
              const k = pat.childForFieldName("key")?.text;
              const v = pat.childForFieldName("value")?.text;
              if (k && v && SUPABASE_FACTORY_FN_NAMES.has(k)) {
                addToScopeSet(state.factoryFnsByScope, cbScopeId, v);
              }
            }
          }
        }
      } else if (dyn.specifier === null) {
        const line = obj.startPosition.row + 1;
        const expr = obj.text.replace(/\s+/g, " ").slice(0, 120);
        const symId = findEnclosingSymbolForNode(obj, pf);
        if (paramPattern.type === "object_pattern") {
          for (const pat of paramPattern.namedChildren) {
            if (!pat) continue;
            const k =
              pat.type === "shorthand_property_identifier_pattern"
                ? pat.text
                : pat.childForFieldName("key")?.text;
            if (k && SUPABASE_FACTORY_FN_NAMES.has(k)) {
              pushDynWarning(pf.path, line, symId, expr);
            }
          }
        } else if (paramPattern.type === "identifier") {
          let m = state.dynamicImportVarsByScope.get(cbScopeId);
          if (!m) {
            m = new Map();
            state.dynamicImportVarsByScope.set(cbScopeId, m);
          }
          m.set(paramPattern.text, { line, expr, symId });
        }
      }
    }

    // 1d. Check if any non-literal dynamic import var is called with `.createClient(...)`
    for (const call of root.descendantsOfType("call_expression")) {
      if (!call) continue;
      const fn = call.childForFieldName("function");
      if (!fn || fn.type !== "member_expression") continue;
      const obj = fn.childForFieldName("object");
      const prop = fn.childForFieldName("property")?.text;
      if (obj?.type === "identifier" && prop && SUPABASE_FACTORY_FN_NAMES.has(prop)) {
        for (const sid of getScopeChainNodeIds(call)) {
          const hit = state.dynamicImportVarsByScope.get(sid)?.get(obj.text);
          if (hit) {
            pushDynWarning(pf.path, hit.line, hit.symId, hit.expr);
            break;
          }
        }
      }
    }

    // 1e. Track direct `const c = createClient(url, key)` / `m.createClient(url, key)` variables
    for (const vd of root.descendantsOfType("variable_declarator")) {
      if (!vd) continue;
      const nameNode = vd.childForFieldName("name");
      const valNode = unwrapExpr(vd.childForFieldName("value"));
      if (!nameNode || nameNode.type !== "identifier" || !valNode) continue;
      if (valNode.type === "call_expression") {
        const res = isSupabaseFactoryCall(valNode, state);
        if (res.matched) {
          setClientVar(state, getScopeKeyForNode(vd), nameNode.text, res.role, "tracked_client");
        }
      }
    }

    // 1f. Identify helper functions directly returning a Supabase client
    for (const fnNode of root.descendantsOfType([
      "function_declaration",
      "arrow_function",
      "function_expression",
    ])) {
      if (!fnNode) continue;
      const symId = findEnclosingSymbolForNode(fnNode, pf);
      if (symId.endsWith("::<module>")) continue;
      const body = fnNode.childForFieldName("body");
      if (!body) continue;

      const retExprs: Node[] = [];
      if (body.type !== "statement_block") {
        retExprs.push(body);
      } else {
        for (const ret of body.descendantsOfType("return_statement")) {
          if (!ret) continue;
          // Only direct returns of this function
          let p = ret.parent;
          let belongsHere = true;
          while (p && p.id !== body.id) {
            if (
              p.type === "function_declaration" ||
              p.type === "arrow_function" ||
              p.type === "function_expression" ||
              p.type === "method_definition"
            ) {
              belongsHere = false;
              break;
            }
            p = p.parent;
          }
          if (!belongsHere) continue;
          const expr = ret.namedChildren.find((c): c is Node => c !== null);
          if (expr) retExprs.push(expr);
        }
      }

      for (const re of retExprs) {
        const u = unwrapExpr(re);
        if (!u) continue;
        if (u.type === "call_expression") {
          const res = isSupabaseFactoryCall(u, state);
          if (res.matched) {
            state.helperReturnRoles.set(symId, res.role);
            break;
          }
        } else if (u.type === "identifier") {
          const hit = lookupClientVar(state, u, u.text);
          if (hit) {
            state.helperReturnRoles.set(symId, hit.role);
            break;
          }
        }
      }
    }

    // 1g. Collect ES6 class constructor parameter->property maps and default string fields
    for (const clsNode of root.descendantsOfType([
      "class_declaration",
      "abstract_class_declaration",
      "class",
    ])) {
      if (!clsNode) continue;
      const clsName = clsNode.childForFieldName("name")?.text;
      if (!clsName) continue;
      const clsSymId =
        topSymByFile.get(pf.path)?.get(clsName) ?? `${pf.path}::${clsName}`;
      const paramIndexToProp = new Map<number, string>();
      const propStringDefaults = new Map<string, string>();

      for (const fd of clsNode.descendantsOfType([
        "public_field_definition",
        "field_definition",
      ])) {
        if (!fd) continue;
        const pname = fd.childForFieldName("name")?.text;
        const pval = fd.childForFieldName("value");
        const s = unquoteJsLiteral(pval);
        if (pname && s) propStringDefaults.set(pname, s);
      }

      for (const md of clsNode.descendantsOfType("method_definition")) {
        if (!md || md.childForFieldName("name")?.text !== "constructor") continue;
        const params = md.childForFieldName("parameters");
        const paramNames: string[] = [];
        if (params) {
          let pIdx = 0;
          for (const p of params.namedChildren) {
            if (!p) continue;
            const pat = p.childForFieldName("pattern");
            const val = p.childForFieldName("value");
            let pname: string | null = null;
            let defaultLit: string | null = unquoteJsLiteral(val);
            if (p.type === "identifier") {
              pname = p.text;
            } else if (pat?.type === "identifier") {
              pname = pat.text;
            } else if (pat?.type === "assignment_pattern") {
              pname = pat.childForFieldName("left")?.text ?? null;
              defaultLit = unquoteJsLiteral(pat.childForFieldName("right"));
            } else if (p.type === "assignment_pattern") {
              pname = p.childForFieldName("left")?.text ?? null;
              defaultLit = unquoteJsLiteral(p.childForFieldName("right"));
            }

            paramNames.push(pname ?? "");

            // TypeScript parameter properties (`private readonly supabaseClient`, `public tableName = "..."`)
            const hasAccessMod =
              /\b(?:private|protected|public|readonly)\b/.test(p.text.split(":")[0] ?? "");
            if (pname && hasAccessMod) {
              paramIndexToProp.set(pIdx, pname);
            }
            if (pname && defaultLit) {
              propStringDefaults.set(pname, defaultLit);
            }
            pIdx++;
          }
        }

        // Constructor body `this.prop = paramName` or `this.prop = "literal"`
        const body = md.childForFieldName("body");
        if (body) {
          for (const assign of body.descendantsOfType("assignment_expression")) {
            if (!assign) continue;
            const left = assign.childForFieldName("left");
            const right = unwrapExpr(assign.childForFieldName("right"));
            if (
              left?.type === "member_expression" &&
              left.childForFieldName("object")?.text === "this" &&
              right
            ) {
              const propName = left.childForFieldName("property")?.text;
              if (!propName) continue;
              const lit = unquoteJsLiteral(right);
              if (lit) {
                propStringDefaults.set(propName, lit);
              } else if (right.type === "identifier") {
                const pIdx = paramNames.indexOf(right.text);
                if (pIdx >= 0) {
                  paramIndexToProp.set(pIdx, propName);
                }
              }
            }
          }
        }
      }

      state.classMeta.set(clsName, {
        classSymbolId: clsSymId,
        paramIndexToProp,
        propStringDefaults,
      });
    }
  }

  // Global helper return role map across all files
  const globalHelperRoles = new Map<string, SupabaseClientRole>();
  for (const state of statesByPath.values()) {
    for (const [symId, role] of state.helperReturnRoles.entries()) {
      globalHelperRoles.set(symId, role);
    }
  }

  // Pass 2: Propagate helper-returned Supabase clients across files (2 rounds for wrappers)
  for (let round = 0; round < 2; round++) {
    for (const state of statesByPath.values()) {
      for (const vd of state.root.descendantsOfType("variable_declarator")) {
        if (!vd) continue;
        const nameNode = vd.childForFieldName("name");
        const valNode = unwrapExpr(vd.childForFieldName("value"));
        if (!nameNode || nameNode.type !== "identifier" || valNode?.type !== "call_expression") {
          continue;
        }
        const fnText = valNode.childForFieldName("function")?.text;
        if (!fnText) continue;
        const targetSym = resolveCalledSymbolId(state.pf.path, fnText);
        if (targetSym && globalHelperRoles.has(targetSym)) {
          setClientVar(
            state,
            getScopeKeyForNode(vd),
            nameNode.text,
            globalHelperRoles.get(targetSym)!,
            "helper_client",
          );
        }
      }

      // Check if any function returns a call to a helper-client function or variable bound to one
      for (const fnNode of state.root.descendantsOfType([
        "function_declaration",
        "arrow_function",
        "function_expression",
      ])) {
        if (!fnNode) continue;
        const symId = findEnclosingSymbolForNode(fnNode, state.pf);
        if (symId.endsWith("::<module>") || globalHelperRoles.has(symId)) continue;
        const body = fnNode.childForFieldName("body");
        if (!body) continue;
        for (const ret of body.descendantsOfType("return_statement")) {
          if (!ret) continue;
          const expr = unwrapExpr(ret.namedChildren.find((c): c is Node => c !== null) ?? null);
          if (!expr) continue;
          if (expr.type === "identifier") {
            const hit = lookupClientVar(state, expr, expr.text);
            if (hit) {
              globalHelperRoles.set(symId, hit.role);
              break;
            }
          } else if (expr.type === "call_expression") {
            const fnText = expr.childForFieldName("function")?.text;
            const targetSym = fnText ? resolveCalledSymbolId(state.pf.path, fnText) : null;
            if (targetSym && globalHelperRoles.has(targetSym)) {
              globalHelperRoles.set(symId, globalHelperRoles.get(targetSym)!);
              break;
            }
          }
        }
      }
    }
  }

  // Pass 3: Track runtime `new ClassName(client, ...)` instantiations (ignore non-runtime & test files!)
  const runtimeInstantiatedClasses = new Set<string>();
  const classPropRoles = new Map<string, Map<string, Set<SupabaseClientRole>>>();
  const classPropStrings = new Map<string, Map<string, string>>();

  // Index classMeta by classSymbolId
  const classMetaBySymId = new Map<
    string,
    {
      paramIndexToProp: Map<number, string>;
      propStringDefaults: Map<string, string>;
    }
  >();
  for (const state of statesByPath.values()) {
    for (const meta of state.classMeta.values()) {
      classMetaBySymId.set(meta.classSymbolId, {
        paramIndexToProp: meta.paramIndexToProp,
        propStringDefaults: meta.propStringDefaults,
      });
    }
  }

  for (const state of statesByPath.values()) {
    if (!isRuntimeFile(state.pf.path, walkedByPath)) continue;

    for (const newExpr of state.root.descendantsOfType("new_expression")) {
      if (!newExpr) continue;
      const ctorNode = newExpr.childForFieldName("constructor");
      if (!ctorNode) continue;
      const clsSymId = resolveCalledSymbolId(state.pf.path, ctorNode.text);
      if (!clsSymId || !classMetaBySymId.has(clsSymId)) continue;

      runtimeInstantiatedClasses.add(clsSymId);
      const meta = classMetaBySymId.get(clsSymId)!;
      const argsNode = newExpr.childForFieldName("arguments");
      const args = argsNode?.namedChildren.filter((c): c is Node => c !== null) ?? [];

      for (let i = 0; i < args.length; i++) {
        const arg = unwrapExpr(args[i]!);
        if (!arg) continue;
        const propName = meta.paramIndexToProp.get(i);
        if (!propName) continue;

        // Check if arg is a tracked Supabase client variable or factory/helper call
        let role: SupabaseClientRole | null = null;
        if (arg.type === "identifier") {
          const hit = lookupClientVar(state, arg, arg.text);
          if (hit) role = hit.role;
        } else if (arg.type === "call_expression") {
          const direct = isSupabaseFactoryCall(arg, state);
          if (direct.matched) {
            role = direct.role;
          } else {
            const fnText = arg.childForFieldName("function")?.text;
            const targetSym = fnText ? resolveCalledSymbolId(state.pf.path, fnText) : null;
            if (targetSym && globalHelperRoles.has(targetSym)) {
              role = globalHelperRoles.get(targetSym)!;
            }
          }
        }
        if (role !== null) {
          let pMap = classPropRoles.get(clsSymId);
          if (!pMap) {
            pMap = new Map();
            classPropRoles.set(clsSymId, pMap);
          }
          let rSet = pMap.get(propName);
          if (!rSet) {
            rSet = new Set();
            pMap.set(propName, rSet);
          }
          rSet.add(role);
        }

        // Constructor-passed string literal for tableName override
        const lit = unquoteJsLiteral(arg);
        if (lit) {
          let sMap = classPropStrings.get(clsSymId);
          if (!sMap) {
            sMap = new Map();
            classPropStrings.set(clsSymId, sMap);
          }
          if (!sMap.has(propName)) sMap.set(propName, lit);
        }
      }
    }
  }

  function pickCanonicalRole(roles: ReadonlySet<SupabaseClientRole>): SupabaseClientRole {
    if (roles.has("anon")) return "anon";
    if (roles.has("unknown")) return "unknown";
    if (roles.has("service_role")) return "service_role";
    return "unknown";
  }

  return {
    resolveClientForReceiver(
      filePath: string,
      receiverNode: Node,
      enclosingSymbolId: string,
    ): ResolvedSupabaseReceiver {
      const state = statesByPath.get(filePath);
      if (!state) {
        return { tracked: false, role: "unknown", origin: "untracked" };
      }
      const u = unwrapExpr(receiverNode);
      if (!u) {
        return { tracked: false, role: "unknown", origin: "untracked" };
      }

      // Case 1: local variable (`client.from(...)` / `supabase.rpc(...)`)
      if (u.type === "identifier") {
        const hit = lookupClientVar(state, u, u.text);
        if (hit) {
          return { tracked: true, role: hit.role, origin: hit.origin };
        }
        return { tracked: false, role: "unknown", origin: "untracked" };
      }

      // Case 2: inline factory / helper call (`createClient(...).from(...)`, `(await createAdminClient()).from(...)`)
      if (u.type === "call_expression") {
        const direct = isSupabaseFactoryCall(u, state);
        if (direct.matched) {
          return { tracked: true, role: direct.role, origin: "tracked_client" };
        }
        const fnText = u.childForFieldName("function")?.text;
        const targetSym = fnText ? resolveCalledSymbolId(filePath, fnText) : null;
        if (targetSym && globalHelperRoles.has(targetSym)) {
          return {
            tracked: true,
            role: globalHelperRoles.get(targetSym)!,
            origin: "helper_client",
          };
        }
        return { tracked: false, role: "unknown", origin: "untracked" };
      }

      // Case 3: ES6 class property (`this.supabaseClient.from(...)`)
      if (
        u.type === "member_expression" &&
        u.childForFieldName("object")?.text === "this"
      ) {
        const propName = u.childForFieldName("property")?.text;
        const sep = enclosingSymbolId.indexOf("::");
        const qual = sep >= 0 ? enclosingSymbolId.slice(sep + 2) : enclosingSymbolId;
        const clsName = qual.split(".")[0] ?? "";
        const meta = state.classMeta.get(clsName);
        if (meta && propName) {
          if (!runtimeInstantiatedClasses.has(meta.classSymbolId)) {
            return { tracked: false, role: "unknown", origin: "uninstantiated_class" };
          }
          const roleSet = classPropRoles.get(meta.classSymbolId)?.get(propName);
          if (roleSet && roleSet.size > 0) {
            return {
              tracked: true,
              role: pickCanonicalRole(roleSet),
              origin: "ctor_injected",
            };
          }
        }
      }

      return { tracked: false, role: "unknown", origin: "untracked" };
    },

    resolveClassTableProp(
      filePath: string,
      className: string,
      propName: string,
    ): string | null {
      const state = statesByPath.get(filePath);
      const meta = state?.classMeta.get(className);
      if (!meta) return null;
      return (
        classPropStrings.get(meta.classSymbolId)?.get(propName) ??
        meta.propStringDefaults.get(propName) ??
        null
      );
    },

    isClassRuntimeInstantiated(filePath: string, className: string): boolean {
      const state = statesByPath.get(filePath);
      const meta = state?.classMeta.get(className);
      if (!meta) return false;
      return runtimeInstantiatedClasses.has(meta.classSymbolId);
    },

    dynamicImportWarnings,
  };
}
