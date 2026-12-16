import type { Node } from "web-tree-sitter";
import type { ExtractedImport } from "../extractors/symbols.js";
import { sortUtf8 } from "../utils/determinism.js";
import type {
  ExtractedTypeRelation,
  ExtractedValueAlias,
  SymbolAuthFact,
} from "./adapter.js";

export const PHP_KNOWN_EXTERNAL_BASE_CLASSES = new Set([
  "Controller",
  "BaseController",
  "Model",
  "Authenticatable",
  "FormRequest",
  "JsonResource",
  "ResourceCollection",
  "ServiceProvider",
  "Middleware",
  "Command",
  "Exception",
  "RuntimeException",
  "stdClass",
  "Mailable",
  "Notification",
  "Policy",
  "Rule",
  "Livewire\\Component",
  "Component",
  "HasMiddleware",
  "ShouldBroadcast",
  "ShouldQueue",
  "AuthorizesRequests",
  "DispatchesJobs",
  "ValidatesRequests",
]);

export const PHP_SAFE_FRAMEWORK_MIDDLEWARES = new Set([
  "TrustProxies",
  "TrustHosts",
  "PreventRequestsDuringMaintenance",
  "ValidatePostSize",
  "TrimStrings",
  "ConvertEmptyStringsToNull",
  "HandleCors",
  "EncryptCookies",
  "AddQueuedCookiesToResponse",
  "StartSession",
  "ShareErrorsFromSession",
  "ValidateCsrfToken",
  "VerifyCsrfToken",
  "SubstituteBindings",
  "ThrottleRequests",
  "RedirectIfAuthenticated",
  "guest",
  "web",
  "api",
  "throttle",
  "bindings",
  "cache.headers",
  "precognitive",
  "HandlePrecognitiveRequests",
]);

export function unquotePhpPlainString(node: Node): string | null {
  if (node.type !== "string" && node.type !== "encapsed_string") return null;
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
  return null;
}

export function getPhpArgExprs(callNode: Node): Node[] {
  const argsNode =
    callNode.childForFieldName("arguments") ??
    callNode.namedChildren.find((c) => c?.type === "arguments");
  if (!argsNode) return [];
  const out: Node[] = [];
  for (const child of argsNode.namedChildren) {
    if (!child) continue;
    if (child.type === "argument") {
      const named = child.namedChildren.filter((c): c is Node => c !== null);
      const val = named[named.length - 1];
      if (val) out.push(val);
    } else {
      out.push(child);
    }
  }
  return out;
}

export function getPhpNamedAndPositionalArgs(callNode: Node): {
  positional: Node[];
  named: Map<string, Node>;
} {
  const positional: Node[] = [];
  const named = new Map<string, Node>();
  const argsNode =
    callNode.childForFieldName("arguments") ??
    callNode.namedChildren.find((c) => c?.type === "arguments");
  if (!argsNode) return { positional, named };
  for (const child of argsNode.namedChildren) {
    if (!child) continue;
    if (child.type === "argument") {
      const argNameNode = child.childForFieldName("name");
      const children = child.namedChildren.filter((c): c is Node => c !== null);
      const val = children[children.length - 1];
      if (argNameNode && val && children.length >= 2) {
        named.set(argNameNode.text, val);
      } else if (val) {
        positional.push(val);
      }
    } else {
      positional.push(child);
    }
  }
  return { positional, named };
}

export function extractPhpStringOrClassList(
  node: Node | undefined,
  includeDynamicAsClosure = false,
): string[] {
  if (!node) return [];
  const resolveScalar = (target: Node): string | null => {
    const s = unquotePhpPlainString(target);
    if (s !== null) return s;
    if (target.type === "class_constant_access_expression") {
      const cls = target.namedChildren[0]?.text;
      return cls ?? null;
    }
    if (
      includeDynamicAsClosure &&
      (target.type === "anonymous_function" ||
        target.type === "anonymous_function_creation_expression" ||
        target.type === "arrow_function" ||
        target.type === "variable_name" ||
        target.type === "function_call_expression" ||
        target.type === "member_call_expression" ||
        target.type === "scoped_call_expression")
    ) {
      return "<closure>";
    }
    return null;
  };
  if (node.type === "array_creation_expression") {
    const out: string[] = [];
    for (const elem of node.namedChildren) {
      if (!elem || elem.type !== "array_element_initializer") continue;
      const val = elem.namedChildren[elem.namedChildren.length - 1];
      if (!val) continue;
      const item = resolveScalar(val);
      if (item !== null) out.push(item);
    }
    return out;
  }
  const single = resolveScalar(node);
  return single !== null ? [single] : [];
}

export function extractPhpAssocNodes(node: Node | undefined): Map<string, Node> {
  const map = new Map<string, Node>();
  if (!node || node.type !== "array_creation_expression") return map;
  for (const elem of node.namedChildren) {
    if (!elem || elem.type !== "array_element_initializer") continue;
    const parts = elem.namedChildren.filter((c): c is Node => c !== null);
    if (parts.length >= 2) {
      const key = unquotePhpPlainString(parts[0]!);
      if (key !== null) map.set(key, parts[1]!);
    }
  }
  return map;
}

export function extractPhpNamespace(rootNode: Node): string {
  const nsDef = rootNode.descendantsOfType("namespace_definition")[0];
  return nsDef?.childForFieldName("name")?.text.trim() ?? "";
}

export function extractPhpImports(rootNode: Node): {
  imports: ExtractedImport[];
  useAliasMap: Map<string, string>; // short/alias -> FQCN without leading slash
} {
  const imports: ExtractedImport[] = [];
  const useAliasMap = new Map<string, string>();

  for (const useDecl of rootNode.descendantsOfType("namespace_use_declaration")) {
    if (!useDecl) continue;
    const startLine = useDecl.startPosition.row + 1;
    const groupPrefix =
      useDecl.namedChildren.find((c) => c?.type === "namespace_name")?.text.trim() ?? "";

    for (const clause of useDecl.descendantsOfType("namespace_use_clause")) {
      if (!clause) continue;
      const qn =
        clause.descendantsOfType("qualified_name")[0]?.text ??
        clause.namedChildren.find((c) => c?.type === "name")?.text ??
        "";
      if (!qn) continue;
      const fqcn = groupPrefix
        ? `${groupPrefix.replace(/\\+$/, "")}\\${qn.replace(/^\\+/, "")}`
        : qn.replace(/^\\+/, "");
      const aliasNode = clause.childForFieldName("alias");
      const leafName = fqcn.split("\\").pop() ?? fqcn;
      const localName = aliasNode?.text ?? leafName;
      useAliasMap.set(localName, fqcn);
      imports.push({
        specifier: fqcn,
        is_dynamic: false,
        kind: "named",
        imported_name: leafName,
        local_name: localName,
        is_type_only: false,
        start_line: startLine,
        start_col: clause.startPosition.column,
      });
    }
  }

  return { imports, useAliasMap };
}

export function extractPhpTypeRelations(
  rootNode: Node,
  filePath: string,
  ownNamespace: string,
  useAliasMap: ReadonlyMap<string, string>,
): ExtractedTypeRelation[] {
  const rels: ExtractedTypeRelation[] = [];

  const resolveClassRef = (raw: string): string => {
    const cleaned = raw.trim();
    if (!cleaned) return cleaned;
    if (cleaned.startsWith("\\")) return cleaned.slice(1);
    const firstSeg = cleaned.split("\\")[0] ?? cleaned;
    if (useAliasMap.has(firstSeg)) {
      const rest = cleaned.slice(firstSeg.length);
      return `${useAliasMap.get(firstSeg)!}${rest}`;
    }
    return ownNamespace ? `${ownNamespace}\\${cleaned}` : cleaned;
  };

  for (const cls of rootNode.descendantsOfType(["class_declaration", "trait_declaration"])) {
    if (!cls) continue;
    const clsName = cls.childForFieldName("name")?.text;
    if (!clsName) continue;
    const childId = `${filePath}::${clsName}`;
    const line = cls.startPosition.row + 1;

    const baseClause = cls.namedChildren.find((c) => c?.type === "base_clause");
    if (baseClause) {
      for (const child of baseClause.namedChildren) {
        if (!child) continue;
        const ref = resolveClassRef(child.text);
        if (ref) {
          rels.push({
            child_symbol_id: childId,
            parent_ref: ref,
            relation: "extends",
            file_path: filePath,
            start_line: line,
          });
        }
      }
    }

    const ifaceClause = cls.namedChildren.find((c) => c?.type === "class_interface_clause");
    if (ifaceClause) {
      for (const child of ifaceClause.namedChildren) {
        if (!child) continue;
        const ref = resolveClassRef(child.text);
        if (ref) {
          rels.push({
            child_symbol_id: childId,
            parent_ref: ref,
            relation: "implements",
            file_path: filePath,
            start_line: line,
          });
        }
      }
    }

    const body = cls.childForFieldName("body");
    if (body) {
      for (const stmt of body.namedChildren) {
        if (!stmt || stmt.type !== "use_declaration") continue;
        for (const traitNode of stmt.namedChildren) {
          if (!traitNode || traitNode.type === "use_instead_of_clause" || traitNode.type === "use_as_clause") {
            continue;
          }
          const ref = resolveClassRef(traitNode.text);
          if (ref) {
            rels.push({
              child_symbol_id: childId,
              parent_ref: ref,
              relation: "includes_concern",
              file_path: filePath,
              start_line: stmt.startPosition.row + 1,
            });
          }
        }
      }
    }
  }

  return rels;
}

export function extractPhpClassAuthFacts(
  rootNode: Node,
  filePath: string,
): SymbolAuthFact[] {
  const facts: SymbolAuthFact[] = [];

  for (const cls of rootNode.descendantsOfType("class_declaration")) {
    if (!cls) continue;
    const clsName = cls.childForFieldName("name")?.text;
    const body = cls.childForFieldName("body");
    if (!clsName || !body) continue;

    // Look for `handle($request, Closure $next)` inside Laravel Middleware classes
    const handleMethod = body.namedChildren.find(
      (m): m is Node =>
        m !== null &&
        m.type === "method_declaration" &&
        m.childForFieldName("name")?.text === "handle",
    );
    if (!handleMethod) continue;

    const handleBody = handleMethod.childForFieldName("body");
    if (!handleBody) continue;
    const bodyText = handleBody.text;

    // Check passthrough guard first (`if ($user === null) return $next($request);` or `if ($request->user() && !$request->user()->isActivated()) ...`)
    // Only mark as auth-enforcing when unauthenticated callers are actually rejected (401/403/redirect/throw).
    let hasCredRead =
      bodyText.includes("->user(") ||
      bodyText.includes("Auth::") ||
      bodyText.includes("auth(") ||
      bodyText.includes("bearerToken(");
    let hasUnauthOutcome = false;
    let hasEarlyAnonPassthrough = false;

    const isPositiveUserGuardCondition = (condRaw: string): boolean => {
      const cleaned = condRaw.replace(/^\(+/, "").trim();
      return /^(?:\$request->user\(\)|\$this->auth->check\(\)|\$auth->check\(\)|Auth::check\(\)|auth\(\)->check\(\))\s*\)*\s*&&/.test(
        cleaned,
      );
    };

    const isUnderPositiveUserGuard = (node: Node): boolean => {
      let cur = node.parent;
      while (cur && cur.id !== handleBody.id) {
        if (cur.type === "if_statement") {
          const cond = cur.childForFieldName("condition")?.text ?? "";
          if (isPositiveUserGuardCondition(cond)) return true;
        }
        cur = cur.parent;
      }
      return false;
    };

    for (const ifStmt of handleBody.descendantsOfType("if_statement")) {
      if (!ifStmt) continue;
      const cond = ifStmt.childForFieldName("condition")?.text ?? "";
      const conseq = (ifStmt.childForFieldName("body")?.text ?? ifStmt.text).trim();
      const startsPositive = isPositiveUserGuardCondition(cond);
      const checksAnon =
        !startsPositive &&
        (/!(?:\s*\(*\s*(?:\$request->user\(\)|\$auth->check\(\)|\$this->auth->check\(\)|Auth::check\(\)|auth\(\)->check\(\)))(?!\s*->)/.test(
          cond,
        ) ||
          /\b(?:Auth::guest|auth\(\)->guest|\$this->auth->guest|\$auth->guest)\b/.test(cond) ||
          /\$request->user\(\)\s*===?\s*null|null\s*===?\s*\$request->user\(\)|is_null\(\s*\$request->user\(\)\s*\)/.test(
            cond,
          ));
      const passthroughNext = /^\{\s*return\s+\$next\(/.test(conseq);
      if (checksAnon && passthroughNext) {
        hasEarlyAnonPassthrough = true;
      }
      if (
        checksAnon &&
        !passthroughNext &&
        /\b(?:abort|redirect|AuthenticationException|AuthorizationException|401|403|unauthorized|unauthenticated)\b/i.test(
          conseq,
        )
      ) {
        hasCredRead = true;
        hasUnauthOutcome = true;
      }
    }

    if (!hasEarlyAnonPassthrough) {
      for (const fc of handleBody.descendantsOfType("function_call_expression")) {
        if (!fc || isUnderPositiveUserGuard(fc)) continue;
        const fnName = fc.childForFieldName("function")?.text ?? "";
        if (fnName === "abort" || fnName === "abort_if" || fnName === "abort_unless") {
          if (/\b(?:401|403)\b/.test(fc.text)) {
            hasUnauthOutcome = true;
          }
        }
      }

      for (const thr of handleBody.descendantsOfType("throw_expression")) {
        if (!thr || isUnderPositiveUserGuard(thr)) continue;
        if (/AuthenticationException|AuthorizationException|UnauthorizedHttpException|AccessDeniedHttpException/i.test(thr.text)) {
          hasUnauthOutcome = true;
        }
      }
    }

    if (hasCredRead && hasUnauthOutcome) {
      facts.push({
        symbol_id: `${filePath}::${clsName}`,
        has_cred_read: true,
        has_unauth_outcome: true,
      });
    }
  }

  return facts;
}

export function extractPhpValueAliases(
  mwConfig: LaravelMiddlewareConfig,
): ExtractedValueAlias[] {
  return [...mwConfig.aliases.entries()].map(([aliasName, clsRef]) => ({
    symbol_id: `${mwConfig.sourceFile ?? "bootstrap/app.php"}::mw_alias:${aliasName}`,
    file_path: mwConfig.sourceFile ?? "bootstrap/app.php",
    name: aliasName,
    exported: true,
    kind: "middleware_alias" as const,
    target_refs: [clsRef],
    start_line: 1,
  }));
}

export interface LaravelRouteFileMount {
  routeFilePath: string; // e.g., "routes/api.php"
  prefix: string;
  middlewares: string[];
}

export interface LaravelMiddlewareConfig {
  sourceFile: string | null;
  aliases: Map<string, string>;
  groups: Map<string, string[]>;
  globalMiddlewares: string[];
  routeFileMounts: LaravelRouteFileMount[];
  healthRoute: { path: string; line: number; filePath: string } | null;
}

export function isPhpBuiltInAuthMiddleware(token: string): boolean {
  const clean = token.trim().replace(/^\\+/, "");
  const lower = clean.toLowerCase();
  const leaf = clean.split("\\").pop()?.toLowerCase() ?? lower;
  if (lower === "guest" || leaf === "redirectifauthenticated") return false;
  return (
    lower === "auth" ||
    lower.startsWith("auth:") ||
    lower.startsWith("auth.") ||
    lower === "verified" ||
    lower.startsWith("can:") ||
    lower.startsWith("role:") ||
    lower.startsWith("permission:") ||
    lower.startsWith("role_or_permission:") ||
    lower.startsWith("abilities:") ||
    lower.startsWith("ability:") ||
    lower.startsWith("scope:") ||
    lower.startsWith("scopes:") ||
    lower === "signed" ||
    leaf === "authenticate" ||
    leaf === "authenticatewithbasicauth" ||
    leaf === "authenticatesession" ||
    leaf === "ensureemailisverified" ||
    leaf === "authorize" ||
    leaf === "checkscopes" ||
    leaf === "checkforanyscope" ||
    leaf === "checkabilities" ||
    leaf === "checkforanyability" ||
    leaf === "checktoken" ||
    leaf === "checkforanytoken" ||
    /^(?:require|ensure)auth|^authmiddleware$/i.test(leaf)
  );
}

export interface ControllerMiddlewareRule {
  token: string;
  only: Set<string> | null;
  except: Set<string> | null;
  isClosure: boolean;
}

export interface ParsedPhpControllerInfo {
  symbolId: string;
  filePath: string;
  className: string;
  fqcn: string;
  isFormRequest: boolean;
  constructorRules: ControllerMiddlewareRule[];
  hasMiddlewareRules: ControllerMiddlewareRule[];
  methodAuthorizeGuards: Map<string, string[]>;
  methodFormRequests: Map<string, string[]>;
  methodMultipart: Map<string, boolean>;
  methodJsonBody: Map<string, boolean>;
}

/**
 * Extracts controller constructor `$this->middleware(...)`, Laravel 11
 * `HasMiddleware::middleware()`, method-level `$this->authorize(...)`,
 * FormRequest validation types, and multipart/json body signals from a PHP file.
 */
export function extractPhpControllerMetadata(
  rootNode: Node,
  filePath: string,
  ownNamespace: string,
  useAliasMap: ReadonlyMap<string, string>,
): ParsedPhpControllerInfo[] {
  const results: ParsedPhpControllerInfo[] = [];

  const resolvePhpTypeName = (raw: string): string => {
    const clean = raw.trim().replace(/^\\+/, "");
    return useAliasMap.get(clean) ?? (ownNamespace ? `${ownNamespace}\\${clean}` : clean);
  };

  for (const cls of rootNode.descendantsOfType("class_declaration")) {
    if (!cls) continue;
    const className = cls.childForFieldName("name")?.text;
    const body = cls.childForFieldName("body");
    if (!className || !body) continue;

    const fqcn = ownNamespace ? `${ownNamespace}\\${className}` : className;
    const baseClause = cls.namedChildren.find((c) => c?.type === "base_clause");
    const isFormRequest = /\bFormRequest\b/.test(baseClause?.text ?? "");

    const constructorRules: ControllerMiddlewareRule[] = [];
    const hasMiddlewareRules: ControllerMiddlewareRule[] = [];
    const methodAuthorizeGuards = new Map<string, string[]>();
    const methodFormRequests = new Map<string, string[]>();
    const methodMultipart = new Map<string, boolean>();
    const methodJsonBody = new Map<string, boolean>();

    const parseMiddlewareItemNode = (
      itemNode: Node,
      onlySet: Set<string> | null,
      exceptSet: Set<string> | null,
      into: ControllerMiddlewareRule[],
    ): void => {
      if (itemNode.type === "anonymous_function" || itemNode.type === "arrow_function") {
        into.push({ token: "<closure>", only: onlySet, except: exceptSet, isClosure: true });
        return;
      }
      if (itemNode.type === "object_creation_expression") {
        const clsText = itemNode.namedChildren[0]?.text ?? "";
        const { positional, named } = getPhpNamedAndPositionalArgs(itemNode);
        if ((clsText.split("\\").pop() ?? clsText) === "Middleware" && positional[0]) {
          const innerOnly = named.get("only")
            ? new Set(extractPhpStringOrClassList(named.get("only")))
            : positional[1]
              ? new Set(extractPhpStringOrClassList(positional[1]))
              : onlySet;
          const innerExcept = named.get("except")
            ? new Set(extractPhpStringOrClassList(named.get("except")))
            : positional[2]
              ? new Set(extractPhpStringOrClassList(positional[2]))
              : exceptSet;
          parseMiddlewareItemNode(positional[0], innerOnly, innerExcept, into);
          return;
        }
      }
      const tokens = extractPhpStringOrClassList(itemNode);
      for (const tok of tokens) {
        const resolved = tok.includes(":") ? tok : (useAliasMap.get(tok) ?? tok);
        into.push({ token: resolved, only: onlySet, except: exceptSet, isClosure: false });
      }
    };

    for (const method of body.namedChildren) {
      if (!method || method.type !== "method_declaration") continue;
      const mName = method.childForFieldName("name")?.text;
      const mBody = method.childForFieldName("body");
      if (!mName) continue;

      if (mName === "__construct" && mBody) {
        // Inspect `$this->middleware(...)->only([...])->except([...])`
        for (const stmt of mBody.descendantsOfType("expression_statement")) {
          if (!stmt) continue;
          const expr = stmt.namedChildren.find((c): c is Node => c !== null);
          if (!expr) continue;
          let cur: Node | null = expr;
          let onlySet: Set<string> | null = null;
          let exceptSet: Set<string> | null = null;
          let mwArgs: Node[] | null = null;

          while (cur?.type === "member_call_expression") {
            const obj = cur.childForFieldName("object");
            const name = cur.childForFieldName("name")?.text ?? "";
            const args = getPhpArgExprs(cur);
            if (name === "only") {
              onlySet = new Set(args.flatMap((a) => extractPhpStringOrClassList(a)));
            } else if (name === "except") {
              exceptSet = new Set(args.flatMap((a) => extractPhpStringOrClassList(a)));
            } else if (name === "middleware" && obj?.text === "$this") {
              mwArgs = args;
              break;
            }
            cur = obj;
          }

          if (mwArgs && mwArgs[0]) {
            parseMiddlewareItemNode(mwArgs[0], onlySet, exceptSet, constructorRules);
          }
        }
      } else if (mName === "middleware" && method.text.includes("static") && mBody) {
        for (const ret of mBody.descendantsOfType("return_statement")) {
          if (!ret) continue;
          const arr = ret.namedChildren.find(
            (c): c is Node => c !== null && c.type === "array_creation_expression",
          );
          if (!arr) continue;
          for (const elem of arr.namedChildren) {
            if (!elem || elem.type !== "array_element_initializer") continue;
            const val = elem.namedChildren[elem.namedChildren.length - 1];
            if (val) parseMiddlewareItemNode(val, null, null, hasMiddlewareRules);
          }
        }
      }

      // Inspect parameter types for custom FormRequest (`StoreOrderRequest $request`)
      const params = method.childForFieldName("parameters");
      if (params) {
        const formReqs: string[] = [];
        for (const param of params.namedChildren) {
          if (!param) continue;
          const tNode = param.childForFieldName("type");
          if (!tNode) continue;
          const rawType = tNode.text.replace(/^\?/, "").trim();
          const leaf = rawType.split("\\").pop() ?? rawType;
          if (leaf !== "Request" && leaf.endsWith("Request")) {
            formReqs.push(resolvePhpTypeName(rawType));
            methodJsonBody.set(mName, true);
          }
        }
        if (formReqs.length > 0) methodFormRequests.set(mName, sortUtf8(formReqs));
      }

      // Inspect action body for `$this->authorize(...)`, `Gate::authorize(...)`, `$request->file(...)`, `$request->all()`
      if (mBody) {
        const authGuards = new Set<string>();
        for (const mc of mBody.descendantsOfType("member_call_expression")) {
          if (!mc) continue;
          const obj = mc.childForFieldName("object")?.text ?? "";
          const name = mc.childForFieldName("name")?.text ?? "";
          if (obj === "$this" && (name === "authorize" || name === "authorizeResource")) {
            const first = getPhpArgExprs(mc)[0];
            const ability = first ? unquotePhpPlainString(first) : null;
            authGuards.add(ability ? `authorize:${ability}` : "authorize");
          } else if (name === "file" || name === "hasFile" || name === "allFiles") {
            methodMultipart.set(mName, true);
          } else if (
            obj.endsWith("$request") &&
            (name === "validated" || name === "validate" || name === "json")
          ) {
            methodJsonBody.set(mName, true);
          }
        }
        for (const sc of mBody.descendantsOfType("scoped_call_expression")) {
          if (!sc) continue;
          const scopeLeaf = (sc.childForFieldName("scope")?.text ?? "").split("\\").pop() ?? "";
          const name = sc.childForFieldName("name")?.text ?? "";
          if (scopeLeaf === "Gate" && name === "authorize") {
            const first = getPhpArgExprs(sc)[0];
            const ability = first ? unquotePhpPlainString(first) : null;
            authGuards.add(ability ? `Gate::authorize:${ability}` : "Gate::authorize");
          }
        }
        if (authGuards.size > 0) {
          methodAuthorizeGuards.set(mName, sortUtf8([...authGuards]));
        }
      }
    }

    results.push({
      symbolId: `${filePath}::${className}`,
      filePath,
      className,
      fqcn,
      isFormRequest,
      constructorRules,
      hasMiddlewareRules,
      methodAuthorizeGuards,
      methodFormRequests,
      methodMultipart,
      methodJsonBody,
    });
  }

  return results;
}

/**
 * Parses Laravel 11 `bootstrap/app.php`, Laravel 8–10 `app/Http/Kernel.php`,
 * and `app/Providers/RouteServiceProvider.php` to recover middleware groups,
 * aliases, global stack, and outer `routes/*.php` mount prefixes/middlewares.
 */
export function extractLaravelBootstrapAndKernelConfig(
  files: readonly { path: string; rootNode: Node }[],
  normalizeRoutePath: (prefix: string, sub: string) => string,
): LaravelMiddlewareConfig {
  const aliases = new Map<string, string>();
  const groups = new Map<string, string[]>();
  const globalMiddlewares: string[] = [];
  const routeFileMounts: LaravelRouteFileMount[] = [];
  let healthRoute: { path: string; line: number; filePath: string } | null = null;
  let sourceFile: string | null = null;

  const appendToGroup = (groupName: string, items: readonly string[]): void => {
    const existing = groups.get(groupName) ?? [];
    for (const item of items) {
      if (!existing.includes(item)) existing.push(item);
    }
    groups.set(groupName, existing);
  };

  for (const file of files) {
    const normPath = file.path.replace(/^\/+/, "");
    const useRes = extractPhpImports(file.rootNode);
    const resolveClass = (raw: string): string => {
      const clean = raw.replace(/^\\+/, "");
      return useRes.useAliasMap.get(clean) ?? clean;
    };

    const parseItemTokens = (node: Node | undefined): string[] =>
      extractPhpStringOrClassList(node).map((tok) =>
        tok.includes(":") ? tok : resolveClass(tok),
      );

    // 1. Laravel 11 `bootstrap/app.php`
    if (normPath.endsWith("bootstrap/app.php")) {
      sourceFile = file.path;
      for (const mc of file.rootNode.descendantsOfType("member_call_expression")) {
        if (!mc) continue;
        const mName = mc.childForFieldName("name")?.text ?? "";
        const objText = mc.childForFieldName("object")?.text ?? "";

        if (mName === "withRouting") {
          const { named } = getPhpNamedAndPositionalArgs(mc);
          const webNode = named.get("web");
          const apiNode = named.get("api");
          const apiPrefixNode = named.get("apiPrefix");
          const apiPrefix = apiPrefixNode
            ? (unquotePhpPlainString(apiPrefixNode) ?? "api")
            : "api";

          const extractRouteRef = (n: Node | undefined): string | null => {
            if (!n) return null;
            const direct = unquotePhpPlainString(n);
            if (direct) return direct.replace(/^.*\/(routes\/.+)$/, "$1");
            const strs = n.descendantsOfType("string");
            for (const s of strs) {
              const v = s ? unquotePhpPlainString(s) : null;
              if (v && v.includes("routes/")) {
                const idx = v.indexOf("routes/");
                return v.slice(idx);
              }
            }
            return null;
          };

          const webTarget = extractRouteRef(webNode);
          if (webTarget) {
            routeFileMounts.push({
              routeFilePath: webTarget,
              prefix: "",
              middlewares: ["web"],
            });
          }
          const apiTarget = extractRouteRef(apiNode);
          if (apiTarget) {
            routeFileMounts.push({
              routeFilePath: apiTarget,
              prefix: apiPrefix,
              middlewares: ["api"],
            });
          }
          const healthNode = named.get("health");
          const healthPath = healthNode ? unquotePhpPlainString(healthNode) : null;
          if (healthPath) {
            healthRoute = {
              path: healthPath.startsWith("/") ? healthPath : `/${healthPath}`,
              line: mc.startPosition.row + 1,
              filePath: file.path,
            };
          }
        } else if (objText.includes("$middleware")) {
          const { positional, named } = getPhpNamedAndPositionalArgs(mc);
          if (mName === "alias" && positional[0]) {
            for (const [k, vNode] of extractPhpAssocNodes(positional[0]).entries()) {
              const cls = parseItemTokens(vNode)[0];
              if (cls) aliases.set(k, cls);
            }
          } else if (mName === "web" || mName === "api") {
            const added = [
              ...parseItemTokens(named.get("prepend")),
              ...parseItemTokens(named.get("append")),
              ...parseItemTokens(positional[0]),
            ];
            appendToGroup(mName, added);
          } else if (mName === "appendToGroup" || mName === "prependToGroup") {
            const gName = positional[0] ? unquotePhpPlainString(positional[0]) : null;
            if (gName && positional[1]) {
              appendToGroup(gName, parseItemTokens(positional[1]));
            }
          } else if (mName === "append" || mName === "prepend" || mName === "use") {
            globalMiddlewares.push(...parseItemTokens(positional[0]));
          }
        }
      }
    }

    // 2. Laravel 8-10 `app/Http/Kernel.php`
    if (normPath.endsWith("app/Http/Kernel.php")) {
      sourceFile = sourceFile ?? file.path;
      for (const prop of file.rootNode.descendantsOfType("property_declaration")) {
        if (!prop) continue;
        for (const elem of prop.descendantsOfType("property_element")) {
          if (!elem) continue;
          const varName = elem.namedChildren.find((c) => c?.type === "variable_name")?.text;
          const init = elem.namedChildren.find(
            (c) => c?.type === "array_creation_expression",
          );
          if (!varName || !init) continue;
          if (varName === "$middleware") {
            globalMiddlewares.push(...parseItemTokens(init));
          } else if (varName === "$middlewareGroups") {
            for (const [gName, vNode] of extractPhpAssocNodes(init).entries()) {
              appendToGroup(gName, parseItemTokens(vNode));
            }
          } else if (varName === "$routeMiddleware" || varName === "$middlewareAliases") {
            for (const [aName, vNode] of extractPhpAssocNodes(init).entries()) {
              const cls = parseItemTokens(vNode)[0];
              if (cls) aliases.set(aName, cls);
            }
          }
        }
      }
    }

    // 3. `RouteServiceProvider.php` (`require base_path('routes/...')` inside `Route::group(...)` or fluent `Route::prefix(...)->middleware(...)->group(...)`)
    if (normPath.endsWith("RouteServiceProvider.php")) {
      sourceFile = sourceFile ?? file.path;
      for (const expr of file.rootNode.descendantsOfType("expression_statement")) {
        if (!expr) continue;
        const inner = expr.namedChildren.find((c): c is Node => c !== null);
        if (!inner) continue;
        // Look for `Route::group([...], function () { require base_path('routes/...'); })` or fluent `Route::middleware(...)->prefix(...)->group(...)`
        let prefix = "";
        const mws: string[] = [];
        let bodyNode: Node | null = null;

        let cur: Node | null = inner;
        let isRoute = false;
        while (cur) {
          if (cur.type === "member_call_expression") {
            const name = cur.childForFieldName("name")?.text?.toLowerCase() ?? "";
            const args = getPhpArgExprs(cur);
            if (name === "prefix" && args[0]) {
              const p = unquotePhpPlainString(args[0]);
              if (p !== null) prefix = normalizeRoutePath(p, prefix);
            } else if (name === "middleware") {
              for (const a of args) mws.push(...parseItemTokens(a));
            } else if (name === "group" && args[0]) {
              bodyNode = args[0];
            }
            cur = cur.childForFieldName("object");
            continue;
          }
          if (cur.type === "scoped_call_expression") {
            const scope = (cur.childForFieldName("scope")?.text ?? "").split("\\").pop() ?? "";
            const name = cur.childForFieldName("name")?.text?.toLowerCase() ?? "";
            const args = getPhpArgExprs(cur);
            if (scope === "Route") {
              isRoute = true;
              if (name === "prefix" && args[0]) {
                const p = unquotePhpPlainString(args[0]);
                if (p !== null) prefix = normalizeRoutePath(p, prefix);
              } else if (name === "middleware") {
                for (const a of args) mws.push(...parseItemTokens(a));
              } else if (name === "group") {
                if (args.length >= 2) {
                  const opts = extractPhpAssocNodes(args[0]);
                  const pOpt = opts.get("prefix");
                  const pStr = pOpt ? unquotePhpPlainString(pOpt) : null;
                  if (pStr !== null) prefix = normalizeRoutePath(pStr, prefix);
                  const mwOpt = opts.get("middleware");
                  if (mwOpt) mws.push(...parseItemTokens(mwOpt));
                  bodyNode = args[1] ?? null;
                } else if (args[0]) {
                  bodyNode = args[0];
                }
              }
            }
          }
          break;
        }

        if (!isRoute || !bodyNode) continue;
        // Find any `require base_path('routes/...')` or `require __DIR__ . '/...'` inside bodyNode (or direct base_path arg)
        const targetNodes =
          bodyNode.type === "anonymous_function" || bodyNode.type === "arrow_function"
            ? bodyNode.descendantsOfType(["function_call_expression", "string"])
            : [bodyNode];
        for (const tn of targetNodes) {
          if (!tn) continue;
          const strVal =
            tn.type === "string"
              ? unquotePhpPlainString(tn)
              : (() => {
                  const s = tn.descendantsOfType("string")[0];
                  return s ? unquotePhpPlainString(s) : null;
                })();
          if (!strVal) continue;
          const cleanStr = strVal.replace(/^\/+/, "");
          if (cleanStr.startsWith("routes/") && cleanStr.endsWith(".php")) {
            routeFileMounts.push({
              routeFilePath: cleanStr,
              prefix: prefix === "/" ? "" : prefix.replace(/^\/+/, ""),
              middlewares: sortUtf8([...new Set(mws)]),
            });
          }
        }
      }
    }
  }

  return {
    sourceFile,
    aliases,
    groups,
    globalMiddlewares: sortUtf8([...new Set(globalMiddlewares)]),
    routeFileMounts,
    healthRoute,
  };
}
