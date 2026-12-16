import type { Node } from "web-tree-sitter";
import YAML from "yaml";
import type { ExtractedCallSite, ExtractedImport } from "../extractors/symbols.js";
import { normalizeLF, sortUtf8, utf8Compare } from "../utils/determinism.js";
import type {
  ExtractedTypeRelation,
  RepoFileInput,
  SymbolAuthFact,
} from "./adapter.js";

export const JAVA_KNOWN_EXTERNAL_TYPES = new Set([
  "Object",
  "Record",
  "Enum",
  "Serializable",
  "Comparable",
  "Cloneable",
  "AutoCloseable",
  "Exception",
  "RuntimeException",
  "Throwable",
  "WebSecurityConfigurerAdapter",
  "OncePerRequestFilter",
  "GenericFilterBean",
  "Filter",
  "HandlerInterceptor",
  "WebMvcConfigurer",
  "AsyncHandlerInterceptor",
  "ResponseEntityExceptionHandler",
  "AbstractHttpConfigurer",
  "JpaRepository",
  "CrudRepository",
  "PagingAndSortingRepository",
  "ReactiveCrudRepository",
  "ListCrudRepository",
]);

export const JAVA_KNOWN_EXTERNAL_PKG_PREFIXES = [
  "java.",
  "javax.",
  "jakarta.",
  "org.springframework.",
  "org.apache.",
  "com.fasterxml.",
  "io.swagger.",
  "io.micrometer.",
  "lombok.",
  "org.slf4j.",
];

export interface SpringSecurityRule {
  matcherKind: "anyRequest" | "patterns" | "dynamic";
  httpMethod: string | null;
  patterns: string[];
  decision: "permitAll" | "anonymous" | "authenticated" | "role" | "denyAll" | "unknown";
  guardLabel: string | null;
}

export interface SpringSecurityChainSpec {
  sourceFile: string;
  beanName: string;
  order: number;
  active: boolean;
  ambiguousCondition: boolean;
  securityMatcherPatterns: string[]; // empty => matches all requests
  securityMatcherHttpMethod: string | null;
  rules: SpringSecurityRule[];
  hasUnparsedRule: boolean;
  customFilters: string[];
}

export interface SpringSecurityWorkspaceModel {
  hasSecurityDependency: boolean;
  hasMethodSecurityAnnotation: boolean;
  hasActiveMethodSecurity: boolean;
  hasAnySecurityConfig: boolean;
  hasAmbiguousConfig: boolean;
  chains: SpringSecurityChainSpec[];
  interceptorClasses: string[];
}

export function isJavaExternalRef(ref: string): boolean {
  const leaf = ref.split(".").pop() ?? ref;
  if (JAVA_KNOWN_EXTERNAL_TYPES.has(ref) || JAVA_KNOWN_EXTERNAL_TYPES.has(leaf)) {
    return true;
  }
  return JAVA_KNOWN_EXTERNAL_PKG_PREFIXES.some((p) => ref.startsWith(p));
}

export function getJavaModifiersAnnotations(node: Node): Node[] {
  const mods = node.namedChildren.find((c) => c?.type === "modifiers");
  if (!mods) return [];
  return mods.namedChildren.filter(
    (c): c is Node =>
      c !== null && (c.type === "annotation" || c.type === "marker_annotation"),
  );
}

export function getJavaAnnName(ann: Node): string {
  const nameNode = ann.childForFieldName("name");
  const text = nameNode ? nameNode.text : "";
  return text.split(".").pop() ?? text;
}

function unquoteJavaLit(node: Node): string | null {
  if (node.type === "string_literal") {
    const t = node.text;
    if (t.startsWith('"""') && t.endsWith('"""') && t.length >= 6) {
      return t.slice(3, -3);
    }
    if (t.length >= 2 && t.startsWith('"') && t.endsWith('"')) {
      return t.slice(1, -1);
    }
  }
  return null;
}

function extractAnnStringAttr(ann: Node, keys: readonly string[]): string | null {
  const args = ann.childForFieldName("arguments");
  if (!args) return null;
  for (const child of args.namedChildren) {
    if (!child) continue;
    if (child.type === "element_value_pair") {
      const k = child.childForFieldName("key")?.text ?? "";
      if (keys.includes(k)) {
        const val = child.childForFieldName("value");
        if (val) {
          const s = unquoteJavaLit(val);
          if (s !== null) return s;
          if (val.type === "element_value_array_initializer") {
            for (const el of val.namedChildren) {
              const s2 = el ? unquoteJavaLit(el) : null;
              if (s2 !== null) return s2;
            }
          }
          return val.text;
        }
      }
    } else if (keys.includes("value") && child.type === "string_literal") {
      return unquoteJavaLit(child);
    }
  }
  return null;
}

function stripJavaGenerics(raw: string): string {
  return raw.replace(/<[^>]*>/g, "").trim();
}

export function extractJavaPackageImportsRelationsAndFacts(
  rootNode: Node,
  filePath: string,
  findEnclosingSymbol: (n: Node, fp: string) => string,
): {
  packageName: string;
  imports: ExtractedImport[];
  importAliasMap: Map<string, string>;
  typeRelations: ExtractedTypeRelation[];
  callSites: ExtractedCallSite[];
  authFacts: SymbolAuthFact[];
} {
  let packageName = "";
  const pkgNode = rootNode.descendantsOfType("package_declaration")[0];
  if (pkgNode) {
    const scoped = pkgNode.namedChildren.find(
      (c) => c?.type === "scoped_identifier" || c?.type === "identifier",
    );
    packageName = scoped?.text.trim() ?? "";
  }

  const imports: ExtractedImport[] = [];
  const importAliasMap = new Map<string, string>();
  for (const imp of rootNode.descendantsOfType("import_declaration")) {
    if (!imp) continue;
    const raw = imp.text.replace(/^import\s+(?:static\s+)?/, "").replace(/;$/, "").trim();
    if (!raw) continue;
    const leaf = raw.split(".").pop() ?? raw;
    if (leaf !== "*" && !importAliasMap.has(leaf)) {
      importAliasMap.set(leaf, raw);
    }
    imports.push({
      specifier: raw,
      is_dynamic: false,
      kind: leaf === "*" ? "namespace" : "named",
      imported_name: leaf,
      local_name: leaf,
      is_type_only: false,
      start_line: imp.startPosition.row + 1,
      start_col: imp.startPosition.column,
    });
  }

  const resolveTypeRef = (raw: string): string => {
    const clean = stripJavaGenerics(raw);
    if (!clean) return clean;
    if (clean.includes(".")) return clean;
    if (importAliasMap.has(clean)) return importAliasMap.get(clean)!;
    return packageName ? `${packageName}.${clean}` : clean;
  };

  const typeRelations: ExtractedTypeRelation[] = [];
  const authFacts: SymbolAuthFact[] = [];

  for (const decl of rootNode.descendantsOfType([
    "class_declaration",
    "interface_declaration",
    "record_declaration",
  ])) {
    if (!decl) continue;
    const clsName = decl.childForFieldName("name")?.text;
    if (!clsName) continue;
    const childId = `${filePath}::${clsName}`;
    const line = decl.startPosition.row + 1;

    const superNode = decl.childForFieldName("superclass");
    if (superNode) {
      const refRaw = superNode.text.replace(/^extends\s+/, "").trim();
      const ref = resolveTypeRef(refRaw);
      if (ref) {
        typeRelations.push({
          child_symbol_id: childId,
          parent_ref: ref,
          relation: "extends",
          file_path: filePath,
          start_line: line,
        });
      }
    }

    const ifacesNode =
      decl.childForFieldName("interfaces") ??
      decl.namedChildren.find((c) => c?.type === "extends_interfaces");
    if (ifacesNode) {
      for (const ti of ifacesNode.namedChildren) {
        if (!ti) continue;
        if (ti.type === "type_list") {
          for (const inner of ti.namedChildren) {
            if (!inner) continue;
            const ref = resolveTypeRef(inner.text);
            if (ref) {
              typeRelations.push({
                child_symbol_id: childId,
                parent_ref: ref,
                relation: "implements",
                file_path: filePath,
                start_line: line,
              });
            }
          }
        } else {
          const ref = resolveTypeRef(ti.text);
          if (ref) {
            typeRelations.push({
              child_symbol_id: childId,
              parent_ref: ref,
              relation: "implements",
              file_path: filePath,
              start_line: line,
            });
          }
        }
      }
    }

    // Check class methods for filter/interceptor/helper auth facts
    const body = decl.childForFieldName("body");
    if (body) {
      for (const m of body.namedChildren) {
        if (!m || m.type !== "method_declaration") continue;
        const mName = m.childForFieldName("name")?.text;
        if (!mName) continue;
        const mBody = m.childForFieldName("body");
        if (!mBody) continue;
        const txt = mBody.text;
        const hasCredRead =
          /\b(?:getHeader|Authorization|Bearer|SecurityContextHolder|Authentication|getUserPrincipal|getCookies|HttpHeaders\.AUTHORIZATION|JwtDecoder)\b/.test(
            txt,
          );
        const hasUnauthOutcome =
          /\b(?:setStatus\s*\(\s*(?:401|403|HttpServletResponse\.SC_UNAUTHORIZED|HttpServletResponse\.SC_FORBIDDEN)|sendError\s*\(\s*(?:401|403|HttpServletResponse\.SC_UNAUTHORIZED|HttpServletResponse\.SC_FORBIDDEN)|HttpStatus\.UNAUTHORIZED|HttpStatus\.FORBIDDEN|AuthenticationException|AccessDeniedException|ResponseStatusException\s*\(\s*HttpStatus\.(?:UNAUTHORIZED|FORBIDDEN))\b/.test(
            txt,
          );
        if (hasCredRead && hasUnauthOutcome) {
          authFacts.push({
            symbol_id: `${filePath}::${clsName}.${mName}`,
            has_cred_read: true,
            has_unauth_outcome: true,
          });
          if (
            mName === "doFilterInternal" ||
            mName === "doFilter" ||
            mName === "preHandle"
          ) {
            authFacts.push({
              symbol_id: childId,
              has_cred_read: true,
              has_unauth_outcome: true,
            });
          }
        }
      }
    }
  }

  // Collect field, local, and parameter declared types so instance calls resolve to target class/interface
  const varTypeMap = new Map<string, string>();
  for (const declNode of rootNode.descendantsOfType([
    "field_declaration",
    "local_variable_declaration",
    "formal_parameter",
  ])) {
    if (!declNode) continue;
    const typeNode = declNode.childForFieldName("type");
    const rawType = stripJavaGenerics(typeNode?.text ?? "");
    if (!rawType) continue;
    const resolvedType = resolveTypeRef(rawType);
    if (declNode.type === "formal_parameter") {
      const pName = declNode.childForFieldName("name")?.text;
      if (pName && !varTypeMap.has(pName)) varTypeMap.set(pName, resolvedType);
    } else {
      for (const vd of declNode.descendantsOfType("variable_declarator")) {
        const vName = vd?.childForFieldName("name")?.text;
        if (vName && !varTypeMap.has(vName)) varTypeMap.set(vName, resolvedType);
      }
    }
  }

  // Extract method invocations -> call_sites for cross-file service/repo call tracing
  const callSites: ExtractedCallSite[] = [];
  const seenCalls = new Set<string>();
  for (const inv of rootNode.descendantsOfType("method_invocation")) {
    if (!inv) continue;
    const nameNode = inv.childForFieldName("name");
    if (!nameNode) continue;
    const mName = nameNode.text;
    const objNode = inv.childForFieldName("object");
    const rawObj = objNode?.text ?? null;
    const cleanObj = rawObj ? rawObj.replace(/^this\./, "") : null;
    const resolvedRecv =
      rawObj === "super"
        ? "super"
        : rawObj === "this"
          ? "this"
          : cleanObj
            ? (varTypeMap.get(cleanObj) ??
              (cleanObj.includes(".") ? cleanObj : resolveTypeRef(cleanObj)))
            : null;
    const enclosing = findEnclosingSymbol(inv, filePath);
    if (!enclosing || enclosing.endsWith("::<module>")) continue;
    const callee = cleanObj ? `${cleanObj}.${mName}` : mName;
    const k = `${enclosing}\0${callee}\0${inv.startPosition.row}`;
    if (seenCalls.has(k)) continue;
    seenCalls.add(k);
    callSites.push({
      callee,
      receiver: resolvedRecv,
      property: cleanObj ? mName : null,
      enclosing_symbol_id: enclosing,
      is_new: false,
      start_line: inv.startPosition.row + 1,
      start_col: inv.startPosition.column,
    });
  }

  return {
    packageName,
    imports,
    importAliasMap,
    typeRelations,
    callSites,
    authFacts,
  };
}

/**
 * Loads default Spring Boot configuration key-values from
 * `application.properties` and `application.yml` / `application.yaml`.
 */
export function loadDefaultSpringProperties(
  repoFiles: readonly RepoFileInput[],
): Map<string, string> {
  const props = new Map<string, string>();
  const flattenYaml = (prefix: string, obj: unknown): void => {
    if (obj === null || obj === undefined) return;
    if (typeof obj === "string" || typeof obj === "number" || typeof obj === "boolean") {
      props.set(prefix, String(obj));
      return;
    }
    if (typeof obj === "object" && !Array.isArray(obj)) {
      for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
        const nextKey = prefix ? `${prefix}.${k}` : k;
        flattenYaml(nextKey, v);
      }
    }
  };

  for (const rf of repoFiles) {
    if (/(?:^|\/)(?:src\/test|test|tests)\//i.test(rf.path)) continue;
    const base = rf.path.split("/").pop() ?? rf.path;
    if (base === "application.yml" || base === "application.yaml") {
      try {
        const parsed = YAML.parse(rf.readContent());
        flattenYaml("", parsed);
      } catch {
        // ignore malformed yaml
      }
    } else if (base === "application.properties") {
      for (const rawLine of normalizeLF(rf.readContent()).split("\n")) {
        const line = rawLine.trim();
        if (!line || line.startsWith("#") || line.startsWith("!")) continue;
        const eqIdx = line.search(/[=:]/);
        if (eqIdx > 0) {
          const k = line.slice(0, eqIdx).trim();
          const v = line.slice(eqIdx + 1).trim();
          if (k) props.set(k, v);
        }
      }
    }
  }
  return props;
}

function evaluateConditionalAnnotations(
  anns: readonly Node[],
  appProps: ReadonlyMap<string, string>,
): { active: boolean; ambiguous: boolean } {
  let hasCond = false;
  for (const ann of anns) {
    const aName = getJavaAnnName(ann);
    if (aName === "ConditionalOnProperty") {
      hasCond = true;
      const propName =
        extractAnnStringAttr(ann, ["name", "value"])?.trim() ?? null;
      const havingValue =
        extractAnnStringAttr(ann, ["havingValue"])?.trim() ?? null;
      const matchIfMissing =
        ann.text.includes("matchIfMissing = true") ||
        ann.text.includes("matchIfMissing=true");
      if (!propName) return { active: true, ambiguous: true };
      const configured = appProps.get(propName);
      if (configured === undefined) {
        if (!matchIfMissing) return { active: false, ambiguous: false };
      } else if (havingValue !== null) {
        if (configured.toLowerCase() !== havingValue.toLowerCase()) {
          return { active: false, ambiguous: false };
        }
      } else if (configured.toLowerCase() === "false") {
        return { active: false, ambiguous: false };
      }
    } else if (aName === "Profile") {
      // Static profile annotation — check if spring.profiles.active includes it or `!test`
      const profVal = extractAnnStringAttr(ann, ["value"])?.trim() ?? "";
      const activeProf = appProps.get("spring.profiles.active") ?? "";
      if (profVal && !activeProf) {
        return { active: true, ambiguous: true };
      }
      if (profVal && activeProf) {
        const activeList = activeProf.split(",").map((s) => s.trim());
        const neg = profVal.startsWith("!");
        const target = neg ? profVal.slice(1) : profVal;
        const matches = activeList.includes(target);
        if (neg ? matches : !matches) {
          return { active: false, ambiguous: false };
        }
      }
    } else if (aName.startsWith("Conditional")) {
      // Unknown `@ConditionalOnBean`, `@ConditionalOnExpression`, etc.
      return { active: true, ambiguous: true };
    }
  }
  void hasCond;
  return { active: true, ambiguous: false };
}

function parseOrderValue(anns: readonly Node[]): number {
  for (const ann of anns) {
    if (getJavaAnnName(ann) === "Order") {
      const m = /-?\d+/.exec(ann.text);
      if (m) return Number.parseInt(m[0], 10);
    }
  }
  return Number.MAX_SAFE_INTEGER;
}

/**
 * Spring Ant-style path matcher supporting `**`, `*`, `?`, and `{param}` segments.
 */
export function matchSpringAntPattern(pattern: string, routePath: string): boolean {
  const cleanPat = "/" + pattern.replace(/^\/+|\/+$/g, "");
  const cleanRoute = "/" + routePath.replace(/^\/+|\/+$/g, "");
  if (cleanPat === "/**" || cleanPat === "/*") {
    return cleanPat === "/**" || cleanRoute.split("/").filter(Boolean).length <= 1;
  }

  const patSegs = cleanPat.split("/").filter(Boolean);
  const routeSegs = cleanRoute.split("/").filter(Boolean);

  const matchSeg = (p: string, r: string): boolean => {
    if (p === "*") return true;
    if (p.startsWith("{") && p.endsWith("}")) return true;
    if (r.startsWith("{") && r.endsWith("}") && p === "*") return true;
    const regexStr =
      "^" +
      p
        .replace(/[.+^$|()[\]\\]/g, "\\$&")
        .replace(/\{[^}]+\}/g, "[^/]+")
        .replace(/\*/g, "[^/]*")
        .replace(/\?/g, "[^/]") +
      "$";
    return new RegExp(regexStr).test(r);
  };

  const memo = new Map<string, boolean>();
  const dp = (i: number, j: number): boolean => {
    const k = `${i}:${j}`;
    if (memo.has(k)) return memo.get(k)!;
    let ans = false;
    if (i === patSegs.length && j === routeSegs.length) {
      ans = true;
    } else if (i < patSegs.length && patSegs[i] === "**") {
      ans = dp(i + 1, j) || (j < routeSegs.length && dp(i, j + 1));
    } else if (i < patSegs.length && j < routeSegs.length) {
      ans = matchSeg(patSegs[i]!, routeSegs[j]!) && dp(i + 1, j + 1);
    }
    memo.set(k, ans);
    return ans;
  };

  return dp(0, 0);
}

interface FluentChainStep {
  method: string;
  args: Node[];
  node: Node;
}

function flattenJavaCallChain(expr: Node): FluentChainStep[] {
  const steps: FluentChainStep[] = [];
  let cur: Node | null = expr;
  while (cur?.type === "method_invocation") {
    const name = cur.childForFieldName("name")?.text ?? "";
    const argsNode = cur.childForFieldName("arguments");
    const args = argsNode
      ? argsNode.namedChildren.filter((c): c is Node => c !== null)
      : [];
    steps.unshift({ method: name, args, node: cur });
    cur = cur.childForFieldName("object");
  }
  return steps;
}

function extractRuleAction(
  methodName: string,
  args: readonly Node[],
): { decision: SpringSecurityRule["decision"]; guardLabel: string | null } | null {
  switch (methodName) {
    case "permitAll":
      return { decision: "permitAll", guardLabel: null };
    case "anonymous":
      return { decision: "anonymous", guardLabel: null };
    case "authenticated":
    case "fullyAuthenticated":
    case "rememberMe":
      return { decision: "authenticated", guardLabel: `spring:${methodName}` };
    case "denyAll":
      return { decision: "denyAll", guardLabel: "spring:denyAll" };
    case "hasRole":
    case "hasAnyRole":
    case "hasAuthority":
    case "hasAnyAuthority": {
      const roleArgs = args
        .map((a) => unquoteJavaLit(a))
        .filter((s): s is string => s !== null);
      return {
        decision: "role",
        guardLabel:
          roleArgs.length > 0
            ? `spring:${methodName}(${roleArgs.join(",")})`
            : `spring:${methodName}`,
      };
    }
    case "access":
      return { decision: "unknown", guardLabel: null };
    default:
      return null;
  }
}

function parseAuthorizationBlock(blockRoot: Node): {
  rules: SpringSecurityRule[];
  hasUnparsedRule: boolean;
} {
  const rules: SpringSecurityRule[] = [];
  let hasUnparsedRule = false;

  // Walk statements inside block / lambda in exact source order
  const stmts = blockRoot.descendantsOfType("expression_statement");
  const allChains: FluentChainStep[][] = [];
  if (stmts.length > 0) {
    for (const st of stmts) {
      if (!st) continue;
      const expr = st.namedChildren.find((c) => c?.type === "method_invocation");
      if (expr) allChains.push(flattenJavaCallChain(expr));
    }
  } else if (blockRoot.type === "method_invocation") {
    allChains.push(flattenJavaCallChain(blockRoot));
  } else {
    for (const inv of blockRoot.namedChildren) {
      if (inv?.type === "method_invocation") {
        allChains.push(flattenJavaCallChain(inv));
      }
    }
  }

  for (const steps of allChains) {
    let pendingMatcher: {
      kind: SpringSecurityRule["matcherKind"];
      httpMethod: string | null;
      patterns: string[];
    } | null = null;

    for (const step of steps) {
      const m = step.method;
      if (m === "anyRequest") {
        pendingMatcher = { kind: "anyRequest", httpMethod: null, patterns: ["/**"] };
        continue;
      }
      if (
        m === "requestMatchers" ||
        m === "antMatchers" ||
        m === "mvcMatchers" ||
        m === "regexMatchers"
      ) {
        let httpMethod: string | null = null;
        const patterns: string[] = [];
        let hasDynamicArg = false;

        for (const a of step.args) {
          const str = unquoteJavaLit(a);
          if (str !== null) {
            patterns.push(str);
          } else if (/\bHttpMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b/.test(a.text)) {
            const hm = /\bHttpMethod\.([A-Z]+)\b/.exec(a.text);
            if (hm && hm[1]) httpMethod = hm[1];
          } else if (m === "mvcMatchers" && a.type === "method_invocation") {
            hasDynamicArg = true;
          } else {
            hasDynamicArg = true;
          }
        }
        pendingMatcher = {
          kind: hasDynamicArg && patterns.length === 0 ? "dynamic" : "patterns",
          httpMethod,
          patterns,
        };
        if (hasDynamicArg && patterns.length === 0) {
          hasUnparsedRule = true;
        }
        continue;
      }

      const action = extractRuleAction(m, step.args);
      if (action) {
        if (action.decision === "unknown") hasUnparsedRule = true;
        if (pendingMatcher) {
          rules.push({
            matcherKind: pendingMatcher.kind,
            httpMethod: pendingMatcher.httpMethod,
            patterns: pendingMatcher.patterns,
            decision: action.decision,
            guardLabel: action.guardLabel,
          });
          pendingMatcher = null;
        } else {
          // Single-step trailing rule inside chained builder (rare, fail-closed if unknown)
          hasUnparsedRule = true;
        }
      }
    }
  }

  return { rules, hasUnparsedRule };
}

export function extractSpringSecurityModel(
  files: readonly { path: string; rootNode: Node }[],
  hasSecurityDep: boolean,
  appProps: ReadonlyMap<string, string>,
): SpringSecurityWorkspaceModel {
  let hasMethodSecurityAnnotation = false;
  let hasActiveMethodSecurity = false;
  let hasAnySecurityConfig = false;
  let hasAmbiguousConfig = false;
  const chains: SpringSecurityChainSpec[] = [];
  const interceptorClasses: string[] = [];

  for (const file of files) {
    for (const cls of file.rootNode.descendantsOfType("class_declaration")) {
      if (!cls) continue;
      const clsName = cls.childForFieldName("name")?.text ?? "";
      const clsAnns = getJavaModifiersAnnotations(cls);
      const clsCond = evaluateConditionalAnnotations(clsAnns, appProps);
      const clsOrder = parseOrderValue(clsAnns);

      const enablesMethodSec = clsAnns.some((a) => {
        const n = getJavaAnnName(a);
        return n === "EnableMethodSecurity" || n === "EnableGlobalMethodSecurity";
      });
      if (enablesMethodSec) {
        hasMethodSecurityAnnotation = true;
        if (clsCond.active) {
          hasActiveMethodSecurity = true;
        }
      }

      const superText = cls.childForFieldName("superclass")?.text ?? "";
      const ifacesText = cls.childForFieldName("interfaces")?.text ?? "";
      const isBoot2WebSec = /\bWebSecurityConfigurerAdapter\b/.test(superText);
      const isWebMvcConfig = /\bWebMvcConfigurer\b/.test(ifacesText);

      const body = cls.childForFieldName("body");
      if (!body) continue;

      for (const method of body.namedChildren) {
        if (!method || method.type !== "method_declaration") continue;
        const mName = method.childForFieldName("name")?.text ?? "";
        const mRetType = method.childForFieldName("type")?.text ?? "";
        const mAnns = getJavaModifiersAnnotations(method);
        const mBody = method.childForFieldName("body");
        if (!mBody) continue;

        if (isWebMvcConfig && mName === "addInterceptors") {
          for (const inv of mBody.descendantsOfType("method_invocation")) {
            if (!inv) continue;
            if (inv.childForFieldName("name")?.text === "addInterceptor") {
              const args = inv.childForFieldName("arguments");
              const first = args?.namedChildren.find((c) => c !== null);
              if (first) {
                if (first.type === "object_creation_expression") {
                  const t = first.childForFieldName("type")?.text?.split("<")[0]?.split(".").pop();
                  if (t) interceptorClasses.push(t);
                } else {
                  const idLeaf = first.text.trim();
                  if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(idLeaf)) {
                    interceptorClasses.push(idLeaf);
                  }
                }
              }
            }
          }
          continue;
        }

        const isFilterChainBean =
          mAnns.some((a) => getJavaAnnName(a) === "Bean") &&
          mRetType.split("<")[0]?.split(".").pop() === "SecurityFilterChain";
        const isBoot2ConfigureHttp =
          isBoot2WebSec &&
          mName === "configure" &&
          (method.childForFieldName("parameters")?.text.includes("HttpSecurity") ?? false);

        if (!isFilterChainBean && !isBoot2ConfigureHttp) continue;

        hasAnySecurityConfig = true;
        const mCond = evaluateConditionalAnnotations(mAnns, appProps);
        const isActive = clsCond.active && mCond.active;
        const isAmb = clsCond.ambiguous || mCond.ambiguous;
        if (isAmb) hasAmbiguousConfig = true;

        const mOrder = parseOrderValue(mAnns);
        const order = mOrder !== Number.MAX_SAFE_INTEGER ? mOrder : clsOrder;

        const secMatcherPatterns: string[] = [];
        let secMatcherHttpMethod: string | null = null;
        const rules: SpringSecurityRule[] = [];
        let hasUnparsedRule = false;
        const customFilters: string[] = [];

        for (const inv of mBody.descendantsOfType("method_invocation")) {
          if (!inv) continue;
          const callName = inv.childForFieldName("name")?.text ?? "";
          const args = inv.childForFieldName("arguments")?.namedChildren.filter(
            (c): c is Node => c !== null,
          ) ?? [];

          if (callName === "securityMatcher" || callName === "securityMatchers") {
            for (const a of args) {
              const s = unquoteJavaLit(a);
              if (s !== null) secMatcherPatterns.push(s);
              else if (/\bHttpMethod\.([A-Z]+)\b/.test(a.text)) {
                const hm = /\bHttpMethod\.([A-Z]+)\b/.exec(a.text);
                if (hm?.[1]) secMatcherHttpMethod = hm[1];
              }
            }
          } else if (
            callName === "authorizeHttpRequests" ||
            callName === "authorizeRequests"
          ) {
            if (args[0]?.type === "lambda_expression") {
              const lamBody = args[0].childForFieldName("body");
              if (lamBody) {
                const parsedBlock = parseAuthorizationBlock(lamBody);
                rules.push(...parsedBlock.rules);
                if (parsedBlock.hasUnparsedRule) hasUnparsedRule = true;
              }
            } else if (callName === "authorizeRequests") {
              // Boot 2 fluent chain on `http.authorizeRequests().antMatchers(...)...`
              // Walk upward to enclosing statement and parse `.authorizeRequests()` onward
              let stNode: Node | null = inv;
              while (stNode && stNode.type !== "expression_statement") {
                stNode = stNode.parent;
              }
              if (stNode) {
                const parsedStmt = parseAuthorizationBlock(stNode);
                rules.push(...parsedStmt.rules);
                if (parsedStmt.hasUnparsedRule) hasUnparsedRule = true;
              }
            } else if (args[0]) {
              // Customizer method reference like `Customizer.withDefaults()` or helper method
              hasUnparsedRule = true;
            }
          } else if (
            callName === "addFilterBefore" ||
            callName === "addFilterAfter" ||
            callName === "addFilterAt"
          ) {
            const first = args[0];
            if (first) {
              if (first.type === "object_creation_expression") {
                const fn = first.childForFieldName("type")?.text?.split("<")[0]?.split(".").pop();
                if (fn) customFilters.push(fn);
              } else {
                const leaf = first.text.trim();
                if (leaf) customFilters.push(leaf);
              }
            }
          }
        }

        // Handle Boot 2 `http.requestMatchers().antMatchers("/api/**").authorizeRequests()...`
        if (secMatcherPatterns.length === 0) {
          for (const st of mBody.descendantsOfType("expression_statement")) {
            if (!st) continue;
            const topInv = st.namedChildren.find((c) => c?.type === "method_invocation");
            if (!topInv) continue;
            const steps = flattenJavaCallChain(topInv);
            const hasReqMatchers = steps.some((s) => s.method === "requestMatchers");
            if (!hasReqMatchers) continue;
            for (let i = 0; i < steps.length; i++) {
              const step = steps[i]!;
              if (step.method === "authorizeRequests" || step.method === "authorizeHttpRequests") {
                break;
              }
              if (step.method === "antMatchers" || step.method === "mvcMatchers" || step.method === "requestMatchers") {
                for (const a of step.args) {
                  const str = unquoteJavaLit(a);
                  if (str !== null) secMatcherPatterns.push(str);
                }
              }
            }
          }
        }

        chains.push({
          sourceFile: file.path,
          beanName: `${clsName}.${mName}`,
          order,
          active: isActive,
          ambiguousCondition: isAmb,
          securityMatcherPatterns: secMatcherPatterns,
          securityMatcherHttpMethod: secMatcherHttpMethod,
          rules,
          hasUnparsedRule,
          customFilters: sortUtf8([...new Set(customFilters)]),
        });
      }
    }
  }

  chains.sort(
    (a, b) =>
      a.order - b.order ||
      utf8Compare(a.sourceFile, b.sourceFile) ||
      utf8Compare(a.beanName, b.beanName),
  );

  return {
    hasSecurityDependency: hasSecurityDep,
    hasMethodSecurityAnnotation,
    hasActiveMethodSecurity,
    hasAnySecurityConfig,
    hasAmbiguousConfig,
    chains,
    interceptorClasses: sortUtf8([...new Set(interceptorClasses)]),
  };
}

export function evaluateSpringEndpointSecurity(
  httpMethod: string,
  routePath: string,
  secModel: SpringSecurityWorkspaceModel,
): {
  chainGuards: string[];
  explicitPermitAll: boolean;
  ambiguousOrUnparsed: boolean;
} {
  const activeChains = secModel.chains.filter((c) => c.active);
  if (activeChains.length === 0) {
    if (secModel.hasAnySecurityConfig || secModel.hasAmbiguousConfig) {
      // Every chain was explicitly disabled by `@ConditionalOnProperty` or `@Profile`
      if (secModel.hasAmbiguousConfig) {
        return { chainGuards: [], explicitPermitAll: false, ambiguousOrUnparsed: true };
      }
      return { chainGuards: [], explicitPermitAll: true, ambiguousOrUnparsed: false };
    }
    if (secModel.hasSecurityDependency) {
      // `spring-boot-starter-security` present with zero in-repo chain definitions -> fail-closed
      return { chainGuards: [], explicitPermitAll: false, ambiguousOrUnparsed: true };
    }
    return { chainGuards: [], explicitPermitAll: false, ambiguousOrUnparsed: false };
  }

  // Spring Security `FilterChainProxy` sends each request to the FIRST matching `SecurityFilterChain`
  let winningChain: SpringSecurityChainSpec | null = null;
  for (const chain of activeChains) {
    if (chain.ambiguousCondition) {
      return { chainGuards: [], explicitPermitAll: false, ambiguousOrUnparsed: true };
    }
    if (chain.securityMatcherPatterns.length === 0) {
      winningChain = chain;
      break;
    }
    if (
      chain.securityMatcherHttpMethod &&
      httpMethod !== "ANY" &&
      chain.securityMatcherHttpMethod !== httpMethod
    ) {
      continue;
    }
    if (chain.securityMatcherPatterns.some((pat) => matchSpringAntPattern(pat, routePath))) {
      winningChain = chain;
      break;
    }
  }

  if (!winningChain) {
    // Request doesn't match any narrowed security filter chain -> not gated by Spring Security chains
    return { chainGuards: [], explicitPermitAll: false, ambiguousOrUnparsed: false };
  }

  // First-match rule wins inside the winning SecurityFilterChain
  for (const rule of winningChain.rules) {
    if (rule.matcherKind === "dynamic") {
      return { chainGuards: [], explicitPermitAll: false, ambiguousOrUnparsed: true };
    }
    if (
      rule.httpMethod &&
      httpMethod !== "ANY" &&
      rule.httpMethod !== httpMethod
    ) {
      continue;
    }
    const matches =
      rule.matcherKind === "anyRequest" ||
      rule.patterns.some((pat) => matchSpringAntPattern(pat, routePath));
    if (!matches) continue;

    if (rule.decision === "permitAll" || rule.decision === "anonymous") {
      return { chainGuards: [], explicitPermitAll: true, ambiguousOrUnparsed: false };
    }
    if (
      rule.decision === "authenticated" ||
      rule.decision === "role" ||
      rule.decision === "denyAll"
    ) {
      return {
        chainGuards: rule.guardLabel ? [rule.guardLabel] : ["spring:authenticated"],
        explicitPermitAll: false,
        ambiguousOrUnparsed: false,
      };
    }
    return { chainGuards: [], explicitPermitAll: false, ambiguousOrUnparsed: true };
  }

  if (winningChain.hasUnparsedRule || winningChain.rules.length === 0) {
    return { chainGuards: [], explicitPermitAll: false, ambiguousOrUnparsed: true };
  }

  return { chainGuards: [], explicitPermitAll: false, ambiguousOrUnparsed: false };
}
