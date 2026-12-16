import type { Node } from "web-tree-sitter";
import type { ExtractedCallSite, ExtractedImport } from "../extractors/symbols.js";
import type { ExtractedTypeRelation, SymbolAuthFact } from "./adapter.js";

export const GO_BUILTIN_AUTH_MIDDLEWARE_PATTERNS = [
  /gin\.BasicAuth\b/,
  /middleware\.BasicAuth/,
  /middleware\.KeyAuth/,
  /middleware\.JWT/,
  /echojwt\.(?:WithConfig|JWT)\b/,
  /jwtware\.New\b/,
  /keyauth\.New\b/,
  /basicauth\.New\b/,
];

export const GO_SAFE_FRAMEWORK_MIDDLEWARES = new Set([
  "Logger",
  "Recovery",
  "Recover",
  "Recoverer",
  "RequestID",
  "RealIP",
  "CORS",
  "CORSMiddleware",
  "Throttle",
  "RateLimiter",
  "Compress",
  "StripSlashes",
  "Timeout",
  "CleanPath",
]);

export function isGoBuiltInAuthToken(raw: string): boolean {
  const cleaned = raw.trim();
  if (!cleaned) return false;
  if (GO_BUILTIN_AUTH_MIDDLEWARE_PATTERNS.some((re) => re.test(cleaned))) {
    return true;
  }
  const leaf = cleaned.split(".").pop()?.replace(/\(\)$/, "") ?? cleaned;
  if (GO_SAFE_FRAMEWORK_MIDDLEWARES.has(leaf)) return false;
  return /^(?:Require|Ensure|Verify|Check|Validate)?(?:Auth|Admin|User|Role|Perm|Session|Jwt|JWT|Token|ApiKey|Bearer|BasicAuth)+(?:Middleware|Required|Check|Guard)?$/i.test(
    leaf,
  );
}

function stripGoPtrSlice(t: string): string {
  return t.replace(/^[*&[\]]+/, "").trim();
}

function normalizeGoTypeName(rawType: string, importMap: ReadonlyMap<string, string>): string {
  const cleaned = stripGoPtrSlice(rawType);
  const dotIdx = cleaned.indexOf(".");
  if (dotIdx > 0) {
    const pkg = cleaned.slice(0, dotIdx);
    if (importMap.has(pkg)) {
      return cleaned.slice(dotIdx + 1);
    }
  }
  return cleaned;
}

export function extractGoSymbolsRelationsCallsAndFacts(
  rootNode: Node,
  filePath: string,
  findEnclosingSymbol: (n: Node, fp: string) => string,
): {
  packageName: string;
  imports: ExtractedImport[];
  typeRelations: ExtractedTypeRelation[];
  callSites: ExtractedCallSite[];
  authFacts: SymbolAuthFact[];
  varTypes: Map<string, string>;
} {
  let packageName = "";
  const pkgNode = rootNode.descendantsOfType("package_clause")[0];
  if (pkgNode) {
    const id = pkgNode.namedChildren.find((c) => c?.type === "package_identifier");
    packageName = id?.text.trim() ?? "";
  }

  const imports: ExtractedImport[] = [];
  const importMap = new Map<string, string>();
  for (const spec of rootNode.descendantsOfType("import_spec")) {
    if (!spec) continue;
    const pathNode = spec.childForFieldName("path");
    const nameNode = spec.childForFieldName("name");
    const rawPath = pathNode?.text?.replace(/^["`]|["`]$/g, "") ?? "";
    if (!rawPath) continue;
    const alias = nameNode?.text ?? rawPath.split("/").pop() ?? rawPath;
    if (alias !== "_") importMap.set(alias, rawPath);
    imports.push({
      specifier: rawPath,
      is_dynamic: false,
      kind: nameNode?.text === "." ? "namespace" : "named",
      imported_name: rawPath.split("/").pop() ?? rawPath,
      local_name: alias,
      is_type_only: false,
      start_line: spec.startPosition.row + 1,
      start_col: spec.startPosition.column,
    });
  }

  const typeRelations: ExtractedTypeRelation[] = [];
  const varTypes = new Map<string, string>();

  // Struct embedded types & fields
  for (const ts of rootNode.descendantsOfType("type_spec")) {
    if (!ts) continue;
    const sName = ts.childForFieldName("name")?.text;
    const tNode = ts.childForFieldName("type");
    if (!sName || tNode?.type !== "struct_type") continue;
    const childId = `${filePath}::${sName}`;
    for (const fd of tNode.descendantsOfType("field_declaration")) {
      if (!fd) continue;
      const rawType = fd.childForFieldName("type")?.text ?? "";
      const fType = normalizeGoTypeName(rawType, importMap);
      const fieldNames = fd.childrenForFieldName("name").map((n) => n?.text).filter(Boolean) as string[];
      if (fieldNames.length === 0 && fType) {
        // Embedded struct or interface (`*store.Store`, `UnimplementedServer`)
        typeRelations.push({
          child_symbol_id: childId,
          parent_ref: fType,
          relation: "extends",
          file_path: filePath,
          start_line: fd.startPosition.row + 1,
        });
      } else if (fType) {
        for (const fName of fieldNames) {
          varTypes.set(fName, fType);
        }
      }
    }
  }

  // Track receiver & parameter types (`(s *Server)`, `db *gorm.DB`, `store *Store`)
  for (const param of rootNode.descendantsOfType("parameter_declaration")) {
    if (!param) continue;
    const fType = normalizeGoTypeName(param.childForFieldName("type")?.text ?? "", importMap);
    if (!fType) continue;
    for (const pNameNode of param.childrenForFieldName("name")) {
      const pName = pNameNode?.text;
      if (pName && !varTypes.has(pName)) {
        varTypes.set(pName, fType);
      }
    }
  }

  // Analyze top-level functions & methods for `symbol_auth_facts`
  const authFacts: SymbolAuthFact[] = [];
  for (const fnNode of rootNode.descendantsOfType([
    "function_declaration",
    "method_declaration",
  ])) {
    if (!fnNode) continue;
    const fnName = fnNode.childForFieldName("name")?.text;
    const body = fnNode.childForFieldName("body");
    if (!fnName || !body) continue;

    let symId = `${filePath}::${fnName}`;
    if (fnNode.type === "method_declaration") {
      const recv = fnNode.childForFieldName("receiver");
      const recvType = recv?.descendantsOfType("type_identifier")[0]?.text;
      if (recvType) symId = `${filePath}::${recvType}.${fnName}`;
    }

    const txt = body.text;
    const hasCredRead =
      /\b(?:GetHeader\s*\(\s*["']Authorization["']|Header\.Get\s*\(\s*["']Authorization["']|ExtractToken\s*\(|GetToken\s*\(|ParseToken\s*\(|BasicAuth\s*\(|ParseWithClaims|Bearer|X-API-Key|apiKey|Authorization|Authenticate\s*\(|CheckAccess\s*\(|currentUser|GetUserID|ValidateToken|GetUserCacheInfo|GetAdminUserCacheInfo|GetSession\b|\w*Authorizer\.Resolve\s*\()/i.test(
        txt,
      );
    const hasUnauthOutcome =
      /\b(?:StatusUnauthorized|StatusForbidden|AbortWithStatus\s*\(\s*(?:http\.)?(?:401|403|StatusUnauthorized|StatusForbidden)|AbortWithStatusJSON\s*\(\s*(?:http\.)?(?:401|403|StatusUnauthorized|StatusForbidden)|http\.Error\s*\([^)]*(?:401|403|StatusUnauthorized|StatusForbidden)|WriteHeader\s*\(\s*(?:http\.)?(?:401|403|StatusUnauthorized|StatusForbidden)|NewHTTPError\s*\(\s*(?:http\.)?(?:401|403|StatusUnauthorized|StatusForbidden)|SendStatus\s*\(\s*(?:fiber\.)?(?:401|403|StatusUnauthorized|StatusForbidden)|errors\.(?:Unauthorized|Forbidden)\b|ErrUnauthorized|ErrForbidden|ErrUnauthenticated)\b/.test(
        txt,
      ) ||
      (/\b(?:401|403|Unauthorized|Forbidden)\b/.test(txt) &&
        /\.(?:Abort|AbortWithStatus|AbortWithStatusJSON|WriteHeader)\s*\(/.test(txt));
    const hasPassthroughNext = /\.(?:Next|ServeHTTP)\s*\(/.test(txt);

    // Record both enforcing guards (`has_unauth_outcome: true`) and optional-auth passthroughs (`false`)
    if (hasCredRead && (hasUnauthOutcome || hasPassthroughNext)) {
      authFacts.push({
        symbol_id: symId,
        has_cred_read: true,
        has_unauth_outcome: hasUnauthOutcome,
      });
    }
  }

  // Extract call_sites (preserving enclosing function/method + struct type receiver resolution)
  const callSites: ExtractedCallSite[] = [];
  const seenCalls = new Set<string>();
  for (const call of rootNode.descendantsOfType("call_expression")) {
    if (!call) continue;
    const fn = call.childForFieldName("function");
    if (!fn) continue;
    const enclosing = findEnclosingSymbol(call, filePath);
    if (!enclosing || enclosing.endsWith("::<module>")) continue;

    if (fn.type === "identifier") {
      const k = `${enclosing}\0${fn.text}\0${call.startPosition.row}`;
      if (seenCalls.has(k)) continue;
      seenCalls.add(k);
      callSites.push({
        callee: fn.text,
        receiver: null,
        property: null,
        enclosing_symbol_id: enclosing,
        is_new: false,
        start_line: call.startPosition.row + 1,
        start_col: call.startPosition.column,
      });
    } else if (fn.type === "selector_expression") {
      const opText = fn.childForFieldName("operand")?.text ?? "";
      const fieldText = fn.childForFieldName("field")?.text ?? "";
      if (!opText || !fieldText) continue;
      const leafOp = opText.split(".").pop() ?? opText;
      const resolvedRecv =
        importMap.has(opText) ? opText : (varTypes.get(leafOp) ?? opText);
      const callee = `${opText}.${fieldText}`;
      const k = `${enclosing}\0${callee}\0${call.startPosition.row}`;
      if (seenCalls.has(k)) continue;
      seenCalls.add(k);
      callSites.push({
        callee,
        receiver: resolvedRecv,
        property: fieldText,
        enclosing_symbol_id: enclosing,
        is_new: false,
        start_line: call.startPosition.row + 1,
        start_col: call.startPosition.column,
      });
    }
  }

  return {
    packageName,
    imports,
    typeRelations,
    callSites,
    authFacts,
    varTypes,
  };
}
