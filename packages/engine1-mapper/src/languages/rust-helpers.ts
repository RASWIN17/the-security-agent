import path from "node:path";
import type { Node } from "web-tree-sitter";
import type {
  ExtractedCallSite,
  ExtractedImport,
  ImportKind,
} from "../extractors/symbols.js";
import type {
  AdapterFileResult,
  ExtractedTypeRelation,
  ExtractedValueAlias,
  SymbolAuthFact,
} from "./adapter.js";

export const RUST_SAFE_FRAMEWORK_EXTRACTORS_AND_LAYERS = new Set([
  // Axum / Tower-HTTP safe layers
  "CorsLayer",
  "TraceLayer",
  "CompressionLayer",
  "DecompressionLayer",
  "TimeoutLayer",
  "RequestBodyLimitLayer",
  "DefaultBodyLimit",
  "SetResponseHeaderLayer",
  "PropagateRequestIdLayer",
  "RequestIdLayer",
  "SetRequestIdLayer",
  "CatchPanicLayer",
  "NormalizePathLayer",
  "AddExtensionLayer",
  "HandleErrorLayer",
  "ConcurrencyLimitLayer",
  "BufferLayer",
  "GovernorLayer",
  "RateLimitLayer",
  "Extension",
  // Actix-web safe middlewares & extractors
  "Logger",
  "Compress",
  "NormalizePath",
  "Cors",
  "DefaultHeaders",
  "ErrorHandlers",
  "Data",
  "ReqData",
  "HttpRequest",
  "Payload",
  // Shared / Axum / Actix / Rocket standard non-auth extractors
  "State",
  "Path",
  "Query",
  "Json",
  "Form",
  "HeaderMap",
  "Method",
  "Uri",
  "OriginalUri",
  "Version",
  "Host",
  "RawQuery",
  "RawForm",
  "Bytes",
  "String",
  "Multipart",
  "TempFile",
  "WebSocketUpgrade",
  "ConnectInfo",
  "MatchedPath",
  "CookieJar",
  "PrivateCookieJar",
  "SignedCookieJar",
  "FlashMessage",
  "Shutdown",
  "Config",
  "DbConn",
  "IpAddr",
  "ClientIp",
]);

export const RUST_BUILTIN_AUTH_PATTERNS = [
  /\bRequireAuthorizationLayer\b/,
  /\bAsyncRequireAuthorizationLayer\b/,
  /\bValidateRequestHeaderLayer\b/,
  /\bHttpAuthentication\b/,
  /\bBearerAuth\b/,
  /\bBasicAuth\b/,
  /\bTypedHeader\s*<\s*Authorization\b/,
];

export function isRustBuiltInAuthToken(raw: string): boolean {
  const cleaned = raw.trim();
  if (!cleaned) return false;
  if (RUST_BUILTIN_AUTH_PATTERNS.some((re) => re.test(cleaned))) {
    return true;
  }
  const leaf = cleaned.split("::").pop()?.split("<")[0]?.replace(/\(\)$/, "") ?? cleaned;
  if (RUST_SAFE_FRAMEWORK_EXTRACTORS_AND_LAYERS.has(leaf)) return false;
  return /^(?:Require|Ensure|Verify|Check|Validate)?(?:Auth(?:enticat(?:ed|ion)|oriz(?:ed|ation))?|Admin|UserGuard|SessionUser|CurrentUser|Claims|Jwt|JWT|Token|ApiKey|Bearer|BasicAuth|Permission|Role)+(?:Middleware|Layer|Guard|Extractor|Headers)?$/i.test(
    leaf,
  );
}

export interface RustFromRequestDef {
  typeName: string;
  filePath: string;
  isDirectAuth: boolean;
  delegatesTo: string[];
  hasRejectOrCredCheck: boolean;
}

export interface RustMacroGuardInfo {
  macroName: string;
  isDirectAuth: boolean;
  delegatesTo: string[];
  hasRejectOrCredCheck: boolean;
}

function stripRustTypeWrappers(raw: string): string {
  let cur = raw.trim().replace(/^&\s*(?:mut\s+)?(?:'[a-z_]+\s+)?/i, "").trim();
  const wrapperRe = /^(?:Arc|Rc|Box|Mutex|RwLock|State|Data|Extension|Option|Result|web::Data|web::Json|web::Query|web::Path|extract::State)\s*<\s*(.+)\s*>$/;
  for (let i = 0; i < 4; i++) {
    const m = wrapperRe.exec(cur);
    if (!m || !m[1]) break;
    cur = m[1].trim();
  }
  // Drop generic lifetime / type params (`Foo<'a, T>` -> `Foo`, `path::to::Foo` -> `Foo`)
  const noGen = cur.split("<")[0]?.trim() ?? cur;
  return noGen.split("::").pop()?.trim() ?? noGen;
}

export function rustModulePrefixFromPath(filePath: string): string {
  const clean = path.posix.normalize(filePath).replace(/^\/+/, "");
  const noSrc = clean.startsWith("src/") ? clean.slice(4) : clean;
  if (noSrc === "lib.rs" || noSrc === "main.rs") return "";
  if (noSrc.endsWith("/mod.rs")) {
    return noSrc.slice(0, -"/mod.rs".length).split("/").filter(Boolean).join("::");
  }
  return noSrc.replace(/\.rs$/i, "").split("/").filter(Boolean).join("::");
}

function expandRustUseTree(
  node: Node,
  prefix: string,
  out: Array<{ path: string; alias: string; kind: ImportKind }>,
): void {
  const t = node.type;
  if (t === "identifier" || t === "crate" || t === "super" || t === "self") {
    const full = prefix ? `${prefix}::${node.text}` : node.text;
    out.push({ path: full, alias: node.text, kind: "named" });
    return;
  }
  if (t === "scoped_identifier" || t === "metavariable") {
    const full = prefix ? `${prefix}::${node.text}` : node.text;
    const leaf = node.text.split("::").pop() ?? node.text;
    out.push({ path: full, alias: leaf, kind: "named" });
    return;
  }
  if (t === "use_as_clause") {
    const pNode = node.childForFieldName("path");
    const aNode = node.childForFieldName("alias");
    if (pNode) {
      const full = prefix ? `${prefix}::${pNode.text}` : pNode.text;
      const alias = aNode?.text ?? (pNode.text.split("::").pop() ?? pNode.text);
      out.push({ path: full, alias, kind: "named" });
    }
    return;
  }
  if (t === "use_wildcard") {
    const modNode = node.namedChildren[0];
    const full = prefix
      ? modNode
        ? `${prefix}::${modNode.text}`
        : prefix
      : (modNode?.text ?? "");
    if (full) out.push({ path: `${full}::*`, alias: "*", kind: "namespace" });
    return;
  }
  if (t === "scoped_use_list") {
    const pathNode = node.childForFieldName("path");
    const listNode = node.childForFieldName("list");
    const nextPrefix = pathNode
      ? prefix
        ? `${prefix}::${pathNode.text}`
        : pathNode.text
      : prefix;
    if (listNode) {
      for (const ch of listNode.namedChildren) {
        if (ch) expandRustUseTree(ch, nextPrefix, out);
      }
    }
    return;
  }
  if (t === "use_list") {
    for (const ch of node.namedChildren) {
      if (ch) expandRustUseTree(ch, prefix, out);
    }
    return;
  }
  for (const ch of node.namedChildren) {
    if (ch) expandRustUseTree(ch, prefix, out);
  }
}

export function extractRustImportsNamespacesRelationsCallsAndFacts(
  rootNode: Node,
  filePath: string,
  findEnclosingSymbol: (node: Node, fp: string) => string,
): {
  namespaceDecl: NonNullable<AdapterFileResult["namespace_decl"]>;
  imports: ExtractedImport[];
  typeRelations: ExtractedTypeRelation[];
  valueAliases: ExtractedValueAlias[];
  callSites: ExtractedCallSite[];
  authFacts: SymbolAuthFact[];
  fromRequestDefs: RustFromRequestDef[];
  macroGuardDefs: RustMacroGuardInfo[];
  macroInvokedGuardTypes: string[];
  varTypes: Map<string, string>;
} {
  const namespaceDecl: NonNullable<AdapterFileResult["namespace_decl"]> = {
    package_or_namespace: rustModulePrefixFromPath(filePath),
    autoload_convention: "rust_mod",
  };

  // 1. `use` imports
  const imports: ExtractedImport[] = [];
  for (const u of rootNode.descendantsOfType("use_declaration")) {
    if (!u) continue;
    const arg = u.childForFieldName("argument") ?? u.namedChildren.find((c) => c !== null && c.type !== "visibility_modifier");
    if (!arg) continue;
    const expanded: Array<{ path: string; alias: string; kind: ImportKind }> = [];
    expandRustUseTree(arg, "", expanded);
    for (const item of expanded) {
      const modSpec = item.path.includes("::")
        ? item.path.slice(0, item.path.lastIndexOf("::"))
        : item.path;
      const impName = item.path.split("::").pop() ?? item.path;
      imports.push({
        specifier: modSpec,
        is_dynamic: false,
        kind: item.kind,
        imported_name: impName,
        local_name: item.alias,
        is_type_only: false,
        start_line: u.startPosition.row + 1,
        start_col: u.startPosition.column,
      });
    }
  }

  // 2. `type Alias = Target;` aliases
  const valueAliases: ExtractedValueAlias[] = [];
  for (const ti of rootNode.descendantsOfType("type_item")) {
    if (!ti) continue;
    const name = ti.childForFieldName("name")?.text;
    const typeNode = ti.childForFieldName("type");
    if (!name || !typeNode) continue;
    const targetLeaf = stripRustTypeWrappers(typeNode.text);
    if (targetLeaf && targetLeaf !== name) {
      valueAliases.push({
        symbol_id: `${filePath}::${name}`,
        name,
        file_path: filePath,
        exported: ti.namedChildren.some((c) => c?.type === "visibility_modifier"),
        target_refs: [targetLeaf],
        has_cred_read: false,
        has_unauth_outcome: false,
        kind: "type_alias",
        start_line: ti.startPosition.row + 1,
      });
    }
  }

  // 3. Struct fields, function parameters & `let` bindings for varTypes
  const varTypes = new Map<string, string>();
  for (const fd of rootNode.descendantsOfType("field_declaration")) {
    if (!fd) continue;
    const fName = fd.childForFieldName("name")?.text;
    const fType = fd.childForFieldName("type")?.text;
    if (fName && fType) {
      const clean = stripRustTypeWrappers(fType);
      if (clean) varTypes.set(fName, clean);
    }
  }
  for (const param of rootNode.descendantsOfType("parameter")) {
    if (!param) continue;
    const pat = param.childForFieldName("pattern");
    const ty = param.childForFieldName("type");
    if (!pat || !ty) continue;
    const pName =
      pat.type === "identifier"
        ? pat.text
        : pat.descendantsOfType("identifier").pop()?.text;
    const clean = stripRustTypeWrappers(ty.text);
    if (pName && clean && !varTypes.has(pName)) {
      varTypes.set(pName, clean);
    }
  }

  // 4. `impl` trait relations, `FromRequest`/`FromRequestParts` guard definitions, & standalone auth middleware facts
  const typeRelations: ExtractedTypeRelation[] = [];
  const authFacts: SymbolAuthFact[] = [];
  const fromRequestDefs: RustFromRequestDef[] = [];

  const CRED_READ_RE =
    /\b(?:headers(?:\s*\(\s*\))?\s*\.\s*get(?:_one)?\s*\(\s*(?:header::AUTHORIZATION|["'](?:Authorization|X-API-Key)["'])|get(?:_one)?\s*\(\s*(?:header::AUTHORIZATION|["'](?:Authorization|X-API-Key)["'])|header::AUTHORIZATION|Bearer|TypedHeader\s*<\s*Authorization|BasicAuth|BearerAuth|SessionExtension|decode_login|decode\s*[:<]|jsonwebtoken|verify_token|validate_token|verify_jwt|parse_jwt|authenticate\s*\(|api_key|api_token|access_token|session_token|get_session|cookies\s*\(\)|get_private\s*\()/i;
  const REJECT_OUTCOME_RE =
    /\b(?:Status::Unauthorized|Status::Forbidden|StatusCode::UNAUTHORIZED|StatusCode::FORBIDDEN|ErrorUnauthorized|ErrorForbidden|Outcome::Error|Outcome::Forward\s*\(\s*(?:rocket::http::)?Status::(?:Unauthorized|Forbidden)|401|403)\b|err_handler\s*!|\b(?:custom\s*\(\s*StatusCode::(?:UNAUTHORIZED|FORBIDDEN)|(?:Err|return)\s*\([^)]*\b(?:unauthorized|forbidden)\b)/;

  // Inspect `#[from_request(via(Query|Path|Json|Form|State|Extension))]` non-auth structs
  for (const st of rootNode.descendantsOfType(["struct_item", "enum_item"])) {
    if (!st) continue;
    const stName = st.childForFieldName("name")?.text;
    if (!stName) continue;
    let prev = st.previousNamedSibling;
    while (prev && prev.type === "attribute_item") {
      if (
        /#\[\s*from_request\s*\(\s*via\s*\(\s*(?:Query|Path|Json|Form|State|Extension)\b/.test(
          prev.text,
        )
      ) {
        fromRequestDefs.push({
          typeName: stName,
          filePath,
          isDirectAuth: false,
          delegatesTo: [],
          hasRejectOrCredCheck: false,
        });
        break;
      }
      prev = prev.previousNamedSibling;
    }
  }

  for (const imp of rootNode.descendantsOfType("impl_item")) {
    if (!imp) continue;
    const traitNode = imp.childForFieldName("trait");
    const typeNode = imp.childForFieldName("type");
    const bodyNode = imp.childForFieldName("body");
    const typeLeaf = typeNode ? stripRustTypeWrappers(typeNode.text) : "";
    if (!typeLeaf) continue;

    if (traitNode) {
      const traitLeaf = traitNode.text.split("<")[0]?.split("::").pop() ?? "";
      if (traitLeaf) {
        typeRelations.push({
          child_symbol_id: `${filePath}::${typeLeaf}`,
          parent_ref: traitLeaf,
          relation: "implements",
          file_path: filePath,
          start_line: imp.startPosition.row + 1,
        });
      }
      if (
        (traitLeaf === "FromRequest" || traitLeaf === "FromRequestParts") &&
        bodyNode
      ) {
        const bodyTxt = bodyNode.text;
        const hasCred = CRED_READ_RE.test(bodyTxt);
        const hasReject = REJECT_OUTCOME_RE.test(bodyTxt);
        const delegatesTo: string[] = [];
        for (const m of bodyTxt.matchAll(
          /([A-Za-z_][A-Za-z0-9_]*)::(?:from_request|from_request_parts)\b/g,
        )) {
          if (m[1] && m[1] !== typeLeaf && m[1] !== "Self") {
            delegatesTo.push(m[1]);
          }
        }
        const isDirectAuth = hasCred && hasReject;
        fromRequestDefs.push({
          typeName: typeLeaf,
          filePath,
          isDirectAuth,
          delegatesTo: [...new Set(delegatesTo)],
          hasRejectOrCredCheck: hasCred || hasReject,
        });
        if (isDirectAuth) {
          authFacts.push({
            symbol_id: `${filePath}::${typeLeaf}`,
            has_cred_read: true,
            has_unauth_outcome: true,
          });
        }
      }
    }
  }

  // Also detect macro_rules! generating `impl ... FromRequest ... for $name`
  const macroGuardDefs: RustMacroGuardInfo[] = [];
  const authFromRequestMacroNames = new Set<string>();
  for (const macDef of rootNode.descendantsOfType("macro_definition")) {
    if (!macDef) continue;
    const mName = macDef.childForFieldName("name")?.text;
    if (!mName) continue;
    const txt = macDef.text;
    if (/\bimpl\b[\s\S]*\bFromRequest(?:Parts)?\b/.test(txt)) {
      const hasCred = CRED_READ_RE.test(txt);
      const hasReject = REJECT_OUTCOME_RE.test(txt);
      const delegatesTo: string[] = [];
      for (const m of txt.matchAll(
        /([A-Za-z_][A-Za-z0-9_]*)::(?:from_request|from_request_parts)\b/g,
      )) {
        if (m[1] && m[1] !== "Self") {
          delegatesTo.push(m[1]);
        }
      }
      macroGuardDefs.push({
        macroName: mName,
        isDirectAuth: hasCred && hasReject,
        delegatesTo: [...new Set(delegatesTo)],
        hasRejectOrCredCheck: hasCred || hasReject,
      });
      authFromRequestMacroNames.add(mName);
    }
  }
  const macroInvokedGuardTypes: string[] = [];
  if (authFromRequestMacroNames.size > 0) {
    for (const macCall of rootNode.descendantsOfType("macro_invocation")) {
      if (!macCall) continue;
      const mName = macCall.childForFieldName("macro")?.text?.split("::").pop() ?? "";
      if (!authFromRequestMacroNames.has(mName)) continue;
      const tt = macCall.namedChildren.find((c) => c?.type === "token_tree");
      const firstIdent = tt?.descendantsOfType("identifier")[0]?.text;
      if (firstIdent) {
        macroInvokedGuardTypes.push(firstIdent);
      }
    }
  }

  // Standalone functions / async middleware functions (`from_fn`, Rocket handlers checking cred+reject directly, etc.)
  for (const fnNode of rootNode.descendantsOfType("function_item")) {
    if (!fnNode) continue;
    const fnName = fnNode.childForFieldName("name")?.text;
    const bodyNode = fnNode.childForFieldName("body");
    if (!fnName || !bodyNode) continue;
    const enclosingImpl =
      fnNode.parent?.type === "declaration_list" &&
      fnNode.parent.parent?.type === "impl_item"
        ? fnNode.parent.parent.childForFieldName("type")?.text.split("<")[0]?.trim()
        : null;
    if (enclosingImpl && fnName === "from_request") continue;

    const symId = enclosingImpl
      ? `${filePath}::${enclosingImpl}.${fnName}`
      : `${filePath}::${fnName}`;
    const bodyTxt = bodyNode.text;
    const hasCred = CRED_READ_RE.test(bodyTxt);
    const hasReject = REJECT_OUTCOME_RE.test(bodyTxt);
    if (hasCred && hasReject) {
      authFacts.push({
        symbol_id: symId,
        has_cred_read: true,
        has_unauth_outcome: true,
      });
    }
  }

  // 5. Extract call_sites with enclosing symbol & resolved receiver type
  const callSites: ExtractedCallSite[] = [];
  const seenCalls = new Set<string>();
  for (const call of rootNode.descendantsOfType("call_expression")) {
    if (!call) continue;
    const fn = call.childForFieldName("function");
    if (!fn) continue;
    const enclosing = findEnclosingSymbol(call, filePath);
    if (!enclosing || enclosing.endsWith("::<module>")) continue;

    if (fn.type === "identifier" || fn.type === "scoped_identifier") {
      const rawName = fn.text;
      const leaf = rawName.split("::").pop() ?? rawName;
      const k = `${enclosing}\0${rawName}\0${call.startPosition.row}`;
      if (seenCalls.has(k)) continue;
      seenCalls.add(k);
      callSites.push({
        callee: rawName,
        receiver: rawName.includes("::") ? rawName.slice(0, rawName.lastIndexOf("::")) : null,
        property: leaf,
        enclosing_symbol_id: enclosing,
        is_new: false,
        start_line: call.startPosition.row + 1,
        start_col: call.startPosition.column,
      });
    } else if (fn.type === "field_expression") {
      const valNode = fn.childForFieldName("value");
      const valText = valNode?.text ?? "";
      const fieldText = fn.childForFieldName("field")?.text ?? "";
      if (!valText || !fieldText) continue;
      let resolvedRecv: string | null = null;
      if (valNode?.type === "call_expression") {
        // Resolve `AuthCheck::only_cookie().check(...)` -> receiver `AuthCheck`
        const innerFn = valNode.childForFieldName("function")?.text ?? "";
        const typeMatch = /([A-Z][A-Za-z0-9_]*)::[a-z_][A-Za-z0-9_]*$/.exec(innerFn);
        if (typeMatch && typeMatch[1]) resolvedRecv = typeMatch[1];
      }
      if (!resolvedRecv) {
        const leafVar = valText.split(".").pop() ?? valText;
        resolvedRecv = varTypes.get(leafVar) ?? null;
      }
      const callee = `${valText}.${fieldText}`;
      const k = `${enclosing}\0${callee}\0${call.startPosition.row}`;
      if (seenCalls.has(k)) continue;
      seenCalls.add(k);
      callSites.push({
        callee,
        receiver: resolvedRecv ?? valText,
        property: fieldText,
        enclosing_symbol_id: enclosing,
        is_new: false,
        start_line: call.startPosition.row + 1,
        start_col: call.startPosition.column,
      });
    }
  }

  return {
    namespaceDecl,
    imports,
    typeRelations,
    valueAliases,
    callSites,
    authFacts,
    fromRequestDefs,
    macroGuardDefs,
    macroInvokedGuardTypes,
    varTypes,
  };
}
