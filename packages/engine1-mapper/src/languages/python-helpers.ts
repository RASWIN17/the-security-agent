import path from "node:path";
import type { Node } from "web-tree-sitter";
import { sortUtf8 } from "../utils/determinism.js";
import type {
  ExtractedTypeRelation,
  ExtractedValueAlias,
  SymbolAuthFact,
} from "./adapter.js";

export const FASTAPI_AUTH_SCHEMES = new Set([
  "OAuth2PasswordBearer",
  "OAuth2AuthorizationCodeBearer",
  "HTTPBearer",
  "HTTPBasic",
  "APIKeyHeader",
  "APIKeyQuery",
  "APIKeyCookie",
  "OpenIdConnect",
]);

export const FASTAPI_FORM_TYPES = new Set([
  "OAuth2PasswordRequestForm",
  "OAuth2PasswordRequestFormStrict",
]);

export const PY_BUILTIN_NON_DEP_TYPES = new Set([
  "str",
  "int",
  "float",
  "bool",
  "bytes",
  "bytearray",
  "dict",
  "list",
  "set",
  "frozenset",
  "tuple",
  "object",
  "Any",
  "None",
  "Optional",
  "Union",
  "Annotated",
  "UUID",
  "datetime",
  "date",
  "time",
  "timedelta",
  "Decimal",
  "EmailStr",
  "HttpUrl",
  "AnyHttpUrl",
  "Request",
  "Response",
  "WebSocket",
  "HTTPConnection",
  "BackgroundTasks",
  "UploadFile",
]);

export const STARLETTE_BENIGN_MIDDLEWARES = new Set([
  "CORSMiddleware",
  "GZipMiddleware",
  "TrustedHostMiddleware",
  "HTTPSRedirectMiddleware",
  "SessionMiddleware",
  "BaseMiddleware",
]);

export const DJANGO_SAFE_BUILTIN_MIDDLEWARES = new Set([
  "SecurityMiddleware",
  "SessionMiddleware",
  "CommonMiddleware",
  "CsrfViewMiddleware",
  "AuthenticationMiddleware",
  "MessageMiddleware",
  "XFrameOptionsMiddleware",
  "ClickjackingMiddleware",
  "LocaleMiddleware",
  "GZipMiddleware",
  "UpdateCacheMiddleware",
  "FetchFromCacheMiddleware",
  "BrokenLinkEmailsMiddleware",
  "WhiteNoiseMiddleware",
  "CorsMiddleware",
  "DebugToolbarMiddleware",
]);

export const DJANGO_GUARD_DECORATORS = new Set([
  "login_required",
  "permission_required",
  "staff_member_required",
  "user_passes_test",
]);

export const FLASK_GUARD_DECORATORS = new Set([
  "login_required",
  "roles_required",
  "roles_accepted",
  "permissions_required",
  "permissions_accepted",
  "jwt_required",
  "token_auth_required",
]);

export const DJANGO_GUARD_MIXINS = new Set([
  "LoginRequiredMixin",
  "PermissionRequiredMixin",
  "UserPassesTestMixin",
  "StaffuserRequiredMixin",
]);

export const DRF_BASE_VIEW_CLASSES = new Set([
  "APIView",
  "GenericAPIView",
  "ViewSet",
  "GenericViewSet",
  "ModelViewSet",
  "ReadOnlyModelViewSet",
  "CreateModelMixin",
  "ListModelMixin",
  "RetrieveModelMixin",
  "UpdateModelMixin",
  "DestroyModelMixin",
]);

export const PY_EXTERNAL_KNOWN_BASE_CLASSES = new Set([
  ...DJANGO_GUARD_MIXINS,
  ...DRF_BASE_VIEW_CLASSES,
  "View",
  "TemplateView",
  "RedirectView",
  "DetailView",
  "ListView",
  "CreateView",
  "UpdateView",
  "DeleteView",
  "FormView",
  "BaseModel",
  "BaseSettings",
  "SQLModel",
  "Model",
  "models.Model",
  "DeclarativeBase",
  "DeclarativeBaseNoMeta",
  "BaseHTTPMiddleware",
  "APIRouter",
  "MethodView",
  "Exception",
  "object",
  "Enum",
  "IntEnum",
  "StrEnum",
  "Protocol",
  "Generic",
]);

export const PY_EXPLICIT_AUTH_NAME_RE =
  /^(?:require|ensure|verify|check|assert|validate)_(?:auth|user|admin|role|roles|perm|permissions|session|token|jwt|api_key|superuser|staff|login|owner)|(?:^|_)(?:auth_guard|auth_middleware|admin_required|login_required|permission_required)$|^(?:authenticate|authorize|get_current_user|get_current_active_user|get_current_active_superuser|current_user_dep|verify_bearer|verify_api_key)$/i;

export const PY_RESOURCE_PROVIDER_NAME_RE =
  /^(?:get_db|get_session|get_async_session|get_engine|get_redis|get_cache|get_settings|get_config|common_parameters|pagination_params|rate_limit(?:er)?)/i;

export function unquotePyPlainString(node: Node): string | null {
  if (node.type !== "string") return null;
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
  return null;
}

export function stripPyRegexAnchors(raw: string): string {
  let out = raw.trim();
  if (out.startsWith("^")) out = out.slice(1);
  if (out.endsWith("$")) out = out.slice(0, -1);
  return out;
}

function enclosingPySymbolId(defNode: Node, filePath: string): string {
  const parts: string[] = [];
  let cur: Node | null = defNode;
  while (cur) {
    if (cur.type === "function_definition" || cur.type === "class_definition") {
      const n = cur.childForFieldName("name")?.text;
      if (n) parts.unshift(n);
    }
    cur = cur.parent;
  }
  return parts.length > 0 ? `${filePath}::${parts.join(".")}` : `${filePath}::<module>`;
}

function getPositionalArgs(argsNode: Node): Node[] {
  return argsNode.namedChildren.filter(
    (c): c is Node => c !== null && c.type !== "keyword_argument",
  );
}

/**
 * Extracts Depends/Security target expressions from an AST subtree.
 * Ignores bare empty `Depends()` calls (e.g. `OAuth2PasswordRequestForm = Depends()`).
 */
export function extractPyDependsRefsFromNode(node: Node): Array<{
  kind: "depends" | "security";
  ref: string;
  rawLabel: string;
}> {
  const out: Array<{
    kind: "depends" | "security";
    ref: string;
    rawLabel: string;
  }> = [];
  const seen = new Set<string>();
  for (const call of node.descendantsOfType("call")) {
    if (!call) continue;
    const fnText = call.childForFieldName("function")?.text ?? "";
    const leaf = fnText.split(".").pop() ?? fnText;
    if (leaf !== "Depends" && leaf !== "Security") continue;

    const args = call.childForFieldName("arguments");
    const firstArg = args ? getPositionalArgs(args)[0] : undefined;
    if (!firstArg) {
      // Bare `Depends()` instantiates the type annotation (e.g. OAuth2PasswordRequestForm / Query model)
      continue;
    }
    let refText = firstArg.text.trim();
    // Handle callable dependency factory pattern `Depends(RequireRole("admin"))` or `Depends(get_bearer())`
    if (firstArg.type === "call") {
      refText = firstArg.childForFieldName("function")?.text.trim() ?? refText;
    }
    if (!refText) continue;

    const kind = leaf === "Security" ? "security" : "depends";
    const rawLabel = `${leaf}(${refText})`;
    const key = `${kind}\0${refText}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push({ kind, ref: refText, rawLabel });
    }
  }
  return out;
}

/**
 * Extracts module-level FastAPI security schemes and `Annotated[..., Depends(...)]`
 * value aliases from a Python AST.
 */
export function extractPyValueAliases(
  rootNode: Node,
  filePath: string,
): ExtractedValueAlias[] {
  const aliases: ExtractedValueAlias[] = [];
  const seen = new Set<string>();

  for (const stmt of rootNode.namedChildren) {
    if (!stmt) continue;
    const inner =
      stmt.type === "expression_statement"
        ? stmt.namedChildren.find((c): c is Node => c !== null)
        : stmt;
    if (!inner || inner.type !== "assignment") continue;

    const lhs = inner.childForFieldName("left");
    const rhs = inner.childForFieldName("right");
    if (!lhs || lhs.type !== "identifier" || !rhs) continue;
    const name = lhs.text;
    const symbolId = `${filePath}::${name}`;
    const line = inner.startPosition.row + 1;
    const exported = !name.startsWith("_");

    // Case 1: Security scheme constructor (`oauth2_scheme = OAuth2PasswordBearer(...)`)
    if (rhs.type === "call") {
      const fnText = rhs.childForFieldName("function")?.text ?? "";
      const fnLeaf = fnText.split(".").pop() ?? fnText;
      if (FASTAPI_AUTH_SCHEMES.has(fnLeaf)) {
        if (!seen.has(symbolId)) {
          seen.add(symbolId);
          aliases.push({
            symbol_id: symbolId,
            file_path: filePath,
            name,
            exported,
            kind: "const_binding",
            target_refs: [fnLeaf],
            auth_primitive: fnLeaf,
            start_line: line,
          });
        }
        continue;
      }
    }

    // Case 2: Annotated / Depends / Security alias (`CurrentUser = Annotated[User, Depends(get_current_user)]`)
    const deps = extractPyDependsRefsFromNode(rhs);
    if (deps.length > 0) {
      if (!seen.has(symbolId)) {
        seen.add(symbolId);
        const hasSec = deps.some((d) => d.kind === "security");
        aliases.push({
          symbol_id: symbolId,
          file_path: filePath,
          name,
          exported,
          kind: "type_alias",
          target_refs: deps.map((d) => d.ref),
          ...(hasSec ? { auth_primitive: "Security" } : {}),
          start_line: line,
        });
      }
    }
  }

  return aliases;
}

/**
 * Extracts base class inheritance relations for all Python classes.
 */
export function extractPyTypeRelations(
  rootNode: Node,
  filePath: string,
): ExtractedTypeRelation[] {
  const relations: ExtractedTypeRelation[] = [];
  for (const cls of rootNode.descendantsOfType("class_definition")) {
    if (!cls) continue;
    const childSymbolId = enclosingPySymbolId(cls, filePath);
    const supers = cls.childForFieldName("superclasses");
    if (!supers) continue;

    for (const arg of supers.namedChildren) {
      if (!arg || arg.type === "keyword_argument") continue;
      let refText = "";
      if (arg.type === "identifier" || arg.type === "attribute") {
        refText = arg.text.trim();
      } else if (arg.type === "subscript") {
        refText = arg.childForFieldName("value")?.text.trim() ?? "";
      }
      if (!refText) continue;
      relations.push({
        child_symbol_id: childSymbolId,
        parent_ref: refText,
        relation: "extends",
        file_path: filePath,
        start_line: cls.startPosition.row + 1,
      });
    }
  }
  return relations;
}

function unwrapAnnotatedTypeNode(typeNode: Node): {
  baseTypeText: string;
  deps: ReturnType<typeof extractPyDependsRefsFromNode>;
  hasBodyMarker: boolean;
  hasFormMarker: boolean;
  hasFileMarker: boolean;
} {
  const deps = extractPyDependsRefsFromNode(typeNode);
  let baseTypeText = "";
  let hasBodyMarker = false;
  let hasFormMarker = false;
  let hasFileMarker = false;

  const inspectGeneric = (n: Node): void => {
    const firstChild = n.namedChildren.find((c): c is Node => c !== null);
    if (n.type === "generic_type") {
      const head = n.namedChildren[0]?.text ?? "";
      if (head === "Annotated" || head.endsWith(".Annotated")) {
        const typeParams = n.namedChildren.find((c) => c?.type === "type_parameter");
        const innerTypes = typeParams?.namedChildren.filter((c): c is Node => c !== null) ?? [];
        if (innerTypes[0]) {
          baseTypeText = innerTypes[0].text.trim();
        }
        for (const extra of innerTypes.slice(1)) {
          for (const c of extra.descendantsOfType("call")) {
            if (!c) continue;
            const leaf = (c.childForFieldName("function")?.text ?? "").split(".").pop() ?? "";
            if (leaf === "Body") hasBodyMarker = true;
            if (leaf === "Form") hasFormMarker = true;
            if (leaf === "File") hasFileMarker = true;
          }
        }
        return;
      }
    }
    if (!baseTypeText && firstChild && n.type === "type") {
      if (firstChild.type === "generic_type") {
        inspectGeneric(firstChild);
      } else {
        baseTypeText = firstChild.text.trim();
      }
    }
  };

  inspectGeneric(typeNode);
  if (!baseTypeText) {
    baseTypeText = typeNode.text.trim();
  }
  if (FASTAPI_FORM_TYPES.has(baseTypeText.split(".").pop() ?? baseTypeText)) {
    hasFormMarker = true;
  }
  if (baseTypeText === "UploadFile" || baseTypeText.endsWith(".UploadFile")) {
    hasFileMarker = true;
  }

  return {
    baseTypeText,
    deps,
    hasBodyMarker,
    hasFormMarker,
    hasFileMarker,
  };
}

export function isPyResourceYieldFunction(fnNode: Node): boolean {
  const fnName = fnNode.childForFieldName("name")?.text ?? "";
  if (PY_RESOURCE_PROVIDER_NAME_RE.test(fnName)) return true;

  const yields = fnNode.descendantsOfType("yield");
  if (yields.length === 0) return false;
  const bodyText = fnNode.childForFieldName("body")?.text ?? "";
  return (
    /\b(?:Session|AsyncSession|SessionLocal|engine|connect|cursor|pool|redis|client)\b/.test(
      bodyText,
    )
  );
}

/**
 * Extracts security/auth primitive, credential-read, unauthorized-outcome,
 * and parameter-dependency references for every Python function and method.
 */
export function extractPySymbolAuthFacts(
  rootNode: Node,
  filePath: string,
): {
  facts: SymbolAuthFact[];
  resourceProviderIds: Set<string>;
} {
  const facts: SymbolAuthFact[] = [];
  const resourceProviderIds = new Set<string>();

  // Module-level auth/HTTP exception variables (`InvalidCredentialException = HTTPException(status_code=HTTP_401_UNAUTHORIZED, ...)`)
  const moduleUnauthExcVars = new Set<string>();
  for (const stmt of rootNode.namedChildren) {
    if (!stmt) continue;
    if (stmt.type === "expression_statement") {
      const inner = stmt.namedChildren.find((c): c is Node => c !== null);
      if (inner?.type === "assignment") {
        const lhs = inner.childForFieldName("left");
        const rhs = inner.childForFieldName("right");
        if (lhs?.type === "identifier" && rhs?.type === "call") {
          const fnLeaf = (rhs.childForFieldName("function")?.text ?? "").split(".").pop() ?? "";
          if (
            fnLeaf === "HTTPException" ||
            /Credential|Unauthorized|Forbidden|Permission|Auth/i.test(lhs.text)
          ) {
            if (
              /\b(?:401|403|HTTP_401|HTTP_403)\b/.test(rhs.text) &&
              fnLeaf === "HTTPException"
            ) {
              moduleUnauthExcVars.add(lhs.text);
            }
          }
        }
      }
    } else if (stmt.type === "class_definition") {
      const clsName = stmt.childForFieldName("name")?.text ?? "";
      const supers = stmt.childForFieldName("superclasses")?.text ?? "";
      if (
        supers.includes("HTTPException") ||
        (supers.includes("Exception") &&
          /Credential|Unauthorized|Forbidden|Permission|Auth|InvalidToken/i.test(clsName))
      ) {
        moduleUnauthExcVars.add(clsName);
      }
    }
  }

  for (const fnNode of rootNode.descendantsOfType("function_definition")) {
    if (!fnNode) continue;
    const symbolId = enclosingPySymbolId(fnNode, filePath);
    const paramsNode = fnNode.childForFieldName("parameters");
    const bodyNode = fnNode.childForFieldName("body");

    const depRefs = new Set<string>();
    let authPrimitive: string | undefined;
    let hasCredRead = false;
    let hasUnauthOutcome = false;

    if (paramsNode) {
      for (const param of paramsNode.namedChildren) {
        if (!param) continue;
        // Parameter default values: `x = Depends(foo)` / `x = Security(bar)`
        for (const dep of extractPyDependsRefsFromNode(param)) {
          depRefs.add(dep.ref);
          if (dep.kind === "security") authPrimitive = "Security";
        }
        // Parameter type annotations: `token: TokenDep`, `creds: HTTPAuthorizationCredentials`
        if (
          param.type === "typed_parameter" ||
          param.type === "typed_default_parameter"
        ) {
          const typeNode = param.childForFieldName("type");
          if (typeNode) {
            const unwrapped = unwrapAnnotatedTypeNode(typeNode);
            const baseLeaf =
              unwrapped.baseTypeText.split(".").pop()?.split("[")[0]?.trim() ?? "";
            if (baseLeaf === "HTTPAuthorizationCredentials" || baseLeaf === "SecurityScopes") {
              authPrimitive = authPrimitive ?? baseLeaf;
              hasCredRead = true;
            } else if (
              baseLeaf &&
              !PY_BUILTIN_NON_DEP_TYPES.has(baseLeaf) &&
              unwrapped.deps.length === 0
            ) {
              depRefs.add(unwrapped.baseTypeText.trim());
            }
          }
        }
      }
    }

    if (bodyNode) {
      for (const call of bodyNode.descendantsOfType("call")) {
        if (!call) continue;
        const fnText = call.childForFieldName("function")?.text ?? "";
        const fnLeaf = fnText.split(".").pop() ?? fnText;
        if (FASTAPI_AUTH_SCHEMES.has(fnLeaf)) {
          authPrimitive = authPrimitive ?? fnLeaf;
        }
        if (
          fnText.includes("jwt.decode") ||
          fnText.includes("decode_token") ||
          fnLeaf === "verify_token" ||
          fnLeaf === "verify_jwt" ||
          fnLeaf === "verify_password" ||
          fnLeaf === "check_password" ||
          fnLeaf === "get_current_user" ||
          fnLeaf === "authenticate_request" ||
          fnText.includes("compare_digest") ||
          fnLeaf === "authenticate" ||
          fnLeaf === "has_permission" ||
          fnLeaf === "has_object_permission"
        ) {
          hasCredRead = true;
        }
        if (fnLeaf === "abort" || fnLeaf === "HttpResponseForbidden") {
          if (
            fnLeaf === "HttpResponseForbidden" ||
            /\b(?:401|403)\b/.test(call.text)
          ) {
            hasUnauthOutcome = true;
          }
        }
        if (fnLeaf === "HttpResponse" || fnLeaf === "JSONResponse" || fnLeaf === "Response") {
          if (/status(?:_code)?\s*=\s*(?:401|403|status\.HTTP_40[13])/.test(call.text)) {
            hasUnauthOutcome = true;
          }
        }
      }

      for (const sub of bodyNode.descendantsOfType(["subscript", "attribute"])) {
        if (!sub) continue;
        const txt = sub.text.toLowerCase();
        if (
          txt.includes("request.user") ||
          txt.includes("request.auth") ||
          txt.includes("authorization") ||
          txt.includes("x-api-key") ||
          txt.includes("http_authorization")
        ) {
          hasCredRead = true;
        }
      }

      for (const raiseStmt of bodyNode.descendantsOfType("raise_statement")) {
        if (!raiseStmt) continue;
        const rText = raiseStmt.text;
        const excIdent = raiseStmt.descendantsOfType("identifier")[0]?.text ?? "";
        if (moduleUnauthExcVars.has(excIdent)) {
          hasUnauthOutcome = true;
        } else if (
          /\b(?:HTTPException|PermissionDenied|AuthenticationFailed|NotAuthenticated|AuthenticationError|InvalidTokenError|Unauthorized|Forbidden|InvalidCredentialException)\b/.test(
            rText,
          ) &&
          (/\b(?:401|403|HTTP_401|HTTP_403|PermissionDenied|AuthenticationFailed|NotAuthenticated|InvalidTokenError|Unauthorized|Forbidden|InvalidCredentialException)\b/.test(
            rText,
          ) ||
            !/\b404\b/.test(rText))
        ) {
          hasUnauthOutcome = true;
        }
      }
    }

    if (
      !authPrimitive &&
      !hasUnauthOutcome &&
      !hasCredRead &&
      isPyResourceYieldFunction(fnNode)
    ) {
      resourceProviderIds.add(symbolId);
    }

    if (authPrimitive || hasCredRead || hasUnauthOutcome || depRefs.size > 0) {
      facts.push({
        symbol_id: symbolId,
        ...(authPrimitive ? { auth_primitive: authPrimitive } : {}),
        ...(hasCredRead ? { has_cred_read: true } : {}),
        ...(hasUnauthOutcome ? { has_unauth_outcome: true } : {}),
        ...(depRefs.size > 0 ? { dep_refs: sortUtf8([...depRefs]) } : {}),
      });
    }
  }

  return { facts, resourceProviderIds };
}

export interface PyImportMap {
  bindings: Map<string, { moduleSpec: string; importedName: string | null }>;
}

/**
 * Resolves static Python string constants, `BaseSettings` / class attribute defaults,
 * attribute access (`settings.API_V1_STR`), concatenations, and f-strings across a
 * Python workspace without executing code.
 */
export class PyStaticStringIndex {
  private readonly moduleStrings = new Map<string, Map<string, string>>();
  private readonly classFields = new Map<string, Map<string, Map<string, string>>>();
  private readonly instances = new Map<
    string,
    Map<string, { classFile: string; className: string }>
  >();

  constructor(
    files: readonly { path: string; rootNode: Node }[],
    importsByFile: ReadonlyMap<string, PyImportMap>,
    resolveModulePath: (fromFile: string, moduleSpec: string) => string | null,
  ) {
    // Pass 1: Collect module string constants & class default string fields
    for (const file of files) {
      const modMap = new Map<string, string>();
      this.moduleStrings.set(file.path, modMap);
      const clsMap = new Map<string, Map<string, string>>();
      this.classFields.set(file.path, clsMap);

      for (const stmt of file.rootNode.namedChildren) {
        if (!stmt) continue;
        if (stmt.type === "expression_statement") {
          const inner = stmt.namedChildren.find((c): c is Node => c !== null);
          if (inner?.type === "assignment") {
            const lhs = inner.childForFieldName("left");
            const rhs = inner.childForFieldName("right");
            if (lhs?.type === "identifier" && rhs) {
              const strVal = unquotePyPlainString(rhs);
              if (strVal !== null) modMap.set(lhs.text, strVal);
            }
          }
        } else if (stmt.type === "class_definition") {
          const clsName = stmt.childForFieldName("name")?.text;
          const body = stmt.childForFieldName("body");
          if (!clsName || !body) continue;
          const fields = new Map<string, string>();
          for (const cStmt of body.namedChildren) {
            if (!cStmt || cStmt.type !== "expression_statement") continue;
            const inner = cStmt.namedChildren.find((c): c is Node => c !== null);
            if (inner?.type !== "assignment") continue;
            const lhs = inner.childForFieldName("left");
            const rhs = inner.childForFieldName("right");
            if (lhs?.type === "identifier" && rhs) {
              const strVal = unquotePyPlainString(rhs);
              if (strVal !== null) fields.set(lhs.text, strVal);
            }
          }
          if (fields.size > 0) clsMap.set(clsName, fields);
        }
      }
    }

    // Pass 2: Collect top-level class instantiations (`settings = Settings()`)
    for (const file of files) {
      const instMap = new Map<string, { classFile: string; className: string }>();
      this.instances.set(file.path, instMap);
      const imps = importsByFile.get(file.path);

      for (const stmt of file.rootNode.namedChildren) {
        if (!stmt || stmt.type !== "expression_statement") continue;
        const inner = stmt.namedChildren.find((c): c is Node => c !== null);
        if (inner?.type !== "assignment") continue;
        const lhs = inner.childForFieldName("left");
        const rhs = inner.childForFieldName("right");
        if (lhs?.type !== "identifier" || rhs?.type !== "call") continue;
        const fnText = rhs.childForFieldName("function")?.text ?? "";
        if (!fnText) continue;

        if (this.classFields.get(file.path)?.has(fnText)) {
          instMap.set(lhs.text, { classFile: file.path, className: fnText });
        } else if (imps) {
          const binding = imps.bindings.get(fnText);
          if (binding) {
            const targetFile = resolveModulePath(file.path, binding.moduleSpec);
            const targetClass = binding.importedName ?? fnText;
            if (targetFile && this.classFields.get(targetFile)?.has(targetClass)) {
              instMap.set(lhs.text, { classFile: targetFile, className: targetClass });
            }
          }
        }
      }
    }

    this.importsByFile = importsByFile;
    this.resolveModulePath = resolveModulePath;
  }

  private readonly importsByFile: ReadonlyMap<string, PyImportMap>;
  private readonly resolveModulePath: (fromFile: string, moduleSpec: string) => string | null;

  public resolveStringExpr(filePath: string, node: Node, depth = 0): string | null {
    if (depth > 8) return null;

    const plain = unquotePyPlainString(node);
    if (plain !== null) return plain;

    if (node.type === "string") {
      // f-string with interpolations: assemble pieces if all resolve statically
      let out = "";
      for (const child of node.children) {
        if (!child) continue;
        if (child.type === "string_content") {
          out += child.text;
        } else if (child.type === "interpolation") {
          const expr = child.namedChildren.find((c): c is Node => c !== null);
          const resolved = expr ? this.resolveStringExpr(filePath, expr, depth + 1) : null;
          if (resolved === null) return null;
          out += resolved;
        }
      }
      return out;
    }

    if (node.type === "binary_operator") {
      const left = node.childForFieldName("left");
      const right = node.childForFieldName("right");
      const op = node.children.find((c) => c && !c.isNamed)?.text;
      if (op === "+" && left && right) {
        const l = this.resolveStringExpr(filePath, left, depth + 1);
        const r = this.resolveStringExpr(filePath, right, depth + 1);
        return l !== null && r !== null ? l + r : null;
      }
      return null;
    }

    if (node.type === "identifier") {
      const local = this.moduleStrings.get(filePath)?.get(node.text);
      if (local !== undefined) return local;
      const imp = this.importsByFile.get(filePath)?.bindings.get(node.text);
      if (imp && imp.importedName) {
        const modFile = this.resolveModulePath(filePath, imp.moduleSpec);
        if (modFile) {
          return this.moduleStrings.get(modFile)?.get(imp.importedName) ?? null;
        }
      }
      return null;
    }

    if (node.type === "attribute") {
      const obj = node.childForFieldName("object");
      const attr = node.childForFieldName("attribute")?.text;
      if (!obj || !attr) return null;

      if (obj.type === "identifier") {
        // Case A: local `settings.FIELD` or `Settings.FIELD`
        const localInst = this.instances.get(filePath)?.get(obj.text);
        if (localInst) {
          const v = this.classFields
            .get(localInst.classFile)
            ?.get(localInst.className)
            ?.get(attr);
          if (v !== undefined) return v;
        }
        const localCls = this.classFields.get(filePath)?.get(obj.text)?.get(attr);
        if (localCls !== undefined) return localCls;

        // Case B: imported instance or module (`from app.core.config import settings`)
        const imp = this.importsByFile.get(filePath)?.bindings.get(obj.text);
        if (imp) {
          const spec = imp.importedName
            ? imp.moduleSpec
            : imp.moduleSpec;
          const modFile = this.resolveModulePath(filePath, spec);
          if (modFile) {
            if (imp.importedName) {
              const targetInst = this.instances.get(modFile)?.get(imp.importedName);
              if (targetInst) {
                const v = this.classFields
                  .get(targetInst.classFile)
                  ?.get(targetInst.className)
                  ?.get(attr);
                if (v !== undefined) return v;
              }
              const targetCls = this.classFields
                .get(modFile)
                ?.get(imp.importedName)
                ?.get(attr);
              if (targetCls !== undefined) return targetCls;
            } else {
              const modConst = this.moduleStrings.get(modFile)?.get(attr);
              if (modConst !== undefined) return modConst;
            }
          }
        }
      }
    }

    return null;
  }
}

export interface DjangoSettingsInfo {
  hasLoginRequiredMiddleware: boolean;
  unparsedMiddlewares: string[];
  drfDefaultPermissions: string[];
  hasDrfDefaultAllowAny: boolean;
}

/**
 * Extracts global Django `MIDDLEWARE` and `REST_FRAMEWORK.DEFAULT_PERMISSION_CLASSES`
 * from settings modules across the workspace.
 */
export function extractDjangoSettingsInfo(
  files: readonly { path: string; rootNode: Node }[],
): DjangoSettingsInfo {
  let hasLoginRequiredMiddleware = false;
  const unparsedMiddlewares = new Set<string>();
  const drfDefaultPermissions = new Set<string>();
  let hasDrfDefaultAllowAny = false;

  for (const file of files) {
    const base = path.posix.basename(file.path);
    const dir = path.posix.dirname(file.path);
    const isSettingsFile =
      base === "settings.py" ||
      dir.endsWith("/settings") ||
      base.endsWith("_settings.py");
    if (!isSettingsFile) continue;

    for (const assign of file.rootNode.descendantsOfType("assignment")) {
      if (!assign) continue;
      const lhs = assign.childForFieldName("left")?.text;
      const rhs = assign.childForFieldName("right");
      if (!lhs || !rhs) continue;

      if (lhs === "MIDDLEWARE" || lhs === "MIDDLEWARE_CLASSES") {
        for (const str of rhs.descendantsOfType("string")) {
          if (!str) continue;
          const mwPath = unquotePyPlainString(str);
          if (!mwPath) continue;
          const leaf = mwPath.split(".").pop() ?? mwPath;
          if (leaf === "LoginRequiredMiddleware") {
            hasLoginRequiredMiddleware = true;
          } else if (!DJANGO_SAFE_BUILTIN_MIDDLEWARES.has(leaf)) {
            unparsedMiddlewares.add(mwPath);
          }
        }
      } else if (lhs === "REST_FRAMEWORK" && rhs.type === "dictionary") {
        for (const pair of rhs.namedChildren) {
          if (!pair || pair.type !== "pair") continue;
          const kNode = pair.childForFieldName("key");
          const vNode = pair.childForFieldName("value");
          const key = kNode ? unquotePyPlainString(kNode) : null;
          if (key !== "DEFAULT_PERMISSION_CLASSES" || !vNode) continue;
          for (const node of vNode.descendantsOfType(["string", "identifier", "attribute"])) {
            if (!node) continue;
            const permPath =
              node.type === "string" ? unquotePyPlainString(node) : node.text.trim();
            if (!permPath) continue;
            const leaf = permPath.split(".").pop() ?? permPath;
            if (leaf === "AllowAny") {
              hasDrfDefaultAllowAny = true;
            } else {
              drfDefaultPermissions.add(leaf);
            }
          }
        }
      }
    }
  }

  return {
    hasLoginRequiredMiddleware,
    unparsedMiddlewares: sortUtf8([...unparsedMiddlewares]),
    drfDefaultPermissions: sortUtf8([...drfDefaultPermissions]),
    hasDrfDefaultAllowAny,
  };
}

/**
 * Computes workspace-wide Pydantic / SQLModel request schema classes by seeding
 * direct subclasses of BaseModel / SQLModel and propagating across local inheritance.
 */
export function collectWorkspacePydanticModels(
  files: readonly { path: string; rootNode: Node }[],
): Set<string> {
  const models = new Set<string>();
  const clsEdges: Array<{ name: string; supers: string[] }> = [];

  for (const file of files) {
    for (const cls of file.rootNode.descendantsOfType("class_definition")) {
      if (!cls) continue;
      const name = cls.childForFieldName("name")?.text;
      const supersNode = cls.childForFieldName("superclasses");
      if (!name || !supersNode) continue;
      const supersText = supersNode.text;
      const isTableModel = /\btable\s*=\s*True\b/.test(supersText);
      const superNames: string[] = [];
      for (const id of supersNode.descendantsOfType("identifier")) {
        if (id) superNames.push(id.text);
      }
      if (
        !isTableModel &&
        (superNames.includes("BaseModel") ||
          superNames.includes("SQLModel") ||
          superNames.includes("BaseSettings"))
      ) {
        models.add(name);
      } else if (!isTableModel) {
        clsEdges.push({ name, supers: superNames });
      }
    }
  }

  let changed = true;
  while (changed) {
    changed = false;
    for (const item of clsEdges) {
      if (models.has(item.name)) continue;
      if (item.supers.some((s) => models.has(s))) {
        models.add(item.name);
        changed = true;
      }
    }
  }

  return models;
}

export interface InspectedHandlerSignature {
  paramDeps: Array<{ kind: "depends" | "security" | "alias"; ref: string }>;
  bareTypeRefs: string[];
  validators: string[];
  bodyMode: "multipart" | "urlencoded" | "json" | null;
}

export function inspectPyHandlerSignatureAndBody(
  fnNode: Node,
  methodList: readonly string[],
  workspacePydanticModels: ReadonlySet<string>,
): InspectedHandlerSignature {
  const paramDeps: Array<{ kind: "depends" | "security" | "alias"; ref: string }> = [];
  const bareTypeRefs: string[] = [];
  const validators = new Set<string>();
  let hasMultipart = false;
  let hasUrlencoded = false;
  let hasJson = false;

  const isWriteMethod = methodList.some(
    (m) => m === "POST" || m === "PUT" || m === "PATCH" || m === "ANY",
  );

  const paramsNode = fnNode.childForFieldName("parameters");
  if (paramsNode) {
    for (const param of paramsNode.namedChildren) {
      if (!param) continue;

      for (const dep of extractPyDependsRefsFromNode(param)) {
        paramDeps.push(dep);
      }

      if (
        param.type === "typed_parameter" ||
        param.type === "typed_default_parameter"
      ) {
        const typeNode = param.childForFieldName("type");
        if (!typeNode) continue;
        const info = unwrapAnnotatedTypeNode(typeNode);

        if (info.hasFileMarker) hasMultipart = true;
        if (info.hasFormMarker) hasUrlencoded = true;

        const baseLeaf =
          info.baseTypeText.split(".").pop()?.replace(/\[.*\]$/, "").trim() ?? "";

        if (baseLeaf && workspacePydanticModels.has(baseLeaf)) {
          validators.add(`pydantic:${baseLeaf}`);
          if (!info.hasFormMarker && !info.hasFileMarker && (isWriteMethod || info.hasBodyMarker)) {
            hasJson = true;
          }
        } else if (info.hasBodyMarker) {
          hasJson = true;
        }

        // Collect element type for `list[ItemCreate]`
        const listInner = /^(?:list|List|Sequence)\[([A-Za-z_][A-Za-z0-9_]*)\]$/.exec(
          info.baseTypeText,
        )?.[1];
        if (listInner && workspacePydanticModels.has(listInner)) {
          validators.add(`pydantic:${listInner}`);
          if (isWriteMethod || info.hasBodyMarker) hasJson = true;
        }

        if (
          info.deps.length === 0 &&
          baseLeaf &&
          !PY_BUILTIN_NON_DEP_TYPES.has(baseLeaf) &&
          !FASTAPI_FORM_TYPES.has(baseLeaf) &&
          !workspacePydanticModels.has(baseLeaf)
        ) {
          bareTypeRefs.push(info.baseTypeText);
        }
      }
    }
  }

  // Inspect body AST for request body reads (`request.json()`, `request.get_json()`, `request.form`, `request.files`)
  const bodyNode = fnNode.childForFieldName("body");
  if (bodyNode) {
    for (const attr of bodyNode.descendantsOfType("attribute")) {
      if (!attr) continue;
      const obj = attr.childForFieldName("object")?.text ?? "";
      const prop = attr.childForFieldName("attribute")?.text ?? "";
      if ((obj === "request" || obj.endsWith(".request")) && (prop === "files" || prop === "FILES")) {
        hasMultipart = true;
      } else if ((obj === "request" || obj.endsWith(".request")) && (prop === "form" || prop === "POST")) {
        hasUrlencoded = true;
      }
    }
    for (const call of bodyNode.descendantsOfType("call")) {
      if (!call) continue;
      const fn = call.childForFieldName("function");
      if (!fn) continue;
      if (fn.type === "attribute") {
        const obj = fn.childForFieldName("object")?.text ?? "";
        const prop = fn.childForFieldName("attribute")?.text ?? "";
        if ((obj === "request" || obj.endsWith(".request")) && (prop === "json" || prop === "get_json")) {
          hasJson = true;
        } else if (fn.text === "json.loads" && call.childForFieldName("arguments")?.text.includes("request.body")) {
          hasJson = true;
        }
      }
    }
  }

  const bodyMode = hasMultipart
    ? "multipart"
    : hasUrlencoded
      ? "urlencoded"
      : hasJson
        ? "json"
        : null;

  return {
    paramDeps,
    bareTypeRefs,
    validators: sortUtf8([...validators]),
    bodyMode,
  };
}

export function extractInlineDjangoAuthGuards(fnNode: Node): string[] {
  const guards = new Set<string>();
  const bodyNode = fnNode.childForFieldName("body");
  if (!bodyNode) return [];

  for (const ifStmt of bodyNode.descendantsOfType("if_statement")) {
    if (!ifStmt) continue;
    const cond = ifStmt.childForFieldName("condition")?.text ?? "";
    if (
      /\brequest\.user\.is_authenticated\b/.test(cond) ||
      /\brequest\.user\.is_anonymous\b/.test(cond) ||
      /\brequest\.user\.has_perm\b/.test(cond)
    ) {
      const conseq = ifStmt.childForFieldName("consequence")?.text ?? "";
      if (
        /\b(?:401|403|HttpResponseForbidden|PermissionDenied|redirect_to_login|LOGIN_URL|login)\b/.test(
          conseq,
        )
      ) {
        guards.add("request.user.is_authenticated");
      }
    }
  }

  for (const call of bodyNode.descendantsOfType("call")) {
    if (!call) continue;
    const fnLeaf = (call.childForFieldName("function")?.text ?? "").split(".").pop() ?? "";
    // Exclude credential-checking `authenticate(...)` / `authorize(...)` calls inside login handlers;
    // require explicit guard-named calls inside Django views.
    if (
      fnLeaf !== "authenticate" &&
      fnLeaf !== "authorize" &&
      PY_EXPLICIT_AUTH_NAME_RE.test(fnLeaf)
    ) {
      guards.add(fnLeaf);
    }
  }

  return sortUtf8([...guards]);
}
