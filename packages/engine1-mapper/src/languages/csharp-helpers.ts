import type { Node } from "web-tree-sitter";
import type { ExtractedCallSite, ExtractedImport } from "../extractors/symbols.js";
import type { ExtractedTypeRelation, SymbolAuthFact } from "./adapter.js";

export const CSHARP_KNOWN_EXTERNAL_TYPES = new Set([
  "object",
  "Object",
  "Exception",
  "SystemException",
  "Controller",
  "ControllerBase",
  "PageModel",
  "Hub",
  "Hub<T>",
  "DbContext",
  "IdentityDbContext",
  "BackgroundService",
  "IHostedService",
  "IAuthorizationFilter",
  "IAsyncAuthorizationFilter",
  "IEndpointFilter",
  "IMiddleware",
  "ActionFilterAttribute",
  "AuthorizeAttribute",
  "Attribute",
]);

export const CSHARP_KNOWN_EXTERNAL_PREFIXES = [
  "System.",
  "Microsoft.",
  "Grpc.",
  "MediatR.",
  "FluentValidation.",
  "AutoMapper.",
  "Serilog.",
  "Npgsql.",
  "Dapper.",
  "StackExchange.",
];

export function isCSharpExternalRef(ref: string): boolean {
  const leaf = ref.split(".").pop()?.split("<")[0]?.trim() ?? ref;
  if (
    CSHARP_KNOWN_EXTERNAL_TYPES.has(ref) ||
    CSHARP_KNOWN_EXTERNAL_TYPES.has(leaf)
  ) {
    return true;
  }
  return CSHARP_KNOWN_EXTERNAL_PREFIXES.some((p) => ref.startsWith(p));
}

export function unquoteCSharpLiteral(node: Node): string | null {
  if (node.type === "string_literal") {
    const content = node.namedChildren.find(
      (c) => c?.type === "string_literal_content",
    );
    if (content) return content.text;
    const t = node.text;
    if (t.length >= 2 && t.startsWith('"') && t.endsWith('"')) {
      return t.slice(1, -1);
    }
  } else if (node.type === "verbatim_string_literal") {
    const t = node.text;
    if (t.startsWith('@"') && t.endsWith('"') && t.length >= 3) {
      return t.slice(2, -1).replace(/""/g, '"');
    }
  } else if (node.type === "raw_string_literal") {
    const m = /^"{3,}([\s\S]*?)"{3,}$/.exec(node.text);
    if (m && m[1] !== undefined) return m[1];
  }
  return null;
}

export function getCSharpDirectAttrs(declNode: Node): Node[] {
  const attrs: Node[] = [];
  for (const child of declNode.namedChildren) {
    if (!child || child.type !== "attribute_list") continue;
    for (const attr of child.namedChildren) {
      if (attr && attr.type === "attribute") {
        attrs.push(attr);
      }
    }
  }
  return attrs;
}

export function getCSharpAttrName(attr: Node): string {
  const raw = attr.childForFieldName("name")?.text ?? "";
  const leaf = raw.split(".").pop() ?? raw;
  return leaf.endsWith("Attribute") ? leaf.slice(0, -"Attribute".length) : leaf;
}

export function getCSharpAttrFirstStrArg(attr: Node): string | null {
  const argList = attr.namedChildren.find(
    (c) => c?.type === "attribute_argument_list",
  );
  if (!argList) return null;
  for (const arg of argList.namedChildren) {
    if (!arg || arg.type !== "attribute_argument") continue;
    for (const sub of arg.namedChildren) {
      if (!sub) continue;
      const str = unquoteCSharpLiteral(sub);
      if (str !== null) return str;
    }
  }
  return null;
}

function stripCSharpGenericsAndNullable(raw: string): string {
  return raw
    .replace(/\?$/, "")
    .replace(/<[^>]*>/g, "")
    .replace(/\s+/g, "")
    .trim();
}

export function extractCSharpNamespaceImportsRelationsAndFacts(
  rootNode: Node,
  filePath: string,
  findEnclosingSymbol: (n: Node, fp: string) => string,
): {
  namespaceName: string;
  imports: ExtractedImport[];
  typeRelations: ExtractedTypeRelation[];
  callSites: ExtractedCallSite[];
  authFacts: SymbolAuthFact[];
  diBindings: Array<{ iface: string; impl: string }>;
} {
  let namespaceName = "";
  const fileScopedNs = rootNode.descendantsOfType("file_scoped_namespace_declaration")[0];
  if (fileScopedNs) {
    const nNode = fileScopedNs.childForFieldName("name");
    namespaceName = nNode?.text.trim() ?? "";
  } else {
    const blockNs = rootNode.descendantsOfType("namespace_declaration")[0];
    if (blockNs) {
      const nNode = blockNs.childForFieldName("name");
      namespaceName = nNode?.text.trim() ?? "";
    }
  }

  const imports: ExtractedImport[] = [];
  for (const u of rootNode.descendantsOfType("using_directive")) {
    if (!u) continue;
    const raw = u.text
      .replace(/^(?:global\s+)?using\s+(?:static\s+)?/, "")
      .replace(/;$/, "")
      .trim();
    if (!raw) continue;
    const eqIdx = raw.indexOf("=");
    const localName = eqIdx > 0 ? raw.slice(0, eqIdx).trim() : null;
    const specifier = eqIdx > 0 ? raw.slice(eqIdx + 1).trim() : raw;
    imports.push({
      specifier,
      is_dynamic: false,
      kind: eqIdx > 0 ? "named" : "namespace",
      imported_name: specifier.split(".").pop() ?? specifier,
      local_name: localName,
      is_type_only: false,
      start_line: u.startPosition.row + 1,
      start_col: u.startPosition.column,
    });
  }

  const resolveTypeRef = (raw: string): string => {
    const clean = stripCSharpGenericsAndNullable(raw);
    if (!clean) return clean;
    if (clean.includes(".")) return clean;
    return clean;
  };

  const typeRelations: ExtractedTypeRelation[] = [];
  const authFacts: SymbolAuthFact[] = [];
  const varTypeMap = new Map<string, string>();
  const diBindings: Array<{ iface: string; impl: string }> = [];

  for (const decl of rootNode.descendantsOfType([
    "field_declaration",
    "parameter",
    "variable_declaration",
    "property_declaration",
  ])) {
    if (!decl) continue;
    const typeNode = decl.childForFieldName("type");
    const rawType = stripCSharpGenericsAndNullable(typeNode?.text ?? "");
    if (!rawType || rawType === "var") continue;
    const resolved = resolveTypeRef(rawType);
    if (decl.type === "parameter" || decl.type === "property_declaration") {
      const pName = decl.childForFieldName("name")?.text;
      if (pName && !varTypeMap.has(pName)) varTypeMap.set(pName, resolved);
    } else {
      for (const vd of decl.descendantsOfType("variable_declarator")) {
        const vName = vd?.childForFieldName("name")?.text;
        if (vName && !varTypeMap.has(vName)) varTypeMap.set(vName, resolved);
      }
    }
  }

  for (const cls of rootNode.descendantsOfType([
    "class_declaration",
    "record_declaration",
    "interface_declaration",
  ])) {
    if (!cls) continue;
    const clsName = cls.childForFieldName("name")?.text;
    if (!clsName) continue;
    const childId = `${filePath}::${clsName}`;
    const line = cls.startPosition.row + 1;

    // Extract base_list (`: ControllerBase`, `: IOrderRepository`, `: Basket.BasketBase`)
    const baseList = cls.namedChildren.find((c) => c?.type === "base_list");
    if (baseList) {
      for (const baseItem of baseList.namedChildren) {
        if (!baseItem) continue;
        // Strip primary constructor argument list `BaseType(a, b)`
        const rawBase = baseItem.text.split("(")[0]?.trim() ?? "";
        const ref = resolveTypeRef(rawBase);
        if (!ref) continue;
        const leaf = ref.split(".").pop() ?? ref;
        const isInterfaceName = /^I[A-Z]/.test(leaf);
        typeRelations.push({
          child_symbol_id: childId,
          parent_ref: ref,
          relation: isInterfaceName ? "implements" : "extends",
          file_path: filePath,
          start_line: line,
        });
      }
    }

    // Auth facts for middleware (`Invoke` / `InvokeAsync`), filters (`OnAuthorization`, `InvokeAsync`)
    const body = cls.childForFieldName("body");
    if (body) {
      for (const m of body.namedChildren) {
        if (!m || m.type !== "method_declaration") continue;
        const mName = m.childForFieldName("name")?.text;
        if (!mName) continue;
        const mBody = m.childForFieldName("body") ?? m;
        const txt = mBody.text;
        const hasCredRead =
          /\b(?:Identity|User\.Identity|IsAuthenticated|ClaimsPrincipal|Headers\.Authorization|Authorization|AuthenticateAsync|JwtSecurityToken|Bearer|Context\.User)\b/.test(
            txt,
          );
        const hasUnauthOutcome =
          /\b(?:Unauthorized|Forbid|StatusCodes\.Status401Unauthorized|StatusCodes\.Status403Forbidden|401|403|ChallengeAsync|UnauthorizedAccessException|StatusCode\.Unauthenticated|Results\.Unauthorized|TypedResults\.Unauthorized)\b/.test(
            txt,
          );
        if (hasCredRead && hasUnauthOutcome) {
          authFacts.push({
            symbol_id: `${filePath}::${clsName}.${mName}`,
            has_cred_read: true,
            has_unauth_outcome: true,
          });
          if (
            mName === "Invoke" ||
            mName === "InvokeAsync" ||
            mName === "OnAuthorization" ||
            mName === "OnAuthorizationAsync"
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

  // Extract DI container registrations (`services.AddScoped<IOrderRepository, OrderRepository>()`)
  for (const inv of rootNode.descendantsOfType("invocation_expression")) {
    if (!inv) continue;
    const fn = inv.childForFieldName("function");
    if (!fn || fn.type !== "member_access_expression") continue;
    const mNameNode = fn.childForFieldName("name");
    if (!mNameNode) continue;
    const mText = mNameNode.text;
    const diMatch =
      /^(?:Add|TryAdd)(?:Scoped|Transient|Singleton)<\s*([^,>\s]+)\s*,\s*([^,>\s]+)\s*>$/.exec(
        mText,
      );
    if (diMatch && diMatch[1] && diMatch[2]) {
      diBindings.push({
        iface: stripCSharpGenericsAndNullable(diMatch[1]),
        impl: stripCSharpGenericsAndNullable(diMatch[2]),
      });
    }
  }

  // Extract method invocations -> call_sites with resolved field/parameter types
  const callSites: ExtractedCallSite[] = [];
  const seenCalls = new Set<string>();
  for (const inv of rootNode.descendantsOfType("invocation_expression")) {
    if (!inv) continue;
    const fn = inv.childForFieldName("function");
    if (!fn) continue;
    const enclosing = findEnclosingSymbol(inv, filePath);
    if (!enclosing || enclosing.endsWith("::<module>")) continue;

    if (fn.type === "identifier") {
      const callee = fn.text;
      const k = `${enclosing}\0${callee}\0${inv.startPosition.row}`;
      if (seenCalls.has(k)) continue;
      seenCalls.add(k);
      callSites.push({
        callee,
        receiver: null,
        property: null,
        enclosing_symbol_id: enclosing,
        is_new: false,
        start_line: inv.startPosition.row + 1,
        start_col: inv.startPosition.column,
      });
    } else if (fn.type === "member_access_expression") {
      const objNode = fn.childForFieldName("expression");
      const nameNode = fn.childForFieldName("name");
      if (!objNode || !nameNode) continue;
      const prop = nameNode.text.split("<")[0] ?? nameNode.text;
      const rawObj = objNode.text.replace(/^this\./, "");
      // Support chained `services.Queries.GetOrderAsync` by inspecting last segment or var type map
      const leafObj = rawObj.split(".").pop() ?? rawObj;
      const resolvedRecv =
        rawObj === "base"
          ? "super"
          : rawObj === "this"
            ? "this"
            : (varTypeMap.get(rawObj) ?? varTypeMap.get(leafObj) ?? rawObj);
      const callee = `${rawObj}.${prop}`;
      const k = `${enclosing}\0${callee}\0${inv.startPosition.row}`;
      if (seenCalls.has(k)) continue;
      seenCalls.add(k);
      callSites.push({
        callee,
        receiver: resolvedRecv,
        property: prop,
        enclosing_symbol_id: enclosing,
        is_new: false,
        start_line: inv.startPosition.row + 1,
        start_col: inv.startPosition.column,
      });
    }
  }

  return {
    namespaceName,
    imports,
    typeRelations,
    callSites,
    authFacts,
    diBindings,
  };
}

export interface CSharpGlobalAuthConfig {
  hasFallbackRequireAuth: boolean;
  hasGlobalAuthorizeFilter: boolean;
  hasUnparsedAuthConfig: boolean;
  globalMiddlewareGuards: string[];
}

export function extractAspNetGlobalAuthConfig(
  files: readonly { path: string; rootNode: Node }[],
): CSharpGlobalAuthConfig {
  let hasFallbackRequireAuth = false;
  let hasGlobalAuthorizeFilter = false;
  let hasUnparsedAuthConfig = false;
  const globalMiddlewareGuards = new Set<string>();

  for (const file of files) {
    const txt = file.rootNode.text;
    // Detect `options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build()`
    if (txt.includes("FallbackPolicy")) {
      if (/FallbackPolicy\s*=[\s\S]*RequireAuthenticatedUser\s*\(/.test(txt)) {
        hasFallbackRequireAuth = true;
      } else if (/FallbackPolicy\s*=/.test(txt)) {
        hasUnparsedAuthConfig = true;
      }
    }
    // Detect `filters.Add(new AuthorizeFilter(...))`
    if (/(?:Filters\.Add|AddMvc)\s*\([^)]*\bAuthorizeFilter\b/.test(txt)) {
      hasGlobalAuthorizeFilter = true;
    }
    // Detect inline `app.Use(async (context, next) => ...)` auth checks or custom authorization handlers
    for (const inv of file.rootNode.descendantsOfType("invocation_expression")) {
      if (!inv) continue;
      const fn = inv.childForFieldName("function");
      if (fn?.type !== "member_access_expression") continue;
      const mName = fn.childForFieldName("name")?.text ?? "";
      if (mName === "AddControllers" || mName === "AddControllersWithViews") {
        // Check lambda if present
        const args = inv.childForFieldName("arguments")?.text ?? "";
        if (args.includes("AuthorizeFilter")) hasGlobalAuthorizeFilter = true;
      } else if (mName === "UseMiddleware") {
        const mGeneric = /\bUseMiddleware<\s*([^>\s]+)\s*>/.exec(fn.text)?.[1];
        if (mGeneric) globalMiddlewareGuards.add(mGeneric.split(".").pop() ?? mGeneric);
      }
    }
  }

  return {
    hasFallbackRequireAuth,
    hasGlobalAuthorizeFilter,
    hasUnparsedAuthConfig,
    globalMiddlewareGuards: [...globalMiddlewareGuards],
  };
}
