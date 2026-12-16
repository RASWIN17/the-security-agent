import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type { SqlColumn } from "../extractors/data.js";
import type {
  HttpBodyMode,
  RouteEntryPoint,
  RouteGuardStatus,
  UnresolvedGuardReason,
} from "../extractors/routes.js";
import {
  buildAstSkeleton,
  type ExtractedDecorator,
} from "../extractors/symbols.js";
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
  type PackageRecord,
  type RepoFileInput,
  type SymbolAuthFact,
} from "./adapter.js";
import {
  extractAspNetGlobalAuthConfig,
  extractCSharpNamespaceImportsRelationsAndFacts,
  getCSharpAttrFirstStrArg,
  getCSharpAttrName,
  getCSharpDirectAttrs,
  isCSharpExternalRef,
  unquoteCSharpLiteral,
} from "./csharp-helpers.js";
import { extractRawSqlTargets } from "./sql-helpers.js";

const ASPNET_HTTP_ATTRS: Record<string, string> = {
  HttpGet: "GET",
  HttpPost: "POST",
  HttpPut: "PUT",
  HttpDelete: "DELETE",
  HttpPatch: "PATCH",
  HttpHead: "HEAD",
  HttpOptions: "OPTIONS",
};

const MINIMAL_API_METHODS: Record<string, string> = {
  MapGet: "GET",
  MapPost: "POST",
  MapPut: "PUT",
  MapDelete: "DELETE",
  MapPatch: "PATCH",
  Map: "ANY",
};

const CSHARP_SQL_METHODS = new Set([
  "Query",
  "QueryAsync",
  "QueryFirst",
  "QueryFirstAsync",
  "QueryFirstOrDefault",
  "QueryFirstOrDefaultAsync",
  "QuerySingle",
  "QuerySingleAsync",
  "QuerySingleOrDefaultAsync",
  "Execute",
  "ExecuteAsync",
  "ExecuteScalar",
  "ExecuteScalarAsync",
  "FromSqlRaw",
  "ExecuteSqlRaw",
  "ExecuteSqlRawAsync",
]);

const CSHARP_HTTP_CLIENT_METHODS = new Set([
  "GetAsync",
  "PostAsync",
  "PutAsync",
  "DeleteAsync",
  "PatchAsync",
  "SendAsync",
  "Send",
  "GetStringAsync",
  "GetByteArrayAsync",
  "GetStreamAsync",
  "GetFromJsonAsync",
  "PostAsJsonAsync",
  "PutAsJsonAsync",
  "CreateClient",
  "ExecuteAsync",
  "ExecuteGetAsync",
  "ExecutePostAsync",
]);

function toSnakeCase(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

function resolveControllerTokens(
  template: string,
  className: string,
  actionName?: string,
): string {
  const controllerToken = className.endsWith("Controller")
    ? className.slice(0, -"Controller".length).toLowerCase()
    : className.toLowerCase();
  let out = template.replace(/\[controller\]/gi, controllerToken);
  if (actionName) {
    out = out.replace(/\[action\]/gi, actionName.toLowerCase());
  }
  return out;
}

function findEnclosingCSharpSymbolId(node: Node, filePath: string): string {
  const parts: string[] = [];
  let cur: Node | null = node.parent;
  while (cur) {
    if (
      cur.type === "method_declaration" ||
      cur.type === "constructor_declaration" ||
      cur.type === "class_declaration" ||
      cur.type === "record_declaration" ||
      cur.type === "interface_declaration"
    ) {
      const n = cur.childForFieldName("name")?.text;
      if (n) parts.unshift(n);
    }
    cur = cur.parent;
  }
  return parts.length > 0 ? `${filePath}::${parts.join(".")}` : `${filePath}::<module>`;
}

const CSPROJ_TEST_PACKAGE_RE =
  /^(?:Microsoft\.NET\.Test\.Sdk|xunit(?:\.|$)|NUnit(?:3TestAdapter|\.|(?=$))|MSTest(?:\.|$))/i;

function parseCsproj(content: string): {
  isAspNet: boolean;
  isTest: boolean;
  deps: Engine2DependencyRecord[];
} {
  const stripped = normalizeLF(content).replace(/<!--[\s\S]*?-->/g, "");
  let isAspNet = /Sdk\s*=\s*["']Microsoft\.NET\.Sdk\.Web["']/i.test(stripped);
  let isTest =
    /<IsTestProject>\s*true\s*<\/IsTestProject>/i.test(stripped) ||
    /\bSdk\s*=\s*["']MSTest\.Sdk(?:\/[^"']*)?["']/i.test(stripped);

  const deps: Engine2DependencyRecord[] = [];
  const seen = new Set<string>();

  const selfClosingRe = /<PackageReference\b([^>]*?)\/>/gi;
  for (const m of stripped.matchAll(selfClosingRe)) {
    const attrs = m[1] ?? "";
    const inc = /\bInclude\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1];
    const ver = /\bVersion\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1] ?? "managed";
    if (!inc) continue;
    if (inc.startsWith("Microsoft.AspNetCore")) isAspNet = true;
    if (CSPROJ_TEST_PACKAGE_RE.test(inc)) isTest = true;
    const key = `${inc}\0${ver}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push({ name: inc, version: ver, ecosystem: "nuget", is_direct: true });
    }
  }

  const blockRe = /<PackageReference\b([^>]*)>([\s\S]*?)<\/PackageReference>/gi;
  for (const m of stripped.matchAll(blockRe)) {
    const attrs = m[1] ?? "";
    const body = m[2] ?? "";
    const inc = /\bInclude\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1];
    const ver =
      /\bVersion\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1] ??
      /<Version>([^<]+)<\/Version>/i.exec(body)?.[1]?.trim() ??
      "managed";
    if (!inc) continue;
    if (inc.startsWith("Microsoft.AspNetCore")) isAspNet = true;
    if (CSPROJ_TEST_PACKAGE_RE.test(inc)) isTest = true;
    const key = `${inc}\0${ver}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push({ name: inc, version: ver, ecosystem: "nuget", is_direct: true });
    }
  }

  return { isAspNet, isTest, deps };
}

function parsePackagesLockJson(content: string): Engine2DependencyRecord[] {
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(normalizeLF(content)) as Record<string, unknown>;
  } catch {
    return [];
  }
  const depsSection = doc["dependencies"];
  if (!depsSection || typeof depsSection !== "object" || Array.isArray(depsSection)) {
    return [];
  }

  const map = new Map<string, Engine2DependencyRecord>();
  for (const tfmObj of Object.values(depsSection as Record<string, unknown>)) {
    if (!tfmObj || typeof tfmObj !== "object" || Array.isArray(tfmObj)) continue;
    for (const [pkgName, rawInfo] of Object.entries(
      tfmObj as Record<string, unknown>,
    )) {
      if (!rawInfo || typeof rawInfo !== "object" || Array.isArray(rawInfo)) continue;
      const info = rawInfo as Record<string, unknown>;
      const version =
        typeof info["resolved"] === "string"
          ? info["resolved"]
          : typeof info["requested"] === "string"
            ? info["requested"]
            : null;
      if (!version) continue;
      const isDirect =
        typeof info["type"] === "string" &&
        info["type"].toLowerCase() === "direct";
      const key = `${pkgName}\0${version}`;
      const existing = map.get(key);
      if (existing) {
        if (isDirect) existing.is_direct = true;
      } else {
        map.set(key, {
          name: pkgName,
          version,
          ecosystem: "nuget",
          is_direct: isDirect,
        });
      }
    }
  }

  return [...map.values()];
}

interface CSharpChainLink {
  method: string;
  rawMethodText: string;
  targetObjText: string;
  argExprs: Node[];
  node: Node;
}

function getInvocationArgExprs(inv: Node): Node[] {
  const args = inv.childForFieldName("arguments");
  if (!args) return [];
  const out: Node[] = [];
  for (const arg of args.namedChildren) {
    if (!arg) continue;
    const inner =
      arg.type === "argument"
        ? arg.namedChildren.find((c): c is Node => c !== null)
        : arg;
    if (inner) out.push(inner);
  }
  return out;
}

function flattenCSharpFluentChain(expr: Node): CSharpChainLink[] {
  const links: CSharpChainLink[] = [];
  let cur: Node | null = expr;
  while (cur?.type === "invocation_expression") {
    const fn = cur.childForFieldName("function");
    const argExprs = getInvocationArgExprs(cur);
    if (fn?.type === "member_access_expression") {
      const obj = fn.childForFieldName("expression");
      const nameNode = fn.childForFieldName("name");
      const rawMethod = nameNode?.text ?? "";
      const method = rawMethod.split("<")[0] ?? rawMethod;
      links.unshift({
        method,
        rawMethodText: rawMethod,
        targetObjText: obj?.text ?? "",
        argExprs,
        node: cur,
      });
      cur = obj;
    } else {
      break;
    }
  }
  return links;
}

function isCSharpTestFile(filePath: string, testProjectDirs: ReadonlySet<string>): boolean {
  if (/(?:Tests?|Spec|Testing)\.cs$/i.test(filePath)) return true;
  for (const td of testProjectDirs) {
    if (td === ".") return true;
    if (filePath === td || filePath.startsWith(`${td}/`)) return true;
  }
  return false;
}

/**
 * C# (`ASP.NET Core`) LanguageAdapter:
 * - Manifests: `*.csproj` (`PackageReference`, emitted `is_direct: true` when no lockfile), `packages.lock.json`, `is_test` detection
 * - Cross-file symbols & auth: CLR namespaces, `using` imports, inheritance & DI interface bindings,
 *   class/method `[Authorize]` vs `[AllowAnonymous]` precedence, Minimal API `MapGroup` + chained `.RequireAuthorization()` / `.AllowAnonymous()`
 *   including cross-file `RouteGroupBuilder` extension helpers (`orders.MapOrdersApiV1().RequireAuthorization()`),
 *   global `FallbackPolicy` / `AuthorizeFilter` / `UseMiddleware<T>`, and tri-state `guard_status`
 * - Routes: `[Route]` + `[controller]` + `[HttpGet/Post/Put/Delete/Patch]`, Minimal API `MapGroup` + `MapGet/Post/...`
 * - SQL/ORM: EF Core `DbSet<T>`, `[Table("...")]`, Dapper SQL, EF `FromSqlRaw`
 * - Env vars: `Environment.GetEnvironmentVariable(...)`, `IConfiguration[...]`
 * - Outbound HTTP (`HttpClient`, `IHttpClientFactory`, `RestSharp`), `IFormFile`, `text/event-stream` / WebSockets / SignalR
 */
export class CSharpLanguageAdapter implements LanguageAdapter {
  public readonly id = "csharp";
  public readonly languages = ["c_sharp"] as const;
  public readonly extensions = [".cs"] as const;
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

    const relData = extractCSharpNamespaceImportsRelationsAndFacts(
      root,
      filePath,
      findEnclosingCSharpSymbolId,
    );
    if (relData.namespaceName) {
      res.namespace_decl = {
        package_or_namespace: relData.namespaceName,
        autoload_convention: "clr",
      };
    }
    res.imports = relData.imports;
    if (relData.typeRelations.length > 0) res.type_relations = relData.typeRelations;
    res.call_sites = relData.callSites;
    if (relData.authFacts.length > 0) res.symbol_auth_facts = relData.authFacts;

    const configVars = new Set<string>([
      "config",
      "_config",
      "configuration",
      "_configuration",
      "Configuration",
    ]);
    const httpVars = new Map<string, string>();
    const hasRestSharpImport = root
      .descendantsOfType("using_directive")
      .some((u) => u?.text.includes("RestSharp") ?? false);

    for (const u of root.descendantsOfType("using_directive")) {
      if (!u) continue;
      const t = u.text;
      if (t.includes("WebSockets") || t.includes("SignalR")) {
        res.hasRealtime = true;
      }
    }

    for (const decl of root.descendantsOfType([
      "field_declaration",
      "parameter",
      "variable_declaration",
    ])) {
      if (!decl) continue;
      const typeNode = decl.childForFieldName("type");
      const typeText = typeNode?.text ?? "";

      if (
        typeText.includes("IFormFile") ||
        typeText.includes("MultipartFormDataContent")
      ) {
        res.hasMultipart = true;
      }
      if (typeText.includes("WebSocket")) {
        res.hasRealtime = true;
      }

      const varNames: string[] = [];
      if (decl.type === "parameter") {
        const n = decl.childForFieldName("name")?.text;
        if (n) varNames.push(n);
      } else {
        for (const vd of decl.descendantsOfType("variable_declarator")) {
          const n = vd?.childForFieldName("name")?.text;
          if (n) varNames.push(n);
        }
      }

      if (typeText.includes("IConfiguration")) {
        for (const n of varNames) configVars.add(n);
      }
      if (typeText.includes("IHttpClientFactory")) {
        for (const n of varNames) httpVars.set(n, "IHttpClientFactory");
      } else if (typeText.includes("HttpClient")) {
        for (const n of varNames) httpVars.set(n, "HttpClient");
      } else if (typeText.includes("RestClient")) {
        for (const n of varNames) httpVars.set(n, "RestSharp");
      }

      if (decl.type === "variable_declaration") {
        for (const vd of decl.descendantsOfType("variable_declarator")) {
          if (!vd) continue;
          const n = vd.childForFieldName("name")?.text;
          if (!n) continue;
          const txt = vd.text;
          if (txt.includes("new HttpClient") || txt.includes("CreateClient(")) {
            httpVars.set(n, "HttpClient");
          } else if (txt.includes("new RestClient")) {
            httpVars.set(n, "RestSharp");
          }
        }
      }
    }

    // 1. Classes: symbols, [Table], EF Core DbSet<T>, SignalR Hubs
    const entityTableByClass = new Map<string, string>();
    const classes = root.descendantsOfType([
      "class_declaration",
      "record_declaration",
      "interface_declaration",
    ]);

    for (const cls of classes) {
      if (!cls) continue;
      const clsName = cls.childForFieldName("name")?.text;
      if (!clsName) continue;

      const attrs = getCSharpDirectAttrs(cls);
      const decorators: ExtractedDecorator[] = attrs.map((a) => ({
        name: getCSharpAttrName(a),
        raw_text: a.text,
        start_line: a.startPosition.row + 1,
        end_line: a.endPosition.row + 1,
      }));
      const isPublic = cls.namedChildren.some(
        (c) => c?.type === "modifier" && c.text === "public",
      );
      const skel = buildAstSkeleton(cls, source);

      res.symbols.push({
        symbol_id: `${filePath}::${clsName}`,
        name: clsName,
        qualified_name: clsName,
        kind: cls.type === "interface_declaration" ? "interface" : "class",
        start_line: cls.startPosition.row + 1,
        end_line: cls.endPosition.row + 1,
        start_col: cls.startPosition.column,
        exported: isPublic,
        decorators,
        skeleton: skel,
        skeleton_hash: hashContent(skel),
      });

      const body = cls.childForFieldName("body");

      const tableAttr = attrs.find((a) => getCSharpAttrName(a) === "Table");
      if (tableAttr) {
        const tblName = getCSharpAttrFirstStrArg(tableAttr) ?? toSnakeCase(clsName);
        entityTableByClass.set(clsName, tblName);
        const columns: SqlColumn[] = [];
        if (body) {
          for (const prop of body.namedChildren) {
            if (!prop || prop.type !== "property_declaration") continue;
            const pName = prop.childForFieldName("name")?.text;
            const pType = prop.childForFieldName("type")?.text ?? "unknown";
            if (!pName) continue;
            const pAttrs = getCSharpDirectAttrs(prop);
            const pk =
              pAttrs.some((a) => getCSharpAttrName(a) === "Key") ||
              pName === "Id" ||
              pName === `${clsName}Id`;
            columns.push({
              name: toSnakeCase(pName),
              type: pType,
              nullable: pType.endsWith("?"),
              primary_key: pk,
            });
          }
        }
        res.sqlTables.push({
          name: tblName,
          schema: null,
          columns,
          rls_enabled: false,
          rls_forced: false,
          file_path: filePath,
        });
      }

      if (body) {
        for (const prop of body.namedChildren) {
          if (!prop || prop.type !== "property_declaration") continue;
          const pType = prop.childForFieldName("type")?.text ?? "";
          const pName = prop.childForFieldName("name")?.text;
          const dbSetMatch = /^DbSet<\s*([A-Za-z_][A-Za-z0-9_]*)\s*>$/.exec(pType);
          if (dbSetMatch && dbSetMatch[1] && pName) {
            const entityName = dbSetMatch[1];
            const tblName =
              entityTableByClass.get(entityName) ?? toSnakeCase(pName);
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
      }

      const baseListText = cls.namedChildren.find((c) => c?.type === "base_list")?.text ?? "";
      if (/\bHub\b/.test(baseListText)) {
        res.hasRealtime = true;
      }

      if (!body) continue;

      for (const member of body.namedChildren) {
        if (!member || member.type !== "method_declaration") continue;
        const mName = member.childForFieldName("name")?.text;
        if (!mName) continue;

        const mAttrs = getCSharpDirectAttrs(member);
        const mDecorators: ExtractedDecorator[] = mAttrs.map((a) => ({
          name: getCSharpAttrName(a),
          raw_text: a.text,
          start_line: a.startPosition.row + 1,
          end_line: a.endPosition.row + 1,
        }));
        const mPublic = member.namedChildren.some(
          (c) => c?.type === "modifier" && c.text === "public",
        );
        const mSkel = buildAstSkeleton(member, source);
        const methodSymbolId = `${filePath}::${clsName}.${mName}`;

        res.symbols.push({
          symbol_id: methodSymbolId,
          name: mName,
          qualified_name: `${clsName}.${mName}`,
          kind: "method",
          start_line: member.startPosition.row + 1,
          end_line: member.endPosition.row + 1,
          start_col: member.startPosition.column,
          exported: mPublic,
          decorators: mDecorators,
          skeleton: mSkel,
          skeleton_hash: hashContent(mSkel),
        });

        const paramsNode = member.childForFieldName("parameters");
        if (
          (paramsNode?.text.includes("IFormFile") ?? false) ||
          (paramsNode?.text.includes("FromForm") ?? false)
        ) {
          res.hasMultipart = true;
        }
      }
    }

    // 2. Invocations: Environment.GetEnvironmentVariable, IConfiguration, Dapper/EF SQL, HttpClient/RestSharp, WebSockets
    for (const inv of root.descendantsOfType("invocation_expression")) {
      if (!inv) continue;
      const fn = inv.childForFieldName("function");
      if (!fn || fn.type !== "member_access_expression") continue;

      const obj = fn.childForFieldName("expression");
      const nameNode = fn.childForFieldName("name");
      if (!obj || !nameNode) continue;

      const objText = obj.text;
      const methodName = nameNode.text.split("<")[0] ?? nameNode.text;
      const argExprs = getInvocationArgExprs(inv);
      const startLine = inv.startPosition.row + 1;
      const enclosing = findEnclosingCSharpSymbolId(inv, filePath);

      if (
        (objText === "Environment" || objText === "System.Environment") &&
        methodName === "GetEnvironmentVariable"
      ) {
        const first = argExprs[0];
        if (first) {
          const key = unquoteCSharpLiteral(first);
          if (key !== null) {
            res.envVars.push({ name: key, start_line: startLine });
          } else {
            res.dynamicEnvLookups.push({
              file_path: filePath,
              expression: buildAstSkeleton(inv, source),
              enclosing_symbol_id: enclosing,
              start_line: startLine,
              start_col: inv.startPosition.column,
            });
          }
        }
        continue;
      }

      const objLeaf = objText.split(".").pop() ?? objText;
      if (
        (configVars.has(objLeaf) || objText.endsWith(".Configuration")) &&
        (methodName === "GetValue" ||
          methodName === "GetConnectionString" ||
          methodName === "GetSection")
      ) {
        const first = argExprs[0];
        if (first) {
          const key = unquoteCSharpLiteral(first);
          if (key !== null) {
            res.envVars.push({ name: key, start_line: startLine });
          } else {
            res.dynamicEnvLookups.push({
              file_path: filePath,
              expression: buildAstSkeleton(inv, source),
              enclosing_symbol_id: enclosing,
              start_line: startLine,
              start_col: inv.startPosition.column,
            });
          }
        }
        continue;
      }

      if (
        methodName === "UseWebSockets" ||
        methodName === "AcceptWebSocketAsync" ||
        methodName === "MapHub"
      ) {
        res.hasRealtime = true;
      }
      if (methodName === "ReadFormAsync") {
        res.hasMultipart = true;
      }

      const rootVar = objText.split(".")[0]?.replace(/^this\./, "") ?? "";
      const sdkPkg =
        httpVars.get(rootVar) ??
        httpVars.get(objLeaf) ??
        (hasRestSharpImport && objText.toLowerCase().includes("rest")
          ? "RestSharp"
          : undefined);
      if (sdkPkg && CSHARP_HTTP_CLIENT_METHODS.has(methodName)) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: sdkPkg,
          call_expression: `${objText}.${methodName}`,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      }

      if (CSHARP_SQL_METHODS.has(methodName)) {
        const sqlNode = argExprs.find(
          (a) =>
            a.type === "string_literal" ||
            a.type === "verbatim_string_literal" ||
            a.type === "raw_string_literal",
        );
        const rawSql = sqlNode ? unquoteCSharpLiteral(sqlNode) : null;
        if (rawSql) {
          const targets = extractRawSqlTargets(rawSql);
          const orm = methodName.includes("SqlRaw") ? "ef_core" : "dapper";
          for (const r of targets.reads) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm,
              operation: "read",
              target: r,
              start_line: startLine,
            });
          }
          for (const w of targets.writes) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm,
              operation: "write",
              target: w,
              start_line: startLine,
            });
          }
        }
      }
    }

    // 3. `IConfiguration["KEY"]` element access
    for (const elem of root.descendantsOfType("element_access_expression")) {
      if (!elem) continue;
      const expr = elem.childForFieldName("expression");
      const sub = elem.childForFieldName("subscript");
      if (!expr || !sub) continue;
      const exprText = expr.text;
      const exprLeaf = exprText.split(".").pop() ?? exprText;
      if (!configVars.has(exprLeaf) && !exprText.endsWith(".Configuration")) {
        continue;
      }
      const argNode = sub.namedChildren[0];
      const inner =
        argNode?.type === "argument"
          ? argNode.namedChildren.find((c): c is Node => c !== null)
          : argNode;
      if (!inner) continue;
      const key = unquoteCSharpLiteral(inner);
      const startLine = elem.startPosition.row + 1;
      if (key !== null) {
        res.envVars.push({ name: key, start_line: startLine });
      } else {
        res.dynamicEnvLookups.push({
          file_path: filePath,
          expression: buildAstSkeleton(elem, source),
          enclosing_symbol_id: findEnclosingCSharpSymbolId(elem, filePath),
          start_line: startLine,
          start_col: elem.startPosition.column,
        });
      }
    }

    // 4. String literals & object creations
    for (const s of root.descendantsOfType([
      "string_literal",
      "verbatim_string_literal",
      "raw_string_literal",
    ])) {
      if (!s) continue;
      const val = unquoteCSharpLiteral(s);
      if (val === null) continue;
      const lower = val.toLowerCase();
      if (lower.includes("text/event-stream")) res.hasRealtime = true;
      if (lower.includes("multipart/form-data")) res.hasMultipart = true;
    }

    for (const oc of root.descendantsOfType("object_creation_expression")) {
      if (!oc) continue;
      const tName = oc.childForFieldName("type")?.text.split("<")[0]?.split(".").pop() ?? "";
      if (tName === "HttpClient" || tName === "RestClient") {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: tName === "RestClient" ? "RestSharp" : "HttpClient",
          call_expression: `new ${tName}`,
          file_path: filePath,
          enclosing_symbol_id: findEnclosingCSharpSymbolId(oc, filePath),
          start_line: oc.startPosition.row + 1,
        });
      }
    }

    return res;
  }

  public extractWorkspaceRoutes(
    files: readonly AdapterWorkspaceFile[],
    repoFiles: readonly RepoFileInput[] = [],
    context?: AdapterWorkspaceContext,
  ): RouteEntryPoint[] {
    const symbolIndex = context?.symbolIndex;
    const configGuardNames = new Set(
      (context?.config?.auth_guards ?? []).map((g) => g.name),
    );

    // Identify test `.csproj` directories so test-project endpoints aren't emitted as production attack surface
    const testProjectDirs = new Set<string>();
    for (const rf of repoFiles) {
      if (rf.path.toLowerCase().endsWith(".csproj")) {
        const parsed = parseCsproj(rf.readContent());
        if (parsed.isTest) {
          const dir = path.posix.dirname(rf.path);
          testProjectDirs.add(dir === "." ? "." : dir);
        }
      }
    }

    const runtimeFiles = files.filter((f) => !isCSharpTestFile(f.path, testProjectDirs));

    // Index auth facts across middleware/filter classes
    const authFactsByLeaf = new Map<string, SymbolAuthFact[]>();
    const classAuthInfoBySymId = new Map<
      string,
      { authorizeLabels: string[]; allowAnonymous: boolean }
    >();
    const classMethodsByClassAndName = new Map<string, Map<string, string>>();

    for (const file of runtimeFiles) {
      const rel = extractCSharpNamespaceImportsRelationsAndFacts(
        file.tree.rootNode,
        file.path,
        findEnclosingCSharpSymbolId,
      );
      for (const f of rel.authFacts) {
        const leaf = f.symbol_id.split("::").pop()?.split(".")[0] ?? "";
        if (leaf) {
          const list = authFactsByLeaf.get(leaf) ?? [];
          list.push(f);
          authFactsByLeaf.set(leaf, list);
        }
      }
      for (const cls of file.tree.rootNode.descendantsOfType([
        "class_declaration",
        "record_declaration",
      ])) {
        if (!cls) continue;
        const cName = cls.childForFieldName("name")?.text;
        if (!cName) continue;
        const cSymId = `${file.path}::${cName}`;
        const attrs = getCSharpDirectAttrs(cls);
        const allowAnon = attrs.some((a) => getCSharpAttrName(a) === "AllowAnonymous");
        const authLabels: string[] = [];
        for (const a of attrs) {
          if (getCSharpAttrName(a) === "Authorize") {
            const p = getCSharpAttrFirstStrArg(a);
            authLabels.push("Authorize");
            if (p) authLabels.push(`Authorize:${p}`);
          }
        }
        classAuthInfoBySymId.set(cSymId, {
          authorizeLabels: authLabels,
          allowAnonymous: allowAnon,
        });

        const body = cls.childForFieldName("body");
        if (body) {
          const mMap = new Map<string, string>();
          for (const m of body.namedChildren) {
            if (m?.type === "method_declaration") {
              const mn = m.childForFieldName("name")?.text;
              if (mn) mMap.set(mn, `${file.path}::${cName}.${mn}`);
            }
          }
          classMethodsByClassAndName.set(cSymId, mMap);
        }
      }
    }

    const globalAuth = extractAspNetGlobalAuthConfig(
      runtimeFiles.map((f) => ({ path: f.path, rootNode: f.tree.rootNode })),
    );
    const activeGlobalGuards: string[] = [];
    if (globalAuth.hasFallbackRequireAuth) activeGlobalGuards.push("FallbackPolicy");
    if (globalAuth.hasGlobalAuthorizeFilter) activeGlobalGuards.push("AuthorizeFilter");
    for (const mw of globalAuth.globalMiddlewareGuards) {
      const hits = authFactsByLeaf.get(mw) ?? [];
      if (hits.some((f) => f.has_cred_read && f.has_unauth_outcome) || configGuardNames.has(mw)) {
        activeGlobalGuards.push(mw);
      }
    }

    // Track caller-side modifiers attached to Minimal API extension methods (`orders.MapOrdersApiV1().RequireAuthorization()`)
    const callerModifiersByMethodName = new Map<
      string,
      { reqAuthGuards: string[]; allowAnon: boolean; unresolvedFilter: boolean }
    >();
    const mapExtensionCallNames = new Set<string>();
    for (const file of runtimeFiles) {
      for (const m of file.tree.rootNode.descendantsOfType("method_declaration")) {
        if (!m) continue;
        const mn = m.childForFieldName("name")?.text;
        const pText = m.childForFieldName("parameters")?.text ?? "";
        if (mn && /\bIEndpointRouteBuilder\b/.test(pText)) {
          mapExtensionCallNames.add(mn);
        }
      }
    }

    const applyChainAuthModifiers = (
      links: readonly CSharpChainLink[],
      startIdx: number,
      baseGuards: string[],
      baseAllowAnon: boolean,
    ): { guards: string[]; allowAnon: boolean; hasEndpointFilter: boolean } => {
      const guards = [...baseGuards];
      let allowAnon = baseAllowAnon;
      let hasEndpointFilter = false;
      for (let i = startIdx; i < links.length; i++) {
        const l = links[i]!;
        if (l.method === "RequireAuthorization") {
          allowAnon = false;
          guards.push("RequireAuthorization");
          for (const a of l.argExprs) {
            const p = unquoteCSharpLiteral(a);
            if (p) guards.push(`RequireAuthorization:${p}`);
          }
        } else if (l.method === "AllowAnonymous") {
          allowAnon = true;
          for (let j = guards.length - 1; j >= 0; j--) {
            if (guards[j]!.startsWith("RequireAuthorization")) {
              guards.splice(j, 1);
            }
          }
        } else if (l.method === "AddEndpointFilter") {
          const gen = /\bAddEndpointFilter<\s*([^>\s]+)\s*>/.exec(l.rawMethodText)?.[1];
          const leaf = gen?.split(".").pop();
          const hits = leaf ? (authFactsByLeaf.get(leaf) ?? []) : [];
          if (hits.some((f) => f.has_cred_read && f.has_unauth_outcome)) {
            guards.push(leaf!);
          } else {
            hasEndpointFilter = true;
          }
        }
      }
      return {
        guards: sortUtf8([...new Set(guards)]),
        allowAnon,
        hasEndpointFilter,
      };
    };

    for (const file of runtimeFiles) {
      for (const st of file.tree.rootNode.descendantsOfType("expression_statement")) {
        if (!st) continue;
        const topInv = st.namedChildren.find((c) => c?.type === "invocation_expression");
        if (!topInv) continue;
        const links = flattenCSharpFluentChain(topInv);
        for (let i = 0; i < links.length; i++) {
          const l = links[i]!;
          if (!mapExtensionCallNames.has(l.method)) continue;
          const mod = applyChainAuthModifiers(links, i + 1, [], false);
          const existing = callerModifiersByMethodName.get(l.method) ?? {
            reqAuthGuards: [],
            allowAnon: false,
            unresolvedFilter: false,
          };
          callerModifiersByMethodName.set(l.method, {
            reqAuthGuards: [...existing.reqAuthGuards, ...mod.guards],
            allowAnon: existing.allowAnon || mod.allowAnon,
            unresolvedFilter: existing.unresolvedFilter || mod.hasEndpointFilter,
          });
        }
      }
    }

    const routesById = new Map<string, RouteEntryPoint>();

    for (const file of runtimeFiles) {
      const root = file.tree.rootNode;

      // 1. MVC Controllers
      for (const cls of root.descendantsOfType([
        "class_declaration",
        "record_declaration",
      ])) {
        if (!cls) continue;
        const clsName = cls.childForFieldName("name")?.text;
        const body = cls.childForFieldName("body");
        if (!clsName || !body) continue;

        const clsSymbolId = `${file.path}::${clsName}`;
        const attrs = getCSharpDirectAttrs(cls);
        const classRouteAttrs = attrs.filter((a) => getCSharpAttrName(a) === "Route");
        const classPrefixes =
          classRouteAttrs.length > 0
            ? classRouteAttrs.map((a) =>
                resolveControllerTokens(getCSharpAttrFirstStrArg(a) ?? "", clsName),
              )
            : [""];

        // Inherit `[Authorize]` / `[AllowAnonymous]` across controller hierarchy via WorkspaceSymbolIndex
        let inheritedGuards: string[] = [];
        let inheritedAllowAnon = false;
        let unresolvedAncestor = false;
        if (symbolIndex) {
          const chain = symbolIndex.resolveInheritanceChain(clsSymbolId);
          for (const anc of [...chain.ancestors].reverse()) {
            const ancInfo = classAuthInfoBySymId.get(anc.symbol_id);
            if (ancInfo) {
              if (ancInfo.allowAnonymous) {
                inheritedAllowAnon = true;
                inheritedGuards = [];
              } else {
                inheritedAllowAnon = false;
                inheritedGuards.push(...ancInfo.authorizeLabels);
              }
            }
          }
          if (chain.has_unresolved_ancestor) {
            const nonExt = chain.unresolved_refs.filter((r) => !isCSharpExternalRef(r));
            if (nonExt.length > 0) unresolvedAncestor = true;
          }
        }

        const ownClassInfo = classAuthInfoBySymId.get(clsSymbolId);
        let effClassGuards = ownClassInfo?.allowAnonymous
          ? []
          : [
              ...inheritedGuards,
              ...(ownClassInfo?.authorizeLabels ?? []),
            ];
        let effClassAllowAnon = ownClassInfo?.allowAnonymous ?? inheritedAllowAnon;
        if (!effClassAllowAnon && ownClassInfo && ownClassInfo.authorizeLabels.length > 0) {
          effClassAllowAnon = false;
        }

        for (const member of body.namedChildren) {
          if (!member || member.type !== "method_declaration") continue;
          const mName = member.childForFieldName("name")?.text;
          if (!mName) continue;
          const methodSymbolId = `${file.path}::${clsName}.${mName}`;
          const mAttrs = getCSharpDirectAttrs(member);

          const mAllowAnon = mAttrs.some((a) => getCSharpAttrName(a) === "AllowAnonymous");
          const mAuthLabels: string[] = [];
          for (const a of mAttrs) {
            if (getCSharpAttrName(a) === "Authorize") {
              const p = getCSharpAttrFirstStrArg(a);
              mAuthLabels.push("Authorize");
              if (p) mAuthLabels.push(`Authorize:${p}`);
            }
          }

          const httpRouteDefs: Array<{ method: string; template: string }> = [];
          let hasHttpAttr = false;
          for (const a of mAttrs) {
            const aName = getCSharpAttrName(a);
            const mappedMethod = ASPNET_HTTP_ATTRS[aName];
            if (mappedMethod) {
              hasHttpAttr = true;
              httpRouteDefs.push({
                method: mappedMethod,
                template: getCSharpAttrFirstStrArg(a) ?? "",
              });
            }
          }
          if (!hasHttpAttr) {
            for (const a of mAttrs) {
              if (getCSharpAttrName(a) === "Route") {
                httpRouteDefs.push({
                  method: "ANY",
                  template: getCSharpAttrFirstStrArg(a) ?? "",
                });
              }
            }
          }
          if (httpRouteDefs.length === 0) continue;

          const paramsText = member.childForFieldName("parameters")?.text ?? "";
          const isMultipart =
            paramsText.includes("IFormFile") || paramsText.includes("FromForm");
          const isJson = paramsText.includes("FromBody");
          const bodyMode: HttpBodyMode = isMultipart
            ? "multipart"
            : isJson
              ? "json"
              : "none";

          const allowAnonFinal = mAllowAnon || (effClassAllowAnon && mAuthLabels.length === 0);
          const finalGuards = allowAnonFinal
            ? []
            : sortUtf8([
                ...new Set([...effClassGuards, ...mAuthLabels, ...activeGlobalGuards]),
              ]);

          let guardStatus: RouteGuardStatus = "verified_none";
          let guardUnresolvedReason: UnresolvedGuardReason | undefined;
          if (finalGuards.length > 0) {
            guardStatus = "resolved";
          } else if (!allowAnonFinal && globalAuth.hasUnparsedAuthConfig) {
            guardStatus = "unresolved_dynamic";
            guardUnresolvedReason = "global_filter_unparsed";
          } else if (unresolvedAncestor) {
            guardStatus = "unresolved_dynamic";
            guardUnresolvedReason = "unresolved_superclass_or_concern";
          }

          for (const def of httpRouteDefs) {
            const resolvedTpl = resolveControllerTokens(def.template, clsName, mName);
            const targetPaths =
              resolvedTpl.startsWith("/") || resolvedTpl.startsWith("~/")
                ? [
                    normalizeNonJsRouteParams(
                      joinRoutePath(
                        "",
                        resolvedTpl.startsWith("~/") ? resolvedTpl.slice(1) : resolvedTpl,
                      ),
                    ),
                  ]
                : classPrefixes.map((cp) =>
                    normalizeNonJsRouteParams(joinRoutePath(cp, resolvedTpl)),
                  );

            for (const fullPath of targetPaths) {
              const routeId = `${def.method} ${fullPath}::${methodSymbolId}`;
              if (!routesById.has(routeId)) {
                routesById.set(routeId, {
                  route_id: routeId,
                  framework: "aspnet_core",
                  method: def.method,
                  path: fullPath,
                  file_path: file.path,
                  handler_symbol_id: methodSymbolId,
                  start_line: member.startPosition.row + 1,
                  middlewares: sortUtf8([...globalAuth.globalMiddlewareGuards]),
                  guards: finalGuards,
                  guard_status: guardStatus,
                  ...(guardUnresolvedReason
                    ? { guard_unresolved_reason: guardUnresolvedReason }
                    : {}),
                  validators: [],
                  body_mode: bodyMode,
                });
              }
            }
          }
        }
      }

      // 2. Minimal API route groups & endpoints (`MapGroup`, `MapGet`, extension helper methods `MapX`)
      interface MinimalGroupState {
        prefix: string;
        guards: string[];
        allowAnon: boolean;
        hasDynamicFilter: boolean;
      }

      const fileMinimalGroups = new Map<string, MinimalGroupState>([
        ["app", { prefix: "", guards: [], allowAnon: false, hasDynamicFilter: false }],
        ["endpoints", { prefix: "", guards: [], allowAnon: false, hasDynamicFilter: false }],
        ["routes", { prefix: "", guards: [], allowAnon: false, hasDynamicFilter: false }],
      ]);

      // Track variable chains `var admin = app.MapGroup("/admin").RequireAuthorization();`
      for (const vd of root.descendantsOfType("variable_declarator")) {
        if (!vd) continue;
        const varName = vd.childForFieldName("name")?.text;
        if (!varName) continue;
        const initInv = vd.namedChildren.find(
          (c) => c?.type === "invocation_expression",
        );
        if (!initInv) continue;

        const links = flattenCSharpFluentChain(initInv);
        if (links.some((l) => l.method === "NewVersionedApi") && !links.some((l) => l.method === "MapGroup")) {
          const baseIdx = links.findIndex((l) => l.method === "NewVersionedApi");
          const mod = applyChainAuthModifiers(links, baseIdx + 1, [], false);
          fileMinimalGroups.set(varName, {
            prefix: "",
            guards: mod.guards,
            allowAnon: mod.allowAnon,
            hasDynamicFilter: mod.hasEndpointFilter,
          });
          continue;
        }
        for (let i = 0; i < links.length; i++) {
          const l = links[i]!;
          if (l.method !== "MapGroup") continue;
          const prefixArg = l.argExprs[0];
          const prefix = prefixArg ? unquoteCSharpLiteral(prefixArg) : null;
          if (prefix === null) continue;
          const parentState = fileMinimalGroups.get(l.targetObjText) ?? {
            prefix: "",
            guards: [],
            allowAnon: false,
            hasDynamicFilter: false,
          };
          const mod = applyChainAuthModifiers(
            links,
            i + 1,
            parentState.guards,
            parentState.allowAnon,
          );
          fileMinimalGroups.set(varName, {
            prefix: joinRoutePath(parentState.prefix, prefix),
            guards: mod.guards,
            allowAnon: mod.allowAnon,
            hasDynamicFilter: parentState.hasDynamicFilter || mod.hasEndpointFilter,
          });
        }
      }

      // Map statements `api.MapGet("/items", GetAllItems).RequireAuthorization()`
      for (const st of root.descendantsOfType("expression_statement")) {
        if (!st) continue;
        const topInv = st.namedChildren.find((c) => c?.type === "invocation_expression");
        if (!topInv) continue;
        const links = flattenCSharpFluentChain(topInv);

        // Determine enclosing static MapX helper caller modifiers (e.g. `orders.MapOrdersApiV1().RequireAuthorization()` in Program.cs)
        let enclosingExtMod:
          | { reqAuthGuards: string[]; allowAnon: boolean; unresolvedFilter: boolean }
          | undefined;
        let enclosingClsName = "";
        let cur: Node | null = st.parent;
        while (cur) {
          if (cur.type === "method_declaration" && !enclosingExtMod) {
            const mn = cur.childForFieldName("name")?.text;
            if (mn && callerModifiersByMethodName.has(mn)) {
              enclosingExtMod = callerModifiersByMethodName.get(mn);
            }
          }
          if (
            (cur.type === "class_declaration" || cur.type === "record_declaration") &&
            !enclosingClsName
          ) {
            enclosingClsName = cur.childForFieldName("name")?.text ?? "";
          }
          cur = cur.parent;
        }

        // Handle inline chains like `app.MapGroup("/v1").MapGet("/pub", ...).AllowAnonymous();`
        let inlineGroupPrefix = "";
        let inlineGroupGuards: string[] = [];
        let inlineGroupAllowAnon = false;
        let inlineHasFilter = false;

        for (let i = 0; i < links.length; i++) {
          const l = links[i]!;
          if (l.method === "MapGroup") {
            const prefix = l.argExprs[0] ? unquoteCSharpLiteral(l.argExprs[0]) : null;
            if (prefix !== null) {
              const parentState = fileMinimalGroups.get(l.targetObjText);
              inlineGroupPrefix = joinRoutePath(parentState?.prefix ?? "", prefix);
              inlineGroupGuards = [...(parentState?.guards ?? [])];
              inlineGroupAllowAnon = parentState?.allowAnon ?? false;
              inlineHasFilter = parentState?.hasDynamicFilter ?? false;
            }
            continue;
          }

          if (l.method === "RequireAuthorization") {
            inlineGroupAllowAnon = false;
            inlineGroupGuards.push("RequireAuthorization");
            continue;
          }
          if (l.method === "AllowAnonymous") {
            inlineGroupAllowAnon = true;
            inlineGroupGuards = [];
            continue;
          }

          const httpMethod = MINIMAL_API_METHODS[l.method];
          if (!httpMethod || l.argExprs.length < 2) continue;

          const baseState = fileMinimalGroups.get(l.targetObjText) ?? {
            prefix: inlineGroupPrefix,
            guards: inlineGroupGuards,
            allowAnon: inlineGroupAllowAnon,
            hasDynamicFilter: inlineHasFilter,
          };
          const routeTpl = unquoteCSharpLiteral(l.argExprs[0]!);
          if (routeTpl === null) continue;

          const fullPath = normalizeNonJsRouteParams(
            joinRoutePath(baseState.prefix || inlineGroupPrefix, routeTpl),
          );

          const startGuards = [
            ...baseState.guards,
            ...(enclosingExtMod?.allowAnon ? [] : (enclosingExtMod?.reqAuthGuards ?? [])),
          ];
          const mod = applyChainAuthModifiers(
            links,
            i + 1,
            startGuards,
            baseState.allowAnon || (enclosingExtMod?.allowAnon ?? false),
          );

          const handlerNode = l.argExprs[1]!;
          let handlerId = `${file.path}::<anonymous>@L${handlerNode.startPosition.row + 1}`;
          if (handlerNode.type === "identifier" && enclosingClsName) {
            const resolvedSym = classMethodsByClassAndName
              .get(`${file.path}::${enclosingClsName}`)
              ?.get(handlerNode.text);
            handlerId =
              resolvedSym ?? `${file.path}::${enclosingClsName}.${handlerNode.text}`;
          } else if (
            handlerNode.type === "identifier" ||
            handlerNode.type === "member_access_expression"
          ) {
            handlerId = `${file.path}::${handlerNode.text}`;
          }

          const allowAnonFinal = mod.allowAnon;
          const finalGuards = allowAnonFinal
            ? []
            : sortUtf8([...new Set([...mod.guards, ...activeGlobalGuards])]);

          let guardStatus: RouteGuardStatus = "verified_none";
          let guardUnresolvedReason: UnresolvedGuardReason | undefined;
          if (finalGuards.length > 0) {
            guardStatus = "resolved";
          } else if (
            !allowAnonFinal &&
            (baseState.hasDynamicFilter ||
              mod.hasEndpointFilter ||
              enclosingExtMod?.unresolvedFilter ||
              globalAuth.hasUnparsedAuthConfig)
          ) {
            guardStatus = "unresolved_dynamic";
            guardUnresolvedReason = globalAuth.hasUnparsedAuthConfig
              ? "global_filter_unparsed"
              : "dynamic_wrapper_or_middleware";
          }

          const isMultipart = handlerNode.text.includes("IFormFile");
          const routeId = `${httpMethod} ${fullPath}::${handlerId}`;
          if (!routesById.has(routeId)) {
            routesById.set(routeId, {
              route_id: routeId,
              framework: "aspnet_core",
              method: httpMethod,
              path: fullPath,
              file_path: file.path,
              handler_symbol_id: handlerId,
              start_line: l.node.startPosition.row + 1,
              middlewares: sortUtf8([...globalAuth.globalMiddlewareGuards]),
              guards: finalGuards,
              guard_status: guardStatus,
              ...(guardUnresolvedReason
                ? { guard_unresolved_reason: guardUnresolvedReason }
                : {}),
              validators: [],
              body_mode: isMultipart ? "multipart" : "none",
            });
          }
          break;
        }
      }
    }

    return [...routesById.values()].sort((a, b) =>
      utf8Compare(a.route_id, b.route_id),
    );
  }

  public parseManifests(repoFiles: readonly RepoFileInput[]): AdapterManifestResult {
    const packagesByDir = new Map<string, PackageRecord>();
    const depMap = new Map<string, Engine2DependencyRecord>();
    const lockByDir = new Map<string, Engine2DependencyRecord[]>();
    const csprojDepsByDir = new Map<string, Engine2DependencyRecord[]>();

    for (const file of repoFiles) {
      const base = path.posix.basename(file.path);
      const dir = path.posix.dirname(file.path);
      const rootDir = dir === "." ? "." : dir;

      if (base === "packages.lock.json") {
        lockByDir.set(rootDir, parsePackagesLockJson(file.readContent()));
      } else if (base.toLowerCase().endsWith(".csproj")) {
        const parsed = parseCsproj(file.readContent());
        const prevPkg = packagesByDir.get(rootDir);
        const framework =
          parsed.isAspNet || prevPkg?.framework === "aspnet_core"
            ? "aspnet_core"
            : "unknown";
        const isTest = parsed.isTest || prevPkg?.is_test === true;
        packagesByDir.set(rootDir, {
          root_dir: rootDir,
          ecosystem: "nuget",
          framework,
          ...(isTest ? { is_test: true } : {}),
        });
        const existing = csprojDepsByDir.get(rootDir) ?? [];
        existing.push(...parsed.deps);
        csprojDepsByDir.set(rootDir, existing);
      }
    }

    for (const [rootDir, csprojDeps] of csprojDepsByDir.entries()) {
      const lockDeps = lockByDir.get(rootDir);
      if (lockDeps && lockDeps.length > 0) {
        const directSet = new Set(csprojDeps.map((d) => d.name.toLowerCase()));
        for (const ld of lockDeps) {
          const isDirect = ld.is_direct || directSet.has(ld.name.toLowerCase());
          const key = `nuget\0${ld.name}\0${ld.version}`;
          const existing = depMap.get(key);
          if (existing) {
            if (isDirect) existing.is_direct = true;
          } else {
            depMap.set(key, { ...ld, is_direct: isDirect });
          }
        }
      } else {
        for (const d of csprojDeps) {
          const key = `nuget\0${d.name}\0${d.version}`;
          if (!depMap.has(key)) depMap.set(key, d);
        }
      }
    }

    for (const [rootDir, lockDeps] of lockByDir.entries()) {
      if (csprojDepsByDir.has(rootDir)) continue;
      for (const ld of lockDeps) {
        const key = `nuget\0${ld.name}\0${ld.version}`;
        if (!depMap.has(key)) depMap.set(key, ld);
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

export const csharpAdapter = new CSharpLanguageAdapter();
