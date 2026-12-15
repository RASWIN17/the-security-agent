import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type { SqlColumn, SqlTable } from "../extractors/data.js";
import type { HttpBodyMode, RouteEntryPoint } from "../extractors/routes.js";
import {
  buildAstSkeleton,
  type ExtractedDecorator,
  type ExtractedSymbol,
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
  type Engine2DependencyRecord,
  type LanguageAdapter,
  type PackageRecord,
  type RepoFileInput,
} from "./adapter.js";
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

function unquoteCSharpString(node: Node): string | null {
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

function toSnakeCase(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

function getDirectAttributes(declNode: Node): Node[] {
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

function getAttrShortName(attr: Node): string {
  const raw = attr.childForFieldName("name")?.text ?? "";
  const leaf = raw.split(".").pop() ?? raw;
  return leaf.endsWith("Attribute") ? leaf.slice(0, -"Attribute".length) : leaf;
}

function getAttrFirstStringArg(attr: Node): string | null {
  const argList = attr.namedChildren.find(
    (c) => c?.type === "attribute_argument_list",
  );
  if (!argList) return null;
  for (const arg of argList.namedChildren) {
    if (!arg || arg.type !== "attribute_argument") continue;
    for (const sub of arg.namedChildren) {
      if (!sub) continue;
      const str = unquoteCSharpString(sub);
      if (str !== null) return str;
    }
  }
  return null;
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

function parseCsproj(content: string): {
  isAspNet: boolean;
  deps: Engine2DependencyRecord[];
} {
  const stripped = normalizeLF(content).replace(/<!--[\s\S]*?-->/g, "");
  let isAspNet = /Sdk\s*=\s*["']Microsoft\.NET\.Sdk\.Web["']/i.test(stripped);

  const deps: Engine2DependencyRecord[] = [];
  const seen = new Set<string>();

  // Self-closing: <PackageReference Include="Dapper" Version="2.1.35" />
  const selfClosingRe = /<PackageReference\b([^>]*?)\/>/gi;
  for (const m of stripped.matchAll(selfClosingRe)) {
    const attrs = m[1] ?? "";
    const inc = /\bInclude\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1];
    const ver = /\bVersion\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1] ?? "managed";
    if (!inc) continue;
    if (inc.startsWith("Microsoft.AspNetCore")) isAspNet = true;
    const key = `${inc}\0${ver}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push({ name: inc, version: ver, ecosystem: "nuget", is_direct: true });
    }
  }

  // Element body: <PackageReference Include="..."><Version>...</Version></PackageReference>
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
    const key = `${inc}\0${ver}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push({ name: inc, version: ver, ecosystem: "nuget", is_direct: true });
    }
  }

  return { isAspNet, deps };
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

/**
 * C# (`ASP.NET Core`) LanguageAdapter:
 * - Manifests: `*.csproj` (`PackageReference`, emitted `is_direct: true` when no lockfile), `packages.lock.json`
 * - Routes: `[Route]` + `[controller]` resolution + `[HttpGet/Post/Put/Delete/Patch]`, Minimal API `MapGroup(...)` + `MapGet/Post/Put/Delete/Patch`
 * - SQL/ORM: EF Core `DbSet<T>`, `[Table("...")]`, Dapper SQL
 * - Env vars: `Environment.GetEnvironmentVariable(...)`, `IConfiguration[...]`
 * - Outbound HTTP (`HttpClient`, `IHttpClientFactory`, `RestSharp`), `IFormFile`, `text/event-stream` / WebSockets
 */
export class CSharpLanguageAdapter implements LanguageAdapter {
  public readonly id = "csharp";
  public readonly languages = ["c_sharp"] as const;
  public readonly extensions = [".cs"] as const;
  public readonly authoritativeExtractor = true;

  public parseFile(
    ast: Tree | null,
    source: string,
    filePath: string,
  ): AdapterFileResult {
    const res = emptyAdapterFileResult();
    if (!ast) return res;

    const root = ast.rootNode;

    // Track variables typed as IConfiguration, HttpClient, IHttpClientFactory, RestClient
    const configVars = new Set<string>([
      "config",
      "_config",
      "configuration",
      "_configuration",
      "Configuration",
    ]);
    const httpVars = new Map<string, string>(); // varName -> sdk_package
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

    // Scan fields, parameters, and local variable declarations for types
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

      // Check `var client = new HttpClient()` / `new RestClient(...)` / `factory.CreateClient(...)`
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

    // 1. Classes: symbols, [Table], EF Core DbSet<T>, ASP.NET Core Controller routes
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

      const attrs = getDirectAttributes(cls);
      const decorators: ExtractedDecorator[] = attrs.map((a) => ({
        name: getAttrShortName(a),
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

      // `[Table("...")]` attribute -> SqlTable
      const tableAttr = attrs.find((a) => getAttrShortName(a) === "Table");
      if (tableAttr) {
        const tblName = getAttrFirstStringArg(tableAttr) ?? toSnakeCase(clsName);
        entityTableByClass.set(clsName, tblName);
        const columns: SqlColumn[] = [];
        if (body) {
          for (const prop of body.namedChildren) {
            if (!prop || prop.type !== "property_declaration") continue;
            const pName = prop.childForFieldName("name")?.text;
            const pType = prop.childForFieldName("type")?.text ?? "unknown";
            if (!pName) continue;
            const pAttrs = getDirectAttributes(prop);
            const pk =
              pAttrs.some((a) => getAttrShortName(a) === "Key") ||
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

      // EF Core `DbSet<Entity>` properties inside DbContext classes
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

      // SignalR Hub realtime signal
      const baseListText = cls.namedChildren.find((c) => c?.type === "base_list")?.text ?? "";
      if (/\bHub\b/.test(baseListText)) {
        res.hasRealtime = true;
      }

      // Controller route prefix (`[Route("api/[controller]")]`) + class `[Authorize]`
      const classRouteAttrs = attrs.filter((a) => getAttrShortName(a) === "Route");
      const classPrefixes =
        classRouteAttrs.length > 0
          ? classRouteAttrs.map((a) =>
              resolveControllerTokens(getAttrFirstStringArg(a) ?? "", clsName),
            )
          : [""];
      const classGuards = attrs
        .filter((a) => getAttrShortName(a) === "Authorize")
        .map(() => "Authorize");

      if (!body) continue;

      for (const member of body.namedChildren) {
        if (!member || member.type !== "method_declaration") continue;
        const mName = member.childForFieldName("name")?.text;
        if (!mName) continue;

        const mAttrs = getDirectAttributes(member);
        const mDecorators: ExtractedDecorator[] = mAttrs.map((a) => ({
          name: getAttrShortName(a),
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

        const methodGuards = [
          ...classGuards,
          ...mAttrs
            .filter((a) => getAttrShortName(a) === "Authorize")
            .map(() => "Authorize"),
        ];

        const paramsNode = member.childForFieldName("parameters");
        const isMultipartHandler =
          (paramsNode?.text.includes("IFormFile") ?? false) ||
          (paramsNode?.text.includes("FromForm") ?? false);
        if (isMultipartHandler) res.hasMultipart = true;

        const httpRouteDefs: Array<{ method: string; template: string }> = [];
        let hasHttpAttr = false;
        for (const a of mAttrs) {
          const aName = getAttrShortName(a);
          const mappedMethod = ASPNET_HTTP_ATTRS[aName];
          if (mappedMethod) {
            hasHttpAttr = true;
            const tpl = getAttrFirstStringArg(a) ?? "";
            httpRouteDefs.push({ method: mappedMethod, template: tpl });
          }
        }
        if (!hasHttpAttr) {
          for (const a of mAttrs) {
            if (getAttrShortName(a) === "Route") {
              httpRouteDefs.push({
                method: "ANY",
                template: getAttrFirstStringArg(a) ?? "",
              });
            }
          }
        }

        const bodyMode: HttpBodyMode = isMultipartHandler ? "multipart" : "none";
        for (const def of httpRouteDefs) {
          const resolvedTpl = resolveControllerTokens(def.template, clsName, mName);
          if (resolvedTpl.startsWith("/") || resolvedTpl.startsWith("~/")) {
            const cleaned = resolvedTpl.startsWith("~/")
              ? resolvedTpl.slice(1)
              : resolvedTpl;
            const fullPath = normalizeNonJsRouteParams(joinRoutePath("", cleaned));
            res.entryPoints.push({
              route_id: `${def.method} ${fullPath}::${methodSymbolId}`,
              framework: "aspnet_core",
              method: def.method,
              path: fullPath,
              file_path: filePath,
              handler_symbol_id: methodSymbolId,
              start_line: member.startPosition.row + 1,
              middlewares: [],
              guards: sortUtf8([...new Set(methodGuards)]),
              validators: [],
              body_mode: bodyMode,
            });
          } else {
            for (const cp of classPrefixes) {
              const fullPath = normalizeNonJsRouteParams(
                joinRoutePath(cp, resolvedTpl),
              );
              res.entryPoints.push({
                route_id: `${def.method} ${fullPath}::${methodSymbolId}`,
                framework: "aspnet_core",
                method: def.method,
                path: fullPath,
                file_path: filePath,
                handler_symbol_id: methodSymbolId,
                start_line: member.startPosition.row + 1,
                middlewares: [],
                guards: sortUtf8([...new Set(methodGuards)]),
                validators: [],
                body_mode: bodyMode,
              });
            }
          }
        }
      }
    }

    // 2. Minimal API route groups (`var admin = app.MapGroup("/admin")`) & endpoints (`admin.MapPost(...)`)
    const minimalGroups = new Map<string, { prefix: string; guards: string[] }>([
      ["app", { prefix: "", guards: [] }],
      ["endpoints", { prefix: "", guards: [] }],
      ["routes", { prefix: "", guards: [] }],
    ]);

    for (const vd of root.descendantsOfType("variable_declarator")) {
      if (!vd) continue;
      const varName = vd.childForFieldName("name")?.text;
      if (!varName) continue;
      const invs = vd.descendantsOfType("invocation_expression");
      for (const inv of invs) {
        if (!inv) continue;
        const fn = inv.childForFieldName("function");
        const args = inv.childForFieldName("arguments");
        if (!fn || fn.type !== "member_access_expression" || !args) continue;
        const mName = fn.childForFieldName("name")?.text;
        if (mName !== "MapGroup") continue;
        const parentObj = fn.childForFieldName("expression")?.text ?? "";
        const firstArgNode = args.namedChildren[0]?.namedChildren[0];
        const prefix = firstArgNode ? unquoteCSharpString(firstArgNode) : null;
        if (prefix === null) continue;
        const parentGroup = minimalGroups.get(parentObj) ?? {
          prefix: "",
          guards: [],
        };
        const guards = [...parentGroup.guards];
        if (vd.text.includes("RequireAuthorization")) {
          guards.push("RequireAuthorization");
        }
        minimalGroups.set(varName, {
          prefix: joinRoutePath(parentGroup.prefix, prefix),
          guards: sortUtf8([...new Set(guards)]),
        });
      }
    }

    // 3. Invocations: Minimal APIs, Environment.GetEnvironmentVariable, IConfiguration, Dapper SQL, HttpClient/RestSharp, WebSockets
    for (const inv of root.descendantsOfType("invocation_expression")) {
      if (!inv) continue;
      const fn = inv.childForFieldName("function");
      const args = inv.childForFieldName("arguments");
      if (!fn || !args) continue;

      const startLine = inv.startPosition.row + 1;
      const enclosing = findEnclosingCSharpSymbolId(inv, filePath);
      const argExprs: Node[] = [];
      for (const arg of args.namedChildren) {
        if (!arg) continue;
        const inner =
          arg.type === "argument"
            ? arg.namedChildren.find((c): c is Node => c !== null)
            : arg;
        if (inner) argExprs.push(inner);
      }

      if (fn.type !== "member_access_expression") continue;
      const obj = fn.childForFieldName("expression");
      const nameNode = fn.childForFieldName("name");
      if (!obj || !nameNode) continue;

      const objText = obj.text;
      // Strip generic type arguments from method name (e.g. `QueryAsync<User>` -> `QueryAsync`)
      const methodName = nameNode.text.split("<")[0] ?? nameNode.text;

      // Minimal API `MapGet` / `MapPost` / `MapPut` / `MapDelete` / `MapPatch` / `Map`
      const minimalMethod = MINIMAL_API_METHODS[methodName];
      if (minimalMethod && argExprs.length >= 2) {
        const groupInfo = minimalGroups.get(objText);
        const routeTpl = unquoteCSharpString(argExprs[0]!);
        if (groupInfo && routeTpl !== null) {
          const fullPath = normalizeNonJsRouteParams(
            joinRoutePath(groupInfo.prefix, routeTpl),
          );
          const handlerNode = argExprs[1]!;
          const handlerId =
            handlerNode.type === "identifier" ||
            handlerNode.type === "member_access_expression"
              ? `${filePath}::${handlerNode.text}`
              : `${filePath}::<anonymous>@L${handlerNode.startPosition.row + 1}`;

          const guards = [...groupInfo.guards];
          if (inv.parent?.parent?.text.includes("RequireAuthorization")) {
            guards.push("RequireAuthorization");
          }
          const isMultipart = handlerNode.text.includes("IFormFile");
          if (isMultipart) res.hasMultipart = true;

          res.entryPoints.push({
            route_id: `${minimalMethod} ${fullPath}::${handlerId}`,
            framework: "aspnet_core",
            method: minimalMethod,
            path: fullPath,
            file_path: filePath,
            handler_symbol_id: handlerId,
            start_line: startLine,
            middlewares: [],
            guards: sortUtf8([...new Set(guards)]),
            validators: [],
            body_mode: isMultipart ? "multipart" : "none",
          });
          continue;
        }
      }

      // `Environment.GetEnvironmentVariable(...)`
      if (
        (objText === "Environment" || objText === "System.Environment") &&
        methodName === "GetEnvironmentVariable"
      ) {
        const first = argExprs[0];
        if (first) {
          const key = unquoteCSharpString(first);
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

      // `IConfiguration.GetValue<T>("KEY")` / `GetConnectionString("Default")` / `GetSection("KEY")`
      const objLeaf = objText.split(".").pop() ?? objText;
      if (
        (configVars.has(objLeaf) || objText.endsWith(".Configuration")) &&
        (methodName === "GetValue" ||
          methodName === "GetConnectionString" ||
          methodName === "GetSection")
      ) {
        const first = argExprs[0];
        if (first) {
          const key = unquoteCSharpString(first);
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

      // WebSockets & Multipart methods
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

      // Outbound HTTP (`HttpClient`, `IHttpClientFactory`, `RestSharp`)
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

      // Dapper / EF Core Raw SQL
      if (CSHARP_SQL_METHODS.has(methodName)) {
        const sqlNode = argExprs.find(
          (a) =>
            a.type === "string_literal" ||
            a.type === "verbatim_string_literal" ||
            a.type === "raw_string_literal",
        );
        const rawSql = sqlNode ? unquoteCSharpString(sqlNode) : null;
        if (rawSql) {
          const targets = extractRawSqlTargets(rawSql);
          const orm =
            methodName.includes("SqlRaw") ? "ef_core" : "dapper";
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

    // 4. `IConfiguration["KEY"]` element access (static & dynamic)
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
      const key = unquoteCSharpString(inner);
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

    // 5. String literals & object creations (`new HttpClient()`, `new RestClient()`, `text/event-stream`, `multipart/form-data`)
    for (const s of root.descendantsOfType([
      "string_literal",
      "verbatim_string_literal",
      "raw_string_literal",
    ])) {
      if (!s) continue;
      const val = unquoteCSharpString(s);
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
        packagesByDir.set(rootDir, {
          root_dir: rootDir,
          ecosystem: "nuget",
          framework: parsed.isAspNet ? "aspnet_core" : "unknown",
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
        // No NuGet lockfile: emit manifest PackageReference deps directly with `is_direct: true`
        for (const d of csprojDeps) {
          const key = `nuget\0${d.name}\0${d.version}`;
          if (!depMap.has(key)) depMap.set(key, d);
        }
      }
    }

    // Include any standalone packages.lock.json without adjacent .csproj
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
