import path from "node:path";
import YAML from "yaml";
import type { Node, Tree } from "web-tree-sitter";
import type { SqlColumn } from "../extractors/data.js";
import type { HttpBodyMode, RouteEntryPoint, RouteGuardStatus, UnresolvedGuardReason } from "../extractors/routes.js";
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
  type PackageFramework,
  type PackageRecord,
  type RepoFileInput,
  type SymbolAuthFact,
} from "./adapter.js";
import {
  extractJavaPackageImportsRelationsAndFacts,
  extractSpringSecurityModel,
  evaluateSpringEndpointSecurity,
  isJavaExternalRef,
  loadDefaultSpringProperties,
} from "./java-helpers.js";
import { extractRawSqlTargets } from "./sql-helpers.js";

const SPRING_METHOD_MAPPINGS: Record<string, string> = {
  GetMapping: "GET",
  PostMapping: "POST",
  PutMapping: "PUT",
  DeleteMapping: "DELETE",
  PatchMapping: "PATCH",
};

const SPRING_GUARD_ANNOTATIONS = new Set([
  "PreAuthorize",
  "PostAuthorize",
  "Secured",
  "RolesAllowed",
]);

const JAVA_HTTP_CLIENT_TYPES = new Set([
  "RestTemplate",
  "WebClient",
  "HttpClient",
  "OkHttpClient",
  "RestClient",
]);

const JAVA_HTTP_METHODS = new Set([
  "getForObject",
  "getForEntity",
  "postForObject",
  "postForEntity",
  "put",
  "delete",
  "patchForObject",
  "exchange",
  "execute",
  "send",
  "sendAsync",
  "newCall",
  "get",
  "post",
  "patch",
  "retrieve",
]);

const JAVA_SQL_METHODS = new Set([
  "query",
  "queryForObject",
  "queryForList",
  "queryForMap",
  "update",
  "execute",
  "prepareStatement",
  "createNativeQuery",
  "executeQuery",
  "executeUpdate",
]);

function unquoteJavaString(node: Node): string | null {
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

function toSnakeCase(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

function getAnnotationsFromModifiers(node: Node): Node[] {
  const mods = node.namedChildren.find((c) => c?.type === "modifiers");
  if (!mods) return [];
  return mods.namedChildren.filter(
    (c): c is Node =>
      c !== null && (c.type === "annotation" || c.type === "marker_annotation"),
  );
}

function getAnnotationName(ann: Node): string {
  const nameNode = ann.childForFieldName("name");
  const text = nameNode ? nameNode.text : "";
  return text.split(".").pop() ?? text;
}

function extractAnnotationPaths(ann: Node): string[] {
  const args = ann.childForFieldName("arguments");
  if (!args) return [""];

  const paths: string[] = [];
  let hasNamedPairs = false;
  for (const child of args.namedChildren) {
    if (!child) continue;
    if (child.type === "element_value_pair") {
      hasNamedPairs = true;
      const key = child.childForFieldName("key")?.text;
      const val = child.childForFieldName("value");
      if ((key === "value" || key === "path") && val) {
        if (val.type === "string_literal") {
          const s = unquoteJavaString(val);
          if (s !== null) paths.push(s);
        } else if (val.type === "element_value_array_initializer") {
          for (const elem of val.namedChildren) {
            const s = elem ? unquoteJavaString(elem) : null;
            if (s !== null) paths.push(s);
          }
        }
      }
    }
  }

  if (!hasNamedPairs) {
    for (const child of args.namedChildren) {
      if (!child) continue;
      if (child.type === "string_literal") {
        const s = unquoteJavaString(child);
        if (s !== null) paths.push(s);
      } else if (child.type === "element_value_array_initializer") {
        for (const elem of child.namedChildren) {
          const s = elem ? unquoteJavaString(elem) : null;
          if (s !== null) paths.push(s);
        }
      }
    }
  }

  return paths.length > 0 ? paths : [""];
}

function extractRequestMappingMethods(ann: Node): string[] {
  const args = ann.childForFieldName("arguments");
  if (!args) return ["ANY"];
  const methods: string[] = [];
  for (const child of args.namedChildren) {
    if (!child || child.type !== "element_value_pair") continue;
    if (child.childForFieldName("key")?.text !== "method") continue;
    const val = child.childForFieldName("value");
    if (!val) continue;
    for (const m of val.text.matchAll(/\b(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b/g)) {
      if (m[1]) methods.push(m[1]);
    }
  }
  return methods.length > 0 ? sortUtf8([...new Set(methods)]) : ["ANY"];
}

function extractAnnotationNamedString(ann: Node, attrName: string): string | null {
  const args = ann.childForFieldName("arguments");
  if (!args) return null;
  for (const child of args.namedChildren) {
    if (!child) continue;
    if (child.type === "element_value_pair") {
      if (child.childForFieldName("key")?.text === attrName) {
        const val = child.childForFieldName("value");
        return val ? unquoteJavaString(val) : null;
      }
    } else if (attrName === "value" && child.type === "string_literal") {
      return unquoteJavaString(child);
    }
  }
  return null;
}

function extractValueEnvKeys(rawVal: string): string[] {
  const keys: string[] = [];
  let idx = 0;
  while (idx < rawVal.length) {
    const start = rawVal.indexOf("${", idx);
    if (start < 0) break;
    const end = rawVal.indexOf("}", start + 2);
    if (end < 0) break;
    const inner = rawVal.slice(start + 2, end);
    const colonIdx = inner.indexOf(":");
    const key = (colonIdx >= 0 ? inner.slice(0, colonIdx) : inner).trim();
    if (key.length > 0) keys.push(key);
    idx = end + 1;
  }
  return keys;
}

function findEnclosingJavaSymbolId(node: Node, filePath: string): string {
  const parts: string[] = [];
  let cur: Node | null = node.parent;
  while (cur) {
    if (
      cur.type === "method_declaration" ||
      cur.type === "constructor_declaration" ||
      cur.type === "class_declaration" ||
      cur.type === "interface_declaration" ||
      cur.type === "record_declaration"
    ) {
      const n = cur.childForFieldName("name")?.text;
      if (n) parts.unshift(n);
    }
    cur = cur.parent;
  }
  return parts.length > 0 ? `${filePath}::${parts.join(".")}` : `${filePath}::<module>`;
}

function extractXmlTag(block: string, tag: string): string | null {
  const re = new RegExp(`<${tag}>([^<]*)</${tag}>`, "i");
  const m = re.exec(block);
  return m && m[1] ? m[1].trim() : null;
}

function parsePomXml(content: string): {
  framework: PackageFramework;
  deps: Engine2DependencyRecord[];
} {
  const stripped = normalizeLF(content).replace(/<!--[\s\S]*?-->/g, "");

  const props = new Map<string, string>();
  const propsMatch = /<properties>([\s\S]*?)<\/properties>/i.exec(stripped);
  if (propsMatch && propsMatch[1]) {
    for (const m of propsMatch[1].matchAll(/<([A-Za-z0-9._-]+)>([^<]*)<\/\1>/g)) {
      if (m[1] && m[2]) props.set(m[1].trim(), m[2].trim());
    }
  }

  let parentVersion = "";
  let isSpringBoot = false;
  const parentMatch = /<parent>([\s\S]*?)<\/parent>/i.exec(stripped);
  if (parentMatch && parentMatch[1]) {
    const pGroup = extractXmlTag(parentMatch[1], "groupId") ?? "";
    const pArtifact = extractXmlTag(parentMatch[1], "artifactId") ?? "";
    parentVersion = extractXmlTag(parentMatch[1], "version") ?? "";
    if (pGroup.includes("org.springframework.boot") || pArtifact.includes("spring-boot")) {
      isSpringBoot = true;
    }
  }

  const withoutMgmt = stripped
    .replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/gi, "")
    .replace(/<parent>[\s\S]*?<\/parent>/gi, "");

  const deps: Engine2DependencyRecord[] = [];
  for (const m of withoutMgmt.matchAll(/<dependency>([\s\S]*?)<\/dependency>/gi)) {
    const block = m[1] ?? "";
    const groupId = extractXmlTag(block, "groupId");
    const artifactId = extractXmlTag(block, "artifactId");
    if (!groupId || !artifactId) continue;

    let version = extractXmlTag(block, "version") ?? "";
    const propRef = /^\$\{([^}]+)\}$/.exec(version);
    if (propRef && propRef[1]) {
      version = props.get(propRef[1]) ?? version;
    }
    if (!version) {
      version = parentVersion || "managed";
    }

    if (
      groupId.includes("org.springframework.boot") ||
      artifactId.includes("spring-boot")
    ) {
      isSpringBoot = true;
    }

    deps.push({
      name: `${groupId}:${artifactId}`,
      version,
      ecosystem: "maven",
      is_direct: true,
    });
  }

  return {
    framework: isSpringBoot ? "spring_boot" : "unknown",
    deps,
  };
}

function parseGradleBuild(content: string): {
  framework: PackageFramework;
  deps: Engine2DependencyRecord[];
} {
  const normalized = normalizeLF(content);
  const isSpringBoot =
    normalized.includes("org.springframework.boot") ||
    normalized.includes("spring-boot");

  const deps: Engine2DependencyRecord[] = [];
  const seen = new Set<string>();

  const strCoordRe =
    /\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation|annotationProcessor|kapt)\s*\(?\s*["']([^"'\s:]+):([^"'\s:]+)(?::([^"'\s:]+))?["']\s*\)?/g;
  for (const m of normalized.matchAll(strCoordRe)) {
    const group = m[1];
    const artifact = m[2];
    const version = m[3] ?? "managed";
    if (!group || !artifact) continue;
    const name = `${group}:${artifact}`;
    const key = `${name}\0${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push({ name, version, ecosystem: "gradle", is_direct: true });
    }
  }

  const mapCoordRe =
    /\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s+group\s*:\s*["']([^"']+)["']\s*,\s*name\s*:\s*["']([^"']+)["'](?:\s*,\s*version\s*:\s*["']([^"']+)["'])?/g;
  for (const m of normalized.matchAll(mapCoordRe)) {
    const group = m[1];
    const artifact = m[2];
    const version = m[3] ?? "managed";
    if (!group || !artifact) continue;
    const name = `${group}:${artifact}`;
    const key = `${name}\0${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push({ name, version, ecosystem: "gradle", is_direct: true });
    }
  }

  return {
    framework: isSpringBoot ? "spring_boot" : "unknown",
    deps,
  };
}

function parseGradleLockfile(
  content: string,
): Array<{ name: string; version: string }> {
  const out: Array<{ name: string; version: string }> = [];
  for (const rawLine of normalizeLF(content).split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith("empty=")) continue;
    const eqIdx = line.indexOf("=");
    const coord = eqIdx > 0 ? line.slice(0, eqIdx) : line;
    const parts = coord.split(":");
    if (parts.length >= 3) {
      out.push({ name: `${parts[0]}:${parts[1]}`, version: parts[2]! });
    }
  }
  return out;
}

function isJavaTestPath(filePath: string): boolean {
  return /(?:^|\/)src\/test\/|(?:Test|Tests|IT)\.java$/i.test(filePath);
}

/**
 * Java (`Spring Boot`) LanguageAdapter:
 * - Manifests: `pom.xml` (`group:artifact`), `build.gradle(.kts)`, `gradle.lockfile`
 * - Cross-file symbols & security: package `namespace_decl`, `imports`, `type_relations` (class/OpenAPI interface inheritance),
 *   ordered Boot 2 (`WebSecurityConfigurerAdapter`) & Boot 3 (`SecurityFilterChain` + `@Order` + `securityMatcher` + `authorizeHttpRequests`)
 *   first-match rule evaluation, `@ConditionalOnProperty` vs `application.properties`/`application.yml`,
 *   `@PreAuthorize`/`@PostAuthorize`/`@Secured`/`@RolesAllowed`, `OncePerRequestFilter`/`HandlerInterceptor` auth facts, and tri-state `guard_status`
 * - Routes: class/interface `@RequestMapping` + `@GetMapping`/`@PostMapping`/`@PutMapping`/`@DeleteMapping`/`@PatchMapping` + OpenAPI interfaces
 * - SQL/ORM: `@Entity`/`@Table(name=...)`, JPA repositories, `@Query`, raw SQL (`JdbcTemplate`/`PreparedStatement`)
 * - Env vars: `System.getenv(...)`, `@Value("${...}")`
 * - Outbound HTTP (`RestTemplate`, `WebClient`, `HttpClient`, `OkHttpClient`), `MultipartFile`, `SseEmitter`/`@ServerEndpoint`
 */
export class JavaLanguageAdapter implements LanguageAdapter {
  public readonly id = "java";
  public readonly languages = ["java"] as const;
  public readonly extensions = [".java"] as const;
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
    const httpClientVars = new Map<string, string>();

    const relData = extractJavaPackageImportsRelationsAndFacts(
      root,
      filePath,
      findEnclosingJavaSymbolId,
    );
    if (relData.packageName) {
      res.namespace_decl = {
        package_or_namespace: relData.packageName,
        autoload_convention: "jvm",
      };
    }
    res.imports = relData.imports;
    if (relData.typeRelations.length > 0) res.type_relations = relData.typeRelations;
    res.call_sites = relData.callSites;
    if (relData.authFacts.length > 0) res.symbol_auth_facts = relData.authFacts;

    // Check imports for realtime & multipart signals
    for (const imp of root.descendantsOfType("import_declaration")) {
      if (!imp) continue;
      const text = imp.text;
      if (text.includes("MultipartFile") || text.includes("multipart")) {
        res.hasMultipart = true;
      }
      if (
        text.includes("SseEmitter") ||
        text.includes("ServerEndpoint") ||
        text.includes("websocket") ||
        text.includes("WebSocket")
      ) {
        res.hasRealtime = true;
      }
    }

    // Extract field & local variable types for HTTP clients & repositories
    const repoVars = new Map<string, string>();
    for (const field of root.descendantsOfType([
      "field_declaration",
      "local_variable_declaration",
      "formal_parameter",
    ])) {
      if (!field) continue;
      const typeNode = field.childForFieldName("type");
      const typeText = typeNode?.text ?? "";
      const baseType = typeText.split("<")[0]?.split(".").pop() ?? "";

      if (baseType === "MultipartFile") res.hasMultipart = true;
      if (baseType === "SseEmitter" || baseType.includes("WebSocket")) {
        res.hasRealtime = true;
      }

      const declNames: string[] = [];
      if (field.type === "formal_parameter") {
        const n = field.childForFieldName("name")?.text;
        if (n) declNames.push(n);
      } else {
        for (const vd of field.descendantsOfType("variable_declarator")) {
          const n = vd?.childForFieldName("name")?.text;
          if (n) declNames.push(n);
        }
      }

      if (JAVA_HTTP_CLIENT_TYPES.has(baseType)) {
        for (const n of declNames) httpClientVars.set(n, baseType);
      }
      if (baseType.endsWith("Repository")) {
        const entityName = baseType.slice(0, -"Repository".length);
        for (const n of declNames) {
          repoVars.set(n, toSnakeCase(entityName || baseType));
        }
      }

      for (const ann of getAnnotationsFromModifiers(field)) {
        if (getAnnotationName(ann) === "Value") {
          const rawVal = extractAnnotationNamedString(ann, "value");
          if (rawVal) {
            for (const key of extractValueEnvKeys(rawVal)) {
              res.envVars.push({
                name: key,
                start_line: ann.startPosition.row + 1,
              });
            }
          }
        }
      }
    }

    // 1. Inspect classes & interfaces: symbols, @Entity/@Table, JPA repositories, @ServerEndpoint
    const classesAndIfaces = root.descendantsOfType([
      "class_declaration",
      "interface_declaration",
      "record_declaration",
    ]);

    for (const cls of classesAndIfaces) {
      if (!cls) continue;
      const clsName = cls.childForFieldName("name")?.text;
      if (!clsName) continue;

      const anns = getAnnotationsFromModifiers(cls);
      const decorators: ExtractedDecorator[] = anns.map((a) => ({
        name: getAnnotationName(a),
        raw_text: a.text,
        start_line: a.startPosition.row + 1,
        end_line: a.endPosition.row + 1,
      }));
      const modsText = cls.namedChildren.find((c) => c?.type === "modifiers")?.text ?? "";
      const isPublic = modsText.includes("public");
      const symSkeleton = buildAstSkeleton(cls, source);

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
        skeleton: symSkeleton,
        skeleton_hash: hashContent(symSkeleton),
      });

      if (anns.some((a) => getAnnotationName(a) === "ServerEndpoint")) {
        res.hasRealtime = true;
      }

      const hasEntity = anns.some((a) => getAnnotationName(a) === "Entity");
      const tableAnn = anns.find((a) => getAnnotationName(a) === "Table");
      if (hasEntity || tableAnn) {
        const explicitName = tableAnn
          ? extractAnnotationNamedString(tableAnn, "name")
          : null;
        const tableName = explicitName ?? toSnakeCase(clsName);
        const columns: SqlColumn[] = [];
        const body = cls.childForFieldName("body");
        if (body) {
          for (const f of body.namedChildren) {
            if (!f || f.type !== "field_declaration") continue;
            const fAnns = getAnnotationsFromModifiers(f);
            const fType = f.childForFieldName("type")?.text ?? "unknown";
            const vd = f.descendantsOfType("variable_declarator")[0];
            const fName = vd?.childForFieldName("name")?.text;
            if (!fName) continue;
            const colAnn = fAnns.find((a) => getAnnotationName(a) === "Column");
            const colName =
              (colAnn ? extractAnnotationNamedString(colAnn, "name") : null) ??
              toSnakeCase(fName);
            const pk = fAnns.some((a) => getAnnotationName(a) === "Id");
            const nullable = !(colAnn?.text.includes("nullable = false") ?? false) && !pk;
            columns.push({
              name: colName,
              type: fType,
              nullable,
              primary_key: pk,
            });
          }
        }
        res.sqlTables.push({
          name: tableName,
          schema: null,
          columns,
          rls_enabled: false,
          rls_forced: false,
          file_path: filePath,
        });
      }

      if (cls.type === "interface_declaration") {
        const headerText = cls.text.split("{")[0] ?? "";
        const jpaMatch =
          /(?:JpaRepository|CrudRepository|PagingAndSortingRepository|ReactiveCrudRepository)<\s*([A-Za-z_][A-Za-z0-9_]*)\s*,/.exec(
            headerText,
          );
        if (jpaMatch && jpaMatch[1]) {
          const entityTable = toSnakeCase(jpaMatch[1]);
          if (!res.sqlTables.some((t) => t.name === entityTable)) {
            res.sqlTables.push({
              name: entityTable,
              schema: null,
              columns: [],
              rls_enabled: false,
              rls_forced: false,
              file_path: filePath,
            });
          }
        }
      }

      const body = cls.childForFieldName("body");
      if (!body) continue;

      for (const member of body.namedChildren) {
        if (!member || member.type !== "method_declaration") continue;
        const mName = member.childForFieldName("name")?.text;
        if (!mName) continue;

        const mAnns = getAnnotationsFromModifiers(member);
        const mDecorators: ExtractedDecorator[] = mAnns.map((a) => ({
          name: getAnnotationName(a),
          raw_text: a.text,
          start_line: a.startPosition.row + 1,
          end_line: a.endPosition.row + 1,
        }));
        const mModsText =
          member.namedChildren.find((c) => c?.type === "modifiers")?.text ?? "";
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
          exported: mModsText.includes("public"),
          decorators: mDecorators,
          skeleton: mSkel,
          skeleton_hash: hashContent(mSkel),
        });

        for (const a of mAnns) {
          const aName = getAnnotationName(a);
          if (aName === "Query") {
            const sqlStr = extractAnnotationNamedString(a, "value");
            if (sqlStr) {
              const targets = extractRawSqlTargets(sqlStr);
              for (const r of targets.reads) {
                res.directDbOperations.push({
                  symbol_id: methodSymbolId,
                  file_path: filePath,
                  orm: "jpa",
                  operation: "read",
                  target: r,
                  start_line: a.startPosition.row + 1,
                });
              }
              for (const w of targets.writes) {
                res.directDbOperations.push({
                  symbol_id: methodSymbolId,
                  file_path: filePath,
                  orm: "jpa",
                  operation: "write",
                  target: w,
                  start_line: a.startPosition.row + 1,
                });
              }
            }
          } else if (
            a.text.includes("text/event-stream") ||
            a.text.includes("TEXT_EVENT_STREAM")
          ) {
            res.hasRealtime = true;
          } else if (
            a.text.includes("multipart/form-data") ||
            a.text.includes("MULTIPART_FORM_DATA")
          ) {
            res.hasMultipart = true;
          }
        }

        const paramsNode = member.childForFieldName("parameters");
        if (
          paramsNode &&
          (paramsNode.text.includes("MultipartFile") ||
            paramsNode.text.includes("@RequestPart"))
        ) {
          res.hasMultipart = true;
        }
        const returnTypeText = member.childForFieldName("type")?.text ?? "";
        if (returnTypeText.includes("SseEmitter")) {
          res.hasRealtime = true;
        }
      }
    }

    // 2. Method invocations: System.getenv, outbound HTTP, raw SQL, JPA repository calls
    for (const inv of root.descendantsOfType("method_invocation")) {
      if (!inv) continue;
      const obj = inv.childForFieldName("object");
      const nameNode = inv.childForFieldName("name");
      const args = inv.childForFieldName("arguments");
      if (!nameNode) continue;

      const objText = obj?.text ?? "";
      const methodName = nameNode.text;
      const startLine = inv.startPosition.row + 1;
      const enclosing = findEnclosingJavaSymbolId(inv, filePath);
      const argNodes = args
        ? args.namedChildren.filter((c): c is Node => c !== null)
        : [];

      if (objText === "System" && methodName === "getenv") {
        const firstArg = argNodes[0];
        if (firstArg) {
          const key = unquoteJavaString(firstArg);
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

      const rootObj = objText.split(".")[0]?.replace(/^this\./, "") ?? "";
      const clientType =
        httpClientVars.get(rootObj) ??
        httpClientVars.get(objText.replace(/^this\./, "")) ??
        (JAVA_HTTP_CLIENT_TYPES.has(rootObj) ? rootObj : undefined);
      if (clientType && (JAVA_HTTP_METHODS.has(methodName) || methodName === "create" || methodName === "newHttpClient")) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: clientType,
          call_expression: objText ? `${objText}.${methodName}` : methodName,
          file_path: filePath,
          enclosing_symbol_id: enclosing,
          start_line: startLine,
        });
      }

      const repoTable = repoVars.get(rootObj) ?? repoVars.get(objText.replace(/^this\./, ""));
      if (repoTable) {
        if (
          methodName.startsWith("find") ||
          methodName.startsWith("get") ||
          methodName.startsWith("count") ||
          methodName.startsWith("exists")
        ) {
          res.directDbOperations.push({
            symbol_id: enclosing,
            file_path: filePath,
            orm: "jpa",
            operation: "read",
            target: repoTable,
            start_line: startLine,
          });
        } else if (
          methodName.startsWith("save") ||
          methodName.startsWith("delete") ||
          methodName.startsWith("insert") ||
          methodName.startsWith("update")
        ) {
          res.directDbOperations.push({
            symbol_id: enclosing,
            file_path: filePath,
            orm: "jpa",
            operation: "write",
            target: repoTable,
            start_line: startLine,
          });
        }
      }

      if (JAVA_SQL_METHODS.has(methodName)) {
        const sqlArg = argNodes.find((a) => a.type === "string_literal");
        const rawSql = sqlArg ? unquoteJavaString(sqlArg) : null;
        if (rawSql) {
          const targets = extractRawSqlTargets(rawSql);
          for (const r of targets.reads) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm: "raw_sql",
              operation: "read",
              target: r,
              start_line: startLine,
            });
          }
          for (const w of targets.writes) {
            res.directDbOperations.push({
              symbol_id: enclosing,
              file_path: filePath,
              orm: "raw_sql",
              operation: "write",
              target: w,
              start_line: startLine,
            });
          }
        }
      }
    }

    // 3. String literals & object creations for SSE / Multipart / HTTP client construction
    for (const s of root.descendantsOfType("string_literal")) {
      if (!s) continue;
      const val = unquoteJavaString(s);
      if (val === null) continue;
      const lower = val.toLowerCase();
      if (lower.includes("text/event-stream")) res.hasRealtime = true;
      if (lower.includes("multipart/form-data")) res.hasMultipart = true;
    }

    for (const oc of root.descendantsOfType("object_creation_expression")) {
      if (!oc) continue;
      const tName = oc.childForFieldName("type")?.text.split("<")[0]?.split(".").pop() ?? "";
      if (tName === "SseEmitter") res.hasRealtime = true;
      if (JAVA_HTTP_CLIENT_TYPES.has(tName)) {
        res.externalSdkCalls.push({
          provider: "http_client",
          sdk_package: tName,
          call_expression: `new ${tName}`,
          file_path: filePath,
          enclosing_symbol_id: findEnclosingJavaSymbolId(oc, filePath),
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
    interface MappedMethodSpec {
      method: string;
      path: string;
      bodyMode: HttpBodyMode;
    }

    const symbolIndex = context?.symbolIndex;
    const configGuardNames = new Set(
      (context?.config?.auth_guards ?? []).map((g) => g.name),
    );
    const nonTestFiles = files.filter((f) => !isJavaTestPath(f.path));

    // Check if `pom.xml` / `build.gradle` declares `spring-boot-starter-security` / `spring-security`
    let hasSecurityDependency = false;
    for (const rf of repoFiles) {
      const b = path.posix.basename(rf.path);
      if (b === "pom.xml" || b === "build.gradle" || b === "build.gradle.kts") {
        const txt = rf.readContent();
        if (txt.includes("spring-boot-starter-security") || txt.includes("spring-security-config")) {
          hasSecurityDependency = true;
        }
      }
    }

    // Collect `symbol_auth_facts` across all Java files (for OncePerRequestFilter / HandlerInterceptor checks)
    const authFactsBySymbolId = new Map<string, SymbolAuthFact>();
    const authFactsByClassLeaf = new Map<string, SymbolAuthFact[]>();
    const classGuardAnnsBySymId = new Map<string, string[]>();
    const classReqPrefixesBySymId = new Map<string, string[]>();

    for (const file of nonTestFiles) {
      const parsedRel = extractJavaPackageImportsRelationsAndFacts(
        file.tree.rootNode,
        file.path,
        findEnclosingJavaSymbolId,
      );
      for (const f of parsedRel.authFacts) {
        authFactsBySymbolId.set(f.symbol_id, f);
        const leaf = f.symbol_id.split("::").pop()?.split(".")[0] ?? "";
        if (leaf) {
          const list = authFactsByClassLeaf.get(leaf) ?? [];
          list.push(f);
          authFactsByClassLeaf.set(leaf, list);
        }
      }
      for (const cls of file.tree.rootNode.descendantsOfType([
        "class_declaration",
        "interface_declaration",
      ])) {
        if (!cls) continue;
        const cName = cls.childForFieldName("name")?.text;
        if (!cName) continue;
        const symId = `${file.path}::${cName}`;
        const anns = getAnnotationsFromModifiers(cls);
        const cGuards = anns
          .filter((a) => SPRING_GUARD_ANNOTATIONS.has(getAnnotationName(a)))
          .map((a) => getAnnotationName(a));
        if (cGuards.length > 0) classGuardAnnsBySymId.set(symId, cGuards);
        const reqAnn = anns.find((a) => getAnnotationName(a) === "RequestMapping");
        if (reqAnn) classReqPrefixesBySymId.set(symId, extractAnnotationPaths(reqAnn));
      }
    }

    const appProps = loadDefaultSpringProperties(repoFiles);
    const secModel = extractSpringSecurityModel(
      nonTestFiles.map((f) => ({ path: f.path, rootNode: f.tree.rootNode })),
      hasSecurityDependency,
      appProps,
    );

    const activeInterceptorGuards: string[] = [];
    for (const intCls of secModel.interceptorClasses) {
      const hits = authFactsByClassLeaf.get(intCls) ?? [];
      if (hits.some((f) => f.has_cred_read && f.has_unauth_outcome) || configGuardNames.has(intCls)) {
        activeInterceptorGuards.push(intCls);
      }
    }

    // Check custom filter auth facts on active chains
    const activeChainAuthFilters = new Map<string, string[]>();
    for (const chain of secModel.chains) {
      if (!chain.active) continue;
      const guardsInFilters: string[] = [];
      for (const cf of chain.customFilters) {
        const hits = authFactsByClassLeaf.get(cf) ?? [];
        if (hits.some((f) => f.has_cred_read && f.has_unauth_outcome) || configGuardNames.has(cf)) {
          guardsInFilters.push(cf);
        }
      }
      if (guardsInFilters.length > 0) {
        activeChainAuthFilters.set(chain.beanName, guardsInFilters);
      }
    }

    // 1. Index OpenAPI/Swagger paths by operationId when present (Spring OpenAPI Generator pattern)
    const openApiOpsById = new Map<string, MappedMethodSpec[]>();
    for (const rf of repoFiles) {
      if (!/(?:^|\/)(?:openapi|swagger)\.(?:ya?ml|json)$/i.test(rf.path)) continue;
      try {
        const parsed = YAML.parse(rf.readContent()) as {
          paths?: Record<string, Record<string, unknown>>;
        } | null;
        if (!parsed || typeof parsed !== "object" || !parsed.paths) continue;
        for (const [rawPath, pathItem] of Object.entries(parsed.paths)) {
          if (!pathItem || typeof pathItem !== "object") continue;
          for (const httpMethod of [
            "get",
            "post",
            "put",
            "patch",
            "delete",
            "options",
            "head",
          ]) {
            const op = pathItem[httpMethod] as
              | {
                  operationId?: unknown;
                  requestBody?: { content?: Record<string, unknown> };
                }
              | undefined;
            if (!op || typeof op.operationId !== "string" || !op.operationId.trim()) {
              continue;
            }
            const contentKeys = Object.keys(op.requestBody?.content ?? {});
            let bodyMode: HttpBodyMode = "none";
            if (contentKeys.some((k) => k.includes("multipart"))) {
              bodyMode = "multipart";
            } else if (contentKeys.some((k) => k.includes("x-www-form-urlencoded"))) {
              bodyMode = "urlencoded";
            } else if (contentKeys.some((k) => k.includes("json"))) {
              bodyMode = "json";
            }
            const opId = op.operationId.trim();
            let list = openApiOpsById.get(opId);
            if (!list) {
              list = [];
              openApiOpsById.set(opId, list);
            }
            list.push({
              method: httpMethod.toUpperCase(),
              path: rawPath,
              bodyMode,
            });
          }
        }
      } catch {
        // ignore malformed OpenAPI
      }
    }

    // 2. Index Spring annotations defined directly on Java interfaces (`interface OwnersApi`)
    const ifaceMethodRoutes = new Map<string, Map<string, MappedMethodSpec[]>>();
    const ifaceMethodGuards = new Map<string, Map<string, string[]>>();
    for (const file of nonTestFiles) {
      for (const iface of file.tree.rootNode.descendantsOfType("interface_declaration")) {
        if (!iface) continue;
        const ifaceName = iface.childForFieldName("name")?.text;
        const body = iface.childForFieldName("body");
        if (!ifaceName || !body) continue;
        const ifaceAnns = getAnnotationsFromModifiers(iface);
        const ifaceReqAnn = ifaceAnns.find((a) => getAnnotationName(a) === "RequestMapping");
        const ifacePrefixes = ifaceReqAnn ? extractAnnotationPaths(ifaceReqAnn) : [""];
        const ifaceClassGuards = ifaceAnns
          .filter((a) => SPRING_GUARD_ANNOTATIONS.has(getAnnotationName(a)))
          .map((a) => getAnnotationName(a));

        const mMap = new Map<string, MappedMethodSpec[]>();
        const gMap = new Map<string, string[]>();
        for (const member of body.namedChildren) {
          if (!member || member.type !== "method_declaration") continue;
          const mName = member.childForFieldName("name")?.text;
          if (!mName) continue;
          const mAnns = getAnnotationsFromModifiers(member);
          const mGuards = [
            ...ifaceClassGuards,
            ...mAnns
              .filter((a) => SPRING_GUARD_ANNOTATIONS.has(getAnnotationName(a)))
              .map((a) => getAnnotationName(a)),
          ];
          if (mGuards.length > 0) gMap.set(mName, mGuards);

          const pText = member.childForFieldName("parameters")?.text ?? "";
          const mBodyMode: HttpBodyMode =
            pText.includes("MultipartFile") || pText.includes("@RequestPart")
              ? "multipart"
              : pText.includes("@RequestBody")
                ? "json"
                : "none";

          for (const a of mAnns) {
            const aName = getAnnotationName(a);
            let httpMethods: string[] = [];
            if (SPRING_METHOD_MAPPINGS[aName]) {
              httpMethods = [SPRING_METHOD_MAPPINGS[aName]!];
            } else if (aName === "RequestMapping") {
              httpMethods = extractRequestMappingMethods(a);
            } else {
              continue;
            }
            const methodPaths = extractAnnotationPaths(a);
            let specs = mMap.get(mName);
            if (!specs) {
              specs = [];
              mMap.set(mName, specs);
            }
            for (const ip of ifacePrefixes) {
              for (const mp of methodPaths) {
                const joined = joinRoutePath(ip, mp);
                for (const hm of httpMethods) {
                  specs.push({ method: hm, path: joined, bodyMode: mBodyMode });
                }
              }
            }
          }
        }
        if (mMap.size > 0) {
          ifaceMethodRoutes.set(ifaceName, mMap);
        }
        if (gMap.size > 0) {
          ifaceMethodGuards.set(ifaceName, gMap);
        }
      }
    }

    const methodSecurityEffective = !(
      secModel.hasMethodSecurityAnnotation && !secModel.hasActiveMethodSecurity
    );

    const routesById = new Map<string, RouteEntryPoint>();

    for (const file of nonTestFiles) {
      for (const cls of file.tree.rootNode.descendantsOfType("class_declaration")) {
        if (!cls) continue;
        const clsName = cls.childForFieldName("name")?.text;
        const body = cls.childForFieldName("body");
        if (!clsName || !body) continue;

        const clsSymbolId = `${file.path}::${clsName}`;
        const anns = getAnnotationsFromModifiers(cls);
        const classReqAnn = anns.find((a) => getAnnotationName(a) === "RequestMapping");
        const classPrefixes = classReqAnn ? extractAnnotationPaths(classReqAnn) : [""];
        const isExplicitController = anns.some((a) => {
          const n = getAnnotationName(a);
          return n === "RestController" || n === "Controller";
        });

        // Inherit class-level guards across extends / implements using WorkspaceSymbolIndex
        const inheritedClassGuards: string[] = [];
        let unresolvedAncestor = false;
        if (symbolIndex) {
          const chain = symbolIndex.resolveInheritanceChain(clsSymbolId);
          for (const anc of chain.ancestors) {
            const ancGuards = classGuardAnnsBySymId.get(anc.symbol_id);
            if (ancGuards) inheritedClassGuards.push(...ancGuards);
          }
          if (chain.has_unresolved_ancestor) {
            const nonExtMissing = chain.unresolved_refs.filter(
              (r) => !isJavaExternalRef(r),
            );
            if (nonExtMissing.length > 0) {
              unresolvedAncestor = true;
            }
          }
        }

        const directClassGuards = anns
          .filter((a) => SPRING_GUARD_ANNOTATIONS.has(getAnnotationName(a)))
          .map((a) => getAnnotationName(a));
        const allClassGuards = [...inheritedClassGuards, ...directClassGuards];

        const ifaceNode = cls.childForFieldName("interfaces");
        const ifaceNames = ifaceNode
          ? ifaceNode
              .descendantsOfType("type_identifier")
              .map((n: Node | null) => n?.text ?? "")
              .filter(Boolean)
          : [];

        for (const member of body.namedChildren) {
          if (!member || member.type !== "method_declaration") continue;
          const mName = member.childForFieldName("name")?.text;
          if (!mName) continue;

          const mAnns = getAnnotationsFromModifiers(member);
          const methodSymbolId = `${file.path}::${clsName}.${mName}`;
          const paramsNode = member.childForFieldName("parameters");
          const pText = paramsNode?.text ?? "";
          const returnTypeText = member.childForFieldName("type")?.text ?? "";
          const methodValidators =
            pText.includes("@Valid") || pText.includes("@Validated")
              ? ["javax.validation.Valid"]
              : [];
          const hasMultipartParam =
            pText.includes("MultipartFile") || pText.includes("@RequestPart");

          // Collect mapping specs from EITHER direct method annotations OR implemented interfaces/OpenAPI
          const methodMappingSpecs: MappedMethodSpec[] = [];
          let sawDirectMapping = false;
          let mappingMultipart = hasMultipartParam;

          for (const a of mAnns) {
            const aName = getAnnotationName(a);
            let httpMethods: string[] = [];
            if (SPRING_METHOD_MAPPINGS[aName]) {
              httpMethods = [SPRING_METHOD_MAPPINGS[aName]!];
            } else if (aName === "RequestMapping") {
              httpMethods = extractRequestMappingMethods(a);
            } else {
              continue;
            }
            sawDirectMapping = true;
            if (
              a.text.includes("multipart/form-data") ||
              a.text.includes("MULTIPART_FORM_DATA")
            ) {
              mappingMultipart = true;
            }
            const bm: HttpBodyMode = mappingMultipart
              ? "multipart"
              : pText.includes("@RequestBody")
                ? "json"
                : "none";
            for (const cp of classPrefixes) {
              for (const mp of extractAnnotationPaths(a)) {
                const fullPath = normalizeNonJsRouteParams(joinRoutePath(cp, mp));
                for (const hm of httpMethods) {
                  methodMappingSpecs.push({ method: hm, path: fullPath, bodyMode: bm });
                }
              }
            }
          }

          const ifaceMethodGuardsForM: string[] = [];
          if (!sawDirectMapping && isExplicitController && ifaceNames.length > 0) {
            const hasOverride = mAnns.some((a) => getAnnotationName(a) === "Override");
            let inheritedSpecs: MappedMethodSpec[] = [];
            for (const ifName of ifaceNames) {
              const gHit = ifaceMethodGuards.get(ifName)?.get(mName);
              if (gHit) ifaceMethodGuardsForM.push(...gHit);
              const hit = ifaceMethodRoutes.get(ifName)?.get(mName);
              if (hit && hit.length > 0) inheritedSpecs = inheritedSpecs.concat(hit);
            }
            if (
              inheritedSpecs.length === 0 &&
              (hasOverride || ifaceNames.some((n) => n.endsWith("Api")))
            ) {
              inheritedSpecs = openApiOpsById.get(mName) ?? [];
            }
            for (const cp of classPrefixes) {
              for (const spec of inheritedSpecs) {
                const fullPath = normalizeNonJsRouteParams(joinRoutePath(cp, spec.path));
                const bm: HttpBodyMode = mappingMultipart
                  ? "multipart"
                  : spec.bodyMode !== "none"
                    ? spec.bodyMode
                    : pText.includes("@RequestBody")
                      ? "json"
                      : "none";
                methodMappingSpecs.push({ method: spec.method, path: fullPath, bodyMode: bm });
              }
            }
          }

          if (methodMappingSpecs.length === 0) continue;

          const explicitPermitAllMethod =
            methodSecurityEffective &&
            mAnns.some((a) => getAnnotationName(a) === "PermitAll");
          const directMethodGuards = methodSecurityEffective
            ? [
                ...allClassGuards,
                ...ifaceMethodGuardsForM,
                ...mAnns
                  .filter((a) => SPRING_GUARD_ANNOTATIONS.has(getAnnotationName(a)))
                  .map((a) => getAnnotationName(a)),
              ]
            : [];

          for (const spec of methodMappingSpecs) {
            const secEval = evaluateSpringEndpointSecurity(
              spec.method,
              spec.path,
              secModel,
            );
            const allGuardsSet = new Set<string>([
              ...(explicitPermitAllMethod ? [] : directMethodGuards),
              ...secEval.chainGuards,
              ...activeInterceptorGuards,
            ]);
            for (const fg of activeChainAuthFilters.values()) {
              if (!secEval.explicitPermitAll) {
                for (const g of fg) allGuardsSet.add(g);
              }
            }

            const guards = sortUtf8([...allGuardsSet]);
            let guardStatus: RouteGuardStatus = "verified_none";
            let guardUnresolvedReason: UnresolvedGuardReason | undefined;

            if (guards.length > 0) {
              guardStatus = "resolved";
            } else if (secEval.ambiguousOrUnparsed) {
              guardStatus = "unresolved_dynamic";
              guardUnresolvedReason = "global_filter_unparsed";
            } else if (unresolvedAncestor) {
              guardStatus = "unresolved_dynamic";
              guardUnresolvedReason = "unresolved_superclass_or_concern";
            }

            void returnTypeText;
            const routeId = `${spec.method} ${spec.path}::${methodSymbolId}`;
            if (!routesById.has(routeId)) {
              routesById.set(routeId, {
                route_id: routeId,
                framework: "spring_boot",
                method: spec.method,
                path: spec.path,
                file_path: file.path,
                handler_symbol_id: methodSymbolId,
                start_line: member.startPosition.row + 1,
                middlewares: sortUtf8([...new Set(secModel.interceptorClasses)]),
                guards,
                guard_status: guardStatus,
                ...(guardUnresolvedReason
                  ? { guard_unresolved_reason: guardUnresolvedReason }
                  : {}),
                validators: sortUtf8([...new Set(methodValidators)]),
                body_mode: spec.bodyMode,
              });
            }
          }
        }
      }
    }

    return [...routesById.values()].sort((a, b) =>
      utf8Compare(a.route_id, b.route_id),
    );
  }

  public parseManifests(repoFiles: readonly RepoFileInput[]): AdapterManifestResult {
    const packages: PackageRecord[] = [];
    const depMap = new Map<string, Engine2DependencyRecord>();

    const gradleLockByDir = new Map<
      string,
      Array<{ name: string; version: string }>
    >();
    for (const file of repoFiles) {
      if (path.posix.basename(file.path) === "gradle.lockfile") {
        const dir = path.posix.dirname(file.path);
        gradleLockByDir.set(dir === "." ? "." : dir, parseGradleLockfile(file.readContent()));
      }
    }

    for (const file of repoFiles) {
      const base = path.posix.basename(file.path);
      const dir = path.posix.dirname(file.path);
      const rootDir = dir === "." ? "." : dir;

      if (base === "pom.xml") {
        const parsed = parsePomXml(file.readContent());
        packages.push({
          root_dir: rootDir,
          ecosystem: "maven",
          framework: parsed.framework,
        });
        for (const d of parsed.deps) {
          const key = `maven\0${d.name}\0${d.version}`;
          if (!depMap.has(key)) depMap.set(key, d);
        }
      } else if (base === "build.gradle" || base === "build.gradle.kts") {
        const parsed = parseGradleBuild(file.readContent());
        packages.push({
          root_dir: rootDir,
          ecosystem: "gradle",
          framework: parsed.framework,
        });
        const lockEntries = gradleLockByDir.get(rootDir);
        if (lockEntries && lockEntries.length > 0) {
          const directNames = new Set(parsed.deps.map((d) => d.name));
          for (const ld of lockEntries) {
            const key = `gradle\0${ld.name}\0${ld.version}`;
            const isDirect = directNames.has(ld.name);
            const existing = depMap.get(key);
            if (existing) {
              if (isDirect) existing.is_direct = true;
            } else {
              depMap.set(key, {
                name: ld.name,
                version: ld.version,
                ecosystem: "gradle",
                is_direct: isDirect,
              });
            }
          }
        } else {
          for (const d of parsed.deps) {
            const key = `gradle\0${d.name}\0${d.version}`;
            if (!depMap.has(key)) depMap.set(key, d);
          }
        }
      }
    }

    packages.sort(
      (a, b) =>
        utf8Compare(a.root_dir, b.root_dir) ||
        utf8Compare(a.ecosystem, b.ecosystem),
    );
    const dependencies = [...depMap.values()].sort(
      (a, b) =>
        utf8Compare(a.ecosystem, b.ecosystem) ||
        utf8Compare(a.name, b.name) ||
        utf8Compare(a.version, b.version),
    );

    return { packages, dependencies };
  }
}

export const javaAdapter = new JavaLanguageAdapter();
