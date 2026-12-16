import fs from "node:fs";
import path from "node:path";
import type { Node } from "web-tree-sitter";
import type { Engine1Config, MapWarning } from "../config.js";
import { extractDirectRequestBodyModesFromFn } from "./body-mode.js";
import type { RouteGuardDetail } from "./guard-inference.js";
import type { WorkspaceJail } from "../jail.js";
import type { CodeParser, SupportedLanguage } from "../parser.js";
import {
  BarrelExportResolver,
  WorkspaceResolver,
  type WorkspaceGraph,
} from "../resolver.js";
import { sortUtf8, toPosix, utf8Compare } from "../utils/determinism.js";
import type { FileParseResult } from "./symbols.js";

export type HttpBodyMode =
  | "json"
  | "form"
  | "text"
  | "binary"
  | "stream"
  | "urlencoded"
  | "raw"
  | "multipart"
  | "none";

export type FrameworkKind =
  | "express"
  | "fastify"
  | "nextjs_app"
  | "nextjs_pages"
  | "nextjs_server_action"
  | "fastapi"
  | "flask"
  | "django"
  | "go_net_http"
  | "go_gin"
  | "go_echo"
  | "go_chi"
  | "go_fiber"
  | "spring_boot"
  | "aspnet_core"
  | "laravel"
  | "rails"
  | "axum"
  | "actix_web"
  | "rocket";

export interface NextMiddlewareRecord {
  kind: "proxy" | "middleware";
  file_path: string;
  matchers: string[];
  exported_symbol_id: string | null;
}

export interface ReexportOrigin {
  file: string;
  export: string;
}

export type RouteGuardStatus =
  | "resolved"
  | "verified_none"
  | "unresolved_dynamic";

export type UnresolvedGuardReason =
  | "unresolved_import"
  | "dynamic_wrapper_or_middleware"
  | "ambiguous_dispatch"
  | "unresolved_superclass_or_concern"
  | "global_filter_unparsed"
  | "adapter_guard_pass_pending";

export interface RouteEntryPoint {
  route_id: string;
  framework: FrameworkKind;
  method: string;
  path: string;
  file_path: string;
  handler_symbol_id: string;
  start_line: number;
  middlewares: string[];
  guards: string[];
  guard_details?: RouteGuardDetail[];
  guard_status?: RouteGuardStatus;
  guard_unresolved_reason?: UnresolvedGuardReason;
  validators: string[];
  body_mode: HttpBodyMode;
  body_modes?: string[];
  reexport_of?: ReexportOrigin;
}

export interface RoutesExtractionResult {
  entry_points: RouteEntryPoint[];
  next_middlewares: NextMiddlewareRecord[];
  warnings: MapWarning[];
}

const HTTP_METHODS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "options",
  "head",
  "all",
  "any",
]);

const NEXT_APP_METHODS = new Set([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
  "HEAD",
]);

const GUARD_IDENTIFIERS = new Set([
  "withAuth",
  "withSession",
  "withRole",
  "withRoles",
  "withPermission",
  "withGuard",
  "requireAuth",
  "requireUser",
  "requireRole",
  "requireRoles",
  "requirePermission",
  "requireAdmin",
  "requireSession",
  "ensureAuth",
  "ensureAuthenticated",
  "authenticate",
  "authorize",
  "authMiddleware",
  "verifyAuth",
  "verifyToken",
  "verifyJwt",
  "verifyJWT",
  "verifySession",
  "getAuthenticatedUser",
  "assertAuthenticated",
  "currentUser",
  "getAuth",
  "checkAuth",
  "protect",
  "guard",
  "getServerSession",
  "getSession",
  "auth",
  "clerkMiddleware",
  "login_required",
  "permission_required",
  "user_passes_test",
  "staff_member_required",
  "permission_classes",
  "authentication_classes",
  "UseGuards",
  "Roles",
  "RequirePermissions",
  "AuthMiddleware",
  "RequireAuth",
]);

const VALIDATOR_CALLEE_METHODS = new Set([
  "parse",
  "safeParse",
  "parseAsync",
  "safeParseAsync",
  "validate",
  "validateAsync",
  "validateSync",
  "validateOrReject",
  "model_validate",
  "model_validate_json",
  "parse_obj",
]);

const CLASS_VALIDATOR_DECORATORS = new Set([
  "IsString",
  "IsNumber",
  "IsInt",
  "IsBoolean",
  "IsEmail",
  "IsUUID",
  "IsUrl",
  "IsDate",
  "IsArray",
  "IsEnum",
  "IsOptional",
  "IsNotEmpty",
  "MinLength",
  "MaxLength",
  "Min",
  "Max",
  "ValidateNested",
]);

function unquoteAstString(node: Node): string | null {
  if (node.type === "string") {
    let hasPyStart = false;
    let content = "";
    for (const child of node.children) {
      if (!child) continue;
      if (child.type === "string_start") hasPyStart = true;
      else if (child.type === "string_content") content += child.text;
    }
    if (hasPyStart) return content;
  }
  if (
    node.type === "string" ||
    node.type === "interpreted_string_literal" ||
    node.type === "raw_string_literal"
  ) {
    const t = node.text;
    if (t.length >= 2) {
      const a = t[0];
      const b = t[t.length - 1];
      if ((a === '"' && b === '"') || (a === "'" && b === "'") || (a === "`" && b === "`")) {
        return t.slice(1, -1);
      }
    }
  }
  return null;
}

function joinRoutePath(prefix: string, routePath: string): string {
  const parts = [prefix, routePath]
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== "/");
  if (parts.length === 0) return "/";
  const joined = parts
    .map((p) => p.replace(/^\/+|\/+$/g, ""))
    .filter(Boolean)
    .join("/");
  return "/" + joined;
}

const SDK_AUTH_CHECK_SUFFIXES = [
  "auth.getUser",
  "auth.getSession",
  "getServerSession",
  "currentUser",
  "getAuth",
] as const;

const COMMON_AUTH_HELPER_NAMES = new Set([
  "getAuthenticatedUser",
  "requireAuth",
  "requireUser",
  "requireAdmin",
  "requireRole",
  "verifySession",
  "verifyToken",
  "verifyJwt",
  "verifyJWT",
  "assertAuthenticated",
]);

function matchInHandlerAuthGuard(callee: string): string | null {
  const trimmed = callee.trim();
  for (const sdkCheck of SDK_AUTH_CHECK_SUFFIXES) {
    if (trimmed === sdkCheck || trimmed.endsWith(`.${sdkCheck}`)) {
      return sdkCheck;
    }
  }
  const lastSeg = trimmed.split(".").pop() ?? trimmed;
  if (COMMON_AUTH_HELPER_NAMES.has(lastSeg)) {
    return lastSeg;
  }
  return null;
}

function isGuardName(name: string): boolean {
  if (GUARD_IDENTIFIERS.has(name)) return true;
  const lastSeg = name.split(".").pop() ?? name;
  if (GUARD_IDENTIFIERS.has(lastSeg)) return true;
  const lower = lastSeg.toLowerCase();
  return (
    lower.startsWith("withauth") ||
    lower.startsWith("requireauth") ||
    lower.startsWith("requirerole") ||
    lower.startsWith("requireperm") ||
    lower.endsWith("authguard") ||
    lower.endsWith("authmiddleware") ||
    lower.endsWith("guard")
  );
}

function detectBodyModeFromExpr(exprNode: Node): HttpBodyMode | null {
  const text = exprNode.text;
  if (
    text.startsWith("express.json") ||
    text.startsWith("bodyParser.json") ||
    text.startsWith("json(")
  ) {
    return "json";
  }
  if (
    text.startsWith("express.urlencoded") ||
    text.startsWith("bodyParser.urlencoded") ||
    text.startsWith("urlencoded(")
  ) {
    return "urlencoded";
  }
  if (
    text.startsWith("express.raw") ||
    text.startsWith("bodyParser.raw") ||
    text.startsWith("express.text") ||
    text.startsWith("bodyParser.text")
  ) {
    return "raw";
  }
  if (
    text.startsWith("multer") ||
    text.includes(".single(") ||
    text.includes(".array(") ||
    text.includes(".fields(") ||
    text.includes(".any(") ||
    text.includes("multipart") ||
    text.includes("busboy") ||
    text.includes("formidable")
  ) {
    return "multipart";
  }
  return null;
}

function extractMiddlewareLabel(node: Node): string {
  if (node.type === "identifier" || node.type === "member_expression") {
    return node.text;
  }
  if (node.type === "call_expression") {
    const fn = node.childForFieldName("function");
    if (fn) return fn.text;
  }
  return node.type === "arrow_function" || node.type === "function_expression"
    ? `<anonymous>@L${node.startPosition.row + 1}`
    : node.text;
}

function extractValidatorsFromNode(
  node: Node,
  language: SupportedLanguage,
  knownValidatorVars: ReadonlySet<string>,
  knownPydanticModels: ReadonlySet<string>,
): string[] {
  const found = new Set<string>();
  const cursor = node.walk();
  try {
    let visiting = true;
    while (visiting) {
      const cur = cursor.currentNode;
      if (
        (language === "typescript" || language === "tsx" || language === "javascript") &&
        cur.type === "call_expression"
      ) {
        const fn = cur.childForFieldName("function");
        const args = cur.childForFieldName("arguments");
        if (fn?.type === "member_expression") {
          const obj = fn.childForFieldName("object");
          const prop = fn.childForFieldName("property");
          if (obj && prop) {
            if (
              (obj.text === "z" || obj.text === "Joi" || obj.text === "v") &&
              (prop.text === "object" ||
                prop.text === "parse" ||
                prop.text === "safeParse" ||
                prop.text === "string" ||
                prop.text === "array")
            ) {
              found.add(`${obj.text}.${prop.text}`);
            } else if (VALIDATOR_CALLEE_METHODS.has(prop.text)) {
              if (
                knownValidatorVars.has(obj.text) ||
                obj.text.toLowerCase().includes("schema") ||
                obj.text.toLowerCase().includes("validator") ||
                prop.text === "safeParse" ||
                prop.text === "safeParseAsync" ||
                prop.text === "parseAsync" ||
                prop.text === "validateAsync"
              ) {
                found.add(`${obj.text}.${prop.text}`);
              }
            }
          }
        } else if (fn?.type === "identifier") {
          if (
            fn.text === "validate" ||
            fn.text === "validateOrReject" ||
            fn.text === "safeParse"
          ) {
            found.add(fn.text);
          } else if (
            (fn.text === "parse" || fn.text.toLowerCase().includes("validate")) &&
            args
          ) {
            for (const arg of args.namedChildren) {
              if (arg && arg.type === "identifier" && knownValidatorVars.has(arg.text)) {
                found.add(`${fn.text}(${arg.text})`);
              }
            }
          }
        }
      } else if (language === "python") {
        if (cur.type === "typed_parameter" || cur.type === "typed_default_parameter") {
          const typeNode = cur.childForFieldName("type");
          if (typeNode) {
            const typeText = typeNode.text;
            for (const model of knownPydanticModels) {
              if (typeText === model || typeText.includes(`[${model}]`) || typeText.includes(`${model},`)) {
                found.add(`pydantic:${model}`);
              }
            }
          }
        } else if (cur.type === "call") {
          const fn = cur.childForFieldName("function");
          if (fn?.type === "attribute") {
            const obj = fn.childForFieldName("object");
            const attr = fn.childForFieldName("attribute");
            if (obj && attr && VALIDATOR_CALLEE_METHODS.has(attr.text)) {
              found.add(`${obj.text}.${attr.text}`);
            }
          }
        }
      }

      if (cursor.gotoFirstChild()) continue;
      while (!cursor.gotoNextSibling()) {
        if (!cursor.gotoParent()) {
          visiting = false;
          break;
        }
      }
    }
  } finally {
    cursor.delete();
  }
  return sortUtf8([...found]);
}

function extractBodyGuardsFromNode(
  node: Node,
  language: SupportedLanguage,
  unresolvedLocals?: ReadonlySet<string>,
): string[] {
  const found = new Set<string>();
  const cursor = node.walk();
  try {
    let visiting = true;
    while (visiting) {
      const cur = cursor.currentNode;
      if (
        (language === "typescript" || language === "tsx" || language === "javascript") &&
        cur.type === "call_expression"
      ) {
        const fn = cur.childForFieldName("function");
        if (fn) {
          const baseId = fn.text.split(/[.([]/)[0]?.trim() ?? "";
          if (!baseId || !unresolvedLocals?.has(baseId)) {
            const matchedAuth = matchInHandlerAuthGuard(fn.text);
            if (matchedAuth) {
              found.add(matchedAuth);
            } else if (isGuardName(fn.text)) {
              found.add(fn.text);
            }
          }
        }
      } else if (language === "python" && cur.type === "call") {
        const fn = cur.childForFieldName("function");
        if (fn) {
          const fnName = fn.text;
          if (fnName === "Depends" || fnName === "Security") {
            const args = cur.childForFieldName("arguments");
            const firstArg = args?.namedChildren.find((c): c is Node => c !== null);
            found.add(firstArg ? `${fnName}(${firstArg.text})` : fnName);
          } else {
            const matchedAuth = matchInHandlerAuthGuard(fnName);
            if (matchedAuth) {
              found.add(matchedAuth);
            } else if (isGuardName(fnName)) {
              found.add(fnName);
            }
          }
        }
      }

      if (cursor.gotoFirstChild()) continue;
      while (!cursor.gotoNextSibling()) {
        if (!cursor.gotoParent()) {
          visiting = false;
          break;
        }
      }
    }
  } finally {
    cursor.delete();
  }
  return sortUtf8([...found]);
}

function detectNextBodyModeFromNode(node: Node): HttpBodyMode {
  if (
    node.type === "function_declaration" ||
    node.type === "generator_function_declaration" ||
    node.type === "function_expression" ||
    node.type === "generator_function" ||
    node.type === "arrow_function" ||
    node.type === "method_definition"
  ) {
    return extractDirectRequestBodyModesFromFn(node).bodyMode;
  }
  return "none";
}

function unwrapTsExprTop(node: Node | null): Node | null {
  let cur = node;
  while (cur) {
    if (
      cur.type === "parenthesized_expression" ||
      cur.type === "as_expression" ||
      cur.type === "satisfies_expression" ||
      cur.type === "type_assertion" ||
      cur.type === "non_null_expression"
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

interface JsTsPass1Ast {
  validatorVars: Set<string>;
  moduleExportsObjects: Array<{ right: Node; line: number }>;
  expressFastifyDecls: Array<{ name: string; fnText: string }>;
}

function collectJsTsPass1Ast(rootNode: Node): JsTsPass1Ast {
  const validatorVars = new Set<string>();
  const moduleExportsObjects: Array<{ right: Node; line: number }> = [];
  const expressFastifyDecls: Array<{ name: string; fnText: string }> = [];

  const cursor = rootNode.walk();
  try {
    let visiting = true;
    while (visiting) {
      const cur = cursor.currentNode;
      if (cur.type === "variable_declarator") {
        const name = cur.childForFieldName("name");
        const val = cur.childForFieldName("value");
        if (name?.type === "identifier" && val) {
          const valText = val.text;
          if (
            valText.startsWith("z.") ||
            valText.startsWith("Joi.") ||
            valText.startsWith("v.") ||
            valText.includes("z.object(") ||
            valText.includes("Joi.object(") ||
            valText.includes("v.object(")
          ) {
            validatorVars.add(name.text);
          }
          if (val.type === "call_expression") {
            const fn = val.childForFieldName("function")?.text ?? "";
            if (
              fn === "express" ||
              fn === "express.Router" ||
              fn === "Router" ||
              fn === "fastify" ||
              fn === "Fastify"
            ) {
              expressFastifyDecls.push({ name: name.text, fnText: fn });
            }
          }
        }
      } else if (cur.type === "assignment_expression") {
        const left = cur.childForFieldName("left");
        if (left?.text === "module.exports") {
          const right = unwrapTsExprTop(cur.childForFieldName("right"));
          if (right?.type === "object") {
            moduleExportsObjects.push({
              right,
              line: cur.startPosition.row + 1,
            });
          }
        }
      } else if (cur.type === "class_declaration") {
        const name = cur.childForFieldName("name");
        if (name) {
          const body = cur.childForFieldName("body");
          if (body) {
            for (const dec of body.descendantsOfType("decorator")) {
              if (!dec) continue;
              const firstNamed = dec.namedChildren.find((c): c is Node => c !== null);
              const decName =
                firstNamed?.type === "call_expression"
                  ? firstNamed.childForFieldName("function")?.text
                  : firstNamed?.text;
              if (decName && CLASS_VALIDATOR_DECORATORS.has(decName)) {
                validatorVars.add(name.text);
                break;
              }
            }
          }
        }
      }
      if (cursor.gotoFirstChild()) continue;
      while (!cursor.gotoNextSibling()) {
        if (!cursor.gotoParent()) {
          visiting = false;
          break;
        }
      }
    }
  } finally {
    cursor.delete();
  }
  return { validatorVars, moduleExportsObjects, expressFastifyDecls };
}

function collectPydanticModels(rootNode: Node): Set<string> {
  const models = new Set<string>();
  for (const cls of rootNode.descendantsOfType("class_definition")) {
    if (!cls) continue;
    const name = cls.childForFieldName("name")?.text;
    const superclasses = cls.childForFieldName("superclasses");
    if (name && superclasses) {
      const text = superclasses.text;
      if (text.includes("BaseModel") || text.includes("BaseSettings")) {
        models.add(name);
      }
    }
  }
  return models;
}

const BENIGN_EXPRESS_MIDDLEWARE_NAMES = new Set([
  "cors",
  "helmet",
  "compression",
  "morgan",
  "pinoHttp",
  "pino",
  "cookieParser",
  "serveStatic",
  "static",
  "methodOverride",
  "responseTime",
  "hpp",
  "nocache",
  "rateLimit",
  "expressRateLimit",
  "slowDown",
  "urlencoded",
  "json",
  "raw",
  "text",
]);

function unwrapGuardWrappers(
  exprNode: Node,
  knownValidatorVars: ReadonlySet<string>,
  unresolvedLocals?: ReadonlySet<string>,
): {
  innerNode: Node;
  guards: string[];
  validators: string[];
  unrecognizedWrappers: string[];
} {
  const guards: string[] = [];
  const validators: string[] = [];
  const unrecognizedWrappers: string[] = [];
  let current = exprNode;

  for (let depth = 0; depth < 12; depth++) {
    if (current.type !== "call_expression") break;
    const fn = current.childForFieldName("function");
    const args = current.childForFieldName("arguments");
    if (!fn || !args) break;

    const fnName = fn.text;
    const baseFnId = fnName.split(/[.([]/)[0]?.trim() ?? "";
    const namedArgs = args.namedChildren.filter((c): c is Node => c !== null);
    if (namedArgs.length === 0) {
      unrecognizedWrappers.push(fnName || "<dynamic>");
      break;
    }

    if (baseFnId && unresolvedLocals?.has(baseFnId)) {
      unrecognizedWrappers.push(fnName || "<dynamic>");
      break;
    }

    if (isGuardName(fnName)) {
      guards.push(fnName);
      // Handler is typically the last or first function/identifier argument (e.g., withAuth(handler) or withRole("admin", handler))
      const nextCandidate = namedArgs[namedArgs.length - 1]!;
      current = nextCandidate;
      continue;
    }

    if (fnName.toLowerCase().includes("validate")) {
      for (const arg of namedArgs) {
        if (arg.type === "identifier" && knownValidatorVars.has(arg.text)) {
          validators.push(`${fnName}(${arg.text})`);
        }
      }
      if (namedArgs.length >= 2) {
        current = namedArgs[namedArgs.length - 1]!;
        continue;
      }
    }
    unrecognizedWrappers.push(fnName || "<dynamic>");
    break;
  }

  return { innerNode: current, guards, validators, unrecognizedWrappers };
}

interface ParsedJsMiddleware {
  label: string;
  isGuard: boolean;
  inlineGuards?: string[];
  bodyMode: HttpBodyMode | null;
  validators: string[];
  unresolvedReason?: "unresolved_import" | "dynamic_wrapper_or_middleware";
}

interface JsRouterInfo {
  filePath: string;
  varName: string;
  framework: "express" | "fastify";
  middlewares: ParsedJsMiddleware[];
  mounts: Array<{
    prefix: string;
    targetVarName: string;
    middlewares: ParsedJsMiddleware[];
  }>;
  routes: Array<{
    method: string;
    path: string;
    handlerSymbolId: string;
    handlerGuards: string[];
    handlerValidators: string[];
    handlerUnresolvedReason?: "unresolved_import" | "dynamic_wrapper_or_middleware";
    middlewares: ParsedJsMiddleware[];
    startLine: number;
  }>;
}

interface PyRouterInfo {
  filePath: string;
  varName: string;
  framework: "fastapi" | "flask";
  prefix: string;
  guards: string[];
  mounts: Array<{
    targetExpr: string;
    prefix: string;
    guards: string[];
  }>;
  routes: Array<{
    method: string;
    path: string;
    handlerSymbolId: string;
    guards: string[];
    validators: string[];
    startLine: number;
  }>;
}

function getNextAppRoutePath(relPosix: string): string | null {
  const match = /^(?:src\/)?app\/(?:(.*)\/)?route\.(?:ts|tsx|js|jsx|mjs)$/.exec(
    relPosix,
  );
  if (!match) return null;
  const sub = match[1] ?? "";
  const segments = sub
    .split("/")
    .filter((s) => s.length > 0 && !(s.startsWith("(") && s.endsWith(")")));
  return "/" + segments.join("/");
}

function getNextPagesApiRoutePath(relPosix: string): string | null {
  const match = /^(?:src\/)?pages\/(api\/.+)\.(?:ts|tsx|js|jsx|mjs)$/.exec(
    relPosix,
  );
  if (!match || !match[1]) return null;
  let routePart = match[1];
  if (routePart.endsWith("/index")) {
    routePart = routePart.slice(0, -"/index".length);
  }
  return "/" + routePart;
}

function getNextMiddlewareKind(relPosix: string): "proxy" | "middleware" | null {
  if (/^(?:src\/)?proxy\.(?:ts|tsx|js|jsx|mjs)$/.test(relPosix)) {
    return "proxy";
  }
  if (/^(?:src\/)?middleware\.(?:ts|tsx|js|jsx|mjs)$/.test(relPosix)) {
    return "middleware";
  }
  return null;
}

function extractNextConfigMatchers(rootNode: Node): string[] {
  const matchers: string[] = [];
  for (const decl of rootNode.descendantsOfType("variable_declarator")) {
    if (!decl) continue;
    const name = decl.childForFieldName("name");
    if (name?.text !== "config") continue;
    const val = decl.childForFieldName("value");
    if (!val || val.type !== "object") continue;

    for (const pair of val.namedChildren) {
      if (!pair || pair.type !== "pair") continue;
      const key = pair.childForFieldName("key")?.text;
      if (key !== "matcher") continue;
      const mVal = pair.childForFieldName("value");
      if (!mVal) continue;

      const single = unquoteAstString(mVal);
      if (single !== null) {
        matchers.push(single);
      } else if (mVal.type === "array") {
        for (const elem of mVal.namedChildren) {
          if (!elem) continue;
          const elemStr = unquoteAstString(elem);
          if (elemStr !== null) {
            matchers.push(elemStr);
          } else if (elem.type === "object") {
            for (const subPair of elem.namedChildren) {
              if (!subPair || subPair.type !== "pair") continue;
              if (subPair.childForFieldName("key")?.text === "source") {
                const srcVal = subPair.childForFieldName("value");
                const srcStr = srcVal ? unquoteAstString(srcVal) : null;
                if (srcStr !== null) matchers.push(srcStr);
              }
            }
          }
        }
      }
    }
  }
  return matchers;
}

function hasUseServerDirective(blockOrProgram: Node): boolean {
  for (const child of blockOrProgram.namedChildren) {
    if (!child) continue;
    if (child.type === "comment") continue;
    if (child.type === "expression_statement") {
      const expr = child.namedChildren.find((c): c is Node => c !== null);
      if (expr && unquoteAstString(expr) === "use server") {
        return true;
      }
    }
    break;
  }
  return false;
}

function extractPagesBodyParserDisabled(rootNode: Node): boolean {
  for (const decl of rootNode.descendantsOfType("variable_declarator")) {
    if (!decl) continue;
    if (decl.childForFieldName("name")?.text !== "config") continue;
    const val = decl.childForFieldName("value");
    if (!val) continue;
    if (val.text.includes("bodyParser") && val.text.includes("false")) {
      return true;
    }
  }
  return false;
}

/**
 * Extracts HTTP entry points, Next.js proxy/middleware, auth guards, and input validators
 * across Express, Fastify, Next.js, FastAPI, Flask, Django, and Go (`net/http`, Gin).
 */
function compileNextMatcherToRegex(matcher: string): RegExp | null {
  const trimmed = matcher.trim();
  if (!trimmed) return null;
  try {
    // If matcher already uses raw regex groups like `/((?!_next/static|favicon.ico).*)`
    if (trimmed.includes("(") && !trimmed.includes(":")) {
      return new RegExp(`^${trimmed}$`);
    }
    const segs = trimmed.split("/");
    const regexSegs: string[] = [];
    for (let i = 0; i < segs.length; i++) {
      const seg = segs[i]!;
      if (i === 0 && seg === "") continue;
      if (seg.startsWith(":") && seg.endsWith("*")) {
        // Zero or more trailing segments (`:path*`)
        regexSegs.push("(?:\\/.*)?");
        continue;
      }
      if (seg.startsWith(":") && seg.endsWith("+")) {
        regexSegs.push("\\/.+");
        continue;
      }
      if (seg.startsWith(":") && seg.endsWith("?")) {
        regexSegs.push("(?:\\/[^/]+)?");
        continue;
      }
      if (seg.startsWith(":")) {
        regexSegs.push("\\/[^/]+");
        continue;
      }
      const escaped = seg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      regexSegs.push(`\\/${escaped}`);
    }
    const body = regexSegs.length === 0 ? "\\/" : regexSegs.join("");
    return new RegExp(`^${body}$`);
  } catch {
    return null;
  }
}

/**
 * Checks whether any Next.js `middleware.ts` / `proxy.ts` record potentially
 * intercepts `routePath`. Fails closed (`true`) when `matchers` is empty
 * (Next.js default runs on all routes) or when a matcher regex is unparseable.
 */
export function doesNextMiddlewareCoverRoute(
  routePath: string,
  nextMiddlewares: readonly NextMiddlewareRecord[],
): boolean {
  if (nextMiddlewares.length === 0) return false;
  const cleanPath = routePath.startsWith("/") ? routePath : `/${routePath}`;
  for (const mw of nextMiddlewares) {
    if (mw.matchers.length === 0) return true;
    for (const m of mw.matchers) {
      const re = compileNextMatcherToRegex(m);
      if (!re) return true;
      if (re.test(cleanPath)) return true;
    }
  }
  return false;
}

export interface ExtractRoutesOptions {
  config?: Engine1Config;
  readSource?: (relPath: string) => string;
}

export async function extractRoutesAndGuards(
  graph: WorkspaceGraph,
  jail: WorkspaceJail,
  codeParser: CodeParser,
  options: ExtractRoutesOptions = {},
): Promise<RoutesExtractionResult> {
  const parsedByPath = new Map<string, FileParseResult>(
    graph.parsed_files.map((pf) => [pf.path, pf]),
  );
  const resolver = new WorkspaceResolver(jail, graph.files);
  const barrelResolver = new BarrelExportResolver(
    parsedByPath,
    resolver,
    graph.import_aliases,
  );
  const aliasesByFile = new Map<string, Map<string, { imported_name: string; dst_path: string }>>();
  for (const alias of graph.import_aliases) {
    let map = aliasesByFile.get(alias.src_path);
    if (!map) {
      map = new Map();
      aliasesByFile.set(alias.src_path, map);
    }
    map.set(alias.local_name, {
      imported_name: alias.imported_name,
      dst_path: alias.dst_path,
    });
  }

  const entryPoints: RouteEntryPoint[] = [];
  const nextMiddlewares: NextMiddlewareRecord[] = [];
  const warnings: MapWarning[] = [];

  const unresSpecsByFile = new Map<string, Set<string>>();
  for (const u of graph.unresolved_imports) {
    let set = unresSpecsByFile.get(u.src_path);
    if (!set) {
      set = new Set();
      unresSpecsByFile.set(u.src_path, set);
    }
    set.add(u.specifier);
  }
  const unresolvedLocalsByFile = new Map<string, Set<string>>();
  const unresolvedReexportsByFile = new Map<string, Set<string>>();
  for (const pf of graph.parsed_files) {
    const specs = unresSpecsByFile.get(pf.path);
    if (!specs || specs.size === 0) continue;
    const locals = new Set<string>();
    const reexps = new Set<string>();
    for (const imp of pf.imports) {
      if (!imp.specifier || !specs.has(imp.specifier)) continue;
      if (imp.local_name) locals.add(imp.local_name);
      if (imp.imported_name && imp.imported_name !== "*") {
        locals.add(imp.imported_name);
      }
      if (
        imp.kind === "reexport_named" ||
        imp.kind === "export_all" ||
        imp.kind === "export_namespace"
      ) {
        reexps.add(imp.local_name ?? imp.imported_name ?? "*");
      }
    }
    if (locals.size > 0) unresolvedLocalsByFile.set(pf.path, locals);
    if (reexps.size > 0) unresolvedReexportsByFile.set(pf.path, reexps);
  }

  function classifyUnrecognizedWrappers(
    filePath: string,
    wrappers: readonly string[],
  ): "unresolved_import" | "dynamic_wrapper_or_middleware" | undefined {
    if (wrappers.length === 0) return undefined;
    const unresLocals = unresolvedLocalsByFile.get(filePath);
    for (const w of wrappers) {
      const base = w.split(/[.([]/)[0]?.trim() ?? "";
      if (base && unresLocals?.has(base)) {
        return "unresolved_import";
      }
    }
    return "dynamic_wrapper_or_middleware";
  }

  // Per-file JS/TS export index for Next.js App Router re-export resolution (E1-05)
  interface JsLocalHandlerDef {
    symbolId: string;
    guards: string[];
    validators: string[];
    bodyMode: HttpBodyMode;
    startLine: number;
    unresolvedReason?: "unresolved_import" | "dynamic_wrapper_or_middleware";
  }

  interface JsExportHop {
    targetFile: string;
    targetExport: string;
    viaDefaultObjProp?: boolean;
    startLine: number;
  }

  interface JsFileExportIndex {
    filePath: string;
    localDefs: Map<string, JsLocalHandlerDef>;
    defaultObjProps: Map<string, JsLocalHandlerDef>;
    hops: Map<string, JsExportHop>;
    exportAllTargets: Array<{ targetFile: string; startLine: number }>;
    explicitExports: Map<string, { startLine: number; symbolId: string | null }>;
  }

  const jsFileExports = new Map<string, JsFileExportIndex>();
  const nextAppRouteFiles: Array<{ pf: FileParseResult; routePath: string }> = [];

  function unwrapTsExpr(node: Node | null): Node | null {
    let cur = node;
    while (cur) {
      if (
        cur.type === "parenthesized_expression" ||
        cur.type === "as_expression" ||
        cur.type === "satisfies_expression" ||
        cur.type === "type_assertion" ||
        cur.type === "non_null_expression"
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

  function resolveJsSpecifierToFile(
    srcFile: string,
    language: SupportedLanguage,
    specifier: string,
    startLine: number,
  ): string | null {
    const res = resolver.resolveImport(srcFile, language, {
      specifier,
      is_dynamic: false,
      kind: "reexport_named",
      imported_name: null,
      local_name: null,
      is_type_only: false,
      start_line: startLine,
      start_col: 0,
    });
    return res.status === "resolved" ? res.aliasTarget : null;
  }

  // Cross-file Express/Fastify router registry: `${filePath}::${exportKey}` -> JsRouterInfo
  const jsRoutersByKey = new Map<string, JsRouterInfo>();
  const jsRoutersByFileVar = new Map<string, JsRouterInfo>();
  const allJsRouters: JsRouterInfo[] = [];

  // Cross-file Python FastAPI/Flask router registry
  const pyRoutersByFileVar = new Map<string, PyRouterInfo>();
  const allPyRouters: PyRouterInfo[] = [];

  // Django view guards & validators indexed by `${filePath}::${symbolName}`
  const pySymbolGuards = new Map<string, string[]>();
  const pySymbolValidators = new Map<string, string[]>();
  const djangoPendingUrls: Array<{
    filePath: string;
    prefix: string;
    routePath: string;
    handlerExpr: string;
    startLine: number;
  }> = [];

  // Cache AST symbol nodes per file for handler resolution
  const jsValidatorVarsByFile = new Map<string, Set<string>>();

  function resolveHandlerSymbolId(
    filePath: string,
    exprNode: Node,
    language: SupportedLanguage,
  ): string {
    const pf = parsedByPath.get(filePath);
    if (exprNode.type === "identifier") {
      const name = exprNode.text;
      const localSym = pf?.symbols.find((s) => s.qualified_name === name || s.name === name);
      if (localSym) return localSym.symbol_id;

      const alias = aliasesByFile.get(filePath)?.get(name);
      if (alias) {
        const exportsMap = barrelResolver.getFlattenedExports(alias.dst_path);
        const lookup = alias.imported_name === "*" ? "default" : alias.imported_name;
        const target = exportsMap.get(lookup)?.target;
        if (target) return target.symbol_id;
      }
      return `${filePath}::${name}`;
    }

    if (
      exprNode.type === "member_expression" ||
      exprNode.type === "attribute" ||
      exprNode.type === "selector_expression"
    ) {
      const obj =
        exprNode.childForFieldName("object") ?? exprNode.childForFieldName("operand");
      const prop =
        exprNode.childForFieldName("property") ??
        exprNode.childForFieldName("attribute") ??
        exprNode.childForFieldName("field");
      if (obj && prop) {
        const alias = aliasesByFile.get(filePath)?.get(obj.text);
        if (alias) {
          if (language === "go") {
            const goFiles = alias.dst_path.endsWith(".go")
              ? [alias.dst_path]
              : resolver.getGoFilesInPackage(alias.dst_path);
            for (const gf of goFiles) {
              const gpf = parsedByPath.get(gf);
              const found = gpf?.symbols.find((s) => s.name === prop.text);
              if (found) return found.symbol_id;
            }
          } else {
            const exportsMap = barrelResolver.getFlattenedExports(alias.dst_path);
            const target = exportsMap.get(prop.text)?.target;
            if (target) return target.symbol_id;
          }
        }
        const localMember = pf?.symbols.find(
          (s) => s.qualified_name === `${obj.text}.${prop.text}`,
        );
        if (localMember) return localMember.symbol_id;
      }
    }

    if (exprNode.type === "call_expression" && language === "python") {
      // Django ClassView.as_view()
      const fn = exprNode.childForFieldName("function");
      if (fn?.type === "attribute" && fn.childForFieldName("attribute")?.text === "as_view") {
        const clsObj = fn.childForFieldName("object");
        if (clsObj) return resolveHandlerSymbolId(filePath, clsObj, language);
      }
    }

    return `${filePath}::<anonymous>@L${exprNode.startPosition.row + 1}`;
  }

  const readSourceText =
    options.readSource ??
    ((relPath: string) =>
      fs.readFileSync(jail.assertExistingInsideJail(relPath), "utf8"));

  // Pass 1: Parse each code file AST once and extract framework constructs
  for (const pf of graph.parsed_files) {
    const source = readSourceText(pf.path);

    await codeParser.withParsedAst(source, pf.language, (parsed) => {
      const root = parsed.tree.rootNode;

      if (
        pf.language === "typescript" ||
        pf.language === "tsx" ||
        pf.language === "javascript"
      ) {
        const pass1Ast = collectJsTsPass1Ast(root);
        const validatorVars = pass1Ast.validatorVars;
        jsValidatorVarsByFile.set(pf.path, validatorVars);

        // --- Next.js proxy.{ts,...} and middleware.{ts,...} ---
        const nextMwKind = getNextMiddlewareKind(pf.path);
        if (nextMwKind) {
          const matchers = extractNextConfigMatchers(root);
          const exportedSym =
            pf.symbols.find(
              (s) =>
                s.exported &&
                (s.name === nextMwKind || s.name === "default"),
            ) ?? pf.symbols.find((s) => s.exported);
          nextMiddlewares.push({
            kind: nextMwKind,
            file_path: pf.path,
            matchers,
            exported_symbol_id: exportedSym?.symbol_id ?? null,
          });
        }

        // --- Index JS/TS exports for Next.js App Router & re-export resolution (E1-05) ---
        {
          const fileIdx: JsFileExportIndex = {
            filePath: pf.path,
            localDefs: new Map(),
            defaultObjProps: new Map(),
            hops: new Map(),
            exportAllTargets: [],
            explicitExports: new Map(),
          };
          jsFileExports.set(pf.path, fileIdx);

          const expSymbolByExportedName = new Map<string, string>();
          for (const exp of pf.exports) {
            if (exp.exported_name && exp.symbol_id) {
              expSymbolByExportedName.set(exp.exported_name, exp.symbol_id);
            }
          }

          // Top-level local variable initializers for resolving `const P = mod.POST; export { P as POST }`
          const topLevelVarInit = new Map<string, Node>();
          const topLevelFnDecl = new Map<string, Node>();
          for (const child of root.namedChildren) {
            if (!child) continue;
            const targetStmt =
              child.type === "export_statement"
                ? (child.childForFieldName("declaration") ?? null)
                : child;
            if (!targetStmt) continue;
            if (
              targetStmt.type === "function_declaration" ||
              targetStmt.type === "generator_function_declaration"
            ) {
              const fnName = targetStmt.childForFieldName("name")?.text;
              if (fnName) topLevelFnDecl.set(fnName, targetStmt);
            } else if (
              targetStmt.type === "lexical_declaration" ||
              targetStmt.type === "variable_declaration"
            ) {
              for (const vd of targetStmt.namedChildren) {
                if (!vd || vd.type !== "variable_declarator") continue;
                const vn = vd.childForFieldName("name");
                const vv = vd.childForFieldName("value");
                if (vn?.type === "identifier" && vv) {
                  topLevelVarInit.set(vn.text, vv);
                }
              }
            }
          }

          const findLocalSymId = (name: string): string => {
            const sym = pf.symbols.find(
              (s) => s.qualified_name === name || s.name === name,
            );
            return sym?.symbol_id ?? `${pf.path}::${name}`;
          };

          const inspectHandlerDef = (
            exprOrDecl: Node,
            exportedName: string,
            localName: string | null,
            startLine: number,
          ): JsLocalHandlerDef => {
            const guards = new Set<string>();
            const validators = new Set<string>();
            let bodyMode: HttpBodyMode = "none";
            let symbolId =
              expSymbolByExportedName.get(exportedName) ??
              (localName ? findLocalSymId(localName) : `${pf.path}::${exportedName}`);

            let unresolvedReason:
              | "unresolved_import"
              | "dynamic_wrapper_or_middleware"
              | undefined;

            const pfUnresolvedLocals = unresolvedLocalsByFile.get(pf.path);
            if (
              exprOrDecl.type === "function_declaration" ||
              exprOrDecl.type === "generator_function_declaration"
            ) {
              for (const g of extractBodyGuardsFromNode(exprOrDecl, pf.language, pfUnresolvedLocals)) {
                guards.add(g);
              }
              for (const v of extractValidatorsFromNode(exprOrDecl, pf.language, validatorVars, new Set())) {
                validators.add(v);
              }
              bodyMode = detectNextBodyModeFromNode(exprOrDecl);
            } else {
              const unwrapped = unwrapGuardWrappers(exprOrDecl, validatorVars, pfUnresolvedLocals);
              for (const g of unwrapped.guards) guards.add(g);
              for (const v of unwrapped.validators) validators.add(v);
              unresolvedReason = classifyUnrecognizedWrappers(
                pf.path,
                unwrapped.unrecognizedWrappers,
              );
              for (const g of extractBodyGuardsFromNode(unwrapped.innerNode, pf.language, pfUnresolvedLocals)) {
                guards.add(g);
              }
              for (const v of extractValidatorsFromNode(unwrapped.innerNode, pf.language, validatorVars, new Set())) {
                validators.add(v);
              }
              bodyMode = detectNextBodyModeFromNode(unwrapped.innerNode);

              if (unwrapped.innerNode.type === "identifier") {
                const innerName = unwrapped.innerNode.text;
                if (pfUnresolvedLocals?.has(innerName)) {
                  unresolvedReason = "unresolved_import";
                }
                const localFn = topLevelFnDecl.get(innerName) ?? findLocalFunctionDecl(root, innerName);
                if (localFn) {
                  for (const g of extractBodyGuardsFromNode(localFn, pf.language, pfUnresolvedLocals)) {
                    guards.add(g);
                  }
                  for (const v of extractValidatorsFromNode(localFn, pf.language, validatorVars, new Set())) {
                    validators.add(v);
                  }
                  if (bodyMode === "none") {
                    bodyMode = detectNextBodyModeFromNode(localFn);
                  }
                  if (!expSymbolByExportedName.has(exportedName)) {
                    symbolId = findLocalSymId(innerName);
                  }
                } else if (!expSymbolByExportedName.has(exportedName)) {
                  symbolId = resolveHandlerSymbolId(pf.path, unwrapped.innerNode, pf.language);
                }
              }
            }

            return {
              symbolId,
              guards: sortUtf8([...guards]),
              validators: sortUtf8([...validators]),
              bodyMode,
              startLine,
              ...(unresolvedReason ? { unresolvedReason } : {}),
            };
          };

          const resolveExprToHop = (
            expr: Node,
            startLine: number,
            seenVars: Set<string> = new Set(),
          ): JsExportHop | null => {
            const unwrapped = unwrapTsExpr(expr);
            if (!unwrapped) return null;

            if (unwrapped.type === "identifier") {
              const idName = unwrapped.text;
              const alias = aliasesByFile.get(pf.path)?.get(idName);
              if (alias && alias.imported_name !== "*") {
                return {
                  targetFile: alias.dst_path,
                  targetExport: alias.imported_name,
                  startLine,
                };
              }
              if (!seenVars.has(idName)) {
                const localInit = topLevelVarInit.get(idName);
                if (localInit) {
                  const nextSeen = new Set(seenVars);
                  nextSeen.add(idName);
                  return resolveExprToHop(localInit, startLine, nextSeen);
                }
              }
              return null;
            }

            if (unwrapped.type === "member_expression") {
              const obj = unwrapTsExpr(unwrapped.childForFieldName("object"));
              const prop = unwrapped.childForFieldName("property");
              if (!obj || !prop) return null;
              const propName = prop.text;

              if (obj.type === "identifier") {
                const alias = aliasesByFile.get(pf.path)?.get(obj.text);
                if (alias) {
                  if (alias.imported_name === "*") {
                    return {
                      targetFile: alias.dst_path,
                      targetExport: propName,
                      startLine,
                    };
                  }
                  if (alias.imported_name === "default") {
                    return {
                      targetFile: alias.dst_path,
                      targetExport: propName,
                      viaDefaultObjProp: true,
                      startLine,
                    };
                  }
                }
              } else if (obj.type === "call_expression") {
                const reqFn = obj.childForFieldName("function")?.text;
                const reqArgs = obj.childForFieldName("arguments");
                if (reqFn === "require" && reqArgs) {
                  const firstArg = reqArgs.namedChildren.find((c): c is Node => c !== null);
                  const spec = firstArg ? unquoteAstString(firstArg) : null;
                  if (spec) {
                    const targetFile = resolveJsSpecifierToFile(
                      pf.path,
                      pf.language,
                      spec,
                      startLine,
                    );
                    if (targetFile) {
                      return {
                        targetFile,
                        targetExport: propName,
                        viaDefaultObjProp: true,
                        startLine,
                      };
                    }
                  }
                }
              }
            }

            return null;
          };

          const indexDefaultObjectProps = (objNode: Node, defaultLine: number): void => {
            for (const prop of objNode.namedChildren) {
              if (!prop) continue;
              if (prop.type === "pair") {
                const k = prop.childForFieldName("key");
                const v = prop.childForFieldName("value");
                if (!k || !v) continue;
                const keyName =
                  k.type === "string" ? unquoteAstString(k) : k.text;
                if (!keyName) continue;
                const propLine = prop.startPosition.row + 1;
                const uv = unwrapTsExpr(v);
                if (uv?.type === "identifier") {
                  const localFn =
                    topLevelFnDecl.get(uv.text) ??
                    findLocalFunctionDecl(root, uv.text) ??
                    topLevelVarInit.get(uv.text);
                  if (localFn) {
                    fileIdx.defaultObjProps.set(
                      keyName,
                      inspectHandlerDef(localFn, keyName, uv.text, propLine),
                    );
                    continue;
                  }
                }
                fileIdx.defaultObjProps.set(
                  keyName,
                  inspectHandlerDef(v, keyName, null, propLine),
                );
              } else if (prop.type === "shorthand_property_identifier") {
                const keyName = prop.text;
                const propLine = prop.startPosition.row + 1;
                const localFn =
                  topLevelFnDecl.get(keyName) ??
                  findLocalFunctionDecl(root, keyName) ??
                  topLevelVarInit.get(keyName);
                if (localFn) {
                  fileIdx.defaultObjProps.set(
                    keyName,
                    inspectHandlerDef(localFn, keyName, keyName, propLine),
                  );
                }
              } else if (prop.type === "method_definition") {
                const keyName = prop.childForFieldName("name")?.text;
                if (keyName) {
                  fileIdx.defaultObjProps.set(
                    keyName,
                    inspectHandlerDef(prop, keyName, keyName, prop.startPosition.row + 1),
                  );
                }
              }
            }
            void defaultLine;
          };

          for (const stmt of root.namedChildren) {
            if (!stmt || stmt.type !== "export_statement") continue;
            const stmtLine = stmt.startPosition.row + 1;
            const sourceNode = stmt.childForFieldName("source");
            const sourceSpec = sourceNode ? unquoteAstString(sourceNode) : null;
            const isDefault = stmt.children.some((c) => c && !c.isNamed && c.text === "default");
            const exportClause = stmt.namedChildren.find(
              (c): c is Node => c !== null && c.type === "export_clause",
            );
            const nsExport = stmt.namedChildren.find(
              (c): c is Node => c !== null && c.type === "namespace_export",
            );
            const decl = stmt.childForFieldName("declaration");
            const valNode = stmt.childForFieldName("value");

            if (sourceSpec !== null) {
              const targetFile = resolveJsSpecifierToFile(
                pf.path,
                pf.language,
                sourceSpec,
                stmtLine,
              );
              if (exportClause) {
                for (const spec of exportClause.namedChildren) {
                  if (!spec || spec.type !== "export_specifier") continue;
                  const origName = spec.childForFieldName("name")?.text;
                  const aliasName = spec.childForFieldName("alias")?.text;
                  const exportedName = aliasName ?? origName;
                  if (!origName || !exportedName) continue;
                  const specLine = spec.startPosition.row + 1;
                  fileIdx.explicitExports.set(exportedName, {
                    startLine: specLine,
                    symbolId: null,
                  });
                  if (targetFile) {
                    fileIdx.hops.set(exportedName, {
                      targetFile,
                      targetExport: origName,
                      startLine: specLine,
                    });
                  }
                }
              } else if (
                !nsExport &&
                stmt.children.some((c) => c && !c.isNamed && c.text === "*")
              ) {
                if (targetFile) {
                  fileIdx.exportAllTargets.push({ targetFile, startLine: stmtLine });
                }
              }
              continue;
            }

            if (exportClause) {
              for (const spec of exportClause.namedChildren) {
                if (!spec || spec.type !== "export_specifier") continue;
                const localName = spec.childForFieldName("name")?.text;
                const aliasName = spec.childForFieldName("alias")?.text;
                const exportedName = aliasName ?? localName;
                if (!localName || !exportedName) continue;
                const specLine = spec.startPosition.row + 1;
                fileIdx.explicitExports.set(exportedName, {
                  startLine: specLine,
                  symbolId: expSymbolByExportedName.get(exportedName) ?? null,
                });

                const localFn = topLevelFnDecl.get(localName);
                if (localFn) {
                  fileIdx.localDefs.set(
                    exportedName,
                    inspectHandlerDef(localFn, exportedName, localName, specLine),
                  );
                  continue;
                }
                const localVar = topLevelVarInit.get(localName);
                if (localVar) {
                  const unwrappedVar = unwrapGuardWrappers(
                    localVar,
                    validatorVars,
                    unresolvedLocalsByFile.get(pf.path),
                  );
                  const hop =
                    unwrappedVar.guards.length === 0 && unwrappedVar.validators.length === 0
                      ? resolveExprToHop(localVar, specLine)
                      : null;
                  if (hop) {
                    fileIdx.hops.set(exportedName, hop);
                  } else {
                    fileIdx.localDefs.set(
                      exportedName,
                      inspectHandlerDef(localVar, exportedName, localName, specLine),
                    );
                  }
                  continue;
                }
                const alias = aliasesByFile.get(pf.path)?.get(localName);
                if (alias && alias.imported_name !== "*") {
                  fileIdx.hops.set(exportedName, {
                    targetFile: alias.dst_path,
                    targetExport: alias.imported_name,
                    startLine: specLine,
                  });
                }
              }
              continue;
            }

            if (decl) {
              if (
                decl.type === "function_declaration" ||
                decl.type === "generator_function_declaration"
              ) {
                const fnName = decl.childForFieldName("name")?.text;
                const exportedName = isDefault ? "default" : fnName;
                if (exportedName) {
                  const dLine = decl.startPosition.row + 1;
                  fileIdx.explicitExports.set(exportedName, {
                    startLine: dLine,
                    symbolId: expSymbolByExportedName.get(exportedName) ?? null,
                  });
                  fileIdx.localDefs.set(
                    exportedName,
                    inspectHandlerDef(decl, exportedName, fnName ?? null, dLine),
                  );
                }
              } else if (
                decl.type === "lexical_declaration" ||
                decl.type === "variable_declaration"
              ) {
                for (const vd of decl.namedChildren) {
                  if (!vd || vd.type !== "variable_declarator") continue;
                  const nameNode = vd.childForFieldName("name");
                  const val = vd.childForFieldName("value");
                  if (!nameNode || nameNode.type !== "identifier" || !val) continue;
                  const exportedName = nameNode.text;
                  const vdLine = vd.startPosition.row + 1;
                  fileIdx.explicitExports.set(exportedName, {
                    startLine: vdLine,
                    symbolId: expSymbolByExportedName.get(exportedName) ?? null,
                  });
                  const unwrapped = unwrapGuardWrappers(
                    val,
                    validatorVars,
                    unresolvedLocalsByFile.get(pf.path),
                  );
                  const hop =
                    unwrapped.guards.length === 0 && unwrapped.validators.length === 0
                      ? resolveExprToHop(val, vdLine)
                      : null;
                  if (hop) {
                    fileIdx.hops.set(exportedName, hop);
                  } else {
                    fileIdx.localDefs.set(
                      exportedName,
                      inspectHandlerDef(val, exportedName, exportedName, vdLine),
                    );
                  }
                }
              }
              continue;
            }

            if (isDefault && valNode) {
              const uv = unwrapTsExpr(valNode);
              if (uv?.type === "object") {
                indexDefaultObjectProps(uv, stmtLine);
              } else if (uv) {
                const hop = resolveExprToHop(uv, stmtLine);
                if (hop) {
                  fileIdx.hops.set("default", hop);
                } else {
                  fileIdx.localDefs.set(
                    "default",
                    inspectHandlerDef(uv, "default", uv.type === "identifier" ? uv.text : null, stmtLine),
                  );
                }
              }
            }
          }

          // Also support CommonJS `module.exports = { POST: ... }` default object props
          for (const expObj of pass1Ast.moduleExportsObjects) {
            indexDefaultObjectProps(expObj.right, expObj.line);
          }

          // Record Next.js App Router route files for Pass 1.5 resolution
          const nextAppRoute = getNextAppRoutePath(pf.path);
          if (nextAppRoute !== null) {
            nextAppRouteFiles.push({ pf, routePath: nextAppRoute });
          }
        }

        // --- Next.js Pages Router: pages/api/** ---
        const nextPagesRoute = getNextPagesApiRoutePath(pf.path);
        if (nextPagesRoute !== null) {
          const defExp = pf.exports.find(
            (e) => e.kind === "default" || e.exported_name === "default",
          );
          if (defExp) {
            const bodyParserDisabled = extractPagesBodyParserDisabled(root);
            const guards = new Set<string>();
            const validators = new Set<string>();
            let handlerId = defExp.symbol_id ?? `${pf.path}::default`;
            let bodyMode: HttpBodyMode = bodyParserDisabled ? "raw" : "json";

            let pagesUnresolvedReason:
              | "unresolved_import"
              | "dynamic_wrapper_or_middleware"
              | undefined;

            for (const stmt of root.namedChildren) {
              if (!stmt || stmt.type !== "export_statement") continue;
              const isDef = stmt.children.some((c) => c && !c.isNamed && c.text === "default");
              if (!isDef) continue;
              const target =
                stmt.childForFieldName("declaration") ?? stmt.childForFieldName("value");
              if (!target) continue;
              const pagesUnresolvedLocals = unresolvedLocalsByFile.get(pf.path);
              const unwrapped = unwrapGuardWrappers(target, validatorVars, pagesUnresolvedLocals);
              for (const g of unwrapped.guards) guards.add(g);
              for (const v of unwrapped.validators) validators.add(v);
              pagesUnresolvedReason = classifyUnrecognizedWrappers(
                pf.path,
                unwrapped.unrecognizedWrappers,
              );
              for (const g of extractBodyGuardsFromNode(unwrapped.innerNode, pf.language, pagesUnresolvedLocals)) {
                guards.add(g);
              }
              for (const v of extractValidatorsFromNode(unwrapped.innerNode, pf.language, validatorVars, new Set())) {
                validators.add(v);
              }
              if (unwrapped.innerNode.type === "identifier") {
                if (pagesUnresolvedLocals?.has(unwrapped.innerNode.text)) {
                  pagesUnresolvedReason = "unresolved_import";
                }
                handlerId = resolveHandlerSymbolId(pf.path, unwrapped.innerNode, pf.language);
                // Also inspect the local function definition body if present in this file
                const localDecl = findLocalFunctionDecl(root, unwrapped.innerNode.text);
                if (localDecl) {
                  for (const g of extractBodyGuardsFromNode(localDecl, pf.language, pagesUnresolvedLocals)) {
                    guards.add(g);
                  }
                  for (const v of extractValidatorsFromNode(localDecl, pf.language, validatorVars, new Set())) {
                    validators.add(v);
                  }
                }
              }
              const detected = detectNextBodyModeFromNode(unwrapped.innerNode);
              if (detected !== "none") {
                bodyMode = bodyParserDisabled ? "raw" : detected;
              }
            }

            const sortedPagesGuards = sortUtf8([...guards]);
            entryPoints.push({
              route_id: `ANY ${nextPagesRoute}::${handlerId}`,
              framework: "nextjs_pages",
              method: "ANY",
              path: nextPagesRoute,
              file_path: pf.path,
              handler_symbol_id: handlerId,
              start_line: defExp.start_line,
              middlewares: [],
              guards: sortedPagesGuards,
              ...(sortedPagesGuards.length === 0 && pagesUnresolvedReason
                ? {
                    guard_status: "unresolved_dynamic",
                    guard_unresolved_reason: pagesUnresolvedReason,
                  }
                : {}),
              validators: sortUtf8([...validators]),
              body_mode: bodyMode,
            });
          }
        }

        // --- Next.js `"use server"` Server Actions ---
        const fileHasUseServer = hasUseServerDirective(root);
        const relNoExt = pf.path.replace(/\.[^.]+$/, "");
        const addedActionIds = new Set<string>();

        if (fileHasUseServer) {
          for (const sym of pf.symbols) {
            if (!sym.exported || sym.kind !== "function") continue;
            const fnNode = findLocalFunctionDecl(root, sym.name);
            const guards = fnNode ? extractBodyGuardsFromNode(fnNode, pf.language) : [];
            const validators = fnNode
              ? extractValidatorsFromNode(fnNode, pf.language, validatorVars, new Set())
              : [];
            const actionPath = `/${relNoExt}/${sym.name}`;
            const routeId = `ACTION ${actionPath}::${sym.symbol_id}`;
            if (!addedActionIds.has(routeId)) {
              addedActionIds.add(routeId);
              entryPoints.push({
                route_id: routeId,
                framework: "nextjs_server_action",
                method: "ACTION",
                path: actionPath,
                file_path: pf.path,
                handler_symbol_id: sym.symbol_id,
                start_line: sym.start_line,
                middlewares: [],
                guards,
                validators,
                body_mode: "none",
              });
            }
          }
        } else {
          // Check inline function-level `"use server"` directives
          for (const sym of pf.symbols) {
            if (sym.kind !== "function") continue;
            const fnNode = findLocalFunctionDecl(root, sym.name);
            if (!fnNode) continue;
            const bodyBlock = fnNode.childForFieldName("body");
            if (!bodyBlock || bodyBlock.type !== "statement_block") continue;
            if (!hasUseServerDirective(bodyBlock)) continue;

            const guards = extractBodyGuardsFromNode(fnNode, pf.language);
            const validators = extractValidatorsFromNode(
              fnNode,
              pf.language,
              validatorVars,
              new Set(),
            );
            const actionPath = `/${relNoExt}/${sym.name}`;
            const routeId = `ACTION ${actionPath}::${sym.symbol_id}`;
            if (!addedActionIds.has(routeId)) {
              addedActionIds.add(routeId);
              entryPoints.push({
                route_id: routeId,
                framework: "nextjs_server_action",
                method: "ACTION",
                path: actionPath,
                file_path: pf.path,
                handler_symbol_id: sym.symbol_id,
                start_line: sym.start_line,
                middlewares: [],
                guards,
                validators,
                body_mode: "none",
              });
            }
          }
        }

        // --- Express & Fastify router/app extraction ---
        const localRouters = new Map<string, JsRouterInfo>();
        const hasExpressImport = pf.imports.some((i) => i.specifier === "express");
        const hasFastifyImport = pf.imports.some((i) => i.specifier === "fastify");

        // Discover `const app = express()`, `const router = express.Router()`, `const app = fastify()`
        for (const decl of pass1Ast.expressFastifyDecls) {
          const fn = decl.fnText;
          if (
            fn === "express" ||
            fn === "express.Router" ||
            fn === "Router"
          ) {
            const info: JsRouterInfo = {
              filePath: pf.path,
              varName: decl.name,
              framework: "express",
              middlewares: [],
              mounts: [],
              routes: [],
            };
            localRouters.set(decl.name, info);
          } else if (fn === "fastify" || fn === "Fastify") {
            const info: JsRouterInfo = {
              filePath: pf.path,
              varName: decl.name,
              framework: "fastify",
              middlewares: [],
              mounts: [],
              routes: [],
            };
            localRouters.set(decl.name, info);
          }
        }

        // Also detect Fastify plugin functions: `export async function myRoutes(fastify, opts) { fastify.get(...) }`
        if (hasFastifyImport || root.text.includes(".register(")) {
          for (const fnNode of root.descendantsOfType([
            "function_declaration",
            "arrow_function",
            "function_expression",
          ])) {
            if (!fnNode) continue;
            const params = fnNode.childForFieldName("parameters");
            const firstParam = params?.namedChildren.find((c): c is Node => c !== null);
            const paramName =
              firstParam?.type === "identifier"
                ? firstParam.text
                : firstParam?.childForFieldName("pattern")?.text;
            if (paramName === "fastify" || paramName === "app" || paramName === "instance") {
              // Check if function name exists
              let fnName: string | null = null;
              if (fnNode.type === "function_declaration") {
                fnName = fnNode.childForFieldName("name")?.text ?? null;
              } else if (fnNode.parent?.type === "variable_declarator") {
                fnName = fnNode.parent.childForFieldName("name")?.text ?? null;
              }
              if (fnName && !localRouters.has(paramName)) {
                const info: JsRouterInfo = {
                  filePath: pf.path,
                  varName: fnName,
                  framework: "fastify",
                  middlewares: [],
                  mounts: [],
                  routes: [],
                };
                // Map parameter name within this plugin to its exported plugin name
                localRouters.set(paramName, info);
              }
            }
          }
        }

        // Inspect all call expressions on local routers/apps
        if (localRouters.size > 0 || hasExpressImport || hasFastifyImport) {
          const allCalls = root
            .descendantsOfType("call_expression")
            .filter((n): n is Node => n !== null);

          for (const call of allCalls) {
            const fn = call.childForFieldName("function");
            const argsNode = call.childForFieldName("arguments");
            if (!fn || fn.type !== "member_expression" || !argsNode) continue;

            const obj = fn.childForFieldName("object");
            const prop = fn.childForFieldName("property");
            if (!obj || !prop || obj.type !== "identifier") continue;

            const routerInfo = localRouters.get(obj.text);
            if (!routerInfo) continue;

            const args = argsNode.namedChildren.filter((c): c is Node => c !== null);
            const methodLower = prop.text.toLowerCase();

            if (methodLower === "use") {
              if (args.length === 0) continue;
              let idx = 0;
              let prefix = "";
              const firstStr = unquoteAstString(args[0]!);
              if (firstStr !== null) {
                prefix = firstStr;
                idx = 1;
              }

              const mwArgs = args.slice(idx);
              const fileUnresLocals = unresolvedLocalsByFile.get(pf.path);
              const parsedMws = mwArgs.map((arg) =>
                parseExpressMiddlewareArg(arg, validatorVars, fileUnresLocals, pf.language),
              );

              // Check if the last argument is a mounted child router (local or imported)
              const lastArg = mwArgs[mwArgs.length - 1];
              const lastIsRouterRef =
                lastArg?.type === "identifier" &&
                (localRouters.has(lastArg.text) ||
                  aliasesByFile.get(pf.path)?.has(lastArg.text)) &&
                !isGuardName(lastArg.text) &&
                detectBodyModeFromExpr(lastArg) === null;

              if (lastArg && lastIsRouterRef) {
                routerInfo.mounts.push({
                  prefix,
                  targetVarName: lastArg.text,
                  middlewares: parsedMws.slice(0, -1),
                });
              } else {
                routerInfo.middlewares.push(...parsedMws);
              }
            } else if (methodLower === "register" && routerInfo.framework === "fastify") {
              // Fastify: `app.register(plugin, { prefix: "/api/v1" })`
              const pluginArg = args[0];
              if (!pluginArg) continue;
              let prefix = "";
              const optsArg = args[1];
              if (optsArg?.type === "object") {
                for (const pair of optsArg.namedChildren) {
                  if (!pair || pair.type !== "pair") continue;
                  if (pair.childForFieldName("key")?.text === "prefix") {
                    const pVal = pair.childForFieldName("value");
                    const pStr = pVal ? unquoteAstString(pVal) : null;
                    if (pStr !== null) prefix = pStr;
                  }
                }
              }
              if (pluginArg.type === "identifier") {
                const bodyMode = detectBodyModeFromExpr(pluginArg);
                if (bodyMode) {
                  routerInfo.middlewares.push({
                    label: pluginArg.text,
                    isGuard: false,
                    bodyMode,
                    validators: [],
                  });
                } else {
                  routerInfo.mounts.push({
                    prefix,
                    targetVarName: pluginArg.text,
                    middlewares: [],
                  });
                }
              }
            } else if (HTTP_METHODS.has(methodLower)) {
              if (args.length < 2) continue;
              const routePath = unquoteAstString(args[0]!);
              if (routePath === null) continue;

              // Fastify supports `app.get("/path", { preHandler: [auth] }, handler)`
              const routeMws: ParsedJsMiddleware[] = [];
              const fileUnresLocals = unresolvedLocalsByFile.get(pf.path);

              for (let i = 1; i < args.length - 1; i++) {
                const mwNode = args[i]!;
                if (mwNode.type === "object" && routerInfo.framework === "fastify") {
                  for (const pair of mwNode.namedChildren) {
                    if (!pair || pair.type !== "pair") continue;
                    const k = pair.childForFieldName("key")?.text;
                    const v = pair.childForFieldName("value");
                    if ((k === "preHandler" || k === "onRequest") && v) {
                      const items =
                        v.type === "array"
                          ? v.namedChildren.filter((c): c is Node => c !== null)
                          : [v];
                      for (const item of items) {
                        routeMws.push(
                          parseExpressMiddlewareArg(
                            item,
                            validatorVars,
                            fileUnresLocals,
                            pf.language,
                          ),
                        );
                      }
                    }
                  }
                } else {
                  routeMws.push(
                    parseExpressMiddlewareArg(
                      mwNode,
                      validatorVars,
                      fileUnresLocals,
                      pf.language,
                    ),
                  );
                }
              }

              const handlerArg = args[args.length - 1]!;
              const unwrapped = unwrapGuardWrappers(handlerArg, validatorVars, fileUnresLocals);
              let handlerUnresolvedReason = classifyUnrecognizedWrappers(
                pf.path,
                unwrapped.unrecognizedWrappers,
              );
              if (
                unwrapped.innerNode.type === "identifier" &&
                fileUnresLocals?.has(unwrapped.innerNode.text)
              ) {
                handlerUnresolvedReason = "unresolved_import";
              }
              const handlerSymbolId = resolveHandlerSymbolId(
                pf.path,
                unwrapped.innerNode,
                pf.language,
              );
              const handlerGuards = new Set<string>(unwrapped.guards);
              const handlerValidators = new Set<string>(unwrapped.validators);

              if (
                unwrapped.innerNode.type === "arrow_function" ||
                unwrapped.innerNode.type === "function_expression"
              ) {
                for (const g of extractBodyGuardsFromNode(unwrapped.innerNode, pf.language, fileUnresLocals)) {
                  handlerGuards.add(g);
                }
                for (const v of extractValidatorsFromNode(
                  unwrapped.innerNode,
                  pf.language,
                  validatorVars,
                  new Set(),
                )) {
                  handlerValidators.add(v);
                }
              } else if (unwrapped.innerNode.type === "identifier") {
                const localDecl = findLocalFunctionDecl(root, unwrapped.innerNode.text);
                if (localDecl) {
                  for (const g of extractBodyGuardsFromNode(localDecl, pf.language, fileUnresLocals)) {
                    handlerGuards.add(g);
                  }
                  for (const v of extractValidatorsFromNode(
                    localDecl,
                    pf.language,
                    validatorVars,
                    new Set(),
                  )) {
                    handlerValidators.add(v);
                  }
                }
              }

              routerInfo.routes.push({
                method: methodLower.toUpperCase(),
                path: routePath,
                handlerSymbolId,
                handlerGuards: sortUtf8([...handlerGuards]),
                handlerValidators: sortUtf8([...handlerValidators]),
                ...(handlerUnresolvedReason ? { handlerUnresolvedReason } : {}),
                middlewares: routeMws,
                startLine: call.startPosition.row + 1,
              });
            }
          }

          // Register routers in cross-file registry
          const seenRouterObjects = new Set<JsRouterInfo>();
          for (const [varKey, rInfo] of localRouters.entries()) {
            jsRoutersByFileVar.set(`${pf.path}::${varKey}`, rInfo);
            if (!seenRouterObjects.has(rInfo)) {
              seenRouterObjects.add(rInfo);
              allJsRouters.push(rInfo);
            }
          }

          for (const exp of pf.exports) {
            if (exp.source !== null) continue;
            const localName = exp.local_name ?? exp.exported_name;
            if (!localName) continue;
            const rInfo =
              localRouters.get(localName) ??
              allJsRouters.find((r) => r.filePath === pf.path && r.varName === localName);
            if (rInfo && exp.exported_name) {
              jsRoutersByKey.set(`${pf.path}::${exp.exported_name}`, rInfo);
            }
          }
        }
      } else if (pf.language === "python") {
        const pydanticModels = collectPydanticModels(root);
        const localPyRouters = new Map<string, PyRouterInfo>();

        // Detect FastAPI(), APIRouter(...), Flask(), Blueprint(...)
        for (const assign of root.descendantsOfType("assignment")) {
          if (!assign) continue;
          const lhs = assign.childForFieldName("left");
          const rhs = assign.childForFieldName("right");
          if (!lhs || lhs.type !== "identifier" || !rhs) continue;

          if (lhs.text === "urlpatterns") {
            collectDjangoUrlPatterns(pf.path, "", rhs, djangoPendingUrls);
            continue;
          }

          if (rhs.type === "call") {
            const fnName = rhs.childForFieldName("function")?.text ?? "";
            if (fnName === "FastAPI" || fnName === "APIRouter") {
              const args = rhs.childForFieldName("arguments");
              const prefix = extractPythonKwargString(args, "prefix") ?? "";
              const guards = extractPythonDependenciesKwarg(args);
              const info: PyRouterInfo = {
                filePath: pf.path,
                varName: lhs.text,
                framework: "fastapi",
                prefix,
                guards,
                mounts: [],
                routes: [],
              };
              localPyRouters.set(lhs.text, info);
              pyRoutersByFileVar.set(`${pf.path}::${lhs.text}`, info);
              allPyRouters.push(info);
            } else if (fnName === "Flask" || fnName === "Blueprint") {
              const args = rhs.childForFieldName("arguments");
              const prefix = extractPythonKwargString(args, "url_prefix") ?? "";
              const info: PyRouterInfo = {
                filePath: pf.path,
                varName: lhs.text,
                framework: "flask",
                prefix,
                guards: [],
                mounts: [],
                routes: [],
              };
              localPyRouters.set(lhs.text, info);
              pyRoutersByFileVar.set(`${pf.path}::${lhs.text}`, info);
              allPyRouters.push(info);
            }
          }
        }

        // Detect `app.include_router(router, prefix="/api", dependencies=[...])` & `app.register_blueprint(bp, url_prefix="/api")`
        for (const call of root.descendantsOfType("call")) {
          if (!call) continue;
          const fn = call.childForFieldName("function");
          const args = call.childForFieldName("arguments");
          if (!fn || fn.type !== "attribute" || !args) continue;
          const obj = fn.childForFieldName("object")?.text;
          const attr = fn.childForFieldName("attribute")?.text;
          if (!obj || !attr) continue;
          const parentRouter = localPyRouters.get(obj);
          if (!parentRouter) continue;

          if (attr === "include_router" || attr === "register_blueprint") {
            const firstPos = args.namedChildren.find(
              (c): c is Node => c !== null && c.type !== "keyword_argument",
            );
            if (!firstPos) continue;
            const prefix =
              extractPythonKwargString(args, attr === "include_router" ? "prefix" : "url_prefix") ??
              "";
            const guards = extractPythonDependenciesKwarg(args);
            parentRouter.mounts.push({
              targetExpr: firstPos.text,
              prefix,
              guards,
            });
          }
        }

        // Collect guards/validators for all Python classes (Django CBV permission_classes) and functions
        for (const cls of root.descendantsOfType("class_definition")) {
          if (!cls) continue;
          const clsName = cls.childForFieldName("name")?.text;
          if (!clsName) continue;
          const guards = new Set<string>();
          for (const assign of cls.descendantsOfType("assignment")) {
            if (!assign) continue;
            const l = assign.childForFieldName("left")?.text;
            const r = assign.childForFieldName("right");
            if ((l === "permission_classes" || l === "authentication_classes") && r) {
              for (const elem of r.namedChildren) {
                if (elem) guards.add(`${l}:${elem.text}`);
              }
            }
          }
          if (guards.size > 0) {
            pySymbolGuards.set(`${pf.path}::${clsName}`, sortUtf8([...guards]));
          }
        }

        // Inspect all Python functions for FastAPI/Flask route decorators and Django decorators
        for (const fnNode of root.descendantsOfType("function_definition")) {
          if (!fnNode) continue;
          const fnName = fnNode.childForFieldName("name")?.text;
          if (!fnName) continue;

          const sym = pf.symbols.find(
            (s) => s.name === fnName && s.start_line === fnNode.startPosition.row + 1,
          );
          const symId = sym?.symbol_id ?? `${pf.path}::${fnName}`;

          const decorators: Node[] = [];
          if (fnNode.parent?.type === "decorated_definition") {
            for (const c of fnNode.parent.namedChildren) {
              if (c && c.type === "decorator") decorators.push(c);
            }
          }

          const fnGuards = new Set<string>(extractBodyGuardsFromNode(fnNode, "python"));
          const fnValidators = new Set<string>(
            extractValidatorsFromNode(fnNode, "python", new Set(), pydanticModels),
          );

          const pendingDecoratedRoutes: Array<{
            routerName: string;
            method: string;
            routePath: string;
            framework: "fastapi" | "flask";
            decGuards: string[];
          }> = [];

          for (const dec of decorators) {
            const inner = dec.namedChildren.find((c): c is Node => c !== null);
            if (!inner) continue;

            if (inner.type === "identifier" && isGuardName(inner.text)) {
              fnGuards.add(inner.text);
              continue;
            }
            if (inner.type === "call") {
              const callFn = inner.childForFieldName("function");
              const callArgs = inner.childForFieldName("arguments");
              if (!callFn) continue;

              const callFnText = callFn.text;
              if (isGuardName(callFnText)) {
                fnGuards.add(callFnText);
                continue;
              }

              if (callFn.type === "attribute") {
                const objName = callFn.childForFieldName("object")?.text ?? "";
                const methodAttr = callFn.childForFieldName("attribute")?.text ?? "";
                const methodLower = methodAttr.toLowerCase();

                if (HTTP_METHODS.has(methodLower) || methodLower === "route" || methodLower === "api_route") {
                  const firstArg = callArgs?.namedChildren.find(
                    (c): c is Node => c !== null && c.type !== "keyword_argument",
                  );
                  const routePath = firstArg ? unquoteAstString(firstArg) : null;
                  if (routePath !== null) {
                    const decGuards = extractPythonDependenciesKwarg(callArgs);
                    const router = localPyRouters.get(objName);
                    const fw: "fastapi" | "flask" =
                      router?.framework ??
                      (methodLower === "route" ? "flask" : "fastapi");

                    if (methodLower === "route" || methodLower === "api_route") {
                      const methods = extractPythonMethodsKwarg(callArgs);
                      for (const m of methods.length > 0 ? methods : ["GET"]) {
                        pendingDecoratedRoutes.push({
                          routerName: objName,
                          method: m.toUpperCase(),
                          routePath,
                          framework: fw,
                          decGuards,
                        });
                      }
                    } else {
                      pendingDecoratedRoutes.push({
                        routerName: objName,
                        method: methodLower.toUpperCase(),
                        routePath,
                        framework: fw,
                        decGuards,
                      });
                    }
                  }
                }
              }
            }
          }

          if (fnGuards.size > 0) {
            pySymbolGuards.set(symId, sortUtf8([...fnGuards]));
          }
          if (fnValidators.size > 0) {
            pySymbolValidators.set(symId, sortUtf8([...fnValidators]));
          }

          for (const pr of pendingDecoratedRoutes) {
            const router = localPyRouters.get(pr.routerName);
            const mergedGuards = sortUtf8([...fnGuards, ...pr.decGuards]);
            const mergedValidators = sortUtf8([...fnValidators]);
            if (router) {
              router.routes.push({
                method: pr.method,
                path: pr.routePath,
                handlerSymbolId: symId,
                guards: mergedGuards,
                validators: mergedValidators,
                startLine: fnNode.startPosition.row + 1,
              });
            } else {
              const fullPath = joinRoutePath("", pr.routePath);
              entryPoints.push({
                route_id: `${pr.method} ${fullPath}::${symId}`,
                framework: pr.framework,
                method: pr.method,
                path: fullPath,
                file_path: pf.path,
                handler_symbol_id: symId,
                start_line: fnNode.startPosition.row + 1,
                middlewares: [],
                guards: mergedGuards,
                validators: mergedValidators,
                body_mode: pr.method === "GET" || pr.method === "HEAD" ? "none" : "json",
              });
            }
          }
        }
      } else if (pf.language === "go") {
        // --- Go `net/http` & Gin ---
        const ginGroups = new Map<
          string,
          { prefix: string; middlewares: string[]; guards: string[] }
        >();

        // Detect `r := gin.Default()`, `r := gin.New()`, `v1 := r.Group("/api/v1", authMw)`
        for (const decl of root.descendantsOfType([
          "short_var_declaration",
          "var_spec",
          "assignment_statement",
        ])) {
          if (!decl) continue;
          const lhs = decl.childForFieldName("left") ?? decl.childForFieldName("name");
          const rhs = decl.childForFieldName("right") ?? decl.childForFieldName("value");
          if (!lhs || !rhs) continue;

          const varName = lhs.text.trim();
          const callNode =
            rhs.type === "call_expression"
              ? rhs
              : rhs.namedChildren.find((c): c is Node => c !== null && c.type === "call_expression");
          if (!callNode) continue;

          const fn = callNode.childForFieldName("function");
          const argsNode = callNode.childForFieldName("arguments");
          if (!fn || fn.type !== "selector_expression") continue;

          const operand = fn.childForFieldName("operand")?.text ?? "";
          const field = fn.childForFieldName("field")?.text ?? "";

          if (operand === "gin" && (field === "Default" || field === "New")) {
            ginGroups.set(varName, { prefix: "", middlewares: [], guards: [] });
          } else if (field === "Group" && ginGroups.has(operand) && argsNode) {
            const parentGrp = ginGroups.get(operand)!;
            const args = argsNode.namedChildren.filter((c): c is Node => c !== null);
            const seg = args[0] ? (unquoteAstString(args[0]) ?? "") : "";
            const mws = args.slice(1).map((a) => extractMiddlewareLabel(a));
            const grds = mws.filter((m) => isGuardName(m));
            ginGroups.set(varName, {
              prefix: joinRoutePath(parentGrp.prefix, seg),
              middlewares: [...parentGrp.middlewares, ...mws],
              guards: [...parentGrp.guards, ...grds],
            });
          }
        }

        // Inspect all Go call expressions for `Use`, Gin routes, and `net/http` HandleFunc/Handle
        for (const call of root.descendantsOfType("call_expression")) {
          if (!call) continue;
          const fn = call.childForFieldName("function");
          const argsNode = call.childForFieldName("arguments");
          if (!fn || fn.type !== "selector_expression" || !argsNode) continue;

          const operand = fn.childForFieldName("operand")?.text ?? "";
          const field = fn.childForFieldName("field")?.text ?? "";
          const args = argsNode.namedChildren.filter((c): c is Node => c !== null);

          // Gin `.Use(...)`
          if (field === "Use" && ginGroups.has(operand)) {
            const grp = ginGroups.get(operand)!;
            for (const a of args) {
              const label = extractMiddlewareLabel(a);
              grp.middlewares.push(label);
              if (isGuardName(label)) grp.guards.push(label);
            }
            continue;
          }

          // Gin route registration: `v1.GET("/users", mw, handler)`
          const ginMethod = field.toLowerCase();
          if (ginGroups.has(operand) && HTTP_METHODS.has(ginMethod) && args.length >= 2) {
            const grp = ginGroups.get(operand)!;
            const seg = unquoteAstString(args[0]!);
            if (seg === null) continue;
            const fullPath = joinRoutePath(grp.prefix, seg);
            const routeMws = args.slice(1, -1).map((a) => extractMiddlewareLabel(a));
            const handlerArg = args[args.length - 1]!;
            const handlerId = resolveHandlerSymbolId(pf.path, handlerArg, "go");
            const method = ginMethod === "any" ? "ANY" : ginMethod.toUpperCase();
            const allMws = [...grp.middlewares, ...routeMws];
            const allGuards = sortUtf8([
              ...grp.guards,
              ...routeMws.filter((m) => isGuardName(m)),
            ]);

            entryPoints.push({
              route_id: `${method} ${fullPath}::${handlerId}`,
              framework: "go_gin",
              method,
              path: fullPath,
              file_path: pf.path,
              handler_symbol_id: handlerId,
              start_line: call.startPosition.row + 1,
              middlewares: allMws,
              guards: allGuards,
              validators: [],
              body_mode: "none",
            });
            continue;
          }

          // `net/http`: `http.HandleFunc("/health", handler)` / `mux.HandleFunc("POST /orders", handler)` / `http.Handle(...)`
          if ((field === "HandleFunc" || field === "Handle") && args.length >= 2) {
            const patternRaw = unquoteAstString(args[0]!);
            if (patternRaw === null) continue;

            // Support Go 1.22 ServeMux `"METHOD /path"` pattern
            let method = "ANY";
            let routePath = patternRaw;
            const spaceIdx = patternRaw.indexOf(" ");
            if (spaceIdx > 0) {
              const maybeMethod = patternRaw.slice(0, spaceIdx).trim().toUpperCase();
              const restPath = patternRaw.slice(spaceIdx + 1).trim();
              if (HTTP_METHODS.has(maybeMethod.toLowerCase())) {
                method = maybeMethod;
                routePath = restPath;
              }
            }
            const fullPath = joinRoutePath("", routePath);
            const unwrapped = unwrapGuardWrappers(args[1]!, new Set());
            const handlerId = resolveHandlerSymbolId(pf.path, unwrapped.innerNode, "go");

            entryPoints.push({
              route_id: `${method} ${fullPath}::${handlerId}`,
              framework: "go_net_http",
              method,
              path: fullPath,
              file_path: pf.path,
              handler_symbol_id: handlerId,
              start_line: call.startPosition.row + 1,
              middlewares: [...unwrapped.guards],
              guards: sortUtf8(unwrapped.guards),
              validators: [],
              body_mode: "none",
            });
          }
        }
      }
    });
  }

  // Pass 1.5: Resolve Next.js App Router handlers & re-export chains (E1-05)
  type ExportChainResult =
    | {
        kind: "resolved";
        def: JsLocalHandlerDef;
        definingFile: string;
        definingExport: string;
        hops: number;
      }
    | { kind: "cycle"; chain: string[] }
    | { kind: "unresolved"; hops: number };

  function resolveExportChain(
    filePath: string,
    exportName: string,
    viaDefaultObjProp: boolean,
    hops: number,
    visited: Set<string>,
    chain: string[],
  ): ExportChainResult {
    const key = `${filePath}::${exportName}`;
    if (visited.has(key)) {
      return { kind: "cycle", chain: [...chain, key] };
    }
    const idx = jsFileExports.get(filePath);
    if (!idx) {
      return { kind: "unresolved", hops };
    }

    const nextVisited = new Set(visited);
    nextVisited.add(key);
    const nextChain = [...chain, key];

    if (viaDefaultObjProp) {
      const propDef = idx.defaultObjProps.get(exportName);
      if (propDef) {
        return {
          kind: "resolved",
          def: propDef,
          definingFile: filePath,
          definingExport: exportName,
          hops,
        };
      }
    }

    const localDef = idx.localDefs.get(exportName);
    if (localDef) {
      return {
        kind: "resolved",
        def: localDef,
        definingFile: filePath,
        definingExport: exportName,
        hops,
      };
    }

    const hop = idx.hops.get(exportName);
    if (hop) {
      return resolveExportChain(
        hop.targetFile,
        hop.targetExport,
        hop.viaDefaultObjProp === true,
        hops + 1,
        nextVisited,
        nextChain,
      );
    }

    let seenCycle: string[] | null = null;
    for (const star of idx.exportAllTargets) {
      const sub = resolveExportChain(
        star.targetFile,
        exportName,
        false,
        hops + 1,
        nextVisited,
        nextChain,
      );
      if (sub.kind === "resolved") {
        return sub;
      }
      if (sub.kind === "cycle" && !seenCycle) {
        seenCycle = sub.chain;
      }
    }
    if (seenCycle) {
      return { kind: "cycle", chain: seenCycle };
    }

    return { kind: "unresolved", hops };
  }

  function collectStarExportedHttpMethods(
    filePath: string,
    visitedFiles: Set<string>,
    chain: string[],
    outMethods: Map<string, number>,
    starStartLine: number,
    originFile: string,
  ): void {
    if (visitedFiles.has(filePath)) {
      warnings.push({
        code: "reexport_cycle",
        file_path: originFile,
        line: starStartLine,
        message: `Circular wildcard route re-export detected: ${[...chain, filePath].join(" -> ")}`,
      });
      return;
    }
    const idx = jsFileExports.get(filePath);
    if (!idx) return;

    const nextVisited = new Set(visitedFiles);
    nextVisited.add(filePath);
    const nextChain = [...chain, filePath];

    for (const name of idx.explicitExports.keys()) {
      if (NEXT_APP_METHODS.has(name) && !outMethods.has(name)) {
        outMethods.set(name, starStartLine);
      }
    }
    for (const name of idx.localDefs.keys()) {
      if (NEXT_APP_METHODS.has(name) && !outMethods.has(name)) {
        outMethods.set(name, starStartLine);
      }
    }
    for (const name of idx.hops.keys()) {
      if (NEXT_APP_METHODS.has(name) && !outMethods.has(name)) {
        outMethods.set(name, starStartLine);
      }
    }
    for (const star of idx.exportAllTargets) {
      collectStarExportedHttpMethods(
        star.targetFile,
        nextVisited,
        nextChain,
        outMethods,
        starStartLine,
        originFile,
      );
    }
  }

  for (const { pf, routePath: nextAppRoute } of nextAppRouteFiles) {
    const fileIdx = jsFileExports.get(pf.path);
    if (!fileIdx) continue;

    // Candidate HTTP method exports on this route file: explicit exports + `export *`
    const candidateMethods = new Map<string, { startLine: number; fromStar: boolean }>();
    for (const [expName, meta] of fileIdx.explicitExports.entries()) {
      if (NEXT_APP_METHODS.has(expName)) {
        candidateMethods.set(expName, { startLine: meta.startLine, fromStar: false });
      }
    }
    for (const star of fileIdx.exportAllTargets) {
      const starMethods = new Map<string, number>();
      collectStarExportedHttpMethods(
        star.targetFile,
        new Set([pf.path]),
        [pf.path],
        starMethods,
        star.startLine,
        pf.path,
      );
      for (const [m, line] of starMethods.entries()) {
        if (!candidateMethods.has(m)) {
          candidateMethods.set(m, { startLine: line, fromStar: true });
        }
      }
    }

    const sortedMethods = sortUtf8([...candidateMethods.keys()]);
    for (const method of sortedMethods) {
      const meta = candidateMethods.get(method)!;
      const resolved = resolveExportChain(
        pf.path,
        method,
        false,
        0,
        new Set(),
        [],
      );

      if (resolved.kind === "resolved") {
        const isReexport = resolved.hops > 0;
        const handlerId = resolved.def.symbolId;
        const unresolvedReason = resolved.def.unresolvedReason;
        entryPoints.push({
          route_id: `${method} ${nextAppRoute}::${handlerId}`,
          framework: "nextjs_app",
          method,
          path: nextAppRoute,
          file_path: pf.path,
          handler_symbol_id: handlerId,
          start_line: meta.startLine,
          middlewares: [],
          guards: resolved.def.guards,
          ...(resolved.def.guards.length === 0 && unresolvedReason
            ? {
                guard_status: "unresolved_dynamic",
                guard_unresolved_reason: unresolvedReason,
              }
            : {}),
          validators: resolved.def.validators,
          body_mode: resolved.def.bodyMode,
          ...(isReexport
            ? {
                reexport_of: {
                  file: resolved.definingFile,
                  export: resolved.definingExport,
                },
              }
            : {}),
        });
      } else if (resolved.kind === "cycle") {
        warnings.push({
          code: "reexport_cycle",
          file_path: pf.path,
          line: meta.startLine,
          message: `Circular route re-export detected for ${method}: ${resolved.chain.join(" -> ")}`,
        });
      } else if (!meta.fromStar) {
        const expSymId = fileIdx.explicitExports.get(method)?.symbolId;
        const handlerId = expSymId ?? `${pf.path}::${method}`;
        const unresReexps = unresolvedReexportsByFile.get(pf.path);
        const unresLocals = unresolvedLocalsByFile.get(pf.path);
        const isUnresolvedImport =
          Boolean(unresReexps?.has(method) || unresReexps?.has("*")) ||
          Boolean(unresLocals?.has(method));
        entryPoints.push({
          route_id: `${method} ${nextAppRoute}::${handlerId}`,
          framework: "nextjs_app",
          method,
          path: nextAppRoute,
          file_path: pf.path,
          handler_symbol_id: handlerId,
          start_line: meta.startLine,
          middlewares: [],
          guards: [],
          ...(isUnresolvedImport
            ? {
                guard_status: "unresolved_dynamic",
                guard_unresolved_reason: "unresolved_import",
              }
            : {}),
          validators: [],
          body_mode: "none",
        });
      }
    }
  }

  // Pass 2: Resolve cross-file Express/Fastify mount chains
  const mountedJsRouters = new Set<JsRouterInfo>();

  function resolveMountedJsRouter(
    parentFile: string,
    targetVarName: string,
  ): JsRouterInfo | null {
    const localHit = jsRoutersByFileVar.get(`${parentFile}::${targetVarName}`);
    if (localHit) return localHit;

    const alias = aliasesByFile.get(parentFile)?.get(targetVarName);
    if (!alias) return null;

    const directHit = jsRoutersByKey.get(`${alias.dst_path}::${alias.imported_name}`);
    if (directHit) return directHit;

    // Fallback: single router exported from dst_path
    const dstRouters = allJsRouters.filter((r) => r.filePath === alias.dst_path);
    if (dstRouters.length === 1) return dstRouters[0]!;
    return null;
  }

  for (const router of allJsRouters) {
    for (const m of router.mounts) {
      const child = resolveMountedJsRouter(router.filePath, m.targetVarName);
      if (child) mountedJsRouters.add(child);
    }
  }

  function emitJsRouterTree(
    router: JsRouterInfo,
    accumPrefix: string,
    accumMws: readonly ParsedJsMiddleware[],
    visited: Set<JsRouterInfo>,
  ): void {
    if (visited.has(router)) return;
    const nextVisited = new Set(visited);
    nextVisited.add(router);

    const combinedMws = [...accumMws, ...router.middlewares];

    for (const rt of router.routes) {
      const fullPath = joinRoutePath(accumPrefix, rt.path);
      const routeAllMws = [...combinedMws, ...rt.middlewares];
      const handlerId = rt.handlerSymbolId;

      let bodyMode: HttpBodyMode = "none";
      for (const mw of routeAllMws) {
        if (mw.bodyMode) bodyMode = mw.bodyMode;
      }

      const guards = new Set<string>(rt.handlerGuards);
      const validators = new Set<string>(rt.handlerValidators);
      let unresolvedReason: "unresolved_import" | "dynamic_wrapper_or_middleware" | undefined =
        rt.handlerUnresolvedReason;
      for (const mw of routeAllMws) {
        if (mw.isGuard) guards.add(mw.label);
        for (const ig of mw.inlineGuards ?? []) guards.add(ig);
        for (const v of mw.validators) validators.add(v);
        if (mw.unresolvedReason) {
          if (
            unresolvedReason === undefined ||
            mw.unresolvedReason === "unresolved_import"
          ) {
            unresolvedReason = mw.unresolvedReason;
          }
        }
      }

      const sortedGuards = sortUtf8([...guards]);
      entryPoints.push({
        route_id: `${rt.method} ${fullPath}::${handlerId}`,
        framework: router.framework,
        method: rt.method,
        path: fullPath,
        file_path: router.filePath,
        handler_symbol_id: handlerId,
        start_line: rt.startLine,
        middlewares: routeAllMws.map((m) => m.label),
        guards: sortedGuards,
        ...(sortedGuards.length === 0 && unresolvedReason
          ? {
              guard_status: "unresolved_dynamic",
              guard_unresolved_reason: unresolvedReason,
            }
          : {}),
        validators: sortUtf8([...validators]),
        body_mode: bodyMode,
      });
    }

    for (const mount of router.mounts) {
      const child = resolveMountedJsRouter(router.filePath, mount.targetVarName);
      if (!child) continue;
      emitJsRouterTree(
        child,
        joinRoutePath(accumPrefix, mount.prefix),
        [...combinedMws, ...mount.middlewares],
        nextVisited,
      );
    }
  }

  for (const router of allJsRouters) {
    if (!mountedJsRouters.has(router)) {
      emitJsRouterTree(router, "", [], new Set());
    }
  }

  // Pass 3: Resolve cross-file FastAPI / Flask router mounts (`include_router` / `register_blueprint`)
  const mountedPyRouters = new Set<PyRouterInfo>();

  function resolveMountedPyRouter(
    parentFile: string,
    targetExpr: string,
  ): PyRouterInfo | null {
    const localHit = pyRoutersByFileVar.get(`${parentFile}::${targetExpr}`);
    if (localHit) return localHit;

    // Handle `users_router` or `users.router`
    const dotIdx = targetExpr.indexOf(".");
    if (dotIdx > 0) {
      const modAlias = targetExpr.slice(0, dotIdx);
      const attrName = targetExpr.slice(dotIdx + 1);
      const alias = aliasesByFile.get(parentFile)?.get(modAlias);
      if (alias) {
        return pyRoutersByFileVar.get(`${alias.dst_path}::${attrName}`) ?? null;
      }
    } else {
      const alias = aliasesByFile.get(parentFile)?.get(targetExpr);
      if (alias) {
        return (
          pyRoutersByFileVar.get(`${alias.dst_path}::${alias.imported_name}`) ??
          allPyRouters.find((r) => r.filePath === alias.dst_path) ??
          null
        );
      }
    }
    return null;
  }

  for (const r of allPyRouters) {
    for (const m of r.mounts) {
      const child = resolveMountedPyRouter(r.filePath, m.targetExpr);
      if (child) mountedPyRouters.add(child);
    }
  }

  function emitPyRouterTree(
    router: PyRouterInfo,
    accumPrefix: string,
    accumGuards: readonly string[],
    visited: Set<PyRouterInfo>,
  ): void {
    if (visited.has(router)) return;
    const nextVisited = new Set(visited);
    nextVisited.add(router);

    const curPrefix = joinRoutePath(accumPrefix, router.prefix);
    const curGuards = [...accumGuards, ...router.guards];

    for (const rt of router.routes) {
      const fullPath = joinRoutePath(curPrefix, rt.path);
      entryPoints.push({
        route_id: `${rt.method} ${fullPath}::${rt.handlerSymbolId}`,
        framework: router.framework,
        method: rt.method,
        path: fullPath,
        file_path: router.filePath,
        handler_symbol_id: rt.handlerSymbolId,
        start_line: rt.startLine,
        middlewares: [],
        guards: sortUtf8([...curGuards, ...rt.guards]),
        validators: sortUtf8(rt.validators),
        body_mode: rt.method === "GET" || rt.method === "HEAD" ? "none" : "json",
      });
    }

    for (const m of router.mounts) {
      const child = resolveMountedPyRouter(router.filePath, m.targetExpr);
      if (!child) continue;
      emitPyRouterTree(
        child,
        joinRoutePath(curPrefix, m.prefix),
        [...curGuards, ...m.guards],
        nextVisited,
      );
    }
  }

  for (const r of allPyRouters) {
    if (!mountedPyRouters.has(r)) {
      emitPyRouterTree(r, "", [], new Set());
    }
  }

  // Pass 4: Emit Django urlpatterns routes with resolved view symbols & guards
  for (const dj of djangoPendingUrls) {
    let handlerId = `${dj.filePath}::${dj.handlerExpr}`;
    const cleanExpr = dj.handlerExpr.endsWith(".as_view()")
      ? dj.handlerExpr.slice(0, -".as_view()".length)
      : dj.handlerExpr;

    const dotIdx = cleanExpr.indexOf(".");
    if (dotIdx > 0) {
      const modAlias = cleanExpr.slice(0, dotIdx);
      const viewName = cleanExpr.slice(dotIdx + 1);
      const alias = aliasesByFile.get(dj.filePath)?.get(modAlias);
      if (alias) {
        const dstPf = parsedByPath.get(alias.dst_path);
        const targetSym = dstPf?.symbols.find((s) => s.name === viewName);
        handlerId = targetSym ? targetSym.symbol_id : `${alias.dst_path}::${viewName}`;
      }
    } else {
      const alias = aliasesByFile.get(dj.filePath)?.get(cleanExpr);
      if (alias) {
        const dstPf = parsedByPath.get(alias.dst_path);
        const targetSym = dstPf?.symbols.find(
          (s) => s.name === alias.imported_name || s.name === cleanExpr,
        );
        handlerId = targetSym
          ? targetSym.symbol_id
          : `${alias.dst_path}::${alias.imported_name}`;
      } else {
        const localPf = parsedByPath.get(dj.filePath);
        const localSym = localPf?.symbols.find((s) => s.name === cleanExpr);
        if (localSym) handlerId = localSym.symbol_id;
      }
    }

    const fullPath = joinRoutePath(dj.prefix, dj.routePath);
    entryPoints.push({
      route_id: `ANY ${fullPath}::${handlerId}`,
      framework: "django",
      method: "ANY",
      path: fullPath,
      file_path: dj.filePath,
      handler_symbol_id: handlerId,
      start_line: dj.startLine,
      middlewares: [],
      guards: pySymbolGuards.get(handlerId) ?? [],
      validators: pySymbolValidators.get(handlerId) ?? [],
      body_mode: "none",
    });
  }

  // Pass 5: Enrich every entry point's guards[] from direct & transitive call-graph
  // auth checks (cycle-safe `visited: Set<string>` over non-ambiguous `graph.call_graph` + `call_sites`)
  const outgoingCalls = new Map<string, string[]>();
  for (const edge of graph.call_graph) {
    if (edge.confidence === "ambiguous") continue;
    let list = outgoingCalls.get(edge.caller_symbol_id);
    if (!list) {
      list = [];
      outgoingCalls.set(edge.caller_symbol_id, list);
    }
    list.push(edge.callee_symbol_id);
  }

  const callSitesByEnclosing = new Map<string, string[]>();
  for (const pf of graph.parsed_files) {
    for (const cs of pf.call_sites) {
      if (!cs.enclosing_symbol_id) continue;
      let list = callSitesByEnclosing.get(cs.enclosing_symbol_id);
      if (!list) {
        list = [];
        callSitesByEnclosing.set(cs.enclosing_symbol_id, list);
      }
      list.push(cs.callee);
    }
  }

  const configGuardNames = new Set(
    (options.config?.auth_guards ?? []).map((g) => g.name),
  );

  for (const ep of entryPoints) {
    const guardSet = new Set<string>(ep.guards);
    const visited = new Set<string>();
    const stack: string[] = [ep.handler_symbol_id];

    while (stack.length > 0) {
      const symId = stack.pop()!;
      if (visited.has(symId)) continue;
      visited.add(symId);

      // Check reached helper symbol name itself (e.g. `src/lib/auth.ts::getAuthenticatedUser` or configured auth_guards)
      const sepIdx = symId.indexOf("::");
      if (sepIdx >= 0) {
        const qual = symId.slice(sepIdx + 2);
        const symShort = qual.split(/[.#]/).pop() ?? qual;
        if (COMMON_AUTH_HELPER_NAMES.has(symShort) || configGuardNames.has(symShort)) {
          guardSet.add(symShort);
        }
      }

      // Check direct call sites inside this symbol (e.g. `supabase.auth.getUser()`, `getServerSession()`, or configured auth_guards)
      const callees = callSitesByEnclosing.get(symId);
      if (callees) {
        for (const callee of callees) {
          const matched = matchInHandlerAuthGuard(callee);
          if (matched) {
            guardSet.add(matched);
          }
          const leaf = callee.trim().split(".").pop() ?? callee.trim();
          if (configGuardNames.has(callee.trim())) {
            guardSet.add(callee.trim());
          } else if (configGuardNames.has(leaf)) {
            guardSet.add(leaf);
          }
        }
      }

      const nextSyms = outgoingCalls.get(symId);
      if (nextSyms) {
        for (const next of nextSyms) {
          if (!visited.has(next)) {
            stack.push(next);
          }
        }
      }
    }

    ep.guards = sortUtf8([...guardSet]);
    if (ep.guards.length > 0 && ep.guard_status === "unresolved_dynamic") {
      delete ep.guard_status;
      delete ep.guard_unresolved_reason;
    }
  }

  // Deduplicate and sort deterministically by UTF-8 byte order
  const dedupedRoutes = new Map<string, RouteEntryPoint>();
  for (const ep of entryPoints) {
    if (!dedupedRoutes.has(ep.route_id)) {
      dedupedRoutes.set(ep.route_id, ep);
    }
  }

  const sortedRoutes = [...dedupedRoutes.values()].sort((a, b) =>
    utf8Compare(a.route_id, b.route_id),
  );
  nextMiddlewares.sort(
    (a, b) =>
      utf8Compare(a.file_path, b.file_path) || utf8Compare(a.kind, b.kind),
  );

  return {
    entry_points: sortedRoutes,
    next_middlewares: nextMiddlewares,
    warnings,
  };
}

function parseExpressMiddlewareArg(
  arg: Node,
  validatorVars: ReadonlySet<string>,
  fileUnresolvedLocals?: ReadonlySet<string>,
  language: SupportedLanguage = "typescript",
): ParsedJsMiddleware {
  const label = extractMiddlewareLabel(arg);
  const bodyMode = detectBodyModeFromExpr(arg);
  const baseLabelId = label.split(/[.([]/)[0]?.trim() ?? "";
  const isUnresolvedMw = baseLabelId.length > 0 && (fileUnresolvedLocals?.has(baseLabelId) ?? false);
  const isGuard = !isUnresolvedMw && isGuardName(label);
  const validators: string[] = [];

  if (arg.type === "call_expression") {
    const fnName = arg.childForFieldName("function")?.text ?? "";
    const callArgs = arg.childForFieldName("arguments");
    if (fnName.toLowerCase().includes("validate") && callArgs) {
      for (const ca of callArgs.namedChildren) {
        if (!ca) continue;
        if (ca.type === "identifier" && validatorVars.has(ca.text)) {
          validators.push(`${fnName}(${ca.text})`);
        } else if (ca.text.startsWith("z.") || ca.text.startsWith("Joi.") || ca.text.startsWith("v.")) {
          validators.push(`${fnName}(inline)`);
        }
      }
    }
  }

  let inlineGuards: string[] | undefined;
  let unresolvedReason: "unresolved_import" | "dynamic_wrapper_or_middleware" | undefined;

  if (!isGuard && bodyMode === null && validators.length === 0) {
    if (arg.type === "arrow_function" || arg.type === "function_expression") {
      const foundInline = extractBodyGuardsFromNode(arg, language, fileUnresolvedLocals);
      if (foundInline.length > 0) {
        inlineGuards = foundInline;
      } else if (fileUnresolvedLocals && fileUnresolvedLocals.size > 0) {
        for (const idNode of arg.descendantsOfType("identifier")) {
          if (idNode && fileUnresolvedLocals.has(idNode.text)) {
            unresolvedReason = "unresolved_import";
            break;
          }
        }
      }
    } else {
      const baseId = label.split(/[.([]/)[0]?.trim() ?? "";
      const leafId =
        label
          .split(/[.([]/)
          .map((s) => s.trim())
          .filter(Boolean)
          .pop() ?? "";
      if (baseId && fileUnresolvedLocals?.has(baseId)) {
        unresolvedReason = "unresolved_import";
      } else if (
        !BENIGN_EXPRESS_MIDDLEWARE_NAMES.has(baseId) &&
        !BENIGN_EXPRESS_MIDDLEWARE_NAMES.has(leafId)
      ) {
        unresolvedReason = "dynamic_wrapper_or_middleware";
      }
    }
  }

  return {
    label,
    isGuard,
    ...(inlineGuards ? { inlineGuards } : {}),
    bodyMode,
    validators,
    ...(unresolvedReason ? { unresolvedReason } : {}),
  };
}

function findLocalFunctionDecl(rootNode: Node, fnName: string): Node | null {
  for (const fn of rootNode.descendantsOfType([
    "function_declaration",
    "generator_function_declaration",
  ])) {
    if (fn && fn.childForFieldName("name")?.text === fnName) {
      return fn;
    }
  }
  for (const vd of rootNode.descendantsOfType("variable_declarator")) {
    if (!vd) continue;
    if (vd.childForFieldName("name")?.text === fnName) {
      const val = vd.childForFieldName("value");
      if (
        val &&
        (val.type === "arrow_function" ||
          val.type === "function_expression" ||
          val.type === "generator_function")
      ) {
        return val;
      }
    }
  }
  return null;
}

function extractPythonKwargString(argsNode: Node | null, kwName: string): string | null {
  if (!argsNode) return null;
  for (const arg of argsNode.namedChildren) {
    if (!arg || arg.type !== "keyword_argument") continue;
    if (arg.childForFieldName("name")?.text === kwName) {
      const val = arg.childForFieldName("value");
      return val ? unquoteAstString(val) : null;
    }
  }
  return null;
}

function extractPythonMethodsKwarg(argsNode: Node | null): string[] {
  if (!argsNode) return [];
  const methods: string[] = [];
  for (const arg of argsNode.namedChildren) {
    if (!arg || arg.type !== "keyword_argument") continue;
    if (arg.childForFieldName("name")?.text !== "methods") continue;
    const val = arg.childForFieldName("value");
    if (!val) continue;
    for (const elem of val.namedChildren) {
      if (!elem) continue;
      const s = unquoteAstString(elem);
      if (s) methods.push(s.toUpperCase());
    }
  }
  return methods;
}

function extractPythonDependenciesKwarg(argsNode: Node | null): string[] {
  if (!argsNode) return [];
  const guards: string[] = [];
  for (const arg of argsNode.namedChildren) {
    if (!arg || arg.type !== "keyword_argument") continue;
    if (arg.childForFieldName("name")?.text !== "dependencies") continue;
    const val = arg.childForFieldName("value");
    if (!val) continue;
    for (const call of val.descendantsOfType("call")) {
      if (!call) continue;
      const fn = call.childForFieldName("function")?.text;
      if (fn === "Depends" || fn === "Security") {
        const subArgs = call.childForFieldName("arguments");
        const first = subArgs?.namedChildren.find((c): c is Node => c !== null);
        guards.push(first ? `${fn}(${first.text})` : fn);
      }
    }
  }
  return sortUtf8([...new Set(guards)]);
}

function collectDjangoUrlPatterns(
  filePath: string,
  prefix: string,
  listNode: Node,
  out: Array<{
    filePath: string;
    prefix: string;
    routePath: string;
    handlerExpr: string;
    startLine: number;
  }>,
): void {
  for (const call of listNode.descendantsOfType("call")) {
    if (!call) continue;
    const fnName = call.childForFieldName("function")?.text ?? "";
    const shortFn = fnName.split(".").pop() ?? fnName;
    if (shortFn !== "path" && shortFn !== "re_path") continue;

    const argsNode = call.childForFieldName("arguments");
    if (!argsNode) continue;
    const posArgs = argsNode.namedChildren.filter(
      (c): c is Node => c !== null && c.type !== "keyword_argument",
    );
    if (posArgs.length < 2) continue;

    const rawRoute = unquoteAstString(posArgs[0]!);
    if (rawRoute === null) continue;
    const viewArg = posArgs[1]!;

    // Skip `include(...)` calls as handlers (they delegate to sub-urls)
    if (viewArg.type === "call") {
      const innerFn = viewArg.childForFieldName("function")?.text ?? "";
      if (innerFn === "include" || innerFn.endsWith(".include")) {
        continue;
      }
    }

    out.push({
      filePath: toPosix(filePath),
      prefix,
      routePath: rawRoute,
      handlerExpr: viewArg.text,
      startLine: call.startPosition.row + 1,
    });
  }
}
