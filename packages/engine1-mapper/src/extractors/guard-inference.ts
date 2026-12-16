import type { Node } from "web-tree-sitter";
import type { AuthGuardKind, Engine1Config } from "../config.js";
import type { CallEdge } from "../resolver.js";
import type { DirectDbOperation } from "./data.js";
import type { ExtractedSymbol } from "./symbols.js";
import { utf8Compare } from "../utils/determinism.js";

export type GuardSource = "builtin" | "config" | "inferred";
export type GuardKind = AuthGuardKind;

export interface RouteGuardDetail {
  name: string;
  guard_source: GuardSource;
  guard_kind: GuardKind;
}

export interface SymbolGuardFacts {
  readsAuthHeader: boolean;
  readsCookie: boolean;
  callsSessionAuth: boolean;
  hasTimingSafeEqual: boolean;
  hasEnvSecretCompare: boolean;
  hasJwtOrBcryptVerify: boolean;
  hasAstDbEqLookup: boolean;
  returns401Or403: boolean;
}

export interface HandlerGuardGateCandidate {
  handlerSymbolId: string;
  calleeName: string;
  calleeLeaf: string;
  line: number;
  argCredKind: "header" | "session" | null;
  requiresTarget401Or403: boolean;
}

export interface FileGuardInferenceData {
  factsBySymbol: Map<string, SymbolGuardFacts>;
  gateCandidatesByHandler: Map<string, HandlerGuardGateCandidate[]>;
}

const FUNCTION_TYPES = new Set([
  "function_declaration",
  "generator_function_declaration",
  "function_expression",
  "generator_function",
  "arrow_function",
  "method_definition",
]);

const AUTH_HEADER_NAMES = new Set([
  "authorization",
  "x-api-key",
  "api-key",
  "x-auth-token",
]);

const FAILURE_PROP_NAMES = new Set([
  "valid",
  "ok",
  "userId",
  "user_id",
  "user",
  "authenticated",
  "authorized",
  "allowed",
  "session",
  "success",
]);

const ERROR_PROP_NAMES = new Set(["error", "errorResponse", "err"]);

const BUILTIN_SESSION_GUARDS = new Set([
  "auth.getUser",
  "auth.getSession",
  "getServerSession",
  "getSession",
  "getAuthenticatedUser",
  "currentUser",
  "requireSession",
  "verifySession",
  "withSession",
  "withAuth",
  "requireAuth",
  "requireUser",
  "requireAdmin",
  "requireRole",
  "requireRoles",
  "requirePermission",
  "ensureAuth",
  "ensureAuthenticated",
  "assertAuthenticated",
  "clerkMiddleware",
  "login_required",
  "permission_required",
  "user_passes_test",
  "staff_member_required",
  "getAuth",
  "auth",
]);

export function classifyBuiltinGuardKind(name: string): GuardKind {
  if (BUILTIN_SESSION_GUARDS.has(name)) return "session";
  const leaf = name.split(".").pop() ?? name;
  if (BUILTIN_SESSION_GUARDS.has(leaf)) return "session";
  const lower = leaf.toLowerCase();
  if (
    lower.startsWith("requireauth") ||
    lower.startsWith("withauth") ||
    lower.includes("session")
  ) {
    return "session";
  }
  return "unknown";
}

function unquoteStaticString(node: Node | null): string | null {
  if (!node) return null;
  if (node.type === "string") {
    const t = node.text;
    if (t.length >= 2) {
      const a = t[0];
      const b = t[t.length - 1];
      if ((a === '"' && b === '"') || (a === "'" && b === "'")) {
        return t.slice(1, -1);
      }
    }
    return null;
  }
  if (node.type === "template_string") {
    if (node.namedChildren.some((c) => c?.type === "template_substitution")) {
      return null;
    }
    const t = node.text;
    if (t.length >= 2 && t.startsWith("`") && t.endsWith("`")) {
      return t.slice(1, -1);
    }
    return null;
  }
  return null;
}

function unwrapExpr(node: Node | null): Node | null {
  let cur = node;
  while (cur) {
    if (
      cur.type === "parenthesized_expression" ||
      cur.type === "as_expression" ||
      cur.type === "satisfies_expression" ||
      cur.type === "non_null_expression" ||
      cur.type === "type_assertion"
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

function unwrapAwaitAndExpr(node: Node | null): Node | null {
  let cur = unwrapExpr(node);
  while (cur && cur.type === "await_expression") {
    const inner =
      cur.childForFieldName("argument") ??
      cur.namedChildren.find((c): c is Node => c !== null) ??
      null;
    if (!inner || inner.id === cur.id) break;
    cur = unwrapExpr(inner);
  }
  return cur;
}

function is401Or403NumberNode(node: Node | null): boolean {
  const u = unwrapExpr(node);
  if (!u) return false;
  if (u.type === "number") {
    return u.text === "401" || u.text === "403";
  }
  // Fallback expressions: `statusCode || 401`, `status ?? 401`
  if (u.type === "binary_expression") {
    const op = u.childForFieldName("operator")?.text;
    if (op === "||" || op === "??") {
      return (
        is401Or403NumberNode(u.childForFieldName("left")) ||
        is401Or403NumberNode(u.childForFieldName("right"))
      );
    }
  }
  if (u.type === "ternary_expression") {
    return (
      is401Or403NumberNode(u.childForFieldName("consequence")) ||
      is401Or403NumberNode(u.childForFieldName("alternative"))
    );
  }
  return false;
}

function nodeContainsProcessEnv(node: Node | null): boolean {
  if (!node) return false;
  const cursor = node.walk();
  try {
    let visiting = true;
    while (visiting) {
      const cur = cursor.currentNode;
      if (cur.type === "member_expression" || cur.type === "subscript_expression") {
        const obj = cur.childForFieldName("object");
        if (obj?.text === "process.env") return true;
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
  return false;
}

function exprIsAuthHeaderRead(node: Node | null): boolean {
  if (!node) return false;
  const cursor = node.walk();
  try {
    let visiting = true;
    while (visiting) {
      const cur = cursor.currentNode;
      if (cur.type === "call_expression") {
        const fn = cur.childForFieldName("function");
        const args = cur.childForFieldName("arguments");
        if (fn?.type === "member_expression" && args) {
          const prop = fn.childForFieldName("property")?.text;
          const objText = fn.childForFieldName("object")?.text ?? "";
          if (prop === "get" && objText.toLowerCase().includes("header")) {
            const first = args.namedChildren.find((c): c is Node => c !== null) ?? null;
            const s = unquoteStaticString(unwrapExpr(first));
            if (s && AUTH_HEADER_NAMES.has(s.trim().toLowerCase())) {
              return true;
            }
          }
        }
      } else if (cur.type === "subscript_expression") {
        const objText = cur.childForFieldName("object")?.text ?? "";
        const idx = cur.childForFieldName("index");
        if (objText.toLowerCase().includes("header") && idx) {
          const s = unquoteStaticString(unwrapExpr(idx));
          if (s && AUTH_HEADER_NAMES.has(s.trim().toLowerCase())) {
            return true;
          }
        }
      } else if (cur.type === "member_expression") {
        const objText = cur.childForFieldName("object")?.text ?? "";
        const prop = cur.childForFieldName("property")?.text?.toLowerCase() ?? "";
        if (objText.toLowerCase().includes("header") && prop === "authorization") {
          return true;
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
  return false;
}

function exprIsCookieOrSessionRead(node: Node | null): boolean {
  if (!node) return false;
  const cursor = node.walk();
  try {
    let visiting = true;
    while (visiting) {
      const cur = cursor.currentNode;
      if (cur.type === "call_expression") {
        const fn = cur.childForFieldName("function");
        const args = cur.childForFieldName("arguments");
        if (fn?.type === "identifier" && fn.text === "cookies") {
          return true;
        }
        if (fn?.type === "member_expression") {
          const prop = fn.childForFieldName("property")?.text ?? "";
          const objText = fn.childForFieldName("object")?.text ?? "";
          if (prop === "get" && objText.toLowerCase().includes("cookie")) {
            return true;
          }
          if (prop === "get" && objText.toLowerCase().includes("header") && args) {
            const first = args.namedChildren.find((c): c is Node => c !== null) ?? null;
            const s = unquoteStaticString(unwrapExpr(first));
            if (s && s.trim().toLowerCase() === "cookie") {
              return true;
            }
          }
          if (
            (prop === "getUser" || prop === "getSession") &&
            objText.endsWith("auth")
          ) {
            return true;
          }
        }
      } else if (cur.type === "member_expression") {
        const objText = cur.childForFieldName("object")?.text ?? "";
        const prop = cur.childForFieldName("property")?.text?.toLowerCase() ?? "";
        if (objText.toLowerCase().includes("header") && prop === "cookie") {
          return true;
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
  return false;
}

function branchReturns401Or403(
  branchNode: Node | null,
  resultVarName?: string,
): { matched: boolean; viaErrorResponseProp: boolean } {
  if (!branchNode) return { matched: false, viaErrorResponseProp: false };

  let matchedDirect = false;
  let matchedViaErrProp = false;

  const visit = (n: Node): void => {
    if (matchedDirect) return;
    if (n.id !== branchNode.id && FUNCTION_TYPES.has(n.type)) return;

    if (n.type === "return_statement" || n.type === "throw_statement") {
      const expr = unwrapExpr(
        n.namedChildren.find((c): c is Node => c !== null) ?? null,
      );
      if (expr) {
        // Check `return x.errorResponse`
        if (
          resultVarName &&
          expr.type === "member_expression" &&
          expr.childForFieldName("object")?.text === resultVarName &&
          ERROR_PROP_NAMES.has(expr.childForFieldName("property")?.text ?? "")
        ) {
          matchedViaErrProp = true;
        }
        // Scan expression inside return/throw for 401/403 signals
        const scan = (sub: Node): void => {
          if (matchedDirect) return;
          if (sub.type === "pair") {
            const k = sub.childForFieldName("key")?.text;
            const v = sub.childForFieldName("value");
            if ((k === "status" || k === "statusCode") && is401Or403NumberNode(v)) {
              matchedDirect = true;
              return;
            }
          } else if (sub.type === "call_expression" || sub.type === "new_expression") {
            const fn =
              sub.childForFieldName("function") ??
              sub.childForFieldName("constructor");
            const fnText = fn?.text ?? "";
            const leaf = fnText.split(".").pop()?.toLowerCase() ?? "";
            if (leaf.includes("unauthorized") || leaf.includes("forbidden")) {
              matchedDirect = true;
              return;
            }
            const args = sub.childForFieldName("arguments");
            if (args) {
              for (const arg of args.namedChildren) {
                if (arg && is401Or403NumberNode(arg)) {
                  matchedDirect = true;
                  return;
                }
              }
            }
          }
          for (const c of sub.namedChildren) {
            if (c) scan(c);
          }
        };
        scan(expr);
      }
      return;
    }

    for (const c of n.namedChildren) {
      if (c) visit(c);
    }
  };

  visit(branchNode);
  if (matchedDirect) return { matched: true, viaErrorResponseProp: false };
  if (matchedViaErrProp) return { matched: true, viaErrorResponseProp: true };
  return { matched: false, viaErrorResponseProp: false };
}

function analyzeFunctionBodyFacts(fnNode: Node): SymbolGuardFacts {
  const facts: SymbolGuardFacts = {
    readsAuthHeader: false,
    readsCookie: false,
    callsSessionAuth: false,
    hasTimingSafeEqual: false,
    hasEnvSecretCompare: false,
    hasJwtOrBcryptVerify: false,
    hasAstDbEqLookup: false,
    returns401Or403: false,
  };

  const body = fnNode.childForFieldName("body") ?? fnNode;
  const envDerivedVars = new Set<string>();
  const timingSafeArgs: Node[] = [];
  const binaryComparisons: Array<{ left: Node | null; right: Node | null }> = [];

  // Single linear cursor pass over non-nested function body (eliminates O(N^2) sub-walkers)
  const cursor = body.walk();
  try {
    let visiting = true;
    while (visiting) {
      const n = cursor.currentNode;
      const isNestedFn = n.id !== body.id && FUNCTION_TYPES.has(n.type);

      if (!isNestedFn) {
        if (n.type === "variable_declarator") {
          const nm = n.childForFieldName("name");
          const vl = n.childForFieldName("value");
          if (nm?.type === "identifier" && vl && nodeContainsProcessEnv(vl)) {
            envDerivedVars.add(nm.text);
          }
        } else if (n.type === "call_expression") {
          const fn = n.childForFieldName("function");
          const args = n.childForFieldName("arguments");
          const fnText = fn?.text ?? "";
          const leaf = fnText.split(".").pop() ?? fnText;

          if (leaf === "timingSafeEqual") {
            facts.hasTimingSafeEqual = true;
            if (args) timingSafeArgs.push(args);
          }

          if (
            (fn?.type === "member_expression" &&
              ((fn.childForFieldName("property")?.text === "verify" &&
                (fn.childForFieldName("object")?.text?.toLowerCase().includes("jwt") ||
                  fn.childForFieldName("object")?.text?.toLowerCase().includes("argon2"))) ||
                ((fn.childForFieldName("property")?.text === "compare" ||
                  fn.childForFieldName("property")?.text === "compareSync") &&
                  fn.childForFieldName("object")?.text?.toLowerCase().includes("bcrypt")))) ||
            leaf === "jwtVerify" ||
            leaf === "verifyJwt" ||
            leaf === "verifyJWT"
          ) {
            facts.hasJwtOrBcryptVerify = true;
          }

          if (fn?.type === "identifier" && leaf === "cookies") {
            facts.readsCookie = true;
          } else if (fn?.type === "member_expression") {
            const prop = fn.childForFieldName("property")?.text ?? "";
            const objText = fn.childForFieldName("object")?.text ?? "";
            const objLower = objText.toLowerCase();

            if ((prop === "getUser" || prop === "getSession") && objText.endsWith("auth")) {
              facts.callsSessionAuth = true;
              facts.readsCookie = true;
            }
            if (prop === "eq") {
              if (objText.includes(".from(") || objText.includes(".select(")) {
                facts.hasAstDbEqLookup = true;
              }
            }
            if (prop === "get" && objLower.includes("header") && args) {
              const first = args.namedChildren.find((c): c is Node => c !== null) ?? null;
              const s = unquoteStaticString(unwrapExpr(first));
              if (s) {
                const sLower = s.trim().toLowerCase();
                if (AUTH_HEADER_NAMES.has(sLower)) {
                  facts.readsAuthHeader = true;
                } else if (sLower === "cookie") {
                  facts.readsCookie = true;
                }
              }
            } else if (prop === "get" && objLower.includes("cookie")) {
              facts.readsCookie = true;
            }
          }
          if (leaf === "getServerSession") {
            facts.callsSessionAuth = true;
          }
        } else if (n.type === "subscript_expression") {
          const objText = n.childForFieldName("object")?.text ?? "";
          const idx = n.childForFieldName("index");
          if (idx && objText.toLowerCase().includes("header")) {
            const s = unquoteStaticString(unwrapExpr(idx));
            if (s && AUTH_HEADER_NAMES.has(s.trim().toLowerCase())) {
              facts.readsAuthHeader = true;
            }
          }
        } else if (n.type === "member_expression") {
          const objText = n.childForFieldName("object")?.text ?? "";
          const propLower = n.childForFieldName("property")?.text?.toLowerCase() ?? "";
          if (objText.toLowerCase().includes("header")) {
            if (propLower === "authorization") facts.readsAuthHeader = true;
            else if (propLower === "cookie") facts.readsCookie = true;
          }
        } else if (n.type === "binary_expression") {
          const op = n.childForFieldName("operator")?.text;
          if (op === "===" || op === "!==" || op === "==" || op === "!=") {
            binaryComparisons.push({
              left: unwrapExpr(n.childForFieldName("left")),
              right: unwrapExpr(n.childForFieldName("right")),
            });
          }
        } else if (n.type === "pair" && !facts.returns401Or403) {
          const k = n.childForFieldName("key")?.text;
          const v = n.childForFieldName("value");
          if ((k === "status" || k === "statusCode") && is401Or403NumberNode(v)) {
            facts.returns401Or403 = true;
          }
        } else if (n.type === "return_statement" && !facts.returns401Or403) {
          if (branchReturns401Or403(n).matched) {
            facts.returns401Or403 = true;
          }
        }

        if (cursor.gotoFirstChild()) continue;
      }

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

  for (const args of timingSafeArgs) {
    const argText = args.text;
    if (
      nodeContainsProcessEnv(args) ||
      [...envDerivedVars].some((v) =>
        new RegExp(`\\b${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(argText),
      )
    ) {
      facts.hasEnvSecretCompare = true;
      break;
    }
  }

  if (!facts.hasEnvSecretCompare) {
    const sideIsEnv = (s: Node | null): boolean => {
      if (!s) return false;
      if (nodeContainsProcessEnv(s)) return true;
      if (s.type === "identifier" && envDerivedVars.has(s.text)) return true;
      return false;
    };
    for (const cmp of binaryComparisons) {
      if (sideIsEnv(cmp.left) || sideIsEnv(cmp.right)) {
        facts.hasEnvSecretCompare = true;
        break;
      }
    }
  }

  return facts;
}

function getCallSiteArgCredKind(
  callNode: Node,
  headerCredVars: ReadonlySet<string>,
  cookieCredVars: ReadonlySet<string>,
): "header" | "session" | null {
  const args = callNode.childForFieldName("arguments");
  if (!args) return null;
  for (const arg of args.namedChildren) {
    if (!arg) continue;
    const u = unwrapExpr(arg);
    if (!u) continue;
    if (u.type === "identifier") {
      if (headerCredVars.has(u.text)) return "header";
      if (cookieCredVars.has(u.text)) return "session";
    }
    if (exprIsAuthHeaderRead(u)) return "header";
    if (exprIsCookieOrSessionRead(u)) return "session";
  }
  return null;
}

function extractCalleeName(callNode: Node): { full: string; leaf: string } | null {
  const fn = unwrapExpr(callNode.childForFieldName("function"));
  if (!fn) return null;
  if (fn.type === "identifier") {
    return { full: fn.text, leaf: fn.text };
  }
  if (fn.type === "member_expression") {
    const prop = fn.childForFieldName("property")?.text;
    if (!prop) return null;
    return { full: fn.text, leaf: prop };
  }
  return null;
}

function conditionGatesVariable(condNode: Node, varName: string): boolean {
  let found = false;
  const visit = (n: Node): void => {
    if (found) return;
    const u = unwrapExpr(n);
    if (!u) return;

    // `!x` or `!x.valid` / `!x.ok` / `!x.userId`
    if (u.type === "unary_expression" && u.childForFieldName("operator")?.text === "!") {
      const arg = unwrapExpr(u.childForFieldName("argument"));
      if (arg?.type === "identifier" && arg.text === varName) {
        found = true;
        return;
      }
      if (
        arg?.type === "member_expression" &&
        arg.childForFieldName("object")?.text === varName &&
        FAILURE_PROP_NAMES.has(arg.childForFieldName("property")?.text ?? "")
      ) {
        found = true;
        return;
      }
    }

    // `x.error` / `x.errorResponse`
    if (
      u.type === "member_expression" &&
      u.childForFieldName("object")?.text === varName &&
      ERROR_PROP_NAMES.has(u.childForFieldName("property")?.text ?? "")
    ) {
      found = true;
      return;
    }

    // `x === null` / `x == null` / `x === false` / `x.valid === false`
    if (u.type === "binary_expression") {
      const op = u.childForFieldName("operator")?.text;
      if (op === "===" || op === "==") {
        const l = unwrapExpr(u.childForFieldName("left"));
        const r = unwrapExpr(u.childForFieldName("right"));
        const isFalsyLit = (x: Node | null) =>
          x !== null &&
          (x.type === "null" || x.type === "undefined" || x.type === "false");
        const isTarget = (x: Node | null) =>
          x !== null &&
          ((x.type === "identifier" && x.text === varName) ||
            (x.type === "member_expression" &&
              x.childForFieldName("object")?.text === varName &&
              FAILURE_PROP_NAMES.has(x.childForFieldName("property")?.text ?? "")));
        if ((isTarget(l) && isFalsyLit(r)) || (isTarget(r) && isFalsyLit(l))) {
          found = true;
          return;
        }
      }
    }

    for (const c of u.namedChildren) {
      if (c) visit(c);
    }
  };
  visit(condNode);
  return found;
}

function collectNegatedDirectCallsInCondition(condNode: Node): Node[] {
  const calls: Node[] = [];
  const visit = (n: Node): void => {
    const u = unwrapExpr(n);
    if (!u) return;
    if (u.type === "unary_expression" && u.childForFieldName("operator")?.text === "!") {
      const arg = unwrapAwaitAndExpr(u.childForFieldName("argument"));
      if (arg?.type === "call_expression") {
        calls.push(arg);
        return;
      }
    }
    if (u.type === "binary_expression") {
      const op = u.childForFieldName("operator")?.text;
      if (op === "||" || op === "&&") {
        const l = u.childForFieldName("left");
        const r = u.childForFieldName("right");
        if (l) visit(l);
        if (r) visit(r);
        return;
      }
      if (op === "===" || op === "==") {
        const l = unwrapAwaitAndExpr(u.childForFieldName("left"));
        const r = unwrapAwaitAndExpr(u.childForFieldName("right"));
        if (l?.type === "call_expression" && (r?.type === "false" || r?.type === "null")) {
          calls.push(l);
          return;
        }
        if (r?.type === "call_expression" && (l?.type === "false" || l?.type === "null")) {
          calls.push(r);
          return;
        }
      }
    }
  };
  visit(condNode);
  return calls;
}

function collectHandlerGateCandidates(
  fnNode: Node,
  handlerSymbolId: string,
): HandlerGuardGateCandidate[] {
  const body = fnNode.childForFieldName("body");
  if (!body || body.type !== "statement_block") return [];

  const headerCredVars = new Set<string>();
  const cookieCredVars = new Set<string>();
  const callResultVars = new Map<
    string,
    {
      calleeName: string;
      calleeLeaf: string;
      line: number;
      argCredKind: "header" | "session" | null;
    }
  >();

  // Pass 1: collect local credential vars and call-result vars in handler scope
  const scanDecls = (n: Node): void => {
    if (n.id !== body.id && FUNCTION_TYPES.has(n.type)) return;
    if (n.type === "variable_declarator") {
      const nameNode = n.childForFieldName("name");
      const valNode = n.childForFieldName("value");
      if (nameNode?.type === "identifier" && valNode) {
        if (exprIsAuthHeaderRead(valNode)) {
          headerCredVars.add(nameNode.text);
        } else if (exprIsCookieOrSessionRead(valNode)) {
          cookieCredVars.add(nameNode.text);
        }
        const callExpr = unwrapAwaitAndExpr(valNode);
        if (callExpr?.type === "call_expression") {
          const callee = extractCalleeName(callExpr);
          if (callee) {
            callResultVars.set(nameNode.text, {
              calleeName: callee.full,
              calleeLeaf: callee.leaf,
              line: callExpr.startPosition.row + 1,
              argCredKind: getCallSiteArgCredKind(
                callExpr,
                headerCredVars,
                cookieCredVars,
              ),
            });
          }
        }
      }
    }
    for (const c of n.namedChildren) {
      if (c) scanDecls(c);
    }
  };
  scanDecls(body);

  // Pass 2: inspect `if_statement` gating branches
  const candidates: HandlerGuardGateCandidate[] = [];
  const scanIfs = (n: Node): void => {
    if (n.id !== body.id && FUNCTION_TYPES.has(n.type)) return;
    if (n.type === "if_statement") {
      const cond = n.childForFieldName("condition");
      const cons = n.childForFieldName("consequence");
      const alt = n.childForFieldName("alternative");

      if (cond) {
        // 1. Direct negated call: `if (!F(...)) return <401|403>`
        const consCheck = branchReturns401Or403(cons);
        if (consCheck.matched && !consCheck.viaErrorResponseProp) {
          for (const callExpr of collectNegatedDirectCallsInCondition(cond)) {
            const callee = extractCalleeName(callExpr);
            if (callee) {
              candidates.push({
                handlerSymbolId,
                calleeName: callee.full,
                calleeLeaf: callee.leaf,
                line: callExpr.startPosition.row + 1,
                argCredKind: getCallSiteArgCredKind(
                  callExpr,
                  headerCredVars,
                  cookieCredVars,
                ),
                requiresTarget401Or403: false,
              });
            }
          }
        }

        // 2. Positive direct call gating `else`: `if (F(...)) { ... } else { return <401|403> }`
        const altCheck = branchReturns401Or403(alt);
        if (altCheck.matched && !altCheck.viaErrorResponseProp) {
          const condCall = unwrapAwaitAndExpr(cond);
          if (condCall?.type === "call_expression") {
            const callee = extractCalleeName(condCall);
            if (callee) {
              candidates.push({
                handlerSymbolId,
                calleeName: callee.full,
                calleeLeaf: callee.leaf,
                line: condCall.startPosition.row + 1,
                argCredKind: getCallSiteArgCredKind(
                  condCall,
                  headerCredVars,
                  cookieCredVars,
                ),
                requiresTarget401Or403: false,
              });
            }
          }
        }

        // 3. Variable-bound call result: `const x = await F(...); if (!x || !x.valid) return <401|403>`
        for (const [varName, info] of callResultVars.entries()) {
          if (conditionGatesVariable(cond, varName)) {
            const check = branchReturns401Or403(cons, varName);
            if (check.matched) {
              candidates.push({
                handlerSymbolId,
                calleeName: info.calleeName,
                calleeLeaf: info.calleeLeaf,
                line: info.line,
                argCredKind: info.argCredKind,
                requiresTarget401Or403: check.viaErrorResponseProp,
              });
            }
          }
          // Positive check `if (x) { ... } else { return <401|403> }`
          const uCond = unwrapExpr(cond);
          if (
            altCheck.matched &&
            !altCheck.viaErrorResponseProp &&
            uCond?.type === "identifier" &&
            uCond.text === varName
          ) {
            candidates.push({
              handlerSymbolId,
              calleeName: info.calleeName,
              calleeLeaf: info.calleeLeaf,
              line: info.line,
              argCredKind: info.argCredKind,
              requiresTarget401Or403: false,
            });
          }
        }
      }
    }

    for (const c of n.namedChildren) {
      if (c) scanIfs(c);
    }
  };
  scanIfs(body);

  return candidates;
}

/**
 * Extracts per-symbol guard inference facts and per-handler 401/403 gating
 * candidates from a single JS/TS AST (zero regex on source code).
 */
export function extractJsGuardInferenceData(
  rootNode: Node,
  filePath: string,
  symbols: readonly ExtractedSymbol[],
  options: {
    candidateHandlerIds?: ReadonlySet<string>;
    neededSymbolIds?: ReadonlySet<string>;
  } = {},
): FileGuardInferenceData {
  const factsBySymbol = new Map<string, SymbolGuardFacts>();
  const gateCandidatesByHandler = new Map<string, HandlerGuardGateCandidate[]>();
  if (symbols.length === 0) {
    return { factsBySymbol, gateCandidatesByHandler };
  }
  const hasCandidateFilter = options.candidateHandlerIds !== undefined;
  const hasNeededFilter = options.neededSymbolIds !== undefined;
  if (hasNeededFilter && !symbols.some((s) => options.neededSymbolIds!.has(s.symbol_id))) {
    return { factsBySymbol, gateCandidatesByHandler };
  }

  // Match AST function nodes to ExtractedSymbols by start_line + start_col
  const symbolByStart = new Map<string, ExtractedSymbol>();
  const symbolsByLine = new Map<number, ExtractedSymbol[]>();
  for (const sym of symbols) {
    symbolByStart.set(`${sym.start_line}:${sym.start_col}`, sym);
    let list = symbolsByLine.get(sym.start_line);
    if (!list) {
      list = [];
      symbolsByLine.set(sym.start_line, list);
    }
    list.push(sym);
  }

  const cursor = rootNode.walk();
  try {
    let visiting = true;
    while (visiting) {
      const node = cursor.currentNode;
      if (FUNCTION_TYPES.has(node.type)) {
        const line = node.startPosition.row + 1;
        const col = node.startPosition.column;
        let matchedSym = symbolByStart.get(`${line}:${col}`);
        if (!matchedSym && node.parent?.type === "variable_declarator") {
          const pLine = node.parent.startPosition.row + 1;
          const pCol = node.parent.startPosition.column;
          matchedSym = symbolByStart.get(`${pLine}:${pCol}`);
        }
        if (!matchedSym) {
          const onLine = symbolsByLine.get(line);
          if (onLine && onLine.length === 1) {
            matchedSym = onLine[0];
          }
        }
        if (matchedSym) {
          const symId = matchedSym.symbol_id;
          if (!hasNeededFilter || options.neededSymbolIds!.has(symId)) {
            factsBySymbol.set(symId, analyzeFunctionBodyFacts(node));
          }
          if (!hasCandidateFilter || options.candidateHandlerIds!.has(symId)) {
            const gates = collectHandlerGateCandidates(node, symId);
            if (gates.length > 0) {
              gateCandidatesByHandler.set(symId, gates);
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

  void filePath;
  return { factsBySymbol, gateCandidatesByHandler };
}

/**
 * Resolves inferred auth guards for a single route handler by verifying all
 * three deterministic conditions (a) 401/403 gating, (b) credential signal,
 * and (c) verification signal within 2 call levels.
 */
export function inferGuardsForHandler(
  handlerSymbolId: string,
  gateCandidatesByHandler: ReadonlyMap<string, HandlerGuardGateCandidate[]>,
  factsBySymbol: ReadonlyMap<string, SymbolGuardFacts>,
  callEdgesByCaller: ReadonlyMap<string, CallEdge[]>,
  directOpsBySymbol: ReadonlyMap<string, DirectDbOperation[]>,
  config?: Engine1Config,
): RouteGuardDetail[] {
  const candidates = gateCandidatesByHandler.get(handlerSymbolId);
  if (!candidates || candidates.length === 0) return [];

  const configGuardNames = new Set(
    (config?.auth_guards ?? []).map((g) => g.name),
  );
  const callerEdges = (callEdgesByCaller.get(handlerSymbolId) ?? []).filter(
    (e) => e.confidence !== "ambiguous",
  );

  const inferred = new Map<string, RouteGuardDetail>();

  for (const cand of candidates) {
    // Resolve callee symbol via call_graph edges from handler
    let targetSymId: string | null = null;
    for (const edge of callerEdges) {
      if (edge.start_line === cand.line) {
        const edgeLeaf = edge.callee_symbol_id.split("::").pop()?.split(/[.#]/).pop() ?? "";
        if (edgeLeaf === cand.calleeLeaf) {
          targetSymId = edge.callee_symbol_id;
          break;
        }
      }
    }
    if (!targetSymId) {
      for (const edge of callerEdges) {
        const edgeLeaf = edge.callee_symbol_id.split("::").pop()?.split(/[.#]/).pop() ?? "";
        if (edgeLeaf === cand.calleeLeaf) {
          targetSymId = edge.callee_symbol_id;
          break;
        }
      }
    }
    if (!targetSymId) continue;

    const rootFacts = factsBySymbol.get(targetSymId);
    if (!rootFacts) continue;

    if (cand.requiresTarget401Or403 && !rootFacts.returns401Or403) {
      continue;
    }

    // BFS up to 2 call levels from targetSymId
    const visitedDepth = new Map<string, number>([[targetSymId, 0]]);
    const queue: Array<{ symId: string; depth: number }> = [
      { symId: targetSymId, depth: 0 },
    ];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      if (cur.depth >= 2) continue;
      for (const edge of callEdgesByCaller.get(cur.symId) ?? []) {
        if (edge.confidence === "ambiguous") continue;
        if (!visitedDepth.has(edge.callee_symbol_id)) {
          visitedDepth.set(edge.callee_symbol_id, cur.depth + 1);
          queue.push({ symId: edge.callee_symbol_id, depth: cur.depth + 1 });
        }
      }
    }

    // (b) Credential signal (call-site arg OR F's body within depth <= 1)
    let hasHeaderCred = cand.argCredKind === "header";
    let hasSessionCred = cand.argCredKind === "session";

    // (c) Verification signal within depth <= 2
    let hasEnvSecretCompare = false;
    let hasCryptoVerify = false;
    let hasDbLookup = false;
    let hasSessionVerify = false;

    for (const [symId, depth] of visitedDepth.entries()) {
      const f = factsBySymbol.get(symId);
      if (f) {
        if (depth <= 1) {
          if (f.readsAuthHeader) hasHeaderCred = true;
          if (f.readsCookie || f.callsSessionAuth) hasSessionCred = true;
        }
        if (f.hasEnvSecretCompare || f.hasTimingSafeEqual) {
          hasEnvSecretCompare = true;
        }
        if (f.hasJwtOrBcryptVerify) hasCryptoVerify = true;
        if (f.hasAstDbEqLookup) hasDbLookup = true;
        if (f.callsSessionAuth) hasSessionVerify = true;
      }
      const ops = directOpsBySymbol.get(symId);
      if (ops && ops.some((op) => op.operation === "read")) {
        hasDbLookup = true;
      }
    }

    if (!hasHeaderCred && !hasSessionCred) continue;
    if (!hasEnvSecretCompare && !hasCryptoVerify && !hasDbLookup && !hasSessionVerify) {
      continue;
    }

    let guardKind: GuardKind = "unknown";
    if (hasSessionCred || hasSessionVerify) {
      guardKind = "session";
    } else if (hasHeaderCred && hasEnvSecretCompare && !hasDbLookup) {
      guardKind = "secret_bearer";
    } else if (hasHeaderCred && (hasDbLookup || hasCryptoVerify)) {
      guardKind = "api_key_bearer";
    }

    const guardName = cand.calleeLeaf;
    if (configGuardNames.has(guardName)) {
      // Authoritative config entry handles this guard name
      continue;
    }

    if (!inferred.has(guardName)) {
      inferred.set(guardName, {
        name: guardName,
        guard_source: "inferred",
        guard_kind: guardKind,
      });
    }
  }

  return [...inferred.values()].sort((a, b) => utf8Compare(a.name, b.name));
}

export function mergeRouteGuardDetails(
  existingGuards: readonly string[],
  inferredDetails: readonly RouteGuardDetail[],
  config?: Engine1Config,
): { guards: string[]; guard_details: RouteGuardDetail[] } {
  const configByName = new Map<string, AuthGuardKind>();
  for (const cg of config?.auth_guards ?? []) {
    configByName.set(cg.name, cg.kind);
  }

  const byName = new Map<string, RouteGuardDetail>();

  // 1. Existing guards (from routes.ts built-ins or config pass)
  for (const name of existingGuards) {
    const cfgKind = configByName.get(name);
    if (cfgKind !== undefined) {
      byName.set(name, {
        name,
        guard_source: "config",
        guard_kind: cfgKind,
      });
    } else {
      byName.set(name, {
        name,
        guard_source: "builtin",
        guard_kind: classifyBuiltinGuardKind(name),
      });
    }
  }

  // 2. Inferred guards (config already took precedence; don't overwrite builtin/config)
  for (const inf of inferredDetails) {
    const cfgKind = configByName.get(inf.name);
    if (cfgKind !== undefined) {
      byName.set(inf.name, {
        name: inf.name,
        guard_source: "config",
        guard_kind: cfgKind,
      });
    } else if (!byName.has(inf.name)) {
      byName.set(inf.name, inf);
    }
  }

  const details = [...byName.values()].sort((a, b) =>
    utf8Compare(a.name, b.name),
  );
  return {
    guards: details.map((d) => d.name),
    guard_details: details,
  };
}
