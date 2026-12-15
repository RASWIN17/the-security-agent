import type { Node } from "web-tree-sitter";
import type { CallEdge } from "../resolver.js";
import type { ExtractedSymbol } from "./symbols.js";
import { sortUtf8 } from "../utils/determinism.js";

export type RequestBodyMode = "json" | "form" | "text" | "binary" | "stream";

export const BODY_MODE_PRIORITY: readonly RequestBodyMode[] = [
  "json",
  "form",
  "text",
  "binary",
  "stream",
];

export interface ForwardedRequestCall {
  paramIndex: number;
  calleeLeaf: string;
  calleeArgIndex: number;
  line: number;
}

export interface FunctionBodyReadSummary {
  paramCount: number;
  directReadsByParamIndex: Map<number, Set<RequestBodyMode>>;
  forwardedCalls: ForwardedRequestCall[];
}

const FUNCTION_TYPES = new Set([
  "function_declaration",
  "generator_function_declaration",
  "function_expression",
  "generator_function",
  "arrow_function",
  "method_definition",
]);

const STREAM_BODY_METHODS = new Set([
  "getReader",
  "pipeTo",
  "pipeThrough",
  "tee",
]);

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

function extractParamNames(fnNode: Node): Array<string | null> {
  const paramsNode =
    fnNode.childForFieldName("parameters") ??
    fnNode.childForFieldName("parameter");
  if (!paramsNode) return [];
  if (paramsNode.type === "identifier") {
    return [paramsNode.text];
  }
  const names: Array<string | null> = [];
  for (const param of paramsNode.namedChildren) {
    if (!param) continue;
    if (param.type === "identifier") {
      names.push(param.text);
    } else if (
      param.type === "required_parameter" ||
      param.type === "optional_parameter"
    ) {
      const pat = param.childForFieldName("pattern");
      if (pat?.type === "identifier") {
        names.push(pat.text);
      } else {
        names.push(null);
      }
    } else if (param.type === "assignment_pattern") {
      const left = param.childForFieldName("left");
      if (left?.type === "identifier") {
        names.push(left.text);
      } else {
        names.push(null);
      }
    } else {
      names.push(null);
    }
  }
  return names;
}

function isMemberBodyOfReqVar(
  node: Node | null,
  reqVars: ReadonlySet<string>,
): boolean {
  const u = unwrapExpr(node);
  if (!u || u.type !== "member_expression") return false;
  const obj = unwrapExpr(u.childForFieldName("object"));
  const prop = u.childForFieldName("property")?.text;
  return prop === "body" && obj?.type === "identifier" && reqVars.has(obj.text);
}

function isReqCloneCall(
  node: Node | null,
  reqVars: ReadonlySet<string>,
): boolean {
  const u = unwrapExpr(node);
  if (!u || u.type !== "call_expression") return false;
  const fn = unwrapExpr(u.childForFieldName("function"));
  if (!fn || fn.type !== "member_expression") return false;
  const obj = unwrapExpr(fn.childForFieldName("object"));
  const prop = fn.childForFieldName("property")?.text;
  return prop === "clone" && obj?.type === "identifier" && reqVars.has(obj.text);
}

export function pickPrimaryBodyMode(
  modes: ReadonlySet<RequestBodyMode> | readonly RequestBodyMode[],
): RequestBodyMode | "none" {
  const set = modes instanceof Set ? modes : new Set(modes);
  for (const candidate of BODY_MODE_PRIORITY) {
    if (set.has(candidate)) return candidate;
  }
  return "none";
}

function analyzeFunctionBodyReads(fnNode: Node): FunctionBodyReadSummary {
  const paramNames = extractParamNames(fnNode);
  const directReadsByParamIndex = new Map<number, Set<RequestBodyMode>>();
  const forwardedCalls: ForwardedRequestCall[] = [];
  const body = fnNode.childForFieldName("body");
  if (!body || paramNames.length === 0) {
    return {
      paramCount: paramNames.length,
      directReadsByParamIndex,
      forwardedCalls,
    };
  }

  for (let paramIdx = 0; paramIdx < paramNames.length; paramIdx++) {
    const paramName = paramNames[paramIdx];
    if (!paramName) continue;

    const reqVars = new Set<string>([paramName]);
    const bodyVars = new Set<string>();
    const modes = new Set<RequestBodyMode>();

    const walkScope = (node: Node, visit: (n: Node) => void): void => {
      if (node.id !== body.id && FUNCTION_TYPES.has(node.type)) {
        // Allow closure capture unless this nested function shadows any tracked name
        const innerParams = extractParamNames(node);
        if (innerParams.some((p) => p !== null && reqVars.has(p))) {
          return;
        }
      }
      visit(node);
      for (const child of node.namedChildren) {
        if (child) walkScope(child, visit);
      }
    };

    // Propagate local aliases (`const r = req`, `const c = req.clone()`, `const b = req.body`, `const { body } = req`)
    for (let pass = 0; pass < 3; pass++) {
      let added = false;
      walkScope(body, (n) => {
        if (n.type !== "variable_declarator") return;
        const nameNode = n.childForFieldName("name");
        const valNode = unwrapExpr(n.childForFieldName("value"));
        if (!nameNode || !valNode) return;

        if (nameNode.type === "identifier") {
          if (
            (valNode.type === "identifier" && reqVars.has(valNode.text)) ||
            isReqCloneCall(valNode, reqVars)
          ) {
            if (!reqVars.has(nameNode.text)) {
              reqVars.add(nameNode.text);
              added = true;
            }
          } else if (
            isMemberBodyOfReqVar(valNode, reqVars) ||
            (valNode.type === "identifier" && bodyVars.has(valNode.text))
          ) {
            if (!bodyVars.has(nameNode.text)) {
              bodyVars.add(nameNode.text);
              added = true;
            }
          }
        } else if (
          nameNode.type === "object_pattern" &&
          valNode.type === "identifier" &&
          reqVars.has(valNode.text)
        ) {
          for (const prop of nameNode.namedChildren) {
            if (!prop) continue;
            if (
              prop.type === "shorthand_property_identifier_pattern" &&
              prop.text === "body" &&
              !bodyVars.has("body")
            ) {
              bodyVars.add("body");
              added = true;
            } else if (prop.type === "pair_pattern") {
              const k = prop.childForFieldName("key")?.text;
              const v = prop.childForFieldName("value");
              if (k === "body" && v?.type === "identifier" && !bodyVars.has(v.text)) {
                bodyVars.add(v.text);
                added = true;
              }
            }
          }
        }
      });
      if (!added) break;
    }

    // Scan reads & forwarded calls
    walkScope(body, (n) => {
      if (n.type === "call_expression") {
        const fn = unwrapExpr(n.childForFieldName("function"));
        const argsNode = n.childForFieldName("arguments");

        if (fn?.type === "member_expression") {
          const obj = unwrapExpr(fn.childForFieldName("object"));
          const prop = fn.childForFieldName("property")?.text ?? "";

          if (obj?.type === "identifier" && reqVars.has(obj.text)) {
            if (prop === "json") modes.add("json");
            else if (prop === "formData") modes.add("form");
            else if (prop === "text") modes.add("text");
            else if (prop === "arrayBuffer" || prop === "blob" || prop === "bytes") {
              modes.add("binary");
            }
          } else if (
            (isMemberBodyOfReqVar(obj, reqVars) ||
              (obj?.type === "identifier" && bodyVars.has(obj.text))) &&
            STREAM_BODY_METHODS.has(prop)
          ) {
            modes.add("stream");
          } else if (prop === "fromWeb" && argsNode) {
            const first = argsNode.namedChildren.find((c): c is Node => c !== null) ?? null;
            if (
              isMemberBodyOfReqVar(first, reqVars) ||
              (unwrapExpr(first)?.type === "identifier" &&
                bodyVars.has(unwrapExpr(first)!.text))
            ) {
              modes.add("stream");
            }
          }
        }

        // Track forwarding `helper(..., reqVar, ...)`
        if (fn && argsNode) {
          let calleeLeaf: string | null = null;
          if (fn.type === "identifier") {
            calleeLeaf = fn.text;
          } else if (fn.type === "member_expression") {
            calleeLeaf = fn.childForFieldName("property")?.text ?? null;
          }
          if (calleeLeaf) {
            const namedArgs = argsNode.namedChildren.filter(
              (c): c is Node => c !== null,
            );
            for (let argIdx = 0; argIdx < namedArgs.length; argIdx++) {
              const uArg = unwrapExpr(namedArgs[argIdx] ?? null);
              if (uArg?.type === "identifier" && reqVars.has(uArg.text)) {
                forwardedCalls.push({
                  paramIndex: paramIdx,
                  calleeLeaf,
                  calleeArgIndex: argIdx,
                  line: n.startPosition.row + 1,
                });
              }
            }
          }
        }
      } else if (n.type === "for_in_statement") {
        // `for await (const chunk of req.body)`
        const right = unwrapExpr(n.childForFieldName("right"));
        if (
          isMemberBodyOfReqVar(right, reqVars) ||
          (right?.type === "identifier" && bodyVars.has(right.text))
        ) {
          modes.add("stream");
        }
      }
    });

    if (modes.size > 0) {
      directReadsByParamIndex.set(paramIdx, modes);
    }
  }

  return {
    paramCount: paramNames.length,
    directReadsByParamIndex,
    forwardedCalls,
  };
}

/**
 * Direct single-function request-body mode check (parameter 0 only, ignoring
 * NextResponse.json / Response.json / fetch().json()).
 */
export function extractDirectRequestBodyModesFromFn(
  fnNode: Node,
): { bodyMode: RequestBodyMode | "none"; bodyModes: RequestBodyMode[] } {
  const summary = analyzeFunctionBodyReads(fnNode);
  const direct = summary.directReadsByParamIndex.get(0);
  if (!direct || direct.size === 0) {
    return { bodyMode: "none", bodyModes: [] };
  }
  const bodyModes = sortUtf8([...direct]) as RequestBodyMode[];
  return {
    bodyMode: pickPrimaryBodyMode(direct),
    bodyModes,
  };
}

function unwrapWrapperToInnerFunction(exprNode: Node): Node | null {
  let cur: Node | null = unwrapExpr(exprNode);
  for (let depth = 0; depth < 12 && cur; depth++) {
    if (FUNCTION_TYPES.has(cur.type)) return cur;
    if (cur.type === "call_expression") {
      const args = cur.childForFieldName("arguments");
      const namedArgs = args
        ? args.namedChildren.filter((c): c is Node => c !== null)
        : [];
      if (namedArgs.length === 0) return null;
      cur = unwrapExpr(namedArgs[namedArgs.length - 1] ?? null);
      continue;
    }
    return null;
  }
  return null;
}

/**
 * Extracts per-symbol request-body read summaries and forwarding sites across
 * a single JS/TS file AST (zero regex on source code).
 */
export function extractJsBodyReadData(
  rootNode: Node,
  filePath: string,
  symbols: readonly ExtractedSymbol[],
): Map<string, FunctionBodyReadSummary> {
  const summaries = new Map<string, FunctionBodyReadSummary>();

  const symbolByStart = new Map<string, ExtractedSymbol>();
  const symbolsByLine = new Map<number, ExtractedSymbol[]>();
  const symbolByName = new Map<string, ExtractedSymbol>();
  for (const sym of symbols) {
    symbolByStart.set(`${sym.start_line}:${sym.start_col}`, sym);
    symbolByName.set(sym.qualified_name, sym);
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
          summaries.set(matchedSym.symbol_id, analyzeFunctionBodyReads(node));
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

  // Also capture wrapped exported route handlers (`export const PATCH = withAuth(async (req) => ...)`)
  for (const stmt of rootNode.namedChildren) {
    if (!stmt || stmt.type !== "export_statement") continue;
    const decl = stmt.childForFieldName("declaration");
    if (
      !decl ||
      (decl.type !== "lexical_declaration" && decl.type !== "variable_declaration")
    ) {
      continue;
    }
    for (const vd of decl.namedChildren) {
      if (!vd || vd.type !== "variable_declarator") continue;
      const nameNode = vd.childForFieldName("name");
      const valNode = vd.childForFieldName("value");
      if (!nameNode || nameNode.type !== "identifier" || !valNode) continue;
      const symId = symbolByName.get(nameNode.text)?.symbol_id ?? `${filePath}::${nameNode.text}`;
      if (summaries.has(symId)) continue;
      const innerFn = unwrapWrapperToInnerFunction(valNode);
      if (innerFn) {
        summaries.set(symId, analyzeFunctionBodyReads(innerFn));
      }
    }
  }

  return summaries;
}

/**
 * Transitively resolves all incoming request-body read modes reachable from
 * parameter 0 of `handlerSymbolId` through the call graph (cycle-safe).
 */
export function resolveHandlerBodyModes(
  handlerSymbolId: string,
  summariesBySymbol: ReadonlyMap<string, FunctionBodyReadSummary>,
  callEdgesByCaller: ReadonlyMap<string, CallEdge[]>,
): { bodyMode: RequestBodyMode | "none"; bodyModes: RequestBodyMode[] } {
  const modes = new Set<RequestBodyMode>();
  const visited = new Set<string>();
  const queue: Array<{ symId: string; paramIndex: number }> = [
    { symId: handlerSymbolId, paramIndex: 0 },
  ];

  while (queue.length > 0) {
    const { symId, paramIndex } = queue.shift()!;
    const visitKey = `${symId}#${paramIndex}`;
    if (visited.has(visitKey)) continue;
    visited.add(visitKey);

    const summary = summariesBySymbol.get(symId);
    if (!summary) continue;

    const direct = summary.directReadsByParamIndex.get(paramIndex);
    if (direct) {
      for (const m of direct) modes.add(m);
    }

    const callerEdges = callEdgesByCaller.get(symId) ?? [];
    for (const fwd of summary.forwardedCalls) {
      if (fwd.paramIndex !== paramIndex) continue;
      let targetSymId: string | null = null;
      for (const edge of callerEdges) {
        if (edge.start_line === fwd.line) {
          const edgeLeaf =
            edge.callee_symbol_id.split("::").pop()?.split(/[.#]/).pop() ?? "";
          if (edgeLeaf === fwd.calleeLeaf) {
            targetSymId = edge.callee_symbol_id;
            break;
          }
        }
      }
      if (!targetSymId) {
        for (const edge of callerEdges) {
          const edgeLeaf =
            edge.callee_symbol_id.split("::").pop()?.split(/[.#]/).pop() ?? "";
          if (edgeLeaf === fwd.calleeLeaf) {
            targetSymId = edge.callee_symbol_id;
            break;
          }
        }
      }
      if (targetSymId) {
        queue.push({ symId: targetSymId, paramIndex: fwd.calleeArgIndex });
      }
    }
  }

  const bodyModes = sortUtf8([...modes]) as RequestBodyMode[];
  return {
    bodyMode: pickPrimaryBodyMode(modes),
    bodyModes,
  };
}
