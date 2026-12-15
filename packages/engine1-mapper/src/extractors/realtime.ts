import type { Node } from "web-tree-sitter";
import type { ExtractedSymbol } from "./symbols.js";
import { utf8Compare } from "../utils/determinism.js";

export type RealtimeKind = "sse" | "ndjson" | "readable_stream" | "websocket";

export interface RouteRealtimeSignal {
  kind: RealtimeKind;
  content_type?: string;
  file: string;
  line: number;
}

export interface RouteConfigRecord {
  max_duration_s?: number;
  runtime?: string;
  dynamic?: string;
}

export interface FileRealtimeAnalysis {
  hasFileRealtime: boolean;
  signalsBySymbol: Map<string, RouteRealtimeSignal[]>;
  proxyBufferingDisabledSymbols: Set<string>;
  moduleRuntimeSignals: RouteRealtimeSignal[];
  routeConfig?: RouteConfigRecord;
}

const REALTIME_WS_PACKAGES = new Set([
  "ws",
  "socket.io",
  "socket.io-client",
  "uWebSockets.js",
  "express-ws",
  "@fastify/websocket",
]);

const REALTIME_SSE_PACKAGES = new Set(["eventsource", "sse.js"]);

const NDJSON_MIME_PREFIXES = [
  "application/x-ndjson",
  "application/ndjson",
  "application/jsonl",
  "application/x-jsonlines",
  "application/stream+json",
] as const;

const FUNCTION_BOUNDARY_TYPES = new Set([
  "function_declaration",
  "generator_function_declaration",
  "function_expression",
  "generator_function",
  "arrow_function",
  "method_definition",
]);

const OUTBOUND_HTTP_CALLEES = new Set([
  "fetch",
  "globalThis.fetch",
  "window.fetch",
  "axios",
  "got",
  "undici",
]);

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

function unwrapTransparent(node: Node | null): Node | null {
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

function classifyStreamingMime(rawVal: string): "sse" | "ndjson" | null {
  const lower = rawVal.trim().toLowerCase();
  if (lower.startsWith("text/event-stream")) {
    return "sse";
  }
  for (const prefix of NDJSON_MIME_PREFIXES) {
    if (lower.startsWith(prefix)) {
      return "ndjson";
    }
  }
  return null;
}

function getConstructorLeaf(newExpr: Node): string | null {
  const ctor = newExpr.childForFieldName("constructor");
  if (!ctor) return null;
  if (ctor.type === "identifier") return ctor.text;
  if (ctor.type === "member_expression") {
    return ctor.childForFieldName("property")?.text ?? null;
  }
  if (ctor.type === "generic_type") {
    return ctor.childForFieldName("name")?.text ?? null;
  }
  const text = ctor.text.split("<")[0]?.trim() ?? "";
  return text.split(".").pop() ?? null;
}

function isResponseConstructor(newExpr: Node): boolean {
  const leaf = getConstructorLeaf(newExpr);
  return leaf === "Response" || leaf === "NextResponse";
}

function isInsideOutboundHttpCall(node: Node): boolean {
  let cur: Node | null = node.parent;
  while (cur) {
    if (FUNCTION_BOUNDARY_TYPES.has(cur.type)) {
      return false;
    }
    if (cur.type === "call_expression") {
      const fn = cur.childForFieldName("function");
      if (fn) {
        const fnText = fn.text;
        if (OUTBOUND_HTTP_CALLEES.has(fnText)) return true;
        if (fn.type === "member_expression") {
          const rootObj = fn.childForFieldName("object")?.text ?? "";
          if (rootObj === "axios" || rootObj === "got" || rootObj === "undici") {
            return true;
          }
        }
      }
    }
    cur = cur.parent;
  }
  return false;
}

function findEnclosingScopeBody(node: Node, rootNode: Node): Node {
  let cur: Node | null = node.parent;
  while (cur) {
    if (FUNCTION_BOUNDARY_TYPES.has(cur.type)) {
      return cur.childForFieldName("body") ?? cur;
    }
    cur = cur.parent;
  }
  return rootNode;
}

function exprMatchesAnyStreamVar(
  exprNode: Node | null,
  streamVars: ReadonlySet<string>,
): boolean {
  const u = unwrapTransparent(exprNode);
  if (!u) return false;
  if (u.type === "identifier" && streamVars.has(u.text)) {
    return true;
  }
  if (u.type === "member_expression") {
    const obj = unwrapTransparent(u.childForFieldName("object"));
    const prop = u.childForFieldName("property")?.text;
    if (prop === "readable" && obj?.type === "identifier" && streamVars.has(obj.text)) {
      return true;
    }
  }
  return false;
}

/**
 * S1: Determines whether a `new ReadableStream(...)` or `new TransformStream(...)`
 * expression escapes directly or via a local variable to `new Response(...)`,
 * `new NextResponse(...)`, or a `return` statement.
 */
function streamExprEscapesToResponseOrReturn(
  newExpr: Node,
  rootNode: Node,
): boolean {
  // Walk up through transparent wrappers (parens, casts, `.readable`)
  let cur: Node = newExpr;
  while (cur.parent) {
    const p = cur.parent;
    if (
      p.type === "parenthesized_expression" ||
      p.type === "as_expression" ||
      p.type === "satisfies_expression" ||
      p.type === "non_null_expression" ||
      p.type === "type_assertion"
    ) {
      cur = p;
      continue;
    }
    if (
      p.type === "member_expression" &&
      p.childForFieldName("object")?.id === cur.id &&
      p.childForFieldName("property")?.text === "readable"
    ) {
      cur = p;
      continue;
    }
    break;
  }

  const parent = cur.parent;
  if (!parent) return false;

  // Direct return: `return new ReadableStream(...)` or `() => new ReadableStream(...)`
  if (parent.type === "return_statement") {
    return true;
  }
  if (
    parent.type === "arrow_function" &&
    parent.childForFieldName("body")?.id === cur.id
  ) {
    return true;
  }

  // Direct argument to `new Response(...)` / `new NextResponse(...)`
  if (parent.type === "arguments" && parent.parent?.type === "new_expression") {
    if (isResponseConstructor(parent.parent)) {
      const firstArg = parent.namedChildren.find((c): c is Node => c !== null);
      if (firstArg && firstArg.id === cur.id) {
        return true;
      }
    }
  }

  // Bound to a local variable (`const stream = new ReadableStream(...)`,
  // `const { readable } = new TransformStream()`, `stream = new ReadableStream(...)`)
  const streamVars = new Set<string>();
  if (
    parent.type === "variable_declarator" &&
    parent.childForFieldName("value")?.id === cur.id
  ) {
    const nameNode = parent.childForFieldName("name");
    if (nameNode?.type === "identifier") {
      streamVars.add(nameNode.text);
    } else if (nameNode?.type === "object_pattern") {
      for (const prop of nameNode.namedChildren) {
        if (!prop) continue;
        if (
          prop.type === "shorthand_property_identifier_pattern" &&
          prop.text === "readable"
        ) {
          streamVars.add("readable");
        } else if (prop.type === "pair_pattern") {
          const k = prop.childForFieldName("key")?.text;
          const v = prop.childForFieldName("value");
          if (k === "readable" && v?.type === "identifier") {
            streamVars.add(v.text);
          }
        }
      }
    }
  } else if (
    parent.type === "assignment_expression" &&
    parent.childForFieldName("right")?.id === cur.id
  ) {
    const left = parent.childForFieldName("left");
    if (left?.type === "identifier") {
      streamVars.add(left.text);
    }
  }

  if (streamVars.size === 0) {
    return false;
  }

  const scopeBody = findEnclosingScopeBody(newExpr, rootNode);

  // Propagate 2 passes of simple local aliases (`const body = stream`, `const r = ts.readable`)
  const collectScopeNodes = (
    node: Node,
    visitor: (n: Node) => boolean | void,
  ): void => {
    if (visitor(node) === true) return;
    for (const child of node.namedChildren) {
      if (!child) continue;
      if (child.id !== scopeBody.id && FUNCTION_BOUNDARY_TYPES.has(child.type)) {
        continue;
      }
      collectScopeNodes(child, visitor);
    }
  };

  for (let pass = 0; pass < 2; pass++) {
    let added = false;
    collectScopeNodes(scopeBody, (n) => {
      if (n.type === "variable_declarator") {
        const nm = n.childForFieldName("name");
        const vl = n.childForFieldName("value");
        if (nm?.type === "identifier" && !streamVars.has(nm.text) && exprMatchesAnyStreamVar(vl, streamVars)) {
          streamVars.add(nm.text);
          added = true;
        }
      }
    });
    if (!added) break;
  }

  let escaped = false;
  collectScopeNodes(scopeBody, (n) => {
    if (escaped) return true;
    if (n.type === "return_statement") {
      const retExpr = n.namedChildren.find((c): c is Node => c !== null) ?? null;
      if (exprMatchesAnyStreamVar(retExpr, streamVars)) {
        escaped = true;
        return true;
      }
    } else if (n.type === "new_expression" && isResponseConstructor(n)) {
      const args = n.childForFieldName("arguments");
      const firstArg = args?.namedChildren.find((c): c is Node => c !== null) ?? null;
      if (exprMatchesAnyStreamVar(firstArg, streamVars)) {
        escaped = true;
        return true;
      }
    }
    return false;
  });

  return escaped;
}

export function extractRouteConfigFromTree(rootNode: Node): RouteConfigRecord | undefined {
  let maxDuration: number | undefined;
  let runtime: string | undefined;
  let dynamic: string | undefined;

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
      const name = vd.childForFieldName("name")?.text;
      const rawVal = unwrapTransparent(vd.childForFieldName("value"));
      if (!name || !rawVal) continue;

      if (name === "maxDuration") {
        if (rawVal.type === "number") {
          const parsed = Number(rawVal.text.replace(/_/g, ""));
          if (Number.isFinite(parsed) && parsed >= 0) {
            maxDuration = parsed;
          }
        }
      } else if (name === "runtime") {
        const s = unquoteStaticString(rawVal);
        if (s !== null) runtime = s;
      } else if (name === "dynamic") {
        const s = unquoteStaticString(rawVal);
        if (s !== null) dynamic = s;
      }
    }
  }

  if (maxDuration === undefined && runtime === undefined && dynamic === undefined) {
    return undefined;
  }
  const cfg: RouteConfigRecord = {};
  if (maxDuration !== undefined) cfg.max_duration_s = maxDuration;
  if (runtime !== undefined) cfg.runtime = runtime;
  if (dynamic !== undefined) cfg.dynamic = dynamic;
  return cfg;
}

function findEnclosingSymbolId(
  line: number,
  col: number,
  filePath: string,
  symbols: readonly ExtractedSymbol[],
): string {
  let best: ExtractedSymbol | null = null;
  let bestSpan = Number.POSITIVE_INFINITY;
  for (const s of symbols) {
    const afterStart =
      line > s.start_line || (line === s.start_line && col >= s.start_col);
    if (afterStart && line <= s.end_line) {
      const span = s.end_line - s.start_line;
      if (span < bestSpan) {
        bestSpan = span;
        best = s;
      }
    }
  }
  return best ? best.symbol_id : `${filePath}::<module>`;
}

/**
 * Extracts JS/TS realtime streaming signals (S1 ReadableStream/TransformStream,
 * S2 streaming Content-Type headers, S3 WebSocket/EventSource), X-Accel-Buffering,
 * and Next.js `route_config` using strictly AST inspection (zero regex on source code).
 */
export function extractJsRealtimeAndRouteConfig(
  rootNode: Node,
  filePath: string,
  symbols: readonly ExtractedSymbol[] = [],
): FileRealtimeAnalysis {
  const signalsBySymbol = new Map<string, RouteRealtimeSignal[]>();
  const proxyBufferingDisabledSymbols = new Set<string>();
  const moduleRuntimeSignals: RouteRealtimeSignal[] = [];
  let hasSocketIoImport = false;
  let hasRealtimePackageImport = false;

  const moduleSymId = `${filePath}::<module>`;

  const recordSignal = (
    line: number,
    col: number,
    signal: RouteRealtimeSignal,
    isImportOnly = false,
  ): void => {
    if (isImportOnly) {
      hasRealtimePackageImport = true;
      return;
    }
    const symId = findEnclosingSymbolId(line, col, filePath, symbols);
    let list = signalsBySymbol.get(symId);
    if (!list) {
      list = [];
      signalsBySymbol.set(symId, list);
    }
    list.push(signal);
    if (symId === moduleSymId) {
      moduleRuntimeSignals.push(signal);
    }
  };

  // Pre-scan imports for socket.io & realtime packages
  for (const stmt of rootNode.namedChildren) {
    if (!stmt) continue;
    if (stmt.type === "import_statement") {
      const spec = unquoteStaticString(stmt.childForFieldName("source"));
      if (spec) {
        if (spec === "socket.io" || spec === "socket.io-client") {
          hasSocketIoImport = true;
        }
        if (REALTIME_WS_PACKAGES.has(spec)) {
          recordSignal(
            stmt.startPosition.row + 1,
            stmt.startPosition.column,
            {
              kind: "websocket",
              file: filePath,
              line: stmt.startPosition.row + 1,
            },
            true,
          );
        } else if (REALTIME_SSE_PACKAGES.has(spec)) {
          recordSignal(
            stmt.startPosition.row + 1,
            stmt.startPosition.column,
            {
              kind: "sse",
              file: filePath,
              line: stmt.startPosition.row + 1,
            },
            true,
          );
        }
      }
    }
  }

  const cursor = rootNode.walk();
  try {
    let visiting = true;
    while (visiting) {
      const node = cursor.currentNode;
      const line = node.startPosition.row + 1;
      const col = node.startPosition.column;

      if (node.type === "new_expression") {
        const leaf = getConstructorLeaf(node);
        if (leaf === "ReadableStream" || leaf === "TransformStream") {
          // S1: only count when passed to new Response/NextResponse or returned
          if (streamExprEscapesToResponseOrReturn(node, rootNode)) {
            recordSignal(line, col, {
              kind: "readable_stream",
              file: filePath,
              line,
            });
          }
        } else if (
          leaf === "WebSocket" ||
          leaf === "WebSocketServer" ||
          (leaf === "Server" && hasSocketIoImport)
        ) {
          // S3: WebSocket
          recordSignal(line, col, {
            kind: "websocket",
            file: filePath,
            line,
          });
        } else if (leaf === "EventSource") {
          // S3: EventSource
          recordSignal(line, col, {
            kind: "sse",
            file: filePath,
            line,
          });
        }
      } else if (node.type === "pair") {
        // S2: Object literal header pair `{ "Content-Type": "..." }` or `new Headers({ ... })`
        const keyNode = node.childForFieldName("key");
        const valNode = node.childForFieldName("value");
        if (keyNode && valNode && !isInsideOutboundHttpCall(node)) {
          const rawKey =
            keyNode.type === "string"
              ? unquoteStaticString(keyNode)
              : keyNode.type === "property_identifier"
                ? keyNode.text
                : null;
          if (rawKey) {
            const keyLower = rawKey.trim().toLowerCase();
            if (keyLower === "content-type") {
              const valStr = unquoteStaticString(unwrapTransparent(valNode));
              if (valStr !== null) {
                const kind = classifyStreamingMime(valStr);
                if (kind) {
                  recordSignal(line, col, {
                    kind,
                    content_type: valStr.trim(),
                    file: filePath,
                    line,
                  });
                }
              }
            } else if (keyLower === "x-accel-buffering") {
              const valStr = unquoteStaticString(unwrapTransparent(valNode));
              if (valStr !== null && valStr.trim().toLowerCase() === "no") {
                proxyBufferingDisabledSymbols.add(
                  findEnclosingSymbolId(line, col, filePath, symbols),
                );
              }
            }
          }
        }
      } else if (node.type === "call_expression") {
        const fn = node.childForFieldName("function");
        const args = node.childForFieldName("arguments");
        if (fn?.type === "identifier" && fn.text === "require" && args) {
          const first = args.namedChildren.find((c): c is Node => c !== null) ?? null;
          const spec = unquoteStaticString(first);
          if (spec) {
            if (spec === "socket.io" || spec === "socket.io-client") {
              hasSocketIoImport = true;
            }
            if (REALTIME_WS_PACKAGES.has(spec) || REALTIME_SSE_PACKAGES.has(spec)) {
              hasRealtimePackageImport = true;
            }
          }
        } else if (fn?.type === "member_expression" && args) {
          const prop = fn.childForFieldName("property")?.text;
          const namedArgs = args.namedChildren.filter((c): c is Node => c !== null);

          if (prop === "ws") {
            // S3: express-ws `app.ws(...)`
            recordSignal(line, col, {
              kind: "websocket",
              file: filePath,
              line,
            });
          } else if (
            (prop === "set" ||
              prop === "append" ||
              prop === "setHeader" ||
              prop === "header") &&
            namedArgs.length >= 2 &&
            !isInsideOutboundHttpCall(node)
          ) {
            // S2: `headers.set("Content-Type", "...")`, `res.setHeader(...)`
            const hdrKey = unquoteStaticString(unwrapTransparent(namedArgs[0] ?? null));
            const hdrVal = unquoteStaticString(unwrapTransparent(namedArgs[1] ?? null));
            if (hdrKey && hdrVal !== null) {
              const keyLower = hdrKey.trim().toLowerCase();
              if (keyLower === "content-type") {
                const kind = classifyStreamingMime(hdrVal);
                if (kind) {
                  recordSignal(line, col, {
                    kind,
                    content_type: hdrVal.trim(),
                    file: filePath,
                    line,
                  });
                }
              } else if (
                keyLower === "x-accel-buffering" &&
                hdrVal.trim().toLowerCase() === "no"
              ) {
                proxyBufferingDisabledSymbols.add(
                  findEnclosingSymbolId(line, col, filePath, symbols),
                );
              }
            }
          } else if (
            (prop === "type" || prop === "contentType") &&
            namedArgs.length >= 1 &&
            !isInsideOutboundHttpCall(node)
          ) {
            const hdrVal = unquoteStaticString(unwrapTransparent(namedArgs[0] ?? null));
            if (hdrVal !== null) {
              const kind = classifyStreamingMime(hdrVal);
              if (kind) {
                recordSignal(line, col, {
                  kind,
                  content_type: hdrVal.trim(),
                  file: filePath,
                  line,
                });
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

  // Per-symbol refinement: if a symbol emits a typed streaming Content-Type (`ndjson`/`sse`),
  // prefer that specific signal over the generic `readable_stream` on the same symbol.
  const refinedBySymbol = new Map<string, RouteRealtimeSignal[]>();
  let totalRuntimeSignals = 0;
  for (const [symId, rawList] of signalsBySymbol.entries()) {
    const hasTypedStream = rawList.some(
      (s) => s.kind === "ndjson" || s.kind === "sse",
    );
    const filtered = hasTypedStream
      ? rawList.filter((s) => s.kind !== "readable_stream")
      : rawList;
    const dedup = new Map<string, RouteRealtimeSignal>();
    for (const s of filtered) {
      const k = `${s.file}\0${s.line}\0${s.kind}\0${s.content_type ?? ""}`;
      if (!dedup.has(k)) dedup.set(k, s);
    }
    const sorted = sortRealtimeSignals([...dedup.values()]);
    if (sorted.length > 0) {
      refinedBySymbol.set(symId, sorted);
      totalRuntimeSignals += sorted.length;
    }
  }

  const routeConfig = extractRouteConfigFromTree(rootNode);

  return {
    hasFileRealtime: hasRealtimePackageImport || totalRuntimeSignals > 0,
    signalsBySymbol: refinedBySymbol,
    proxyBufferingDisabledSymbols,
    moduleRuntimeSignals: sortRealtimeSignals(moduleRuntimeSignals),
    ...(routeConfig ? { routeConfig } : {}),
  };
}

export function sortRealtimeSignals(
  signals: RouteRealtimeSignal[],
): RouteRealtimeSignal[] {
  return signals.sort(
    (a, b) =>
      utf8Compare(a.file, b.file) ||
      a.line - b.line ||
      utf8Compare(a.kind, b.kind) ||
      utf8Compare(a.content_type ?? "", b.content_type ?? ""),
  );
}
