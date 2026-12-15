import type { Node } from "web-tree-sitter";
import type { Engine1Config } from "../config.js";
import type { ExtractedSymbol } from "./symbols.js";
import { utf8Compare } from "../utils/determinism.js";

export type OsCommandShellOption = true | false | "conditional" | "unset";

export interface OsCommandCall {
  api: string;
  file: string;
  line: number;
  command: string | null;
  command_dynamic: boolean;
  command_snippet?: string;
  args_dynamic: boolean;
  shell: OsCommandShellOption;
  shell_expr: string | null;
  implicit_shell: boolean;
}

export interface FileOsCommandAnalysis {
  calls: OsCommandCall[];
  callsBySymbol: Map<string, OsCommandCall[]>;
}

export const DEFAULT_OS_COMMAND_MODULES = [
  "child_process",
  "node:child_process",
  "execa",
  "cross-spawn",
  "shelljs",
] as const;

const CHILD_PROCESS_APIS = new Set([
  "exec",
  "execSync",
  "execFile",
  "execFileSync",
  "spawn",
  "spawnSync",
  "fork",
]);

const ALT_MODULE_MEMBER_APIS = new Set([
  "exec",
  "execSync",
  "execFile",
  "execFileSync",
  "spawn",
  "spawnSync",
  "fork",
  "execa",
  "execaSync",
  "execaCommand",
  "execaCommandSync",
  "execaNode",
  "sync",
]);

const IMPLICIT_SHELL_APIS = new Set([
  "exec",
  "execSync",
  "execaCommand",
  "execaCommandSync",
]);

const SINGLE_COMMAND_STRING_APIS = new Set([
  "exec",
  "execSync",
  "execaCommand",
  "execaCommandSync",
]);

export function resolveOsCommandModules(config?: Engine1Config): Set<string> {
  if (config?.os_command_modules && config.os_command_modules.length > 0) {
    return new Set(config.os_command_modules);
  }
  return new Set(DEFAULT_OS_COMMAND_MODULES);
}

function isChildProcessModule(mod: string): boolean {
  return mod === "child_process" || mod === "node:child_process";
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

function unwrapAwaitAndTransparent(node: Node | null): Node | null {
  let cur = unwrapTransparent(node);
  while (cur && cur.type === "await_expression") {
    const inner =
      cur.childForFieldName("argument") ??
      cur.namedChildren.find((c): c is Node => c !== null) ??
      null;
    if (!inner || inner.id === cur.id) break;
    cur = unwrapTransparent(inner);
  }
  return cur;
}

function truncateSnippet(raw: string, maxLen = 120): string {
  const collapsed = raw.replace(/\r?\n/g, " ").replace(/\s+/g, " ").trim();
  if (collapsed.length <= maxLen) return collapsed;
  return collapsed.slice(0, maxLen);
}

function extractRequireOrDynamicImportSpec(
  expr: Node | null,
  allowedModules: ReadonlySet<string>,
): string | null {
  const u = unwrapAwaitAndTransparent(expr);
  if (!u || u.type !== "call_expression") return null;
  const fn = u.childForFieldName("function");
  const args = u.childForFieldName("arguments");
  if (!fn || !args) return null;

  const isRequire = fn.type === "identifier" && fn.text === "require";
  const isDynImport = fn.type === "import";
  if (!isRequire && !isDynImport) return null;

  const first = args.namedChildren.find((c): c is Node => c !== null) ?? null;
  const spec = unquoteStaticString(unwrapTransparent(first));
  if (spec && allowedModules.has(spec)) {
    return spec;
  }
  return null;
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

function isAllowedMemberApi(moduleName: string, memberName: string): boolean {
  if (isChildProcessModule(moduleName)) {
    return CHILD_PROCESS_APIS.has(memberName);
  }
  return ALT_MODULE_MEMBER_APIS.has(memberName);
}

function inspectShellFromOptions(
  optionsNode: Node | null,
  localConstObjects: ReadonlyMap<string, Node>,
): { shell: OsCommandShellOption; shell_expr: string | null } {
  const u = unwrapTransparent(optionsNode);
  if (!u) return { shell: "unset", shell_expr: null };

  let objNode: Node | null = null;
  if (u.type === "object") {
    objNode = u;
  } else if (u.type === "identifier") {
    const resolved = localConstObjects.get(u.text);
    if (resolved?.type === "object") objNode = resolved;
  }
  if (!objNode) return { shell: "unset", shell_expr: null };

  for (const child of objNode.namedChildren) {
    if (!child) continue;
    if (child.type === "shorthand_property_identifier" && child.text === "shell") {
      return { shell: "conditional", shell_expr: "shell" };
    }
    if (child.type !== "pair") continue;
    const keyNode = child.childForFieldName("key");
    const valNode = unwrapTransparent(child.childForFieldName("value"));
    if (!keyNode || !valNode) continue;

    const keyName =
      keyNode.type === "string"
        ? unquoteStaticString(keyNode)
        : keyNode.text;
    if (keyName !== "shell") continue;

    if (valNode.type === "true") {
      return { shell: true, shell_expr: null };
    }
    if (valNode.type === "false") {
      return { shell: false, shell_expr: null };
    }
    return {
      shell: "conditional",
      shell_expr: truncateSnippet(valNode.text, 120),
    };
  }

  return { shell: "unset", shell_expr: null };
}

function isStaticArrayLiteral(arrayNode: Node): boolean {
  for (const elem of arrayNode.namedChildren) {
    if (!elem) continue;
    if (elem.type === "spread_element") return false;
    const u = unwrapTransparent(elem);
    if (!u || unquoteStaticString(u) === null) {
      return false;
    }
  }
  return true;
}

function buildOsCommandCallRecord(
  api: string,
  callNode: Node,
  filePath: string,
  localConstObjects: ReadonlyMap<string, Node>,
): OsCommandCall {
  const line = callNode.startPosition.row + 1;
  const argsNode = callNode.childForFieldName("arguments");
  const namedArgs = argsNode
    ? argsNode.namedChildren.filter((c): c is Node => c !== null)
    : [];

  const arg0 = unwrapTransparent(namedArgs[0] ?? null);
  const literalCmd = unquoteStaticString(arg0);
  let command: string | null = null;
  let commandDynamic = true;
  let commandSnippet: string | undefined;

  if (literalCmd !== null) {
    command = literalCmd;
    commandDynamic = false;
  } else if (arg0) {
    command = null;
    commandDynamic = true;
    commandSnippet = truncateSnippet(arg0.text, 120);
  }

  const singleStringForm = SINGLE_COMMAND_STRING_APIS.has(api);
  let argsDynamic = false;
  let optionsArg: Node | null = null;

  if (singleStringForm) {
    argsDynamic = commandDynamic;
    optionsArg = namedArgs[1] ?? null;
  } else {
    const arg1 = unwrapTransparent(namedArgs[1] ?? null);
    const arg2 = unwrapTransparent(namedArgs[2] ?? null);
    if (!arg1 || arg1.type === "undefined" || arg1.type === "null") {
      argsDynamic = false;
      optionsArg = arg2;
    } else if (arg1.type === "array") {
      argsDynamic = !isStaticArrayLiteral(arg1);
      optionsArg = arg2;
    } else if (arg1.type === "object") {
      argsDynamic = false;
      optionsArg = arg1;
    } else {
      argsDynamic = true;
      optionsArg = arg2;
    }
  }

  const { shell, shell_expr } = inspectShellFromOptions(
    optionsArg,
    localConstObjects,
  );
  const implicitShell = IMPLICIT_SHELL_APIS.has(api);

  return {
    api,
    file: filePath,
    line,
    command,
    command_dynamic: commandDynamic,
    ...(commandSnippet !== undefined ? { command_snippet: commandSnippet } : {}),
    args_dynamic: argsDynamic,
    shell,
    shell_expr,
    implicit_shell: implicitShell,
  };
}

export function sortOsCommandCalls(calls: OsCommandCall[]): OsCommandCall[] {
  return calls.sort(
    (a, b) =>
      utf8Compare(a.file, b.file) ||
      a.line - b.line ||
      utf8Compare(a.api, b.api) ||
      utf8Compare(a.command ?? "", b.command ?? "") ||
      utf8Compare(a.command_snippet ?? "", b.command_snippet ?? ""),
  );
}

/**
 * Extracts OS-command execution sinks (`child_process`, `node:child_process`,
 * `execa`, `cross-spawn`, `shelljs`, or configured `os_command_modules`) from a
 * JS/TS AST across all 6 module binding forms (zero regex on source code).
 */
export function extractJsOsCommandCalls(
  rootNode: Node,
  filePath: string,
  symbols: readonly ExtractedSymbol[],
  allowedModules: ReadonlySet<string>,
): FileOsCommandAnalysis {
  const namespaceBindings = new Map<string, string>();
  const defaultCallableBindings = new Map<string, string>();
  const namedSinkBindings = new Map<string, { api: string; module: string }>();
  const localConstObjects = new Map<string, Node>();
  let sawPotentialDirectSink = false;

  const registerPatternFromModule = (pattern: Node | null, modName: string): void => {
    if (!pattern) return;
    if (pattern.type === "identifier") {
      namespaceBindings.set(pattern.text, modName);
      if (!isChildProcessModule(modName)) {
        defaultCallableBindings.set(pattern.text, modName);
      }
      return;
    }
    if (pattern.type === "object_pattern") {
      for (const prop of pattern.namedChildren) {
        if (!prop) continue;
        if (prop.type === "shorthand_property_identifier_pattern") {
          const name = prop.text;
          if (isAllowedMemberApi(modName, name)) {
            namedSinkBindings.set(name, { api: name, module: modName });
          } else if (name === "default" && !isChildProcessModule(modName)) {
            defaultCallableBindings.set(name, modName);
          }
        } else if (prop.type === "pair_pattern") {
          const keyNode = prop.childForFieldName("key");
          const valNode = prop.childForFieldName("value");
          const origName =
            keyNode?.type === "string"
              ? unquoteStaticString(keyNode)
              : keyNode?.text;
          const localName = valNode?.type === "identifier" ? valNode.text : null;
          if (origName && localName) {
            if (isAllowedMemberApi(modName, origName)) {
              namedSinkBindings.set(localName, { api: origName, module: modName });
            } else if (origName === "default" && !isChildProcessModule(modName)) {
              defaultCallableBindings.set(localName, modName);
            }
          }
        }
      }
    }
  };

  // Pass 1: Collect static imports, require() bindings, await import() bindings,
  // `.then(...)` bindings, and local const object literals.
  const cursor1 = rootNode.walk();
  try {
    let visiting = true;
    while (visiting) {
      const node = cursor1.currentNode;

      if (node.type === "import_statement") {
        const spec = unquoteStaticString(node.childForFieldName("source"));
        if (spec && allowedModules.has(spec)) {
          const clause = node.namedChildren.find(
            (c): c is Node => c !== null && c.type === "import_clause",
          );
          if (clause) {
            for (const child of clause.namedChildren) {
              if (!child) continue;
              if (child.type === "identifier") {
                namespaceBindings.set(child.text, spec);
                if (!isChildProcessModule(spec)) {
                  defaultCallableBindings.set(child.text, spec);
                }
              } else if (child.type === "namespace_import") {
                const alias = child.namedChildren.find(
                  (c): c is Node => c !== null && c.type === "identifier",
                );
                if (alias) {
                  namespaceBindings.set(alias.text, spec);
                }
              } else if (child.type === "named_imports") {
                for (const impSpec of child.namedChildren) {
                  if (!impSpec || impSpec.type !== "import_specifier") continue;
                  const orig = impSpec.childForFieldName("name")?.text;
                  const alias = impSpec.childForFieldName("alias")?.text ?? orig;
                  if (orig && alias) {
                    if (isAllowedMemberApi(spec, orig)) {
                      namedSinkBindings.set(alias, { api: orig, module: spec });
                    } else if (orig === "default" && !isChildProcessModule(spec)) {
                      defaultCallableBindings.set(alias, spec);
                    }
                  }
                }
              }
            }
          }
        }
      } else if (node.type === "variable_declarator") {
        const nameNode = node.childForFieldName("name");
        const valNode = node.childForFieldName("value");
        if (nameNode && valNode) {
          const modSpec = extractRequireOrDynamicImportSpec(valNode, allowedModules);
          if (modSpec) {
            registerPatternFromModule(nameNode, modSpec);
          } else {
            const uv = unwrapTransparent(valNode);
            if (nameNode.type === "identifier" && uv?.type === "object") {
              localConstObjects.set(nameNode.text, uv);
            } else if (nameNode.type === "identifier" && uv?.type === "member_expression") {
              const obj = uv.childForFieldName("object");
              const prop = uv.childForFieldName("property")?.text;
              if (obj && prop) {
                const objMod =
                  obj.type === "identifier"
                    ? namespaceBindings.get(obj.text)
                    : extractRequireOrDynamicImportSpec(obj, allowedModules);
                if (objMod && isAllowedMemberApi(objMod, prop)) {
                  namedSinkBindings.set(nameNode.text, { api: prop, module: objMod });
                }
              }
            }
          }
        }
      } else if (node.type === "call_expression") {
        // Track direct inline `require("<pkg>").spawn(...)` / `require("execa")(...)`
        const directFn = unwrapTransparent(node.childForFieldName("function"));
        if (directFn?.type === "member_expression") {
          const obj = unwrapAwaitAndTransparent(directFn.childForFieldName("object"));
          if (obj && obj.type !== "identifier") {
            const modSpec = extractRequireOrDynamicImportSpec(obj, allowedModules);
            if (modSpec) sawPotentialDirectSink = true;
          }
        } else if (directFn?.type === "call_expression") {
          const modSpec = extractRequireOrDynamicImportSpec(directFn, allowedModules);
          if (modSpec && !isChildProcessModule(modSpec)) {
            sawPotentialDirectSink = true;
          }
        }
        // `import("node:child_process").then(({ spawn }) => ...)`
        const fn = node.childForFieldName("function");
        const args = node.childForFieldName("arguments");
        if (
          fn?.type === "member_expression" &&
          fn.childForFieldName("property")?.text === "then" &&
          args
        ) {
          const modSpec = extractRequireOrDynamicImportSpec(
            fn.childForFieldName("object"),
            allowedModules,
          );
          if (modSpec) {
            const cb = args.namedChildren.find((c): c is Node => c !== null);
            if (
              cb &&
              (cb.type === "arrow_function" || cb.type === "function_expression")
            ) {
              const params =
                cb.childForFieldName("parameters") ?? cb.childForFieldName("parameter");
              if (params) {
                if (params.type === "identifier") {
                  registerPatternFromModule(params, modSpec);
                } else {
                  const firstParam = params.namedChildren.find(
                    (c): c is Node => c !== null,
                  );
                  if (firstParam) {
                    const pat =
                      firstParam.type === "required_parameter" ||
                      firstParam.type === "optional_parameter"
                        ? firstParam.childForFieldName("pattern")
                        : firstParam;
                    registerPatternFromModule(pat, modSpec);
                  }
                }
              }
            }
          }
        }
      }

      if (cursor1.gotoFirstChild()) continue;
      while (!cursor1.gotoNextSibling()) {
        if (!cursor1.gotoParent()) {
          visiting = false;
          break;
        }
      }
    }
  } finally {
    cursor1.delete();
  }

  if (
    !sawPotentialDirectSink &&
    namespaceBindings.size === 0 &&
    defaultCallableBindings.size === 0 &&
    namedSinkBindings.size === 0
  ) {
    return { calls: [], callsBySymbol: new Map() };
  }

  // Pass 2: Match sink call expressions
  const calls: OsCommandCall[] = [];
  const callsBySymbol = new Map<string, OsCommandCall[]>();

  const cursor2 = rootNode.walk();
  try {
    let visiting = true;
    while (visiting) {
      const node = cursor2.currentNode;
      if (node.type === "call_expression") {
        const fn = unwrapTransparent(node.childForFieldName("function"));
        let canonicalApi: string | null = null;

        if (fn?.type === "identifier") {
          const named = namedSinkBindings.get(fn.text);
          if (named) {
            canonicalApi = named.api;
          } else {
            const defMod = defaultCallableBindings.get(fn.text);
            if (defMod) {
              canonicalApi = defMod;
            }
          }
        } else if (fn?.type === "member_expression") {
          const obj = unwrapAwaitAndTransparent(fn.childForFieldName("object"));
          const prop = fn.childForFieldName("property")?.text;
          if (obj && prop) {
            let modName: string | null = null;
            if (obj.type === "identifier") {
              modName = namespaceBindings.get(obj.text) ?? null;
            } else {
              modName = extractRequireOrDynamicImportSpec(obj, allowedModules);
            }
            if (modName && isAllowedMemberApi(modName, prop)) {
              canonicalApi = prop;
            }
          }
        } else if (fn?.type === "call_expression") {
          // Direct `require("execa")(...)` / `require("cross-spawn")(...)`
          const modName = extractRequireOrDynamicImportSpec(fn, allowedModules);
          if (modName && !isChildProcessModule(modName)) {
            canonicalApi = modName;
          }
        }

        if (canonicalApi) {
          const record = buildOsCommandCallRecord(
            canonicalApi,
            node,
            filePath,
            localConstObjects,
          );
          calls.push(record);
          const symId = findEnclosingSymbolId(
            node.startPosition.row + 1,
            node.startPosition.column,
            filePath,
            symbols,
          );
          let list = callsBySymbol.get(symId);
          if (!list) {
            list = [];
            callsBySymbol.set(symId, list);
          }
          list.push(record);
        }
      }

      if (cursor2.gotoFirstChild()) continue;
      while (!cursor2.gotoNextSibling()) {
        if (!cursor2.gotoParent()) {
          visiting = false;
          break;
        }
      }
    }
  } finally {
    cursor2.delete();
  }

  return {
    calls: sortOsCommandCalls(calls),
    callsBySymbol,
  };
}
