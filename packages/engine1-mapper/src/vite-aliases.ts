import fs from "node:fs";
import path from "node:path";
import type { Node } from "web-tree-sitter";
import type { WorkspaceJail } from "./jail.js";
import { CodeParser, detectLanguage } from "./parser.js";
import { normalizeLF, toPosix, utf8Compare } from "./utils/determinism.js";
import type { WalkedFile } from "./walker.js";

export interface ViteAliasEntry {
  find: string;
  targetPosix: string;
}

const VITE_CONFIG_BASENAME_RE =
  /^(?:vite|vitest)\.config\.(?:ts|mts|cts|js|mjs|cjs)$/i;

const RELATIVE_MODULE_EXTENSIONS = [
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
] as const;

const MAX_IMPORT_DEPTH = 3;

interface ImportedBinding {
  relSpecifier: string;
  importedName: string; // "default" or named export
}

interface ParsedConfigModule {
  relPosix: string;
  dirAbs: string;
  rootNode: Node;
  localBindings: Map<string, Node>;
  importedBindings: Map<string, ImportedBinding>;
  exportedBindings: Map<string, Node>;
  defaultExport: Node | null;
  dispose: () => void;
}

function dirnamePosix(p: string): string {
  const d = path.posix.dirname(p);
  return d === "." ? "" : d;
}

function unwrapExpr(node: Node | null): Node | null {
  let cur = node;
  while (cur) {
    if (
      cur.type === "parenthesized_expression" ||
      cur.type === "as_expression" ||
      cur.type === "satisfies_expression" ||
      cur.type === "type_assertion" ||
      cur.type === "non_null_expression"
    ) {
      cur = cur.namedChildren[0] ?? null;
      continue;
    }
    break;
  }
  return cur;
}

function extractStaticString(node: Node | null): string | null {
  const n = unwrapExpr(node);
  if (!n) return null;
  if (n.type === "string") {
    const raw = n.text;
    if (raw.length >= 2) {
      const q = raw[0];
      if ((q === '"' || q === "'") && raw[raw.length - 1] === q) {
        return raw
          .slice(1, -1)
          .replace(/\\(['"\\])/g, "$1");
      }
    }
    return null;
  }
  if (n.type === "template_string") {
    // Only allow static template literals with zero `${...}` substitutions
    const hasSub = n.namedChildren.some(
      (c) => c !== null && c.type === "template_substitution",
    );
    if (hasSub) return null;
    const raw = n.text;
    if (raw.length >= 2 && raw[0] === "`" && raw[raw.length - 1] === "`") {
      return raw.slice(1, -1);
    }
  }
  return null;
}

function extractPairKey(keyNode: Node | null): string | null {
  if (!keyNode) return null;
  if (keyNode.type === "property_identifier" || keyNode.type === "identifier") {
    return keyNode.text;
  }
  if (keyNode.type === "string" || keyNode.type === "template_string") {
    return extractStaticString(keyNode);
  }
  if (keyNode.type === "computed_property_name") {
    return extractStaticString(keyNode.namedChildren[0] ?? null);
  }
  return null;
}

function isImportMetaField(node: Node | null, fieldName: string): boolean {
  const n = unwrapExpr(node);
  if (!n || n.type !== "member_expression") return false;
  const obj = n.childForFieldName("object");
  const prop = n.childForFieldName("property");
  return (
    obj !== null &&
    obj.type === "meta_property" &&
    obj.text === "import.meta" &&
    prop !== null &&
    prop.text === fieldName
  );
}

function getCalleeMethodName(fnNode: Node | null): string | null {
  const n = unwrapExpr(fnNode);
  if (!n) return null;
  if (n.type === "identifier") return n.text;
  if (n.type === "member_expression") {
    const prop = n.childForFieldName("property");
    return prop ? prop.text : null;
  }
  return null;
}

function isProcessCwdCall(node: Node | null): boolean {
  const n = unwrapExpr(node);
  if (!n || n.type !== "call_expression") return false;
  const fn = unwrapExpr(n.childForFieldName("function"));
  if (!fn || fn.type !== "member_expression") return false;
  const obj = fn.childForFieldName("object");
  const prop = fn.childForFieldName("property");
  return obj?.text === "process" && prop?.text === "cwd";
}

function isFileUrlToPathImportMetaUrl(node: Node | null): boolean {
  const n = unwrapExpr(node);
  if (!n || n.type !== "call_expression") return false;
  if (getCalleeMethodName(n.childForFieldName("function")) !== "fileURLToPath") {
    return false;
  }
  const args = n.childForFieldName("arguments");
  if (!args) return false;
  const firstArg = args.namedChildren.find((c): c is Node => c !== null) ?? null;
  return isImportMetaField(firstArg, "url");
}

function collectModuleBindings(
  rootNode: Node,
): {
  localBindings: Map<string, Node>;
  importedBindings: Map<string, ImportedBinding>;
  exportedBindings: Map<string, Node>;
  defaultExport: Node | null;
} {
  const localBindings = new Map<string, Node>();
  const importedBindings = new Map<string, ImportedBinding>();
  const exportedBindings = new Map<string, Node>();
  let defaultExport: Node | null = null;

  const recordVarDecl = (declNode: Node, isExported: boolean): void => {
    for (const child of declNode.namedChildren) {
      if (!child || child.type !== "variable_declarator") continue;
      const nameNode = child.childForFieldName("name");
      const valNode = child.childForFieldName("value");
      if (nameNode?.type === "identifier" && valNode) {
        localBindings.set(nameNode.text, valNode);
        if (isExported) {
          exportedBindings.set(nameNode.text, valNode);
        }
      }
    }
  };

  for (const stmt of rootNode.namedChildren) {
    if (!stmt) continue;

    if (stmt.type === "import_statement") {
      const src = extractStaticString(stmt.childForFieldName("source"));
      if (!src || (!src.startsWith("./") && !src.startsWith("../"))) continue;
      const clause = stmt.namedChildren.find(
        (c): c is Node => c !== null && c.type === "import_clause",
      );
      if (!clause) continue;
      for (const ch of clause.namedChildren) {
        if (!ch) continue;
        if (ch.type === "identifier") {
          importedBindings.set(ch.text, { relSpecifier: src, importedName: "default" });
        } else if (ch.type === "named_imports") {
          for (const spec of ch.namedChildren) {
            if (!spec || spec.type !== "import_specifier") continue;
            const orig = spec.childForFieldName("name")?.text;
            const alias = spec.childForFieldName("alias")?.text ?? orig;
            if (orig && alias) {
              importedBindings.set(alias, { relSpecifier: src, importedName: orig });
            }
          }
        }
      }
      continue;
    }

    if (stmt.type === "lexical_declaration" || stmt.type === "variable_declaration") {
      recordVarDecl(stmt, false);
      continue;
    }

    if (stmt.type === "export_statement") {
      const isDefault = stmt.children.some((c) => c !== null && !c.isNamed && c.text === "default");
      if (isDefault) {
        const expr = stmt.childForFieldName("value") ?? stmt.namedChildren[0] ?? null;
        if (expr) defaultExport = expr;
        continue;
      }
      for (const ch of stmt.namedChildren) {
        if (!ch) continue;
        if (ch.type === "lexical_declaration" || ch.type === "variable_declaration") {
          recordVarDecl(ch, true);
        } else if (ch.type === "export_clause") {
          for (const spec of ch.namedChildren) {
            if (!spec || spec.type !== "export_specifier") continue;
            const localName = spec.childForFieldName("name")?.text;
            const expName = spec.childForFieldName("alias")?.text ?? localName;
            if (localName && expName) {
              const target = localBindings.get(localName);
              if (target) exportedBindings.set(expName, target);
            }
          }
        }
      }
    }
  }

  return { localBindings, importedBindings, exportedBindings, defaultExport };
}

function resolveLocalRelativeFile(
  jail: WorkspaceJail,
  fromDirAbs: string,
  relSpecifier: string,
): { absPath: string; relPosix: string } | null {
  const baseAbs = path.resolve(fromDirAbs, relSpecifier);
  const candidates: string[] = [baseAbs];
  if (baseAbs.endsWith(".js") || baseAbs.endsWith(".mjs") || baseAbs.endsWith(".cjs")) {
    const stem = baseAbs.replace(/\.[mc]?js$/, "");
    candidates.push(`${stem}.ts`, `${stem}.mts`, `${stem}.cts`);
  }
  for (const ext of RELATIVE_MODULE_EXTENSIONS) {
    candidates.push(`${baseAbs}${ext}`);
  }
  for (const ext of RELATIVE_MODULE_EXTENSIONS) {
    candidates.push(path.join(baseAbs, `index${ext}`));
  }

  for (const c of candidates) {
    if (!fs.existsSync(c)) continue;
    try {
      const safe = jail.assertExistingInsideJail(c);
      if (fs.statSync(safe).isFile()) {
        return {
          absPath: safe,
          relPosix: toPosix(path.relative(jail.rootReal, safe)),
        };
      }
    } catch {
      // Ignore outside-jail or unreadable
    }
  }
  return null;
}

/**
 * Extracts static `resolve.alias` entries from all `vite.config.*` and
 * `vitest.config.*` files in the workspace using WASM tree-sitter ASTs.
 * Returns a map from POSIX config directory (`""` for repo root) to sorted
 * local workspace alias entries. Package-redirect aliases (non-local strings)
 * are skipped so npm package resolution continues handling them.
 */
export async function extractViteAliasesForWorkspace(
  jail: WorkspaceJail,
  walkedFiles: readonly WalkedFile[],
  codeParser: CodeParser,
): Promise<Map<string, ViteAliasEntry[]>> {
  const resultByDir = new Map<string, ViteAliasEntry[]>();
  const configFiles = walkedFiles
    .filter((f) => VITE_CONFIG_BASENAME_RE.test(path.posix.basename(f.path)))
    .sort((a, b) => {
      // Process `vite.config.*` before `vitest.config.*` in the same directory
      const aIsVitest = path.posix.basename(a.path).toLowerCase().startsWith("vitest.");
      const bIsVitest = path.posix.basename(b.path).toLowerCase().startsWith("vitest.");
      if (aIsVitest !== bIsVitest) return aIsVitest ? 1 : -1;
      return utf8Compare(a.path, b.path);
    });

  if (configFiles.length === 0) {
    return resultByDir;
  }

  const parsedModuleCache = new Map<string, ParsedConfigModule | null>();

  const loadModule = async (
    absPath: string,
    relPosix: string,
  ): Promise<ParsedConfigModule | null> => {
    if (parsedModuleCache.has(relPosix)) {
      return parsedModuleCache.get(relPosix) ?? null;
    }
    const lang = detectLanguage(relPosix);
    if (lang !== "typescript" && lang !== "tsx" && lang !== "javascript") {
      parsedModuleCache.set(relPosix, null);
      return null;
    }
    let source: string;
    try {
      source = normalizeLF(fs.readFileSync(absPath, "utf8"));
    } catch {
      parsedModuleCache.set(relPosix, null);
      return null;
    }
    let parsed;
    try {
      parsed = await codeParser.parse(source, lang);
    } catch {
      parsedModuleCache.set(relPosix, null);
      return null;
    }
    const bindings = collectModuleBindings(parsed.tree.rootNode);
    const mod: ParsedConfigModule = {
      relPosix,
      dirAbs: path.dirname(absPath),
      rootNode: parsed.tree.rootNode,
      ...bindings,
      dispose: () => parsed.tree.delete(),
    };
    parsedModuleCache.set(relPosix, mod);
    return mod;
  };

  const evalPathValue = (
    node: Node | null,
    mod: ParsedConfigModule,
    visitedVars: Set<string>,
  ): { absPath: string; isLocal: boolean } | null => {
    const n = unwrapExpr(node);
    if (!n) return null;

    if (n.type === "identifier") {
      if (n.text === "__dirname") {
        return { absPath: mod.dirAbs, isLocal: true };
      }
      if (visitedVars.has(n.text)) return null;
      const bound = mod.localBindings.get(n.text);
      if (!bound) return null;
      const nextVisited = new Set(visitedVars);
      nextVisited.add(n.text);
      return evalPathValue(bound, mod, nextVisited);
    }

    if (isImportMetaField(n, "dirname")) {
      return { absPath: mod.dirAbs, isLocal: true };
    }

    if (isProcessCwdCall(n)) {
      return { absPath: jail.rootReal, isLocal: true };
    }

    const staticStr = extractStaticString(n);
    if (staticStr !== null) {
      if (staticStr.startsWith("./") || staticStr.startsWith("../")) {
        return { absPath: path.resolve(mod.dirAbs, staticStr), isLocal: true };
      }
      // Bare string (e.g. `'vue/dist/vue.esm-bundler.js'`) is a package redirect, not a local path
      return null;
    }

    if (n.type === "call_expression") {
      const fnName = getCalleeMethodName(n.childForFieldName("function"));
      const argsNode = n.childForFieldName("arguments");
      if (!fnName || !argsNode) return null;
      const argNodes = argsNode.namedChildren.filter((c): c is Node => c !== null);

      if (fnName === "dirname" && argNodes.length === 1) {
        if (isFileUrlToPathImportMetaUrl(argNodes[0] ?? null)) {
          return { absPath: mod.dirAbs, isLocal: true };
        }
        const inner = evalPathValue(argNodes[0] ?? null, mod, visitedVars);
        if (inner) {
          return { absPath: path.dirname(inner.absPath), isLocal: true };
        }
        return null;
      }

      if (fnName === "fileURLToPath" && argNodes.length === 1) {
        const arg0 = unwrapExpr(argNodes[0] ?? null);
        if (arg0 && arg0.type === "new_expression") {
          const ctor = arg0.childForFieldName("constructor");
          const ctorArgs = arg0.childForFieldName("arguments");
          if (ctor?.text === "URL" && ctorArgs) {
            const urlArgs = ctorArgs.namedChildren.filter((c): c is Node => c !== null);
            const relUrl = extractStaticString(urlArgs[0] ?? null);
            if (relUrl !== null && isImportMetaField(urlArgs[1] ?? null, "url")) {
              return { absPath: path.resolve(mod.dirAbs, relUrl), isLocal: true };
            }
          }
        }
        return null;
      }

      if ((fnName === "resolve" || fnName === "join") && argNodes.length >= 1) {
        const segments: string[] = [];
        let hasAbsoluteBase = false;
        for (let i = 0; i < argNodes.length; i++) {
          const arg = unwrapExpr(argNodes[i] ?? null);
          if (!arg) return null;
          const strVal = extractStaticString(arg);
          if (strVal !== null) {
            segments.push(strVal);
            continue;
          }
          const sub = evalPathValue(arg, mod, visitedVars);
          if (!sub) return null;
          if (i === 0) hasAbsoluteBase = true;
          segments.push(sub.absPath);
        }
        if (segments.length === 0) return null;
        const resolvedAbs = hasAbsoluteBase
          ? path.resolve(...segments)
          : path.resolve(mod.dirAbs, ...segments);
        return { absPath: resolvedAbs, isLocal: true };
      }
    }

    return null;
  };

  const toInJailPosix = (absPath: string): string | null => {
    try {
      const safe = jail.assertPathInsideJail(absPath);
      const rel = toPosix(path.relative(jail.rootReal, safe));
      if (rel.startsWith("..") || path.isAbsolute(rel)) return null;
      return rel === "." ? "" : rel;
    } catch {
      return null;
    }
  };

  const extractAliasesFromExpr = async (
    exprNode: Node | null,
    mod: ParsedConfigModule,
    depth: number,
    out: Map<string, string>,
  ): Promise<void> => {
    if (depth > MAX_IMPORT_DEPTH) return;
    const n = unwrapExpr(exprNode);
    if (!n) return;

    if (n.type === "identifier") {
      const localInit = mod.localBindings.get(n.text);
      if (localInit) {
        await extractAliasesFromExpr(localInit, mod, depth + 1, out);
        return;
      }
      const imp = mod.importedBindings.get(n.text);
      if (imp) {
        const target = resolveLocalRelativeFile(jail, mod.dirAbs, imp.relSpecifier);
        if (!target) return;
        const depMod = await loadModule(target.absPath, target.relPosix);
        if (!depMod) return;
        const targetNode =
          imp.importedName === "default"
            ? depMod.defaultExport
            : (depMod.exportedBindings.get(imp.importedName) ??
                depMod.localBindings.get(imp.importedName) ??
                null);
        if (targetNode) {
          await extractAliasesFromExpr(targetNode, depMod, depth + 1, out);
        }
      }
      return;
    }

    if (n.type === "object") {
      for (const child of n.namedChildren) {
        if (!child) continue;
        if (child.type === "spread_element") {
          const spreadArg = child.namedChildren[0] ?? null;
          await extractAliasesFromExpr(spreadArg, mod, depth + 1, out);
          continue;
        }
        if (child.type === "pair") {
          const findKey = extractPairKey(child.childForFieldName("key"));
          if (!findKey) continue;
          const evaluated = evalPathValue(
            child.childForFieldName("value"),
            mod,
            new Set(),
          );
          if (!evaluated || !evaluated.isLocal) continue;
          const targetPosix = toInJailPosix(evaluated.absPath);
          if (targetPosix !== null && !out.has(findKey)) {
            out.set(findKey, targetPosix);
          }
        }
      }
      return;
    }

    if (n.type === "array") {
      for (const elem of n.namedChildren) {
        if (!elem) continue;
        if (elem.type === "spread_element") {
          await extractAliasesFromExpr(elem.namedChildren[0] ?? null, mod, depth + 1, out);
          continue;
        }
        const obj = unwrapExpr(elem);
        if (!obj || obj.type !== "object") continue;
        let findKey: string | null = null;
        let replacementNode: Node | null = null;
        for (const ch of obj.namedChildren) {
          if (!ch || ch.type !== "pair") continue;
          const k = extractPairKey(ch.childForFieldName("key"));
          if (k === "find") {
            findKey = extractStaticString(ch.childForFieldName("value"));
          } else if (k === "replacement") {
            replacementNode = ch.childForFieldName("value");
          }
        }
        if (findKey && replacementNode) {
          const evaluated = evalPathValue(replacementNode, mod, new Set());
          if (evaluated && evaluated.isLocal) {
            const targetPosix = toInJailPosix(evaluated.absPath);
            if (targetPosix !== null && !out.has(findKey)) {
              out.set(findKey, targetPosix);
            }
          }
        }
      }
    }
  };

  try {
    const mergedByDir = new Map<string, Map<string, string>>();

    for (const cfgFile of configFiles) {
      const mod = await loadModule(cfgFile.absPath, cfgFile.path);
      if (!mod) continue;
      const cfgDirPosix = dirnamePosix(cfgFile.path);
      let aliasMap = mergedByDir.get(cfgDirPosix);
      if (!aliasMap) {
        aliasMap = new Map<string, string>();
        mergedByDir.set(cfgDirPosix, aliasMap);
      }

      // Locate every `resolve: { alias: ... }` pair in the config AST
      for (const pair of mod.rootNode.descendantsOfType("pair")) {
        if (!pair) continue;
        if (extractPairKey(pair.childForFieldName("key")) !== "resolve") continue;
        const resolveVal = unwrapExpr(pair.childForFieldName("value"));
        if (!resolveVal) continue;
        // Handle `resolve: resolveObj` identifier indirection or inline object
        const resolveObj =
          resolveVal.type === "identifier"
            ? unwrapExpr(mod.localBindings.get(resolveVal.text) ?? null)
            : resolveVal;
        if (!resolveObj || resolveObj.type !== "object") continue;

        for (const ch of resolveObj.namedChildren) {
          if (!ch) continue;
          if (ch.type === "pair" && extractPairKey(ch.childForFieldName("key")) === "alias") {
            await extractAliasesFromExpr(
              ch.childForFieldName("value"),
              mod,
              0,
              aliasMap,
            );
          } else if (ch.type === "shorthand_property_identifier" && ch.text === "alias") {
            await extractAliasesFromExpr(ch, mod, 0, aliasMap);
          }
        }
      }
    }

    for (const [dirPosix, aliasMap] of mergedByDir.entries()) {
      if (aliasMap.size === 0) continue;
      const entries: ViteAliasEntry[] = [...aliasMap.entries()]
        .map(([find, targetPosix]) => ({ find, targetPosix }))
        .sort(
          (a, b) =>
            b.find.length - a.find.length || utf8Compare(a.find, b.find),
        );
      resultByDir.set(dirPosix, entries);
    }
  } finally {
    for (const mod of parsedModuleCache.values()) {
      mod?.dispose();
    }
  }

  return resultByDir;
}
