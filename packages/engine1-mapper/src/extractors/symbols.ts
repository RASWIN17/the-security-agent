import type { Node, Query, Tree } from "web-tree-sitter";
import {
  CodeParser,
  detectLanguage,
  type SupportedLanguage,
} from "../parser.js";
import { hashContent, toPosix, utf8Compare } from "../utils/determinism.js";

export type SymbolKind = "function" | "class" | "method" | "struct" | "interface";

export interface ExtractedDecorator {
  name: string;
  raw_text: string;
  start_line: number;
  end_line: number;
}

export interface ExtractedSymbol {
  symbol_id: string;
  name: string;
  qualified_name: string;
  kind: SymbolKind;
  start_line: number;
  end_line: number;
  start_col: number;
  exported: boolean;
  decorators: ExtractedDecorator[];
  skeleton: string;
  skeleton_hash: string;
}

export type ImportKind =
  | "named"
  | "default"
  | "namespace"
  | "side_effect"
  | "export_all"
  | "export_namespace"
  | "reexport_named"
  | "require"
  | "dynamic";

export interface ExtractedImport {
  specifier: string | null;
  is_dynamic: boolean;
  kind: ImportKind;
  imported_name: string | null;
  local_name: string | null;
  is_type_only: boolean;
  start_line: number;
  start_col: number;
  raw_specifier_expr?: string;
}

export type ExportKind =
  | "named"
  | "default"
  | "export_all"
  | "export_namespace"
  | "reexport_named"
  | "cjs_default"
  | "cjs_named";

export interface ExtractedExport {
  kind: ExportKind;
  exported_name: string | null;
  local_name: string | null;
  source: string | null;
  symbol_id: string | null;
  start_line: number;
  start_col: number;
}

export interface ExtractedCallSite {
  callee: string;
  receiver: string | null;
  property: string | null;
  enclosing_symbol_id: string | null;
  is_new: boolean;
  start_line: number;
  start_col: number;
}

export interface FileParseResult {
  path: string;
  language: SupportedLanguage;
  has_syntax_errors: boolean;
  symbols: ExtractedSymbol[];
  imports: ExtractedImport[];
  exports: ExtractedExport[];
  call_sites: ExtractedCallSite[];
  file_skeleton: string;
  file_skeleton_hash: string;
}

const COMMENT_NODE_TYPES = new Set([
  "comment",
  "line_comment",
  "block_comment",
  "html_comment",
  "hash_bang_line",
]);

const STRING_LITERAL_NODE_TYPES = new Set([
  "string",
  "string_literal",
  "verbatim_string_literal",
  "interpolated_string_expression",
  "template_string",
  "template_literal_type",
  "concatenated_string",
  "interpreted_string_literal",
  "raw_string_literal",
  "encapsed_string",
  "heredoc",
  "nowdoc",
]);

interface SpanReplacement {
  start: number;
  end: number;
  text: string;
}

/**
 * Generates a secret-free AST skeleton for `node` by stripping all comments and
 * replacing all string/template/JSX-text literals with `""` purely via the AST.
 * Zero regex is run on source code.
 */
export function buildAstSkeleton(node: Node, normalizedSource: string): string {
  const edits: SpanReplacement[] = [];
  const cursor = node.walk();
  try {
    let visiting = true;
    while (visiting) {
      const nodeType = cursor.nodeType;
      let skipSubtree = false;

      if (COMMENT_NODE_TYPES.has(nodeType)) {
        edits.push({
          start: cursor.startIndex,
          end: cursor.endIndex,
          text: "",
        });
        skipSubtree = true;
      } else if (STRING_LITERAL_NODE_TYPES.has(nodeType)) {
        edits.push({
          start: cursor.startIndex,
          end: cursor.endIndex,
          text: '""',
        });
        skipSubtree = true;
      } else if (nodeType === "jsx_text") {
        if (cursor.nodeText.trim().length > 0) {
          edits.push({
            start: cursor.startIndex,
            end: cursor.endIndex,
            text: '""',
          });
        }
        skipSubtree = true;
      }

      if (!skipSubtree && cursor.gotoFirstChild()) {
        continue;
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

  let out = "";
  let pos = node.startIndex;
  for (const edit of edits) {
    if (edit.start < pos) {
      continue;
    }
    out += normalizedSource.slice(pos, edit.start);
    out += edit.text;
    pos = edit.end;
  }
  out += normalizedSource.slice(pos, node.endIndex);

  // Drop blank/whitespace-only lines left behind by stripped comments and trim trailing spaces.
  return out
    .split("\n")
    .map((line) => line.trimEnd())
    .filter((line) => line.length > 0)
    .join("\n");
}

function unquoteStringNode(node: Node): string {
  if (node.type === "string") {
    // Python strings have explicit string_start / string_content / string_end children.
    let hasPythonStart = false;
    let content = "";
    for (const child of node.children) {
      if (!child) continue;
      if (child.type === "string_start") {
        hasPythonStart = true;
      } else if (child.type === "string_content") {
        content += child.text;
      }
    }
    if (hasPythonStart) {
      return content;
    }
  }

  const text = node.text;
  if (text.length >= 2) {
    const first = text[0];
    const last = text[text.length - 1];
    if (
      (first === '"' && last === '"') ||
      (first === "'" && last === "'") ||
      (first === "`" && last === "`")
    ) {
      return text.slice(1, -1);
    }
  }
  return text;
}

function isGoExportedIdentifier(name: string): boolean {
  const first = name[0];
  if (!first) return false;
  return first !== first.toLowerCase() && first === first.toUpperCase();
}

function getDecoratorName(decoratorNode: Node): string {
  const expr = decoratorNode.namedChildren.find((c): c is Node => c !== null);
  if (!expr) {
    return decoratorNode.text;
  }
  if (expr.type === "call_expression" || expr.type === "call") {
    const fn = expr.childForFieldName("function");
    if (fn) {
      return fn.text;
    }
  }
  return expr.text;
}

function extractGoReceiverTypeName(receiverParams: Node): string | null {
  for (const param of receiverParams.namedChildren) {
    if (!param || param.type !== "parameter_declaration") continue;
    const typeNode = param.childForFieldName("type");
    if (!typeNode) continue;
    return unwrapGoTypeIdentifier(typeNode);
  }
  return null;
}

function unwrapGoTypeIdentifier(node: Node): string | null {
  if (node.type === "type_identifier") {
    return node.text;
  }
  if (node.type === "pointer_type") {
    for (const child of node.namedChildren) {
      if (!child) continue;
      const inner = unwrapGoTypeIdentifier(child);
      if (inner) return inner;
    }
  }
  if (node.type === "generic_type") {
    const base = node.childForFieldName("type");
    if (base) return unwrapGoTypeIdentifier(base);
  }
  if (node.type === "qualified_type") {
    return node.text;
  }
  for (const child of node.namedChildren) {
    if (!child) continue;
    const found = unwrapGoTypeIdentifier(child);
    if (found) return found;
  }
  return null;
}

function hasAnonymousChild(node: Node, token: string): boolean {
  for (const child of node.children) {
    if (child && !child.isNamed && child.text === token) {
      return true;
    }
  }
  return false;
}

function getEnclosingDeclarationName(node: Node): string | null {
  switch (node.type) {
    case "class_declaration":
    case "abstract_class_declaration":
    case "class_definition":
    case "function_declaration":
    case "generator_function_declaration":
    case "function_definition":
    case "method_definition":
    case "public_field_definition":
    case "field_definition": {
      const nameNode =
        node.childForFieldName("name") ?? node.childForFieldName("property");
      if (!nameNode) return null;
      return nameNode.type === "string"
        ? unquoteStringNode(nameNode)
        : nameNode.text;
    }
    case "variable_declarator": {
      const nameNode = node.childForFieldName("name");
      return nameNode && nameNode.type === "identifier" ? nameNode.text : null;
    }
    default:
      return null;
  }
}

function buildQualifiedName(
  shortName: string,
  defNode: Node,
  language: SupportedLanguage,
  goReceiverType?: string | null,
): string {
  if (language === "go" && goReceiverType) {
    return `${goReceiverType}.${shortName}`;
  }

  const parents: string[] = [];
  let cursor = defNode.parent;
  while (cursor) {
    if (
      cursor.type === "class_declaration" ||
      cursor.type === "abstract_class_declaration" ||
      cursor.type === "class_definition" ||
      cursor.type === "function_declaration" ||
      cursor.type === "generator_function_declaration" ||
      cursor.type === "function_definition" ||
      cursor.type === "method_definition"
    ) {
      const parentName = getEnclosingDeclarationName(cursor);
      if (parentName) {
        parents.unshift(parentName);
      }
    } else if (cursor.type === "variable_declarator") {
      const valueNode = cursor.childForFieldName("value");
      if (
        valueNode &&
        (valueNode.type === "arrow_function" ||
          valueNode.type === "function_expression" ||
          valueNode.type === "generator_function" ||
          valueNode.type === "class")
      ) {
        const parentName = getEnclosingDeclarationName(cursor);
        if (parentName) {
          parents.unshift(parentName);
        }
      }
    }
    cursor = cursor.parent;
  }

  return parents.length > 0 ? `${parents.join(".")}.${shortName}` : shortName;
}

function hasEnclosingClass(node: Node): boolean {
  let cursor = node.parent;
  while (cursor) {
    if (
      cursor.type === "class_definition" ||
      cursor.type === "class_declaration" ||
      cursor.type === "abstract_class_declaration" ||
      cursor.type === "class"
    ) {
      return true;
    }
    cursor = cursor.parent;
  }
  return false;
}

function isModuleTopLevel(node: Node, language: SupportedLanguage): boolean {
  let cursor = node.parent;
  while (cursor) {
    if (language === "python") {
      if (cursor.type === "module") return true;
      if (cursor.type === "decorated_definition") {
        cursor = cursor.parent;
        continue;
      }
      return false;
    }
    if (language === "go") {
      return cursor.type === "source_file" || cursor.type === "type_declaration";
    }
    // JS/TS/TSX
    if (cursor.type === "program") return true;
    if (
      cursor.type === "export_statement" ||
      cursor.type === "lexical_declaration" ||
      cursor.type === "variable_declaration"
    ) {
      cursor = cursor.parent;
      continue;
    }
    return false;
  }
  return false;
}

function isDirectlyExportedJsTs(defNode: Node): { exported: boolean; isDefault: boolean } {
  let cursor = defNode.parent;
  while (cursor) {
    if (cursor.type === "export_statement") {
      return { exported: true, isDefault: hasAnonymousChild(cursor, "default") };
    }
    if (
      cursor.type === "lexical_declaration" ||
      cursor.type === "variable_declaration"
    ) {
      cursor = cursor.parent;
      continue;
    }
    break;
  }
  return { exported: false, isDefault: false };
}

function findDecoratorTarget(decoratorNode: Node, language: SupportedLanguage): Node | null {
  const parent = decoratorNode.parent;
  if (!parent) return null;

  if (language === "python") {
    if (parent.type === "decorated_definition") {
      return parent.childForFieldName("definition");
    }
    return null;
  }

  // TS / TSX / JS
  if (
    parent.type === "class_declaration" ||
    parent.type === "abstract_class_declaration" ||
    parent.type === "class"
  ) {
    return parent;
  }

  if (parent.type === "export_statement") {
    return parent.childForFieldName("declaration") ?? parent.childForFieldName("value");
  }

  if (parent.type === "class_body") {
    let sib = decoratorNode.nextNamedSibling;
    while (sib && (sib.type === "decorator" || COMMENT_NODE_TYPES.has(sib.type))) {
      sib = sib.nextNamedSibling;
    }
    return sib;
  }

  return null;
}

function extractCalleeParts(
  calleeNode: Node,
  language: SupportedLanguage,
  normalizedSource: string,
): { callee: string; receiver: string | null; property: string | null } {
  if (calleeNode.type === "identifier" || calleeNode.type === "super") {
    return { callee: calleeNode.text, receiver: null, property: null };
  }

  if (
    (language === "typescript" || language === "tsx" || language === "javascript") &&
    calleeNode.type === "member_expression"
  ) {
    const obj = calleeNode.childForFieldName("object");
    const prop = calleeNode.childForFieldName("property");
    const propText = prop ? prop.text : "";
    const receiverText = obj ? summarizeReceiver(obj, normalizedSource) : null;
    const callee = receiverText ? `${receiverText}.${propText}` : propText;
    return { callee, receiver: receiverText, property: propText || null };
  }

  if (language === "python" && calleeNode.type === "attribute") {
    const obj = calleeNode.childForFieldName("object");
    const attr = calleeNode.childForFieldName("attribute");
    const propText = attr ? attr.text : "";
    const receiverText = obj ? summarizeReceiver(obj, normalizedSource) : null;
    const callee = receiverText ? `${receiverText}.${propText}` : propText;
    return { callee, receiver: receiverText, property: propText || null };
  }

  if (language === "go" && calleeNode.type === "selector_expression") {
    const operand = calleeNode.childForFieldName("operand");
    const field = calleeNode.childForFieldName("field");
    const propText = field ? field.text : "";
    const receiverText = operand ? summarizeReceiver(operand, normalizedSource) : null;
    const callee = receiverText ? `${receiverText}.${propText}` : propText;
    return { callee, receiver: receiverText, property: propText || null };
  }

  // Fallback for complex expressions (e.g., IIFE or indexed callee) — sanitize strings/comments.
  const sanitized = buildAstSkeleton(calleeNode, normalizedSource);
  return { callee: sanitized, receiver: null, property: null };
}

function summarizeReceiver(node: Node, normalizedSource: string): string {
  if (
    node.type === "identifier" ||
    node.type === "this" ||
    node.type === "super"
  ) {
    return node.text;
  }
  if (
    node.type === "member_expression" ||
    node.type === "attribute" ||
    node.type === "selector_expression"
  ) {
    const left =
      node.childForFieldName("object") ?? node.childForFieldName("operand");
    const right =
      node.childForFieldName("property") ??
      node.childForFieldName("attribute") ??
      node.childForFieldName("field");
    if (left && right) {
      return `${summarizeReceiver(left, normalizedSource)}.${right.text}`;
    }
  }
  return buildAstSkeleton(node, normalizedSource);
}

function extractJsTsImportsFromStatement(stmtNode: Node): ExtractedImport[] {
  const sourceNode = stmtNode.childForFieldName("source");
  if (!sourceNode) return [];
  const specifier = unquoteStringNode(sourceNode);
  const start_line = stmtNode.startPosition.row + 1;
  const start_col = stmtNode.startPosition.column;
  const is_type_only = hasAnonymousChild(stmtNode, "type");

  const clause = stmtNode.namedChildren.find(
    (c): c is Node => c !== null && c.type === "import_clause",
  );
  if (!clause) {
    return [
      {
        specifier,
        is_dynamic: false,
        kind: "side_effect",
        imported_name: null,
        local_name: null,
        is_type_only,
        start_line,
        start_col,
      },
    ];
  }

  const results: ExtractedImport[] = [];

  for (const child of clause.namedChildren) {
    if (!child) continue;
    if (child.type === "identifier") {
      results.push({
        specifier,
        is_dynamic: false,
        kind: "default",
        imported_name: "default",
        local_name: child.text,
        is_type_only,
        start_line,
        start_col,
      });
    } else if (child.type === "namespace_import") {
      const aliasNode = child.namedChildren.find(
        (n): n is Node => n !== null && n.type === "identifier",
      );
      results.push({
        specifier,
        is_dynamic: false,
        kind: "namespace",
        imported_name: "*",
        local_name: aliasNode ? aliasNode.text : null,
        is_type_only,
        start_line,
        start_col,
      });
    } else if (child.type === "named_imports") {
      for (const spec of child.namedChildren) {
        if (!spec || spec.type !== "import_specifier") continue;
        const origNode = spec.childForFieldName("name");
        const aliasNode = spec.childForFieldName("alias");
        const importedName = origNode ? origNode.text : null;
        const localName = aliasNode ? aliasNode.text : importedName;
        const specTypeOnly = is_type_only || hasAnonymousChild(spec, "type");
        results.push({
          specifier,
          is_dynamic: false,
          kind: "named",
          imported_name: importedName,
          local_name: localName,
          is_type_only: specTypeOnly,
          start_line: spec.startPosition.row + 1,
          start_col: spec.startPosition.column,
        });
      }
    }
  }

  return results;
}

function extractRequireCallImports(callNode: Node, argsNode: Node): ExtractedImport[] {
  const firstArg = argsNode.namedChildren.find((c): c is Node => c !== null);
  const start_line = callNode.startPosition.row + 1;
  const start_col = callNode.startPosition.column;

  if (!firstArg) {
    return [];
  }

  if (firstArg.type !== "string") {
    return [
      {
        specifier: null,
        is_dynamic: true,
        kind: "dynamic",
        imported_name: null,
        local_name: null,
        is_type_only: false,
        start_line,
        start_col,
        raw_specifier_expr: firstArg.text,
      },
    ];
  }

  const specifier = unquoteStringNode(firstArg);
  const parent = callNode.parent;

  if (parent && parent.type === "variable_declarator") {
    const nameNode = parent.childForFieldName("name");
    if (nameNode && nameNode.type === "identifier") {
      return [
        {
          specifier,
          is_dynamic: false,
          kind: "require",
          imported_name: "default",
          local_name: nameNode.text,
          is_type_only: false,
          start_line,
          start_col,
        },
      ];
    }
    if (nameNode && nameNode.type === "object_pattern") {
      const results: ExtractedImport[] = [];
      for (const prop of nameNode.namedChildren) {
        if (!prop) continue;
        if (prop.type === "shorthand_property_identifier_pattern") {
          results.push({
            specifier,
            is_dynamic: false,
            kind: "named",
            imported_name: prop.text,
            local_name: prop.text,
            is_type_only: false,
            start_line,
            start_col,
          });
        } else if (prop.type === "pair_pattern") {
          const key = prop.childForFieldName("key");
          const val = prop.childForFieldName("value");
          if (key && val && val.type === "identifier") {
            results.push({
              specifier,
              is_dynamic: false,
              kind: "named",
              imported_name: key.text,
              local_name: val.text,
              is_type_only: false,
              start_line,
              start_col,
            });
          }
        }
      }
      if (results.length > 0) {
        return results;
      }
    }
  }

  return [
    {
      specifier,
      is_dynamic: false,
      kind: "require",
      imported_name: "default",
      local_name: null,
      is_type_only: false,
      start_line,
      start_col,
    },
  ];
}

function extractPythonImportsFromImportStatement(stmtNode: Node): ExtractedImport[] {
  const results: ExtractedImport[] = [];
  const start_line = stmtNode.startPosition.row + 1;
  const start_col = stmtNode.startPosition.column;

  for (const child of stmtNode.namedChildren) {
    if (!child) continue;
    if (child.type === "dotted_name") {
      const mod = child.text;
      const topLocal = mod.split(".")[0] ?? mod;
      results.push({
        specifier: mod,
        is_dynamic: false,
        kind: "namespace",
        imported_name: "*",
        local_name: topLocal,
        is_type_only: false,
        start_line,
        start_col,
      });
    } else if (child.type === "aliased_import") {
      const modNode = child.childForFieldName("name");
      const aliasNode = child.childForFieldName("alias");
      if (modNode) {
        results.push({
          specifier: modNode.text,
          is_dynamic: false,
          kind: "namespace",
          imported_name: "*",
          local_name: aliasNode ? aliasNode.text : modNode.text,
          is_type_only: false,
          start_line,
          start_col,
        });
      }
    }
  }
  return results;
}

function extractPythonImportsFromFromStatement(stmtNode: Node): ExtractedImport[] {
  const results: ExtractedImport[] = [];
  const start_line = stmtNode.startPosition.row + 1;
  const start_col = stmtNode.startPosition.column;

  const moduleNameNode = stmtNode.childForFieldName("module_name");
  const specifier = moduleNameNode ? moduleNameNode.text : null;

  for (const child of stmtNode.namedChildren) {
    if (!child) continue;
    if (moduleNameNode && child.id === moduleNameNode.id) continue;

    if (child.type === "wildcard_import") {
      results.push({
        specifier,
        is_dynamic: false,
        kind: "namespace",
        imported_name: "*",
        local_name: "*",
        is_type_only: false,
        start_line,
        start_col,
      });
    } else if (child.type === "dotted_name" || child.type === "identifier") {
      results.push({
        specifier,
        is_dynamic: false,
        kind: "named",
        imported_name: child.text,
        local_name: child.text,
        is_type_only: false,
        start_line,
        start_col,
      });
    } else if (child.type === "aliased_import") {
      const nameNode = child.childForFieldName("name");
      const aliasNode = child.childForFieldName("alias");
      if (nameNode) {
        results.push({
          specifier,
          is_dynamic: false,
          kind: "named",
          imported_name: nameNode.text,
          local_name: aliasNode ? aliasNode.text : nameNode.text,
          is_type_only: false,
          start_line,
          start_col,
        });
      }
    }
  }

  return results;
}

function extractGoImportSpec(specNode: Node, pathNode: Node): ExtractedImport {
  const specifier = unquoteStringNode(pathNode);
  const start_line = specNode.startPosition.row + 1;
  const start_col = specNode.startPosition.column;
  const nameNode = specNode.childForFieldName("name");

  if (nameNode) {
    if (nameNode.type === "blank_identifier") {
      return {
        specifier,
        is_dynamic: false,
        kind: "side_effect",
        imported_name: null,
        local_name: null,
        is_type_only: false,
        start_line,
        start_col,
      };
    }
    if (nameNode.type === "dot") {
      return {
        specifier,
        is_dynamic: false,
        kind: "namespace",
        imported_name: "*",
        local_name: ".",
        is_type_only: false,
        start_line,
        start_col,
      };
    }
    return {
      specifier,
      is_dynamic: false,
      kind: "namespace",
      imported_name: "*",
      local_name: nameNode.text,
      is_type_only: false,
      start_line,
      start_col,
    };
  }

  const segments = specifier.split("/").filter(Boolean);
  const defaultAlias = segments[segments.length - 1] ?? specifier;
  return {
    specifier,
    is_dynamic: false,
    kind: "namespace",
    imported_name: "*",
    local_name: defaultAlias,
    is_type_only: false,
    start_line,
    start_col,
  };
}

interface PendingSymbol {
  node: Node;
  name: string;
  qualifiedName: string;
  kind: SymbolKind;
  exported: boolean;
  start_line: number;
  end_line: number;
  start_col: number;
}

/**
 * Extracts unified symbols, decorators, imports, exports, call sites, and
 * secret-free AST skeletons from an already-parsed Tree-Sitter `Tree` and compiled `Query`.
 */
export function extractFileSymbolsFromTree(
  relPath: string,
  language: SupportedLanguage,
  normalizedSource: string,
  tree: Tree,
  query: Query,
): FileParseResult {
  const posixPath = toPosix(relPath);
  const matches = query.matches(tree.rootNode);

  // 1. Collect decorators mapped to target AST node id.
  const decoratorsByTargetNodeId = new Map<number, Node[]>();
  const seenDecoratorIds = new Set<number>();

  // 2. Collect candidate symbols, imports, exports, python __all__, and raw calls.
  const pendingSymbolsByNodeId = new Map<number, PendingSymbol>();
  const imports: ExtractedImport[] = [];
  const exportsList: ExtractedExport[] = [];
  const pyAllNames = new Set<string>();
  let hasPyAll = false;

  const seenImportStmtIds = new Set<number>();
  const seenExportStmtIds = new Set<number>();
  const seenCallNodeIds = new Set<number>();
  const specialCallIds = new Set<number>(); // dynamic import() / require()

  const rawCalls: Array<{
    callNode: Node;
    calleeNode: Node;
    isNew: boolean;
  }> = [];

  const exportedLocalNames = new Set<string>();
  const exportStatements: Node[] = [];
  const cjsExportMatches: Array<{ obj: string; prop: string; rhs: Node; assignNode: Node }> = [];

  for (const match of matches) {
    const captureMap = new Map<string, Node>();
    for (const cap of match.captures) {
      captureMap.set(cap.name, cap.node);
    }

    // Decorators
    const decNode = captureMap.get("decorator");
    if (decNode && !seenDecoratorIds.has(decNode.id)) {
      seenDecoratorIds.add(decNode.id);
      const target = findDecoratorTarget(decNode, language);
      if (target) {
        let list = decoratorsByTargetNodeId.get(target.id);
        if (!list) {
          list = [];
          decoratorsByTargetNodeId.set(target.id, list);
        }
        list.push(decNode);
      }
      continue;
    }

    // Python __all__
    const pyAllVal = captureMap.get("py_all.value");
    if (pyAllVal) {
      hasPyAll = true;
      for (const elem of pyAllVal.namedChildren) {
        if (elem && elem.type === "string") {
          pyAllNames.add(unquoteStringNode(elem));
        }
      }
      continue;
    }

    // Functions
    const fnDef = captureMap.get("fn.def");
    const fnVarDef = captureMap.get("fn.var_def");
    const fnDefaultAnon = captureMap.get("fn.default_anon");
    const fnNameNode = captureMap.get("fn.name");

    if (fnDef && fnNameNode && !pendingSymbolsByNodeId.has(fnDef.id)) {
      const shortName = fnNameNode.text;
      const isPyMethod = language === "python" && hasEnclosingClass(fnDef);
      const kind: SymbolKind = isPyMethod ? "method" : "function";
      const qualifiedName = buildQualifiedName(shortName, fnDef, language);
      let exported = false;
      if (language === "go") {
        exported = isModuleTopLevel(fnDef, language) && isGoExportedIdentifier(shortName);
      } else if (language === "python") {
        exported = isModuleTopLevel(fnDef, language) && !shortName.startsWith("_");
      } else {
        exported = isDirectlyExportedJsTs(fnDef).exported;
      }

      pendingSymbolsByNodeId.set(fnDef.id, {
        node: fnDef,
        name: shortName,
        qualifiedName,
        kind,
        exported,
        start_line: fnDef.startPosition.row + 1,
        end_line: fnDef.endPosition.row + 1,
        start_col: fnDef.startPosition.column,
      });
      continue;
    }

    if (fnVarDef && fnNameNode && !pendingSymbolsByNodeId.has(fnVarDef.id)) {
      const shortName = fnNameNode.text;
      const qualifiedName = buildQualifiedName(shortName, fnVarDef, language);
      const exported = isDirectlyExportedJsTs(fnVarDef).exported;
      pendingSymbolsByNodeId.set(fnVarDef.id, {
        node: fnVarDef,
        name: shortName,
        qualifiedName,
        kind: "function",
        exported,
        start_line: fnVarDef.startPosition.row + 1,
        end_line: fnVarDef.endPosition.row + 1,
        start_col: fnVarDef.startPosition.column,
      });
      continue;
    }

    if (fnDefaultAnon && !pendingSymbolsByNodeId.has(fnDefaultAnon.id)) {
      const explicitName = fnDefaultAnon.childForFieldName("name")?.text;
      const shortName = explicitName || "default";
      pendingSymbolsByNodeId.set(fnDefaultAnon.id, {
        node: fnDefaultAnon,
        name: shortName,
        qualifiedName: shortName,
        kind: "function",
        exported: true,
        start_line: fnDefaultAnon.startPosition.row + 1,
        end_line: fnDefaultAnon.endPosition.row + 1,
        start_col: fnDefaultAnon.startPosition.column,
      });
      continue;
    }

    // Classes / Go Structs & Interfaces
    const classDef = captureMap.get("class.def") ?? captureMap.get("class.var_def");
    const classNameNode = captureMap.get("class.name");
    if (classDef && classNameNode && !pendingSymbolsByNodeId.has(classDef.id)) {
      const shortName = classNameNode.text;
      const qualifiedName = buildQualifiedName(shortName, classDef, language);
      let kind: SymbolKind = "class";
      let exported = false;

      if (language === "go") {
        const typeChild = classDef.childForFieldName("type");
        kind = typeChild?.type === "interface_type" ? "interface" : "struct";
        exported = isGoExportedIdentifier(shortName);
      } else if (language === "python") {
        exported = isModuleTopLevel(classDef, language) && !shortName.startsWith("_");
      } else {
        exported = isDirectlyExportedJsTs(classDef).exported;
      }

      pendingSymbolsByNodeId.set(classDef.id, {
        node: classDef,
        name: shortName,
        qualifiedName,
        kind,
        exported,
        start_line: classDef.startPosition.row + 1,
        end_line: classDef.endPosition.row + 1,
        start_col: classDef.startPosition.column,
      });
      continue;
    }

    // Methods & Class function fields
    const methodDef = captureMap.get("method.def") ?? captureMap.get("method.field_def");
    const methodNameNode = captureMap.get("method.name");
    if (methodDef && methodNameNode && !pendingSymbolsByNodeId.has(methodDef.id)) {
      const shortName =
        methodNameNode.type === "string"
          ? unquoteStringNode(methodNameNode)
          : methodNameNode.text;
      const goReceiverNode = captureMap.get("method.receiver");
      const goReceiverType = goReceiverNode
        ? extractGoReceiverTypeName(goReceiverNode)
        : null;
      const qualifiedName = buildQualifiedName(
        shortName,
        methodDef,
        language,
        goReceiverType,
      );
      const exported =
        language === "go" ? isGoExportedIdentifier(shortName) : false;

      pendingSymbolsByNodeId.set(methodDef.id, {
        node: methodDef,
        name: shortName,
        qualifiedName,
        kind: "method",
        exported,
        start_line: methodDef.startPosition.row + 1,
        end_line: methodDef.endPosition.row + 1,
        start_col: methodDef.startPosition.column,
      });
      continue;
    }

    // Static ES Imports (JS/TS) or Python `import ...`
    const importStmt = captureMap.get("import.stmt");
    if (importStmt && !seenImportStmtIds.has(importStmt.id)) {
      seenImportStmtIds.add(importStmt.id);
      if (language === "python") {
        imports.push(...extractPythonImportsFromImportStatement(importStmt));
      } else {
        imports.push(...extractJsTsImportsFromStatement(importStmt));
      }
      continue;
    }

    // Python `from ... import ...`
    const importFromStmt = captureMap.get("import_from.stmt");
    if (importFromStmt && !seenImportStmtIds.has(importFromStmt.id)) {
      seenImportStmtIds.add(importFromStmt.id);
      imports.push(...extractPythonImportsFromFromStatement(importFromStmt));
      continue;
    }

    // TS `import x = require("./y")`
    const importReqStmt = captureMap.get("import_req.stmt");
    const importReqName = captureMap.get("import_req.name");
    const importReqSource = captureMap.get("import_req.source");
    if (
      importReqStmt &&
      importReqName &&
      importReqSource &&
      !seenImportStmtIds.has(importReqStmt.id)
    ) {
      seenImportStmtIds.add(importReqStmt.id);
      imports.push({
        specifier: unquoteStringNode(importReqSource),
        is_dynamic: false,
        kind: "require",
        imported_name: "default",
        local_name: importReqName.text,
        is_type_only: false,
        start_line: importReqStmt.startPosition.row + 1,
        start_col: importReqStmt.startPosition.column,
      });
      continue;
    }

    // Go `import_spec`
    const goImportSpec = captureMap.get("import.spec");
    const goImportPath = captureMap.get("import.path");
    if (goImportSpec && goImportPath && !seenImportStmtIds.has(goImportSpec.id)) {
      seenImportStmtIds.add(goImportSpec.id);
      imports.push(extractGoImportSpec(goImportSpec, goImportPath));
      continue;
    }

    // Dynamic `import(...)`
    const dynImportCall = captureMap.get("dyn_import.call");
    const dynImportArgs = captureMap.get("dyn_import.args");
    if (dynImportCall && dynImportArgs) {
      specialCallIds.add(dynImportCall.id);
      if (!seenImportStmtIds.has(dynImportCall.id)) {
        seenImportStmtIds.add(dynImportCall.id);
        const firstArg = dynImportArgs.namedChildren.find((c): c is Node => c !== null);
        if (firstArg && firstArg.type === "string") {
          imports.push({
            specifier: unquoteStringNode(firstArg),
            is_dynamic: true,
            kind: "dynamic",
            imported_name: "*",
            local_name: null,
            is_type_only: false,
            start_line: dynImportCall.startPosition.row + 1,
            start_col: dynImportCall.startPosition.column,
          });
        } else {
          imports.push({
            specifier: null,
            is_dynamic: true,
            kind: "dynamic",
            imported_name: null,
            local_name: null,
            is_type_only: false,
            start_line: dynImportCall.startPosition.row + 1,
            start_col: dynImportCall.startPosition.column,
            raw_specifier_expr: firstArg ? firstArg.text : "",
          });
        }
      }
      continue;
    }

    // CommonJS `require(...)`
    const reqCall = captureMap.get("require.call");
    const reqArgs = captureMap.get("require.args");
    if (reqCall && reqArgs) {
      specialCallIds.add(reqCall.id);
      if (!seenImportStmtIds.has(reqCall.id)) {
        seenImportStmtIds.add(reqCall.id);
        imports.push(...extractRequireCallImports(reqCall, reqArgs));
      }
      continue;
    }

    // ES Export statements
    const exportStmt = captureMap.get("export.stmt");
    if (exportStmt && !seenExportStmtIds.has(exportStmt.id)) {
      seenExportStmtIds.add(exportStmt.id);
      exportStatements.push(exportStmt);
      continue;
    }

    // CommonJS exports
    const cjsAssign = captureMap.get("cjs_export.assign");
    const cjsObj = captureMap.get("cjs_export.obj");
    const cjsProp = captureMap.get("cjs_export.prop");
    const cjsRhs = captureMap.get("cjs_export.rhs");
    if (cjsAssign && cjsObj && cjsProp && cjsRhs && !seenExportStmtIds.has(cjsAssign.id)) {
      seenExportStmtIds.add(cjsAssign.id);
      cjsExportMatches.push({
        obj: cjsObj.text,
        prop: cjsProp.text,
        rhs: cjsRhs,
        assignNode: cjsAssign,
      });
      continue;
    }

    // Call sites & `new` expressions
    const callExpr = captureMap.get("call.expr");
    const callCallee = captureMap.get("call.callee");
    if (callExpr && callCallee && !seenCallNodeIds.has(callExpr.id)) {
      seenCallNodeIds.add(callExpr.id);
      rawCalls.push({ callNode: callExpr, calleeNode: callCallee, isNew: false });
      continue;
    }

    const newExpr = captureMap.get("new.expr");
    const newCallee = captureMap.get("new.callee");
    if (newExpr && newCallee && !seenCallNodeIds.has(newExpr.id)) {
      seenCallNodeIds.add(newExpr.id);
      rawCalls.push({ callNode: newExpr, calleeNode: newCallee, isNew: true });
      continue;
    }
  }

  // 3. Finalize deterministic symbol_ids (disambiguating any exact collisions in source order).
  const orderedPending = [...pendingSymbolsByNodeId.values()].sort(
    (a, b) =>
      a.start_line - b.start_line ||
      a.start_col - b.start_col ||
      utf8Compare(a.qualifiedName, b.qualifiedName),
  );

  // Apply Python __all__ override when present
  if (language === "python" && hasPyAll) {
    for (const sym of orderedPending) {
      sym.exported =
        isModuleTopLevel(sym.node, "python") && pyAllNames.has(sym.name);
    }
  }

  const nameCounts = new Map<string, number>();
  const nodeIdToSymbolId = new Map<number, string>();
  const topLevelNameToSymbolId = new Map<string, string>();
  const symbolsById = new Map<string, ExtractedSymbol>();

  for (const sym of orderedPending) {
    const count = (nameCounts.get(sym.qualifiedName) ?? 0) + 1;
    nameCounts.set(sym.qualifiedName, count);
    const disambiguatedQualified =
      count === 1 ? sym.qualifiedName : `${sym.qualifiedName}#${count}`;
    const symbol_id = `${posixPath}::${disambiguatedQualified}`;

    nodeIdToSymbolId.set(sym.node.id, symbol_id);
    // Also map enclosing arrow/function value node for `const f = () => {}` so calls inside map cleanly.
    if (
      sym.node.type === "variable_declarator" ||
      sym.node.type === "public_field_definition" ||
      sym.node.type === "field_definition"
    ) {
      const valueNode = sym.node.childForFieldName("value");
      if (valueNode) {
        nodeIdToSymbolId.set(valueNode.id, symbol_id);
      }
    }

    if (isModuleTopLevel(sym.node, language) && !topLevelNameToSymbolId.has(sym.name)) {
      topLevelNameToSymbolId.set(sym.name, symbol_id);
    }

    const decNodes = (decoratorsByTargetNodeId.get(sym.node.id) ?? []).sort(
      (a, b) =>
        a.startPosition.row - b.startPosition.row ||
        a.startPosition.column - b.startPosition.column,
    );

    const decorators: ExtractedDecorator[] = decNodes.map((dn) => ({
      name: getDecoratorName(dn),
      raw_text: dn.text,
      start_line: dn.startPosition.row + 1,
      end_line: dn.endPosition.row + 1,
    }));

    // Build secret-free AST skeleton (prepend external decorators sanitized via AST).
    const externalDecSkeletons: string[] = [];
    for (const dn of decNodes) {
      if (dn.startIndex < sym.node.startIndex || dn.endIndex > sym.node.endIndex) {
        const decSkel = buildAstSkeleton(dn, normalizedSource);
        if (decSkel.length > 0) {
          externalDecSkeletons.push(decSkel);
        }
      }
    }
    const bodySkeleton = buildAstSkeleton(sym.node, normalizedSource);
    const skeleton =
      externalDecSkeletons.length > 0
        ? `${externalDecSkeletons.join("\n")}\n${bodySkeleton}`
        : bodySkeleton;
    const skeleton_hash = hashContent(skeleton);

    const extracted: ExtractedSymbol = {
      symbol_id,
      name: sym.name,
      qualified_name: disambiguatedQualified,
      kind: sym.kind,
      start_line: sym.start_line,
      end_line: sym.end_line,
      start_col: sym.start_col,
      exported: sym.exported,
      decorators,
      skeleton,
      skeleton_hash,
    };
    symbolsById.set(symbol_id, extracted);
  }

  // 4. Process ES export statements & re-exports (including `export *`).
  for (const stmt of exportStatements) {
    const start_line = stmt.startPosition.row + 1;
    const start_col = stmt.startPosition.column;
    const sourceNode = stmt.childForFieldName("source");
    const sourceSpec = sourceNode ? unquoteStringNode(sourceNode) : null;
    const isDefault = hasAnonymousChild(stmt, "default");

    const nsExport = stmt.namedChildren.find(
      (c): c is Node => c !== null && c.type === "namespace_export",
    );
    const exportClause = stmt.namedChildren.find(
      (c): c is Node => c !== null && c.type === "export_clause",
    );
    const declaration = stmt.childForFieldName("declaration");
    const valueNode = stmt.childForFieldName("value");

    if (sourceSpec !== null) {
      if (nsExport) {
        const aliasNode = nsExport.namedChildren.find(
          (c): c is Node => c !== null && c.type === "identifier",
        );
        const exportedName = aliasNode ? aliasNode.text : "*";
        exportsList.push({
          kind: "export_namespace",
          exported_name: exportedName,
          local_name: null,
          source: sourceSpec,
          symbol_id: null,
          start_line,
          start_col,
        });
        imports.push({
          specifier: sourceSpec,
          is_dynamic: false,
          kind: "export_namespace",
          imported_name: "*",
          local_name: exportedName,
          is_type_only: hasAnonymousChild(stmt, "type"),
          start_line,
          start_col,
        });
      } else if (exportClause) {
        const stmtTypeOnly = hasAnonymousChild(stmt, "type");
        for (const spec of exportClause.namedChildren) {
          if (!spec || spec.type !== "export_specifier") continue;
          const origNode = spec.childForFieldName("name");
          const aliasNode = spec.childForFieldName("alias");
          const origName = origNode ? origNode.text : null;
          const exportedName = aliasNode ? aliasNode.text : origName;
          const specTypeOnly = stmtTypeOnly || hasAnonymousChild(spec, "type");
          exportsList.push({
            kind: "reexport_named",
            exported_name: exportedName,
            local_name: origName,
            source: sourceSpec,
            symbol_id: null,
            start_line: spec.startPosition.row + 1,
            start_col: spec.startPosition.column,
          });
          imports.push({
            specifier: sourceSpec,
            is_dynamic: false,
            kind: "reexport_named",
            imported_name: origName,
            local_name: exportedName,
            is_type_only: specTypeOnly,
            start_line: spec.startPosition.row + 1,
            start_col: spec.startPosition.column,
          });
        }
      } else if (hasAnonymousChild(stmt, "*")) {
        exportsList.push({
          kind: "export_all",
          exported_name: "*",
          local_name: null,
          source: sourceSpec,
          symbol_id: null,
          start_line,
          start_col,
        });
        imports.push({
          specifier: sourceSpec,
          is_dynamic: false,
          kind: "export_all",
          imported_name: "*",
          local_name: null,
          is_type_only: hasAnonymousChild(stmt, "type"),
          start_line,
          start_col,
        });
      }
      continue;
    }

    if (exportClause) {
      for (const spec of exportClause.namedChildren) {
        if (!spec || spec.type !== "export_specifier") continue;
        const origNode = spec.childForFieldName("name");
        const aliasNode = spec.childForFieldName("alias");
        const localName = origNode ? origNode.text : null;
        const exportedName = aliasNode ? aliasNode.text : localName;
        if (localName) {
          exportedLocalNames.add(localName);
        }
        const linkedId = localName
          ? (topLevelNameToSymbolId.get(localName) ?? null)
          : null;
        exportsList.push({
          kind: "named",
          exported_name: exportedName,
          local_name: localName,
          source: null,
          symbol_id: linkedId,
          start_line: spec.startPosition.row + 1,
          start_col: spec.startPosition.column,
        });
      }
      continue;
    }

    if (declaration) {
      const directId = nodeIdToSymbolId.get(declaration.id);
      if (directId) {
        const sym = symbolsById.get(directId);
        exportsList.push({
          kind: isDefault ? "default" : "named",
          exported_name: isDefault ? "default" : (sym?.name ?? null),
          local_name: sym?.name ?? null,
          source: null,
          symbol_id: directId,
          start_line,
          start_col,
        });
      } else if (
        declaration.type === "lexical_declaration" ||
        declaration.type === "variable_declaration"
      ) {
        for (const declarator of declaration.namedChildren) {
          if (!declarator || declarator.type !== "variable_declarator") continue;
          const nameNode = declarator.childForFieldName("name");
          const localName = nameNode && nameNode.type === "identifier" ? nameNode.text : null;
          const linkedId = nodeIdToSymbolId.get(declarator.id) ?? null;
          if (localName) {
            exportsList.push({
              kind: isDefault ? "default" : "named",
              exported_name: isDefault ? "default" : localName,
              local_name: localName,
              source: null,
              symbol_id: linkedId,
              start_line: declarator.startPosition.row + 1,
              start_col: declarator.startPosition.column,
            });
          }
        }
      }
      continue;
    }

    if (isDefault && valueNode) {
      const linkedId =
        nodeIdToSymbolId.get(valueNode.id) ??
        (valueNode.type === "identifier"
          ? (topLevelNameToSymbolId.get(valueNode.text) ?? null)
          : null);
      const localName = valueNode.type === "identifier" ? valueNode.text : null;
      if (localName) {
        exportedLocalNames.add(localName);
      }
      exportsList.push({
        kind: "default",
        exported_name: "default",
        local_name: localName,
        source: null,
        symbol_id: linkedId,
        start_line,
        start_col,
      });
    }
  }

  // 5. Process CommonJS exports (`module.exports = ...`, `exports.foo = ...`).
  for (const cjs of cjsExportMatches) {
    const start_line = cjs.assignNode.startPosition.row + 1;
    const start_col = cjs.assignNode.startPosition.column;

    if (cjs.obj === "module" && cjs.prop === "exports") {
      if (cjs.rhs.type === "identifier") {
        exportedLocalNames.add(cjs.rhs.text);
        exportsList.push({
          kind: "cjs_default",
          exported_name: "default",
          local_name: cjs.rhs.text,
          source: null,
          symbol_id: topLevelNameToSymbolId.get(cjs.rhs.text) ?? null,
          start_line,
          start_col,
        });
      } else if (cjs.rhs.type === "object") {
        for (const prop of cjs.rhs.namedChildren) {
          if (!prop) continue;
          if (prop.type === "shorthand_property_identifier") {
            exportedLocalNames.add(prop.text);
            exportsList.push({
              kind: "cjs_named",
              exported_name: prop.text,
              local_name: prop.text,
              source: null,
              symbol_id: topLevelNameToSymbolId.get(prop.text) ?? null,
              start_line: prop.startPosition.row + 1,
              start_col: prop.startPosition.column,
            });
          } else if (prop.type === "pair") {
            const k = prop.childForFieldName("key");
            const v = prop.childForFieldName("value");
            if (k) {
              const expName = k.type === "string" ? unquoteStringNode(k) : k.text;
              const localName = v && v.type === "identifier" ? v.text : null;
              if (localName) exportedLocalNames.add(localName);
              exportsList.push({
                kind: "cjs_named",
                exported_name: expName,
                local_name: localName,
                source: null,
                symbol_id: localName ? (topLevelNameToSymbolId.get(localName) ?? null) : null,
                start_line: prop.startPosition.row + 1,
                start_col: prop.startPosition.column,
              });
            }
          }
        }
      } else {
        exportsList.push({
          kind: "cjs_default",
          exported_name: "default",
          local_name: null,
          source: null,
          symbol_id: null,
          start_line,
          start_col,
        });
      }
    } else if (cjs.obj === "exports") {
      const localName = cjs.rhs.type === "identifier" ? cjs.rhs.text : null;
      if (localName) exportedLocalNames.add(localName);
      exportsList.push({
        kind: "cjs_named",
        exported_name: cjs.prop,
        local_name: localName,
        source: null,
        symbol_id: localName ? (topLevelNameToSymbolId.get(localName) ?? null) : null,
        start_line,
        start_col,
      });
    }
  }

  // Mark symbols exported via local export clauses / default / CJS exports
  for (const localName of exportedLocalNames) {
    const symId = topLevelNameToSymbolId.get(localName);
    if (symId) {
      const sym = symbolsById.get(symId);
      if (sym) {
        sym.exported = true;
      }
    }
  }

  // Emit exports list for Python and Go exported symbols
  if (language === "python" || language === "go") {
    for (const sym of symbolsById.values()) {
      if (sym.exported) {
        exportsList.push({
          kind: "named",
          exported_name: sym.qualified_name,
          local_name: sym.qualified_name,
          source: null,
          symbol_id: sym.symbol_id,
          start_line: sym.start_line,
          start_col: sym.start_col,
        });
      }
    }
  }

  // 6. Build call sites with enclosing_symbol_id.
  const callSites: ExtractedCallSite[] = [];
  for (const item of rawCalls) {
    if (specialCallIds.has(item.callNode.id)) {
      continue;
    }
    if (item.calleeNode.type === "import") {
      continue;
    }

    let enclosingSymbolId: string | null = null;
    let parent = item.callNode.parent;
    while (parent) {
      const foundId = nodeIdToSymbolId.get(parent.id);
      if (foundId) {
        enclosingSymbolId = foundId;
        break;
      }
      parent = parent.parent;
    }

    const { callee, receiver, property } = extractCalleeParts(
      item.calleeNode,
      language,
      normalizedSource,
    );
    callSites.push({
      callee,
      receiver,
      property,
      enclosing_symbol_id: enclosingSymbolId,
      is_new: item.isNew,
      start_line: item.callNode.startPosition.row + 1,
      start_col: item.callNode.startPosition.column,
    });
  }

  // 7. File-level secret-free AST skeleton.
  const file_skeleton = buildAstSkeleton(tree.rootNode, normalizedSource);
  const file_skeleton_hash = hashContent(file_skeleton);

  // 8. Deterministic UTF-8 byte-order sorting on all output arrays.
  const symbols = [...symbolsById.values()].sort((a, b) =>
    utf8Compare(a.symbol_id, b.symbol_id),
  );

  imports.sort(
    (a, b) =>
      a.start_line - b.start_line ||
      a.start_col - b.start_col ||
      utf8Compare(a.specifier ?? "", b.specifier ?? "") ||
      utf8Compare(a.kind, b.kind) ||
      utf8Compare(a.imported_name ?? "", b.imported_name ?? "") ||
      utf8Compare(a.local_name ?? "", b.local_name ?? ""),
  );

  exportsList.sort(
    (a, b) =>
      a.start_line - b.start_line ||
      a.start_col - b.start_col ||
      utf8Compare(a.exported_name ?? "", b.exported_name ?? "") ||
      utf8Compare(a.local_name ?? "", b.local_name ?? "") ||
      utf8Compare(a.source ?? "", b.source ?? ""),
  );

  callSites.sort(
    (a, b) =>
      a.start_line - b.start_line ||
      a.start_col - b.start_col ||
      utf8Compare(a.callee, b.callee) ||
      utf8Compare(a.enclosing_symbol_id ?? "", b.enclosing_symbol_id ?? ""),
  );

  return {
    path: posixPath,
    language,
    has_syntax_errors: tree.rootNode.hasError,
    symbols,
    imports,
    exports: exportsList,
    call_sites: callSites,
    file_skeleton,
    file_skeleton_hash,
  };
}

/**
 * Convenience entry point: parses `source` using `codeParser` (normalizing CRLF -> LF)
 * and extracts unified symbols, imports, exports, call sites, and secret-free skeletons.
 */
export async function extractFileSymbols(
  relPath: string,
  source: string,
  codeParser: CodeParser,
  languageOverride?: SupportedLanguage,
): Promise<FileParseResult> {
  const language = languageOverride ?? detectLanguage(relPath);
  if (!language) {
    throw new Error(`Unsupported file extension for AST extraction: ${relPath}`);
  }
  return codeParser.withParsedTree(source, language, (parsed, query) =>
    extractFileSymbolsFromTree(
      relPath,
      language,
      parsed.normalizedSource,
      parsed.tree,
      query,
    ),
  );
}
