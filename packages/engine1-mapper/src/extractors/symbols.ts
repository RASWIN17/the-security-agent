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

export interface ExtractedTargetRef {
  kind: "call" | "var_ref";
  callee?: string;
  receiver?: string | null;
  property?: string | null;
  is_new?: boolean;
  var_name?: string;
  prop_path?: string[];
}

export interface ExtractedReturnedCall {
  callee: string;
  receiver: string | null;
  property: string | null;
  is_new?: boolean;
}

export interface ExtractedReturnedProp {
  prop_name: string;
  refs: ExtractedTargetRef[];
}

export interface ExtractedObjectPropSpec {
  prop_name: string;
  refs: ExtractedTargetRef[];
}

export interface ExtractedObjectSpreadSpec {
  var_name: string;
  prop_path?: string[];
}

export interface ExtractedClassFieldBinding {
  class_symbol_id: string;
  field_name: string;
  param_index?: number;
  param_prop_path?: string[];
  direct_refs?: ExtractedTargetRef[];
}

export interface ExtractedFactoryMethod {
  method_name: string;
  symbol_id: string;
  target_local_name?: string;
  target_parent_qual?: string;
  start_line: number;
  start_col: number;
}

export interface ExtractedFactoryInfo {
  factory_symbol_id: string;
  methods: ExtractedFactoryMethod[];
  returned_classes?: string[];
  returned_calls?: ExtractedReturnedCall[];
  returned_props?: ExtractedReturnedProp[];
}

export interface ExtractedFactoryBinding {
  kind:
    | "var"
    | "destructured"
    | "chained_call"
    | "arg_pass"
    | "var_alias"
    | "obj_var";
  enclosing_symbol_id: string;
  var_name?: string;
  local_name?: string;
  prop_name?: string;
  method_name?: string;
  source_var?: string;
  source_prop_path?: string[];
  factory_callee?: string;
  factory_receiver?: string | null;
  factory_property?: string | null;
  factory_is_new?: boolean;
  target_callee?: string;
  target_receiver?: string | null;
  target_property?: string | null;
  target_is_new?: boolean;
  arg_index?: number;
  arg_var_name?: string;
  arg_prop_path?: string[];
  obj_props?: ExtractedObjectPropSpec[];
  obj_spreads?: ExtractedObjectSpreadSpec[];
  call_expression?: string;
  start_line: number;
  start_col: number;
}

export interface ExtractedFunctionParams {
  symbol_id: string;
  params: string[];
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
  factories?: ExtractedFactoryInfo[];
  factory_bindings?: ExtractedFactoryBinding[];
  function_params?: ExtractedFunctionParams[];
  class_fields?: ExtractedClassFieldBinding[];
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
  const unwrappedCallee =
    language === "typescript" || language === "tsx" || language === "javascript"
      ? (unwrapJsTsExpr(calleeNode) ?? calleeNode)
      : calleeNode;
  if (unwrappedCallee.type === "identifier" || unwrappedCallee.type === "super") {
    return { callee: unwrappedCallee.text, receiver: null, property: null };
  }

  if (
    (language === "typescript" || language === "tsx" || language === "javascript") &&
    unwrappedCallee.type === "member_expression"
  ) {
    const obj = unwrappedCallee.childForFieldName("object");
    const prop = unwrappedCallee.childForFieldName("property");
    const propText = prop ? prop.text : "";
    const receiverText = obj ? summarizeReceiver(obj, normalizedSource) : null;
    const callee = receiverText ? `${receiverText}.${propText}` : propText;
    return { callee, receiver: receiverText, property: propText || null };
  }

  if (language === "python" && unwrappedCallee.type === "attribute") {
    const obj = unwrappedCallee.childForFieldName("object");
    const attr = unwrappedCallee.childForFieldName("attribute");
    const propText = attr ? attr.text : "";
    const receiverText = obj ? summarizeReceiver(obj, normalizedSource) : null;
    const callee = receiverText ? `${receiverText}.${propText}` : propText;
    return { callee, receiver: receiverText, property: propText || null };
  }

  if (language === "go" && unwrappedCallee.type === "selector_expression") {
    const operand = unwrappedCallee.childForFieldName("operand");
    const field = unwrappedCallee.childForFieldName("field");
    const propText = field ? field.text : "";
    const receiverText = operand ? summarizeReceiver(operand, normalizedSource) : null;
    const callee = receiverText ? `${receiverText}.${propText}` : propText;
    return { callee, receiver: receiverText, property: propText || null };
  }

  // Fallback for complex expressions (e.g., IIFE or indexed callee) — sanitize strings/comments.
  const sanitized = buildAstSkeleton(unwrappedCallee, normalizedSource);
  return { callee: sanitized, receiver: null, property: null };
}

function summarizeReceiver(node: Node, normalizedSource: string): string {
  const unwrapped = unwrapJsTsExpr(node) ?? node;
  if (
    unwrapped.type === "identifier" ||
    unwrapped.type === "this" ||
    unwrapped.type === "super"
  ) {
    return unwrapped.text;
  }
  if (
    unwrapped.type === "member_expression" ||
    unwrapped.type === "attribute" ||
    unwrapped.type === "selector_expression"
  ) {
    const left =
      unwrapped.childForFieldName("object") ?? unwrapped.childForFieldName("operand");
    const right =
      unwrapped.childForFieldName("property") ??
      unwrapped.childForFieldName("attribute") ??
      unwrapped.childForFieldName("field");
    if (left && right) {
      return `${summarizeReceiver(left, normalizedSource)}.${right.text}`;
    }
  }
  return buildAstSkeleton(unwrapped, normalizedSource);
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

interface PendingFactorySpec {
  factoryNode: Node;
  factoryQualifiedName: string;
  methods: Array<{
    methodName: string;
    methodQualifiedName: string;
    targetLocalName?: string;
    start_line: number;
    start_col: number;
  }>;
  returnedClasses: string[];
  returnedCalls: ExtractedReturnedCall[];
  returnedProps: ExtractedReturnedProp[];
}

const JS_TS_FUNCTION_NODE_TYPES = new Set([
  "function_declaration",
  "generator_function_declaration",
  "arrow_function",
  "function_expression",
  "generator_function",
  "method_definition",
]);

function unwrapJsTsExpr(node: Node | null): Node | null {
  let cur = node;
  while (cur) {
    if (
      cur.type === "parenthesized_expression" ||
      cur.type === "await_expression" ||
      cur.type === "non_null_expression" ||
      cur.type === "as_expression" ||
      cur.type === "satisfies_expression" ||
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

function collectDirectReturnExprs(fnNode: Node): Node[] {
  const results: Node[] = [];
  const body = fnNode.childForFieldName("body");
  if (!body) return results;

  if (body.type !== "statement_block") {
    results.push(body);
    return results;
  }

  const visit = (n: Node): void => {
    if (n.type === "return_statement") {
      const expr = n.namedChildren.find((c): c is Node => c !== null);
      if (expr) results.push(expr);
      return;
    }
    if (
      n.id !== body.id &&
      (JS_TS_FUNCTION_NODE_TYPES.has(n.type) ||
        n.type === "class_declaration" ||
        n.type === "class" ||
        n.type === "abstract_class_declaration")
    ) {
      return;
    }
    for (const child of n.namedChildren) {
      if (child) visit(child);
    }
  };
  visit(body);
  return results;
}

function collectLocalVarInitializersInFn(fnNode: Node): Map<string, Node[]> {
  const map = new Map<string, Node[]>();
  const body = fnNode.childForFieldName("body");
  if (!body || body.type !== "statement_block") return map;

  const visit = (n: Node): void => {
    if (
      n.id !== body.id &&
      (JS_TS_FUNCTION_NODE_TYPES.has(n.type) ||
        n.type === "class_declaration" ||
        n.type === "class" ||
        n.type === "abstract_class_declaration")
    ) {
      return;
    }
    if (n.type === "variable_declarator") {
      const nameNode = n.childForFieldName("name");
      const valNode = n.childForFieldName("value");
      if (nameNode?.type === "identifier" && valNode) {
        let list = map.get(nameNode.text);
        if (!list) {
          list = [];
          map.set(nameNode.text, list);
        }
        list.push(valNode);
      }
    }
    for (const child of n.namedChildren) {
      if (child) visit(child);
    }
  };
  visit(body);
  return map;
}

function extractObjectPropertyKeyName(keyNode: Node | null): string | null {
  if (!keyNode) return null;
  if (keyNode.type === "property_identifier" || keyNode.type === "identifier") {
    return keyNode.text;
  }
  if (keyNode.type === "string") {
    return unquoteStringNode(keyNode);
  }
  return null;
}

function unwrapPromiseExpr(node: Node): Node {
  let cur: Node = unwrapJsTsExpr(node) ?? node;
  for (let depth = 0; depth < 6; depth++) {
    cur = unwrapJsTsExpr(cur) ?? cur;
    if (cur.type !== "call_expression") break;
    const fn = unwrapJsTsExpr(cur.childForFieldName("function"));
    if (fn?.type === "member_expression") {
      const prop = fn.childForFieldName("property")?.text;
      const obj = unwrapJsTsExpr(fn.childForFieldName("object"));
      if ((prop === "catch" || prop === "finally") && obj) {
        cur = obj;
        continue;
      }
      if (obj?.type === "identifier" && obj.text === "Promise" && prop === "resolve") {
        const args =
          cur.childForFieldName("arguments")?.namedChildren.filter((c): c is Node => c !== null) ??
          [];
        if (args[0]) {
          cur = args[0];
          continue;
        }
      }
    }
    break;
  }
  return unwrapJsTsExpr(cur) ?? cur;
}

function unwrapPromiseCall(callNode: Node): Node {
  const unwrapped = unwrapPromiseExpr(callNode);
  return unwrapped.type === "call_expression" ? unwrapped : callNode;
}

function extractMemberPath(
  node: Node | null,
): { var_name: string; prop_path: string[] } | null {
  const unwrapped = unwrapJsTsExpr(node);
  if (!unwrapped) return null;
  if (unwrapped.type === "identifier" || unwrapped.type === "this") {
    return { var_name: unwrapped.text, prop_path: [] };
  }
  if (unwrapped.type === "member_expression") {
    const obj = unwrapped.childForFieldName("object");
    const prop = unwrapped.childForFieldName("property")?.text;
    if (!obj || !prop) return null;
    const left = extractMemberPath(obj);
    if (!left) return null;
    return { var_name: left.var_name, prop_path: [...left.prop_path, prop] };
  }
  return null;
}

function extractPromiseAllElements(node: Node | null): Node[] | null {
  const unwrapped = unwrapJsTsExpr(node);
  if (!unwrapped) return null;
  if (unwrapped.type === "array") {
    return unwrapped.namedChildren.filter((c): c is Node => c !== null);
  }
  if (unwrapped.type === "call_expression") {
    const base = unwrapPromiseCall(unwrapped);
    const fn = unwrapJsTsExpr(base.childForFieldName("function"));
    if (fn?.type === "member_expression") {
      const obj = unwrapJsTsExpr(fn.childForFieldName("object"));
      const prop = fn.childForFieldName("property")?.text;
      if (obj?.type === "identifier" && obj.text === "Promise" && (prop === "all" || prop === "allSettled")) {
        const args = base.childForFieldName("arguments")?.namedChildren.filter((c): c is Node => c !== null) ?? [];
        const first = args[0] ? unwrapJsTsExpr(args[0]) : null;
        if (first?.type === "array") {
          return first.namedChildren.filter((c): c is Node => c !== null);
        }
      }
    }
  }
  return null;
}

function collectCandidateCallsFromRhs(rhs: Node | null): Array<{ node: Node; isNew: boolean }> {
  const out: Array<{ node: Node; isNew: boolean }> = [];
  const visit = (n: Node | null, depth: number): void => {
    if (!n || depth > 8) return;
    const unwrapped = unwrapPromiseExpr(n);
    if (unwrapped.type === "call_expression") {
      out.push({ node: unwrapped, isNew: false });
      return;
    }
    if (unwrapped.type === "new_expression") {
      out.push({ node: unwrapped, isNew: true });
      return;
    }
    if (unwrapped.type === "binary_expression") {
      const op = unwrapped.childForFieldName("operator")?.text;
      if (op === "??" || op === "||") {
        visit(unwrapped.childForFieldName("left"), depth + 1);
        visit(unwrapped.childForFieldName("right"), depth + 1);
      }
      return;
    }
    if (unwrapped.type === "ternary_expression") {
      visit(unwrapped.childForFieldName("consequence"), depth + 1);
      visit(unwrapped.childForFieldName("alternative"), depth + 1);
    }
  };
  visit(rhs, 0);
  return out;
}

function collectTargetRefsFromExpr(
  rhs: Node | null,
  language: SupportedLanguage,
  normalizedSource: string,
): ExtractedTargetRef[] {
  const out: ExtractedTargetRef[] = [];
  const visit = (n: Node | null, depth: number): void => {
    if (!n || depth > 8) return;
    const unwrapped = unwrapPromiseExpr(n);
    if (unwrapped.type === "call_expression") {
      const calleeNode = unwrapped.childForFieldName("function");
      if (calleeNode && calleeNode.type !== "import") {
        const parts = extractCalleeParts(calleeNode, language, normalizedSource);
        if (parts.callee) {
          out.push({
            kind: "call",
            callee: parts.callee,
            receiver: parts.receiver,
            property: parts.property,
            is_new: false,
          });
        }
      }
      return;
    }
    if (unwrapped.type === "new_expression") {
      const ctorNode = unwrapped.childForFieldName("constructor");
      if (ctorNode && ctorNode.type !== "import") {
        const parts = extractCalleeParts(ctorNode, language, normalizedSource);
        if (parts.callee) {
          out.push({
            kind: "call",
            callee: parts.callee,
            receiver: parts.receiver,
            property: parts.property,
            is_new: true,
          });
        }
      }
      return;
    }
    if (unwrapped.type === "identifier" || unwrapped.type === "member_expression") {
      if (unwrapped.type === "identifier" && (unwrapped.text === "undefined" || unwrapped.text === "null")) {
        return;
      }
      const mp = extractMemberPath(unwrapped);
      if (mp) {
        out.push({
          kind: "var_ref",
          var_name: mp.var_name,
          ...(mp.prop_path.length > 0 ? { prop_path: mp.prop_path } : {}),
        });
      }
      return;
    }
    if (unwrapped.type === "binary_expression") {
      const op = unwrapped.childForFieldName("operator")?.text;
      if (op === "??" || op === "||") {
        visit(unwrapped.childForFieldName("left"), depth + 1);
        visit(unwrapped.childForFieldName("right"), depth + 1);
      }
      return;
    }
    if (unwrapped.type === "ternary_expression") {
      visit(unwrapped.childForFieldName("consequence"), depth + 1);
      visit(unwrapped.childForFieldName("alternative"), depth + 1);
    }
  };
  visit(rhs, 0);
  return out;
}

function extractObjectLiteralSpec(
  objNode: Node,
  language: SupportedLanguage,
  normalizedSource: string,
): { props: ExtractedObjectPropSpec[]; spreads: ExtractedObjectSpreadSpec[] } {
  const props: ExtractedObjectPropSpec[] = [];
  const spreads: ExtractedObjectSpreadSpec[] = [];
  for (const child of objNode.namedChildren) {
    if (!child) continue;
    if (child.type === "shorthand_property_identifier") {
      props.push({
        prop_name: child.text,
        refs: [{ kind: "var_ref", var_name: child.text }],
      });
    } else if (child.type === "pair") {
      const propName = extractObjectPropertyKeyName(child.childForFieldName("key"));
      const valNode = child.childForFieldName("value");
      if (!propName || !valNode) continue;
      const unwrappedVal = unwrapJsTsExpr(valNode);
      if (
        unwrappedVal &&
        (unwrappedVal.type === "arrow_function" ||
          unwrappedVal.type === "function_expression" ||
          unwrappedVal.type === "generator_function")
      ) {
        continue;
      }
      const refs = collectTargetRefsFromExpr(valNode, language, normalizedSource);
      if (refs.length > 0) {
        props.push({ prop_name: propName, refs });
      }
    } else if (child.type === "spread_element") {
      const arg = child.namedChildren.find((c): c is Node => c !== null) ?? null;
      const mp = extractMemberPath(arg);
      if (mp) {
        spreads.push({
          var_name: mp.var_name,
          ...(mp.prop_path.length > 0 ? { prop_path: mp.prop_path } : {}),
        });
      }
    }
  }
  return { props, spreads };
}

function extractJsTsParamNames(fnNode: Node): string[] {
  const paramsNode = fnNode.childForFieldName("parameters") ?? fnNode.childForFieldName("parameter");
  if (!paramsNode) return [];
  if (paramsNode.type === "identifier") {
    return [paramsNode.text];
  }
  const names: string[] = [];
  let idx = 0;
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
      } else if (pat?.type === "object_pattern") {
        names.push(`__param_${idx}`);
      } else {
        names.push("");
      }
    } else if (param.type === "assignment_pattern") {
      const left = param.childForFieldName("left");
      if (left?.type === "identifier") {
        names.push(left.text);
      } else if (left?.type === "object_pattern") {
        names.push(`__param_${idx}`);
      } else {
        names.push("");
      }
    } else if (param.type === "object_pattern") {
      names.push(`__param_${idx}`);
    } else {
      names.push("");
    }
    idx++;
  }
  return names;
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

  // 2b. E1-03: Identify JS/TS object-literal factories & class-instance factories,
  //     creating synthetic `Factory#method` symbols for returned object methods.
  const pendingFactorySpecs: PendingFactorySpec[] = [];
  const isJsTs =
    language === "typescript" || language === "tsx" || language === "javascript";

  if (isJsTs) {
    const fnPendingList = [...pendingSymbolsByNodeId.values()].filter(
      (s) => s.kind === "function",
    );
    for (const fnSym of fnPendingList) {
      const actualFnNode =
        fnSym.node.type === "variable_declarator"
          ? fnSym.node.childForFieldName("value")
          : fnSym.node;
      if (!actualFnNode || !JS_TS_FUNCTION_NODE_TYPES.has(actualFnNode.type)) {
        continue;
      }

      const retExprs = collectDirectReturnExprs(actualFnNode);
      if (retExprs.length === 0) continue;

      const localInits = collectLocalVarInitializersInFn(actualFnNode);
      const returnedObjects: Node[] = [];
      const returnedClasses = new Set<string>();
      const returnedCalls: ExtractedReturnedCall[] = [];
      const seenRetCallKeys = new Set<string>();

      const pushRetCall = (callExpr: Node): void => {
        const base = unwrapPromiseCall(callExpr);
        const fnN = base.childForFieldName("function");
        if (!fnN || fnN.type === "import") return;
        const parts = extractCalleeParts(fnN, language, normalizedSource);
        if (!parts.callee) return;
        const key = `${parts.callee}\0${parts.receiver ?? ""}\0${parts.property ?? ""}`;
        if (seenRetCallKeys.has(key)) return;
        seenRetCallKeys.add(key);
        returnedCalls.push({
          callee: parts.callee,
          receiver: parts.receiver,
          property: parts.property,
        });
      };

      const inspectRet = (expr: Node | null, seenVars: Set<string>): void => {
        if (!expr) return;
        const unwrapped = unwrapPromiseExpr(expr);
        if (unwrapped.type === "object") {
          returnedObjects.push(unwrapped);
        } else if (unwrapped.type === "new_expression") {
          const ctor = unwrapped.childForFieldName("constructor");
          if (ctor?.type === "identifier") {
            returnedClasses.add(ctor.text);
          }
        } else if (unwrapped.type === "call_expression") {
          pushRetCall(unwrapped);
        } else if (unwrapped.type === "identifier" && !seenVars.has(unwrapped.text)) {
          seenVars.add(unwrapped.text);
          for (const initExpr of localInits.get(unwrapped.text) ?? []) {
            inspectRet(initExpr, seenVars);
          }
        } else if (unwrapped.type === "ternary_expression") {
          inspectRet(unwrapped.childForFieldName("consequence"), seenVars);
          inspectRet(unwrapped.childForFieldName("alternative"), seenVars);
        } else if (unwrapped.type === "binary_expression") {
          const op = unwrapped.childForFieldName("operator")?.text;
          if (op === "??" || op === "||") {
            inspectRet(unwrapped.childForFieldName("left"), seenVars);
            inspectRet(unwrapped.childForFieldName("right"), seenVars);
          }
        }
      };

      for (const re of retExprs) {
        inspectRet(re, new Set());
      }

      if (returnedObjects.length === 0 && returnedClasses.size === 0 && returnedCalls.length === 0) {
        continue;
      }

      const factoryMethods: PendingFactorySpec["methods"] = [];
      const seenMethodNames = new Set<string>();
      const returnedPropsMap = new Map<string, ExtractedTargetRef[]>();

      for (const objNode of returnedObjects) {
        for (const prop of objNode.namedChildren) {
          if (!prop) continue;

          if (prop.type === "method_definition") {
            const nameNode = prop.childForFieldName("name");
            const methodName = extractObjectPropertyKeyName(nameNode);
            if (!methodName || seenMethodNames.has(methodName)) continue;
            seenMethodNames.add(methodName);

            const methodQual = `${fnSym.qualifiedName}#${methodName}`;
            const existing = pendingSymbolsByNodeId.get(prop.id);
            if (existing) {
              existing.qualifiedName = methodQual;
            } else {
              pendingSymbolsByNodeId.set(prop.id, {
                node: prop,
                name: methodName,
                qualifiedName: methodQual,
                kind: "method",
                exported: false,
                start_line: prop.startPosition.row + 1,
                end_line: prop.endPosition.row + 1,
                start_col: prop.startPosition.column,
              });
            }
            factoryMethods.push({
              methodName,
              methodQualifiedName: methodQual,
              start_line: prop.startPosition.row + 1,
              start_col: prop.startPosition.column,
            });
          } else if (prop.type === "pair") {
            const keyNode = prop.childForFieldName("key");
            const valNode = unwrapJsTsExpr(prop.childForFieldName("value"));
            const methodName = extractObjectPropertyKeyName(keyNode);
            if (!methodName || !valNode || seenMethodNames.has(methodName)) continue;

            if (
              valNode.type === "arrow_function" ||
              valNode.type === "function_expression" ||
              valNode.type === "generator_function"
            ) {
              seenMethodNames.add(methodName);
              const methodQual = `${fnSym.qualifiedName}#${methodName}`;
              pendingSymbolsByNodeId.set(valNode.id, {
                node: valNode,
                name: methodName,
                qualifiedName: methodQual,
                kind: "method",
                exported: false,
                start_line: valNode.startPosition.row + 1,
                end_line: valNode.endPosition.row + 1,
                start_col: valNode.startPosition.column,
              });
              factoryMethods.push({
                methodName,
                methodQualifiedName: methodQual,
                start_line: valNode.startPosition.row + 1,
                start_col: valNode.startPosition.column,
              });
            } else if (valNode.type === "identifier") {
              seenMethodNames.add(methodName);
              const methodQual = `${fnSym.qualifiedName}#${methodName}`;
              if (!pendingSymbolsByNodeId.has(prop.id)) {
                pendingSymbolsByNodeId.set(prop.id, {
                  node: prop,
                  name: methodName,
                  qualifiedName: methodQual,
                  kind: "method",
                  exported: false,
                  start_line: prop.startPosition.row + 1,
                  end_line: prop.endPosition.row + 1,
                  start_col: prop.startPosition.column,
                });
              }
              factoryMethods.push({
                methodName,
                methodQualifiedName: methodQual,
                targetLocalName: valNode.text,
                start_line: prop.startPosition.row + 1,
                start_col: prop.startPosition.column,
              });
            } else {
              const propSpecRefs = collectTargetRefsFromExpr(valNode, language, normalizedSource);
              if (propSpecRefs.length > 0) {
                const prev = returnedPropsMap.get(methodName) ?? [];
                prev.push(...propSpecRefs);
                returnedPropsMap.set(methodName, prev);
              }
            }
          } else if (prop.type === "shorthand_property_identifier") {
            const methodName = prop.text;
            if (!methodName || seenMethodNames.has(methodName)) continue;
            // Distinguish inline local functions (`shorthandWrite`) vs non-function values/calls (`cacheStore`)
            const initExprs = localInits.get(methodName) ?? [];
            const pointsToFunctionSym =
              initExprs.length > 0 &&
              initExprs.some((ie) => {
                const u = unwrapJsTsExpr(ie);
                return (
                  u &&
                  (JS_TS_FUNCTION_NODE_TYPES.has(u.type))
                );
              });
            const hasFnChild = [...pendingSymbolsByNodeId.values()].some(
              (ps) =>
                ps.kind === "function" &&
                ps.qualifiedName === `${fnSym.qualifiedName}.${methodName}`,
            );
            if (!hasFnChild && !pointsToFunctionSym && initExprs.length > 0) {
              const refs: ExtractedTargetRef[] = [];
              for (const ie of initExprs) {
                refs.push(...collectTargetRefsFromExpr(ie, language, normalizedSource));
              }
              if (refs.length > 0) {
                const prev = returnedPropsMap.get(methodName) ?? [];
                prev.push(...refs);
                returnedPropsMap.set(methodName, prev);
                continue;
              }
            }
            seenMethodNames.add(methodName);
            const methodQual = `${fnSym.qualifiedName}#${methodName}`;
            if (!pendingSymbolsByNodeId.has(prop.id)) {
              pendingSymbolsByNodeId.set(prop.id, {
                node: prop,
                name: methodName,
                qualifiedName: methodQual,
                kind: "method",
                exported: false,
                start_line: prop.startPosition.row + 1,
                end_line: prop.endPosition.row + 1,
                start_col: prop.startPosition.column,
              });
            }
            factoryMethods.push({
              methodName,
              methodQualifiedName: methodQual,
              targetLocalName: methodName,
              start_line: prop.startPosition.row + 1,
              start_col: prop.startPosition.column,
            });
          }
        }
      }

      const returnedProps: ExtractedReturnedProp[] = [...returnedPropsMap.entries()]
        .map(([prop_name, refs]) => ({ prop_name, refs }))
        .sort((a, b) => utf8Compare(a.prop_name, b.prop_name));

      if (
        factoryMethods.length > 0 ||
        returnedClasses.size > 0 ||
        returnedCalls.length > 0 ||
        returnedProps.length > 0
      ) {
        pendingFactorySpecs.push({
          factoryNode: fnSym.node,
          factoryQualifiedName: fnSym.qualifiedName,
          methods: factoryMethods,
          returnedClasses: [...returnedClasses].sort(utf8Compare),
          returnedCalls,
          returnedProps,
        });
      }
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

  // 6b. E1-03: Finalize factory definitions, function parameter lists, and factory call bindings (JS/TS).
  const factories: ExtractedFactoryInfo[] = [];
  const factoryBindings: ExtractedFactoryBinding[] = [];
  const functionParams: ExtractedFunctionParams[] = [];
  const classFields: ExtractedClassFieldBinding[] = [];

  if (isJsTs) {
    const findEnclosing = (n: Node): string => {
      let p = n.parent;
      while (p) {
        const hit = nodeIdToSymbolId.get(p.id);
        if (hit) return hit;
        p = p.parent;
      }
      return `${posixPath}::<module>`;
    };

    for (const spec of pendingFactorySpecs) {
      const factorySymId = nodeIdToSymbolId.get(spec.factoryNode.id);
      if (!factorySymId) continue;
      const methods: ExtractedFactoryMethod[] = [];
      for (const m of spec.methods) {
        const symId = `${posixPath}::${m.methodQualifiedName}`;
        if (!symbolsById.has(symId)) continue;
        methods.push({
          method_name: m.methodName,
          symbol_id: symId,
          ...(m.targetLocalName
            ? {
                target_local_name: m.targetLocalName,
                target_parent_qual: spec.factoryQualifiedName,
              }
            : {}),
          start_line: m.start_line,
          start_col: m.start_col,
        });
      }
      if (
        methods.length > 0 ||
        spec.returnedClasses.length > 0 ||
        spec.returnedCalls.length > 0 ||
        spec.returnedProps.length > 0
      ) {
        factories.push({
          factory_symbol_id: factorySymId,
          methods: methods.sort((a, b) => utf8Compare(a.method_name, b.method_name)),
          ...(spec.returnedClasses.length > 0
            ? { returned_classes: spec.returnedClasses }
            : {}),
          ...(spec.returnedCalls.length > 0
            ? { returned_calls: spec.returnedCalls }
            : {}),
          ...(spec.returnedProps.length > 0
            ? { returned_props: spec.returnedProps }
            : {}),
        });
      }
    }
    factories.sort((a, b) =>
      utf8Compare(a.factory_symbol_id, b.factory_symbol_id),
    );

    const emitDestructuredParamAliases = (
      fnNode: Node,
      enclosingSymId: string,
    ): void => {
      const paramsNode =
        fnNode.childForFieldName("parameters") ?? fnNode.childForFieldName("parameter");
      if (!paramsNode) return;
      let pIdx = 0;
      for (const param of paramsNode.namedChildren) {
        if (!param) continue;
        let objPat: Node | null = null;
        if (param.type === "object_pattern") {
          objPat = param;
        } else if (
          param.type === "required_parameter" ||
          param.type === "optional_parameter"
        ) {
          const pat = param.childForFieldName("pattern");
          if (pat?.type === "object_pattern") objPat = pat;
        } else if (param.type === "assignment_pattern") {
          const left = param.childForFieldName("left");
          if (left?.type === "object_pattern") objPat = left;
        }
        if (objPat) {
          const synParam = `__param_${pIdx}`;
          for (const pat of objPat.namedChildren) {
            if (!pat) continue;
            if (pat.type === "shorthand_property_identifier_pattern") {
              factoryBindings.push({
                kind: "var_alias",
                enclosing_symbol_id: enclosingSymId,
                var_name: pat.text,
                source_var: synParam,
                source_prop_path: [pat.text],
                start_line: pat.startPosition.row + 1,
                start_col: pat.startPosition.column,
              });
            } else if (pat.type === "pair_pattern") {
              const propName = extractObjectPropertyKeyName(pat.childForFieldName("key"));
              const valN = pat.childForFieldName("value");
              const localName =
                valN?.type === "identifier"
                  ? valN.text
                  : valN?.type === "assignment_pattern" &&
                      valN.childForFieldName("left")?.type === "identifier"
                    ? valN.childForFieldName("left")!.text
                    : null;
              if (propName && localName) {
                factoryBindings.push({
                  kind: "var_alias",
                  enclosing_symbol_id: enclosingSymId,
                  var_name: localName,
                  source_var: synParam,
                  source_prop_path: [propName],
                  start_line: pat.startPosition.row + 1,
                  start_col: pat.startPosition.column,
                });
              }
            }
          }
        }
        pIdx++;
      }
    };

    // Parameter names per function/method symbol & class constructor fields
    for (const sym of orderedPending) {
      if (sym.kind !== "function" && sym.kind !== "method") continue;
      const symId = nodeIdToSymbolId.get(sym.node.id);
      if (!symId) continue;
      const fnNode =
        sym.node.type === "variable_declarator" ||
        sym.node.type === "public_field_definition" ||
        sym.node.type === "field_definition"
          ? sym.node.childForFieldName("value")
          : sym.node;
      if (!fnNode || !JS_TS_FUNCTION_NODE_TYPES.has(fnNode.type)) continue;
      const params = extractJsTsParamNames(fnNode);
      if (params.some((p) => p.length > 0)) {
        functionParams.push({ symbol_id: symId, params });
      }
      emitDestructuredParamAliases(fnNode, symId);
    }

    // Class constructor parameter & `this.<field>` bindings
    for (const clsNode of tree.rootNode.descendantsOfType([
      "class_declaration",
      "abstract_class_declaration",
      "class",
    ])) {
      if (!clsNode) continue;
      const classSymId = nodeIdToSymbolId.get(clsNode.id);
      if (!classSymId) continue;
      const seenFieldBindKeys = new Set<string>();
      const pushClassField = (binding: ExtractedClassFieldBinding): void => {
        const key = `${binding.field_name}\0${binding.param_index ?? ""}\0${(binding.param_prop_path ?? []).join(".")}\0${JSON.stringify(binding.direct_refs ?? [])}`;
        if (seenFieldBindKeys.has(key)) return;
        seenFieldBindKeys.add(key);
        classFields.push(binding);
      };

      const body = clsNode.childForFieldName("body");
      if (!body) continue;
      for (const member of body.namedChildren) {
        if (!member) continue;
        if (
          member.type === "public_field_definition" ||
          member.type === "field_definition"
        ) {
          const fname = member.childForFieldName("name")?.text;
          const fval = member.childForFieldName("value");
          if (fname && fval) {
            const refs = collectTargetRefsFromExpr(fval, language, normalizedSource);
            if (refs.length > 0) {
              pushClassField({
                class_symbol_id: classSymId,
                field_name: fname,
                direct_refs: refs,
              });
            }
          }
        } else if (
          member.type === "method_definition" &&
          member.childForFieldName("name")?.text === "constructor"
        ) {
          const ctorParams = extractJsTsParamNames(member);
          if (ctorParams.some((p) => p.length > 0)) {
            functionParams.push({ symbol_id: classSymId, params: ctorParams });
          }
          const paramsNode = member.childForFieldName("parameters");
          if (paramsNode) {
            let pIdx = 0;
            for (const p of paramsNode.namedChildren) {
              if (!p) continue;
              if (p.type === "required_parameter" || p.type === "optional_parameter") {
                const hasAccessMod = p.children.some(
                  (c) =>
                    c &&
                    (c.type === "accessibility_modifier" ||
                      c.type === "readonly" ||
                      c.text === "readonly" ||
                      c.text === "private" ||
                      c.text === "public" ||
                      c.text === "protected"),
                );
                const pat = p.childForFieldName("pattern");
                if (hasAccessMod && pat?.type === "identifier") {
                  pushClassField({
                    class_symbol_id: classSymId,
                    field_name: pat.text,
                    param_index: pIdx,
                  });
                }
              }
              pIdx++;
            }
          }
          const ctorBody = member.childForFieldName("body");
          if (ctorBody) {
            for (const assign of ctorBody.descendantsOfType("assignment_expression")) {
              if (!assign) continue;
              const left = assign.childForFieldName("left");
              const right = assign.childForFieldName("right");
              if (
                left?.type === "member_expression" &&
                left.childForFieldName("object")?.text === "this" &&
                right
              ) {
                const fieldName = left.childForFieldName("property")?.text;
                if (!fieldName) continue;
                const refs = collectTargetRefsFromExpr(right, language, normalizedSource);
                const directRefs: ExtractedTargetRef[] = [];
                for (const r of refs) {
                  if (r.kind === "var_ref" && r.var_name) {
                    const pIdx = ctorParams.indexOf(r.var_name);
                    if (pIdx >= 0) {
                      pushClassField({
                        class_symbol_id: classSymId,
                        field_name: fieldName,
                        param_index: pIdx,
                        ...(r.prop_path && r.prop_path.length > 0
                          ? { param_prop_path: r.prop_path }
                          : {}),
                      });
                      continue;
                    }
                  }
                  directRefs.push(r);
                }
                if (directRefs.length > 0) {
                  pushClassField({
                    class_symbol_id: classSymId,
                    field_name: fieldName,
                    direct_refs: directRefs,
                  });
                }
              }
            }
          }
        }
      }
    }
    functionParams.sort((a, b) => utf8Compare(a.symbol_id, b.symbol_id));

    // Helper to record var/destructured/alias/obj bindings from RHS candidate expressions
    const recordLhsFromRhs = (
      lhsNode: Node,
      rhsNode: Node,
      enclosingId: string,
      stmtLine: number,
      stmtCol: number,
    ): void => {
      if (lhsNode.type === "array_pattern") {
        const elems = extractPromiseAllElements(rhsNode);
        if (elems) {
          let patIdx = 0;
          for (const child of lhsNode.children) {
            if (!child) continue;
            if (child.type === ",") {
              patIdx++;
              continue;
            }
            if (child.type === "identifier" && patIdx < elems.length) {
              recordLhsFromRhs(
                child,
                elems[patIdx]!,
                enclosingId,
                child.startPosition.row + 1,
                child.startPosition.column,
              );
            }
          }
        }
        return;
      }

      const cands = collectCandidateCallsFromRhs(rhsNode);
      const rhsRefs = collectTargetRefsFromExpr(rhsNode, language, normalizedSource);
      const unwrappedRhs = unwrapJsTsExpr(rhsNode);

      for (const cand of cands) {
        const calleeNode = cand.isNew
          ? cand.node.childForFieldName("constructor")
          : cand.node.childForFieldName("function");
        if (!calleeNode || calleeNode.type === "import") continue;
        const { callee, receiver, property } = extractCalleeParts(
          calleeNode,
          language,
          normalizedSource,
        );
        if (!callee) continue;

        if (lhsNode.type === "identifier") {
          factoryBindings.push({
            kind: "var",
            enclosing_symbol_id: enclosingId,
            var_name: lhsNode.text,
            factory_callee: callee,
            factory_receiver: receiver,
            factory_property: property,
            ...(cand.isNew ? { factory_is_new: true } : {}),
            start_line: stmtLine,
            start_col: stmtCol,
          });
        } else if (lhsNode.type === "object_pattern" && !cand.isNew) {
          for (const pat of lhsNode.namedChildren) {
            if (!pat) continue;
            if (pat.type === "shorthand_property_identifier_pattern") {
              factoryBindings.push({
                kind: "destructured",
                enclosing_symbol_id: enclosingId,
                local_name: pat.text,
                prop_name: pat.text,
                factory_callee: callee,
                factory_receiver: receiver,
                factory_property: property,
                start_line: pat.startPosition.row + 1,
                start_col: pat.startPosition.column,
              });
            } else if (pat.type === "pair_pattern") {
              const keyN = pat.childForFieldName("key");
              const valN = pat.childForFieldName("value");
              const propName = extractObjectPropertyKeyName(keyN);
              const localName =
                valN?.type === "identifier"
                  ? valN.text
                  : valN?.type === "assignment_pattern" &&
                      valN.childForFieldName("left")?.type === "identifier"
                    ? valN.childForFieldName("left")!.text
                    : null;
              if (propName && localName) {
                factoryBindings.push({
                  kind: "destructured",
                  enclosing_symbol_id: enclosingId,
                  local_name: localName,
                  prop_name: propName,
                  factory_callee: callee,
                  factory_receiver: receiver,
                  factory_property: property,
                  start_line: pat.startPosition.row + 1,
                  start_col: pat.startPosition.column,
                });
              }
            }
          }
        }
      }

      if (lhsNode.type === "identifier") {
        for (const ref of rhsRefs) {
          if (ref.kind === "var_ref" && ref.var_name) {
            const props = ref.prop_path ?? [];
            if (ref.var_name === lhsNode.text && props.length === 0) continue;
            factoryBindings.push({
              kind: "var_alias",
              enclosing_symbol_id: enclosingId,
              var_name: lhsNode.text,
              source_var: ref.var_name,
              ...(props.length > 0 ? { source_prop_path: props } : {}),
              start_line: stmtLine,
              start_col: stmtCol,
            });
          }
        }
        if (unwrappedRhs?.type === "object") {
          const spec = extractObjectLiteralSpec(unwrappedRhs, language, normalizedSource);
          if (spec.props.length > 0 || spec.spreads.length > 0) {
            factoryBindings.push({
              kind: "obj_var",
              enclosing_symbol_id: enclosingId,
              var_name: lhsNode.text,
              ...(spec.props.length > 0 ? { obj_props: spec.props } : {}),
              ...(spec.spreads.length > 0 ? { obj_spreads: spec.spreads } : {}),
              start_line: stmtLine,
              start_col: stmtCol,
            });
          }
        }
      } else if (lhsNode.type === "object_pattern") {
        for (const ref of rhsRefs) {
          if (ref.kind !== "var_ref" || !ref.var_name) continue;
          const basePath = ref.prop_path ?? [];
          for (const pat of lhsNode.namedChildren) {
            if (!pat) continue;
            if (pat.type === "shorthand_property_identifier_pattern") {
              factoryBindings.push({
                kind: "var_alias",
                enclosing_symbol_id: enclosingId,
                var_name: pat.text,
                source_var: ref.var_name,
                source_prop_path: [...basePath, pat.text],
                start_line: pat.startPosition.row + 1,
                start_col: pat.startPosition.column,
              });
            } else if (pat.type === "pair_pattern") {
              const propName = extractObjectPropertyKeyName(pat.childForFieldName("key"));
              const valN = pat.childForFieldName("value");
              const localName =
                valN?.type === "identifier"
                  ? valN.text
                  : valN?.type === "assignment_pattern" &&
                      valN.childForFieldName("left")?.type === "identifier"
                    ? valN.childForFieldName("left")!.text
                    : null;
              if (propName && localName) {
                factoryBindings.push({
                  kind: "var_alias",
                  enclosing_symbol_id: enclosingId,
                  var_name: localName,
                  source_var: ref.var_name,
                  source_prop_path: [...basePath, propName],
                  start_line: pat.startPosition.row + 1,
                  start_col: pat.startPosition.column,
                });
              }
            }
          }
        }
      }
    };

    for (const vd of tree.rootNode.descendantsOfType("variable_declarator")) {
      if (!vd) continue;
      const nameN = vd.childForFieldName("name");
      const valN = vd.childForFieldName("value");
      if (!nameN || !valN) continue;
      recordLhsFromRhs(
        nameN,
        valN,
        findEnclosing(vd),
        vd.startPosition.row + 1,
        vd.startPosition.column,
      );
    }

    for (const assign of tree.rootNode.descendantsOfType("assignment_expression")) {
      if (!assign) continue;
      const leftN = assign.childForFieldName("left");
      const rightN = assign.childForFieldName("right");
      if (!leftN || !rightN) continue;
      recordLhsFromRhs(
        leftN,
        rightN,
        findEnclosing(assign),
        assign.startPosition.row + 1,
        assign.startPosition.column,
      );
    }

    // Chained calls `F().m()` / `(await F()).m()` and argument passes `run(F())` / `run(a)` / `new Foo({ ... })`
    for (const call of tree.rootNode.descendantsOfType([
      "call_expression",
      "new_expression",
    ])) {
      if (!call || specialCallIds.has(call.id)) continue;
      const isNewExpr = call.type === "new_expression";
      const fn = isNewExpr
        ? call.childForFieldName("constructor")
        : call.childForFieldName("function");
      if (!fn || fn.type === "import") continue;
      const enclosingId = findEnclosing(call);

      if (!isNewExpr && fn.type === "member_expression") {
        const rawObj = unwrapJsTsExpr(fn.childForFieldName("object"));
        const obj = rawObj ? unwrapPromiseExpr(rawObj) : null;
        const prop = fn.childForFieldName("property");
        if (obj && (obj.type === "call_expression" || obj.type === "new_expression") && prop) {
          const baseObj = obj;
          const innerFn =
            baseObj.type === "new_expression"
              ? baseObj.childForFieldName("constructor")
              : baseObj.childForFieldName("function");
          if (innerFn && innerFn.type !== "import") {
            const parts = extractCalleeParts(innerFn, language, normalizedSource);
            if (parts.callee) {
              factoryBindings.push({
                kind: "chained_call",
                enclosing_symbol_id: enclosingId,
                method_name: prop.text,
                factory_callee: parts.callee,
                factory_receiver: parts.receiver,
                factory_property: parts.property,
                ...(baseObj.type === "new_expression" ? { factory_is_new: true } : {}),
                call_expression: `${parts.callee}().${prop.text}`,
                start_line: call.startPosition.row + 1,
                start_col: call.startPosition.column,
              });
            }
          }
        }
      }

      const argsNode = call.childForFieldName("arguments");
      if (argsNode) {
        const targetParts = extractCalleeParts(fn, language, normalizedSource);
        if (targetParts.callee) {
          const argList = argsNode.namedChildren.filter((c): c is Node => c !== null);
          for (let argIdx = 0; argIdx < argList.length; argIdx++) {
            const rawArg = unwrapJsTsExpr(argList[argIdx]!);
            const arg = rawArg ? unwrapPromiseExpr(rawArg) : null;
            if (!arg) continue;
            if (arg.type === "call_expression" || arg.type === "new_expression") {
              const baseArg = arg;
              const innerFn =
                baseArg.type === "new_expression"
                  ? baseArg.childForFieldName("constructor")
                  : baseArg.childForFieldName("function");
              if (innerFn && innerFn.type !== "import") {
                const fParts = extractCalleeParts(innerFn, language, normalizedSource);
                if (fParts.callee) {
                  factoryBindings.push({
                    kind: "arg_pass",
                    enclosing_symbol_id: enclosingId,
                    target_callee: targetParts.callee,
                    target_receiver: targetParts.receiver,
                    target_property: targetParts.property,
                    ...(isNewExpr ? { target_is_new: true } : {}),
                    arg_index: argIdx,
                    factory_callee: fParts.callee,
                    factory_receiver: fParts.receiver,
                    factory_property: fParts.property,
                    ...(baseArg.type === "new_expression" ? { factory_is_new: true } : {}),
                    start_line: call.startPosition.row + 1,
                    start_col: call.startPosition.column,
                  });
                }
              }
            } else if (arg.type === "identifier") {
              factoryBindings.push({
                kind: "arg_pass",
                enclosing_symbol_id: enclosingId,
                target_callee: targetParts.callee,
                target_receiver: targetParts.receiver,
                target_property: targetParts.property,
                ...(isNewExpr ? { target_is_new: true } : {}),
                arg_index: argIdx,
                arg_var_name: arg.text,
                start_line: call.startPosition.row + 1,
                start_col: call.startPosition.column,
              });
            } else if (arg.type === "member_expression") {
              const mp = extractMemberPath(arg);
              if (mp) {
                factoryBindings.push({
                  kind: "arg_pass",
                  enclosing_symbol_id: enclosingId,
                  target_callee: targetParts.callee,
                  target_receiver: targetParts.receiver,
                  target_property: targetParts.property,
                  ...(isNewExpr ? { target_is_new: true } : {}),
                  arg_index: argIdx,
                  arg_var_name: mp.var_name,
                  ...(mp.prop_path.length > 0 ? { arg_prop_path: mp.prop_path } : {}),
                  start_line: call.startPosition.row + 1,
                  start_col: call.startPosition.column,
                });
              }
            } else if (arg.type === "object") {
              const spec = extractObjectLiteralSpec(arg, language, normalizedSource);
              if (spec.props.length > 0 || spec.spreads.length > 0) {
                factoryBindings.push({
                  kind: "arg_pass",
                  enclosing_symbol_id: enclosingId,
                  target_callee: targetParts.callee,
                  target_receiver: targetParts.receiver,
                  target_property: targetParts.property,
                  ...(isNewExpr ? { target_is_new: true } : {}),
                  arg_index: argIdx,
                  ...(spec.props.length > 0 ? { obj_props: spec.props } : {}),
                  ...(spec.spreads.length > 0 ? { obj_spreads: spec.spreads } : {}),
                  start_line: call.startPosition.row + 1,
                  start_col: call.startPosition.column,
                });
              }
            }
          }
        }
      }
    }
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
    ...(factories.length > 0 ? { factories } : {}),
    ...(factoryBindings.length > 0 ? { factory_bindings: factoryBindings } : {}),
    ...(functionParams.length > 0 ? { function_params: functionParams } : {}),
    ...(classFields.length > 0 ? { class_fields: classFields } : {}),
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
