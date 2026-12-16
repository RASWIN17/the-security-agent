import fs from "node:fs";
import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import {
  isRollbackMigrationPath,
  type Engine1Config,
  type ExcludedEntry,
  type MapWarning,
} from "../config.js";
import type { WorkspaceJail } from "../jail.js";
import {
  parsePostgresSql,
  type CodeParser,
  type SupportedLanguage,
} from "../parser.js";
import type { WorkspaceGraph } from "../resolver.js";
import { normalizeLF, sortUtf8, utf8Compare } from "../utils/determinism.js";
import type { RouteEntryPoint } from "./routes.js";
import {
  analyzePlpgsqlFunctionBody,
  classifySqlStatement,
  parseSqliteAlterAddColumn,
  parseSqliteCreateTable,
  splitSqlStatementsWithLines,
  type AnalyzedSqlFunctionBody,
} from "./sql-statements.js";
import {
  buildSupabaseWorkspaceTracker,
  type SupabaseClientRole,
} from "./supabase-clients.js";
import type { FileParseResult } from "./symbols.js";

export type DbOrmKind =
  | "prisma"
  | "drizzle"
  | "sqlalchemy"
  | "django_orm"
  | "gorm"
  | "jpa"
  | "ef_core"
  | "dapper"
  | "eloquent"
  | "activerecord"
  | "diesel"
  | "sqlx"
  | "sea_orm"
  | "raw_sql"
  | "supabase"
  | "sqlite";

export interface DirectDbOperation {
  symbol_id: string;
  file_path: string;
  orm: DbOrmKind;
  operation: "read" | "write";
  target: string;
  start_line: number;
  kind?: "table" | "rpc";
  client_role?: SupabaseClientRole;
}

export interface RouteRpcCall {
  fn: string;
  client_role: SupabaseClientRole;
  classification?: "write" | "read" | "unknown";
}

export interface RouteDbAccessDetail {
  target: string;
  kind?: "table" | "rpc";
  client_role?: SupabaseClientRole;
}

export interface SchemaDdlRecord {
  dialect: "sqlite" | "postgres";
  verb: string;
  table: string | null;
  file: string;
  line: number;
  context: "init" | "runtime";
}

export interface DbDynamicRecord {
  file: string;
  line: number;
  symbol_id: string;
  expression: string;
}

export type AuthSdkReceiverOrigin =
  | "tracked_client"
  | "helper_client"
  | "ctor_injected"
  | "name_heuristic";

export interface AuthSdkCall {
  method: string;
  receiver_origin: AuthSdkReceiverOrigin;
  file: string;
  line: number;
  affects: string[];
}

export const SUPABASE_AUTH_DIRECT_METHODS = new Set([
  "signUp",
  "signInWithPassword",
  "signInWithOtp",
  "signInWithOAuth",
  "signOut",
  "resetPasswordForEmail",
  "resend",
  "updateUser",
  "getUser",
  "getSession",
  "refreshSession",
  "exchangeCodeForSession",
  "verifyOtp",
  "setSession",
]);

export const SUPABASE_AUTH_AFFECTS_MAP: Readonly<Record<string, readonly string[]>> = {
  signUp: ["auth.users", "auth.identities", "auth.sessions"],
  signInWithPassword: ["auth.users", "auth.sessions"],
  signInWithOtp: ["auth.users", "auth.one_time_tokens", "auth.sessions"],
  signInWithOAuth: ["auth.users", "auth.identities", "auth.sessions"],
  signOut: ["auth.sessions", "auth.refresh_tokens"],
  resetPasswordForEmail: ["auth.users", "auth.one_time_tokens"],
  resend: ["auth.users", "auth.one_time_tokens"],
  updateUser: ["auth.users"],
  getUser: ["auth.users"],
  getSession: ["auth.sessions"],
  refreshSession: ["auth.sessions", "auth.refresh_tokens"],
  exchangeCodeForSession: ["auth.sessions", "auth.refresh_tokens"],
  verifyOtp: ["auth.users", "auth.one_time_tokens", "auth.sessions"],
  setSession: ["auth.sessions", "auth.refresh_tokens"],
  "admin.generateLink": ["auth.users", "auth.one_time_tokens"],
  "admin.createUser": ["auth.users", "auth.identities"],
  "admin.deleteUser": ["auth.users", "auth.identities", "auth.sessions"],
  "admin.updateUserById": ["auth.users"],
  "admin.getUserById": ["auth.users"],
  "admin.listUsers": ["auth.users"],
  "admin.inviteUserByEmail": ["auth.users", "auth.one_time_tokens"],
  "admin.signOut": ["auth.sessions", "auth.refresh_tokens"],
};

const SUPABASE_AUTH_NAME_HEURISTIC_RE =
  /^(?:supabase|sb|client|supabaseClient|supabaseAdmin|sbClient|sbAdmin|authClient)$/i;

function getSupabaseAuthAffects(method: string): string[] {
  const mapped = SUPABASE_AUTH_AFFECTS_MAP[method];
  if (mapped) return [...mapped];
  if (method.startsWith("admin.")) return ["auth.users"];
  return [];
}

function extractLeafReceiverName(node: Node | null): string | null {
  if (!node) return null;
  if (node.type === "identifier") return node.text;
  if (node.type === "member_expression") {
    return node.childForFieldName("property")?.text ?? null;
  }
  return null;
}

export interface EntryPointDataTrace {
  route_id: string;
  handler_symbol_id: string;
  db_reads: string[];
  db_writes: string[];
  db_rpc?: RouteRpcCall[];
  db_read_details?: RouteDbAccessDetail[];
  db_write_details?: RouteDbAccessDetail[];
  db_ddl?: SchemaDdlRecord[];
  db_dynamic?: DbDynamicRecord[];
  auth_sdk_calls: AuthSdkCall[];
  traced_symbols: string[];
}

export interface PrismaField {
  name: string;
  type: string;
  optional: boolean;
  is_list: boolean;
  attributes: string[];
}

export interface PrismaModel {
  name: string;
  mapped_table: string | null;
  file_path: string;
  fields: PrismaField[];
}

export interface SqlColumn {
  name: string;
  type: string;
  nullable: boolean;
  primary_key: boolean;
  not_null?: boolean;
  unique?: boolean;
  references?: string | null;
  sensitive_hint?: string;
}

export interface SqlPolicy {
  name: string;
  table: string;
  schema: string | null;
  command: string;
  permissive: boolean;
  roles: string[];
  has_using: boolean;
  has_with_check: boolean;
  file_path: string;
}

export interface SqlTable {
  name: string;
  schema: string | null;
  columns: SqlColumn[];
  rls_enabled: boolean;
  rls_forced: boolean;
  file_path: string;
  dialect?: "postgres" | "sqlite";
  source_kind?: "sql_file" | "embedded_ts";
  temporary?: boolean;
}

export type ExternalSdkProvider =
  | "stripe"
  | "aws"
  | "openai"
  | "anthropic"
  | "twilio"
  | "resend"
  | "http_client"
  | "smtp";

export interface ExternalSdkCall {
  provider: ExternalSdkProvider;
  sdk_package: string;
  call_expression: string;
  file_path: string;
  enclosing_symbol_id: string | null;
  start_line: number;
}

export interface DataExtractionResult {
  direct_db_operations: DirectDbOperation[];
  entry_point_traces: EntryPointDataTrace[];
  prisma_models: PrismaModel[];
  sql_tables: SqlTable[];
  sql_policies: SqlPolicy[];
  external_sdk_calls: ExternalSdkCall[];
  excluded: ExcludedEntry[];
  schema_ddl: SchemaDdlRecord[];
  db_dynamic: DbDynamicRecord[];
  warnings: MapWarning[];
}

const PRISMA_READ_METHODS = new Set([
  "findUnique",
  "findUniqueOrThrow",
  "findFirst",
  "findFirstOrThrow",
  "findMany",
  "count",
  "aggregate",
  "groupBy",
]);

const PRISMA_WRITE_METHODS = new Set([
  "create",
  "createMany",
  "createManyAndReturn",
  "update",
  "updateMany",
  "updateManyAndReturn",
  "upsert",
  "delete",
  "deleteMany",
]);

const PRISMA_CLIENT_NAMES = new Set(["prisma", "db", "tx", "prismaClient"]);

const DRIZZLE_TABLE_DEFINERS = new Set(["pgTable", "mysqlTable", "sqliteTable"]);

const SUPABASE_WRITE_METHODS = new Set([
  "insert",
  "update",
  "upsert",
  "delete",
]);

const RAW_SQL_METHOD_NAMES = new Set([
  "query",
  "execute",
  "exec",
  "Query",
  "QueryRow",
  "QueryContext",
  "QueryRowContext",
  "Exec",
  "ExecContext",
  "$queryRaw",
  "$queryRawUnsafe",
  "$executeRaw",
  "$executeRawUnsafe",
]);

const SQLALCHEMY_WRITE_METHODS = new Set([
  "add",
  "add_all",
  "delete",
  "merge",
  "bulk_save_objects",
  "bulk_insert_mappings",
  "bulk_update_mappings",
]);

const HTTP_CLIENT_PY_METHODS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "head",
  "options",
  "request",
]);

const HTTP_CLIENT_GO_FUNCS = new Set([
  "Get",
  "Post",
  "PostForm",
  "Head",
  "NewRequest",
  "NewRequestWithContext",
]);

function unquoteNode(node: Node): string | null {
  if (node.type === "string") {
    let hasPyStart = false;
    let content = "";
    for (const c of node.children) {
      if (!c) continue;
      if (c.type === "string_start") hasPyStart = true;
      else if (c.type === "string_content") content += c.text;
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
      const first = t[0];
      const last = t[t.length - 1];
      if (
        (first === '"' && last === '"') ||
        (first === "'" && last === "'") ||
        (first === "`" && last === "`")
      ) {
        return t.slice(1, -1);
      }
    }
  }
  if (node.type === "template_string") {
    // Reconstruct template string replacing `${...}` interpolations with `$1` so libpg-query parses it safely
    let out = "";
    let paramIdx = 1;
    for (const child of node.children) {
      if (!child) continue;
      if (child.type === "string_fragment") {
        out += child.text;
      } else if (child.type === "template_substitution") {
        out += `$${paramIdx++}`;
      }
    }
    return out;
  }
  return null;
}

function normalizeSqlPlaceholdersForPg(rawSql: string): string {
  // Replace non-Postgres parameter placeholders (`?`, `%s`, `:name`) outside quotes with `$N`
  let out = "";
  let inSingle = false;
  let inDouble = false;
  let idx = 1;
  for (let i = 0; i < rawSql.length; i++) {
    const ch = rawSql[i]!;
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      out += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      out += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === "?") {
        out += `$${idx++}`;
        continue;
      }
      if (ch === "%" && rawSql[i + 1] === "s") {
        out += `$${idx++}`;
        i++;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

interface RawSqlTables {
  reads: string[];
  writes: string[];
}

function collectRangeVarsFromPgNode(node: unknown, out: Set<string>): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const item of node) {
      collectRangeVarsFromPgNode(item, out);
    }
    return;
  }
  const rec = node as Record<string, unknown>;
  if ("RangeVar" in rec && rec["RangeVar"] && typeof rec["RangeVar"] === "object") {
    const rv = rec["RangeVar"] as { relname?: unknown; schemaname?: unknown };
    if (typeof rv.relname === "string" && rv.relname.length > 0) {
      out.add(rv.relname);
    }
    return;
  }
  for (const val of Object.values(rec)) {
    collectRangeVarsFromPgNode(val, out);
  }
}

async function extractTablesFromRawSql(rawSql: string): Promise<RawSqlTables> {
  const reads = new Set<string>();
  const writes = new Set<string>();
  const trimmed = rawSql.trim();
  if (trimmed.length < 6) return { reads: [], writes: [] };

  const normalizedSql = normalizeSqlPlaceholdersForPg(trimmed);
  try {
    const parsed = await parsePostgresSql(normalizedSql);
    for (const rawStmt of parsed.stmts ?? []) {
      const stmt = rawStmt.stmt as Record<string, unknown> | undefined;
      if (!stmt) continue;

      if ("SelectStmt" in stmt) {
        collectRangeVarsFromPgNode(stmt["SelectStmt"], reads);
      } else if ("InsertStmt" in stmt) {
        const ins = stmt["InsertStmt"] as { relation?: { relname?: string }; selectStmt?: unknown };
        if (ins.relation?.relname) writes.add(ins.relation.relname);
        if (ins.selectStmt) collectRangeVarsFromPgNode(ins.selectStmt, reads);
      } else if ("UpdateStmt" in stmt) {
        const upd = stmt["UpdateStmt"] as { relation?: { relname?: string }; fromClause?: unknown; whereClause?: unknown };
        if (upd.relation?.relname) writes.add(upd.relation.relname);
        if (upd.fromClause) collectRangeVarsFromPgNode(upd.fromClause, reads);
        if (upd.whereClause) collectRangeVarsFromPgNode(upd.whereClause, reads);
      } else if ("DeleteStmt" in stmt) {
        const del = stmt["DeleteStmt"] as { relation?: { relname?: string }; usingClause?: unknown; whereClause?: unknown };
        if (del.relation?.relname) writes.add(del.relation.relname);
        if (del.usingClause) collectRangeVarsFromPgNode(del.usingClause, reads);
        if (del.whereClause) collectRangeVarsFromPgNode(del.whereClause, reads);
      }
    }
  } catch {
    // Non-SQL string passed to `.query(...)` (e.g. URL query helper) — ignore cleanly
  }

  return { reads: sortUtf8([...reads]), writes: sortUtf8([...writes]) };
}

const DB_INIT_SYMBOL_NAME_RE =
  /^(?:get|init|initialize|open|create|setup|ensure|bootstrap|migrate|make)(?:[A-Z0-9_].*)?(?:Db|Database|Sqlite|Schema|Tables?|Store|Connection)$/i;

function isDbInitSymbol(
  symbolId: string,
  dbInstantiatingSymbols: ReadonlySet<string>,
): boolean {
  if (dbInstantiatingSymbols.has(symbolId)) return true;
  if (symbolId.endsWith("::<module>")) return true;
  const sep = symbolId.indexOf("::");
  const qual = sep >= 0 ? symbolId.slice(sep + 2) : symbolId;
  const leaf = qual.split(".").pop() ?? qual;
  return DB_INIT_SYMBOL_NAME_RE.test(leaf);
}

function findConstInitializerInScope(
  identName: string,
  refNode: Node,
): Node | null {
  let scope: Node | null = refNode.parent;
  while (scope) {
    if (
      scope.type === "statement_block" ||
      scope.type === "program" ||
      scope.type === "switch_case"
    ) {
      for (const stmt of scope.namedChildren) {
        if (!stmt) continue;
        // For local blocks, only match declarations preceding the reference; for module top-level, allow any const
        if (
          scope.type !== "program" &&
          stmt.startIndex >= refNode.startIndex
        ) {
          break;
        }
        const decl =
          stmt.type === "export_statement"
            ? stmt.namedChildren.find((c) => c?.type === "lexical_declaration") ??
              null
            : stmt.type === "lexical_declaration"
              ? stmt
              : null;
        if (!decl) continue;
        const kindTok = decl.children[0]?.text;
        if (kindTok !== "const") continue;
        for (const child of decl.namedChildren) {
          if (child?.type !== "variable_declarator") continue;
          const nameNode = child.childForFieldName("name");
          if (nameNode?.type === "identifier" && nameNode.text === identName) {
            return child.childForFieldName("value") ?? null;
          }
        }
      }
    }
    scope = scope.parent;
  }
  return null;
}

function resolveSqlExpression(
  node: Node,
  depth = 0,
): { sql: string; hasUnresolvedInterpolation: boolean } | null {
  if (depth > 8) return null;

  if (node.type === "parenthesized_expression") {
    const inner = node.namedChildren.find((c): c is Node => c !== null);
    return inner ? resolveSqlExpression(inner, depth + 1) : null;
  }

  if (node.type === "string") {
    const s = unquoteNode(node);
    return s !== null ? { sql: s, hasUnresolvedInterpolation: false } : null;
  }

  if (node.type === "template_string") {
    let out = "";
    let hasUnresolved = false;
    let placeholderIdx = 1;
    for (const child of node.children) {
      if (!child) continue;
      if (child.type === "`") continue;
      if (child.type === "template_substitution") {
        const inner = child.namedChildren.find((c): c is Node => c !== null);
        const val = inner ? resolveSqlExpression(inner, depth + 1) : null;
        if (val !== null && !val.hasUnresolvedInterpolation) {
          out += val.sql;
        } else {
          out += `$${placeholderIdx++}`;
          hasUnresolved = true;
        }
      } else if (child.type === "escape_sequence") {
        // Unescape template literal escapes like `` \` `` -> `` ` `` and `\$` -> `$`
        out += child.text.length === 2 && child.text[0] === "\\" ? child.text[1]! : child.text;
      } else {
        out += child.text;
      }
    }
    return { sql: out, hasUnresolvedInterpolation: hasUnresolved };
  }

  if (node.type === "binary_expression") {
    const op = node.childForFieldName("operator")?.text;
    if (op !== "+") return null;
    const left = node.childForFieldName("left");
    const right = node.childForFieldName("right");
    if (!left || !right) return null;
    const lVal = resolveSqlExpression(left, depth + 1);
    const rVal = resolveSqlExpression(right, depth + 1);
    if (lVal === null || rVal === null) return null;
    return {
      sql: lVal.sql + rVal.sql,
      hasUnresolvedInterpolation:
        lVal.hasUnresolvedInterpolation || rVal.hasUnresolvedInterpolation,
    };
  }

  if (node.type === "identifier") {
    const init = findConstInitializerInScope(node.text, node);
    if (!init) return null;
    return resolveSqlExpression(init, depth + 1);
  }

  return null;
}

interface SqliteAnalysisResult {
  reads: string[];
  writes: string[];
  ddl: Array<{ verb: string; table: string | null; line: number }>;
  unknowns: Array<{ keyword: string; line: number }>;
}

function analyzeSqliteSql(sqlText: string, baseLine: number): SqliteAnalysisResult {
  const reads = new Set<string>();
  const writes = new Set<string>();
  const ddl: Array<{ verb: string; table: string | null; line: number }> = [];
  const unknowns: Array<{ keyword: string; line: number }> = [];

  for (const stmt of splitSqlStatementsWithLines(sqlText, baseLine)) {
    const classified = classifySqlStatement(stmt.text);
    switch (classified.category) {
      case "ddl":
        ddl.push({
          verb: classified.ddlVerb ?? classified.keyword,
          table: classified.ddlTable ?? null,
          line: stmt.startLine,
        });
        break;
      case "pragma":
      case "txn":
        // PRAGMA and transaction control never feed db_reads or db_writes
        break;
      case "read":
        for (const r of classified.reads) reads.add(r);
        break;
      case "write":
        for (const w of classified.writes) writes.add(w);
        for (const r of classified.reads) reads.add(r);
        break;
      case "unknown":
        if (classified.keyword) {
          unknowns.push({ keyword: classified.keyword, line: stmt.startLine });
        }
        break;
    }
  }

  return {
    reads: sortUtf8([...reads]),
    writes: sortUtf8([...writes]),
    ddl,
    unknowns,
  };
}

/**
 * Lightweight deterministic token parser for `schema.prisma` models and fields.
 */
export function parsePrismaSchema(
  filePath: string,
  content: string,
): PrismaModel[] {
  const normalized = normalizeLF(content);
  const lines = normalized.split("\n");
  const models: PrismaModel[] = [];

  let currentModel: PrismaModel | null = null;
  let braceDepth = 0;

  for (const rawLine of lines) {
    // Strip `//` line comments (preserving quotes)
    let line = "";
    let inQuotes = false;
    for (let i = 0; i < rawLine.length; i++) {
      const ch = rawLine[i]!;
      if (ch === '"' && rawLine[i - 1] !== "\\") {
        inQuotes = !inQuotes;
      }
      if (!inQuotes && ch === "/" && rawLine[i + 1] === "/") {
        break;
      }
      line += ch;
    }

    const trimmed = line.trim();
    if (!trimmed) continue;

    if (!currentModel) {
      const tokens = tokenizePrismaLine(trimmed);
      if (tokens[0] === "model" && tokens[1]) {
        currentModel = {
          name: tokens[1],
          mapped_table: null,
          file_path: filePath,
          fields: [],
        };
        braceDepth = countChar(trimmed, "{") - countChar(trimmed, "}");
        if (braceDepth <= 0 && trimmed.includes("}")) {
          models.push(currentModel);
          currentModel = null;
          braceDepth = 0;
        }
      }
      continue;
    }

    braceDepth += countChar(trimmed, "{") - countChar(trimmed, "}");
    if (braceDepth <= 0) {
      models.push(currentModel);
      currentModel = null;
      braceDepth = 0;
      continue;
    }

    // Block attributes like `@@map("users")`
    if (trimmed.startsWith("@@")) {
      if (trimmed.startsWith("@@map(")) {
        const firstQuote = trimmed.indexOf('"');
        const lastQuote = trimmed.lastIndexOf('"');
        if (firstQuote >= 0 && lastQuote > firstQuote) {
          currentModel.mapped_table = trimmed.slice(firstQuote + 1, lastQuote);
        }
      }
      continue;
    }

    // Field line: `<fieldName> <Type>[? | []] [@attr ...]`
    const tokens = tokenizePrismaLine(trimmed);
    const fieldName = tokens[0];
    const rawType = tokens[1];
    if (!fieldName || !rawType || fieldName.startsWith("@")) continue;

    let typeName = rawType;
    let optional = false;
    let is_list = false;
    if (typeName.endsWith("?")) {
      optional = true;
      typeName = typeName.slice(0, -1);
    }
    if (typeName.endsWith("[]")) {
      is_list = true;
      typeName = typeName.slice(0, -2);
    }

    const attributes = tokens
      .slice(2)
      .filter((t) => t.startsWith("@"))
      .map((t) => {
        const paren = t.indexOf("(");
        return paren > 0 ? t.slice(0, paren) : t;
      });

    currentModel.fields.push({
      name: fieldName,
      type: typeName,
      optional,
      is_list,
      attributes,
    });
  }

  models.sort(
    (a, b) =>
      utf8Compare(a.file_path, b.file_path) || utf8Compare(a.name, b.name),
  );
  return models;
}

function tokenizePrismaLine(line: string): string[] {
  const tokens: string[] = [];
  let cur = "";
  let parenDepth = 0;
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === '"' && line[i - 1] !== "\\") {
      inQuotes = !inQuotes;
      cur += ch;
      continue;
    }
    if (!inQuotes) {
      if (ch === "(") parenDepth++;
      else if (ch === ")" && parenDepth > 0) parenDepth--;
      if (parenDepth === 0 && (ch === " " || ch === "\t" || ch === "{" || ch === "}")) {
        if (cur.length > 0) {
          tokens.push(cur);
          cur = "";
        }
        continue;
      }
    }
    cur += ch;
  }
  if (cur.length > 0) {
    tokens.push(cur);
  }
  return tokens;
}

function countChar(str: string, target: string): number {
  let n = 0;
  for (let i = 0; i < str.length; i++) {
    if (str[i] === target) n++;
  }
  return n;
}

function extractColumnDef(colDef: Record<string, unknown>): SqlColumn | null {
  const colname = colDef["colname"];
  if (typeof colname !== "string") return null;

  let typeStr = "unknown";
  const typeName = colDef["typeName"] as
    | { names?: Array<{ String?: { sval?: string } }> }
    | undefined;
  if (typeName?.names && Array.isArray(typeName.names)) {
    const parts = typeName.names
      .map((n) => n.String?.sval)
      .filter((s): s is string => typeof s === "string" && s !== "pg_catalog");
    if (parts.length > 0) typeStr = parts.join(".");
  }

  let nullable = true;
  let primaryKey = false;
  const constraints = colDef["constraints"] as
    | Array<{ Constraint?: { contype?: string } }>
    | undefined;
  if (Array.isArray(constraints)) {
    for (const c of constraints) {
      const contype = c.Constraint?.contype;
      if (contype === "CONSTR_NOTNULL") nullable = false;
      if (contype === "CONSTR_PRIMARY") {
        primaryKey = true;
        nullable = false;
      }
    }
  }

  return {
    name: colname,
    type: typeStr,
    nullable,
    primary_key: primaryKey,
  };
}

function compareMigrationPaths(aPath: string, bPath: string): number {
  const aDir = path.posix.dirname(aPath);
  const bDir = path.posix.dirname(bPath);
  const dirCmp = utf8Compare(aDir, bDir);
  if (dirCmp !== 0) return dirCmp;

  const aBase = path.posix.basename(aPath);
  const bBase = path.posix.basename(bPath);
  const seqRe = /^(\d{4,14})_(?:(\d+)_)?/;
  const aMatch = seqRe.exec(aBase);
  const bMatch = seqRe.exec(bBase);
  if (aMatch && bMatch) {
    const prefixCmp = utf8Compare(aMatch[1]!, bMatch[1]!);
    if (prefixCmp !== 0) return prefixCmp;
    const aSub = aMatch[2] !== undefined ? Number(aMatch[2]) : 0;
    const bSub = bMatch[2] !== undefined ? Number(bMatch[2]) : 0;
    if (aSub !== bSub) return aSub - bSub;
  }
  return utf8Compare(aPath, bPath);
}

function findSqlTableKey(
  tablesByKey: Map<string, SqlTable>,
  schemaName: string | null,
  tableName: string,
): string | null {
  const directKey = schemaName ? `${schemaName}.${tableName}` : tableName;
  if (tablesByKey.has(directKey)) return directKey;
  if (schemaName && tablesByKey.has(tableName)) return tableName;
  if (!schemaName) {
    const publicKey = `public.${tableName}`;
    if (tablesByKey.has(publicKey)) return publicKey;
  }
  const targetLower = tableName.toLowerCase();
  const schemaLower = schemaName?.toLowerCase() ?? null;
  for (const [k, t] of tablesByKey.entries()) {
    if (
      t.name.toLowerCase() === targetLower &&
      (schemaLower === null || (t.schema?.toLowerCase() ?? null) === schemaLower)
    ) {
      return k;
    }
  }
  return null;
}

function extractDropListNames(
  listWrapper: { List?: { items?: Array<{ String?: { sval?: string } }> } },
): string[] {
  const items = listWrapper.List?.items;
  if (!Array.isArray(items)) return [];
  return items
    .map((it) => it.String?.sval)
    .filter((s): s is string => typeof s === "string" && s.length > 0);
}

/**
 * Parses `.sql` migration files using `libpg-query` WASM to extract tables,
 * columns, `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and `CREATE POLICY`.
 * Excludes rollback/down/undo migrations and replays forward migrations in order
 * (honoring `DROP COLUMN`, `RENAME COLUMN`, `RENAME TABLE`, `DROP TABLE`, and `DROP POLICY`).
 */
export async function parseSqlMigrations(
  sqlFiles: ReadonlyArray<{ path: string; content: string }>,
  options: { excludePatterns?: readonly string[] } = {},
): Promise<{
  tables: SqlTable[];
  policies: SqlPolicy[];
  excluded: ExcludedEntry[];
  functions: Map<string, AnalyzedSqlFunctionBody>;
}> {
  const tablesByKey = new Map<string, SqlTable>();
  const droppedColumnsByKey = new Map<string, Set<string>>();
  const policiesByKey = new Map<string, SqlPolicy>();
  const functionsByName = new Map<string, AnalyzedSqlFunctionBody>();
  const excluded: ExcludedEntry[] = [];

  const forwardFiles: Array<{ path: string; content: string }> = [];
  for (const file of sqlFiles) {
    if (isRollbackMigrationPath(file.path, options.excludePatterns)) {
      excluded.push({ path: file.path, reason: "rollback_migration" });
      continue;
    }
    forwardFiles.push(file);
  }

  forwardFiles.sort((a, b) => compareMigrationPaths(a.path, b.path));
  excluded.sort((a, b) => utf8Compare(a.path ?? "", b.path ?? ""));

  for (const file of forwardFiles) {
    let parsed;
    try {
      parsed = await parsePostgresSql(file.content);
    } catch {
      continue;
    }

    for (const rawStmt of parsed.stmts ?? []) {
      const stmt = rawStmt.stmt as Record<string, unknown> | undefined;
      if (!stmt) continue;

      if ("CreateStmt" in stmt && stmt["CreateStmt"]) {
        const cs = stmt["CreateStmt"] as {
          relation?: { schemaname?: string; relname?: string };
          tableElts?: Array<{ ColumnDef?: Record<string, unknown> }>;
        };
        const tableName = cs.relation?.relname;
        if (!tableName) continue;
        const schemaName = cs.relation?.schemaname ?? null;
        const existingKey = findSqlTableKey(tablesByKey, schemaName, tableName);
        const key = existingKey ?? (schemaName ? `${schemaName}.${tableName}` : tableName);

        const columns: SqlColumn[] = [];
        for (const elt of cs.tableElts ?? []) {
          if (elt.ColumnDef) {
            const col = extractColumnDef(elt.ColumnDef);
            if (col) columns.push(col);
          }
        }

        const existing = tablesByKey.get(key);
        if (existing) {
          existing.file_path = file.path;
          const dropped = droppedColumnsByKey.get(key);
          for (const col of columns) {
            if (dropped?.has(col.name.toLowerCase())) continue;
            if (!existing.columns.some((c) => c.name.toLowerCase() === col.name.toLowerCase())) {
              existing.columns.push(col);
            }
          }
        } else {
          tablesByKey.set(key, {
            name: tableName,
            schema: schemaName,
            columns,
            rls_enabled: false,
            rls_forced: false,
            file_path: file.path,
            dialect: "postgres",
            source_kind: "sql_file",
          });
        }
      } else if ("AlterTableStmt" in stmt && stmt["AlterTableStmt"]) {
        const ats = stmt["AlterTableStmt"] as {
          relation?: { schemaname?: string; relname?: string };
          cmds?: Array<{
            AlterTableCmd?: {
              subtype?: string;
              name?: string;
              def?: { ColumnDef?: Record<string, unknown> };
            };
          }>;
        };
        const tableName = ats.relation?.relname;
        if (!tableName) continue;
        const schemaName = ats.relation?.schemaname ?? null;
        const existingKey = findSqlTableKey(tablesByKey, schemaName, tableName);
        const key = existingKey ?? (schemaName ? `${schemaName}.${tableName}` : tableName);

        let table = tablesByKey.get(key);
        if (!table) {
          table = {
            name: tableName,
            schema: schemaName,
            columns: [],
            rls_enabled: false,
            rls_forced: false,
            file_path: file.path,
            dialect: "postgres",
            source_kind: "sql_file",
          };
          tablesByKey.set(key, table);
        }

        for (const cmdWrapper of ats.cmds ?? []) {
          const cmd = cmdWrapper.AlterTableCmd;
          if (!cmd) continue;
          if (cmd.subtype === "AT_EnableRowSecurity") {
            table.rls_enabled = true;
          } else if (cmd.subtype === "AT_DisableRowSecurity") {
            table.rls_enabled = false;
          } else if (cmd.subtype === "AT_ForceRowSecurity") {
            table.rls_forced = true;
          } else if (cmd.subtype === "AT_AddColumn" && cmd.def?.ColumnDef) {
            const col = extractColumnDef(cmd.def.ColumnDef);
            if (col) {
              droppedColumnsByKey.get(key)?.delete(col.name.toLowerCase());
              if (!table.columns.some((c) => c.name.toLowerCase() === col.name.toLowerCase())) {
                table.columns.push(col);
              }
            }
          } else if (cmd.subtype === "AT_DropColumn" && typeof cmd.name === "string") {
            const dropLower = cmd.name.toLowerCase();
            table.columns = table.columns.filter(
              (c) => c.name.toLowerCase() !== dropLower,
            );
            let dropped = droppedColumnsByKey.get(key);
            if (!dropped) {
              dropped = new Set();
              droppedColumnsByKey.set(key, dropped);
            }
            dropped.add(dropLower);
          }
        }
      } else if ("RenameStmt" in stmt && stmt["RenameStmt"]) {
        const rs = stmt["RenameStmt"] as {
          renameType?: string;
          relation?: { schemaname?: string; relname?: string };
          subname?: string;
          newname?: string;
        };
        const tableName = rs.relation?.relname;
        const newName = rs.newname;
        if (!tableName || !newName) continue;
        const schemaName = rs.relation?.schemaname ?? null;
        const existingKey = findSqlTableKey(tablesByKey, schemaName, tableName);
        if (!existingKey) continue;
        const table = tablesByKey.get(existingKey)!;

        if (rs.renameType === "OBJECT_COLUMN" && rs.subname) {
          const oldLower = rs.subname.toLowerCase();
          for (const col of table.columns) {
            if (col.name.toLowerCase() === oldLower) {
              col.name = newName;
            }
          }
        } else if (rs.renameType === "OBJECT_TABLE") {
          const oldNameLower = table.name.toLowerCase();
          tablesByKey.delete(existingKey);
          const newKey = table.schema ? `${table.schema}.${newName}` : newName;
          table.name = newName;
          tablesByKey.set(newKey, table);

          const dropped = droppedColumnsByKey.get(existingKey);
          if (dropped) {
            droppedColumnsByKey.delete(existingKey);
            droppedColumnsByKey.set(newKey, dropped);
          }

          // Re-key policies belonging to the renamed table
          for (const [pKey, pol] of [...policiesByKey.entries()]) {
            if (pol.table.toLowerCase() === oldNameLower) {
              policiesByKey.delete(pKey);
              const updated: SqlPolicy = { ...pol, table: newName };
              policiesByKey.set(`${newName.toLowerCase()}\0${pol.name}`, updated);
            }
          }
        }
      } else if ("DropStmt" in stmt && stmt["DropStmt"]) {
        const ds = stmt["DropStmt"] as {
          removeType?: string;
          objects?: Array<{ List?: { items?: Array<{ String?: { sval?: string } }> } }>;
        };
        if (ds.removeType === "OBJECT_TABLE") {
          for (const obj of ds.objects ?? []) {
            const parts = extractDropListNames(obj);
            if (parts.length === 0) continue;
            const tableName = parts[parts.length - 1]!;
            const schemaName = parts.length >= 2 ? parts[parts.length - 2]! : null;
            const existingKey = findSqlTableKey(tablesByKey, schemaName, tableName);
            if (existingKey) {
              tablesByKey.delete(existingKey);
              droppedColumnsByKey.delete(existingKey);
            }
            const tLower = tableName.toLowerCase();
            for (const [pKey, pol] of [...policiesByKey.entries()]) {
              if (pol.table.toLowerCase() === tLower) {
                policiesByKey.delete(pKey);
              }
            }
          }
        } else if (ds.removeType === "OBJECT_POLICY") {
          for (const obj of ds.objects ?? []) {
            const parts = extractDropListNames(obj);
            if (parts.length < 2) continue;
            const policyName = parts[parts.length - 1]!;
            const tableName = parts[parts.length - 2]!;
            policiesByKey.delete(`${tableName.toLowerCase()}\0${policyName}`);
          }
        } else if (ds.removeType === "OBJECT_FUNCTION") {
          for (const obj of ds.objects ?? []) {
            const owa = (obj as { ObjectWithArgs?: { objname?: Array<{ String?: { sval?: string } }> } })
              .ObjectWithArgs;
            const fnParts = (owa?.objname ?? [])
              .map((p) => p.String?.sval)
              .filter((s): s is string => typeof s === "string" && s.length > 0);
            if (fnParts.length > 0) {
              functionsByName.delete(fnParts[fnParts.length - 1]!.toLowerCase());
            }
          }
        }
      } else if ("CreateFunctionStmt" in stmt && stmt["CreateFunctionStmt"]) {
        const cfs = stmt["CreateFunctionStmt"] as {
          funcname?: Array<{ String?: { sval?: string } }>;
          options?: Array<{
            DefElem?: {
              defname?: string;
              arg?: {
                List?: { items?: Array<{ String?: { sval?: string } }> };
                String?: { sval?: string };
              };
            };
          }>;
        };
        const fnParts = (cfs.funcname ?? [])
          .map((p) => p.String?.sval)
          .filter((s): s is string => typeof s === "string" && s.length > 0);
        const fnName = fnParts[fnParts.length - 1];
        if (fnName) {
          let bodyText = "";
          for (const opt of cfs.options ?? []) {
            const de = opt.DefElem;
            if (!de || de.defname !== "as" || !de.arg) continue;
            if (de.arg.String?.sval) {
              bodyText += "\n" + de.arg.String.sval;
            } else if (de.arg.List?.items) {
              for (const item of de.arg.List.items) {
                if (item.String?.sval) bodyText += "\n" + item.String.sval;
              }
            }
          }
          if (bodyText.trim().length > 0) {
            functionsByName.set(
              fnName.toLowerCase(),
              analyzePlpgsqlFunctionBody(bodyText),
            );
          }
        }
      } else if ("CreatePolicyStmt" in stmt && stmt["CreatePolicyStmt"]) {
        const cps = stmt["CreatePolicyStmt"] as {
          policy_name?: string;
          table?: { schemaname?: string; relname?: string };
          cmd_name?: string;
          permissive?: boolean;
          roles?: Array<{ RoleSpec?: { roletype?: string; rolename?: string } }>;
          qual?: unknown;
          with_check?: unknown;
        };
        const policyName = cps.policy_name;
        const tableName = cps.table?.relname;
        if (!policyName || !tableName) continue;

        const roles: string[] = [];
        for (const r of cps.roles ?? []) {
          const spec = r.RoleSpec;
          if (!spec) continue;
          if (spec.rolename) {
            roles.push(spec.rolename);
          } else if (spec.roletype === "ROLESPEC_PUBLIC") {
            roles.push("public");
          } else if (spec.roletype === "ROLESPEC_CURRENT_USER") {
            roles.push("current_user");
          }
        }

        const pKey = `${tableName.toLowerCase()}\0${policyName}`;
        policiesByKey.set(pKey, {
          name: policyName,
          table: tableName,
          schema: cps.table?.schemaname ?? null,
          command: (cps.cmd_name ?? "all").toUpperCase(),
          permissive: cps.permissive !== false,
          roles: sortUtf8([...new Set(roles)]),
          has_using: cps.qual !== undefined && cps.qual !== null,
          has_with_check: cps.with_check !== undefined && cps.with_check !== null,
          file_path: file.path,
        });
      }
    }
  }

  const tables = [...tablesByKey.values()].sort(
    (a, b) =>
      utf8Compare(a.schema ?? "", b.schema ?? "") ||
      utf8Compare(a.name, b.name),
  );
  const policies = [...policiesByKey.values()].sort(
    (a, b) =>
      utf8Compare(a.table, b.table) ||
      utf8Compare(a.name, b.name) ||
      utf8Compare(a.file_path, b.file_path),
  );

  return { tables, policies, excluded, functions: functionsByName };
}

function classifySdkPackage(
  specifier: string,
): { provider: ExternalSdkProvider; sdk_package: string } | null {
  if (specifier === "stripe" || specifier.startsWith("github.com/stripe/stripe-go")) {
    return { provider: "stripe", sdk_package: specifier };
  }
  if (
    specifier.startsWith("@aws-sdk/") ||
    specifier === "aws-sdk" ||
    specifier === "boto3" ||
    specifier === "botocore" ||
    specifier.startsWith("github.com/aws/aws-sdk-go")
  ) {
    return { provider: "aws", sdk_package: specifier };
  }
  if (
    specifier === "openai" ||
    specifier.startsWith("github.com/sashabaranov/go-openai") ||
    specifier.startsWith("github.com/openai/openai-go")
  ) {
    return { provider: "openai", sdk_package: specifier };
  }
  if (
    specifier === "@anthropic-ai/sdk" ||
    specifier === "anthropic" ||
    specifier.startsWith("github.com/anthropics/anthropic-sdk-go")
  ) {
    return { provider: "anthropic", sdk_package: specifier };
  }
  if (specifier === "twilio" || specifier.startsWith("twilio.")) {
    return { provider: "twilio", sdk_package: specifier };
  }
  if (specifier === "resend" || specifier.startsWith("github.com/resend/resend-go")) {
    return { provider: "resend", sdk_package: specifier };
  }
  if (
    specifier === "axios" ||
    specifier === "got" ||
    specifier === "undici" ||
    specifier === "node-fetch" ||
    specifier === "http" ||
    specifier === "https" ||
    specifier === "node:http" ||
    specifier === "node:https" ||
    specifier === "requests" ||
    specifier === "httpx" ||
    specifier === "aiohttp" ||
    specifier === "urllib" ||
    specifier.startsWith("urllib.") ||
    specifier === "net/http"
  ) {
    return { provider: "http_client", sdk_package: specifier };
  }
  if (specifier === "smtplib" || specifier === "net/smtp") {
    return { provider: "smtp", sdk_package: specifier };
  }
  return null;
}

function findEnclosingSymbolIdForNode(
  node: Node,
  pf: FileParseResult,
  anonHandlerLines: ReadonlyMap<number, string>,
): string {
  const line = node.startPosition.row + 1;

  // Check if inside an inline anonymous route handler first
  let cur: Node | null = node;
  while (cur) {
    if (
      cur.type === "arrow_function" ||
      cur.type === "function_expression" ||
      cur.type === "func_literal"
    ) {
      const anonId = anonHandlerLines.get(cur.startPosition.row + 1);
      if (anonId) return anonId;
    }
    cur = cur.parent;
  }

  // Pick narrowest enclosing extracted symbol covering `line`
  let bestId: string | null = null;
  let bestSpan = Number.POSITIVE_INFINITY;
  for (const sym of pf.symbols) {
    if (line >= sym.start_line && line <= sym.end_line) {
      const span = sym.end_line - sym.start_line;
      if (span < bestSpan) {
        bestSpan = span;
        bestId = sym.symbol_id;
      }
    }
  }
  return bestId ?? `${pf.path}::<module>`;
}

const SQL_DRIVER_IMPORTS = new Set([
  "better-sqlite3",
  "sqlite3",
  "sql.js",
  "libsql",
  "@libsql/client",
  "node:sqlite",
]);

const TEST_OR_FIXTURE_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|__mocks__|fixtures)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/i;

function isTestOrFixtureFile(relPath: string): boolean {
  return TEST_OR_FIXTURE_PATH_RE.test(relPath);
}

/**
 * Extracts direct and transitive (cycle-safe) DB reads/writes across Prisma,
 * Drizzle ORM, SQLAlchemy, and raw SQL clients; parses `schema.prisma` and `.sql`
 * migrations via `libpg-query` WASM; and detects external SDK calls.
 */
export async function extractDataAccessAndSchemas(
  graph: WorkspaceGraph,
  entryPoints: readonly RouteEntryPoint[],
  jail: WorkspaceJail,
  codeParser: CodeParser,
  options: {
    config?: Engine1Config;
    readSource?: (relPath: string) => string;
    onJsTsTree?: (pf: FileParseResult, tree: Tree, normalizedSource: string) => void;
  } = {},
): Promise<DataExtractionResult> {
  const readSourceText =
    options.readSource ??
    ((relPath: string) =>
      fs.readFileSync(jail.assertExistingInsideJail(relPath), "utf8"));
  const directOps: DirectDbOperation[] = [];
  const externalSdkCalls: ExternalSdkCall[] = [];
  const schemaDdl: SchemaDdlRecord[] = [];
  const dbDynamic: DbDynamicRecord[] = [];
  const warnings: MapWarning[] = [];
  const runtimeDdlBySymbol = new Map<string, SchemaDdlRecord[]>();
  const dynamicBySymbol = new Map<string, DbDynamicRecord[]>();
  const drizzleTableVarToSqlName = new Map<string, string>();
  const walkedByPath = new Map(graph.files.map((f) => [f.path, f]));
  const embeddedSqliteTables = new Map<string, SqlTable>();
  const directRpcBySymbol = new Map<string, RouteRpcCall[]>();
  const directAuthSdkBySymbol = new Map<string, AuthSdkCall[]>();
  const pendingEmbeddedAlters: Array<{
    tableName: string;
    column: SqlColumn;
    filePath: string;
    line: number;
  }> = [];

  // Parse forward `.sql` migrations FIRST so `.rpc("fn")` can classify Postgres `CREATE FUNCTION` bodies
  const sqlFileInputs: Array<{ path: string; content: string }> = [];
  for (const f of graph.files) {
    if (f.skipParse) continue;
    if (/\.sql$/i.test(f.path)) {
      sqlFileInputs.push({
        path: f.path,
        content: readSourceText(f.path),
      });
    }
  }
  const {
    tables: pgSqlTables,
    policies: sqlPolicies,
    excluded: excludedMigrations,
    functions: sqlFunctions,
  } = await parseSqlMigrations(sqlFileInputs, {
    excludePatterns: options.config?.migrations?.exclude_patterns,
  });

  // Map inline anonymous handlers by file -> line -> handler_symbol_id
  const anonHandlersByFile = new Map<string, Map<number, string>>();
  for (const ep of entryPoints) {
    const anonMatch = /::<anonymous>@L(\d+)$/.exec(ep.handler_symbol_id);
    if (anonMatch && anonMatch[1]) {
      let byLine = anonHandlersByFile.get(ep.file_path);
      if (!byLine) {
        byLine = new Map();
        anonHandlersByFile.set(ep.file_path, byLine);
      }
      byLine.set(Number(anonMatch[1]), ep.handler_symbol_id);
    }
  }

  // Parse JS/TS files ONCE and share trees across Drizzle pre-pass, Supabase client tracker, and main pass
  const tsParsedList: Array<{
    pf: FileParseResult;
    tree: Tree;
    root: Node;
    normalizedSource: string;
  }> = [];
  const tsParsedByPath = new Map<
    string,
    { pf: FileParseResult; tree: Tree; root: Node; normalizedSource: string }
  >();

  try {
    for (const pf of graph.parsed_files) {
      if (
        pf.language !== "typescript" &&
        pf.language !== "tsx" &&
        pf.language !== "javascript"
      ) {
        continue;
      }
      const source = readSourceText(pf.path);
      const parsed = await codeParser.parse(source, pf.language);
      const bundle = {
        pf,
        tree: parsed.tree,
        root: parsed.tree.rootNode,
        normalizedSource: parsed.normalizedSource,
      };
      tsParsedList.push(bundle);
      tsParsedByPath.set(pf.path, bundle);

      // Drizzle table variable -> SQL table name mapping
      for (const vd of bundle.root.descendantsOfType("variable_declarator")) {
        if (!vd) continue;
        const nameNode = vd.childForFieldName("name");
        const valNode = vd.childForFieldName("value");
        if (!nameNode || nameNode.type !== "identifier" || valNode?.type !== "call_expression") {
          continue;
        }
        const fnText = valNode.childForFieldName("function")?.text ?? "";
        const shortFn = fnText.split(".").pop() ?? fnText;
        if (!DRIZZLE_TABLE_DEFINERS.has(shortFn)) continue;
        const args = valNode.childForFieldName("arguments");
        const firstArg = args?.namedChildren.find((c): c is Node => c !== null);
        const sqlName = firstArg ? unquoteNode(firstArg) : null;
        if (sqlName) {
          drizzleTableVarToSqlName.set(nameNode.text, sqlName);
        }
      }
    }

    // E1-04: Build workspace-wide Supabase client tracker (static + dynamic imports, helpers, runtime constructor-injected stores)
    const supabaseTracker = buildSupabaseWorkspaceTracker(
      tsParsedList,
      graph,
      walkedByPath,
    );
    for (const dw of supabaseTracker.dynamicImportWarnings) {
      const dynRec: DbDynamicRecord = {
        file: dw.file,
        line: dw.line,
        symbol_id: dw.symbol_id,
        expression: dw.expression,
      };
      dbDynamic.push(dynRec);
      let dList = dynamicBySymbol.get(dw.symbol_id);
      if (!dList) {
        dList = [];
        dynamicBySymbol.set(dw.symbol_id, dList);
      }
      dList.push(dynRec);
      warnings.push(dw.warning);
    }

    // Main AST pass over code files for DB operations + external SDK calls
    for (const pf of graph.parsed_files) {
      const anonMap = anonHandlersByFile.get(pf.path) ?? new Map<number, string>();

      // Track imported external SDK bindings in this file
      const sdkBindings = new Map<
        string,
        { provider: ExternalSdkProvider; sdk_package: string }
      >();
      const hasDrizzleImport = pf.imports.some(
        (i) => i.specifier !== null && i.specifier.startsWith("drizzle-orm"),
      );
      const hasSqlAlchemyImport = pf.imports.some(
        (i) =>
          i.specifier !== null &&
          (i.specifier.startsWith("sqlalchemy") ||
            i.specifier === "sqlmodel" ||
            i.specifier.startsWith("sqlmodel.")),
      );
      const hasSqliteImport = pf.imports.some(
        (i) => i.specifier !== null && SQL_DRIVER_IMPORTS.has(i.specifier),
      );
      const isRuntimeTsJsFile =
        (pf.language === "typescript" ||
          pf.language === "tsx" ||
          pf.language === "javascript") &&
        !walkedByPath.get(pf.path)?.nonRuntime &&
        !isTestOrFixtureFile(pf.path);
      const seenEmbeddedSqlNodeStarts = new Set<number>();
      const pendingEmbeddedDdlCandidates: Array<{
        sql: string;
        baseLine: number;
      }> = [];

      for (const imp of pf.imports) {
        if (!imp.specifier || !imp.local_name) continue;
        const classified = classifySdkPackage(imp.specifier);
        if (classified) {
          sdkBindings.set(imp.local_name, classified);
        }
      }

      const pendingRawSql: Array<{
        sql: string;
        symbolId: string;
        startLine: number;
        orm: DbOrmKind;
      }> = [];
      const pendingSqliteSql: Array<{
        sql: string;
        symbolId: string;
        startLine: number;
        sqlBaseLine: number;
        hasUnresolvedInterpolation: boolean;
        rawExpression: string;
      }> = [];
      const dbInstantiatingSymbols = new Set<string>();

      const analyzeRoot = (root: Node): void => {

      // Track instances constructed from SDK classes/factories (`const stripe = new Stripe(...)`, `const s3 = new S3Client(...)`, `client = boto3.client("s3")`),
      // local RegExp / SQLite DB variables, and class `this.<prop>` default string fields (`private readonly tableName = "..."`).
      const regexVars = new Set<string>();
      const sqliteDbVars = new Set<string>();
      const classStringProps = new Map<string, Map<string, string>>();
      if (
        pf.language === "typescript" ||
        pf.language === "tsx" ||
        pf.language === "javascript"
      ) {
        for (const clsNode of root.descendantsOfType([
          "class_declaration",
          "abstract_class_declaration",
          "class",
        ])) {
          if (!clsNode) continue;
          const clsName = clsNode.childForFieldName("name")?.text;
          if (!clsName) continue;
          const propMap = new Map<string, string>();
          for (const fd of clsNode.descendantsOfType([
            "public_field_definition",
            "field_definition",
          ])) {
            if (!fd) continue;
            const pname = fd.childForFieldName("name")?.text;
            const pval = fd.childForFieldName("value");
            const s = pval ? unquoteNode(pval) : null;
            if (pname && s) propMap.set(pname, s);
          }
          // Constructor parameter properties with default string literals (`private readonly tableName = "foo"`)
          for (const md of clsNode.descendantsOfType("method_definition")) {
            if (!md || md.childForFieldName("name")?.text !== "constructor") continue;
            const params = md.childForFieldName("parameters");
            if (params) {
              for (const p of params.namedChildren) {
                if (!p) continue;
                const val = p.childForFieldName("value");
                const pat = p.childForFieldName("pattern");
                const pname =
                  pat?.type === "identifier"
                    ? pat.text
                    : pat?.type === "assignment_pattern"
                      ? pat.childForFieldName("left")?.text
                      : p.childForFieldName("left")?.text;
                const s = val
                  ? unquoteNode(val)
                  : pat?.type === "assignment_pattern" && pat.childForFieldName("right")
                    ? unquoteNode(pat.childForFieldName("right")!)
                    : null;
                if (pname && s) propMap.set(pname, s);
              }
            }
            // Also `this.tableName = "..."` in constructor body
            const body = md.childForFieldName("body");
            if (body) {
              for (const assign of body.descendantsOfType("assignment_expression")) {
                if (!assign) continue;
                const left = assign.childForFieldName("left");
                const right = assign.childForFieldName("right");
                if (
                  left?.type === "member_expression" &&
                  left.childForFieldName("object")?.text === "this" &&
                  right
                ) {
                  const pname = left.childForFieldName("property")?.text;
                  const s = unquoteNode(right);
                  if (pname && s) propMap.set(pname, s);
                }
              }
            }
          }
          if (propMap.size > 0) {
            classStringProps.set(clsName, propMap);
          }
        }
        for (const vd of root.descendantsOfType("variable_declarator")) {
          if (!vd) continue;
          const nameNode = vd.childForFieldName("name");
          const valNode = vd.childForFieldName("value");
          if (!nameNode || nameNode.type !== "identifier" || !valNode) continue;
          if (valNode.type === "regex") {
            regexVars.add(nameNode.text);
          } else if (valNode.type === "new_expression") {
            const ctor = valNode.childForFieldName("constructor")?.text;
            if (ctor === "RegExp") {
              regexVars.add(nameNode.text);
            } else if (
              ctor === "DatabaseSync" ||
              ctor === "Database" ||
              (hasSqliteImport && ctor?.toLowerCase().includes("database"))
            ) {
              sqliteDbVars.add(nameNode.text);
              dbInstantiatingSymbols.add(
                findEnclosingSymbolIdForNode(valNode, pf, anonMap),
              );
            }
            const binding = ctor ? sdkBindings.get(ctor) : undefined;
            if (binding) sdkBindings.set(nameNode.text, binding);
          } else if (valNode.type === "call_expression") {
            const fn = valNode.childForFieldName("function")?.text;
            if (fn === "RegExp") {
              regexVars.add(nameNode.text);
            }
            const rootIdent = fn?.split(".")[0];
            const binding = rootIdent ? sdkBindings.get(rootIdent) : undefined;
            if (binding) sdkBindings.set(nameNode.text, binding);
          }
        }
        // In files that explicitly import a SQLite/SQL driver, also inspect standalone
        // string/template constants holding CREATE TABLE / ALTER TABLE DDL.
        if (isRuntimeTsJsFile && hasSqliteImport) {
          for (const lit of root.descendantsOfType(["string", "template_string"])) {
            if (!lit || seenEmbeddedSqlNodeStarts.has(lit.startIndex)) continue;
            if (!/\b(?:CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE|ALTER\s+TABLE)\b/i.test(lit.text)) {
              continue;
            }
            const resolved = resolveSqlExpression(lit);
            if (!resolved) continue;
            seenEmbeddedSqlNodeStarts.add(lit.startIndex);
            pendingEmbeddedDdlCandidates.push({
              sql: resolved.sql,
              baseLine: lit.startPosition.row + 1,
            });
          }
        }
      } else if (pf.language === "python") {
        for (const assign of root.descendantsOfType("assignment")) {
          if (!assign) continue;
          const lhs = assign.childForFieldName("left");
          const rhs = assign.childForFieldName("right");
          if (!lhs || lhs.type !== "identifier" || rhs?.type !== "call") continue;
          const fn = rhs.childForFieldName("function")?.text;
          const rootIdent = fn?.split(".")[0];
          const binding = rootIdent ? sdkBindings.get(rootIdent) : undefined;
          if (binding) sdkBindings.set(lhs.text, binding);
        }
      }

      // --- JS / TS / TSX DB & SDK extraction ---
      if (
        pf.language === "typescript" ||
        pf.language === "tsx" ||
        pf.language === "javascript"
      ) {
        const calls = root
          .descendantsOfType(["call_expression", "new_expression"])
          .filter((n): n is Node => n !== null);

        for (const call of calls) {
          const startLine = call.startPosition.row + 1;
          const enclosingId = findEnclosingSymbolIdForNode(call, pf, anonMap);

          if (call.type === "new_expression") {
            const ctor = call.childForFieldName("constructor");
            const binding = ctor ? sdkBindings.get(ctor.text) : undefined;
            if (binding) {
              externalSdkCalls.push({
                provider: binding.provider,
                sdk_package: binding.sdk_package,
                call_expression: `new ${ctor!.text}`,
                file_path: pf.path,
                enclosing_symbol_id: enclosingId,
                start_line: startLine,
              });
            }
            continue;
          }

          const fn = call.childForFieldName("function");
          const argsNode = call.childForFieldName("arguments");
          if (!fn) continue;

          // Global `fetch(...)`
          if (fn.type === "identifier" && fn.text === "fetch") {
            externalSdkCalls.push({
              provider: "http_client",
              sdk_package: "fetch",
              call_expression: "fetch",
              file_path: pf.path,
              enclosing_symbol_id: enclosingId,
              start_line: startLine,
            });
            continue;
          }

          // Imported SDK bare call (`twilio(...)`, `axios(...)`, `got(...)`, `request(...)`)
          if (fn.type === "identifier") {
            const binding = sdkBindings.get(fn.text);
            if (binding) {
              const isNodeHttpPkg =
                binding.sdk_package === "http" ||
                binding.sdk_package === "https" ||
                binding.sdk_package === "node:http" ||
                binding.sdk_package === "node:https";
              const allowCall =
                !isNodeHttpPkg || fn.text === "request" || fn.text === "get";
              if (allowCall) {
                externalSdkCalls.push({
                  provider: binding.provider,
                  sdk_package: binding.sdk_package,
                  call_expression: fn.text,
                  file_path: pf.path,
                  enclosing_symbol_id: enclosingId,
                  start_line: startLine,
                });
              }
            }
            continue;
          }

          if (fn.type !== "member_expression") continue;

          const obj = fn.childForFieldName("object");
          const prop = fn.childForFieldName("property");
          if (!obj || !prop) continue;

          const propName = prop.text;
          const fullCallee = fn.text;
          const rootObjIdent = fullCallee.split(".")[0] ?? "";

          // External SDK member calls (`stripe.checkout.sessions.create`, `openai.chat.completions.create`, `s3.send`, `axios.post`, `http.request`, etc.)
          const sdkHit = sdkBindings.get(rootObjIdent);
          if (sdkHit) {
            const isNodeHttpPkg =
              sdkHit.sdk_package === "http" ||
              sdkHit.sdk_package === "https" ||
              sdkHit.sdk_package === "node:http" ||
              sdkHit.sdk_package === "node:https";
            const allowCall =
              !isNodeHttpPkg ||
              propName === "request" ||
              propName === "get";
            if (allowCall) {
              externalSdkCalls.push({
                provider: sdkHit.provider,
                sdk_package: sdkHit.sdk_package,
                call_expression: fullCallee,
                file_path: pf.path,
                enclosing_symbol_id: enclosingId,
                start_line: startLine,
              });
            }
          }

          // 1. Prisma: `prisma.<model>.<op>(...)`, `tx.<model>.<op>(...)`, `db.<model>.<op>(...)`
          if (obj.type === "member_expression") {
            const baseObj = obj.childForFieldName("object");
            const modelProp = obj.childForFieldName("property");
            if (baseObj && modelProp) {
              const baseName = baseObj.text.split(".").pop() ?? baseObj.text;
              const modelName = modelProp.text;

              // Drizzle Relational Query API: `db.query.<tableName>.findMany(...)` / `.findFirst(...)`
              if (
                baseObj.type === "member_expression" &&
                baseObj.childForFieldName("property")?.text === "query" &&
                (propName === "findMany" || propName === "findFirst")
              ) {
                const resolvedTable =
                  drizzleTableVarToSqlName.get(modelName) ?? modelName;
                directOps.push({
                  symbol_id: enclosingId,
                  file_path: pf.path,
                  orm: "drizzle",
                  operation: "read",
                  target: resolvedTable,
                  start_line: startLine,
                });
                continue;
              }

              if (PRISMA_CLIENT_NAMES.has(baseName)) {
                if (PRISMA_READ_METHODS.has(propName)) {
                  directOps.push({
                    symbol_id: enclosingId,
                    file_path: pf.path,
                    orm: "prisma",
                    operation: "read",
                    target: modelName,
                    start_line: startLine,
                  });
                  continue;
                }
                if (PRISMA_WRITE_METHODS.has(propName)) {
                  directOps.push({
                    symbol_id: enclosingId,
                    file_path: pf.path,
                    orm: "prisma",
                    operation: "write",
                    target: modelName,
                    start_line: startLine,
                  });
                  continue;
                }
              }
            }
          }

          // 2. Drizzle ORM:
          //    - `db.select(...).from(users)` / `db.selectDistinct(...).from(users)`
          //    - `db.insert(orders)` / `db.update(users)` / `db.delete(sessions)`
          if (propName === "from" && obj.type === "call_expression") {
            const innerFn = obj.childForFieldName("function");
            const innerProp =
              innerFn?.type === "member_expression"
                ? innerFn.childForFieldName("property")?.text
                : null;
            if (innerProp === "select" || innerProp === "selectDistinct") {
              const firstArg = argsNode?.namedChildren.find((c): c is Node => c !== null);
              if (firstArg) {
                const tableIdent = firstArg.text;
                const resolvedTable =
                  drizzleTableVarToSqlName.get(tableIdent) ?? tableIdent;
                directOps.push({
                  symbol_id: enclosingId,
                  file_path: pf.path,
                  orm: "drizzle",
                  operation: "read",
                  target: resolvedTable,
                  start_line: startLine,
                });
                continue;
              }
            }
          }

          if (
            (propName === "insert" || propName === "update" || propName === "delete") &&
            (hasDrizzleImport ||
              PRISMA_CLIENT_NAMES.has(obj.text) ||
              obj.text.toLowerCase().includes("db") ||
              obj.text.toLowerCase().includes("tx"))
          ) {
            const firstArg = argsNode?.namedChildren.find((c): c is Node => c !== null);
            if (firstArg && firstArg.type === "identifier") {
              const resolvedTable =
                drizzleTableVarToSqlName.get(firstArg.text) ?? firstArg.text;
              directOps.push({
                symbol_id: enclosingId,
                file_path: pf.path,
                orm: "drizzle",
                operation: "write",
                target: resolvedTable,
                start_line: startLine,
              });
              continue;
            }
          }

          // 2a. Supabase JS:
          //     - `<client>.from("<table_name>").select(...)` -> read `supabase:<table_name>`
          //     - `<client>.from("<table_name>").insert/update/upsert/delete(...)` -> write `supabase:<table_name>`
          //     - `<client>.rpc("<fn_name>", ...)` -> write `supabase_rpc:<fn_name>`
          if (
            (propName === "select" || SUPABASE_WRITE_METHODS.has(propName)) &&
            obj.type === "call_expression"
          ) {
            const innerFn = obj.childForFieldName("function");
            const innerArgs = obj.childForFieldName("arguments");
            if (
              innerFn?.type === "member_expression" &&
              innerFn.childForFieldName("property")?.text === "from" &&
              innerArgs
            ) {
              const fromArg = innerArgs.namedChildren.find((c): c is Node => c !== null);
              let tableName = fromArg ? unquoteNode(fromArg) : null;
              if (
                !tableName &&
                fromArg?.type === "member_expression" &&
                fromArg.childForFieldName("object")?.text === "this"
              ) {
                const propKey = fromArg.childForFieldName("property")?.text;
                if (propKey) {
                  const sepIdx = enclosingId.indexOf("::");
                  const qual = sepIdx >= 0 ? enclosingId.slice(sepIdx + 2) : enclosingId;
                  const clsName = qual.split(".")[0] ?? "";
                  tableName =
                    supabaseTracker.resolveClassTableProp(pf.path, clsName, propKey) ??
                    classStringProps.get(clsName)?.get(propKey) ??
                    null;
                }
              }
              if (tableName && tableName.trim().length > 0) {
                const clientObjNode = innerFn.childForFieldName("object");
                const clientInfo = clientObjNode
                  ? supabaseTracker.resolveClientForReceiver(
                      pf.path,
                      clientObjNode,
                      enclosingId,
                    )
                  : { tracked: false, role: "unknown" as SupabaseClientRole, origin: "untracked" as const };
                directOps.push({
                  symbol_id: enclosingId,
                  file_path: pf.path,
                  orm: "supabase",
                  operation: propName === "select" ? "read" : "write",
                  target: `supabase:${tableName.trim()}`,
                  start_line: startLine,
                  kind: "table",
                  ...(clientInfo.tracked ? { client_role: clientInfo.role } : {}),
                });
                continue;
              }
            }
          }

          if (propName === "rpc" && argsNode) {
            const firstArg = argsNode.namedChildren.find((c): c is Node => c !== null);
            const fnName = firstArg ? unquoteNode(firstArg) : null;
            if (fnName && fnName.trim().length > 0) {
              const cleanFn = fnName.trim();
              const clientInfo = supabaseTracker.resolveClientForReceiver(
                pf.path,
                obj,
                enclosingId,
              );
              const sqlFn = sqlFunctions.get(cleanFn.toLowerCase());
              const classification: "write" | "read" | "unknown" = sqlFn
                ? sqlFn.classification
                : "unknown";
              const roleForRpc: SupabaseClientRole = clientInfo.tracked
                ? clientInfo.role
                : "unknown";

              let rList = directRpcBySymbol.get(enclosingId);
              if (!rList) {
                rList = [];
                directRpcBySymbol.set(enclosingId, rList);
              }
              rList.push({
                fn: cleanFn,
                client_role: roleForRpc,
                classification,
              });

              if (sqlFn && sqlFn.classification === "write") {
                for (const wTbl of sqlFn.writes) {
                  directOps.push({
                    symbol_id: enclosingId,
                    file_path: pf.path,
                    orm: "supabase",
                    operation: "write",
                    target: `supabase:${wTbl}`,
                    start_line: startLine,
                    kind: "rpc",
                    ...(clientInfo.tracked ? { client_role: clientInfo.role } : {}),
                  });
                }
                for (const rTbl of sqlFn.reads) {
                  directOps.push({
                    symbol_id: enclosingId,
                    file_path: pf.path,
                    orm: "supabase",
                    operation: "read",
                    target: `supabase:${rTbl}`,
                    start_line: startLine,
                    kind: "rpc",
                    ...(clientInfo.tracked ? { client_role: clientInfo.role } : {}),
                  });
                }
              } else if (sqlFn && sqlFn.classification === "read") {
                for (const rTbl of sqlFn.reads) {
                  directOps.push({
                    symbol_id: enclosingId,
                    file_path: pf.path,
                    orm: "supabase",
                    operation: "read",
                    target: `supabase:${rTbl}`,
                    start_line: startLine,
                    kind: "rpc",
                    ...(clientInfo.tracked ? { client_role: clientInfo.role } : {}),
                  });
                }
              } else if (!clientInfo.tracked && clientInfo.origin !== "uninstantiated_class") {
                // Legacy untracked ambient `supabase.rpc("fn")` compatibility
                directOps.push({
                  symbol_id: enclosingId,
                  file_path: pf.path,
                  orm: "supabase",
                  operation: "write",
                  target: `supabase_rpc:${cleanFn}`,
                  start_line: startLine,
                  kind: "rpc",
                });
              }
              continue;
            }
          }

          // 2a-ii. Supabase Auth SDK calls (`<client>.auth.<method>(...)` and `<client>.auth.admin.<method>(...)`)
          {
            let authMethod: string | null = null;
            let authClientObj: Node | null = null;
            if (obj.type === "member_expression") {
              const objProp = obj.childForFieldName("property")?.text;
              const objParent = obj.childForFieldName("object");
              if (objProp === "auth" && SUPABASE_AUTH_DIRECT_METHODS.has(propName)) {
                authMethod = propName;
                authClientObj = objParent;
              } else if (
                objProp === "admin" &&
                objParent?.type === "member_expression" &&
                objParent.childForFieldName("property")?.text === "auth"
              ) {
                authMethod = `admin.${propName}`;
                authClientObj = objParent.childForFieldName("object");
              }
            }

            if (authMethod && authClientObj) {
              const clientInfo = supabaseTracker.resolveClientForReceiver(
                pf.path,
                authClientObj,
                enclosingId,
              );
              let resolvedOrigin: AuthSdkReceiverOrigin | null = null;
              if (
                clientInfo.tracked &&
                (clientInfo.origin === "tracked_client" ||
                  clientInfo.origin === "helper_client" ||
                  clientInfo.origin === "ctor_injected")
              ) {
                resolvedOrigin = clientInfo.origin;
              } else if (clientInfo.origin === "untracked") {
                const leaf = extractLeafReceiverName(authClientObj);
                if (leaf && SUPABASE_AUTH_NAME_HEURISTIC_RE.test(leaf)) {
                  resolvedOrigin = "name_heuristic";
                }
              }

              if (resolvedOrigin) {
                let aList = directAuthSdkBySymbol.get(enclosingId);
                if (!aList) {
                  aList = [];
                  directAuthSdkBySymbol.set(enclosingId, aList);
                }
                aList.push({
                  method: authMethod,
                  receiver_origin: resolvedOrigin,
                  file: pf.path,
                  line: startLine,
                  affects: getSupabaseAuthAffects(authMethod),
                });
              }
              continue;
            }
          }

          // 2b. SQLite (`node:sqlite` / `better-sqlite3`): `.prepare(...)` and `.exec(...)`
          if ((propName === "prepare" || propName === "exec") && argsNode) {
            const firstArg = argsNode.namedChildren.find((c): c is Node => c !== null);
            if (firstArg) {
              const objLeaf = obj.text.split(".").pop() ?? obj.text;
              const objLower = objLeaf.toLowerCase();
              const isRegexReceiver =
                obj.type === "regex" ||
                regexVars.has(objLeaf) ||
                objLower === "re" ||
                objLower.includes("regex") ||
                objLower.includes("regexp") ||
                objLower.includes("pattern");

              if (!isRegexReceiver) {
                const resolved = resolveSqlExpression(firstArg);
                if (resolved !== null) {
                  const baseLine =
                    firstArg.type === "string" || firstArg.type === "template_string"
                      ? firstArg.startPosition.row + 1
                      : startLine;
                  pendingSqliteSql.push({
                    sql: resolved.sql,
                    symbolId: enclosingId,
                    startLine,
                    sqlBaseLine: baseLine,
                    hasUnresolvedInterpolation: resolved.hasUnresolvedInterpolation,
                    rawExpression: firstArg.text.replace(/\s+/g, " ").slice(0, 120),
                  });
                  if (isRuntimeTsJsFile && !seenEmbeddedSqlNodeStarts.has(firstArg.startIndex)) {
                    seenEmbeddedSqlNodeStarts.add(firstArg.startIndex);
                    pendingEmbeddedDdlCandidates.push({
                      sql: resolved.sql,
                      baseLine,
                    });
                  }
                  continue;
                }

                // Truly unresolvable dynamic SQLite query -> record in db_dynamic[] + warnings[] (NEVER db_reads/db_writes)
                const looksLikeDb =
                  sqliteDbVars.has(objLeaf) ||
                  objLower === "db" ||
                  objLower.endsWith("db") ||
                  objLower.includes("sqlite") ||
                  objLower.includes("database");
                if (propName === "prepare" || (propName === "exec" && looksLikeDb)) {
                  const snippet = firstArg.text.replace(/\s+/g, " ").slice(0, 120);
                  const dynRec: DbDynamicRecord = {
                    file: pf.path,
                    line: startLine,
                    symbol_id: enclosingId,
                    expression: snippet,
                  };
                  dbDynamic.push(dynRec);
                  let dList = dynamicBySymbol.get(enclosingId);
                  if (!dList) {
                    dList = [];
                    dynamicBySymbol.set(enclosingId, dList);
                  }
                  dList.push(dynRec);
                  warnings.push({
                    code: "dynamic_sql",
                    file_path: pf.path,
                    line: startLine,
                    message: `Dynamic SQL expression in ${enclosingId} could not be statically resolved: ${snippet}`,
                  });
                  continue;
                }
              }
            }
          }

          // 3. Raw SQL clients: `pool.query("SELECT ...")`, `client.query(...)`, `prisma.$queryRawUnsafe(...)`, `.run("CREATE TABLE ...")`
          if ((RAW_SQL_METHOD_NAMES.has(propName) || propName === "run") && argsNode) {
            const firstArg = argsNode.namedChildren.find((c): c is Node => c !== null);
            if (isRuntimeTsJsFile && firstArg && !seenEmbeddedSqlNodeStarts.has(firstArg.startIndex)) {
              const resolvedEmbed = resolveSqlExpression(firstArg);
              if (
                resolvedEmbed &&
                /\b(?:CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE|ALTER\s+TABLE)\b/i.test(
                  resolvedEmbed.sql,
                )
              ) {
                seenEmbeddedSqlNodeStarts.add(firstArg.startIndex);
                pendingEmbeddedDdlCandidates.push({
                  sql: resolvedEmbed.sql,
                  baseLine:
                    firstArg.type === "string" || firstArg.type === "template_string"
                      ? firstArg.startPosition.row + 1
                      : startLine,
                });
              }
            }
            if (RAW_SQL_METHOD_NAMES.has(propName)) {
              const sqlText = firstArg ? unquoteNode(firstArg) : null;
              if (sqlText) {
                pendingRawSql.push({
                  sql: sqlText,
                  symbolId: enclosingId,
                  startLine,
                  orm: propName.startsWith("$") ? "prisma" : "raw_sql",
                });
              }
            }
          }
        }

        // Also handle tagged template literals: `prisma.$queryRaw\`SELECT ...\`` / `sql\`SELECT ...\``
        for (const call of root.descendantsOfType("call_expression")) {
          if (!call) continue;
          const fn = call.childForFieldName("function");
          const args = call.childForFieldName("arguments");
          if (!fn || !args || args.type !== "template_string") continue;
          const fnText = fn.text;
          if (
            fnText.endsWith("$queryRaw") ||
            fnText.endsWith("$executeRaw") ||
            fnText === "sql" ||
            fnText.endsWith(".sql")
          ) {
            const sqlText = unquoteNode(args);
            if (sqlText) {
              pendingRawSql.push({
                sql: sqlText,
                symbolId: findEnclosingSymbolIdForNode(call, pf, anonMap),
                startLine: call.startPosition.row + 1,
                orm: fnText.includes("$") ? "prisma" : "raw_sql",
              });
            }
          }
        }
        // In files that explicitly import a SQLite/SQL driver, also inspect standalone
        // string/template constants holding CREATE TABLE / ALTER TABLE DDL.
        if (isRuntimeTsJsFile && hasSqliteImport) {
          for (const lit of root.descendantsOfType(["string", "template_string"])) {
            if (!lit || seenEmbeddedSqlNodeStarts.has(lit.startIndex)) continue;
            if (!/\b(?:CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE|ALTER\s+TABLE)\b/i.test(lit.text)) {
              continue;
            }
            const resolved = resolveSqlExpression(lit);
            if (!resolved) continue;
            seenEmbeddedSqlNodeStarts.add(lit.startIndex);
            pendingEmbeddedDdlCandidates.push({
              sql: resolved.sql,
              baseLine: lit.startPosition.row + 1,
            });
          }
        }
      } else if (pf.language === "python") {
        // Track enclosing function param types + local variable -> Model class mappings (`u = User(...)`, `u = session.get(User, id)`, `stmt = select(User)`)
        const scopedVarModelMap = new Map<string, string>();
        const globalVarModelMap = new Map<string, string>();

        const lookupVarModel = (scopeId: string, varName: string): string | undefined =>
          scopedVarModelMap.get(`${scopeId}\0${varName}`) ?? globalVarModelMap.get(varName);

        const setVarModel = (scopeId: string, varName: string, model: string): void => {
          scopedVarModelMap.set(`${scopeId}\0${varName}`, model);
          globalVarModelMap.set(varName, model);
        };

        for (const fnDef of root.descendantsOfType("function_definition")) {
          if (!fnDef) continue;
          const fnScopeId = findEnclosingSymbolIdForNode(fnDef, pf, anonMap);
          const params = fnDef.childForFieldName("parameters");
          if (!params) continue;
          for (const param of params.namedChildren) {
            if (!param) continue;
            if (param.type === "typed_parameter" || param.type === "typed_default_parameter") {
              const pName =
                param.childForFieldName("name")?.text ??
                param.namedChildren.find((c) => c?.type === "identifier")?.text;
              const pType = param.childForFieldName("type")?.text.trim();
              if (
                pName &&
                pType &&
                /^[A-Z][A-Za-z0-9_]*$/.test(pType) &&
                pType !== "Session" &&
                pType !== "AsyncSession" &&
                pType !== "Any" &&
                !pType.endsWith("Dep")
              ) {
                setVarModel(fnScopeId, pName, pType);
              }
            }
          }
        }

        const inferModelFromPyExpr = (scopeId: string, expr: Node): string | null => {
          if (expr.type === "identifier") {
            return lookupVarModel(scopeId, expr.text) ?? null;
          }
          if (expr.type !== "call") return null;
          const fnNode = expr.childForFieldName("function");
          const cArgs = expr.childForFieldName("arguments");
          const cPosArgs =
            cArgs?.namedChildren.filter(
              (c): c is Node => c !== null && c.type !== "keyword_argument",
            ) ?? [];
          if (!fnNode) return null;

          // `User(...)` or `User.model_validate(...)` / `User.from_orm(...)`
          if (fnNode.type === "identifier" && /^[A-Z]/.test(fnNode.text)) {
            return fnNode.text;
          }
          if (fnNode.type === "attribute") {
            const obj = fnNode.childForFieldName("object");
            const attr = fnNode.childForFieldName("attribute")?.text ?? "";
            if (
              obj?.type === "identifier" &&
              /^[A-Z]/.test(obj.text) &&
              (attr === "model_validate" || attr === "from_orm" || attr === "parse_obj")
            ) {
              return obj.text;
            }
            // `session.get(User, id)` or `select(User)...` / `session.exec(stmt)...` / `session.query(User)...`
            if (attr === "get" || attr === "query") {
              const first = cPosArgs[0];
              if (first?.type === "identifier" && /^[A-Z]/.test(first.text)) {
                return first.text;
              }
            }
            if (attr === "exec" || attr === "execute" || attr === "scalars") {
              const first = cPosArgs[0];
              if (first) {
                const sub = inferModelFromPyExpr(scopeId, first);
                if (sub) return sub;
              }
            }
            if (obj) {
              const chained = inferModelFromPyExpr(scopeId, obj);
              if (chained) return chained;
            }
          }
          if (fnNode.type === "identifier" && fnNode.text === "select") {
            const first = cPosArgs[0];
            if (first?.type === "identifier" && /^[A-Z]/.test(first.text)) {
              return first.text;
            }
          }
          return null;
        };

        for (const assign of root.descendantsOfType("assignment")) {
          if (!assign) continue;
          const l = assign.childForFieldName("left");
          const r = assign.childForFieldName("right");
          if (l?.type === "identifier" && r) {
            const scopeId = findEnclosingSymbolIdForNode(assign, pf, anonMap);
            const inferred = inferModelFromPyExpr(scopeId, r);
            if (inferred) {
              setVarModel(scopeId, l.text, inferred);
            }
          }
        }

        for (const call of root.descendantsOfType("call")) {
          if (!call) continue;
          const fn = call.childForFieldName("function");
          const argsNode = call.childForFieldName("arguments");
          if (!fn) continue;
          const startLine = call.startPosition.row + 1;
          const enclosingId = findEnclosingSymbolIdForNode(call, pf, anonMap);
          const posArgs =
            argsNode?.namedChildren.filter(
              (c): c is Node => c !== null && c.type !== "keyword_argument",
            ) ?? [];

          // External SDK calls in Python
          const rootIdent = fn.text.split(".")[0] ?? "";
          const sdkHit = sdkBindings.get(rootIdent);
          if (sdkHit) {
            const attr =
              fn.type === "attribute" ? fn.childForFieldName("attribute")?.text : null;
            if (
              sdkHit.provider !== "http_client" ||
              !attr ||
              HTTP_CLIENT_PY_METHODS.has(attr) ||
              attr === "Client" ||
              attr === "AsyncClient"
            ) {
              externalSdkCalls.push({
                provider: sdkHit.provider,
                sdk_package: sdkHit.sdk_package,
                call_expression: fn.text,
                file_path: pf.path,
                enclosing_symbol_id: enclosingId,
                start_line: startLine,
              });
            }
          }

          // SQLAlchemy 2.0 core/ORM: `select(User)`, `insert(User)`, `update(User)`, `delete(User)`
          if (fn.type === "identifier") {
            const name = fn.text;
            const firstArg = posArgs[0];
            if (
              firstArg &&
              (name === "select" || name === "insert" || name === "update" || name === "delete") &&
              (hasSqlAlchemyImport || /^[A-Z]/.test(firstArg.text))
            ) {
              const target = extractPythonModelArg(firstArg, enclosingId, lookupVarModel);
              if (target) {
                directOps.push({
                  symbol_id: enclosingId,
                  file_path: pf.path,
                  orm: "sqlalchemy",
                  operation: name === "select" ? "read" : "write",
                  target,
                  start_line: startLine,
                });
              }
            }
            continue;
          }

          if (fn.type !== "attribute") continue;
          const obj = fn.childForFieldName("object");
          const attr = fn.childForFieldName("attribute")?.text ?? "";
          if (!obj) continue;

          // SQLAlchemy `session.query(User)` / `session.get(User, id)`
          if (attr === "query" || attr === "get") {
            const firstArg = posArgs[0];
            if (firstArg && /^[A-Z]/.test(firstArg.text)) {
              const target = extractPythonModelArg(firstArg, enclosingId, lookupVarModel);
              if (target) {
                directOps.push({
                  symbol_id: enclosingId,
                  file_path: pf.path,
                  orm: "sqlalchemy",
                  operation: "read",
                  target,
                  start_line: startLine,
                });
                continue;
              }
            }
          }

          // Flask-SQLAlchemy `User.query.filter_by(...)` / `User.query.all()`
          if (
            obj.type === "attribute" &&
            obj.childForFieldName("attribute")?.text === "query"
          ) {
            const modelNode = obj.childForFieldName("object");
            if (modelNode && /^[A-Z]/.test(modelNode.text)) {
              directOps.push({
                symbol_id: enclosingId,
                file_path: pf.path,
                orm: "sqlalchemy",
                operation: "read",
                target: modelNode.text,
                start_line: startLine,
              });
              continue;
            }
          }

          // SQLAlchemy `session.add(User(...))`, `session.delete(user)`, `session.merge(...)`
          if (SQLALCHEMY_WRITE_METHODS.has(attr)) {
            const firstArg = posArgs[0];
            if (firstArg) {
              const target = extractPythonModelArg(firstArg, enclosingId, lookupVarModel);
              if (target) {
                directOps.push({
                  symbol_id: enclosingId,
                  file_path: pf.path,
                  orm: "sqlalchemy",
                  operation: "write",
                  target,
                  start_line: startLine,
                });
                continue;
              }
            }
          }

          // Raw SQL in Python: `cursor.execute("SELECT ...")`, `session.execute(text("UPDATE ..."))`
          if (attr === "execute" || attr === "executemany") {
            const firstArg = posArgs[0];
            if (firstArg) {
              let sqlText = unquoteNode(firstArg);
              if (
                sqlText === null &&
                firstArg.type === "call" &&
                firstArg.childForFieldName("function")?.text === "text"
              ) {
                const innerArg = firstArg
                  .childForFieldName("arguments")
                  ?.namedChildren.find((c): c is Node => c !== null);
                sqlText = innerArg ? unquoteNode(innerArg) : null;
              }
              if (sqlText) {
                pendingRawSql.push({
                  sql: sqlText,
                  symbolId: enclosingId,
                  startLine,
                  orm: hasSqlAlchemyImport ? "sqlalchemy" : "raw_sql",
                });
              }
            }
          }
        }
      } else if (pf.language === "go") {
        for (const call of root.descendantsOfType("call_expression")) {
          if (!call) continue;
          const fn = call.childForFieldName("function");
          const argsNode = call.childForFieldName("arguments");
          if (!fn || fn.type !== "selector_expression") continue;

          const operand = fn.childForFieldName("operand")?.text ?? "";
          const field = fn.childForFieldName("field")?.text ?? "";
          const startLine = call.startPosition.row + 1;
          const enclosingId = findEnclosingSymbolIdForNode(call, pf, anonMap);
          const args = argsNode?.namedChildren.filter((c): c is Node => c !== null) ?? [];

          // Go external SDKs & net/http outbound client calls
          const rootIdent = operand.split(".")[0] ?? "";
          const sdkHit = sdkBindings.get(rootIdent);
          if (sdkHit) {
            if (
              sdkHit.provider !== "http_client" ||
              HTTP_CLIENT_GO_FUNCS.has(field) ||
              field === "Do"
            ) {
              externalSdkCalls.push({
                provider: sdkHit.provider,
                sdk_package: sdkHit.sdk_package,
                call_expression: `${operand}.${field}`,
                file_path: pf.path,
                enclosing_symbol_id: enclosingId,
                start_line: startLine,
              });
            }
          }

          // Go database/sql raw SQL: `db.Query("SELECT ...")`, `db.ExecContext(ctx, "INSERT ...")`
          if (RAW_SQL_METHOD_NAMES.has(field)) {
            for (const arg of args.slice(0, 2)) {
              const sqlText = unquoteNode(arg);
              if (sqlText) {
                pendingRawSql.push({
                  sql: sqlText,
                  symbolId: enclosingId,
                  startLine,
                  orm: "raw_sql",
                });
                break;
              }
            }
          }
        }
      }
      };

      const cachedTs = tsParsedByPath.get(pf.path);
      if (cachedTs) {
        analyzeRoot(cachedTs.root);
      } else {
        const source = readSourceText(pf.path);
        await codeParser.withParsedAst(source, pf.language, (parsed) => {
          analyzeRoot(parsed.tree.rootNode);
        });
      }

    // E1-02: Parse embedded SQLite CREATE TABLE and ALTER TABLE ADD COLUMN statements
    for (const cand of pendingEmbeddedDdlCandidates) {
      for (const stmt of splitSqlStatementsWithLines(cand.sql, cand.baseLine)) {
        const created = parseSqliteCreateTable(stmt.text);
        if (created) {
          if ("dynamicTableName" in created) {
            warnings.push({
              code: "dynamic_ddl",
              file_path: pf.path,
              line: stmt.startLine,
              message: `Interpolated table name in CREATE TABLE statement at ${pf.path}:${stmt.startLine}`,
            });
            continue;
          }
          const tblKey = created.name;
          if (!embeddedSqliteTables.has(tblKey)) {
            embeddedSqliteTables.set(tblKey, {
              name: created.name,
              schema: created.schema,
              columns: created.columns,
              rls_enabled: false,
              rls_forced: false,
              file_path: pf.path,
              dialect: "sqlite",
              source_kind: "embedded_ts",
              ...(created.temporary ? { temporary: true } : {}),
            });
          }
          continue;
        }

        const altered = parseSqliteAlterAddColumn(stmt.text);
        if (altered) {
          if ("dynamicTableName" in altered) {
            warnings.push({
              code: "dynamic_ddl",
              file_path: pf.path,
              line: stmt.startLine,
              message: `Interpolated table name in ALTER TABLE statement at ${pf.path}:${stmt.startLine}`,
            });
            continue;
          }
          pendingEmbeddedAlters.push({
            tableName: altered.tableName,
            column: altered.column,
            filePath: pf.path,
            line: stmt.startLine,
          });
        }
      }
    }

    // Parse collected SQLite `.prepare(...)` / `.exec(...)` statements
    for (const sq of pendingSqliteSql) {
      const res = analyzeSqliteSql(sq.sql, sq.sqlBaseLine);
      // If a template literal had unresolved `${...}` and no static table/DDL could be extracted
      // (e.g. `SELECT * FROM ${dynamicTable}`), record it in db_dynamic[] + warnings[]
      if (
        sq.hasUnresolvedInterpolation &&
        res.reads.length === 0 &&
        res.writes.length === 0 &&
        res.ddl.length === 0
      ) {
        const dynRec: DbDynamicRecord = {
          file: pf.path,
          line: sq.startLine,
          symbol_id: sq.symbolId,
          expression: sq.rawExpression,
        };
        dbDynamic.push(dynRec);
        let dList = dynamicBySymbol.get(sq.symbolId);
        if (!dList) {
          dList = [];
          dynamicBySymbol.set(sq.symbolId, dList);
        }
        dList.push(dynRec);
        warnings.push({
          code: "dynamic_sql",
          file_path: pf.path,
          line: sq.startLine,
          message: `Dynamic SQL expression in ${sq.symbolId} could not be statically resolved: ${sq.rawExpression}`,
        });
        continue;
      }
      for (const tbl of res.reads) {
        directOps.push({
          symbol_id: sq.symbolId,
          file_path: pf.path,
          orm: "sqlite",
          operation: "read",
          target: tbl,
          start_line: sq.startLine,
        });
      }
      for (const tbl of res.writes) {
        directOps.push({
          symbol_id: sq.symbolId,
          file_path: pf.path,
          orm: "sqlite",
          operation: "write",
          target: tbl,
          start_line: sq.startLine,
        });
      }
      const ddlContext: "init" | "runtime" = isDbInitSymbol(
        sq.symbolId,
        dbInstantiatingSymbols,
      )
        ? "init"
        : "runtime";
      for (const d of res.ddl) {
        const rec: SchemaDdlRecord = {
          dialect: "sqlite",
          verb: d.verb,
          table: d.table,
          file: pf.path,
          line: d.line,
          context: ddlContext,
        };
        schemaDdl.push(rec);
        if (ddlContext === "runtime") {
          let rList = runtimeDdlBySymbol.get(sq.symbolId);
          if (!rList) {
            rList = [];
            runtimeDdlBySymbol.set(sq.symbolId, rList);
          }
          rList.push(rec);
        }
      }
      for (const unk of res.unknowns) {
        warnings.push({
          code: "unknown_sql_statement",
          file_path: pf.path,
          line: unk.line,
          message: `Unclassified SQL statement starting with "${unk.keyword}" in ${sq.symbolId}`,
        });
      }
    }

    // Parse collected raw SQL statements via `libpg-query` WASM
    for (const raw of pendingRawSql) {
      const { reads, writes } = await extractTablesFromRawSql(raw.sql);
      for (const tbl of reads) {
        directOps.push({
          symbol_id: raw.symbolId,
          file_path: pf.path,
          orm: raw.orm,
          operation: "read",
          target: tbl,
          start_line: raw.startLine,
        });
      }
      for (const tbl of writes) {
        directOps.push({
          symbol_id: raw.symbolId,
          file_path: pf.path,
          orm: raw.orm,
          operation: "write",
          target: tbl,
          start_line: raw.startLine,
        });
      }
    }
  }
    if (options.onJsTsTree) {
      for (const bundle of tsParsedList) {
        options.onJsTsTree(bundle.pf, bundle.tree, bundle.normalizedSource);
      }
    }
  } finally {
    for (const item of tsParsedList) {
      item.tree.delete();
    }
  }

  // Deduplicate and sort direct DB operations
  const dedupOps = new Map<string, DirectDbOperation>();
  for (const op of directOps) {
    const key = `${op.symbol_id}\0${op.orm}\0${op.operation}\0${op.target}\0${op.start_line}\0${op.kind ?? ""}\0${op.client_role ?? ""}`;
    if (!dedupOps.has(key)) {
      dedupOps.set(key, op);
    }
  }
  const sortedDirectOps = [...dedupOps.values()].sort(
    (a, b) =>
      utf8Compare(a.symbol_id, b.symbol_id) ||
      utf8Compare(a.operation, b.operation) ||
      utf8Compare(a.target, b.target) ||
      a.start_line - b.start_line ||
      utf8Compare(a.client_role ?? "", b.client_role ?? ""),
  );

  // Build adjacency list and per-symbol direct read/write maps for cycle-safe transitive tracing
  const outgoingCalls = new Map<string, string[]>();
  for (const edge of graph.call_graph) {
    let list = outgoingCalls.get(edge.caller_symbol_id);
    if (!list) {
      list = [];
      outgoingCalls.set(edge.caller_symbol_id, list);
    }
    list.push(edge.callee_symbol_id);
  }

  const directReadsBySymbol = new Map<string, Set<string>>();
  const directWritesBySymbol = new Map<string, Set<string>>();
  const directReadDetailsBySymbol = new Map<string, RouteDbAccessDetail[]>();
  const directWriteDetailsBySymbol = new Map<string, RouteDbAccessDetail[]>();
  for (const op of sortedDirectOps) {
    const map = op.operation === "read" ? directReadsBySymbol : directWritesBySymbol;
    let set = map.get(op.symbol_id);
    if (!set) {
      set = new Set();
      map.set(op.symbol_id, set);
    }
    set.add(op.target);

    if (op.client_role || op.kind === "rpc") {
      const detMap =
        op.operation === "read"
          ? directReadDetailsBySymbol
          : directWriteDetailsBySymbol;
      let dList = detMap.get(op.symbol_id);
      if (!dList) {
        dList = [];
        detMap.set(op.symbol_id, dList);
      }
      dList.push({
        target: op.target,
        ...(op.kind ? { kind: op.kind } : {}),
        ...(op.client_role ? { client_role: op.client_role } : {}),
      });
    }
  }

  const entryPointTraces: EntryPointDataTrace[] = [];
  for (const ep of entryPoints) {
    const visited = new Set<string>();
    const reads = new Set<string>();
    const writes = new Set<string>();
    const routeRpcMap = new Map<string, RouteRpcCall>();
    const routeReadDetMap = new Map<string, RouteDbAccessDetail>();
    const routeWriteDetMap = new Map<string, RouteDbAccessDetail>();
    const routeDdlMap = new Map<string, SchemaDdlRecord>();
    const routeDynMap = new Map<string, DbDynamicRecord>();
    const routeAuthSdkMap = new Map<string, AuthSdkCall>();
    const stack: string[] = [ep.handler_symbol_id];

    while (stack.length > 0) {
      const curSym = stack.pop()!;
      if (visited.has(curSym)) continue;
      visited.add(curSym);

      const symReads = directReadsBySymbol.get(curSym);
      if (symReads) {
        for (const r of symReads) reads.add(r);
      }
      const symWrites = directWritesBySymbol.get(curSym);
      if (symWrites) {
        for (const w of symWrites) writes.add(w);
      }
      for (const rpc of directRpcBySymbol.get(curSym) ?? []) {
        const rk = `${rpc.fn}\0${rpc.client_role}\0${rpc.classification ?? ""}`;
        if (!routeRpcMap.has(rk)) routeRpcMap.set(rk, rpc);
      }
      for (const rd of directReadDetailsBySymbol.get(curSym) ?? []) {
        const dk = `${rd.target}\0${rd.kind ?? ""}\0${rd.client_role ?? ""}`;
        if (!routeReadDetMap.has(dk)) routeReadDetMap.set(dk, rd);
      }
      for (const wd of directWriteDetailsBySymbol.get(curSym) ?? []) {
        const dk = `${wd.target}\0${wd.kind ?? ""}\0${wd.client_role ?? ""}`;
        if (!routeWriteDetMap.has(dk)) routeWriteDetMap.set(dk, wd);
      }
      const symDdl = runtimeDdlBySymbol.get(curSym);
      if (symDdl) {
        for (const d of symDdl) {
          const dk = `${d.file}\0${d.line}\0${d.verb}\0${d.table ?? ""}`;
          if (!routeDdlMap.has(dk)) routeDdlMap.set(dk, d);
        }
      }
      const symDyn = dynamicBySymbol.get(curSym);
      if (symDyn) {
        for (const dy of symDyn) {
          const yk = `${dy.file}\0${dy.line}\0${dy.symbol_id}\0${dy.expression}`;
          if (!routeDynMap.has(yk)) routeDynMap.set(yk, dy);
        }
      }
      const symAuthSdk = directAuthSdkBySymbol.get(curSym);
      if (symAuthSdk) {
        for (const ac of symAuthSdk) {
          const ak = `${ac.file}\0${ac.line}\0${ac.method}\0${ac.receiver_origin}`;
          if (!routeAuthSdkMap.has(ak)) routeAuthSdkMap.set(ak, ac);
        }
      }

      const callees = outgoingCalls.get(curSym);
      if (callees) {
        for (const nextSym of callees) {
          if (!visited.has(nextSym)) {
            stack.push(nextSym);
          }
        }
      }
    }

    const sortedRouteRpc = [...routeRpcMap.values()].sort(
      (a, b) =>
        utf8Compare(a.fn, b.fn) ||
        utf8Compare(a.client_role, b.client_role) ||
        utf8Compare(a.classification ?? "", b.classification ?? ""),
    );
    const sortDetails = (arr: RouteDbAccessDetail[]): RouteDbAccessDetail[] =>
      arr.sort(
        (a, b) =>
          utf8Compare(a.target, b.target) ||
          utf8Compare(a.kind ?? "", b.kind ?? "") ||
          utf8Compare(a.client_role ?? "", b.client_role ?? ""),
      );
    const sortedReadDetails = sortDetails([...routeReadDetMap.values()]);
    const sortedWriteDetails = sortDetails([...routeWriteDetMap.values()]);

    const sortedRouteDdl = [...routeDdlMap.values()].sort(
      (a, b) =>
        utf8Compare(a.file, b.file) ||
        a.line - b.line ||
        utf8Compare(a.verb, b.verb) ||
        utf8Compare(a.table ?? "", b.table ?? ""),
    );
    const sortedRouteDyn = [...routeDynMap.values()].sort(
      (a, b) =>
        utf8Compare(a.file, b.file) ||
        a.line - b.line ||
        utf8Compare(a.symbol_id, b.symbol_id),
    );
    const sortedAuthSdkCalls = [...routeAuthSdkMap.values()].sort(
      (a, b) =>
        utf8Compare(a.file, b.file) ||
        a.line - b.line ||
        utf8Compare(a.method, b.method) ||
        utf8Compare(a.receiver_origin, b.receiver_origin),
    );

    entryPointTraces.push({
      route_id: ep.route_id,
      handler_symbol_id: ep.handler_symbol_id,
      db_reads: sortUtf8([...reads]),
      db_writes: sortUtf8([...writes]),
      ...(sortedRouteRpc.length > 0 ? { db_rpc: sortedRouteRpc } : {}),
      ...(sortedReadDetails.length > 0 ? { db_read_details: sortedReadDetails } : {}),
      ...(sortedWriteDetails.length > 0 ? { db_write_details: sortedWriteDetails } : {}),
      ...(sortedRouteDdl.length > 0 ? { db_ddl: sortedRouteDdl } : {}),
      ...(sortedRouteDyn.length > 0 ? { db_dynamic: sortedRouteDyn } : {}),
      auth_sdk_calls: sortedAuthSdkCalls,
      traced_symbols: sortUtf8([...visited]),
    });
  }
  entryPointTraces.sort((a, b) => utf8Compare(a.route_id, b.route_id));

  // Parse `schema.prisma` files
  const prismaModels: PrismaModel[] = [];
  for (const f of graph.files) {
    if (f.skipParse) continue;
    if (path.posix.basename(f.path) === "schema.prisma" || f.path.endsWith(".prisma")) {
      const content = readSourceText(f.path);
      prismaModels.push(...parsePrismaSchema(f.path, content));
    }
  }
  prismaModels.sort(
    (a, b) =>
      utf8Compare(a.file_path, b.file_path) || utf8Compare(a.name, b.name),
  );

  // Apply in-code `ALTER TABLE ... ADD COLUMN` to embedded SQLite tables
  for (const alt of pendingEmbeddedAlters) {
    const targetTbl = embeddedSqliteTables.get(alt.tableName);
    if (!targetTbl) continue;
    if (!targetTbl.columns.some((c) => c.name === alt.column.name)) {
      targetTbl.columns.push(alt.column);
    }
  }

  const sqlTables = [...pgSqlTables, ...embeddedSqliteTables.values()].sort(
    (a, b) =>
      utf8Compare(a.dialect ?? "postgres", b.dialect ?? "postgres") ||
      utf8Compare(a.schema ?? "", b.schema ?? "") ||
      utf8Compare(a.name, b.name),
  );

  // Deduplicate and sort external SDK calls
  const dedupSdk = new Map<string, ExternalSdkCall>();
  for (const call of externalSdkCalls) {
    const key = `${call.file_path}\0${call.start_line}\0${call.provider}\0${call.call_expression}`;
    if (!dedupSdk.has(key)) {
      dedupSdk.set(key, call);
    }
  }
  const sortedSdkCalls = [...dedupSdk.values()].sort(
    (a, b) =>
      utf8Compare(a.file_path, b.file_path) ||
      a.start_line - b.start_line ||
      utf8Compare(a.provider, b.provider) ||
      utf8Compare(a.call_expression, b.call_expression),
  );

  const dedupDdl = new Map<string, SchemaDdlRecord>();
  for (const d of schemaDdl) {
    const k = `${d.dialect}\0${d.file}\0${d.line}\0${d.verb}\0${d.table ?? ""}\0${d.context}`;
    if (!dedupDdl.has(k)) dedupDdl.set(k, d);
  }
  const sortedSchemaDdl = [...dedupDdl.values()].sort(
    (a, b) =>
      utf8Compare(a.file, b.file) ||
      a.line - b.line ||
      utf8Compare(a.verb, b.verb) ||
      utf8Compare(a.table ?? "", b.table ?? ""),
  );

  const dedupDyn = new Map<string, DbDynamicRecord>();
  for (const d of dbDynamic) {
    const k = `${d.file}\0${d.line}\0${d.symbol_id}\0${d.expression}`;
    if (!dedupDyn.has(k)) dedupDyn.set(k, d);
  }
  const sortedDbDynamic = [...dedupDyn.values()].sort(
    (a, b) =>
      utf8Compare(a.file, b.file) ||
      a.line - b.line ||
      utf8Compare(a.symbol_id, b.symbol_id),
  );

  return {
    direct_db_operations: sortedDirectOps,
    entry_point_traces: entryPointTraces,
    prisma_models: prismaModels,
    sql_tables: sqlTables,
    sql_policies: sqlPolicies,
    external_sdk_calls: sortedSdkCalls,
    excluded: excludedMigrations,
    schema_ddl: sortedSchemaDdl,
    db_dynamic: sortedDbDynamic,
    warnings,
  };
}

function extractPythonModelArg(
  argNode: Node,
  scopeId: string,
  lookupVarModel: (scopeId: string, varName: string) => string | undefined,
): string | null {
  if (argNode.type === "identifier") {
    return lookupVarModel(scopeId, argNode.text) ?? argNode.text;
  }
  if (argNode.type === "attribute") {
    return argNode.childForFieldName("object")?.text ?? argNode.text;
  }
  if (argNode.type === "call") {
    const fn = argNode.childForFieldName("function");
    if (fn?.type === "attribute") {
      const obj = fn.childForFieldName("object");
      const attr = fn.childForFieldName("attribute")?.text ?? "";
      if (obj?.type === "identifier" && obj.text === "func") {
        // Ignore SQL aggregate helper expressions such as `select(func.count())`
        return null;
      }
      if (
        obj?.type === "identifier" &&
        /^[A-Z]/.test(obj.text) &&
        (attr === "model_validate" || attr === "from_orm" || attr === "parse_obj")
      ) {
        return obj.text;
      }
    }
    return fn?.text ?? null;
  }
  return null;
}
