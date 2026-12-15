import fs from "node:fs";
import path from "node:path";
import type { Node } from "web-tree-sitter";
import {
  isRollbackMigrationPath,
  type Engine1Config,
  type ExcludedEntry,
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
}

export interface EntryPointDataTrace {
  route_id: string;
  handler_symbol_id: string;
  db_reads: string[];
  db_writes: string[];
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

const SQLITE_READ_KEYWORDS = new Set(["SELECT", "PRAGMA"]);

const SQLITE_WRITE_KEYWORDS = new Set([
  "INSERT",
  "UPDATE",
  "DELETE",
  "REPLACE",
  "CREATE",
  "ALTER",
  "DROP",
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

function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    if (inLineComment) {
      if (ch === "\n") inLineComment = false;
      cur += " ";
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i++;
      }
      cur += " ";
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === "-" && next === "-") {
        inLineComment = true;
        i++;
        continue;
      }
      if (ch === "/" && next === "*") {
        inBlockComment = true;
        i++;
        continue;
      }
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      cur += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      cur += ch;
      continue;
    }
    if (ch === ";" && !inSingle && !inDouble) {
      if (cur.trim().length > 0) statements.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim().length > 0) {
    statements.push(cur.trim());
  }
  return statements;
}

function tokenizeSqliteStatement(stmt: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  const n = stmt.length;

  while (i < n) {
    const ch = stmt[i]!;
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      let tok = quote;
      i++;
      while (i < n) {
        const c = stmt[i]!;
        tok += c;
        i++;
        if (c === quote) {
          if (stmt[i] === quote) {
            tok += stmt[i]!;
            i++;
          } else {
            break;
          }
        }
      }
      tokens.push(tok);
      continue;
    }
    if (ch === "[") {
      let tok = "[";
      i++;
      while (i < n && stmt[i] !== "]") {
        tok += stmt[i]!;
        i++;
      }
      if (i < n && stmt[i] === "]") {
        tok += "]";
        i++;
      }
      tokens.push(tok);
      continue;
    }
    if (ch === "(" || ch === ")" || ch === "," || ch === "=") {
      tokens.push(ch);
      i++;
      continue;
    }
    let tok = "";
    while (
      i < n &&
      stmt[i] !== " " &&
      stmt[i] !== "\t" &&
      stmt[i] !== "\n" &&
      stmt[i] !== "\r" &&
      stmt[i] !== "(" &&
      stmt[i] !== ")" &&
      stmt[i] !== "," &&
      stmt[i] !== "="
    ) {
      tok += stmt[i]!;
      i++;
    }
    if (tok.length > 0) tokens.push(tok);
  }
  return tokens;
}

function cleanSqlIdentifier(raw: string | undefined): string | null {
  if (!raw) return null;
  let trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed === "(" ||
    trimmed === ")" ||
    trimmed === "," ||
    trimmed.startsWith("$") ||
    trimmed.startsWith("?") ||
    trimmed.startsWith(":")
  ) {
    return null;
  }
  // Handle schema.table -> take table name
  const dotIdx = trimmed.lastIndexOf(".");
  if (dotIdx >= 0 && dotIdx < trimmed.length - 1) {
    trimmed = trimmed.slice(dotIdx + 1);
  }
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("`") && trimmed.endsWith("`")) ||
    (trimmed.startsWith("[") && trimmed.endsWith("]"))
  ) {
    trimmed = trimmed.slice(1, -1);
  }
  if (trimmed.length === 0) return null;
  const upper = trimmed.toUpperCase();
  if (
    upper === "SELECT" ||
    upper === "WHERE" ||
    upper === "SET" ||
    upper === "VALUES" ||
    upper === "IF" ||
    upper === "NOT" ||
    upper === "EXISTS" ||
    upper === "AS" ||
    upper === "ON"
  ) {
    return null;
  }
  return trimmed;
}

function findMainSqliteKeyword(tokens: readonly string[]): { keyword: string; idx: number } | null {
  const first = tokens[0]?.toUpperCase();
  if (!first) return null;
  if (SQLITE_READ_KEYWORDS.has(first) || SQLITE_WRITE_KEYWORDS.has(first)) {
    return { keyword: first, idx: 0 };
  }
  if (first === "WITH") {
    let parenDepth = 0;
    for (let i = 1; i < tokens.length; i++) {
      const t = tokens[i]!;
      if (t === "(") parenDepth++;
      else if (t === ")" && parenDepth > 0) parenDepth--;
      else if (parenDepth === 0) {
        const up = t.toUpperCase();
        if (SQLITE_READ_KEYWORDS.has(up) || SQLITE_WRITE_KEYWORDS.has(up)) {
          return { keyword: up, idx: i };
        }
      }
    }
  }
  return null;
}

async function analyzeSqliteSql(sqlText: string): Promise<RawSqlTables> {
  const reads = new Set<string>();
  const writes = new Set<string>();

  for (const stmt of splitSqlStatements(sqlText)) {
    const tokens = tokenizeSqliteStatement(stmt);
    const main = findMainSqliteKeyword(tokens);
    if (!main) continue;

    const kw = main.keyword;
    if (kw === "SELECT") {
      const pgRes = await extractTablesFromRawSql(stmt);
      if (pgRes.reads.length > 0) {
        for (const t of pgRes.reads) reads.add(t);
      } else {
        let foundAny = false;
        for (let i = main.idx + 1; i < tokens.length - 1; i++) {
          const up = tokens[i]!.toUpperCase();
          if (up === "FROM" || up === "JOIN") {
            const tbl = cleanSqlIdentifier(tokens[i + 1]);
            if (tbl) {
              reads.add(tbl);
              foundAny = true;
            }
          }
        }
        if (!foundAny) reads.add("sqlite:dynamic");
      }
    } else if (kw === "PRAGMA") {
      // PRAGMA table_info(users) -> users; otherwise sqlite:dynamic
      const pragmaName = tokens[main.idx + 1]?.toLowerCase() ?? "";
      let tbl: string | null = null;
      if (
        (pragmaName === "table_info" || pragmaName === "table_xinfo") &&
        tokens[main.idx + 2] === "("
      ) {
        const argTok = tokens[main.idx + 3];
        if (argTok) {
          const stripped =
            (argTok.startsWith("'") && argTok.endsWith("'")) ||
            (argTok.startsWith('"') && argTok.endsWith('"'))
              ? argTok.slice(1, -1)
              : argTok;
          tbl = cleanSqlIdentifier(stripped);
        }
      }
      reads.add(tbl ?? "sqlite:dynamic");
    } else if (kw === "INSERT" || kw === "REPLACE") {
      let tbl: string | null = null;
      for (let i = main.idx + 1; i < tokens.length - 1; i++) {
        if (tokens[i]!.toUpperCase() === "INTO") {
          tbl = cleanSqlIdentifier(tokens[i + 1]);
          break;
        }
      }
      writes.add(tbl ?? "sqlite:dynamic");
    } else if (kw === "UPDATE") {
      let i = main.idx + 1;
      if (tokens[i]?.toUpperCase() === "OR") {
        i += 2; // skip `OR REPLACE` / `OR IGNORE` / etc.
      }
      const tbl = cleanSqlIdentifier(tokens[i]);
      writes.add(tbl ?? "sqlite:dynamic");
    } else if (kw === "DELETE") {
      let tbl: string | null = null;
      for (let i = main.idx + 1; i < tokens.length - 1; i++) {
        if (tokens[i]!.toUpperCase() === "FROM") {
          tbl = cleanSqlIdentifier(tokens[i + 1]);
          break;
        }
      }
      writes.add(tbl ?? "sqlite:dynamic");
    } else if (kw === "CREATE" || kw === "ALTER" || kw === "DROP") {
      let tbl: string | null = null;
      for (let i = main.idx + 1; i < tokens.length - 1; i++) {
        if (tokens[i]!.toUpperCase() === "TABLE") {
          let j = i + 1;
          if (
            tokens[j]?.toUpperCase() === "IF" &&
            tokens[j + 1]?.toUpperCase() === "NOT" &&
            tokens[j + 2]?.toUpperCase() === "EXISTS"
          ) {
            j += 3;
          } else if (
            tokens[j]?.toUpperCase() === "IF" &&
            tokens[j + 1]?.toUpperCase() === "EXISTS"
          ) {
            j += 2;
          }
          tbl = cleanSqlIdentifier(tokens[j]);
          break;
        }
      }
      writes.add(tbl ?? "sqlite:dynamic");
    }
  }

  return { reads: sortUtf8([...reads]), writes: sortUtf8([...writes]) };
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
}> {
  const tablesByKey = new Map<string, SqlTable>();
  const droppedColumnsByKey = new Map<string, Set<string>>();
  const policiesByKey = new Map<string, SqlPolicy>();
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

  return { tables, policies, excluded };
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
  options: { config?: Engine1Config } = {},
): Promise<DataExtractionResult> {
  const directOps: DirectDbOperation[] = [];
  const externalSdkCalls: ExternalSdkCall[] = [];
  const drizzleTableVarToSqlName = new Map<string, string>();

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

  // Pre-pass: collect Drizzle table variable -> SQL table name mappings across TS/JS files
  for (const pf of graph.parsed_files) {
    if (
      pf.language !== "typescript" &&
      pf.language !== "tsx" &&
      pf.language !== "javascript"
    ) {
      continue;
    }
    const absSafe = jail.assertExistingInsideJail(pf.path);
    const source = fs.readFileSync(absSafe, "utf8");
    await codeParser.withParsedTree(source, pf.language, (parsed) => {
      for (const vd of parsed.tree.rootNode.descendantsOfType("variable_declarator")) {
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
    });
  }

  // Main AST pass over code files for DB operations + external SDK calls
  for (const pf of graph.parsed_files) {
    const absSafe = jail.assertExistingInsideJail(pf.path);
    const source = fs.readFileSync(absSafe, "utf8");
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
      (i) => i.specifier !== null && i.specifier.startsWith("sqlalchemy"),
    );
    const hasSqliteImport = pf.imports.some(
      (i) =>
        i.specifier === "node:sqlite" ||
        i.specifier === "better-sqlite3" ||
        i.specifier === "sqlite3",
    );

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
    }> = [];

    await codeParser.withParsedTree(source, pf.language, (parsed) => {
      const root = parsed.tree.rootNode;

      // Track instances constructed from SDK classes/factories (`const stripe = new Stripe(...)`, `const s3 = new S3Client(...)`, `client = boto3.client("s3")`)
      // and local RegExp / SQLite DB variables for accurate `.exec(...)` disambiguation.
      const regexVars = new Set<string>();
      const sqliteDbVars = new Set<string>();
      if (
        pf.language === "typescript" ||
        pf.language === "tsx" ||
        pf.language === "javascript"
      ) {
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
              const tableName = fromArg ? unquoteNode(fromArg) : null;
              if (tableName && tableName.trim().length > 0) {
                directOps.push({
                  symbol_id: enclosingId,
                  file_path: pf.path,
                  orm: "supabase",
                  operation: propName === "select" ? "read" : "write",
                  target: `supabase:${tableName.trim()}`,
                  start_line: startLine,
                });
                continue;
              }
            }
          }

          if (propName === "rpc" && argsNode) {
            const firstArg = argsNode.namedChildren.find((c): c is Node => c !== null);
            const fnName = firstArg ? unquoteNode(firstArg) : null;
            if (fnName && fnName.trim().length > 0) {
              directOps.push({
                symbol_id: enclosingId,
                file_path: pf.path,
                orm: "supabase",
                operation: "write",
                target: `supabase_rpc:${fnName.trim()}`,
                start_line: startLine,
              });
              continue;
            }
          }

          // 2b. SQLite (`node:sqlite` / `better-sqlite3`): `.prepare(...)` and `.exec(...)`
          if ((propName === "prepare" || propName === "exec") && argsNode) {
            const firstArg = argsNode.namedChildren.find((c): c is Node => c !== null);
            if (firstArg) {
              const staticSql = unquoteNode(firstArg);
              if (staticSql !== null) {
                pendingSqliteSql.push({
                  sql: staticSql,
                  symbolId: enclosingId,
                  startLine,
                });
                continue;
              }

              // Dynamic (non-literal) SQLite query — exclude RegExp `.exec(...)`
              const objLeaf = obj.text.split(".").pop() ?? obj.text;
              const objLower = objLeaf.toLowerCase();
              const isRegexReceiver =
                obj.type === "regex" ||
                regexVars.has(objLeaf) ||
                objLower === "re" ||
                objLower.includes("regex") ||
                objLower.includes("regexp") ||
                objLower.includes("pattern");
              const looksLikeDb =
                !isRegexReceiver &&
                (sqliteDbVars.has(objLeaf) ||
                  objLower === "db" ||
                  objLower.endsWith("db") ||
                  objLower.includes("sqlite") ||
                  objLower.includes("database"));
              if (propName === "prepare" || (propName === "exec" && looksLikeDb)) {
                let dynamicOp: "read" | "write" = propName === "exec" ? "write" : "read";
                if (
                  propName === "prepare" &&
                  call.parent?.type === "member_expression" &&
                  call.parent.childForFieldName("property")?.text === "run"
                ) {
                  dynamicOp = "write";
                }
                directOps.push({
                  symbol_id: enclosingId,
                  file_path: pf.path,
                  orm: "sqlite",
                  operation: dynamicOp,
                  target: "sqlite:dynamic",
                  start_line: startLine,
                });
                continue;
              }
            }
          }

          // 3. Raw SQL clients: `pool.query("SELECT ...")`, `client.query(...)`, `prisma.$queryRawUnsafe(...)`
          if (RAW_SQL_METHOD_NAMES.has(propName) && argsNode) {
            const firstArg = argsNode.namedChildren.find((c): c is Node => c !== null);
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
      } else if (pf.language === "python") {
        // Track local variable -> Model class instantiations per function (`u = User(...)`)
        const localVarModelMap = new Map<string, string>();
        for (const assign of root.descendantsOfType("assignment")) {
          if (!assign) continue;
          const l = assign.childForFieldName("left");
          const r = assign.childForFieldName("right");
          if (l?.type === "identifier" && r?.type === "call") {
            const ctor = r.childForFieldName("function")?.text;
            if (ctor && /^[A-Z]/.test(ctor)) {
              localVarModelMap.set(l.text, ctor);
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
              const target = extractPythonModelArg(firstArg, localVarModelMap);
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
              const target = extractPythonModelArg(firstArg, localVarModelMap);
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
              const target = extractPythonModelArg(firstArg, localVarModelMap);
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
    });

    // Parse collected SQLite `.prepare(...)` / `.exec(...)` statements
    for (const sq of pendingSqliteSql) {
      const { reads, writes } = await analyzeSqliteSql(sq.sql);
      for (const tbl of reads) {
        directOps.push({
          symbol_id: sq.symbolId,
          file_path: pf.path,
          orm: "sqlite",
          operation: "read",
          target: tbl,
          start_line: sq.startLine,
        });
      }
      for (const tbl of writes) {
        directOps.push({
          symbol_id: sq.symbolId,
          file_path: pf.path,
          orm: "sqlite",
          operation: "write",
          target: tbl,
          start_line: sq.startLine,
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

  // Deduplicate and sort direct DB operations
  const dedupOps = new Map<string, DirectDbOperation>();
  for (const op of directOps) {
    const key = `${op.symbol_id}\0${op.orm}\0${op.operation}\0${op.target}\0${op.start_line}`;
    if (!dedupOps.has(key)) {
      dedupOps.set(key, op);
    }
  }
  const sortedDirectOps = [...dedupOps.values()].sort(
    (a, b) =>
      utf8Compare(a.symbol_id, b.symbol_id) ||
      utf8Compare(a.operation, b.operation) ||
      utf8Compare(a.target, b.target) ||
      a.start_line - b.start_line,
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
  for (const op of sortedDirectOps) {
    const map = op.operation === "read" ? directReadsBySymbol : directWritesBySymbol;
    let set = map.get(op.symbol_id);
    if (!set) {
      set = new Set();
      map.set(op.symbol_id, set);
    }
    set.add(op.target);
  }

  const entryPointTraces: EntryPointDataTrace[] = [];
  for (const ep of entryPoints) {
    const visited = new Set<string>();
    const reads = new Set<string>();
    const writes = new Set<string>();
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

      const callees = outgoingCalls.get(curSym);
      if (callees) {
        for (const nextSym of callees) {
          if (!visited.has(nextSym)) {
            stack.push(nextSym);
          }
        }
      }
    }

    entryPointTraces.push({
      route_id: ep.route_id,
      handler_symbol_id: ep.handler_symbol_id,
      db_reads: sortUtf8([...reads]),
      db_writes: sortUtf8([...writes]),
      traced_symbols: sortUtf8([...visited]),
    });
  }
  entryPointTraces.sort((a, b) => utf8Compare(a.route_id, b.route_id));

  // Parse `schema.prisma` files
  const prismaModels: PrismaModel[] = [];
  for (const f of graph.files) {
    if (f.skipParse) continue;
    if (path.posix.basename(f.path) === "schema.prisma" || f.path.endsWith(".prisma")) {
      const safeAbs = jail.assertExistingInsideJail(f.path);
      const content = fs.readFileSync(safeAbs, "utf8");
      prismaModels.push(...parsePrismaSchema(f.path, content));
    }
  }
  prismaModels.sort(
    (a, b) =>
      utf8Compare(a.file_path, b.file_path) || utf8Compare(a.name, b.name),
  );

  // Parse `.sql` migrations via `libpg-query` WASM (case-insensitive extension, excluding rollback/down/undo)
  const sqlFileInputs: Array<{ path: string; content: string }> = [];
  for (const f of graph.files) {
    if (f.skipParse) continue;
    if (/\.sql$/i.test(f.path)) {
      const safeAbs = jail.assertExistingInsideJail(f.path);
      sqlFileInputs.push({
        path: f.path,
        content: fs.readFileSync(safeAbs, "utf8"),
      });
    }
  }
  const {
    tables: sqlTables,
    policies: sqlPolicies,
    excluded: excludedMigrations,
  } = await parseSqlMigrations(sqlFileInputs, {
    excludePatterns: options.config?.migrations?.exclude_patterns,
  });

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

  return {
    direct_db_operations: sortedDirectOps,
    entry_point_traces: entryPointTraces,
    prisma_models: prismaModels,
    sql_tables: sqlTables,
    sql_policies: sqlPolicies,
    external_sdk_calls: sortedSdkCalls,
    excluded: excludedMigrations,
  };
}

function extractPythonModelArg(
  argNode: Node,
  localVarModelMap: ReadonlyMap<string, string>,
): string | null {
  if (argNode.type === "identifier") {
    return localVarModelMap.get(argNode.text) ?? argNode.text;
  }
  if (argNode.type === "attribute") {
    return argNode.childForFieldName("object")?.text ?? argNode.text;
  }
  if (argNode.type === "call") {
    return argNode.childForFieldName("function")?.text ?? null;
  }
  return null;
}
