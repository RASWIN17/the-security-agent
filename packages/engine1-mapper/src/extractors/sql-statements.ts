import { sortUtf8 } from "../utils/determinism.js";

export interface SqlSplitStatement {
  text: string;
  startLine: number;
}

export type SqlStatementCategory =
  | "ddl"
  | "pragma"
  | "txn"
  | "write"
  | "read"
  | "unknown";

export interface ClassifiedSqlStatement {
  category: SqlStatementCategory;
  keyword: string;
  ddlVerb?: string;
  ddlTable?: string | null;
  reads: string[];
  writes: string[];
}

const DDL_KEYWORDS = new Set([
  "CREATE",
  "ALTER",
  "DROP",
  "VACUUM",
  "REINDEX",
  "ANALYZE",
]);

const TXN_KEYWORDS = new Set([
  "BEGIN",
  "COMMIT",
  "END",
  "ROLLBACK",
  "SAVEPOINT",
  "RELEASE",
]);

const WRITE_KEYWORDS = new Set(["INSERT", "REPLACE", "UPDATE", "DELETE"]);

const NON_TABLE_SQL_KEYWORDS = new Set([
  "SELECT",
  "WHERE",
  "SET",
  "VALUES",
  "IF",
  "NOT",
  "EXISTS",
  "AS",
  "ON",
  "FROM",
  "JOIN",
  "INNER",
  "LEFT",
  "RIGHT",
  "FULL",
  "OUTER",
  "CROSS",
  "NATURAL",
  "UNION",
  "EXCEPT",
  "INTERSECT",
  "GROUP",
  "ORDER",
  "LIMIT",
  "OFFSET",
  "HAVING",
  "INTO",
  "DEFAULT",
  "NULL",
  "CASE",
  "WHEN",
  "THEN",
  "ELSE",
  "END",
  "AND",
  "OR",
  "IN",
  "IS",
  "BY",
  "USING",
  "RETURNING",
  "CONFLICT",
  "DO",
  "NOTHING",
  "ABORT",
  "FAIL",
  "IGNORE",
  "REPLACE",
  "ROLLBACK",
  "TABLE",
  "INDEX",
  "VIEW",
  "TRIGGER",
  "TEMP",
  "TEMPORARY",
  "UNIQUE",
  "VIRTUAL",
  "WITH",
  "RECURSIVE",
]);

/**
 * Strips enclosing identifier quotes (`"x"`, `` `x` ``, `[x]`) and validates
 * that the token is a real SQL identifier (not a keyword, placeholder, or punctuation).
 */
export function unquoteSqlIdentifier(raw: string | undefined): string | null {
  if (!raw) return null;
  let s = raw.trim();
  if (
    s.length === 0 ||
    s === "(" ||
    s === ")" ||
    s === "," ||
    s === "." ||
    s === ";" ||
    s === "=" ||
    s === "*" ||
    s.startsWith("$") ||
    s.startsWith("?") ||
    s.startsWith(":") ||
    s.startsWith("@")
  ) {
    return null;
  }
  const wasQuoted =
    (s.startsWith('"') && s.endsWith('"') && s.length >= 2) ||
    (s.startsWith("`") && s.endsWith("`") && s.length >= 2) ||
    (s.startsWith("[") && s.endsWith("]") && s.length >= 2);
  if (wasQuoted) {
    const q = s[0]!;
    s = s.slice(1, -1);
    if (q === '"') s = s.replace(/""/g, '"');
    else if (q === "`") s = s.replace(/``/g, "`");
  }
  if (s.length === 0) return null;
  if (!wasQuoted && NON_TABLE_SQL_KEYWORDS.has(s.toUpperCase())) {
    return null;
  }
  return s;
}

/**
 * Tokenizes a single SQL statement while stripping `--` line comments and
 * `/* ... *\/` block comments, preserving quoted strings/identifiers and
 * punctuation `(`, `)`, `,`, `.`, `=`, `;`.
 */
export function tokenizeSqlStatement(stmt: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  const n = stmt.length;

  while (i < n) {
    const ch = stmt[i]!;
    const next = stmt[i + 1];

    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      i++;
      continue;
    }

    // Line comment `-- ...`
    if (ch === "-" && next === "-") {
      i += 2;
      while (i < n && stmt[i] !== "\n") i++;
      continue;
    }

    // Block comment `/* ... */`
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n && !(stmt[i] === "*" && stmt[i + 1] === "/")) i++;
      if (i < n) i += 2;
      continue;
    }

    // Quoted literal or identifier: '...', "...", `...`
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

    // Bracket identifier `[...]`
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

    if (ch === "(" || ch === ")" || ch === "," || ch === "=" || ch === "." || ch === ";") {
      tokens.push(ch);
      i++;
      continue;
    }

    let tok = "";
    while (i < n) {
      const c = stmt[i]!;
      const cNext = stmt[i + 1];
      if (
        c === " " ||
        c === "\t" ||
        c === "\n" ||
        c === "\r" ||
        c === "(" ||
        c === ")" ||
        c === "," ||
        c === "=" ||
        c === "." ||
        c === ";" ||
        c === "'" ||
        c === '"' ||
        c === "`" ||
        c === "[" ||
        (c === "-" && cNext === "-") ||
        (c === "/" && cNext === "*")
      ) {
        break;
      }
      tok += c;
      i++;
    }
    if (tok.length > 0) tokens.push(tok);
  }

  return tokens;
}

/**
 * Splits multi-statement SQL text into individual statements with accurate
 * 1-based starting line numbers. Respects single-quoted strings, double-quoted,
 * backtick, and `[bracket]` identifiers, `--` and `/* *\/` comments, and keeps
 * `CREATE [TEMP|TEMPORARY] TRIGGER ... BEGIN ... END` as a single statement.
 */
export function splitSqlStatementsWithLines(
  sql: string,
  baseLine = 1,
): SqlSplitStatement[] {
  const statements: SqlSplitStatement[] = [];
  const n = sql.length;

  let cur = "";
  let curStartLine: number | null = null;
  let line = baseLine;

  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  let inBracket = false;
  let inLineComment = false;
  let inBlockComment = false;

  // Trigger tracking state for current statement
  let headerTokens: string[] = [];
  let isCreateTrigger = false;
  let triggerBlockDepth = 0;
  let sawTriggerBegin = false;
  let wordBuf = "";

  const flushWord = (): void => {
    if (wordBuf.length === 0) return;
    const upper = wordBuf.toUpperCase();
    wordBuf = "";

    if (headerTokens.length < 4) {
      headerTokens.push(upper);
      if (
        headerTokens[0] === "CREATE" &&
        (headerTokens[1] === "TRIGGER" ||
          ((headerTokens[1] === "TEMP" || headerTokens[1] === "TEMPORARY") &&
            headerTokens[2] === "TRIGGER"))
      ) {
        isCreateTrigger = true;
      }
    }

    if (isCreateTrigger) {
      if (upper === "BEGIN") {
        sawTriggerBegin = true;
        triggerBlockDepth++;
      } else if (upper === "CASE" && sawTriggerBegin) {
        triggerBlockDepth++;
      } else if (upper === "END" && triggerBlockDepth > 0) {
        triggerBlockDepth--;
      }
    }
  };

  const resetStmtState = (): void => {
    cur = "";
    curStartLine = null;
    headerTokens = [];
    isCreateTrigger = false;
    triggerBlockDepth = 0;
    sawTriggerBegin = false;
    wordBuf = "";
  };

  for (let i = 0; i < n; i++) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        line++;
        cur += "\n";
      } else {
        cur += ch;
      }
      continue;
    }

    if (inBlockComment) {
      if (ch === "\n") {
        line++;
      }
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        cur += "*/";
        i++;
      } else {
        cur += ch;
      }
      continue;
    }

    if (inSingle) {
      if (ch === "\n") line++;
      cur += ch;
      if (ch === "'") {
        if (next === "'") {
          cur += next;
          i++;
        } else {
          inSingle = false;
        }
      }
      continue;
    }

    if (inDouble) {
      if (ch === "\n") line++;
      cur += ch;
      if (ch === '"') {
        if (next === '"') {
          cur += next;
          i++;
        } else {
          inDouble = false;
        }
      }
      continue;
    }

    if (inBacktick) {
      if (ch === "\n") line++;
      cur += ch;
      if (ch === "`") {
        if (next === "`") {
          cur += next;
          i++;
        } else {
          inBacktick = false;
        }
      }
      continue;
    }

    if (inBracket) {
      if (ch === "\n") line++;
      cur += ch;
      if (ch === "]") {
        inBracket = false;
      }
      continue;
    }

    // Outside quotes/comments
    if (ch === "-" && next === "-") {
      flushWord();
      inLineComment = true;
      cur += "--";
      i++;
      continue;
    }

    if (ch === "/" && next === "*") {
      flushWord();
      inBlockComment = true;
      cur += "/*";
      i++;
      continue;
    }

    if (ch === "'") {
      flushWord();
      if (curStartLine === null) curStartLine = line;
      inSingle = true;
      cur += ch;
      continue;
    }
    if (ch === '"') {
      flushWord();
      if (curStartLine === null) curStartLine = line;
      inDouble = true;
      cur += ch;
      continue;
    }
    if (ch === "`") {
      flushWord();
      if (curStartLine === null) curStartLine = line;
      inBacktick = true;
      cur += ch;
      continue;
    }
    if (ch === "[") {
      flushWord();
      if (curStartLine === null) curStartLine = line;
      inBracket = true;
      cur += ch;
      continue;
    }

    if (ch === ";") {
      flushWord();
      if (isCreateTrigger && sawTriggerBegin && triggerBlockDepth > 0) {
        // Semicolon inside trigger BEGIN ... END body does not terminate statement
        cur += ch;
        continue;
      }
      const trimmed = cur.trim();
      if (trimmed.length > 0 && tokenizeSqlStatement(trimmed).length > 0) {
        statements.push({
          text: trimmed,
          startLine: curStartLine ?? line,
        });
      }
      resetStmtState();
      continue;
    }

    if (ch === "\n") {
      flushWord();
      line++;
      cur += ch;
      continue;
    }

    if (ch === " " || ch === "\t" || ch === "\r") {
      flushWord();
      cur += ch;
      continue;
    }

    // Real SQL token character
    if (curStartLine === null) {
      curStartLine = line;
    }
    if (/[A-Za-z0-9_]/.test(ch)) {
      wordBuf += ch;
    } else {
      flushWord();
    }
    cur += ch;
  }

  flushWord();
  const tail = cur.trim();
  if (tail.length > 0 && tokenizeSqlStatement(tail).length > 0) {
    statements.push({
      text: tail,
      startLine: curStartLine ?? line,
    });
  }

  return statements;
}

function readTableRef(
  tokens: readonly string[],
  startIdx: number,
): { schema: string | null; table: string; nextIdx: number } | null {
  const firstRaw = tokens[startIdx];
  if (!firstRaw || firstRaw === "(" || firstRaw === ";") return null;

  if (tokens[startIdx + 1] === "." && tokens[startIdx + 2]) {
    const schema = unquoteSqlIdentifier(firstRaw);
    const table = unquoteSqlIdentifier(tokens[startIdx + 2]);
    if (table) {
      return { schema, table, nextIdx: startIdx + 3 };
    }
  }

  const table = unquoteSqlIdentifier(firstRaw);
  if (table) {
    return { schema: null, table, nextIdx: startIdx + 1 };
  }
  return null;
}

function collectFromAndJoinTables(
  tokens: readonly string[],
  startIdx: number,
  excludeNames: ReadonlySet<string>,
  out: Set<string>,
): void {
  for (let i = startIdx; i < tokens.length - 1; i++) {
    const up = tokens[i]!.toUpperCase();
    if (up === "FROM" || up === "JOIN") {
      let idx = i + 1;
      const firstRef = readTableRef(tokens, idx);
      if (firstRef) {
        if (!excludeNames.has(firstRef.table.toLowerCase())) {
          out.add(firstRef.table);
        }
        idx = firstRef.nextIdx;

        // Handle comma-separated FROM list: `FROM a AS x, b y`
        if (up === "FROM") {
          while (idx < tokens.length) {
            const tok = tokens[idx]!;
            const tokUp = tok.toUpperCase();
            if (tok === ",") {
              const nextRef = readTableRef(tokens, idx + 1);
              if (nextRef) {
                if (!excludeNames.has(nextRef.table.toLowerCase())) {
                  out.add(nextRef.table);
                }
                idx = nextRef.nextIdx;
                continue;
              }
              break;
            }
            if (
              tokUp === "AS" ||
              (!NON_TABLE_SQL_KEYWORDS.has(tokUp) &&
                tok !== "(" &&
                tok !== ")" &&
                tok !== ";")
            ) {
              idx++;
              continue;
            }
            break;
          }
        }
      }
    }
  }
}

function classifyDmlTokens(
  tokens: readonly string[],
  mainIdx: number,
  cteNames: ReadonlySet<string>,
): ClassifiedSqlStatement {
  const kw = tokens[mainIdx]!.toUpperCase();
  const reads = new Set<string>();
  const writes = new Set<string>();

  if (kw === "SELECT") {
    collectFromAndJoinTables(tokens, 0, cteNames, reads);
    return {
      category: "read",
      keyword: "SELECT",
      reads: sortUtf8([...reads]),
      writes: [],
    };
  }

  if (kw === "INSERT" || kw === "REPLACE") {
    let i = mainIdx + 1;
    if (kw === "INSERT" && tokens[i]?.toUpperCase() === "OR") {
      i += 2; // OR REPLACE / OR IGNORE / OR ABORT / OR FAIL / OR ROLLBACK
    }
    if (tokens[i]?.toUpperCase() === "INTO") {
      i++;
    }
    const ref = readTableRef(tokens, i);
    if (ref) {
      writes.add(ref.table);
      i = ref.nextIdx;
    }
    // Any CTE or `INSERT INTO ... SELECT ... FROM ...` tables feed `reads`
    if (mainIdx > 0) {
      collectFromAndJoinTables(tokens.slice(0, mainIdx), 0, cteNames, reads);
    }
    collectFromAndJoinTables(tokens, i, cteNames, reads);
    return {
      category: "write",
      keyword: kw,
      reads: sortUtf8([...reads]),
      writes: sortUtf8([...writes]),
    };
  }

  if (kw === "UPDATE") {
    let i = mainIdx + 1;
    if (tokens[i]?.toUpperCase() === "OR") {
      i += 2;
    }
    const ref = readTableRef(tokens, i);
    if (ref) {
      writes.add(ref.table);
      i = ref.nextIdx;
    }
    if (mainIdx > 0) {
      collectFromAndJoinTables(tokens.slice(0, mainIdx), 0, cteNames, reads);
    }
    collectFromAndJoinTables(tokens, i, cteNames, reads);
    return {
      category: "write",
      keyword: "UPDATE",
      reads: sortUtf8([...reads]),
      writes: sortUtf8([...writes]),
    };
  }

  if (kw === "DELETE") {
    let i = mainIdx + 1;
    if (tokens[i]?.toUpperCase() === "FROM") {
      i++;
    }
    const ref = readTableRef(tokens, i);
    if (ref) {
      writes.add(ref.table);
      i = ref.nextIdx;
    }
    if (mainIdx > 0) {
      collectFromAndJoinTables(tokens.slice(0, mainIdx), 0, cteNames, reads);
    }
    collectFromAndJoinTables(tokens, i, cteNames, reads);
    return {
      category: "write",
      keyword: "DELETE",
      reads: sortUtf8([...reads]),
      writes: sortUtf8([...writes]),
    };
  }

  return {
    category: "unknown",
    keyword: kw,
    reads: [],
    writes: [],
  };
}

/**
 * Classifies a single SQL statement into `ddl`, `pragma`, `txn`, `write`,
 * `read`, or `unknown` per E1-01 semantics.
 */
export function classifySqlStatement(stmt: string): ClassifiedSqlStatement {
  const tokens = tokenizeSqlStatement(stmt);
  if (tokens.length === 0) {
    return { category: "unknown", keyword: "", reads: [], writes: [] };
  }

  const first = tokens[0]!.toUpperCase();

  if (first === "PRAGMA") {
    return { category: "pragma", keyword: "PRAGMA", reads: [], writes: [] };
  }

  if (TXN_KEYWORDS.has(first)) {
    return { category: "txn", keyword: first, reads: [], writes: [] };
  }

  if (DDL_KEYWORDS.has(first)) {
    if (first === "CREATE") {
      let i = 1;
      let isUnique = false;
      let isVirtual = false;
      while (i < tokens.length) {
        const up = tokens[i]!.toUpperCase();
        if (up === "TEMP" || up === "TEMPORARY") {
          i++;
          continue;
        }
        if (up === "UNIQUE") {
          isUnique = true;
          i++;
          continue;
        }
        if (up === "VIRTUAL") {
          isVirtual = true;
          i++;
          continue;
        }
        if (up === "OR" && tokens[i + 1]?.toUpperCase() === "REPLACE") {
          i += 2;
          continue;
        }
        break;
      }

      const objType = tokens[i]?.toUpperCase() ?? "";
      i++;
      if (
        tokens[i]?.toUpperCase() === "IF" &&
        tokens[i + 1]?.toUpperCase() === "NOT" &&
        tokens[i + 2]?.toUpperCase() === "EXISTS"
      ) {
        i += 3;
      }

      let ddlVerb = objType ? `CREATE ${objType}` : "CREATE";
      if (objType === "INDEX" && isUnique) ddlVerb = "CREATE UNIQUE INDEX";
      else if (objType === "TABLE" && isVirtual) ddlVerb = "CREATE VIRTUAL TABLE";

      let ddlTable: string | null = null;
      if (objType === "TABLE" || objType === "VIEW") {
        ddlTable = readTableRef(tokens, i)?.table ?? null;
      } else if (objType === "INDEX" || objType === "TRIGGER") {
        // Scan forward for `ON <table>`
        for (let j = i; j < tokens.length - 1; j++) {
          if (tokens[j]!.toUpperCase() === "ON") {
            const onRef = readTableRef(tokens, j + 1);
            if (onRef) {
              ddlTable = onRef.table;
              break;
            }
          }
        }
        if (!ddlTable) {
          ddlTable = readTableRef(tokens, i)?.table ?? null;
        }
      } else {
        ddlTable = readTableRef(tokens, i)?.table ?? null;
      }

      return {
        category: "ddl",
        keyword: "CREATE",
        ddlVerb,
        ddlTable,
        reads: [],
        writes: [],
      };
    }

    if (first === "ALTER") {
      const objType = tokens[1]?.toUpperCase() ?? "";
      const ref = objType === "TABLE" ? readTableRef(tokens, 2) : readTableRef(tokens, 1);
      return {
        category: "ddl",
        keyword: "ALTER",
        ddlVerb: objType === "TABLE" ? "ALTER TABLE" : "ALTER",
        ddlTable: ref?.table ?? null,
        reads: [],
        writes: [],
      };
    }

    if (first === "DROP") {
      const objType = tokens[1]?.toUpperCase() ?? "";
      let i = objType ? 2 : 1;
      if (
        tokens[i]?.toUpperCase() === "IF" &&
        tokens[i + 1]?.toUpperCase() === "EXISTS"
      ) {
        i += 2;
      }
      const ref = readTableRef(tokens, i);
      return {
        category: "ddl",
        keyword: "DROP",
        ddlVerb: objType ? `DROP ${objType}` : "DROP",
        ddlTable: ref?.table ?? null,
        reads: [],
        writes: [],
      };
    }

    // VACUUM, REINDEX, ANALYZE
    const ref = readTableRef(tokens, 1);
    return {
      category: "ddl",
      keyword: first,
      ddlVerb: first,
      ddlTable: ref?.table ?? null,
      reads: [],
      writes: [],
    };
  }

  if (first === "SELECT" || WRITE_KEYWORDS.has(first)) {
    return classifyDmlTokens(tokens, 0, new Set());
  }

  if (first === "WITH") {
    const cteNames = new Set<string>();
    let parenDepth = 0;
    let expectCteName = true;
    let mainIdx = -1;

    for (let i = 1; i < tokens.length; i++) {
      const tok = tokens[i]!;
      const up = tok.toUpperCase();
      if (tok === "(") {
        parenDepth++;
        continue;
      }
      if (tok === ")") {
        if (parenDepth > 0) parenDepth--;
        continue;
      }
      if (parenDepth !== 0) continue;

      if (i === 1 && up === "RECURSIVE") {
        continue;
      }

      if (expectCteName) {
        const cteName = unquoteSqlIdentifier(tok);
        if (cteName) {
          cteNames.add(cteName.toLowerCase());
          expectCteName = false;
          continue;
        }
      }

      if (tok === ",") {
        expectCteName = true;
        continue;
      }

      if (up === "SELECT" || WRITE_KEYWORDS.has(up)) {
        mainIdx = i;
        break;
      }
    }

    if (mainIdx >= 0) {
      return classifyDmlTokens(tokens, mainIdx, cteNames);
    }
    return { category: "unknown", keyword: "WITH", reads: [], writes: [] };
  }

  return {
    category: "unknown",
    keyword: first,
    reads: [],
    writes: [],
  };
}

/**
 * Column name pattern for marking credential/secret/encrypted columns with
 * `sensitive_hint` (documented in schema doc; avoids NLP/LLM false positives
 * like `name_token`, `token_count`, `max_tokens`, `prompt_tokens`).
 */
export const SENSITIVE_COLUMN_NAME_REGEX =
  /password|passwd|secret|(?:access|refresh|auth|session|csrf|reset|verify|verification|id|bearer|oauth|jwt|api|recovery|invite)_token|token_hash|token_secret|api_?key|encrypted_|credential/i;

export function detectSensitiveColumnHint(colName: string): string | undefined {
  const m = SENSITIVE_COLUMN_NAME_REGEX.exec(colName);
  return m && m[0] ? m[0].toLowerCase() : undefined;
}

export interface ParsedSqliteColumn {
  name: string;
  type: string;
  nullable: boolean;
  primary_key: boolean;
  not_null: boolean;
  unique: boolean;
  references: string | null;
  sensitive_hint?: string;
}

export interface ParsedSqliteCreateTable {
  schema: string | null;
  name: string;
  temporary: boolean;
  columns: ParsedSqliteColumn[];
}

export interface ParsedSqliteAlterAddColumn {
  schema: string | null;
  tableName: string;
  column: ParsedSqliteColumn;
}

const COLUMN_CONSTRAINT_STARTERS = new Set([
  "CONSTRAINT",
  "PRIMARY",
  "NOT",
  "NULL",
  "UNIQUE",
  "CHECK",
  "DEFAULT",
  "COLLATE",
  "REFERENCES",
  "GENERATED",
  "AS",
]);

const TABLE_CONSTRAINT_STARTERS = new Set([
  "CONSTRAINT",
  "PRIMARY",
  "UNIQUE",
  "FOREIGN",
  "CHECK",
]);

function splitTokensAtTopLevelCommas(tokens: readonly string[]): string[][] {
  const parts: string[][] = [];
  let cur: string[] = [];
  let depth = 0;
  for (const tok of tokens) {
    if (tok === "(") {
      depth++;
      cur.push(tok);
    } else if (tok === ")") {
      if (depth > 0) depth--;
      cur.push(tok);
    } else if (tok === "," && depth === 0) {
      if (cur.length > 0) parts.push(cur);
      cur = [];
    } else {
      cur.push(tok);
    }
  }
  if (cur.length > 0) parts.push(cur);
  return parts;
}

export function parseSqliteColumnDef(
  tokens: readonly string[],
): ParsedSqliteColumn | null {
  if (tokens.length === 0) return null;
  const firstUpper = tokens[0]!.toUpperCase();
  if (TABLE_CONSTRAINT_STARTERS.has(firstUpper)) {
    return null;
  }

  const colName = unquoteSqlIdentifier(tokens[0]);
  if (!colName) return null;

  // Read optional type tokens until first column constraint starter at parenDepth 0
  let i = 1;
  const typeParts: string[] = [];
  let depth = 0;
  while (i < tokens.length) {
    const tok = tokens[i]!;
    if (tok === "(") {
      depth++;
      typeParts.push(tok);
      i++;
      continue;
    }
    if (tok === ")") {
      if (depth > 0) depth--;
      typeParts.push(tok);
      i++;
      continue;
    }
    if (depth === 0 && COLUMN_CONSTRAINT_STARTERS.has(tok.toUpperCase())) {
      break;
    }
    typeParts.push(tok);
    i++;
  }

  const rawType = typeParts
    .join(" ")
    .replace(/\s*\(\s*/g, "(")
    .replace(/\s*\)/g, ")")
    .replace(/\s*,\s*/g, ", ")
    .trim();
  const colType = rawType.length > 0 ? rawType : "ANY";

  let primaryKey = false;
  let notNull = false;
  let unique = false;
  let references: string | null = null;

  let cDepth = 0;
  for (let j = i; j < tokens.length; j++) {
    const tok = tokens[j]!;
    if (tok === "(") {
      cDepth++;
      continue;
    }
    if (tok === ")") {
      if (cDepth > 0) cDepth--;
      continue;
    }
    if (cDepth !== 0) continue;

    const up = tok.toUpperCase();
    if (up === "PRIMARY" && tokens[j + 1]?.toUpperCase() === "KEY") {
      primaryKey = true;
      j++;
    } else if (up === "NOT" && tokens[j + 1]?.toUpperCase() === "NULL") {
      notNull = true;
      j++;
    } else if (up === "UNIQUE") {
      unique = true;
    } else if (up === "REFERENCES") {
      const refTbl = readTableRef(tokens, j + 1);
      if (refTbl) {
        let refStr = refTbl.table;
        let k = refTbl.nextIdx;
        if (tokens[k] === "(") {
          const refCols: string[] = [];
          k++;
          while (k < tokens.length && tokens[k] !== ")") {
            if (tokens[k] !== ",") {
              const rc = unquoteSqlIdentifier(tokens[k]);
              if (rc) refCols.push(rc);
            }
            k++;
          }
          if (refCols.length > 0) {
            refStr = `${refStr}(${refCols.join(", ")})`;
          }
        }
        references = refStr;
      }
    }
  }

  const hint = detectSensitiveColumnHint(colName);
  return {
    name: colName,
    type: colType,
    nullable: !notNull && !primaryKey,
    primary_key: primaryKey,
    not_null: notNull,
    unique,
    references,
    ...(hint ? { sensitive_hint: hint } : {}),
  };
}

/**
 * Parses a SQLite `CREATE [TEMP|TEMPORARY] TABLE [IF NOT EXISTS] [schema.]name (...)`
 * statement into table metadata + column definitions.
 * Returns `{ dynamicTableName: true }` when the table name is a `$N` placeholder
 * produced by an unresolved template interpolation.
 */
export function parseSqliteCreateTable(
  stmtText: string,
): ParsedSqliteCreateTable | { dynamicTableName: true } | null {
  const tokens = tokenizeSqlStatement(stmtText);
  if (tokens.length < 4 || tokens[0]?.toUpperCase() !== "CREATE") {
    return null;
  }

  let i = 1;
  let temporary = false;
  while (i < tokens.length) {
    const up = tokens[i]!.toUpperCase();
    if (up === "TEMP" || up === "TEMPORARY") {
      temporary = true;
      i++;
      continue;
    }
    break;
  }

  if (tokens[i]?.toUpperCase() !== "TABLE") {
    return null;
  }
  i++;

  if (
    tokens[i]?.toUpperCase() === "IF" &&
    tokens[i + 1]?.toUpperCase() === "NOT" &&
    tokens[i + 2]?.toUpperCase() === "EXISTS"
  ) {
    i += 3;
  }

  // Detect interpolated table name placeholder `$1`
  const nameRaw = tokens[i];
  if (!nameRaw) return null;
  if (
    nameRaw.startsWith("$") ||
    (tokens[i + 1] === "." && tokens[i + 2]?.startsWith("$"))
  ) {
    return { dynamicTableName: true };
  }

  const tblRef = readTableRef(tokens, i);
  if (!tblRef) return null;
  i = tblRef.nextIdx;

  // Must have a `(...)` column body (skip `CREATE TABLE x AS SELECT ...`)
  if (tokens[i] !== "(") {
    return null;
  }

  // Find matching closing `)` for column body
  let depth = 0;
  let closeIdx = -1;
  for (let k = i; k < tokens.length; k++) {
    if (tokens[k] === "(") depth++;
    else if (tokens[k] === ")") {
      depth--;
      if (depth === 0) {
        closeIdx = k;
        break;
      }
    }
  }
  if (closeIdx < 0) return null;

  const bodyTokens = tokens.slice(i + 1, closeIdx);
  const items = splitTokensAtTopLevelCommas(bodyTokens);
  const columns: ParsedSqliteColumn[] = [];
  const tablePkCols = new Set<string>();

  for (const item of items) {
    if (item.length === 0) continue;
    const head = item[0]!.toUpperCase();
    if (head === "PRIMARY" && item[1]?.toUpperCase() === "KEY" && item[2] === "(") {
      for (let k = 3; k < item.length && item[k] !== ")"; k++) {
        if (item[k] !== ",") {
          const pkCol = unquoteSqlIdentifier(item[k]);
          if (pkCol) tablePkCols.add(pkCol);
        }
      }
      continue;
    }
    if (TABLE_CONSTRAINT_STARTERS.has(head)) {
      continue;
    }
    const parsedCol = parseSqliteColumnDef(item);
    if (parsedCol) {
      columns.push(parsedCol);
    }
  }

  if (tablePkCols.size > 0) {
    for (const c of columns) {
      if (tablePkCols.has(c.name)) {
        c.primary_key = true;
        c.nullable = false;
      }
    }
  }

  return {
    schema: tblRef.schema,
    name: tblRef.table,
    temporary,
    columns,
  };
}

/**
 * Parses a SQLite `ALTER TABLE [schema.]name ADD [COLUMN] <colDef>` statement.
 */
export function parseSqliteAlterAddColumn(
  stmtText: string,
): ParsedSqliteAlterAddColumn | { dynamicTableName: true } | null {
  const tokens = tokenizeSqlStatement(stmtText);
  if (
    tokens.length < 5 ||
    tokens[0]?.toUpperCase() !== "ALTER" ||
    tokens[1]?.toUpperCase() !== "TABLE"
  ) {
    return null;
  }

  const nameRaw = tokens[2];
  if (!nameRaw) return null;
  if (
    nameRaw.startsWith("$") ||
    (tokens[3] === "." && tokens[4]?.startsWith("$"))
  ) {
    return { dynamicTableName: true };
  }

  const tblRef = readTableRef(tokens, 2);
  if (!tblRef) return null;

  let i = tblRef.nextIdx;
  if (tokens[i]?.toUpperCase() !== "ADD") {
    return null;
  }
  i++;
  if (tokens[i]?.toUpperCase() === "COLUMN") {
    i++;
  }

  const colTokens = tokens.slice(i).filter((t) => t !== ";");
  const column = parseSqliteColumnDef(colTokens);
  if (!column) return null;

  return {
    schema: tblRef.schema,
    tableName: tblRef.table,
    column,
  };
}

export interface AnalyzedSqlFunctionBody {
  classification: "write" | "read" | "unknown";
  reads: string[];
  writes: string[];
}

/**
 * Classifies a Postgres SQL / PL/pgSQL `CREATE FUNCTION` body into
 * `"write"` (any INSERT/UPDATE/DELETE/REPLACE), `"read"` (SELECT only),
 * or `"unknown"`, returning the touched table names.
 */
export function analyzePlpgsqlFunctionBody(
  bodyText: string,
): AnalyzedSqlFunctionBody {
  const reads = new Set<string>();
  const writes = new Set<string>();

  const rawChunks = splitSqlStatementsWithLines(bodyText, 1);

  for (const chunk of rawChunks) {
    const tokens = tokenizeSqlStatement(chunk.text);
    if (tokens.length === 0) continue;

    // Strip leading PL/pgSQL control-flow / block wrappers to reach the embedded SQL statement
    let idx = 0;
    let changed = true;
    while (changed && idx < tokens.length) {
      changed = false;
      const up = tokens[idx]!.toUpperCase();

      if (up === "DECLARE") {
        // Skip forward to `BEGIN`
        let b = idx + 1;
        while (b < tokens.length && tokens[b]!.toUpperCase() !== "BEGIN") b++;
        if (b < tokens.length) {
          idx = b + 1;
          changed = true;
          continue;
        }
        idx = tokens.length;
        break;
      }
      if (up === "BEGIN" || up === "LOOP" || up === "ELSE") {
        idx++;
        changed = true;
        continue;
      }
      if (up === "IF" || up === "ELSIF" || up === "ELSEIF") {
        let t = idx + 1;
        while (t < tokens.length && tokens[t]!.toUpperCase() !== "THEN") t++;
        if (t < tokens.length) {
          idx = t + 1;
          changed = true;
          continue;
        }
      }
      if (up === "RETURN" && tokens[idx + 1]?.toUpperCase() === "QUERY") {
        idx += 2;
        changed = true;
        continue;
      }
      if (up === "PERFORM") {
        // `PERFORM pg_advisory_xact_lock(...)` — not a table write
        idx = tokens.length;
        break;
      }
      if (
        up === "END" ||
        up === "RETURN" ||
        up === "RAISE" ||
        up === "GET" ||
        up === "EXIT" ||
        up === "CONTINUE"
      ) {
        idx = tokens.length;
        break;
      }
      // PL/pgSQL variable assignment `v_x := ...`
      if (tokens[idx + 1] === ":" && tokens[idx + 2] === "=") {
        idx = tokens.length;
        break;
      }
      if (tokens[idx + 1] === ":=") {
        idx = tokens.length;
        break;
      }
    }

    if (idx >= tokens.length) continue;
    const slicedStmt = tokens.slice(idx).join(" ");
    const classified = classifySqlStatement(slicedStmt);
    if (classified.category === "write") {
      for (const w of classified.writes) writes.add(w);
      for (const r of classified.reads) reads.add(r);
    } else if (classified.category === "read") {
      for (const r of classified.reads) reads.add(r);
    }
  }

  const sortedWrites = sortUtf8([...writes]);
  const sortedReads = sortUtf8([...reads]);
  const classification: "write" | "read" | "unknown" =
    sortedWrites.length > 0
      ? "write"
      : sortedReads.length > 0
        ? "read"
        : "unknown";

  return {
    classification,
    reads: sortedReads,
    writes: sortedWrites,
  };
}
