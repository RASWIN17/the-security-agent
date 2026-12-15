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
