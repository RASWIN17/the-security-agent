import { sortUtf8 } from "../utils/determinism.js";

export interface ExtractedRawSqlTargets {
  reads: string[];
  writes: string[];
  createdTables: string[];
}

const IGNORED_SQL_TOKENS = new Set([
  "SELECT",
  "FROM",
  "WHERE",
  "SET",
  "VALUES",
  "INTO",
  "TABLE",
  "IF",
  "NOT",
  "EXISTS",
  "AS",
  "ON",
  "AND",
  "OR",
  "INNER",
  "LEFT",
  "RIGHT",
  "OUTER",
  "CROSS",
  "JOIN",
  "ONLY",
  "TEMP",
  "TEMPORARY",
  "UNLOGGED",
  "OR",
  "REPLACE",
  "IGNORE",
  "LOW_PRIORITY",
  "QUICK",
]);

function tokenizeSql(sql: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  const n = sql.length;

  while (i < n) {
    const ch = sql[i]!;
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      i++;
      continue;
    }
    if (ch === "-" && sql[i + 1] === "-") {
      while (i < n && sql[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && sql[i + 1] === "*") {
      i += 2;
      while (i + 1 < n && !(sql[i] === "*" && sql[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const q = ch;
      let tok = q;
      i++;
      while (i < n) {
        const c = sql[i]!;
        tok += c;
        i++;
        if (c === q) {
          if (sql[i] === q) {
            tok += sql[i]!;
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
      while (i < n && sql[i] !== "]") {
        tok += sql[i]!;
        i++;
      }
      if (i < n && sql[i] === "]") {
        tok += "]";
        i++;
      }
      tokens.push(tok);
      continue;
    }
    if (ch === "(" || ch === ")" || ch === "," || ch === ";" || ch === "=") {
      tokens.push(ch);
      i++;
      continue;
    }
    let tok = "";
    while (
      i < n &&
      sql[i] !== " " &&
      sql[i] !== "\t" &&
      sql[i] !== "\n" &&
      sql[i] !== "\r" &&
      sql[i] !== "(" &&
      sql[i] !== ")" &&
      sql[i] !== "," &&
      sql[i] !== ";" &&
      sql[i] !== "="
    ) {
      tok += sql[i]!;
      i++;
    }
    if (tok.length > 0) tokens.push(tok);
  }
  return tokens;
}

function cleanTableIdent(raw: string | undefined): string | null {
  if (!raw) return null;
  let t = raw.trim();
  if (
    t.length === 0 ||
    t === "(" ||
    t === ")" ||
    t === "," ||
    t === ";" ||
    t.startsWith("$") ||
    t.startsWith("?") ||
    t.startsWith(":") ||
    t.startsWith("@") ||
    t.startsWith("%")
  ) {
    return null;
  }
  const dot = t.lastIndexOf(".");
  if (dot >= 0 && dot < t.length - 1) {
    t = t.slice(dot + 1);
  }
  if (
    (t.startsWith('"') && t.endsWith('"')) ||
    (t.startsWith("`") && t.endsWith("`")) ||
    (t.startsWith("[") && t.endsWith("]"))
  ) {
    t = t.slice(1, -1);
  }
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(t)) {
    return null;
  }
  if (IGNORED_SQL_TOKENS.has(t.toUpperCase())) {
    return null;
  }
  return t;
}

/**
 * Deterministic token-based extractor for raw SQL strings embedded in
 * Python, Go, Java, C#, PHP, Ruby, and Rust source code.
 */
export function extractRawSqlTargets(sql: string): ExtractedRawSqlTargets {
  const reads = new Set<string>();
  const writes = new Set<string>();
  const createdTables = new Set<string>();

  const tokens = tokenizeSql(sql);
  if (tokens.length < 2) {
    return { reads: [], writes: [], createdTables: [] };
  }

  for (let i = 0; i < tokens.length; i++) {
    const up = tokens[i]!.toUpperCase();
    if (up === "SELECT") {
      // Scan forward until next top-level semicolon for FROM / JOIN
      for (let j = i + 1; j < tokens.length; j++) {
        const kw = tokens[j]!.toUpperCase();
        if (kw === ";") break;
        if (kw === "FROM" || kw === "JOIN") {
          const tbl = cleanTableIdent(tokens[j + 1]);
          if (tbl) reads.add(tbl);
        }
      }
    } else if (up === "INSERT" || up === "REPLACE") {
      for (let j = i + 1; j < Math.min(tokens.length, i + 6); j++) {
        if (tokens[j]!.toUpperCase() === "INTO") {
          const tbl = cleanTableIdent(tokens[j + 1]);
          if (tbl) writes.add(tbl);
          break;
        }
      }
    } else if (up === "UPDATE") {
      let j = i + 1;
      if (tokens[j]?.toUpperCase() === "OR") j += 2;
      if (tokens[j]?.toUpperCase() === "ONLY") j += 1;
      const tbl = cleanTableIdent(tokens[j]);
      if (tbl) writes.add(tbl);
    } else if (up === "DELETE") {
      for (let j = i + 1; j < Math.min(tokens.length, i + 5); j++) {
        if (tokens[j]!.toUpperCase() === "FROM") {
          const tbl = cleanTableIdent(tokens[j + 1]);
          if (tbl) writes.add(tbl);
          break;
        }
      }
    } else if (up === "CREATE") {
      for (let j = i + 1; j < Math.min(tokens.length, i + 6); j++) {
        if (tokens[j]!.toUpperCase() === "TABLE") {
          let k = j + 1;
          if (
            tokens[k]?.toUpperCase() === "IF" &&
            tokens[k + 1]?.toUpperCase() === "NOT" &&
            tokens[k + 2]?.toUpperCase() === "EXISTS"
          ) {
            k += 3;
          }
          const tbl = cleanTableIdent(tokens[k]);
          if (tbl) {
            createdTables.add(tbl);
            writes.add(tbl);
          }
          break;
        }
      }
    }
  }

  return {
    reads: sortUtf8([...reads]),
    writes: sortUtf8([...writes]),
    createdTables: sortUtf8([...createdTables]),
  };
}
