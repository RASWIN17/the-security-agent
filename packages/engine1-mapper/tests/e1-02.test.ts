import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap } from "../src/compiler.js";

const tempDirs: string[] = [];

function createTempRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secplan-e1-02-"));
  tempDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

describe("E1-02: Embedded SQLite CREATE TABLE + ALTER TABLE ADD COLUMN into sql_tables[]", () => {
  it("extracts SQLite tables with columns, constraints, sensitive_hint, ALTER ADD COLUMN, temp flag, dual-dialect coexistence, and dynamic_ddl warning while ignoring non-DB strings", async () => {
    const repo = createTempRepo({
      "package.json": JSON.stringify({
        name: "e1-02-demo",
        dependencies: { "better-sqlite3": "11.0.0" },
      }),
      "migrations/001_pg.sql": `
        CREATE TABLE public.orders (
          id uuid PRIMARY KEY,
          total int4 NOT NULL
        );
      `,
      "src/lib/db.ts": [
        'import Database from "better-sqlite3";',
        "export function initDb(dynName: string) {",
        '  const db = new Database(":memory:");',
        "  db.exec(`",
        '    CREATE TABLE IF NOT EXISTS main."orders" (',
        "      id TEXT PRIMARY KEY,",
        "      user_id TEXT NOT NULL REFERENCES accounts(id),",
        "      email TEXT UNIQUE NOT NULL,",
        "      password_hash TEXT NOT NULL,",
        "      encrypted_refresh_token TEXT,",
        "      access_token TEXT,",
        "      api_key TEXT,",
        "      name_token TEXT,",
        "      token_count INTEGER NOT NULL DEFAULT 0,",
        "      max_tokens INTEGER,",
        "      prompt_tokens INTEGER,",
        "      CONSTRAINT chk_total CHECK (token_count >= 0),",
        "      FOREIGN KEY (user_id) REFERENCES accounts(id),",
        "      UNIQUE(email)",
        "    );",
        "    CREATE TABLE IF NOT EXISTS \\`quoted_backtick\\` (id INTEGER PRIMARY KEY);",
        "    CREATE TABLE IF NOT EXISTS [bracket_tbl] (id TEXT PRIMARY KEY);",
        "    CREATE TEMP TABLE scratch_work (k TEXT PRIMARY KEY);",
        "  `);",
        '  db.exec("ALTER TABLE orders ADD COLUMN status TEXT NOT NULL DEFAULT \'new\';");',
        "  db.exec(`CREATE TABLE ${dynName} (id TEXT PRIMARY KEY);`);",
        "  return db;",
        "}",
      ].join("\n"),
      // File without SQL driver import, but passes DDL to `.exec(...)`
      "src/lib/extra-helper.ts": [
        "export function ensureExtra(db: any) {",
        "  db.exec(`CREATE TABLE IF NOT EXISTS helper_cache (k TEXT PRIMARY KEY, val TEXT);`);",
        "}",
      ].join("\n"),
      // Non-DB doc/string file: MUST NOT extract table!
      "src/lib/docs-example.ts": [
        'export const SQL_EXAMPLE = "CREATE TABLE fake_doc_table (id INT PRIMARY KEY);";',
      ].join("\n"),
      // Non-runtime / test file: MUST NOT extract table!
      "tests/db.test.ts": [
        'import Database from "better-sqlite3";',
        'const db = new Database(":memory:");',
        'db.exec("CREATE TABLE test_only_table (id TEXT PRIMARY KEY);");',
      ].join("\n"),
    });

    const { map } = await compileCodebaseMap(repo, { writeOutputs: false });

    type ExtendedSqlCol = {
      name: string;
      type: string;
      nullable: boolean;
      primary_key: boolean;
      not_null?: boolean;
      unique?: boolean;
      references?: string | null;
      sensitive_hint?: string;
    };
    type ExtendedSqlTable = {
      name: string;
      schema: string | null;
      dialect?: "postgres" | "sqlite";
      source_kind?: "sql_file" | "embedded_ts";
      temporary?: boolean;
      columns: ExtendedSqlCol[];
      file_path: string;
    };

    const tables = map.sql_tables as unknown as ExtendedSqlTable[];

    // Dual-dialect coexistence: `orders` exists for BOTH postgres and sqlite
    const pgOrders = tables.find(
      (t) => t.name === "orders" && t.dialect === "postgres",
    );
    const sqOrders = tables.find(
      (t) => t.name === "orders" && t.dialect === "sqlite",
    );
    expect(pgOrders).toBeDefined();
    expect(pgOrders?.source_kind).toBe("sql_file");
    expect(sqOrders).toBeDefined();
    expect(sqOrders?.source_kind).toBe("embedded_ts");
    expect(sqOrders?.schema).toBe("main");

    // Columns parsed cleanly, table constraints skipped, ALTER ADD COLUMN applied
    const colByName = new Map(sqOrders!.columns.map((c) => [c.name, c]));
    expect(colByName.has("CONSTRAINT")).toBe(false);
    expect(colByName.has("FOREIGN")).toBe(false);
    expect(colByName.has("UNIQUE")).toBe(false);

    expect(colByName.get("id")?.primary_key).toBe(true);
    expect(colByName.get("user_id")?.not_null).toBe(true);
    expect(colByName.get("user_id")?.references).toBe("accounts(id)");
    expect(colByName.get("email")?.unique).toBe(true);
    expect(colByName.get("email")?.not_null).toBe(true);
    expect(colByName.get("status")?.not_null).toBe(true);

    // sensitive_hint precision: true positives vs NLP/LLM false positives
    expect(colByName.get("password_hash")?.sensitive_hint).toBeTruthy();
    expect(colByName.get("encrypted_refresh_token")?.sensitive_hint).toBeTruthy();
    expect(colByName.get("access_token")?.sensitive_hint).toBeTruthy();
    expect(colByName.get("api_key")?.sensitive_hint).toBeTruthy();
    expect(colByName.get("name_token")?.sensitive_hint).toBeUndefined();
    expect(colByName.get("token_count")?.sensitive_hint).toBeUndefined();
    expect(colByName.get("max_tokens")?.sensitive_hint).toBeUndefined();
    expect(colByName.get("prompt_tokens")?.sensitive_hint).toBeUndefined();

    // Quoted & bracketed names + temp flag + helper `.exec` table
    expect(tables.some((t) => t.name === "quoted_backtick" && t.dialect === "sqlite")).toBe(true);
    expect(tables.some((t) => t.name === "bracket_tbl" && t.dialect === "sqlite")).toBe(true);
    expect(tables.some((t) => t.name === "helper_cache" && t.dialect === "sqlite")).toBe(true);
    const tempTbl = tables.find((t) => t.name === "scratch_work" && t.dialect === "sqlite");
    expect(tempTbl?.temporary).toBe(true);

    // Non-DB string literal and test file MUST NOT appear
    expect(tables.some((t) => t.name === "fake_doc_table")).toBe(false);
    expect(tables.some((t) => t.name === "test_only_table")).toBe(false);

    // Interpolated table name emits `dynamic_ddl` warning
    const warnings = (map as unknown as { warnings?: Array<{ code: string; file_path?: string }> }).warnings;
    expect(warnings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "dynamic_ddl", file_path: "src/lib/db.ts" }),
      ]),
    );
  });

  it("extracts SQLite embedded tables alongside Postgres tables on fixtures/mini-app", async () => {
    const miniAppRoot = path.resolve(
      import.meta.dirname,
      "../../../fixtures/mini-app",
    );
    const { map } = await compileCodebaseMap(miniAppRoot, {
      writeOutputs: false,
    });

    type ExtTable = {
      name: string;
      dialect?: string;
      source_kind?: string;
      columns: Array<{ name: string; sensitive_hint?: string }>;
    };
    const tables = map.sql_tables as unknown as ExtTable[];

    const sqTables = tables.filter((t) => t.dialect === "sqlite");
    const pgTables = tables.filter((t) => t.dialect === "postgres");
    expect(pgTables.length).toBeGreaterThanOrEqual(2);
    expect(sqTables.map((t) => t.name).sort()).toEqual([
      "accounts",
      "local_users",
      "throttle_events",
    ]);

    const localUsers = sqTables.find((t) => t.name === "local_users")!;
    expect(localUsers.source_kind).toBe("embedded_ts");
    expect(localUsers.columns.find((c) => c.name === "password_hash")?.sensitive_hint).toBeTruthy();
    // ALTER TABLE local_users ADD COLUMN display_name TEXT applied
    expect(localUsers.columns.some((c) => c.name === "display_name")).toBe(true);
  });
});
