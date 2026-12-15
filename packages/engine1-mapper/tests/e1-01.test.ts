import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap } from "../src/compiler.js";

const tempDirs: string[] = [];

function createTempRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secplan-e1-01-"));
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

describe("E1-01: SQL statement splitter, DDL/PRAGMA/TXN/DML classification & sqlite:dynamic", () => {
  it("separates boot-time DDL/PRAGMA/TXN from DML writes and handles triggers, CTEs, comments, semicolons in strings, and CTAS", async () => {
    const repo = createTempRepo({
      "package.json": JSON.stringify({
        name: "e1-01-demo",
        dependencies: { next: "15.0.0", "better-sqlite3": "11.0.0" },
      }),
      "src/lib/store.ts": [
        'import Database from "better-sqlite3";',
        "let inst: any = null;",
        "export function openDatabase() {",
        '  if (inst) return inst;',
        '  const db = new Database(":memory:");',
        "  db.exec(`",
        "    -- boot schema comment",
        "    PRAGMA journal_mode = WAL;",
        "    /* multi-line",
        "       block comment */",
        "    CREATE TABLE IF NOT EXISTS widgets (",
        "      id TEXT PRIMARY KEY,",
        "      note TEXT NOT NULL DEFAULT 'semi;colon'",
        "    );",
        "    CREATE INDEX IF NOT EXISTS idx_widgets_id ON widgets(id);",
        "    ALTER TABLE widgets ADD COLUMN extra TEXT;",
        "    CREATE TABLE IF NOT EXISTS widgets_copy AS SELECT * FROM widgets;",
        "    CREATE TRIGGER trg_widgets AFTER INSERT ON widgets BEGIN INSERT INTO widget_audit(id) VALUES (NEW.id); END;",
        "    BEGIN; COMMIT; END TRANSACTION; ROLLBACK; SAVEPOINT sp1; RELEASE sp1;",
        "  `);",
        "  inst = db;",
        "  return inst;",
        "}",
        "",
        "export function listWidgets() {",
        "  const db = openDatabase();",
        "  return db.prepare(`WITH active AS (SELECT * FROM widgets) SELECT * FROM active`).all();",
        "}",
        "",
        "export function saveWidget(id: string) {",
        "  const db = openDatabase();",
        "  db.exec(`",
        "    INSERT OR REPLACE INTO widgets (id, note) VALUES ('1', 'a;b');",
        "    WITH pending AS (SELECT * FROM staging_widgets) INSERT INTO widgets SELECT * FROM pending;",
        "  `);",
        "}",
        "",
        "export function runUnknownSql() {",
        "  const db = openDatabase();",
        "  db.exec(`EXPLAIN SELECT * FROM widgets;`);",
        "}",
        "",
        "export function runConstantAndDynamicSql(userInput: string, ids: string[], dynTable: string) {",
        "  const db = openDatabase();",
        '  const TARGET = "const_items";',
        "  const Q = `INSERT INTO ${TARGET} (id) VALUES (?)`;",
        "  db.prepare(Q).run('x');",
        "  const placeholders = ids.map(() => '?').join(',');",
        "  db.prepare(`UPDATE placeholder_items SET active = 0 WHERE id IN (${placeholders})`).run(...ids);",
        "  db.prepare(`SELECT * FROM ${dynTable}`).all();",
        "  db.prepare(userInput).run();",
        "}",
      ].join("\n"),
      "src/app/api/widgets/route.ts": [
        'import { listWidgets, saveWidget, runUnknownSql, runConstantAndDynamicSql } from "../../../lib/store";',
        "export async function GET() {",
        "  return Response.json(listWidgets());",
        "}",
        "export async function POST(req: Request) {",
        "  saveWidget('1');",
        "  runUnknownSql();",
        "  runConstantAndDynamicSql(await req.text(), ['a'], 'x');",
        "  return Response.json({ ok: true });",
        "}",
      ].join("\n"),
      "src/app/api/runtime-ddl/route.ts": [
        'import { openDatabase } from "../../../lib/store";',
        "export async function POST() {",
        "  const db = openDatabase();",
        '  db.exec("CREATE TABLE runtime_temp_tbl (id TEXT PRIMARY KEY);");',
        "  return Response.json({ ok: true });",
        "}",
      ].join("\n"),
    });

    const { map } = await compileCodebaseMap(repo, { writeOutputs: false });
    const extended = map as unknown as {
      schema_ddl?: Array<{
        dialect: string;
        verb: string;
        table: string | null;
        file: string;
        line: number;
        context: "init" | "runtime";
      }>;
      db_dynamic?: Array<{ file: string; line: number; symbol_id: string }>;
      warnings?: Array<{ code: string; file_path?: string; line?: number; message: string }>;
    };

    const getEp = map.entry_points.find((e) => e.method === "GET" && e.path === "/api/widgets") as
      | (typeof map.entry_points[number] & { db_ddl?: unknown[]; db_dynamic?: unknown[] })
      | undefined;
    const postEp = map.entry_points.find((e) => e.method === "POST" && e.path === "/api/widgets") as
      | (typeof map.entry_points[number] & { db_ddl?: unknown[]; db_dynamic?: unknown[] })
      | undefined;
    const runtimeDdlEp = map.entry_points.find(
      (e) => e.method === "POST" && e.path === "/api/runtime-ddl",
    ) as
      | (typeof map.entry_points[number] & {
          db_ddl?: Array<{ verb: string; table: string | null; context: string }>;
        })
      | undefined;

    // Pure GET route MUST NOT inherit boot-time DDL or PRAGMA into db_writes or db_reads
    expect(getEp?.db_writes).toEqual([]);
    expect(getEp?.db_reads).toEqual(["widgets"]);
    expect(getEp?.db_ddl ?? []).toEqual([]);

    // POST route gets genuine DML writes (widgets + resolved constant const_items + placeholder_items) and CTE read (staging_widgets),
    // NOT sqlite:dynamic, NOT PRAGMA, NOT DDL
    expect(postEp?.db_writes).toEqual(["const_items", "placeholder_items", "widgets"]);
    expect(postEp?.db_reads).toContain("staging_widgets");
    expect(postEp?.db_writes).not.toContain("sqlite:dynamic");
    expect(postEp?.db_reads).not.toContain("sqlite:dynamic");
    // Both `SELECT * FROM ${dynTable}` and `db.prepare(userInput)` land in db_dynamic
    expect(postEp?.db_dynamic?.length).toBe(2);

    // Runtime DDL route gets per-route db_ddl[] and NEVER merges into db_writes
    expect(runtimeDdlEp?.db_writes).toEqual([]);
    expect(runtimeDdlEp?.db_ddl).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          verb: "CREATE TABLE",
          table: "runtime_temp_tbl",
          context: "runtime",
        }),
      ]),
    );

    // Top-level schema_ddl[] records init DDL + runtime DDL cleanly (including CTAS & trigger as 1 stmt)
    expect(extended.schema_ddl).toBeDefined();
    expect(extended.schema_ddl).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          dialect: "sqlite",
          verb: "CREATE TABLE",
          table: "widgets",
          context: "init",
        }),
        expect.objectContaining({
          dialect: "sqlite",
          verb: "CREATE INDEX",
          table: "widgets",
          context: "init",
        }),
        expect.objectContaining({
          dialect: "sqlite",
          verb: "ALTER TABLE",
          table: "widgets",
          context: "init",
        }),
        expect.objectContaining({
          dialect: "sqlite",
          verb: "CREATE TABLE",
          table: "widgets_copy",
          context: "init",
        }),
        expect.objectContaining({
          dialect: "sqlite",
          verb: "CREATE TRIGGER",
          table: "widgets",
          context: "init",
        }),
        expect.objectContaining({
          dialect: "sqlite",
          verb: "CREATE TABLE",
          table: "runtime_temp_tbl",
          context: "runtime",
        }),
      ]),
    );
    // Trigger body's internal INSERT INTO widget_audit MUST NOT leak into db_writes!
    expect(getEp?.db_writes).not.toContain("widget_audit");

    // Unknown SQL statement (`EXPLAIN`) and dynamic SQL (`db.prepare(userInput)`) emit warnings + db_dynamic
    expect(extended.db_dynamic).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ file: "src/lib/store.ts" }),
      ]),
    );
    expect(extended.warnings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "unknown_sql_statement", file_path: "src/lib/store.ts" }),
        expect.objectContaining({ code: "dynamic_sql", file_path: "src/lib/store.ts" }),
      ]),
    );
  });

  it("prevents boot-time DDL from leaking into GET /api/profile on fixtures/mini-app", async () => {
    const miniAppRoot = path.resolve(
      import.meta.dirname,
      "../../../fixtures/mini-app",
    );
    const { map } = await compileCodebaseMap(miniAppRoot, {
      writeOutputs: false,
    });
    const profileGet = map.entry_points.find(
      (e) => e.method === "GET" && e.path === "/api/profile",
    );
    expect(profileGet).toBeDefined();
    expect(profileGet?.db_writes).toEqual([]);
    expect(profileGet?.db_reads).toContain("local_users");

    const itemsPost = map.entry_points.find(
      (e) => e.method === "POST" && e.path === "/api/items",
    );
    expect(itemsPost?.db_writes).toContain("local_users");

    const extended = map as unknown as {
      schema_ddl?: Array<{ table: string | null; verb: string; context: string }>;
    };
    expect(extended.schema_ddl).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ verb: "CREATE TABLE", table: "local_users", context: "init" }),
        expect.objectContaining({ verb: "CREATE TABLE", table: "throttle_events", context: "init" }),
        expect.objectContaining({ verb: "CREATE TABLE", table: "accounts", context: "init" }),
        expect.objectContaining({ verb: "ALTER TABLE", table: "local_users", context: "init" }),
      ]),
    );
  });
});
