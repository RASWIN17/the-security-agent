import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  compileCodebaseMap,
  parseSqlMigrations,
  type StructuralMap,
} from "../src/index.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const MINI_APP_DIR = path.resolve(__dirname, "../../../fixtures/mini-app");

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFile(root: string, rel: string, content: string): void {
  const full = path.join(root, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, "utf8");
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("E1-10: Rollback migration exclusion & forward SQL replay", () => {
  it("excludes rollback/down/undo migrations on fixtures/mini-app and drops legacy_bucket via forward replay", async () => {
    const res = await compileCodebaseMap(MINI_APP_DIR, { writeOutputs: false });
    const map = res.map as StructuralMap & {
      excluded?: Array<{ path?: string; dir?: string; file_count?: number; reason: string }>;
    };

    const jobLedger = map.sql_tables.find((t) => t.name === "job_ledger");
    expect(jobLedger).toBeDefined();
    expect(jobLedger!.file_path).toBe("supabase/migrations/20260101_01_init.sql");
    expect(jobLedger!.columns.some((c) => c.name === "legacy_bucket")).toBe(false);

    expect(map.excluded).toBeDefined();
    expect(map.excluded).toContainEqual({
      path: "supabase/migrations/20260101_02_drop_bucket_and_rpcs.rollback.sql",
      reason: "rollback_migration",
    });

    const skippedSupa = map.skipped_files.filter((s) => s.path.startsWith("supabase/"));
    expect(skippedSupa).toHaveLength(0);
  });

  it("applies exact filename suffix rules (rollback/down/undo), preserves rollback_helpers.sql, ignores .sql.bak, and supports config patterns", async () => {
    const root = makeTempDir("e1-10-suffix-");
    writeFile(
      root,
      "migrations/001_x.sql",
      "CREATE TABLE public.kept_tbl (id INT PRIMARY KEY);\n",
    );
    writeFile(
      root,
      "migrations/001_x.rollback.sql",
      "CREATE TABLE public.bad_rollback_tbl (id INT);\nDROP TABLE public.kept_tbl;\n",
    );
    writeFile(
      root,
      "migrations/002_rollback_helpers.sql",
      "CREATE TABLE public.helper_tbl (id INT PRIMARY KEY);\n",
    );
    writeFile(
      root,
      "migrations/003_x.DOWN.SQL",
      "CREATE TABLE public.bad_down_tbl (id INT);\n",
    );
    writeFile(
      root,
      "migrations/004_x.undo.sql",
      "CREATE TABLE public.bad_undo_tbl (id INT);\n",
    );
    writeFile(
      root,
      "migrations/005_x.sql.bak",
      "CREATE TABLE public.bak_tbl (id INT);\n",
    );
    writeFile(
      root,
      "migrations/006_custom.revert.sql",
      "CREATE TABLE public.bad_revert_tbl (id INT);\n",
    );

    const res = await compileCodebaseMap(root, {
      writeOutputs: false,
      config: {
        migrations: {
          exclude_patterns: ["\\.revert\\.sql$"],
        },
      },
    } as Record<string, unknown>);

    const map = res.map as StructuralMap & {
      excluded?: Array<{ path?: string; reason: string }>;
    };
    const names = map.sql_tables.map((t) => t.name).sort();
    expect(names).toEqual(["helper_tbl", "kept_tbl"]);

    const excludedPaths = (map.excluded ?? [])
      .filter((e) => e.reason === "rollback_migration")
      .map((e) => e.path)
      .sort();
    expect(excludedPaths).toEqual([
      "migrations/001_x.rollback.sql",
      "migrations/003_x.DOWN.SQL",
      "migrations/004_x.undo.sql",
      "migrations/006_custom.revert.sql",
    ]);
    // .sql.bak is neither parsed as SQL nor listed as rollback_migration
    expect(excludedPaths).not.toContain("migrations/005_x.sql.bak");
  });

  it("replays forward migrations honoring date+sequence ordering, DROP COLUMN, RENAME COLUMN, RENAME TABLE, DROP POLICY, and DROP TABLE", async () => {
    const result = await parseSqlMigrations([
      {
        path: "supabase/migrations/20261201_02_evolve.sql",
        content: `
          ALTER TABLE public.orders DROP COLUMN IF EXISTS obsolete_col;
          ALTER TABLE public.orders RENAME COLUMN old_code TO order_code;
          DROP POLICY IF EXISTS "old_pol" ON public.orders;
          CREATE POLICY "new_pol" ON public.orders FOR SELECT USING (true);
        `,
      },
      {
        path: "supabase/migrations/20261201_base_orders.sql",
        content: `
          CREATE TABLE public.orders (
            id UUID PRIMARY KEY,
            obsolete_col TEXT NOT NULL,
            old_code TEXT NOT NULL
          );
          ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
          CREATE POLICY "old_pol" ON public.orders FOR SELECT USING (true);
          CREATE TABLE public.temp_scratch (id INT);
        `,
      },
      {
        path: "supabase/migrations/20261202_rename_and_drop.sql",
        content: `
          ALTER TABLE public.orders RENAME TO customer_orders;
          DROP TABLE IF EXISTS public.temp_scratch;
        `,
      },
    ]);

    expect(result.tables.map((t) => t.name)).toEqual(["customer_orders"]);
    const tbl = result.tables[0]!;
    expect(tbl.file_path).toBe("supabase/migrations/20261201_base_orders.sql");
    expect(tbl.columns.map((c) => c.name)).toEqual(["id", "order_code"]);
    expect(tbl.rls_enabled).toBe(true);

    expect(result.policies.map((p) => `${p.table}:${p.name}`)).toEqual([
      "customer_orders:new_pol",
    ]);
  });
});
