import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap } from "../src/compiler.js";

const tempDirs: string[] = [];

function createTempRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secplan-e1-04-"));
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

describe("E1-04: Dynamic @supabase/supabase-js clients, constructor-injected stores, RPC SQL classification & client_role", () => {
  it("tracks destructured, namespace, and .then dynamic imports, mixed roles, helper-returned clients, constructor-injected stores (ignoring un-instantiated classes), RPC SQL bodies, and non-literal dynamic import", async () => {
    const repo = createTempRepo({
      "package.json": JSON.stringify({
        name: "e1-04-demo",
        dependencies: { next: "15.0.0", "@supabase/supabase-js": "2.49.0" },
      }),
      "supabase/migrations/001_funcs.sql": `
        CREATE TABLE public.jobs (id uuid PRIMARY KEY);
        CREATE TABLE public.metrics (id uuid PRIMARY KEY);
        CREATE TABLE public.audit_events (id uuid PRIMARY KEY);
        CREATE TABLE public.dormant_tbl (id uuid PRIMARY KEY);

        CREATE OR REPLACE FUNCTION public.purge_old_jobs()
        RETURNS INTEGER
        LANGUAGE plpgsql
        AS $$
        BEGIN
          DELETE FROM public.jobs WHERE id IS NOT NULL;
          RETURN 1;
        END;
        $$;

        CREATE OR REPLACE FUNCTION public.count_metrics()
        RETURNS INTEGER
        LANGUAGE plpgsql
        AS $$
        DECLARE
          v_cnt INTEGER;
        BEGIN
          SELECT COUNT(*) INTO v_cnt FROM public.metrics;
          RETURN v_cnt;
        END;
        $$;
      `,
      "supabase/migrations/001_funcs.rollback.sql": `
        CREATE OR REPLACE FUNCTION public.rollback_only_fn()
        RETURNS INTEGER LANGUAGE plpgsql AS $$
        BEGIN
          DELETE FROM public.audit_events;
          RETURN 0;
        END;
        $$;
      `,
      "src/lib/clients.ts": [
        "export async function makeServiceHelper() {",
        "  const url = process.env.SUPABASE_URL || '';",
        "  const key = process.env.SUPABASE_SERVICE_ROLE_KEY || '';",
        '  const { createClient } = await import("@supabase/supabase-js");',
        "  return createClient(url, key);",
        "}",
        "export async function makeAnonHelper() {",
        "  const url = process.env.SUPABASE_URL || '';",
        "  const pubKey = process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY || '';",
        '  const sbMod = await import("@supabase/supabase-js");',
        "  return sbMod.createClient(url, pubKey);",
        "}",
      ].join("\n"),
      "src/lib/stores.ts": [
        'import { makeServiceHelper, makeAnonHelper } from "./clients";',
        "",
        "export class ActiveJobStore {",
        "  constructor(",
        "    private readonly supabaseClient: any,",
        '    private readonly tableName = "jobs",',
        "  ) {}",
        "  async listJobs() {",
        '    return this.supabaseClient.from(this.tableName).select("*");',
        "  }",
        "}",
        "",
        "export class DormantAuditStore {",
        "  constructor(",
        "    private readonly supabaseClient: any,",
        '    private readonly tableName = "dormant_tbl",',
        "  ) {}",
        "  async writeDormant() {",
        '    return this.supabaseClient.from(this.tableName).insert({ id: "1" });',
        "  }",
        "}",
        "",
        "export async function getActiveJobStore() {",
        "  const c = await makeServiceHelper();",
        "  return new ActiveJobStore(c);",
        "}",
        "",
        "export async function runMixedInOneFile(dynPkg: string) {",
        "  const svc = await makeServiceHelper();",
        "  const anon = await makeAnonHelper();",
        '  await svc.from("audit_events").insert({ id: "1" });',
        '  await anon.from("metrics").select("*");',
        '  await import("@supabase/supabase-js").then(({ createClient }) => {',
        "    const c = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_KEY!);",
        '    return c.rpc("purge_old_jobs");',
        "  });",
        "  const dyn = await import(dynPkg);",
        "  dyn.createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);",
        "}",
      ].join("\n"),
      // Test file instantiating DormantAuditStore MUST NOT count as runtime instantiation!
      "tests/stores.test.ts": [
        'import { DormantAuditStore } from "../src/lib/stores";',
        "export function testRun(c: any) { return new DormantAuditStore(c); }",
      ].join("\n"),
      "src/app/api/rpcs/route.ts": [
        'import { makeServiceHelper, makeAnonHelper } from "../../../lib/clients";',
        'import { getActiveJobStore } from "../../../lib/stores";',
        "export async function POST() {",
        "  const svc = await makeServiceHelper();",
        "  const anon = await makeAnonHelper();",
        '  await svc.rpc("purge_old_jobs");',
        '  await anon.rpc("count_metrics");',
        '  await svc.rpc("nonexistent_rpc");',
        '  await svc.rpc("rollback_only_fn");',
        "  const store = await getActiveJobStore();",
        "  await store.listJobs();",
        "  return Response.json({ ok: true });",
        "}",
      ].join("\n"),
    });

    const { map } = await compileCodebaseMap(repo, { writeOutputs: false });

    type ExtEntryPoint = typeof map.entry_points[number] & {
      db_rpc?: Array<{ fn: string; client_role: string; classification?: string }>;
      db_read_details?: Array<{ target: string; kind?: string; client_role?: string }>;
      db_write_details?: Array<{ target: string; kind?: string; client_role?: string }>;
    };
    type ExtDirectOp = typeof map.direct_db_operations[number] & {
      client_role?: string;
      kind?: string;
    };

    const ep = map.entry_points.find((e) => e.path === "/api/rpcs") as
      | ExtEntryPoint
      | undefined;
    expect(ep).toBeDefined();

    // db_rpc[] records all 4 RPC calls with accurate client_role & SQL classification
    expect(ep?.db_rpc).toEqual([
      { fn: "count_metrics", client_role: "anon", classification: "read" },
      { fn: "nonexistent_rpc", client_role: "service_role", classification: "unknown" },
      { fn: "purge_old_jobs", client_role: "service_role", classification: "write" },
      { fn: "rollback_only_fn", client_role: "service_role", classification: "unknown" },
    ]);

    // Write RPC adds `supabase:jobs` to db_writes (kind: "rpc", client_role: "service_role")
    expect(ep?.db_writes).toContain("supabase:jobs");
    // Read-only RPC adds `supabase:metrics` to db_reads (kind: "rpc", client_role: "anon")
    expect(ep?.db_reads).toContain("supabase:metrics");
    // ActiveJobStore.listJobs() reads `supabase:jobs` with `client_role: "service_role"`
    expect(ep?.db_reads).toContain("supabase:jobs");
    // Unknown & rollback-only RPCs MUST NOT pollute db_writes/db_reads
    expect(ep?.db_writes).not.toContain("supabase:audit_events");
    expect(ep?.db_writes).not.toContain("supabase_rpc:nonexistent_rpc");

    const ops = map.direct_db_operations as ExtDirectOp[];
    // Mixed roles in one file
    const svcAudit = ops.find(
      (o) => o.file_path === "src/lib/stores.ts" && o.target === "supabase:audit_events",
    );
    const anonMetrics = ops.find(
      (o) => o.file_path === "src/lib/stores.ts" && o.target === "supabase:metrics",
    );
    expect(svcAudit?.client_role).toBe("service_role");
    expect(anonMetrics?.client_role).toBe("anon");

    // Constructor-injected ActiveJobStore gets `service_role`; un-instantiated DormantAuditStore gets NO runtime client_role!
    const activeJobOp = ops.find(
      (o) => o.symbol_id === "src/lib/stores.ts::ActiveJobStore.listJobs",
    );
    const dormantOp = ops.find(
      (o) => o.symbol_id === "src/lib/stores.ts::DormantAuditStore.writeDormant",
    );
    expect(activeJobOp?.client_role).toBe("service_role");
    expect(dormantOp?.client_role).toBeUndefined();

    // `.then(({ createClient }) => ...)` tracked
    const thenRpcOp = ops.find(
      (o) =>
        o.symbol_id === "src/lib/stores.ts::runMixedInOneFile" &&
        o.target === "supabase:jobs" &&
        o.kind === "rpc",
    );
    expect(thenRpcOp?.client_role).toBe("service_role");

    // Non-literal dynamic import recorded in db_dynamic / warnings
    const extended = map as unknown as {
      db_dynamic?: Array<{ file: string }>;
      warnings?: Array<{ code: string; file_path?: string }>;
    };
    expect(
      (extended.db_dynamic ?? []).some((d) => d.file === "src/lib/stores.ts") ||
        (extended.warnings ?? []).some((w) => w.file_path === "src/lib/stores.ts"),
    ).toBe(true);
  });

  it("classifies prune_job_ledger RPC and constructor-injected stores on fixtures/mini-app", async () => {
    const miniAppRoot = path.resolve(
      import.meta.dirname,
      "../../../fixtures/mini-app",
    );
    const { map } = await compileCodebaseMap(miniAppRoot, {
      writeOutputs: false,
    });

    type ExtEntryPoint = typeof map.entry_points[number] & {
      db_rpc?: Array<{ fn: string; client_role: string; classification?: string }>;
    };
    type ExtDirectOp = typeof map.direct_db_operations[number] & {
      client_role?: string;
    };

    const cronEp = map.entry_points.find(
      (e) => e.method === "GET" && e.path === "/api/cron/prune",
    ) as ExtEntryPoint | undefined;
    expect(cronEp).toBeDefined();
    expect(cronEp?.db_rpc).toEqual([
      {
        fn: "prune_job_ledger",
        client_role: "service_role",
        classification: "write",
      },
    ]);
    expect(cronEp?.db_writes).toContain("supabase:job_ledger");

    const ops = map.direct_db_operations as ExtDirectOp[];
    const ledgerOp = ops.find((o) => o.symbol_id.endsWith("::LedgerRepository.listRecent"));
    const anonOp = ops.find((o) => o.symbol_id.endsWith("::AnonNotesStore.readNote"));
    const dormantOp = ops.find((o) => o.symbol_id.endsWith("::DormantMetricsStore.ping"));
    expect(ledgerOp?.client_role).toBe("service_role");
    expect(anonOp?.client_role).toBe("anon");
    expect(dormantOp?.client_role).toBeUndefined();
  });
});
