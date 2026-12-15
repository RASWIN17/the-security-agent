import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap } from "../src/compiler.js";

const tempDirs: string[] = [];

function createTempRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secplan-e1-03-"));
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

describe("E1-03: Object-literal factory methods call-graph linking", () => {
  it("links all factory return styles and exact/over_approx call patterns without cross-factory collisions", async () => {
    const repo = createTempRepo({
      "package.json": JSON.stringify({
        name: "e1-03-demo",
        dependencies: { next: "15.0.0", "better-sqlite3": "11.0.0" },
      }),
      "src/lib/helpers.ts": [
        'import Database from "better-sqlite3";',
        'const db = new Database(":memory:");',
        'export function writeAuditHelper() { db.prepare("INSERT INTO helper_writes (id) VALUES (?)").run("1"); }',
        'export function readBetaHelper() { return db.prepare("SELECT * FROM beta_items").all(); }',
        'export function writeBetaHelper() { db.prepare("INSERT INTO beta_writes (id) VALUES (?)").run("1"); }',
        'export function readIndirectHelper() { return db.prepare("SELECT * FROM indirect_tbl").all(); }',
        'export function writeDestructuredHelper() { db.prepare("INSERT INTO destr_tbl (id) VALUES (?)").run("1"); }',
        'export function writeFallbackHelper() { db.prepare("INSERT INTO fallback_tbl (id) VALUES (?)").run("1"); }',
        'export function writeOverApproxA() { db.prepare("INSERT INTO over_a (id) VALUES (?)").run("1"); }',
        'export function writeOverApproxB() { db.prepare("INSERT INTO over_b (id) VALUES (?)").run("1"); }',
        "export function returnPrimitive() { return 42; }",
      ].join("\n"),
      "src/lib/factories.ts": [
        'import { writeAuditHelper, readBetaHelper, writeBetaHelper, readIndirectHelper, writeDestructuredHelper, writeFallbackHelper, writeOverApproxA, writeOverApproxB } from "./helpers";',
        "",
        "// Async factory with method declaration + arrow property + shorthand property",
        "export async function makeAlpha() {",
        "  function shorthandWrite() { writeDestructuredHelper(); }",
        "  return {",
        "    async save() { writeAuditHelper(); },",
        "    read: async () => readIndirectHelper(),",
        "    shorthandWrite,",
        "  };",
        "}",
        "",
        "// Colliding method name `save` in a second const-arrow factory",
        "export const makeBeta = () => ({",
        "  save: function () { writeBetaHelper(); },",
        "  list() { return readBetaHelper(); },",
        "});",
        "",
        "// Factory returning via local identifier bound to object literal",
        "export function makeFallback() {",
        "  const api = {",
        "    persist() { writeFallbackHelper(); },",
        "  };",
        "  return api;",
        "}",
        "",
        "// Factory for over_approx argument passing",
        "export function makeRunnerTarget() {",
        "  return {",
        "    stepA() { writeOverApproxA(); },",
        "    stepB() { writeOverApproxB(); },",
        "  };",
        "}",
        "",
        "export function executeWithRunner(runner: any) {",
        "  return runner.stepA();",
        "}",
      ].join("\n"),
      "src/app/api/exact-var/route.ts": [
        'import { makeAlpha } from "../../../lib/factories";',
        "export async function POST() {",
        "  const a = await makeAlpha();",
        "  await a.save();",
        "  return Response.json({ ok: true });",
        "}",
      ].join("\n"),
      "src/app/api/chained/route.ts": [
        'import { makeAlpha, makeBeta } from "../../../lib/factories";',
        "export async function GET() {",
        "  const x = await (await makeAlpha()).read();",
        "  const y = makeBeta().list();",
        "  return Response.json({ x, y });",
        "}",
      ].join("\n"),
      "src/app/api/destructured/route.ts": [
        'import { makeAlpha, makeFallback } from "../../../lib/factories";',
        "export async function POST(req: Request) {",
        "  const { shorthandWrite } = await makeAlpha();",
        "  shorthandWrite();",
        "  const override: any = null;",
        "  const fb = override ?? makeFallback();",
        "  fb.persist();",
        "  return Response.json({ ok: true });",
        "}",
      ].join("\n"),
      "src/app/api/over-approx/route.ts": [
        'import { makeRunnerTarget, executeWithRunner } from "../../../lib/factories";',
        "export async function POST() {",
        "  executeWithRunner(makeRunnerTarget());",
        "  return Response.json({ ok: true });",
        "}",
      ].join("\n"),
    });

    const { map } = await compileCodebaseMap(repo, { writeOutputs: false });

    // Non-factory returning primitive creates ZERO synthetic `#` symbols
    expect(map.symbols.some((s) => s.qualified_name.startsWith("returnPrimitive#"))).toBe(false);

    // Synthetic Factory#method nodes created
    const symIds = new Set(map.symbols.map((s) => s.symbol_id));
    expect(symIds.has("src/lib/factories.ts::makeAlpha#save")).toBe(true);
    expect(symIds.has("src/lib/factories.ts::makeAlpha#read")).toBe(true);
    expect(symIds.has("src/lib/factories.ts::makeAlpha#shorthandWrite")).toBe(true);
    expect(symIds.has("src/lib/factories.ts::makeBeta#save")).toBe(true);
    expect(symIds.has("src/lib/factories.ts::makeFallback#persist")).toBe(true);

    // 1. `const a = await makeAlpha(); await a.save()` -> exact link ONLY to makeAlpha#save (NOT makeBeta#save, NOT makeAlpha#read)
    const exactEp = map.entry_points.find((e) => e.path === "/api/exact-var");
    expect(exactEp?.db_writes).toEqual(["helper_writes"]);
    expect(exactEp?.db_reads).toEqual([]);
    const exactEdge = map.call_graph.find(
      (e) =>
        e.caller_symbol_id === "src/app/api/exact-var/route.ts::POST" &&
        e.callee_symbol_id === "src/lib/factories.ts::makeAlpha#save",
    ) as (typeof map.call_graph[number] & { resolution?: string }) | undefined;
    expect(exactEdge?.resolution).toBe("exact");

    // 2. `(await makeAlpha()).read()` + `makeBeta().list()` -> exact reads, ZERO writes
    const chainedEp = map.entry_points.find((e) => e.path === "/api/chained");
    expect(chainedEp?.db_reads).toEqual(["beta_items", "indirect_tbl"]);
    expect(chainedEp?.db_writes).toEqual([]);

    // 3. `const { shorthandWrite } = await makeAlpha()` + `override ?? makeFallback()`
    const destrEp = map.entry_points.find((e) => e.path === "/api/destructured");
    expect(destrEp?.db_writes).toEqual(["destr_tbl", "fallback_tbl"]);

    // 4. `executeWithRunner(makeRunnerTarget())` -> over_approx links ALL methods (stepA + stepB)
    const overEp = map.entry_points.find((e) => e.path === "/api/over-approx");
    expect(overEp?.db_writes).toEqual(["over_a", "over_b"]);
    const overEdges = map.call_graph.filter(
      (e) =>
        e.caller_symbol_id === "src/lib/factories.ts::executeWithRunner" &&
        e.callee_symbol_id.startsWith("src/lib/factories.ts::makeRunnerTarget#"),
    ) as Array<typeof map.call_graph[number] & { resolution?: string }>;
    expect(overEdges.length).toBe(2);
    expect(overEdges.every((e) => e.resolution === "over_approx")).toBe(true);
  });

  it("links makeStore().saveLedgerRow in fixtures/mini-app without pulling in pruneExpired", async () => {
    const miniAppRoot = path.resolve(
      import.meta.dirname,
      "../../../fixtures/mini-app",
    );
    const { map } = await compileCodebaseMap(miniAppRoot, {
      writeOutputs: false,
    });

    const itemsPost = map.entry_points.find(
      (e) => e.method === "POST" && e.path === "/api/items",
    );
    expect(itemsPost).toBeDefined();
    expect(itemsPost?.db_writes).toContain("supabase:job_ledger");
    expect(itemsPost?.db_writes).not.toContain("supabase_rpc:prune_job_ledger");
  });
});
