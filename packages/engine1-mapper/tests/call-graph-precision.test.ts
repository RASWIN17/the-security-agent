import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap, createCodeParser } from "../src/index.js";

const tempDirs: string[] = [];
const sharedParser = createCodeParser();

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

afterAll(() => {
  sharedParser.dispose();
});

describe("Call graph precision: nested closures, Promise wrappers, object bags, singletons, and constructor fields", () => {
  it("traces transitive DB reads/writes across nested closures, Promise.all/.catch, wrappers, object bags, and injected class fields while ignoring dormant/test-only classes", async () => {
    const ws = makeTempDir("engine1-cg-precision-");

    writeFiles(ws, {
      "package.json": JSON.stringify({
        name: "cg-precision-fixture",
        version: "1.0.0",
        dependencies: {
          "@supabase/supabase-js": "2.49.1",
          next: "15.1.0",
        },
      }),
      "tsconfig.json": JSON.stringify({
        compilerOptions: {
          target: "ES2022",
          module: "ESNext",
          moduleResolution: "Bundler",
          baseUrl: ".",
          paths: { "@/*": ["src/*"] },
        },
      }),
      "src/lib/supabase.ts": [
        'import { createClient } from "@supabase/supabase-js";',
        "",
        'export const db = createClient(process.env.SUPABASE_URL || "", process.env.SUPABASE_KEY || "");',
      ].join("\n"),
      "src/lib/limiter.ts": [
        'import { db } from "./supabase";',
        "",
        "export interface RateLimiter {",
        "  check(key: string): Promise<void>;",
        "}",
        "",
        "export class PgLimiter implements RateLimiter {",
        "  async check(key: string): Promise<void> {",
        '    await db.from("pg_rate_limits").insert({ key });',
        "  }",
        "}",
        "",
        "export const defaultLimiter = new PgLimiter();",
      ].join("\n"),
      "src/lib/stores.ts": [
        'import { db } from "./supabase";',
        "",
        "export interface SeenStore {",
        "  markSeen(domain: string): Promise<void>;",
        "}",
        "",
        "export interface CacheStore {",
        "  get(k: string): Promise<unknown>;",
        "  set(k: string): Promise<void>;",
        "}",
        "",
        "export class PgSeenStore implements SeenStore {",
        "  async markSeen(domain: string): Promise<void> {",
        '    await db.from("pg_domain_seen").upsert({ domain });',
        "  }",
        "}",
        "",
        "export class PgCacheStore implements CacheStore {",
        "  async get(k: string): Promise<unknown> {",
        '    return db.from("pg_cache_items").select("*").eq("k", k);',
        "  }",
        "  async set(k: string): Promise<void> {",
        '    await db.from("pg_cache_items").upsert({ k });',
        "  }",
        "}",
        "",
        "export class DormantUnusedStore {",
        "  async writeAudit(): Promise<void> {",
        '    await db.from("pg_unused_guard").insert({ ok: true });',
        "  }",
        "}",
        "",
        "export class TestOnlyStore implements SeenStore {",
        "  async markSeen(domain: string): Promise<void> {",
        '    await db.from("pg_test_only_seen").upsert({ domain });',
        "  }",
        "}",
        "",
        "export class Coalescer {",
        "  private l1Store?: CacheStore;",
        "  constructor(opts: { l1Store?: CacheStore }) {",
        "    this.l1Store = opts.l1Store;",
        "  }",
        "  async fetch(k: string): Promise<void> {",
        "    await this.l1Store!.get(k);",
        "    await this.l1Store!.set(k);",
        "  }",
        "}",
        "",
        "export function createDefaultStores() {",
        "  return { cacheStore: new PgCacheStore() };",
        "}",
        "",
        "function createCoalescer() {",
        "  return new Coalescer({ l1Store: new PgCacheStore() });",
        "}",
        "",
        "export function getWarmCoalescer() {",
        "  return createCoalescer();",
        "}",
      ].join("\n"),
      "src/lib/pipeline.ts": [
        'import { defaultLimiter, type RateLimiter } from "./limiter";',
        'import { Coalescer, PgSeenStore, createDefaultStores, getWarmCoalescer, type SeenStore } from "./stores";',
        "",
        "async function processItem(item: string, opts: { seenStore?: SeenStore; coalescer?: Coalescer }) {",
        "  const { seenStore, coalescer } = opts;",
        "  if (seenStore) {",
        "    await seenStore.markSeen(item);",
        "  }",
        "  if (coalescer) {",
        "    await coalescer.fetch(item);",
        "  }",
        "}",
        "",
        "export async function runPipelineBatch(items: string[], extraOpts: { overrideLimiter?: RateLimiter } = {}) {",
        "  const limiter = extraOpts.overrideLimiter ? extraOpts.overrideLimiter : defaultLimiter;",
        '  await limiter.check("batch");',
        "",
        "  const seenStore = new PgSeenStore();",
        "  const [coalescer, stores] = await Promise.all([",
        "    Promise.resolve(getWarmCoalescer()).catch(() => null),",
        "    Promise.resolve(createDefaultStores()).finally(() => undefined),",
        "  ]);",
        "",
        "  async function runItemWithGuard(x: string): Promise<void> {",
        "    await processItem(x, { seenStore, coalescer: coalescer ?? undefined });",
        "    if (stores?.cacheStore) {",
        "      await stores.cacheStore.get(x);",
        "    }",
        "  }",
        "",
        "  const worker = async () => {",
        "    for (const item of items) {",
        "      await runItemWithGuard(item);",
        "    }",
        "  };",
        "",
        "  await Promise.all([worker()]);",
        "  return { processed: items.length };",
        "}",
      ].join("\n"),
      "src/app/api/pipeline/run/route.ts": [
        'import { NextResponse } from "next/server";',
        'import { runPipelineBatch } from "@/lib/pipeline";',
        "",
        "export async function POST(req: Request) {",
        "  const body = (await req.json()) as { items?: string[] };",
        "  const res = await runPipelineBatch(body.items ?? []);",
        "  return NextResponse.json(res);",
        "}",
      ].join("\n"),
      "tests/stores.test.ts": [
        'import { TestOnlyStore } from "../src/lib/stores";',
        "export function makeTestStore() {",
        "  return new TestOnlyStore();",
        "}",
      ].join("\n"),
    });

    const compiled = await compileCodebaseMap(ws, {
      codeParser: sharedParser,
      writeOutputs: false,
    });

    const route = compiled.map.entry_points.find(
      (ep) => ep.method === "POST" && ep.path === "/api/pipeline/run",
    );
    expect(route).toBeDefined();

    expect(route!.db_reads).toContain("supabase:pg_cache_items");
    expect(route!.db_writes).toContain("supabase:pg_rate_limits");
    expect(route!.db_writes).toContain("supabase:pg_domain_seen");
    expect(route!.db_writes).toContain("supabase:pg_cache_items");

    // Un-instantiated & test-only classes must NOT leak into runtime route traces
    expect(route!.db_writes).not.toContain("supabase:pg_unused_guard");
    expect(route!.db_writes).not.toContain("supabase:pg_test_only_seen");
  });
});
