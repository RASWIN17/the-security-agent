import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { compileCodebaseMap, createCodeParser, type CodeParser } from "../src/index.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..", "..");
const MINI_APP_DIR = path.join(REPO_ROOT, "fixtures", "mini-app");

function writeFixtureFiles(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
}

describe("E1-06: NDJSON / ReadableStream realtime detection & route_config", () => {
  let codeParser: CodeParser;

  beforeAll(async () => {
    codeParser = await createCodeParser();
  });

  afterAll(() => {
    codeParser.dispose();
  });

  it("detects NDJSON streaming, proxy_buffering_disabled, and route_config on fixtures/mini-app", async () => {
    const res = await compileCodebaseMap(MINI_APP_DIR, {
      codeParser,
      writeOutputs: false,
    });

    const streamEp = res.map.entry_points.find(
      (ep) => ep.method === "POST" && ep.path === "/api/stream/events",
    );
    expect(streamEp).toBeDefined();
    expect(streamEp!.has_realtime).toBe(true);
    expect(streamEp!.proxy_buffering_disabled).toBe(true);
    expect(streamEp!.route_config).toEqual({
      max_duration_s: 120,
      runtime: "nodejs",
      dynamic: "force-dynamic",
    });
    expect(streamEp!.realtime).toBeDefined();
    expect(streamEp!.realtime!.some((r) => r.kind === "ndjson")).toBe(true);
    expect(
      streamEp!.realtime!.some(
        (r) => r.content_type === "application/x-ndjson; charset=utf-8",
      ),
    ).toBe(true);

    // Plain JSON routes must remain false
    const profileEp = res.map.entry_points.find(
      (ep) => ep.method === "GET" && ep.path === "/api/profile",
    );
    expect(profileEp?.has_realtime).toBe(false);
    expect(profileEp?.realtime).toBeUndefined();
  });

  it("handles S1/S2/S3 positive patterns, transitive helpers, multi-handler isolation, re-exports, and all negatives", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "e1-06-realtime-"));
    try {
      writeFixtureFiles(tmpDir, {
        "package.json": JSON.stringify({ name: "realtime-fixture", version: "1.0.0" }, null, 2),
        "tsconfig.json": JSON.stringify(
          {
            compilerOptions: {
              baseUrl: ".",
              paths: { "@/*": ["src/*"] },
            },
          },
          null,
          2,
        ),
        // Transitive helper returning ReadableStream
        "src/lib/streamHelper.ts": `
export function buildChunkStream() {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      controller.close();
    },
  });
}
`,
        // S1 direct ReadableStream -> new Response + multi-handler isolation (GET plain JSON vs POST stream)
        "src/app/api/direct-stream/route.ts": `
export const maxDuration = 300;
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  return Response.json({ status: "ok" });
}

export async function POST() {
  return new Response(new ReadableStream({ start(c) { c.close(); } }));
}
`,
        // S1 TransformStream destructured readable -> NextResponse
        "src/app/api/transform-stream/route.ts": `
import { NextResponse } from "next/server";
export async function POST() {
  const { readable } = new TransformStream();
  return new NextResponse(readable);
}
`,
        // S1 transitive helper stream
        "src/app/api/helper-stream/route.ts": `
import { buildChunkStream } from "@/lib/streamHelper";
export async function POST() {
  const s = buildChunkStream();
  return new Response(s);
}
`,
        // S2 Headers constructor SSE
        "src/app/api/headers-sse/route.ts": `
export async function GET() {
  const h = new Headers({ "content-type": "text/event-stream; charset=utf-8" });
  return new Response("data: hi\\n\\n", { headers: h });
}
`,
        // S2 headers.set NDJSON + X-Accel-Buffering
        "src/app/api/headers-set-ndjson/route.ts": `
export async function POST() {
  const headers = new Headers();
  headers.set("Content-Type", "application/ndjson");
  headers.set("x-accel-buffering", "no");
  return new Response("", { headers });
}
`,
        // S2 jsonl / x-jsonlines / stream+json
        "src/app/api/jsonl/route.ts": `
export async function POST() {
  return new Response("", { headers: { "Content-Type": "application/jsonl" } });
}
`,
        "src/app/api/stream-json/route.ts": `
export async function POST() {
  return new Response("", { headers: { "content-type": "application/stream+json" } });
}
`,
        // Re-exported streaming route
        "src/app/api/reexport-stream/route.ts": `
export { POST } from "../direct-stream/route";
`,
        // NEGATIVE 1: stream consumer only (fetch().body.getReader() + checking contentType.includes("application/x-ndjson"))
        "src/app/api/neg-consumer/route.ts": `
export async function POST() {
  const res = await fetch("https://example.com/feed");
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/x-ndjson") && res.body) {
    const reader = res.body.getReader();
    await reader.read();
  }
  return Response.json({ done: true });
}
`,
        // NEGATIVE 2: ReadableStream used only as a TypeScript type
        "src/app/api/neg-type-only/route.ts": `
function inspectType(input: ReadableStream<Uint8Array> | null): boolean {
  return input !== null;
}
export async function GET() {
  return Response.json({ ok: inspectType(null) });
}
`,
        // NEGATIVE 3: ReadableStream created but never passed to Response or returned
        "src/app/api/neg-unused/route.ts": `
export async function POST() {
  const scratch = new ReadableStream({ start(c) { c.close(); } });
  void scratch;
  return Response.json({ ok: true });
}
`,
        // NEGATIVE 4: plain JSON route with maxDuration = 60
        "src/app/api/neg-plain/route.ts": `
export const maxDuration = 60;
export async function POST() {
  return Response.json({ ok: true });
}
`,
      });

      const res = await compileCodebaseMap(tmpDir, {
        codeParser,
        writeOutputs: false,
      });

      const byKey = new Map(
        res.map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]),
      );

      // Multi-handler isolation
      expect(byKey.get("GET /api/direct-stream")?.has_realtime).toBe(false);
      expect(byKey.get("POST /api/direct-stream")?.has_realtime).toBe(true);
      expect(
        byKey.get("POST /api/direct-stream")?.realtime?.some((r) => r.kind === "readable_stream"),
      ).toBe(true);
      expect(byKey.get("POST /api/direct-stream")?.route_config).toEqual({
        max_duration_s: 300,
        runtime: "nodejs",
        dynamic: "force-dynamic",
      });

      // TransformStream
      expect(byKey.get("POST /api/transform-stream")?.has_realtime).toBe(true);
      expect(
        byKey.get("POST /api/transform-stream")?.realtime?.some((r) => r.kind === "readable_stream"),
      ).toBe(true);

      // Transitive helper
      const helperEp = byKey.get("POST /api/helper-stream");
      expect(helperEp?.has_realtime).toBe(true);
      expect(
        helperEp?.realtime?.some(
          (r) => r.kind === "readable_stream" && r.file === "src/lib/streamHelper.ts",
        ),
      ).toBe(true);

      // Headers constructor SSE
      const sseEp = byKey.get("GET /api/headers-sse");
      expect(sseEp?.has_realtime).toBe(true);
      expect(sseEp?.realtime?.some((r) => r.kind === "sse")).toBe(true);

      // headers.set NDJSON + X-Accel-Buffering
      const setNdjson = byKey.get("POST /api/headers-set-ndjson");
      expect(setNdjson?.has_realtime).toBe(true);
      expect(setNdjson?.proxy_buffering_disabled).toBe(true);
      expect(setNdjson?.realtime?.some((r) => r.kind === "ndjson")).toBe(true);

      // jsonl & stream+json
      expect(byKey.get("POST /api/jsonl")?.has_realtime).toBe(true);
      expect(byKey.get("POST /api/jsonl")?.realtime?.[0]?.kind).toBe("ndjson");
      expect(byKey.get("POST /api/stream-json")?.has_realtime).toBe(true);
      expect(byKey.get("POST /api/stream-json")?.realtime?.[0]?.kind).toBe("ndjson");

      // Re-exported streaming route inherits realtime & route_config
      const reexportEp = byKey.get("POST /api/reexport-stream");
      expect(reexportEp?.has_realtime).toBe(true);
      expect(reexportEp?.route_config).toEqual({
        max_duration_s: 300,
        runtime: "nodejs",
        dynamic: "force-dynamic",
      });

      // ALL 4 NEGATIVES MUST STAY FALSE
      expect(byKey.get("POST /api/neg-consumer")?.has_realtime).toBe(false);
      expect(byKey.get("GET /api/neg-type-only")?.has_realtime).toBe(false);
      expect(byKey.get("POST /api/neg-unused")?.has_realtime).toBe(false);
      expect(byKey.get("POST /api/neg-plain")?.has_realtime).toBe(false);
      expect(byKey.get("POST /api/neg-plain")?.route_config).toEqual({
        max_duration_s: 60,
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
