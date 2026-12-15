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

describe("E1-12: Request-body-only body_mode and body_modes[]", () => {
  let codeParser: CodeParser;

  beforeAll(async () => {
    codeParser = await createCodeParser();
  });

  afterAll(() => {
    codeParser.dispose();
  });

  it("reports body_mode 'none' for NextResponse.json-only routes and 'json' for req.json() routes on fixtures/mini-app", async () => {
    const res = await compileCodebaseMap(MINI_APP_DIR, {
      codeParser,
      writeOutputs: false,
    });

    const byKey = new Map(
      res.map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]),
    );

    // Routes that only serialize NextResponse.json without reading request body
    expect(byKey.get("GET /api/profile")?.body_mode).toBe("none");
    expect(byKey.get("GET /api/profile")?.body_modes).toEqual([]);
    expect(byKey.get("POST /api/auth/signout")?.body_mode).toBe("none");
    expect(byKey.get("POST /api/auth/signout")?.body_modes).toEqual([]);
    expect(byKey.get("GET /api/catalog/public")?.body_mode).toBe("none");
    expect(byKey.get("GET /api/cron/prune")?.body_mode).toBe("none");

    // Routes that actually call req.json()
    expect(byKey.get("POST /api/items")?.body_mode).toBe("json");
    expect(byKey.get("POST /api/items")?.body_modes).toEqual(["json"]);
    expect(byKey.get("POST /api/auth/signin")?.body_mode).toBe("json");
    expect(byKey.get("POST /api/auth/resend-invite")?.body_mode).toBe("json");
    expect(byKey.get("POST /api/auth/resend-alias")?.body_mode).toBe("json");
    expect(byKey.get("POST /api/auth/resend-alias")?.body_modes).toEqual(["json"]);
  });

  it("handles aliases, transitive helpers, all 5 body modes, priority order, and excludes fetch().json() / Response.json() / searchParams", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "e1-12-body-mode-"));
    try {
      writeFixtureFiles(tmpDir, {
        "package.json": JSON.stringify({ name: "body-mode-fixture", version: "1.0.0" }, null, 2),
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
        "src/lib/bodyHelpers.ts": `
export async function readJsonHelper(incoming: Request) {
  return incoming.json();
}

export async function readStreamOrTextHelper(flag: boolean, r: Request) {
  if (flag && r.body) {
    const reader = r.body.getReader();
    await reader.read();
    return "";
  }
  return r.text();
}

export async function readFormAndBinaryHelper(req: Request) {
  if (req.headers.get("content-type")?.includes("multipart")) {
    return req.formData();
  }
  return req.arrayBuffer();
}
`,
        // Alias `const r = request; await r.json()`
        "src/app/api/alias-json/route.ts": `
export async function POST(request: Request) {
  const r = request;
  const payload = await r.json();
  return Response.json(payload);
}
`,
        // Transitive helper reading req.json()
        "src/app/api/helper-json/route.ts": `
import { readJsonHelper } from "@/lib/bodyHelpers";
export async function POST(req: Request) {
  const data = await readJsonHelper(req);
  return Response.json({ data });
}
`,
        // Transitive helper reading stream + text (arg index 1) -> body_modes: ["stream", "text"], body_mode: "text"
        "src/app/api/helper-stream-text/route.ts": `
import { readStreamOrTextHelper } from "@/lib/bodyHelpers";
export async function POST(req: Request) {
  const raw = await readStreamOrTextHelper(true, req);
  return Response.json({ raw });
}
`,
        // Transitive helper reading form + binary -> priority form > binary
        "src/app/api/helper-form-binary/route.ts": `
import { readFormAndBinaryHelper } from "@/lib/bodyHelpers";
export async function POST(req: Request) {
  await readFormAndBinaryHelper(req);
  return Response.json({ ok: true });
}
`,
        // Direct blob() -> binary, and bytes() -> binary
        "src/app/api/binary-blob/route.ts": `
export async function POST(req: Request) {
  const b = await req.blob();
  return Response.json({ size: b.size });
}
`,
        // Direct stream-only via req.body.getReader()
        "src/app/api/stream-only/route.ts": `
export async function POST(req: Request) {
  const reader = req.body?.getReader();
  if (reader) await reader.read();
  return Response.json({ ok: true });
}
`,
        // Priority test: json + text + stream -> body_mode "json", body_modes ["json", "stream", "text"]
        "src/app/api/multi-priority/route.ts": `
export async function POST(req: Request) {
  const c1 = req.clone();
  await c1.text();
  if (req.body) {
    const reader = req.body.getReader();
    await reader.read();
  }
  const j = await req.json();
  return Response.json(j);
}
`,
        // NEGATIVE: NextResponse.json, Response.json, fetch().json(), and new URL(req.url).searchParams -> MUST be "none"
        "src/app/api/neg-no-body-read/route.ts": `
import { NextRequest, NextResponse } from "next/server";
export async function GET(req: NextRequest) {
  const url = new URL(req.url);
  const q = url.searchParams.get("q");
  const upstream = await fetch("https://example.com/data?q=" + q);
  const remoteJson = await upstream.json();
  return NextResponse.json({ remoteJson });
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

      expect(byKey.get("POST /api/alias-json")?.body_mode).toBe("json");
      expect(byKey.get("POST /api/alias-json")?.body_modes).toEqual(["json"]);

      expect(byKey.get("POST /api/helper-json")?.body_mode).toBe("json");
      expect(byKey.get("POST /api/helper-json")?.body_modes).toEqual(["json"]);

      expect(byKey.get("POST /api/helper-stream-text")?.body_mode).toBe("text");
      expect(byKey.get("POST /api/helper-stream-text")?.body_modes).toEqual([
        "stream",
        "text",
      ]);

      expect(byKey.get("POST /api/helper-form-binary")?.body_mode).toBe("form");
      expect(byKey.get("POST /api/helper-form-binary")?.body_modes).toEqual([
        "binary",
        "form",
      ]);

      expect(byKey.get("POST /api/binary-blob")?.body_mode).toBe("binary");
      expect(byKey.get("POST /api/binary-blob")?.body_modes).toEqual(["binary"]);

      expect(byKey.get("POST /api/stream-only")?.body_mode).toBe("stream");
      expect(byKey.get("POST /api/stream-only")?.body_modes).toEqual(["stream"]);

      expect(byKey.get("POST /api/multi-priority")?.body_mode).toBe("json");
      expect(byKey.get("POST /api/multi-priority")?.body_modes).toEqual([
        "json",
        "stream",
        "text",
      ]);

      // Negative MUST be "none" / []
      expect(byKey.get("GET /api/neg-no-body-read")?.body_mode).toBe("none");
      expect(byKey.get("GET /api/neg-no-body-read")?.body_modes).toEqual([]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
