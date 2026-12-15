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

describe("E1-08: Custom auth guards (builtin, config, and deterministic AST inference)", () => {
  let codeParser: CodeParser;

  beforeAll(async () => {
    codeParser = await createCodeParser();
  });

  afterAll(() => {
    codeParser.dispose();
  });

  it("infers requireBearer (api_key_bearer) and checkCronAuth (secret_bearer) on fixtures/mini-app WITHOUT any config", async () => {
    const res = await compileCodebaseMap(MINI_APP_DIR, {
      codeParser,
      writeOutputs: false,
    });

    const itemsEp = res.map.entry_points.find(
      (ep) => ep.method === "POST" && ep.path === "/api/items",
    );
    expect(itemsEp).toBeDefined();
    expect(itemsEp!.guards).toContain("requireBearer");
    expect(itemsEp!.guard_details).toContainEqual({
      name: "requireBearer",
      guard_source: "inferred",
      guard_kind: "api_key_bearer",
    });

    const cronEp = res.map.entry_points.find(
      (ep) => ep.method === "GET" && ep.path === "/api/cron/prune",
    );
    expect(cronEp).toBeDefined();
    expect(cronEp!.guards).toContain("checkCronAuth");
    expect(cronEp!.guard_details).toContainEqual({
      name: "checkCronAuth",
      guard_source: "inferred",
      guard_kind: "secret_bearer",
    });

    // Runner and public catalog must remain unguarded
    const runnerEp = res.map.entry_points.find(
      (ep) => ep.method === "POST" && ep.path === "/api/runner/exec",
    );
    expect(runnerEp?.guards).toEqual([]);

    const catalogEp = res.map.entry_points.find(
      (ep) => ep.method === "GET" && ep.path === "/api/catalog/public",
    );
    expect(catalogEp?.guards).toEqual([]);
  });

  it("supports authoritative config auth_guards, session/jwt/env inference, and rejects all negatives", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "e1-08-guards-"));
    try {
      writeFixtureFiles(tmpDir, {
        "package.json": JSON.stringify({ name: "guards-fixture", version: "1.0.0" }, null, 2),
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
        "src/lib/security.ts": `
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { createClient } from "@supabase/supabase-js";

export function verifySharedSecret(req: Request): boolean {
  const expected = process.env.INTERNAL_SECRET || "";
  const hdr = req.headers.get("authorization") || "";
  if (!hdr.startsWith("Bearer ")) return false;
  const tok = hdr.slice(7);
  return crypto.timingSafeEqual(Buffer.from(tok), Buffer.from(expected));
}

export function verifyJwtHeader(req: Request): { ok: boolean } {
  const hdr = req.headers.get("authorization") || "";
  if (!hdr.startsWith("Bearer ")) return { ok: false };
  try {
    jwt.verify(hdr.slice(7), process.env.JWT_PUBLIC_KEY!);
    return { ok: true };
  } catch {
    return { ok: false };
  }
}

export async function checkCookieSession(req: Request) {
  const cookie = req.headers.get("cookie") || "";
  const sb = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);
  const { data } = await sb.auth.getUser(cookie);
  return data.user;
}

export function customPolicyGate(_req: Request): boolean {
  return true;
}

// NEGATIVE 1: reads/formats header without verifying
export function extractBearerFormat(req: Request): string | null {
  const hdr = req.headers.get("authorization");
  if (!hdr || !hdr.startsWith("Bearer ")) return null;
  return hdr.slice(7).trim();
}

// NEGATIVE 2: input validator returning 400
export function validateBodyShape(body: any): boolean {
  return Boolean(body && typeof body.name === "string");
}

// NEGATIVE 3: verifies secret, but route never gates a 401/403 response on it
export function auditSecretPresence(req: Request): boolean {
  const hdr = req.headers.get("authorization") || "";
  return hdr === process.env.INTERNAL_SECRET;
}

export function forbidden() {
  return new Response("Forbidden", { status: 403 });
}
`,
        // Positive 1: config overrides inferred guard_source -> "config"
        "src/app/api/secret/route.ts": `
import { verifySharedSecret, forbidden } from "@/lib/security";
export async function POST(req: Request) {
  if (!verifySharedSecret(req)) {
    return forbidden();
  }
  return Response.json({ ok: true });
}
`,
        // Positive 2: inferred JWT bearer (result-property check !res.ok + literal 401)
        "src/app/api/jwt-api/route.ts": `
import { verifyJwtHeader } from "@/lib/security";
export async function GET(req: Request) {
  const res = verifyJwtHeader(req);
  if (!res.ok) {
    return Response.json({ err: "denied" }, { status: 401 });
  }
  return Response.json({ ok: true });
}
`,
        // Positive 3: inferred cookie + getUser session guard (const x = await F(); if (!x) return 401)
        "src/app/api/session-check/route.ts": `
import { checkCookieSession } from "@/lib/security";
export async function GET(req: Request) {
  const user = await checkCookieSession(req);
  if (!user) {
    return new Response("no session", { status: 401 });
  }
  return Response.json({ user });
}
`,
        // Positive 4: config-only custom guard (no crypto/DB inside body, authoritative via config)
        "src/app/api/config-only/route.ts": `
import { customPolicyGate } from "@/lib/security";
export async function POST(req: Request) {
  if (!customPolicyGate(req)) {
    return new Response("no", { status: 403 });
  }
  return Response.json({ ok: true });
}
`,
        // NEGATIVE 1: header reader only (even if gating 401, no verification signal)
        "src/app/api/neg-header-only/route.ts": `
import { extractBearerFormat } from "@/lib/security";
export async function GET(req: Request) {
  const tok = extractBearerFormat(req);
  if (!tok) {
    return new Response("missing header", { status: 401 });
  }
  return Response.json({ tok });
}
`,
        // NEGATIVE 2: validator returning 400
        "src/app/api/neg-validator-400/route.ts": `
import { validateBodyShape } from "@/lib/security";
export async function POST(req: Request) {
  const body = await req.json();
  if (!validateBodyShape(body)) {
    return new Response("bad request", { status: 400 });
  }
  return Response.json({ ok: true });
}
`,
        // NEGATIVE 3: non-gating verification call
        "src/app/api/neg-non-gating/route.ts": `
import { auditSecretPresence } from "@/lib/security";
export async function GET(req: Request) {
  const present = auditSecretPresence(req);
  return Response.json({ present });
}
`,
      });

      const res = await compileCodebaseMap(tmpDir, {
        codeParser,
        writeOutputs: false,
        config: {
          auth_guards: [
            { name: "verifySharedSecret", kind: "secret_bearer" },
            { name: "customPolicyGate", kind: "api_key_bearer" },
          ],
        },
      });

      const byKey = new Map(
        res.map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]),
      );

      // Config overrides source -> "config"
      expect(byKey.get("POST /api/secret")?.guards).toContain("verifySharedSecret");
      expect(byKey.get("POST /api/secret")?.guard_details).toContainEqual({
        name: "verifySharedSecret",
        guard_source: "config",
        guard_kind: "secret_bearer",
      });

      // Inferred JWT bearer
      expect(byKey.get("GET /api/jwt-api")?.guards).toContain("verifyJwtHeader");
      expect(byKey.get("GET /api/jwt-api")?.guard_details).toContainEqual({
        name: "verifyJwtHeader",
        guard_source: "inferred",
        guard_kind: "api_key_bearer",
      });

      // Inferred cookie/getUser session
      expect(byKey.get("GET /api/session-check")?.guards).toContain("checkCookieSession");
      expect(byKey.get("GET /api/session-check")?.guard_details).toContainEqual({
        name: "checkCookieSession",
        guard_source: "inferred",
        guard_kind: "session",
      });

      // Config-only custom guard
      expect(byKey.get("POST /api/config-only")?.guards).toContain("customPolicyGate");
      expect(byKey.get("POST /api/config-only")?.guard_details).toContainEqual({
        name: "customPolicyGate",
        guard_source: "config",
        guard_kind: "api_key_bearer",
      });

      // ALL 3 NEGATIVES MUST HAVE ZERO GUARDS
      expect(byKey.get("GET /api/neg-header-only")?.guards).toEqual([]);
      expect(byKey.get("POST /api/neg-validator-400")?.guards).toEqual([]);
      expect(byKey.get("GET /api/neg-non-gating")?.guards).toEqual([]);

      // Also test WITHOUT config: verifySharedSecret must STILL be inferred as secret_bearer
      const resNoCfg = await compileCodebaseMap(tmpDir, {
        codeParser,
        writeOutputs: false,
      });
      const secretNoCfg = resNoCfg.map.entry_points.find(
        (ep) => ep.method === "POST" && ep.path === "/api/secret",
      );
      expect(secretNoCfg?.guards).toContain("verifySharedSecret");
      expect(secretNoCfg?.guard_details).toContainEqual({
        name: "verifySharedSecret",
        guard_source: "inferred",
        guard_kind: "secret_bearer",
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
