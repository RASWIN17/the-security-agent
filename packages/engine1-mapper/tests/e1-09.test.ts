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

describe("E1-09: Supabase Auth SDK call tracking (auth_sdk_calls[])", () => {
  let codeParser: CodeParser;

  beforeAll(async () => {
    codeParser = await createCodeParser();
  });

  afterAll(() => {
    codeParser.dispose();
  });

  it("records signInWithPassword, signOut, resetPasswordForEmail, resend (and re-export inheritance) on fixtures/mini-app, with auth_sdk_calls: [] on non-auth routes", async () => {
    const res = await compileCodebaseMap(MINI_APP_DIR, {
      codeParser,
      writeOutputs: false,
    });

    const byKey = new Map(
      res.map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]),
    );

    // Every single entry point must have auth_sdk_calls array defined
    for (const ep of res.map.entry_points) {
      expect(Array.isArray(ep.auth_sdk_calls)).toBe(true);
    }

    const signin = byKey.get("POST /api/auth/signin");
    expect(signin?.auth_sdk_calls).toContainEqual(
      expect.objectContaining({
        method: "signInWithPassword",
        receiver_origin: "tracked_client",
        file: "src/app/api/auth/signin/route.ts",
        line: 11,
        affects: ["auth.users", "auth.sessions"],
      }),
    );
    // Kept out of db_reads / db_writes
    expect(signin?.db_reads).toEqual([]);
    expect(signin?.db_writes).toEqual([]);

    const signout = byKey.get("POST /api/auth/signout");
    expect(signout?.auth_sdk_calls).toContainEqual(
      expect.objectContaining({
        method: "signOut",
        receiver_origin: "tracked_client",
        file: "src/app/api/auth/signout/route.ts",
        line: 10,
      }),
    );

    const recover = byKey.get("POST /api/auth/recover");
    expect(recover?.auth_sdk_calls).toContainEqual(
      expect.objectContaining({
        method: "resetPasswordForEmail",
        receiver_origin: "tracked_client",
        file: "src/app/api/auth/recover/route.ts",
        line: 11,
      }),
    );

    const resendInvite = byKey.get("POST /api/auth/resend-invite");
    expect(resendInvite?.auth_sdk_calls).toContainEqual(
      expect.objectContaining({
        method: "resend",
        receiver_origin: "tracked_client",
        file: "src/app/api/auth/resend-invite/route.ts",
        line: 13,
      }),
    );

    // Re-export alias inherits auth_sdk_calls from resend-invite
    const resendAlias = byKey.get("POST /api/auth/resend-alias");
    expect(resendAlias?.auth_sdk_calls).toEqual(resendInvite?.auth_sdk_calls);

    // Non-auth route has empty array
    const catalog = byKey.get("GET /api/catalog/public");
    expect(catalog?.auth_sdk_calls).toEqual([]);
  });

  it("tracks static, dynamic, helper-returned, admin.*, and name_heuristic receivers while ignoring untracked non-matching receivers", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "e1-09-auth-sdk-"));
    try {
      writeFixtureFiles(tmpDir, {
        "package.json": JSON.stringify({ name: "auth-sdk-fixture", version: "1.0.0" }, null, 2),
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
        "src/lib/adminClient.ts": `
import { createClient } from "@supabase/supabase-js";
export function getAdminClient() {
  return createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
}
`,
        // Helper-returned client + admin.* methods
        "src/app/api/admin-link/route.ts": `
import { getAdminClient } from "@/lib/adminClient";
export async function POST(req: Request) {
  const admin = getAdminClient();
  await admin.auth.admin.generateLink({ type: "recovery", email: "a@b.com" });
  await admin.auth.admin.updateUserById("u1", { email_confirm: true });
  return Response.json({ ok: true });
}
`,
        // Dynamic import client + exchangeCodeForSession & verifyOtp
        "src/app/api/dyn-callback/route.ts": `
export async function GET(req: Request) {
  const { createClient } = await import("@supabase/supabase-js");
  const sbDyn = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);
  await sbDyn.auth.exchangeCodeForSession("code123");
  await sbDyn.auth.verifyOtp({ type: "email", token_hash: "tok" });
  return Response.json({ ok: true });
}
`,
        // Last-resort name_heuristic receiver vs non-matching untracked receiver (`foo.auth.signOut()`)
        "src/app/api/heuristic/route.ts": `
declare const supabase: any;
declare const foo: any;
export async function POST() {
  await supabase.auth.signInWithOtp({ email: "a@b.com" });
  await foo.auth.signOut();
  return Response.json({ ok: true });
}
`,
        // Untracked non-matching receiver only -> auth_sdk_calls: []
        "src/app/api/unrelated/route.ts": `
declare const foo: any;
export async function POST() {
  await foo.auth.signOut();
  await foo.auth.getUser();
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

      // Helper-returned admin.* calls
      const adminCalls = byKey.get("POST /api/admin-link")?.auth_sdk_calls ?? [];
      expect(adminCalls).toHaveLength(2);
      expect(adminCalls).toContainEqual(
        expect.objectContaining({
          method: "admin.generateLink",
          receiver_origin: "helper_client",
          file: "src/app/api/admin-link/route.ts",
          line: 5,
        }),
      );
      expect(adminCalls).toContainEqual(
        expect.objectContaining({
          method: "admin.updateUserById",
          receiver_origin: "helper_client",
          file: "src/app/api/admin-link/route.ts",
          line: 6,
        }),
      );

      // Dynamic import tracked client
      const dynCalls = byKey.get("GET /api/dyn-callback")?.auth_sdk_calls ?? [];
      expect(dynCalls).toHaveLength(2);
      expect(dynCalls).toContainEqual(
        expect.objectContaining({
          method: "exchangeCodeForSession",
          receiver_origin: "tracked_client",
        }),
      );
      expect(dynCalls).toContainEqual(
        expect.objectContaining({
          method: "verifyOtp",
          receiver_origin: "tracked_client",
        }),
      );

      // Name heuristic matches `supabase` ONLY, NOT `foo`
      const heurCalls = byKey.get("POST /api/heuristic")?.auth_sdk_calls ?? [];
      expect(heurCalls).toHaveLength(1);
      expect(heurCalls[0]).toMatchObject({
        method: "signInWithOtp",
        receiver_origin: "name_heuristic",
      });

      // Unrelated `foo.auth.signOut()` is NOT recorded
      expect(byKey.get("POST /api/unrelated")?.auth_sdk_calls).toEqual([]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
