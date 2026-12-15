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

describe("E1-05: Re-export route inheritance", () => {
  let codeParser: CodeParser;

  beforeAll(async () => {
    codeParser = await createCodeParser();
  });

  afterAll(() => {
    codeParser.dispose();
  });

  it("inherits target handler properties and sets reexport_of on fixtures/mini-app", async () => {
    const res = await compileCodebaseMap(MINI_APP_DIR, {
      codeParser,
      writeOutputs: false,
    });

    const invite = res.map.entry_points.find(
      (ep) => ep.method === "POST" && ep.path === "/api/auth/resend-invite",
    );
    const alias = res.map.entry_points.find(
      (ep) => ep.method === "POST" && ep.path === "/api/auth/resend-alias",
    );

    expect(invite).toBeDefined();
    expect(alias).toBeDefined();

    expect(alias!.reexport_of).toEqual({
      file: "src/app/api/auth/resend-invite/route.ts",
      export: "POST",
    });
    expect(alias!.handler_symbol_id).toBe(invite!.handler_symbol_id);
    expect(alias!.body_mode).toBe(invite!.body_mode);
    expect(alias!.db_reads).toEqual(invite!.db_reads);
    expect(alias!.db_writes).toEqual(invite!.db_writes);
    expect(alias!.guards).toEqual(invite!.guards);
    expect(alias!.validators).toEqual(invite!.validators);
    expect(alias!.traced_symbols).toEqual(invite!.traced_symbols);
    expect(alias!.has_multipart).toBe(invite!.has_multipart);
    expect(alias!.has_realtime).toBe(invite!.has_realtime);
  });

  it("resolves all 5 re-export forms, tsconfig paths, chains, export * non-HTTP exclusion, and cycles", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "e1-05-reexport-"));
    try {
      writeFixtureFiles(tmpDir, {
        "package.json": JSON.stringify({ name: "reexport-fixture", version: "1.0.0" }, null, 2),
        "tsconfig.json": JSON.stringify(
          {
            compilerOptions: {
              baseUrl: ".",
              paths: {
                "@/*": ["src/*"],
              },
            },
          },
          null,
          2,
        ),
        "src/lib/db.ts": `
import { createClient } from "@supabase/supabase-js";
export function recordAction(id: string) {
  const client = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
  return client.from("audit_items").insert({ id });
}
export function readAction(id: string) {
  const client = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_ANON_KEY!);
  return client.from("audit_items").select("*").eq("id", id);
}
`,
        "src/lib/non-http.ts": `
export function helperOnly() {
  return 42;
}
`,
        "src/lib/default-obj.ts": `
import { recordAction } from "@/lib/db";
async function removeHandler(req: Request) {
  const body = await req.json();
  await recordAction(body.id);
  return new Response("ok");
}
export default {
  DELETE: removeHandler,
};
`,
        // Defining route handler
        "src/app/api/base/route.ts": `
import { recordAction, readAction } from "@/lib/db";
import { requireUser } from "@/lib/auth";
export async function POST(req: Request) {
  await requireUser(req);
  const data = await req.json();
  await readAction(data.id);
  await recordAction(data.id);
  return new Response("created");
}
`,
        "src/lib/auth.ts": `
export async function requireUser(_req: Request) {
  return { id: "u1" };
}
`,
        // Form 1: export { POST } from tsconfig path alias
        "src/app/api/form1-tsconfig/route.ts": `export { POST } from "@/app/api/base/route";\n`,
        // Form 2: export { POST as GET } from ... (alias rename)
        "src/app/api/form2-rename/route.ts": `export { POST as GET } from "../base/route";\n`,
        // Form 3a: export * from ... (has POST)
        "src/app/api/form3-star/route.ts": `export * from "../base/route";\n`,
        // Form 3b: export * from non-HTTP module (should create 0 handlers)
        "src/app/api/form3-nohttp/route.ts": `export * from "@/lib/non-http";\n`,
        // Form 4: import { POST as P } from ...; export { P as POST };
        "src/app/api/form4-import-export/route.ts": `
import { POST as P } from "../base/route";
export { P as POST };
`,
        // Form 5a: import * as mod from ...; export const POST = mod.POST;
        "src/app/api/form5-member/route.ts": `
import * as baseMod from "../base/route";
export const POST = baseMod.POST;
`,
        // Form 5b: default-exported object member
        "src/app/api/form5-default-member/route.ts": `
import defMod from "@/lib/default-obj";
export const DELETE = defMod.DELETE;
`,
        // Chain of 2 re-exports: hop2 -> hop1 -> base
        "src/app/api/chain-hop1/route.ts": `export { POST as PATCH } from "../base/route";\n`,
        "src/app/api/chain-hop2/route.ts": `export { PATCH as PUT } from "../chain-hop1/route";\n`,
        // Direct cycle: cyc-a <-> cyc-b
        "src/app/api/cyc-a/route.ts": `export { POST } from "../cyc-b/route";\n`,
        "src/app/api/cyc-b/route.ts": `export { POST } from "../cyc-a/route";\n`,
        // Wildcard cycle: star-a <-> star-b
        "src/app/api/star-a/route.ts": `export * from "../star-b/route";\n`,
        "src/app/api/star-b/route.ts": `export * from "../star-a/route";\n`,
      });

      const res = await compileCodebaseMap(tmpDir, {
        codeParser,
        writeOutputs: false,
      });

      const base = res.map.entry_points.find(
        (ep) => ep.method === "POST" && ep.path === "/api/base",
      );
      expect(base).toBeDefined();
      expect(base!.reexport_of).toBeUndefined();
      expect(base!.body_mode).toBe("json");
      expect(base!.guards).toContain("requireUser");
      expect(base!.db_reads).toContain("supabase:audit_items");
      expect(base!.db_writes).toContain("supabase:audit_items");

      const checkInheritsBase = (method: string, routePath: string) => {
        const ep = res.map.entry_points.find(
          (e) => e.method === method && e.path === routePath,
        );
        expect(ep, `expected route ${method} ${routePath}`).toBeDefined();
        expect(ep!.reexport_of).toEqual({
          file: "src/app/api/base/route.ts",
          export: "POST",
        });
        expect(ep!.handler_symbol_id).toBe(base!.handler_symbol_id);
        expect(ep!.body_mode).toBe(base!.body_mode);
        expect(ep!.guards).toEqual(base!.guards);
        expect(ep!.db_reads).toEqual(base!.db_reads);
        expect(ep!.db_writes).toEqual(base!.db_writes);
        expect(ep!.traced_symbols).toEqual(base!.traced_symbols);
      };

      // Form 1 (tsconfig path alias)
      checkInheritsBase("POST", "/api/form1-tsconfig");
      // Form 2 (alias rename POST -> GET)
      checkInheritsBase("GET", "/api/form2-rename");
      // Form 3a (export * from base)
      checkInheritsBase("POST", "/api/form3-star");
      // Form 3b (export * from non-HTTP module -> NO handler created)
      const noHttpRoutes = res.map.entry_points.filter(
        (ep) => ep.path === "/api/form3-nohttp",
      );
      expect(noHttpRoutes).toHaveLength(0);
      // Form 4 (import { POST as P }; export { P as POST })
      checkInheritsBase("POST", "/api/form4-import-export");
      // Form 5a (export const POST = baseMod.POST)
      checkInheritsBase("POST", "/api/form5-member");
      // Form 5b (export const DELETE = defMod.DELETE)
      const delRoute = res.map.entry_points.find(
        (ep) => ep.method === "DELETE" && ep.path === "/api/form5-default-member",
      );
      expect(delRoute).toBeDefined();
      expect(delRoute!.reexport_of).toEqual({
        file: "src/lib/default-obj.ts",
        export: "DELETE",
      });
      expect(delRoute!.body_mode).toBe("json");
      expect(delRoute!.db_writes).toContain("supabase:audit_items");
      // Chain of 2 re-exports: chain-hop2 (PUT) -> chain-hop1 (PATCH) -> base (POST)
      checkInheritsBase("PATCH", "/api/chain-hop1");
      checkInheritsBase("PUT", "/api/chain-hop2");

      // Cycles terminate and emit warnings
      const cycleWarnings = (res.map.warnings ?? []).filter(
        (w) => w.code === "reexport_cycle",
      );
      expect(cycleWarnings.length).toBeGreaterThanOrEqual(2);

      // No double-counting of direct_db_operations across re-exporting files
      expect(res.map.direct_db_operations).toHaveLength(2);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
