import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import {
  compileCodebaseMap,
  createCodeParser,
  createEngine1McpServer,
  createWorkspaceJail,
  JailEscapeError,
  lintReportProse,
  MissingWorkspaceRootError,
  ProseLintError,
  resolveExplicitWorkspaceRoot,
  writeAtomicSafe,
  type JailFsOps,
} from "../src/index.js";

const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tempDirs: string[] = [];
const sharedParser = createCodeParser();

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

function createSampleWorkspace(prefix: string): string {
  const ws = makeTempDir(prefix);

  writeFile(
    path.join(ws, ".env"),
    "DATABASE_URL=postgres://user:SUPER_SECRET_PHASE5@db/prod\n",
  );
  writeFile(
    path.join(ws, "src", "deleted-dep.ts"),
    "export function readRecord() { return prisma.order.findMany(); }\ndeclare const prisma: any;\n",
  );
  writeFile(
    path.join(ws, "src", "consumer.ts"),
    [
      'import { Router } from "express";',
      'import { readRecord } from "./deleted-dep";',
      "export function requireAuth(req: any, res: any, next: any) { next(); }",
      // Deliberately name a function `fixOrder` to verify report wraps code identifiers in backticks
      "export async function fixOrder(req: any, res: any) {",
      "  const rows = await readRecord();",
      "  return res.json(rows);",
      "}",
      "const router = Router();",
      'router.post("/orders/fix", requireAuth, fixOrder);',
      "export default router;",
    ].join("\n"),
  );
  writeFile(
    path.join(ws, "src", "app.ts"),
    [
      'import express from "express";',
      'import consumerRouter from "./consumer";',
      "const app = express();",
      "app.use(express.json());",
      'app.use("/api/v1", consumerRouter);',
    ].join("\n"),
  );
  writeFile(
    path.join(ws, "migrations", "001.sql"),
    [
      "CREATE TABLE orders (id uuid PRIMARY KEY);",
      "ALTER TABLE orders ENABLE ROW LEVEL SECURITY;",
      "CREATE POLICY orders_rls ON orders FOR SELECT USING (true);",
    ].join("\n"),
  );

  return ws;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

afterAll(() => {
  sharedParser.dispose();
});

describe("Phase 5: Determinism, Zero-Suggestion Prose Lint & Safe Atomic Writes", () => {
  it("produces byte-for-byte identical structural-map.json and structural_hash across back-to-back runs", async () => {
    const ws = createSampleWorkspace("engine1-p5-det-");

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const bytes1 = fs.readFileSync(path.join(ws, ".secplan", "structural-map.json"));
    const report1 = fs.readFileSync(path.join(ws, ".secplan", "codebase-report.md"), "utf8");

    expect(run1.map.schema_version).toBe("1.0.0");
    expect(run1.map.structural_hash).toMatch(/^[0-9a-f]{32}$/);
    expect(bytes1.toString("utf8")).not.toContain("SUPER_SECRET_PHASE5");
    expect(report1).not.toContain("SUPER_SECRET_PHASE5");
    expect(() => lintReportProse(report1)).not.toThrow();

    // Run 2 back-to-back (incremental)
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const bytes2 = fs.readFileSync(path.join(ws, ".secplan", "structural-map.json"));
    const report2 = fs.readFileSync(path.join(ws, ".secplan", "codebase-report.md"), "utf8");

    expect(run2.map.structural_hash).toBe(run1.map.structural_hash);
    expect(Buffer.compare(bytes1, bytes2)).toBe(0);
    expect(report2).toBe(report1);

    // Run 3 fresh clean build after deleting `.secplan`
    fs.rmSync(path.join(ws, ".secplan"), { recursive: true, force: true });
    const run3 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const bytes3 = fs.readFileSync(path.join(ws, ".secplan", "structural-map.json"));

    expect(run3.map.structural_hash).toBe(run1.map.structural_hash);
    expect(Buffer.compare(bytes1, bytes3)).toBe(0);
  });

  it("lintReportProse allows 'prefix', 'fixture', '`fixOrder()`', and fenced code while rejecting 'missing auth' and 'should fix'", () => {
    expect(() =>
      lintReportProse(
        [
          "Route prefix is /api/v1.",
          "Observed fixture handler `fixOrder()` writing to table `orders`.",
          "```ts",
          "// should fix insecure missing vulnerable recommended",
          "```",
        ].join("\n"),
      ),
    ).not.toThrow();

    expect(() => lintReportProse("Detected missing auth on route.")).toThrow(
      ProseLintError,
    );
    expect(() => lintReportProse("You should fix this handler.")).toThrow(
      ProseLintError,
    );
    expect(() => lintReportProse("This endpoint is insecure.")).toThrow(
      ProseLintError,
    );
    expect(() => lintReportProse("Recommended mitigation applied.")).toThrow(
      ProseLintError,
    );
    expect(() => lintReportProse("Potentially vulnerable SQL call.")).toThrow(
      ProseLintError,
    );
  });

  it("refuses writes to a symlinked .secplan directory", async () => {
    const parent = makeTempDir("engine1-p5-symlink-");
    const ws = path.join(parent, "workspace");
    const outside = path.join(parent, "outside-secplan");
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(outside, { recursive: true });

    const secplanPath = path.join(ws, ".secplan");
    let fsOps: JailFsOps | undefined;
    try {
      fs.symlinkSync(
        outside,
        secplanPath,
        process.platform === "win32" ? "junction" : "dir",
      );
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== "EPERM" && code !== "EACCES") throw err;
      const norm = (p: string) =>
        process.platform === "win32" ? path.resolve(p).toLowerCase() : path.resolve(p);
      const secNorm = norm(secplanPath);
      fsOps = {
        realpathSync: (p) =>
          norm(p) === secNorm ? fs.realpathSync(outside) : fs.realpathSync(p),
        lstatSync: (p) =>
          norm(p) === secNorm
            ? {
                isSymbolicLink: () => true,
                isDirectory: () => false,
                isFile: () => false,
              }
            : fs.lstatSync(p),
        readlinkSync: (p) =>
          norm(p) === secNorm ? outside : fs.readlinkSync(p),
      };
    }

    const jail = createWorkspaceJail(ws, fsOps);

    expect(() =>
      writeAtomicSafe(jail, ".secplan/structural-map.json", "{}\n"),
    ).toThrow(JailEscapeError);
    await expect(
      compileCodebaseMap(jail, { codeParser: sharedParser }),
    ).rejects.toThrow(JailEscapeError);
  });
});

describe("Phase 5: Build Artifact & Executable dist/cli.js", () => {
  it("builds via npm run build with copied .scm assets and executes dist/cli.js cleanly", () => {
    const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
    const buildRes = spawnSync(npmCmd, ["run", "build"], {
      cwd: pkgRoot,
      encoding: "utf8",
      shell: process.platform === "win32",
    });
    expect(buildRes.status).toBe(0);

    const cliDist = path.join(pkgRoot, "dist", "cli.js");
    expect(fs.existsSync(cliDist)).toBe(true);
    for (const scm of [
      "typescript.scm",
      "tsx.scm",
      "javascript.scm",
      "python.scm",
      "go.scm",
    ]) {
      expect(fs.existsSync(path.join(pkgRoot, "dist", "queries", scm))).toBe(true);
    }

    const ws = createSampleWorkspace("engine1-p5-cli-");
    const runRes = spawnSync(process.execPath, [cliDist, ws], {
      cwd: os.tmpdir(), // deliberately run from a different cwd
      encoding: "utf8",
    });

    expect(runRes.status).toBe(0);
    const stdoutJson = JSON.parse(runRes.stdout.trim()) as {
      schema_version: string;
      structural_hash: string;
      entry_points: number;
    };
    expect(stdoutJson.schema_version).toBe("1.0.0");
    expect(stdoutJson.structural_hash).toMatch(/^[0-9a-f]{32}$/);
    expect(stdoutJson.entry_points).toBeGreaterThanOrEqual(1);
    expect(fs.existsSync(path.join(ws, ".secplan", "structural-map.json"))).toBe(true);
    expect(fs.existsSync(path.join(ws, ".secplan", "codebase-report.md"))).toBe(true);
  }, 60_000);
});

describe("Phase 5: Fixed-Root Read-Only MCP Server", () => {
  it("refuses to start without --root or SECPLAN_WORKSPACE_ROOT", () => {
    expect(() => resolveExplicitWorkspaceRoot([], {})).toThrow(
      MissingWorkspaceRootError,
    );
    expect(() => resolveExplicitWorkspaceRoot(["--root"], {})).toThrow(
      MissingWorkspaceRootError,
    );
    expect(
      resolveExplicitWorkspaceRoot(["--root", "/my/root"], {}),
    ).toBe("/my/root");
    expect(
      resolveExplicitWorkspaceRoot([], { SECPLAN_WORKSPACE_ROOT: "/env/root" }),
    ).toBe("/env/root");

    // Also verify built dist/mcp-server.js refuses startup with non-zero exit when no root given
    const mcpDist = path.join(pkgRoot, "dist", "mcp-server.js");
    if (fs.existsSync(mcpDist)) {
      const envWithoutRoot = { ...process.env };
      delete envWithoutRoot["SECPLAN_WORKSPACE_ROOT"];
      const res = spawnSync(process.execPath, [mcpDist], {
        env: envWithoutRoot,
        encoding: "utf8",
      });
      expect(res.status).toBe(1);
      expect(res.stderr).toContain("explicit workspace root");
    }
  });

  it("exposes 3 read-only jailed tools, resolves route_id, handles deleted files in get_reverse_dependents, and rejects escapes outside its fixed root", async () => {
    const parent = makeTempDir("engine1-p5-mcp-parent-");
    const ws = path.join(parent, "workspace");
    const evilSibling = path.join(parent, "workspace-evil");
    fs.mkdirSync(ws, { recursive: true });
    writeFile(path.join(evilSibling, "secret.txt"), "outside-secret\n");

    // Populate workspace inside parent/workspace
    writeFile(
      path.join(ws, "src", "deleted-dep.ts"),
      "export function readRecord() { return prisma.order.findMany(); }\ndeclare const prisma: any;\n",
    );
    writeFile(
      path.join(ws, "src", "consumer.ts"),
      [
        'import { Router } from "express";',
        'import { readRecord } from "./deleted-dep";',
        "export function requireAuth(req: any, res: any, next: any) { next(); }",
        "export async function fixOrder(req: any, res: any) { return res.json(await readRecord()); }",
        "const router = Router();",
        'router.post("/orders/fix", requireAuth, fixOrder);',
        "export default router;",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "src", "app.ts"),
      [
        'import express from "express";',
        'import consumerRouter from "./consumer";',
        "const app = express();",
        "app.use(express.json());",
        'app.use("/api/v1", consumerRouter);',
      ].join("\n"),
    );

    const instance = createEngine1McpServer(ws);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "phase5-test-client", version: "1.0.0" });

    await instance.server.connect(serverTransport);
    await client.connect(clientTransport);

    try {
      // 1. Verify exactly 3 read-only tools
      const toolsList = await client.listTools();
      const toolNames = toolsList.tools.map((t) => t.name).sort();
      expect(toolNames).toEqual([
        "get_entry_point",
        "get_reverse_dependents",
        "map_codebase",
      ]);
      for (const tool of toolsList.tools) {
        expect(tool.annotations?.readOnlyHint).toBe(true);
      }

      // 2. Call map_codebase()
      const mapCall = await client.callTool({
        name: "map_codebase",
        arguments: {},
      });
      expect(mapCall.isError).not.toBe(true);
      const mapText = (mapCall.content as Array<{ type: string; text: string }>)[0]!.text;
      const mapped = JSON.parse(mapText) as {
        schema_version: string;
        structural_hash: string;
        entry_points: Array<{ route_id: string }>;
      };
      expect(mapped.schema_version).toBe("1.0.0");
      expect(mapped.structural_hash).toMatch(/^[0-9a-f]{32}$/);

      // 3. Call get_entry_point({ route_id })
      const targetRouteId = "POST /api/v1/orders/fix::src/consumer.ts::fixOrder";
      const epCall = await client.callTool({
        name: "get_entry_point",
        arguments: { route_id: targetRouteId },
      });
      expect(epCall.isError).not.toBe(true);
      const epJson = JSON.parse(
        (epCall.content as Array<{ type: string; text: string }>)[0]!.text,
      ) as {
        found: boolean;
        entry_point: { route_id: string; guards: string[]; db_reads: string[] };
      };
      expect(epJson.found).toBe(true);
      expect(epJson.entry_point.route_id).toBe(targetRouteId);
      expect(epJson.entry_point.guards).toContain("requireAuth");
      expect(epJson.entry_point.db_reads).toEqual(["order"]);

      // 4. Delete src/deleted-dep.ts on disk and query get_reverse_dependents()
      fs.unlinkSync(path.join(ws, "src", "deleted-dep.ts"));
      const revCall = await client.callTool({
        name: "get_reverse_dependents",
        arguments: { file_paths: ["src/deleted-dep.ts"] },
      });
      expect(revCall.isError).not.toBe(true);
      const revJson = JSON.parse(
        (revCall.content as Array<{ type: string; text: string }>)[0]!.text,
      ) as { reverse_dependents: string[] };
      expect(revJson.reverse_dependents).toEqual(["src/app.ts", "src/consumer.ts"]);

      // 5. Reject escapes outside fixed root (`../workspace-evil/secret.txt` and `/`)
      for (const escapePath of ["../workspace-evil/secret.txt", "/"]) {
        // Direct handler throws JailEscapeError with code === "JAIL_ESCAPE"
        await expect(
          instance.handlers.getReverseDependents({ file_paths: [escapePath] }),
        ).rejects.toMatchObject({ code: "JAIL_ESCAPE" });

        // MCP protocol returns structured JAIL_ESCAPE error
        const escCall = await client.callTool({
          name: "get_reverse_dependents",
          arguments: { file_paths: [escapePath] },
        });
        expect(escCall.isError).toBe(true);
        const errJson = JSON.parse(
          (escCall.content as Array<{ type: string; text: string }>)[0]!.text,
        ) as { error: string };
        expect(errJson.error).toBe("JAIL_ESCAPE");
      }
    } finally {
      await client.close();
      await instance.server.close();
    }
  });
});
