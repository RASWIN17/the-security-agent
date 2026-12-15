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

describe("E1-07: OS command (child_process / execa / cross-spawn / shelljs) sink extractor", () => {
  let codeParser: CodeParser;

  beforeAll(async () => {
    codeParser = await createCodeParser();
  });

  afterAll(() => {
    codeParser.dispose();
  });

  it("extracts spawn with conditional shell on fixtures/mini-app /api/runner/exec", async () => {
    const res = await compileCodebaseMap(MINI_APP_DIR, {
      codeParser,
      writeOutputs: false,
    });

    const runnerEp = res.map.entry_points.find(
      (ep) => ep.method === "POST" && ep.path === "/api/runner/exec",
    );
    expect(runnerEp).toBeDefined();
    expect(runnerEp!.os_command_calls).toBeDefined();
    expect(runnerEp!.os_command_calls).toHaveLength(1);
    expect(runnerEp!.os_command_calls![0]).toMatchObject({
      api: "spawn",
      file: "src/app/api/runner/exec/route.ts",
      line: 6,
      command: "python3",
      command_dynamic: false,
      args_dynamic: true,
      shell: "conditional",
      shell_expr: 'process.platform === "win32"',
      implicit_shell: false,
    });

    // Unrelated routes must NOT have os_command_calls
    const profileEp = res.map.entry_points.find(
      (ep) => ep.method === "GET" && ep.path === "/api/profile",
    );
    expect(profileEp?.os_command_calls).toBeUndefined();
  });

  it("handles all 6 module binding forms, canonical API names, transitive routes, execa/cross-spawn/shelljs, custom config modules, and dynamic command/shell options", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "e1-07-oscmd-"));
    try {
      writeFixtureFiles(tmpDir, {
        "package.json": JSON.stringify({ name: "oscmd-fixture", version: "1.0.0" }, null, 2),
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
        // Helper with multiple binding forms + dynamic command + transitive propagation
        "src/lib/runnerHelper.ts": `
import cpDefault from "child_process";
import * as cpNs from "node:child_process";
import { spawn as sp, execSync as runSync } from "node:child_process";
import execa from "execa";
import crossSpawn from "cross-spawn";
import shell from "shelljs";

export function runDefaultExec(cmd: string) {
  return cpDefault.exec(cmd);
}

export function runAliasedSpawn(arg: string) {
  return sp("git", ["status", arg], { shell: false });
}

export function runNamespaceExecFile() {
  return cpNs.execFileSync("ls", ["-la"], { shell: true });
}

export function runImplicitSync() {
  return runSync("echo hello");
}

export function runAltLibraries(task: string) {
  execa("node", ["script.js", task]);
  crossSpawn("npm", ["run", "build"]);
  shell.exec("whoami");
}
`,
        // CommonJS require forms & dynamic import forms
        "src/lib/cjsAndDyn.ts": `
const { fork: forkProc } = require("child_process");

export async function runDynamicAndRequire(target: string) {
  forkProc("./worker.js", [target]);
  require("child_process").spawnSync("cat", ["README.md"]);
  const dynCp = await import("node:child_process");
  dynCp.spawn(target, [], { shell: process.env.USE_SHELL === "1" });
}
`,
        // Custom config module
        "src/lib/customCmd.ts": `
import runCustom from "custom-proc-runner";
export function runConfigured() {
  return runCustom("tool", ["--flag"]);
}
`,
        // Non-sink file with RegExp.exec (MUST NOT false-positive!)
        "src/lib/regexOnly.ts": `
export function parseText(input: string) {
  return /foo/.exec(input);
}
`,
        // Route 1: calls runnerHelper transitively (POST only; GET is clean)
        "src/app/api/jobs/route.ts": `
import {
  runDefaultExec,
  runAliasedSpawn,
  runNamespaceExecFile,
  runImplicitSync,
  runAltLibraries,
} from "@/lib/runnerHelper";
import { parseText } from "@/lib/regexOnly";

export async function GET() {
  return Response.json({ parsed: parseText("foo") });
}

export async function POST(req: Request) {
  const body = await req.json();
  runDefaultExec(body.cmd);
  runAliasedSpawn(body.arg);
  runNamespaceExecFile();
  runImplicitSync();
  runAltLibraries(body.task);
  return Response.json({ ok: true });
}
`,
        // Route 2: CJS + dynamic import + custom config module
        "src/app/api/dyn/route.ts": `
import { runDynamicAndRequire } from "@/lib/cjsAndDyn";
import { runConfigured } from "@/lib/customCmd";

export async function POST(req: Request) {
  const body = await req.json();
  await runDynamicAndRequire(body.target);
  runConfigured();
  return Response.json({ ok: true });
}
`,
      });

      const res = await compileCodebaseMap(tmpDir, {
        codeParser,
        writeOutputs: false,
        config: {
          os_command_modules: [
            "child_process",
            "node:child_process",
            "execa",
            "cross-spawn",
            "shelljs",
            "custom-proc-runner",
          ],
        },
      });

      const byKey = new Map(
        res.map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]),
      );

      // GET /api/jobs calls only RegExp.exec -> zero os_command_calls
      expect(byKey.get("GET /api/jobs")?.os_command_calls).toBeUndefined();

      // POST /api/jobs inherits all 7 calls transitively from src/lib/runnerHelper.ts
      const jobsCalls = byKey.get("POST /api/jobs")?.os_command_calls ?? [];
      expect(jobsCalls).toHaveLength(7);

      // Default import exec with dynamic command + implicit_shell:true
      expect(jobsCalls).toContainEqual(
        expect.objectContaining({
          api: "exec",
          file: "src/lib/runnerHelper.ts",
          command: null,
          command_dynamic: true,
          command_snippet: "cmd",
          shell: "unset",
          shell_expr: null,
          implicit_shell: true,
        }),
      );
      // Aliased import `spawn as sp` -> canonical api "spawn", shell:false, args_dynamic:true
      expect(jobsCalls).toContainEqual(
        expect.objectContaining({
          api: "spawn",
          file: "src/lib/runnerHelper.ts",
          command: "git",
          command_dynamic: false,
          args_dynamic: true,
          shell: false,
          shell_expr: null,
          implicit_shell: false,
        }),
      );
      // Namespace import `execFileSync` with static args + shell:true
      expect(jobsCalls).toContainEqual(
        expect.objectContaining({
          api: "execFileSync",
          file: "src/lib/runnerHelper.ts",
          command: "ls",
          command_dynamic: false,
          args_dynamic: false,
          shell: true,
          shell_expr: null,
          implicit_shell: false,
        }),
      );
      // Aliased `execSync as runSync` -> canonical api "execSync", implicit_shell:true
      expect(jobsCalls).toContainEqual(
        expect.objectContaining({
          api: "execSync",
          file: "src/lib/runnerHelper.ts",
          command: "echo hello",
          command_dynamic: false,
          implicit_shell: true,
        }),
      );
      // execa, cross-spawn, shelljs.exec
      expect(jobsCalls).toContainEqual(
        expect.objectContaining({
          api: "execa",
          command: "node",
          args_dynamic: true,
          implicit_shell: false,
        }),
      );
      expect(jobsCalls).toContainEqual(
        expect.objectContaining({
          api: "cross-spawn",
          command: "npm",
          args_dynamic: false,
          implicit_shell: false,
        }),
      );
      expect(jobsCalls).toContainEqual(
        expect.objectContaining({
          api: "exec",
          command: "whoami",
          command_dynamic: false,
          implicit_shell: true,
        }),
      );

      // POST /api/dyn: destructured require fork, inline require().spawnSync, dynamic await import().spawn, custom module
      const dynCalls = byKey.get("POST /api/dyn")?.os_command_calls ?? [];
      expect(dynCalls).toHaveLength(4);
      expect(dynCalls).toContainEqual(
        expect.objectContaining({
          api: "fork",
          file: "src/lib/cjsAndDyn.ts",
          command: "./worker.js",
          command_dynamic: false,
          args_dynamic: true,
        }),
      );
      expect(dynCalls).toContainEqual(
        expect.objectContaining({
          api: "spawnSync",
          file: "src/lib/cjsAndDyn.ts",
          command: "cat",
          command_dynamic: false,
          args_dynamic: false,
        }),
      );
      expect(dynCalls).toContainEqual(
        expect.objectContaining({
          api: "spawn",
          file: "src/lib/cjsAndDyn.ts",
          command: null,
          command_dynamic: true,
          command_snippet: "target",
          shell: "conditional",
          shell_expr: 'process.env.USE_SHELL === "1"',
          implicit_shell: false,
        }),
      );
      expect(dynCalls).toContainEqual(
        expect.objectContaining({
          api: "custom-proc-runner",
          file: "src/lib/customCmd.ts",
          command: "tool",
          command_dynamic: false,
          args_dynamic: false,
        }),
      );

      // Top-level os_command_calls lists all 11 calls (and 0 RegExp.exec)
      expect(res.map.os_command_calls).toHaveLength(11);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
