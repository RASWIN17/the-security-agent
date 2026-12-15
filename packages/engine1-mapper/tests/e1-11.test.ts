import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap } from "../src/compiler.js";
import type { Engine1Config } from "../src/config.js";

const tempDirs: string[] = [];

function createTempRepo(files: Record<string, string | Buffer>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secplan-e1-11-"));
  tempDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    if (Buffer.isBuffer(content)) {
      fs.writeFileSync(abs, content);
    } else {
      fs.writeFileSync(abs, content, "utf8");
    }
  }
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

describe("E1-11: walker.non_runtime_globs (skip_parse & tag_only)", () => {
  it("skips parsing built-in agent-tooling dirs (.agents, .cursor, .claude) while keeping file inventory and .env* key extraction", async () => {
    const binaryBuf = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02]);
    const repo = createTempRepo({
      "package.json": JSON.stringify({ name: "demo", dependencies: { next: "15.0.0" } }),
      "src/app/api/ping/route.ts": `export async function GET() {\n  const x = process.env.RUNTIME_SECRET_NAME;\n  return Response.json({ ok: Boolean(x) });\n}\n`,
      ".agents/skills/helper.ts": `export function agentHelper() {\n  return fetch("https://example.com") && process.env.AGENT_CODE_ONLY_VAR;\n}\n`,
      ".agents/assets/icon.png": binaryBuf,
      ".agents/.env.test": `AGENT_TEST_KEY=super_secret_agent_value_999\n`,
      ".cursor/rules/script.ts": `export const cursorHelper = () => process.env.CURSOR_ONLY_VAR;\n`,
      ".claude/tools/tool.ts": `export const claudeHelper = () => process.env.CLAUDE_ONLY_VAR;\n`,
      "audit/bench.ts": `export function runBench() {\n  return process.env.BENCH_ONLY_VAR;\n}\n`,
    });

    const { map, mapJson, reportMarkdown } = await compileCodebaseMap(repo, {
      writeOutputs: false,
    });

    // Built-in agent-tooling dirs remain in file inventory and are tagged non_runtime
    const agentTs = map.files.find((f) => f.path === ".agents/skills/helper.ts") as
      | (typeof map.files[number] & { non_runtime?: boolean })
      | undefined;
    const agentPng = map.files.find((f) => f.path === ".agents/assets/icon.png") as
      | (typeof map.files[number] & { non_runtime?: boolean })
      | undefined;
    const agentEnv = map.files.find((f) => f.path === ".agents/.env.test") as
      | (typeof map.files[number] & { non_runtime?: boolean })
      | undefined;
    expect(agentTs).toBeDefined();
    expect(agentTs?.non_runtime).toBe(true);
    expect(agentPng).toBeDefined();
    expect(agentPng?.non_runtime).toBe(true);
    expect(agentEnv).toBeDefined();
    expect(agentEnv?.is_env_file).toBe(true);
    expect(agentEnv?.non_runtime).toBe(true);

    // Excluded files MUST NOT appear in skipped_files (even binary assets inside .agents)
    expect(map.skipped_files.some((s) => s.path.startsWith(".agents/"))).toBe(false);

    // Excluded summary records per-dir counts with reason: "non_runtime_dir"
    expect(map.excluded).toContainEqual({
      dir: ".agents",
      file_count: 3,
      reason: "non_runtime_dir",
    });
    expect(map.excluded).toContainEqual({
      dir: ".cursor",
      file_count: 1,
      reason: "non_runtime_dir",
    });
    expect(map.excluded).toContainEqual({
      dir: ".claude",
      file_count: 1,
      reason: "non_runtime_dir",
    });

    // Code inside skip_parse dirs is NOT AST-parsed or extracted
    expect(map.symbols.some((s) => s.file_path.startsWith(".agents/"))).toBe(false);
    expect(map.external_sdk_calls.some((c) => c.file_path.startsWith(".agents/"))).toBe(false);
    const envNames = map.env_vars.map((e) => e.name);
    expect(envNames).not.toContain("AGENT_CODE_ONLY_VAR");
    expect(envNames).not.toContain("CURSOR_ONLY_VAR");
    expect(envNames).not.toContain("CLAUDE_ONLY_VAR");

    // B-11: .env* key names inside .agents/** ARE still extracted, NEVER values
    expect(envNames).toContain("AGENT_TEST_KEY");
    expect(mapJson).not.toContain("super_secret_agent_value_999");
    expect(reportMarkdown).not.toContain("super_secret_agent_value_999");

    // audit/** is NOT hardcoded in built-in defaults
    const auditFile = map.files.find((f) => f.path === "audit/bench.ts") as
      | (typeof map.files[number] & { non_runtime?: boolean })
      | undefined;
    expect(auditFile?.non_runtime).toBeUndefined();
    expect(envNames).toContain("BENCH_ONLY_VAR");
  });

  it("supports tag_only mode via config and allows overriding built-in globs", async () => {
    const repo = createTempRepo({
      "package.json": JSON.stringify({ name: "demo" }),
      "src/app.ts": `export const a = process.env.APP_VAR;\n`,
      "audit/probe.ts": `export function probe() { return process.env.AUDIT_VAR; }\n`,
      ".agents/custom.ts": `export function customAgent() { return process.env.AGENT_OVERRIDE_VAR; }\n`,
    });

    const config: Engine1Config = {
      walker: {
        non_runtime_globs: [
          { glob: "audit/**", mode: "tag_only" },
          { glob: ".agents/**", mode: "tag_only" },
        ],
      },
    };

    const { map } = await compileCodebaseMap(repo, {
      writeOutputs: false,
      config,
    });

    const auditFile = map.files.find((f) => f.path === "audit/probe.ts") as
      | (typeof map.files[number] & { non_runtime?: boolean })
      | undefined;
    const agentFile = map.files.find((f) => f.path === ".agents/custom.ts") as
      | (typeof map.files[number] & { non_runtime?: boolean })
      | undefined;

    expect(auditFile?.non_runtime).toBe(true);
    expect(agentFile?.non_runtime).toBe(true);

    // Both tag_only dirs ARE still parsed and NOT in excluded[]
    expect(map.symbols.some((s) => s.file_path === "audit/probe.ts")).toBe(true);
    expect(map.symbols.some((s) => s.file_path === ".agents/custom.ts")).toBe(true);
    const envNames = map.env_vars.map((e) => e.name);
    expect(envNames).toContain("AUDIT_VAR");
    expect(envNames).toContain("AGENT_OVERRIDE_VAR");
    expect((map.excluded ?? []).filter((e) => e.reason === "non_runtime_dir")).toEqual([]);
  });

  it("works on fixtures/mini-app with tag_only config for audit/**", async () => {
    const miniAppRoot = path.resolve(
      import.meta.dirname,
      "../../../fixtures/mini-app",
    );
    const { map, mapJson } = await compileCodebaseMap(miniAppRoot, {
      writeOutputs: false,
      config: {
        walker: {
          non_runtime_globs: [{ glob: "audit/**", mode: "tag_only" }],
        },
      },
    });

    expect(map.excluded).toContainEqual({
      dir: ".agents",
      file_count: 2,
      reason: "non_runtime_dir",
    });
    const envNames = map.env_vars.map((e) => e.name);
    expect(envNames).toContain("AGENT_TOOL_EXAMPLE_KEY");
    expect(envNames).toContain("BENCH_AUDIT_KEY");
    expect(mapJson).not.toContain("placeholder_never_store_this_value");
    const auditProbe = map.files.find((f) => f.path === "audit/bench/probe.ts") as
      | (typeof map.files[number] & { non_runtime?: boolean })
      | undefined;
    expect(auditProbe?.non_runtime).toBe(true);
  });
});
