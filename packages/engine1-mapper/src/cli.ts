#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { annotateCodebase, type AnnotateOptions } from "./annotator.js";
import { compileCodebaseMap } from "./compiler.js";
import { loadEngine1Config } from "./config.js";
import { createWorkspaceJail } from "./jail.js";

export interface ParsedCliArgs {
  targetDir: string | null;
  withLlm: boolean;
  configPath: string | null;
  help: boolean;
}

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  let targetDir: string | null = null;
  let withLlm = false;
  let configPath: string | null = null;
  let help = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--help" || arg === "-h") {
      help = true;
    } else if (arg === "--with-llm") {
      withLlm = true;
    } else if (arg === "--config") {
      const next = argv[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --config");
      }
      configPath = next;
      i += 1;
    } else if (arg.startsWith("--config=")) {
      const val = arg.slice("--config=".length);
      if (!val) {
        throw new Error("Missing value for --config");
      }
      configPath = val;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown option: ${arg}`);
    } else if (targetDir === null) {
      targetDir = arg;
    } else {
      throw new Error(`Unexpected extra positional argument: ${arg}`);
    }
  }

  return { targetDir, withLlm, configPath, help };
}

export async function runCli(
  argv: readonly string[],
  io: {
    stdout: (msg: string) => void;
    stderr: (msg: string) => void;
    env?: NodeJS.ProcessEnv;
    fetchImpl?: AnnotateOptions["fetchImpl"];
    sleepImpl?: AnnotateOptions["sleepImpl"];
  } = {
    stdout: (msg) => process.stdout.write(msg + "\n"),
    stderr: (msg) => process.stderr.write(msg + "\n"),
    env: process.env,
  },
): Promise<number> {
  try {
    const parsed = parseCliArgs(argv);
    if (parsed.help) {
      io.stdout("Usage: secplan-map <targetDir> [--with-llm] [--config <path>]");
      return 0;
    }
    if (!parsed.targetDir) {
      io.stderr(
        "Error: target directory is required.\nUsage: secplan-map <targetDir> [--with-llm] [--config <path>]",
      );
      return 1;
    }

    const absTarget = path.resolve(parsed.targetDir);
    const jail = createWorkspaceJail(absTarget);
    const config = parsed.configPath
      ? loadEngine1Config(parsed.configPath)
      : undefined;

    // Phase 1-5 deterministic pipeline runs unconditionally and writes structural-map.json first.
    io.stderr(`[secplan-map] Starting deterministic map: ${absTarget}`);
    const mapStartMs = Date.now();
    const result = await compileCodebaseMap(jail, { config });
    const elapsedSec = ((Date.now() - mapStartMs) / 1000).toFixed(2);
    io.stderr(
      `[secplan-map] Deterministic map complete: files=${result.map.files.length} routes=${result.map.entry_points.length} skipped=${result.map.skipped_files.length} elapsed=${elapsedSec}s structural_hash=${result.map.structural_hash}`,
    );

    let semanticAnnotationsPath: string | null = null;
    if (parsed.withLlm) {
      const env = io.env ?? process.env;
      if (!env["SECPLAN_LLM_API_KEY"]?.trim()) {
        io.stderr(
          "[secplan-map][llm] --with-llm skipped: SECPLAN_LLM_API_KEY is unset.",
        );
      } else {
        try {
          const annotated = await annotateCodebase(jail, result.map, result.graph, {
            withLlm: true,
            env,
            fetchImpl: io.fetchImpl,
            sleepImpl: io.sleepImpl,
            stderr: io.stderr,
          });
          if (annotated.ran && annotated.outputPath) {
            semanticAnnotationsPath = ".secplan/semantic-annotations.json";
          }
        } catch (llmErr) {
          // Optional sidecar MUST NEVER block or alter deterministic mapping output.
          const msg = llmErr instanceof Error ? llmErr.message : String(llmErr);
          io.stderr(
            `[secplan-map][llm] Optional semantic sidecar encountered error: ${msg}`,
          );
        }
      }
    }

    io.stdout(
      JSON.stringify({
        schema_version: result.map.schema_version,
        structural_hash: result.map.structural_hash,
        files: result.map.files.length,
        symbols: result.map.symbols.length,
        entry_points: result.map.entry_points.length,
        structural_map_path: ".secplan/structural-map.json",
        report_path: ".secplan/codebase-report.md",
        ...(semanticAnnotationsPath
          ? { semantic_annotations_path: semanticAnnotationsPath }
          : {}),
      }),
    );
    return 0;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    io.stderr(`Error: ${message}`);
    return 1;
  }
}

function isExecutedDirectly(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    const selfPath = fs.realpathSync(fileURLToPath(import.meta.url));
    const argPath = fs.realpathSync(entry);
    return process.platform === "win32"
      ? selfPath.toLowerCase() === argPath.toLowerCase()
      : selfPath === argPath;
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  const exitCode = await runCli(process.argv.slice(2));
  process.exitCode = exitCode;
}
