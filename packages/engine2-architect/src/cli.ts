#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  AssuranceLevelSchema,
  DomainIdSchema,
  type AssuranceLevel,
  type DomainId,
} from "./schemas/architecture-output.js";
import {
  Engine1InputError,
  loadEngine1StructuralMap,
} from "./schemas/engine1-input.js";
import { compileSecurityArchitecture } from "./binder/target-binder.js";
import { ConfigLoadError, loadEngine2Config } from "./config.js";
import { renderArchitectureMarkdown } from "./render/markdown.js";
import {
  SafePathError,
  resolveSafeSecplanReadPath,
  resolveSafeSecplanWritePath,
} from "./utils/safe-path.js";

export class CliUsageError extends Error {
  public readonly code = "CLI_USAGE_ERROR" as const;

  constructor(message: string) {
    super(message.replace(/[\r\n]+/g, " ").trim());
    this.name = "CliUsageError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface ParsedCliArgs {
  repo: string;
  domain?: DomainId;
  level?: AssuranceLevel;
  config?: string;
}

const USAGE_HINT =
  "Usage: engine2-architect --repo <path> [--domain <domain>] [--level <L1|L2|L3>] [--config <path>]";

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  let repo: string | undefined;
  let rawDomain: string | undefined;
  let rawLevel: string | undefined;
  let config: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--repo") {
      const val = argv[++i];
      if (!val || val.startsWith("--")) {
        throw new CliUsageError(`Missing value for --repo. ${USAGE_HINT}`);
      }
      repo = val;
    } else if (arg.startsWith("--repo=")) {
      repo = arg.slice("--repo=".length);
    } else if (arg === "--domain") {
      const val = argv[++i];
      if (!val || val.startsWith("--")) {
        throw new CliUsageError(`Missing value for --domain. ${USAGE_HINT}`);
      }
      rawDomain = val;
    } else if (arg.startsWith("--domain=")) {
      rawDomain = arg.slice("--domain=".length);
    } else if (arg === "--level") {
      const val = argv[++i];
      if (!val || val.startsWith("--")) {
        throw new CliUsageError(`Missing value for --level. ${USAGE_HINT}`);
      }
      rawLevel = val;
    } else if (arg.startsWith("--level=")) {
      rawLevel = arg.slice("--level=".length);
    } else if (arg === "--config") {
      const val = argv[++i];
      if (!val || val.startsWith("--")) {
        throw new CliUsageError(`Missing value for --config. ${USAGE_HINT}`);
      }
      config = val;
    } else if (arg.startsWith("--config=")) {
      config = arg.slice("--config=".length);
    } else {
      throw new CliUsageError(`Unknown argument "${arg}". ${USAGE_HINT}`);
    }
  }

  if (!repo || repo.trim().length === 0) {
    throw new CliUsageError(`Missing required --repo <path> argument. ${USAGE_HINT}`);
  }

  let domain: DomainId | undefined;
  if (rawDomain !== undefined) {
    const parsedDomain = DomainIdSchema.safeParse(rawDomain);
    if (!parsedDomain.success) {
      throw new CliUsageError(
        `Invalid --domain "${rawDomain}". Expected one of: ${DomainIdSchema.options.join(", ")}.`,
      );
    }
    domain = parsedDomain.data;
  }

  let level: AssuranceLevel | undefined;
  if (rawLevel !== undefined) {
    const parsedLevel = AssuranceLevelSchema.safeParse(rawLevel);
    if (!parsedLevel.success) {
      throw new CliUsageError(
        `Invalid --level "${rawLevel}". Expected one of: L1, L2, L3.`,
      );
    }
    level = parsedLevel.data;
  }

  return { repo, domain, level, config };
}

function writeAtomicUtf8Lf(
  repoRoot: string,
  relativeTarget: string,
  content: string,
): string {
  const safeFinalPath = resolveSafeSecplanWritePath(repoRoot, relativeTarget);
  const safeTmpPath = resolveSafeSecplanWritePath(
    repoRoot,
    `${relativeTarget}.tmp`,
  );
  const normalizedLf = content.replace(/\r\n/g, "\n");
  fs.writeFileSync(safeTmpPath, normalizedLf, "utf8");
  fs.renameSync(safeTmpPath, safeFinalPath);
  return safeFinalPath;
}

function formatSingleLineError(err: unknown): string {
  if (
    err instanceof CliUsageError ||
    err instanceof ConfigLoadError ||
    err instanceof Engine1InputError ||
    err instanceof SafePathError
  ) {
    const cleanMsg = err.message.replace(/[\r\n]+/g, " ").trim();
    return `[engine2-architect] ERROR (${err.code}): ${cleanMsg}`;
  }
  const msg =
    err instanceof Error
      ? err.message.replace(/[\r\n]+/g, " ").trim()
      : String(err).replace(/[\r\n]+/g, " ").trim();
  return `[engine2-architect] ERROR (UNEXPECTED_ERROR): ${msg}`;
}

export interface CliRunStreams {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
}

const DEFAULT_STREAMS: CliRunStreams = {
  stdout: (line) => process.stdout.write(`${line}\n`),
  stderr: (line) => process.stderr.write(`${line}\n`),
};

/**
 * Executes Engine 2 CLI end-to-end:
 * - Reads ONLY `<realpath(repo)>/.secplan/structural-map.json`
 * - Writes ONLY `<realpath(repo)>/.secplan/security-architecture.json` and `.md`
 * - Returns exit code `0` on success, `1` with single-line `stderr` (no stack trace) on error.
 */
export function runCli(
  argv: readonly string[],
  streams: CliRunStreams = DEFAULT_STREAMS,
): number {
  try {
    const args = parseCliArgs(argv);
    const inputPath = resolveSafeSecplanReadPath(
      args.repo,
      "structural-map.json",
    );
    const loaded = loadEngine1StructuralMap(inputPath);
    const loadedConfig = args.config ? loadEngine2Config(args.config) : undefined;
    const architecture = compileSecurityArchitecture(loaded, {
      domainOverride: args.domain,
      levelOverride: args.level,
      routeOverrides: loadedConfig?.route_overrides,
    });

    const jsonText = `${JSON.stringify(architecture, null, 2)}\n`;
    const mdText = `${renderArchitectureMarkdown(architecture)}\n`;

    writeAtomicUtf8Lf(args.repo, "security-architecture.json", jsonText);
    writeAtomicUtf8Lf(args.repo, "security-architecture.md", mdText);

    if (
      architecture.compatibility_warnings &&
      architecture.compatibility_warnings.length > 0
    ) {
      for (const warn of architecture.compatibility_warnings) {
        streams.stderr(`[engine2-architect] WARN (COMPAT_MODE): ${warn}`);
      }
    }

    const summary = {
      schema_version: architecture.schema_version,
      architecture_hash: architecture.architecture_hash,
      source_structural_hash: architecture.source_structural_hash,
      catalog_fingerprint: architecture.catalog_fingerprint,
      primary_domain: architecture.domain_classification.primary_domain,
      assurance_level: architecture.domain_classification.assurance_level,
      active_categories: architecture.active_categories.length,
      excluded_categories: architecture.excluded_categories.length,
      requirements: architecture.requirements.length,
      unmapped_surface_warnings: architecture.unmapped_surface_warnings.filter(
        (w) => w.severity !== "info",
      ).length,
      json_path: ".secplan/security-architecture.json",
      markdown_path: ".secplan/security-architecture.md",
    };

    streams.stdout(JSON.stringify(summary));
    return 0;
  } catch (err) {
    streams.stderr(formatSingleLineError(err));
    return 1;
  }
}

// Run when invoked directly as a CLI binary
const isDirectEntry = (() => {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return (
      fs.realpathSync(path.resolve(entry)) ===
      fs.realpathSync(fileURLToPath(import.meta.url))
    );
  } catch {
    return path.resolve(entry) === fileURLToPath(import.meta.url);
  }
})();

if (isDirectEntry) {
  const code = runCli(process.argv.slice(2));
  process.exit(code);
}
