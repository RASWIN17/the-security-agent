import fs from "node:fs";
import path from "node:path";

export type ExcludeReason = "rollback_migration" | "non_runtime_dir";

export interface ExcludedEntry {
  path?: string;
  dir?: string;
  file_count?: number;
  reason: ExcludeReason;
}

export interface MapWarning {
  code: string;
  message: string;
  file_path?: string;
  line?: number;
}

export type NonRuntimeGlobMode = "skip_parse" | "tag_only";

export interface NonRuntimeGlobRule {
  glob: string;
  mode: NonRuntimeGlobMode;
}

export type AuthGuardKind =
  | "session"
  | "api_key_bearer"
  | "secret_bearer"
  | "unknown";

export interface AuthGuardConfigEntry {
  name: string;
  kind: AuthGuardKind;
}

export interface Engine1Config {
  migrations?: {
    exclude_patterns?: string[];
  };
  walker?: {
    non_runtime_globs?: NonRuntimeGlobRule[];
    override_defaults?: boolean;
  };
  os_command_modules?: string[];
  auth_guards?: AuthGuardConfigEntry[];
}

export const DEFAULT_NON_RUNTIME_GLOBS: readonly NonRuntimeGlobRule[] = [
  { glob: ".agents/**", mode: "skip_parse" },
  { glob: ".cursor/**", mode: "skip_parse" },
  { glob: ".claude/**", mode: "skip_parse" },
  { glob: ".windsurf/**", mode: "skip_parse" },
  { glob: ".codex/**", mode: "skip_parse" },
  { glob: ".aider/**", mode: "skip_parse" },
];

export interface CompiledNonRuntimeRule {
  glob: string;
  mode: NonRuntimeGlobMode;
  regex: RegExp;
  dirPrefix: string | null;
}

function escapeRegexChar(ch: string): string {
  return ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Compiles a POSIX glob pattern (supporting `**`, `*`, `?`) into a anchored RegExp.
 */
export function compileGlobToRegex(glob: string): RegExp {
  const norm = glob.replace(/\\/g, "/").replace(/^\/+/, "");
  let re = "^";
  let i = 0;
  while (i < norm.length) {
    if (norm[i] === "*" && norm[i + 1] === "*") {
      if (norm[i + 2] === "/") {
        re += "(?:.+/)?";
        i += 3;
      } else {
        re += ".*";
        i += 2;
      }
    } else if (norm[i] === "*") {
      re += "[^/]*";
      i += 1;
    } else if (norm[i] === "?") {
      re += "[^/]";
      i += 1;
    } else {
      re += escapeRegexChar(norm[i]!);
      i += 1;
    }
  }
  re += "$";
  return new RegExp(re);
}

function extractDirPrefixFromGlob(glob: string): string | null {
  const norm = glob.replace(/\\/g, "/").replace(/^\/+/, "");
  const m = /^([^/*?]+(?:\/[^/*?]+)*)\/\*\*$/.exec(norm);
  return m && m[1] ? m[1] : null;
}

/**
 * Resolves effective non-runtime glob rules. User rules take precedence over
 * built-in defaults (matching `glob` overrides default mode); set
 * `walker.override_defaults: true` to replace built-in defaults completely.
 */
export function resolveEffectiveNonRuntimeGlobs(
  config?: Engine1Config,
): CompiledNonRuntimeRule[] {
  const userRules = config?.walker?.non_runtime_globs ?? [];
  const overrideDefaults = config?.walker?.override_defaults === true;

  const seenGlobs = new Set<string>();
  const combined: NonRuntimeGlobRule[] = [];

  for (const r of userRules) {
    const normGlob = r.glob.replace(/\\/g, "/").replace(/^\/+/, "");
    if (!normGlob || seenGlobs.has(normGlob)) continue;
    seenGlobs.add(normGlob);
    combined.push({ glob: normGlob, mode: r.mode });
  }

  if (!overrideDefaults) {
    for (const r of DEFAULT_NON_RUNTIME_GLOBS) {
      if (seenGlobs.has(r.glob)) continue;
      seenGlobs.add(r.glob);
      combined.push(r);
    }
  }

  return combined.map((r) => ({
    glob: r.glob,
    mode: r.mode,
    regex: compileGlobToRegex(r.glob),
    dirPrefix: extractDirPrefixFromGlob(r.glob),
  }));
}

export function matchNonRuntimeRule(
  relPosix: string,
  rules: readonly CompiledNonRuntimeRule[],
): CompiledNonRuntimeRule | null {
  for (const rule of rules) {
    if (rule.regex.test(relPosix)) {
      return rule;
    }
  }
  return null;
}

export function excludedDirForRule(
  relPosix: string,
  rule: CompiledNonRuntimeRule,
): string {
  if (rule.dirPrefix) {
    return rule.dirPrefix;
  }
  const slashIdx = relPosix.indexOf("/");
  if (slashIdx > 0) {
    return relPosix.slice(0, slashIdx);
  }
  return ".";
}

export const DEFAULT_ROLLBACK_MIGRATION_REGEX =
  /(?:^|[._-])(rollback|down|undo)\.sql$/i;

export function isRollbackMigrationPath(
  relPath: string,
  extraPatterns?: readonly string[],
): boolean {
  const norm = relPath.replace(/\\/g, "/");
  const base = path.posix.basename(norm);
  if (DEFAULT_ROLLBACK_MIGRATION_REGEX.test(base)) {
    return true;
  }
  if (extraPatterns && extraPatterns.length > 0) {
    for (const pattern of extraPatterns) {
      if (!pattern) continue;
      const re = new RegExp(pattern, "i");
      if (re.test(base) || re.test(norm)) {
        return true;
      }
    }
  }
  return false;
}

export function loadEngine1Config(configPath: string): Engine1Config {
  const abs = path.resolve(configPath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Engine 1 config file not found: ${configPath}`);
  }
  const raw = fs.readFileSync(abs, "utf8").replace(/^\uFEFF/, "");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid JSON in Engine 1 config file ${configPath}: ${msg}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Engine 1 config file must contain a JSON object: ${configPath}`);
  }
  const obj = parsed as Record<string, unknown>;
  const section =
    obj["engine1"] && typeof obj["engine1"] === "object" && !Array.isArray(obj["engine1"])
      ? (obj["engine1"] as Record<string, unknown>)
      : obj;

  const out: Engine1Config = {};

  if (section["migrations"] && typeof section["migrations"] === "object" && !Array.isArray(section["migrations"])) {
    const mig = section["migrations"] as Record<string, unknown>;
    if (Array.isArray(mig["exclude_patterns"])) {
      out.migrations = {
        exclude_patterns: mig["exclude_patterns"].filter(
          (p): p is string => typeof p === "string" && p.length > 0,
        ),
      };
    }
  }

  if (section["walker"] && typeof section["walker"] === "object" && !Array.isArray(section["walker"])) {
    const w = section["walker"] as Record<string, unknown>;
    const walkerCfg: NonNullable<Engine1Config["walker"]> = {};
    if (Array.isArray(w["non_runtime_globs"])) {
      const rules: NonRuntimeGlobRule[] = [];
      for (const item of w["non_runtime_globs"]) {
        if (
          item &&
          typeof item === "object" &&
          typeof (item as Record<string, unknown>)["glob"] === "string" &&
          ((item as Record<string, unknown>)["mode"] === "skip_parse" ||
            (item as Record<string, unknown>)["mode"] === "tag_only")
        ) {
          rules.push({
            glob: (item as Record<string, unknown>)["glob"] as string,
            mode: (item as Record<string, unknown>)["mode"] as NonRuntimeGlobMode,
          });
        }
      }
      walkerCfg.non_runtime_globs = rules;
    }
    if (typeof w["override_defaults"] === "boolean") {
      walkerCfg.override_defaults = w["override_defaults"];
    }
    out.walker = walkerCfg;
  }

  if (Array.isArray(section["os_command_modules"])) {
    out.os_command_modules = section["os_command_modules"].filter(
      (m): m is string => typeof m === "string" && m.length > 0,
    );
  }

  if (Array.isArray(section["auth_guards"])) {
    const guards: AuthGuardConfigEntry[] = [];
    for (const g of section["auth_guards"]) {
      if (
        g &&
        typeof g === "object" &&
        typeof (g as Record<string, unknown>)["name"] === "string"
      ) {
        const rawKind = (g as Record<string, unknown>)["kind"];
        const kind: AuthGuardKind =
          rawKind === "session" ||
          rawKind === "api_key_bearer" ||
          rawKind === "secret_bearer" ||
          rawKind === "unknown"
            ? rawKind
            : "unknown";
        guards.push({
          name: (g as Record<string, unknown>)["name"] as string,
          kind,
        });
      }
    }
    out.auth_guards = guards;
  }

  return out;
}
