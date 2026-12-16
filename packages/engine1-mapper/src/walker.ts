import fs from "node:fs";
import path from "node:path";
import ignore, { type Ignore } from "ignore";
import {
  excludedDirForRule,
  matchNonRuntimeRule,
  resolveEffectiveNonRuntimeGlobs,
  type Engine1Config,
  type ExcludedEntry,
} from "./config.js";
import {
  createWorkspaceJail,
  JailEscapeError,
  type JailFsOps,
  type WorkspaceJail,
} from "./jail.js";
import {
  hashContent,
  normalizeLF,
  sortUtf8,
  stableStringify,
  toPosix,
  utf8Compare,
} from "./utils/determinism.js";

export const MAX_FILE_SIZE_BYTES = 512 * 1024; // 512 KB
export const BINARY_PROBE_BYTES = 8 * 1024; // 8 KB
export const MAX_AVG_LINE_LENGTH = 500;

export type SkipReason =
  | "oversized"
  | "binary"
  | "minified"
  | "symlink_loop"
  | "broken_symlink"
  | "symlink_escape"
  | "unsupported_language";

/**
 * Source-code extensions for programming languages outside Engine 1's 8
 * supported languages (JS/TS, Python, Go, Java, PHP, Ruby, C#, Rust).
 * Explicitly recorded in `skipped_files[]` with `reason: "unsupported_language"`
 * so there are zero silent blind spots.
 */
export const UNSUPPORTED_SOURCE_EXTENSIONS = new Set<string>([
  ".kt",
  ".kts",
  ".scala",
  ".sc",
  ".groovy",
  ".clj",
  ".cljs",
  ".cljc",
  ".swift",
  ".m",
  ".mm",
  ".dart",
  ".c",
  ".h",
  ".cc",
  ".cpp",
  ".cxx",
  ".hpp",
  ".hh",
  ".hxx",
  ".zig",
  ".nim",
  ".v",
  ".asm",
  ".s",
  ".f",
  ".f90",
  ".f95",
  ".cob",
  ".cbl",
  ".ex",
  ".exs",
  ".erl",
  ".hrl",
  ".hs",
  ".lhs",
  ".ml",
  ".mli",
  ".fs",
  ".fsx",
  ".fsi",
  ".elm",
  ".purs",
  ".lua",
  ".pl",
  ".pm",
  ".r",
  ".jl",
  ".tcl",
  ".vb",
  ".vbs",
  ".pas",
  ".d",
  ".ada",
  ".adb",
  ".ads",
  ".sol",
  ".move",
  ".cairo",
  ".vy",
  ".coffee",
  ".ls",
]);

export function isUnsupportedSourceLanguage(relPosix: string): boolean {
  const baseLower = path.posix.basename(relPosix).toLowerCase();
  // Gradle Kotlin DSL manifests (`build.gradle.kts`, `settings.gradle.kts`) are parsed by the Java adapter.
  if (baseLower.endsWith(".gradle.kts")) {
    return false;
  }
  const ext = path.posix.extname(baseLower);
  return ext.length > 0 && UNSUPPORTED_SOURCE_EXTENSIONS.has(ext);
}

export interface SkippedFile {
  path: string;
  reason: SkipReason;
}

export interface WalkedFile {
  path: string;
  absPath: string;
  size: number;
  contentHash: string;
  isEnvFile: boolean;
  envKeys?: string[];
  nonRuntime?: boolean;
  skipParse?: boolean;
}

export interface WalkResult {
  rootReal: string;
  files: WalkedFile[];
  skipped_files: SkippedFile[];
  excluded: ExcludedEntry[];
  resolver_config_hash: string;
}

export interface StatLike {
  dev: number | bigint;
  ino: number | bigint;
  size: number | bigint;
  isSymbolicLink(): boolean;
  isDirectory(): boolean;
  isFile(): boolean;
}

export interface WalkerFsOps extends JailFsOps {
  readdirSync(p: string): string[];
  statSync(p: string, opts?: { bigint: true }): StatLike;
  lstatSync(p: string): StatLike;
  readFileSync(p: string): Buffer;
}

const DEFAULT_WALKER_FS_OPS: WalkerFsOps = {
  realpathSync: (p) => fs.realpathSync(p),
  lstatSync: (p) => fs.lstatSync(p),
  readlinkSync: (p) => fs.readlinkSync(p),
  readdirSync: (p) => fs.readdirSync(p),
  statSync: (p, opts) => (opts?.bigint ? fs.statSync(p, { bigint: true }) : fs.statSync(p)),
  readFileSync: (p) => fs.readFileSync(p),
};

const ALWAYS_SKIPPED_DIRS = new Set([".git", "node_modules", ".secplan"]);

interface IgnoreLayer {
  baseRelPosix: string; // "" for root
  matcher: Ignore;
}

interface DirQueueItem {
  absPath: string;
  relPosix: string;
  gitignoreLayers: readonly IgnoreLayer[];
  dirKey?: string;
  isSymlink: boolean;
}

function getErrnoCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function makeDirKey(st: Pick<StatLike, "dev" | "ino">, resolvedAbs: string): string {
  const ino = BigInt(st.ino);
  const dev = BigInt(st.dev);
  if (ino === 0n && dev === 0n) {
    return `path:${process.platform === "win32" ? resolvedAbs.toLowerCase() : resolvedAbs}`;
  }
  return `${dev.toString()}:${ino.toString()}`;
}

function isEnvFilename(basename: string): boolean {
  return basename === ".env" || basename.startsWith(".env.");
}

function isBinaryBuffer(buf: Buffer): boolean {
  const probeLen = Math.min(buf.byteLength, BINARY_PROBE_BYTES);
  for (let i = 0; i < probeLen; i++) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

function isMinifiedText(normalizedText: string): boolean {
  if (normalizedText.length === 0) {
    return false;
  }
  const trimmedEnd = normalizedText.endsWith("\n")
    ? normalizedText.slice(0, -1)
    : normalizedText;
  if (trimmedEnd.length === 0) {
    return false;
  }
  const lineCount = trimmedEnd.split("\n").length;
  const totalChars = trimmedEnd.length - (lineCount - 1);
  return totalChars / lineCount > MAX_AVG_LINE_LENGTH;
}

/**
 * Checks whether a buffer's average line length exceeds MAX_AVG_LINE_LENGTH
 * without converting secret values into JS strings (used for `.env*` files).
 */
function isMinifiedBuffer(buf: Buffer): boolean {
  if (buf.byteLength === 0) {
    return false;
  }
  let end = buf.byteLength;
  if (end > 0 && buf[end - 1] === 0x0a) {
    end -= 1;
    if (end > 0 && buf[end - 1] === 0x0d) {
      end -= 1;
    }
  }
  if (end === 0) {
    return false;
  }
  let lineCount = 1;
  let contentBytes = 0;
  for (let i = 0; i < end; i++) {
    const b = buf[i];
    if (b === 0x0a) {
      lineCount += 1;
    } else if (b === 0x0d && i + 1 < end && buf[i + 1] === 0x0a) {
      // CRLF normalized to LF: do not count CR as a line char
    } else {
      contentBytes += 1;
    }
  }
  return contentBytes / lineCount > MAX_AVG_LINE_LENGTH;
}

/**
 * Extracts ONLY environment variable key names from a `.env*` buffer.
 * Bytes after `=` on every line are never decoded, copied, logged, stored, or hashed.
 */
export function extractEnvKeysFromBuffer(buf: Buffer): string[] {
  const keys = new Set<string>();
  let lineStart = 0;
  const len = buf.byteLength;

  while (lineStart < len) {
    let lineEnd = lineStart;
    while (lineEnd < len && buf[lineEnd] !== 0x0a) {
      lineEnd++;
    }

    // Find first '=' within [lineStart, lineEnd)
    let eqPos = -1;
    for (let i = lineStart; i < lineEnd; i++) {
      if (buf[i] === 0x3d) {
        eqPos = i;
        break;
      }
    }

    if (eqPos > lineStart) {
      // Decode ONLY the LHS before '=' (never the value bytes after '=').
      const lhs = buf
        .subarray(lineStart, eqPos)
        .toString("utf8")
        .replace(/^\uFEFF/, "")
        .trim();
      if (lhs.length > 0 && !lhs.startsWith("#")) {
        const match = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)$/.exec(lhs);
        if (match && match[1]) {
          keys.add(match[1]);
        }
      }
    }

    lineStart = lineEnd + 1;
  }

  return sortUtf8([...keys]);
}

function parseIgnoreFileContent(raw: string, isDockerIgnore: boolean): string[] {
  const normalized = normalizeLF(raw).replace(/^\uFEFF/, "");
  const lines = normalized.split("\n");
  if (!isDockerIgnore) {
    return lines;
  }

  let hasCatchAll = false;
  let hasNegation = false;
  for (const line of lines) {
    const t = line.trim();
    if (!t || t.startsWith("#")) continue;
    if (t === "*" || t === "**" || t === "**/*" || t === "./*" || t === "/*") {
      hasCatchAll = true;
    } else if (t.startsWith("!")) {
      hasNegation = true;
    }
  }
  const isAllowlistDockerIgnore = hasCatchAll && hasNegation;

  const out: string[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      out.push(line);
      continue;
    }
    if (
      isAllowlistDockerIgnore &&
      (trimmed === "*" || trimmed === "**" || trimmed === "**/*" || trimmed === "./*" || trimmed === "/*")
    ) {
      // Allowlist `.dockerignore` (`*` + `!src`) shrinks Docker images and must not prune repository source dirs.
      continue;
    }
    if (trimmed.startsWith("!./")) {
      out.push("!" + trimmed.slice(3));
    } else if (trimmed.startsWith("./")) {
      out.push(trimmed.slice(2));
    } else {
      out.push(line);
    }
  }
  return out;
}

function tryLoadIgnoreFile(
  fileAbs: string,
  jail: WorkspaceJail,
  fsOps: WalkerFsOps,
  isDockerIgnore: boolean,
): Ignore | null {
  try {
    const lstat = fsOps.lstatSync(fileAbs);
    let resolvedAbs = fileAbs;
    let size = Number(lstat.size);
    if (lstat.isSymbolicLink()) {
      const targetStat = fsOps.statSync(fileAbs, { bigint: true });
      if (!targetStat.isFile()) {
        return null;
      }
      resolvedAbs = jail.assertExistingInsideJail(fileAbs);
      size = Number(targetStat.size);
    } else if (!lstat.isFile()) {
      return null;
    }

    if (size > MAX_FILE_SIZE_BYTES) {
      return null;
    }

    const buf = fsOps.readFileSync(resolvedAbs);
    if (isBinaryBuffer(buf)) {
      return null;
    }

    const ig = ignore();
    ig.add(parseIgnoreFileContent(buf.toString("utf8"), isDockerIgnore));
    return ig;
  } catch {
    return null;
  }
}

function isIgnoredByLayers(
  relPosix: string,
  isDir: boolean,
  gitignoreLayers: readonly IgnoreLayer[],
  dockerIgnore: Ignore | null,
): boolean {
  const probe = isDir ? `${relPosix}/` : relPosix;

  let gitIgnored = false;
  for (const layer of gitignoreLayers) {
    let localRel: string;
    if (layer.baseRelPosix === "") {
      localRel = probe;
    } else if (relPosix.startsWith(`${layer.baseRelPosix}/`)) {
      localRel = probe.slice(layer.baseRelPosix.length + 1);
    } else {
      continue;
    }
    if (localRel.length === 0) {
      continue;
    }
    const res = layer.matcher.test(localRel);
    if (res.ignored) {
      gitIgnored = true;
    } else if (res.unignored) {
      gitIgnored = false;
    }
  }

  if (gitIgnored) {
    return true;
  }

  if (dockerIgnore && dockerIgnore.ignores(probe)) {
    return true;
  }

  return false;
}

function extractResolverConfigPayload(
  relPosix: string,
  normalizedText: string,
): string | null {
  const base = path.posix.basename(relPosix);

  if (/^tsconfig.*\.json$/.test(base)) {
    return normalizedText;
  }
  if (base === "jsconfig.json") {
    return normalizedText;
  }
  if (base === "pyproject.toml") {
    return normalizedText;
  }
  if (base === "go.mod") {
    return normalizedText;
  }
  if (base === "package.json") {
    try {
      const parsed: unknown = JSON.parse(normalizedText);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const record = parsed as Record<string, unknown>;
        return stableStringify({
          exports: record["exports"] ?? null,
          imports: record["imports"] ?? null,
          workspaces: record["workspaces"] ?? null,
        });
      }
    } catch {
      // Malformed package.json still busts resolver_config_hash safely.
      return `MALFORMED:${normalizedText}`;
    }
    return stableStringify({ exports: null, imports: null, workspaces: null });
  }

  return null;
}

export function computeResolverConfigHash(
  entries: ReadonlyArray<{ path: string; payload: string }>,
): string {
  const sorted = [...entries].sort((a, b) => utf8Compare(a.path, b.path));
  let canonical = "";
  for (const entry of sorted) {
    canonical += `${entry.path}\0${entry.payload.length}\0${entry.payload}\n`;
  }
  return hashContent(canonical);
}

export interface WalkOptions {
  fsOps?: WalkerFsOps;
  config?: Engine1Config;
}

/**
 * Deterministically walks a workspace inside a fixed jail, respecting `.gitignore`
 * and `.dockerignore`, guarding symlinks, logging every skipped blind spot, and
 * computing `resolver_config_hash`.
 */
export function walkWorkspace(
  fixedRootOrJail: string | WorkspaceJail,
  options: WalkOptions = {},
): WalkResult {
  const fsOps = options.fsOps ?? DEFAULT_WALKER_FS_OPS;
  const jail =
    typeof fixedRootOrJail === "string"
      ? createWorkspaceJail(fixedRootOrJail, fsOps)
      : fixedRootOrJail;

  const rootReal = jail.rootReal;
  const rootStat = fsOps.statSync(rootReal, { bigint: true });
  const visitedDirs = new Set<string>([makeDirKey(rootStat, rootReal)]);

  const rootDockerIgnore = tryLoadIgnoreFile(
    path.join(rootReal, ".dockerignore"),
    jail,
    fsOps,
    true,
  );
  const rootGitIgnore = tryLoadIgnoreFile(
    path.join(rootReal, ".gitignore"),
    jail,
    fsOps,
    false,
  );
  const rootLayers: IgnoreLayer[] = rootGitIgnore
    ? [{ baseRelPosix: "", matcher: rootGitIgnore }]
    : [];

  const files: WalkedFile[] = [];
  const skippedFiles: SkippedFile[] = [];
  const resolverConfigEntries: Array<{ path: string; payload: string }> = [];
  const nonRuntimeRules = resolveEffectiveNonRuntimeGlobs(options.config);
  const excludedDirCounts = new Map<string, number>();

  const realDirQueue: DirQueueItem[] = [
    {
      absPath: rootReal,
      relPosix: "",
      gitignoreLayers: rootLayers,
      isSymlink: false,
    },
  ];
  const symlinkDirQueue: DirQueueItem[] = [];

  function processFile(
    relPosix: string,
    resolvedAbs: string,
    fileSize: number,
  ): void {
    const base = path.posix.basename(relPosix);
    const matchedRule = matchNonRuntimeRule(relPosix, nonRuntimeRules);
    const isNonRuntime = matchedRule !== null;

    if (matchedRule && matchedRule.mode === "skip_parse") {
      const exclDir = excludedDirForRule(relPosix, matchedRule);
      excludedDirCounts.set(exclDir, (excludedDirCounts.get(exclDir) ?? 0) + 1);

      if (isEnvFilename(base)) {
        // Invariant #3 & B-11: extract ONLY key names from `.env*` files inside skip_parse dirs (never values).
        if (fileSize <= MAX_FILE_SIZE_BYTES) {
          const rawBuf = fsOps.readFileSync(resolvedAbs);
          if (rawBuf.byteLength <= MAX_FILE_SIZE_BYTES && !isBinaryBuffer(rawBuf)) {
            const envKeys = extractEnvKeysFromBuffer(rawBuf);
            const contentHash = hashContent(`ENV_KEYS\n${envKeys.join("\n")}`);
            files.push({
              path: relPosix,
              absPath: resolvedAbs,
              size: rawBuf.byteLength,
              contentHash,
              isEnvFile: true,
              envKeys,
              nonRuntime: true,
              skipParse: true,
            });
            return;
          }
        }
        files.push({
          path: relPosix,
          absPath: resolvedAbs,
          size: fileSize,
          contentHash: "",
          isEnvFile: true,
          envKeys: [],
          nonRuntime: true,
          skipParse: true,
        });
        return;
      }

      // Non-.env file under skip_parse: skip file-content reading, null-byte scan,
      // minified check, blake2b hashing, and AST parsing; keep in file inventory.
      files.push({
        path: relPosix,
        absPath: resolvedAbs,
        size: fileSize,
        contentHash: "",
        isEnvFile: false,
        nonRuntime: true,
        skipParse: true,
      });
      return;
    }

    if (fileSize > MAX_FILE_SIZE_BYTES) {
      skippedFiles.push({ path: relPosix, reason: "oversized" });
      return;
    }

    const rawBuf = fsOps.readFileSync(resolvedAbs);
    if (rawBuf.byteLength > MAX_FILE_SIZE_BYTES) {
      skippedFiles.push({ path: relPosix, reason: "oversized" });
      return;
    }

    if (isBinaryBuffer(rawBuf)) {
      skippedFiles.push({ path: relPosix, reason: "binary" });
      return;
    }

    if (isEnvFilename(base)) {
      if (isMinifiedBuffer(rawBuf)) {
        skippedFiles.push({ path: relPosix, reason: "minified" });
        return;
      }
      // Invariant #3: NEVER hash, log, or store `.env*` values — keys ONLY.
      const envKeys = extractEnvKeysFromBuffer(rawBuf);
      const contentHash = hashContent(`ENV_KEYS\n${envKeys.join("\n")}`);
      files.push({
        path: relPosix,
        absPath: resolvedAbs,
        size: rawBuf.byteLength,
        contentHash,
        isEnvFile: true,
        envKeys,
        ...(isNonRuntime ? { nonRuntime: true } : {}),
      });
      return;
    }

    const normalized = normalizeLF(rawBuf.toString("utf8"));
    if (isMinifiedText(normalized)) {
      skippedFiles.push({ path: relPosix, reason: "minified" });
      return;
    }

    if (isUnsupportedSourceLanguage(relPosix)) {
      skippedFiles.push({ path: relPosix, reason: "unsupported_language" });
      return;
    }

    const contentHash = hashContent(normalized);
    const configPayload = extractResolverConfigPayload(relPosix, normalized);
    if (configPayload !== null) {
      resolverConfigEntries.push({ path: relPosix, payload: configPayload });
    }

    files.push({
      path: relPosix,
      absPath: resolvedAbs,
      size: rawBuf.byteLength,
      contentHash,
      isEnvFile: false,
      ...(isNonRuntime ? { nonRuntime: true } : {}),
    });
  }

  function visitDirectory(item: DirQueueItem): void {
    let activeLayers = item.gitignoreLayers;
    if (item.relPosix !== "") {
      const nestedGitIgnore = tryLoadIgnoreFile(
        path.join(item.absPath, ".gitignore"),
        jail,
        fsOps,
        false,
      );
      if (nestedGitIgnore) {
        activeLayers = [
          ...activeLayers,
          { baseRelPosix: item.relPosix, matcher: nestedGitIgnore },
        ];
      }
    }

    const entryNames = [...fsOps.readdirSync(item.absPath)].sort(utf8Compare);

    for (const entryName of entryNames) {
      const entryAbs = path.join(item.absPath, entryName);
      const entryRelPosix =
        item.relPosix === "" ? toPosix(entryName) : `${item.relPosix}/${toPosix(entryName)}`;

      let lstat: StatLike;
      try {
        lstat = fsOps.lstatSync(entryAbs);
      } catch {
        continue;
      }

      if (ALWAYS_SKIPPED_DIRS.has(entryName) && (lstat.isDirectory() || lstat.isSymbolicLink())) {
        continue;
      }

      if (lstat.isSymbolicLink()) {
        // Symlink guard:
        // lstatSync -> statSync in try/catch (broken_symlink / ELOOP -> symlink_loop)
        // -> assertExistingInsideJail(p) (symlink_escape)
        // -> (dev, ino) check against visitedDirs (symlink_loop)
        let targetStat: StatLike;
        try {
          targetStat = fsOps.statSync(entryAbs, { bigint: true });
        } catch (err) {
          const code = getErrnoCode(err);
          if (code === "ELOOP") {
            skippedFiles.push({ path: entryRelPosix, reason: "symlink_loop" });
          } else {
            skippedFiles.push({ path: entryRelPosix, reason: "broken_symlink" });
          }
          continue;
        }

        let resolvedAbs: string;
        try {
          resolvedAbs = jail.assertExistingInsideJail(entryAbs);
        } catch (err) {
          if (err instanceof JailEscapeError) {
            skippedFiles.push({ path: entryRelPosix, reason: "symlink_escape" });
            continue;
          }
          throw err;
        }

        if (targetStat.isDirectory()) {
          if (isIgnoredByLayers(entryRelPosix, true, activeLayers, rootDockerIgnore)) {
            continue;
          }
          const dirKey = makeDirKey(targetStat, resolvedAbs);
          if (visitedDirs.has(dirKey)) {
            skippedFiles.push({ path: entryRelPosix, reason: "symlink_loop" });
            continue;
          }
          symlinkDirQueue.push({
            absPath: resolvedAbs,
            relPosix: entryRelPosix,
            gitignoreLayers: activeLayers,
            dirKey,
            isSymlink: true,
          });
        } else if (targetStat.isFile()) {
          if (isIgnoredByLayers(entryRelPosix, false, activeLayers, rootDockerIgnore)) {
            continue;
          }
          processFile(entryRelPosix, resolvedAbs, Number(targetStat.size));
        }
        continue;
      }

      if (lstat.isDirectory()) {
        if (isIgnoredByLayers(entryRelPosix, true, activeLayers, rootDockerIgnore)) {
          continue;
        }
        const dirStat = fsOps.statSync(entryAbs, { bigint: true });
        const dirKey = makeDirKey(dirStat, entryAbs);
        if (visitedDirs.has(dirKey)) {
          continue;
        }
        visitedDirs.add(dirKey);
        realDirQueue.push({
          absPath: entryAbs,
          relPosix: entryRelPosix,
          gitignoreLayers: activeLayers,
          dirKey,
          isSymlink: false,
        });
        continue;
      }

      if (lstat.isFile()) {
        if (isIgnoredByLayers(entryRelPosix, false, activeLayers, rootDockerIgnore)) {
          continue;
        }
        processFile(entryRelPosix, entryAbs, Number(lstat.size));
      }
    }
  }

  // Drain real directories first so every canonical real directory is recorded in
  // visitedDirs before evaluating symlinked directories.
  while (realDirQueue.length > 0 || symlinkDirQueue.length > 0) {
    const nextReal = realDirQueue.shift();
    if (nextReal) {
      visitDirectory(nextReal);
      continue;
    }
    const nextSym = symlinkDirQueue.shift();
    if (nextSym) {
      if (nextSym.dirKey && visitedDirs.has(nextSym.dirKey)) {
        skippedFiles.push({ path: nextSym.relPosix, reason: "symlink_loop" });
        continue;
      }
      if (nextSym.dirKey) {
        visitedDirs.add(nextSym.dirKey);
      }
      visitDirectory(nextSym);
    }
  }

  files.sort((a, b) => utf8Compare(a.path, b.path));
  skippedFiles.sort(
    (a, b) => utf8Compare(a.path, b.path) || utf8Compare(a.reason, b.reason),
  );

  const excluded: ExcludedEntry[] = [...excludedDirCounts.entries()]
    .sort(([a], [b]) => utf8Compare(a, b))
    .map(([dir, file_count]) => ({
      dir,
      file_count,
      reason: "non_runtime_dir" as const,
    }));

  const resolver_config_hash = computeResolverConfigHash(resolverConfigEntries);

  return {
    rootReal,
    files,
    skipped_files: skippedFiles,
    excluded,
    resolver_config_hash,
  };
}
