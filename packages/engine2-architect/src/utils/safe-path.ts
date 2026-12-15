import fs from "node:fs";
import path from "node:path";

export type SafePathErrorCode =
  | "INVALID_REPO_ROOT"
  | "PATH_TRAVERSAL"
  | "SYMLINK_ESCAPE"
  | "FILE_NOT_FOUND";

export class SafePathError extends Error {
  public readonly code: SafePathErrorCode;
  public readonly targetPath: string;

  constructor(code: SafePathErrorCode, targetPath: string, message: string) {
    super(message);
    this.name = "SafePathError";
    this.code = code;
    this.targetPath = targetPath;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface SafePathFsOps {
  realpathSync(p: string): string;
  lstatSync(p: string): { isSymbolicLink(): boolean; isDirectory(): boolean; isFile(): boolean };
}

const DEFAULT_FS_OPS: SafePathFsOps = {
  realpathSync: (p) => fs.realpathSync(p),
  lstatSync: (p) => fs.lstatSync(p),
};

function isSameOrInside(candidateReal: string, baseReal: string): boolean {
  const cand = process.platform === "win32" ? candidateReal.toLowerCase() : candidateReal;
  const base = process.platform === "win32" ? baseReal.toLowerCase() : baseReal;
  if (cand === base) return true;
  const prefix = base.endsWith(path.sep) ? base : base + path.sep;
  return cand.startsWith(prefix);
}

function getErrnoCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

/**
 * Resolves `repoRoot` via `fs.realpathSync(repoRoot)` so Windows OneDrive
 * folder redirection / reparse points on ancestor directories do NOT trigger
 * false symlink rejections.
 */
export function resolveRepoRootReal(
  repoRoot: string,
  fsOps: SafePathFsOps = DEFAULT_FS_OPS,
): string {
  try {
    const real = fsOps.realpathSync(path.resolve(repoRoot));
    const st = fsOps.lstatSync(real);
    if (!st.isDirectory()) {
      throw new SafePathError(
        "INVALID_REPO_ROOT",
        repoRoot,
        `Repository root is not a directory: ${repoRoot}`,
      );
    }
    return real;
  } catch (err) {
    if (err instanceof SafePathError) throw err;
    throw new SafePathError(
      "INVALID_REPO_ROOT",
      repoRoot,
      `Repository root does not exist or is unreadable: ${repoRoot}`,
    );
  }
}

function validateRelativeSecplanSubpath(relTarget: string): string[] {
  if (!relTarget || relTarget.trim().length === 0) {
    throw new SafePathError(
      "PATH_TRAVERSAL",
      relTarget,
      "Empty target path inside .secplan is not allowed",
    );
  }
  if (path.isAbsolute(relTarget) || /^[A-Za-z]:/.test(relTarget)) {
    throw new SafePathError(
      "PATH_TRAVERSAL",
      relTarget,
      `Absolute paths are not allowed inside .secplan: ${relTarget}`,
    );
  }
  const normalizedPosix = relTarget.replace(/\\/g, "/");
  const segments = normalizedPosix.split("/").filter((s) => s.length > 0 && s !== ".");
  if (segments.length === 0 || segments.some((s) => s === "..")) {
    throw new SafePathError(
      "PATH_TRAVERSAL",
      relTarget,
      `Path traversal outside .secplan is not allowed: ${relTarget}`,
    );
  }
  return segments;
}

/**
 * Validates and resolves a read path strictly inside `<realpath(repoRoot)>/.secplan/`.
 * Compares `realpathSync(target)` against `realpathSync(repoRoot)` (OneDrive-safe)
 * and rejects path traversal (`../`) and any symlink escaping `<realpath(repoRoot)>/.secplan/`.
 */
export function resolveSafeSecplanReadPath(
  repoRoot: string,
  relativeInsideSecplan: string,
  fsOps: SafePathFsOps = DEFAULT_FS_OPS,
): string {
  const repoReal = resolveRepoRootReal(repoRoot, fsOps);
  const secplanExpected = path.join(repoReal, ".secplan");
  const segments = validateRelativeSecplanSubpath(relativeInsideSecplan);
  const candidate = path.resolve(secplanExpected, ...segments);

  if (!isSameOrInside(candidate, secplanExpected)) {
    throw new SafePathError(
      "PATH_TRAVERSAL",
      relativeInsideSecplan,
      `Path escapes .secplan boundary: ${relativeInsideSecplan}`,
    );
  }

  // Ensure `.secplan` itself exists and does not escape `<realpath(repoRoot)>/.secplan`
  let secplanReal: string;
  try {
    secplanReal = fsOps.realpathSync(secplanExpected);
  } catch (err) {
    const code = getErrnoCode(err);
    if (code === "ENOENT") {
      throw new SafePathError(
        "FILE_NOT_FOUND",
        candidate,
        `Missing .secplan directory in repository root; re-run Engine 1 first`,
      );
    }
    throw err;
  }

  if (!isSameOrInside(secplanReal, secplanExpected)) {
    throw new SafePathError(
      "SYMLINK_ESCAPE",
      secplanExpected,
      `.secplan resolves outside repository root`,
    );
  }

  let targetReal: string;
  try {
    targetReal = fsOps.realpathSync(candidate);
  } catch (err) {
    const code = getErrnoCode(err);
    if (code === "ENOENT") {
      throw new SafePathError(
        "FILE_NOT_FOUND",
        candidate,
        `Required file not found inside .secplan: ${relativeInsideSecplan}`,
      );
    }
    throw err;
  }

  if (!isSameOrInside(targetReal, secplanExpected)) {
    throw new SafePathError(
      "SYMLINK_ESCAPE",
      candidate,
      `Symlink target resolves outside .secplan boundary: ${relativeInsideSecplan}`,
    );
  }

  return targetReal;
}

/**
 * Validates and resolves a write path strictly inside `<realpath(repoRoot)>/.secplan/`.
 * Compares existing ancestor realpaths against `<realpath(repoRoot)>` (OneDrive-safe)
 * and rejects any symlinked `.secplan` directory, symlinked parent segment, or symlinked
 * target file.
 */
export function resolveSafeSecplanWritePath(
  repoRoot: string,
  relativeInsideSecplan: string,
  fsOps: SafePathFsOps = DEFAULT_FS_OPS,
): string {
  const repoReal = resolveRepoRootReal(repoRoot, fsOps);
  const secplanExpected = path.join(repoReal, ".secplan");
  const segments = validateRelativeSecplanSubpath(relativeInsideSecplan);
  const candidate = path.resolve(secplanExpected, ...segments);

  if (!isSameOrInside(candidate, secplanExpected)) {
    throw new SafePathError(
      "PATH_TRAVERSAL",
      relativeInsideSecplan,
      `Write path escapes .secplan boundary: ${relativeInsideSecplan}`,
    );
  }

  // Walk every existing segment from `<repoReal>` down (`".secplan"`, then remaining segments)
  const checkSegments = [".secplan", ...segments];
  let current = repoReal;
  for (const seg of checkSegments) {
    current = path.join(current, seg);
    let lst: { isSymbolicLink(): boolean; isDirectory(): boolean; isFile(): boolean };
    try {
      lst = fsOps.lstatSync(current);
    } catch (err) {
      const code = getErrnoCode(err);
      if (code === "ENOENT") {
        // Non-existent suffix; verify nearest existing parent resolves inside repoReal
        break;
      }
      throw err;
    }

    if (lst.isSymbolicLink()) {
      throw new SafePathError(
        "SYMLINK_ESCAPE",
        current,
        `Refusing to write through symlink inside .secplan: ${current}`,
      );
    }

    const currentReal = fsOps.realpathSync(current);
    if (!isSameOrInside(currentReal, secplanExpected)) {
      throw new SafePathError(
        "SYMLINK_ESCAPE",
        current,
        `Write segment resolves outside .secplan boundary: ${current}`,
      );
    }
  }

  return candidate;
}
