import fs from "node:fs";
import path from "node:path";
import { toPosix } from "./utils/determinism.js";

export class JailEscapeError extends Error {
  public readonly code = "JAIL_ESCAPE" as const;
  public readonly targetPath: string;

  constructor(message: string, targetPath: string) {
    super(message);
    this.name = "JailEscapeError";
    this.targetPath = targetPath;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export interface JailFsOps {
  realpathSync(p: string): string;
  lstatSync(p: string): Pick<fs.Stats, "isSymbolicLink" | "isDirectory" | "isFile">;
  readlinkSync(p: string): string;
}

const DEFAULT_JAIL_FS_OPS: JailFsOps = {
  realpathSync: (p) => fs.realpathSync(p),
  lstatSync: (p) => fs.lstatSync(p),
  readlinkSync: (p) => fs.readlinkSync(p),
};

export interface WorkspaceJail {
  readonly rootReal: string;
  assertExistingInsideJail(targetPath: string): string;
  assertPathInsideJail(targetPath: string): string;
  assertSafeWritePath(targetPath: string): string;
  toRelativePosix(resolvedInsidePath: string): string;
}

function getErrnoCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function normalizeForBoundary(p: string): string {
  return process.platform === "win32" ? p.toLowerCase() : p;
}

function isWithinRoot(resolvedPath: string, rootReal: string): boolean {
  const normPath = normalizeForBoundary(resolvedPath);
  const normRoot = normalizeForBoundary(rootReal);
  if (normPath === normRoot) {
    return true;
  }
  const prefix = normRoot.endsWith(path.sep) ? normRoot : normRoot + path.sep;
  return normPath.startsWith(prefix);
}

const MAX_SYMLINK_DEPTH = 40;

/**
 * Locks `rootReal = fs.realpathSync(fixedRoot)` once and resolves ALL targets
 * strictly against `rootReal` (never `process.cwd()`).
 */
export function createWorkspaceJail(
  fixedRoot: string,
  fsOps: JailFsOps = DEFAULT_JAIL_FS_OPS,
): WorkspaceJail {
  if (fixedRoot.includes("\0")) {
    throw new JailEscapeError("Workspace root contains null byte", fixedRoot);
  }
  const rootReal = path.resolve(fsOps.realpathSync(fixedRoot));

  function assertPathInsideJailInternal(targetPath: string, depth: number): string {
    if (depth > MAX_SYMLINK_DEPTH) {
      throw new JailEscapeError(
        `Symlink resolution depth exceeded for path: ${targetPath}`,
        targetPath,
      );
    }
    if (targetPath.includes("\0")) {
      throw new JailEscapeError(`Path contains null byte: ${targetPath}`, targetPath);
    }

    const candidate = path.resolve(rootReal, targetPath);
    let current = candidate;
    const remainder: string[] = [];

    for (;;) {
      try {
        const resolvedAncestor = path.resolve(fsOps.realpathSync(current));
        const rejoined =
          remainder.length > 0
            ? path.resolve(resolvedAncestor, ...remainder)
            : resolvedAncestor;
        if (!isWithinRoot(rejoined, rootReal)) {
          throw new JailEscapeError(
            `Path escapes workspace jail: ${targetPath}`,
            targetPath,
          );
        }
        return rejoined;
      } catch (err) {
        if (err instanceof JailEscapeError) {
          throw err;
        }
        const code = getErrnoCode(err);
        if (code === "ELOOP") {
          throw new JailEscapeError(
            `Symlink loop escapes or violates workspace jail: ${targetPath}`,
            targetPath,
          );
        }
        if (code !== "ENOENT" && code !== "ENOTDIR") {
          throw err;
        }

        // Check if `current` is itself a broken symlink before walking to its parent.
        let isDanglingSymlink = false;
        try {
          const lst = fsOps.lstatSync(current);
          if (lst.isSymbolicLink()) {
            isDanglingSymlink = true;
          }
        } catch (lstatErr) {
          const lcode = getErrnoCode(lstatErr);
          if (lcode !== "ENOENT" && lcode !== "ENOTDIR") {
            throw lstatErr;
          }
        }

        if (isDanglingSymlink) {
          const linkTarget = fsOps.readlinkSync(current);
          const resolvedLink = path.resolve(path.dirname(current), linkTarget);
          const nextTarget =
            remainder.length > 0
              ? path.resolve(resolvedLink, ...remainder)
              : resolvedLink;
          return assertPathInsideJailInternal(nextTarget, depth + 1);
        }

        const parent = path.dirname(current);
        if (parent === current) {
          throw new JailEscapeError(
            `Path escapes workspace jail: ${targetPath}`,
            targetPath,
          );
        }
        remainder.unshift(path.basename(current));
        current = parent;
      }
    }
  }

  function assertExistingInsideJail(targetPath: string): string {
    if (targetPath.includes("\0")) {
      throw new JailEscapeError(`Path contains null byte: ${targetPath}`, targetPath);
    }
    const candidate = path.resolve(rootReal, targetPath);
    try {
      const resolved = path.resolve(fsOps.realpathSync(candidate));
      if (!isWithinRoot(resolved, rootReal)) {
        throw new JailEscapeError(
          `Existing path escapes workspace jail: ${targetPath}`,
          targetPath,
        );
      }
      return resolved;
    } catch (err) {
      if (err instanceof JailEscapeError) {
        throw err;
      }
      const code = getErrnoCode(err);
      if (code === "ENOENT" || code === "ENOTDIR") {
        // Prevent existence oracle outside the jail: throw JAIL_ESCAPE if outside root.
        assertPathInsideJailInternal(targetPath, 0);
      }
      throw err;
    }
  }

  function assertPathInsideJail(targetPath: string): string {
    return assertPathInsideJailInternal(targetPath, 0);
  }

  function assertSafeWritePath(targetPath: string): string {
    if (targetPath.includes("\0")) {
      throw new JailEscapeError(`Write path contains null byte: ${targetPath}`, targetPath);
    }
    const candidate = path.resolve(rootReal, targetPath);
    if (!isWithinRoot(candidate, rootReal)) {
      throw new JailEscapeError(
        `Write path escapes workspace jail: ${targetPath}`,
        targetPath,
      );
    }

    const rel = path.relative(rootReal, candidate);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new JailEscapeError(
        `Write path escapes workspace jail: ${targetPath}`,
        targetPath,
      );
    }

    const segments = rel === "" ? [] : rel.split(path.sep).filter(Boolean);
    let current = rootReal;
    for (const segment of segments) {
      current = path.join(current, segment);
      try {
        const lst = fsOps.lstatSync(current);
        if (lst.isSymbolicLink()) {
          throw new JailEscapeError(
            `Refusing write through symlink segment "${segment}" in path: ${targetPath}`,
            targetPath,
          );
        }
      } catch (err) {
        if (err instanceof JailEscapeError) {
          throw err;
        }
        const code = getErrnoCode(err);
        if (code === "ENOENT" || code === "ENOTDIR") {
          break;
        }
        throw err;
      }
    }

    return assertPathInsideJailInternal(candidate, 0);
  }

  function toRelativePosix(resolvedInsidePath: string): string {
    const validated = assertPathInsideJailInternal(resolvedInsidePath, 0);
    return toPosix(path.relative(rootReal, validated));
  }

  return {
    rootReal,
    assertExistingInsideJail,
    assertPathInsideJail,
    assertSafeWritePath,
    toRelativePosix,
  };
}
