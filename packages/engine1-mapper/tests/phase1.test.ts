import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  computeEngineFingerprint,
  createWorkspaceJail,
  hashContent,
  JailEscapeError,
  MAX_FILE_SIZE_BYTES,
  normalizeLF,
  openMapCache,
  toPosix,
  utf8Compare,
  walkWorkspace,
  type StatLike,
  type WalkerFsOps,
} from "../src/index.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFile(filePath: string, content: string | Buffer): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content);
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * Helper to create symlinks in tests:
 * Attempts real OS `fs.symlinkSync` first. If the OS/sandbox refuses symlink creation
 * with `EPERM`, returns a thin `WalkerFsOps` overlay around real `node:fs` that
 * simulates ONLY those symlink entries while keeping all other filesystem operations
 * real on disk.
 */
interface SymlinkSpec {
  linkPath: string;
  targetPath: string;
  type: "file" | "dir";
}

function setupSymlinks(specs: readonly SymlinkSpec[]): { fsOps?: WalkerFsOps; usedRealSymlinks: boolean } {
  const created: string[] = [];
  let allReal = true;

  for (const spec of specs) {
    try {
      fs.mkdirSync(path.dirname(spec.linkPath), { recursive: true });
      const linkType =
        process.platform === "win32" && spec.type === "dir" ? "junction" : spec.type;
      fs.symlinkSync(spec.targetPath, spec.linkPath, linkType);
      created.push(spec.linkPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === "EPERM" || code === "EACCES") {
        allReal = false;
        break;
      }
      throw err;
    }
  }

  if (allReal) {
    return { usedRealSymlinks: true };
  }

  // Clean up any partial real symlinks before using the thin overlay
  for (const p of created) {
    try {
      fs.unlinkSync(p);
    } catch {
      // ignore
    }
  }

  const normKey = (p: string): string => {
    const resolved = path.resolve(p);
    return process.platform === "win32" ? resolved.toLowerCase() : resolved;
  };

  const linkMap = new Map<string, { linkPath: string; targetPath: string }>();
  const dirChildrenMap = new Map<string, Set<string>>();

  for (const spec of specs) {
    const absLink = path.resolve(spec.linkPath);
    linkMap.set(normKey(absLink), { linkPath: absLink, targetPath: spec.targetPath });
    const parentKey = normKey(path.dirname(absLink));
    const childName = path.basename(absLink);
    let children = dirChildrenMap.get(parentKey);
    if (!children) {
      children = new Set<string>();
      dirChildrenMap.set(parentKey, children);
    }
    children.add(childName);
  }

  function resolveThroughLinks(p: string, depth = 0): string {
    if (depth > 40) {
      const err = new Error(`ELOOP: too many levels of symbolic links, '${p}'`) as NodeJS.ErrnoException;
      err.code = "ELOOP";
      throw err;
    }
    const abs = path.resolve(p);
    const direct = linkMap.get(normKey(abs));
    if (direct) {
      const next = path.resolve(path.dirname(direct.linkPath), direct.targetPath);
      return resolveThroughLinks(next, depth + 1);
    }

    // Check if any ancestor segment is a virtual symlink
    const parsed = path.parse(abs);
    const rel = abs.slice(parsed.root.length);
    const segments = rel.split(path.sep).filter(Boolean);
    let cur = parsed.root;
    for (let i = 0; i < segments.length; i++) {
      cur = path.join(cur, segments[i]!);
      const hit = linkMap.get(normKey(cur));
      if (hit) {
        const target = path.resolve(path.dirname(hit.linkPath), hit.targetPath);
        const rest = segments.slice(i + 1);
        const combined = rest.length > 0 ? path.resolve(target, ...rest) : target;
        return resolveThroughLinks(combined, depth + 1);
      }
    }

    return abs;
  }

  const symlinkStatLike: StatLike = {
    dev: 0n,
    ino: 0n,
    size: 0n,
    isSymbolicLink: () => true,
    isDirectory: () => false,
    isFile: () => false,
  };

  const fsOps: WalkerFsOps = {
    realpathSync(p: string): string {
      const resolved = resolveThroughLinks(p);
      return fs.realpathSync(resolved);
    },
    lstatSync(p: string): StatLike {
      const abs = path.resolve(p);
      if (linkMap.has(normKey(abs))) {
        return symlinkStatLike;
      }
      // If an ancestor is a virtual symlink, resolve ancestor first
      const parentResolved = resolveThroughLinks(path.dirname(abs));
      const adjusted = path.join(parentResolved, path.basename(abs));
      if (linkMap.has(normKey(adjusted))) {
        return symlinkStatLike;
      }
      return fs.lstatSync(adjusted);
    },
    readlinkSync(p: string): string {
      const abs = path.resolve(p);
      const hit = linkMap.get(normKey(abs));
      if (hit) {
        return hit.targetPath;
      }
      return fs.readlinkSync(abs);
    },
    statSync(p: string, opts?: { bigint: true }): StatLike {
      const resolved = resolveThroughLinks(p);
      return opts?.bigint ? fs.statSync(resolved, { bigint: true }) : fs.statSync(resolved);
    },
    readdirSync(p: string): string[] {
      const resolved = resolveThroughLinks(p);
      const entries = new Set<string>(fs.readdirSync(resolved));
      const extra = dirChildrenMap.get(normKey(resolved));
      if (extra) {
        for (const name of extra) {
          entries.add(name);
        }
      }
      return [...entries];
    },
    readFileSync(p: string): Buffer {
      const resolved = resolveThroughLinks(p);
      return fs.readFileSync(resolved);
    },
  };

  return { fsOps, usedRealSymlinks: false };
}

describe("Phase 1: Determinism Utilities", () => {
  it("normalizes CRLF/LF identically and produces 32-char blake2b512 hex hashes", () => {
    const lf = "const a = 1;\nconst b = 2;\n";
    const crlf = "const a = 1;\r\nconst b = 2;\r\n";

    expect(normalizeLF(crlf)).toBe(lf);
    const hashLf = hashContent(lf);
    const hashCrlf = hashContent(crlf);
    expect(hashLf).toBe(hashCrlf);
    expect(hashLf).toMatch(/^[0-9a-f]{32}$/);
  });

  it("converts Windows separators to POSIX", () => {
    expect(toPosix("src\\utils\\determinism.ts")).toBe("src/utils/determinism.ts");
  });

  it("sorts strictly by UTF-8 byte order (\\uE000 before \\u{1F600}, unlike JS UTF-16 <)", () => {
    const pua = "\uE000"; // UTF-16: 0xE000, UTF-8: EE 80 80
    const emoji = "\u{1F600}"; // UTF-16: D83D DE00, UTF-8: F0 9F 98 80

    // Sanity check: JS UTF-16 `<` puts emoji before pua
    expect(emoji < pua).toBe(true);
    // True UTF-8 byte order puts pua before emoji
    expect(utf8Compare(pua, emoji)).toBeLessThan(0);
    expect(utf8Compare(emoji, pua)).toBeGreaterThan(0);
    expect([emoji, pua].sort(utf8Compare)).toEqual([pua, emoji]);
  });
});

describe("Phase 1: Fixed Workspace Jail", () => {
  it("resolves valid relative path against rootReal even when process.cwd() differs", () => {
    const ws = makeTempDir("engine1-jail-ws-");
    const otherDir = makeTempDir("engine1-jail-other-");
    const aPath = path.join(ws, "a.ts");
    writeFile(aPath, "export const a = 1;\n");

    const jail = createWorkspaceJail(ws);
    const originalCwd = process.cwd();
    try {
      process.chdir(otherDir);
      const resolvedExisting = jail.assertExistingInsideJail("a.ts");
      expect(resolvedExisting).toBe(fs.realpathSync(aPath));

      const resolvedPath = jail.assertPathInsideJail("a.ts");
      expect(resolvedPath).toBe(fs.realpathSync(aPath));
    } finally {
      process.chdir(originalCwd);
    }
  });

  it("allows deleted files inside root via assertPathInsideJail without throwing ENOENT", () => {
    const ws = makeTempDir("engine1-jail-del-");
    const deletedFile = path.join(ws, "src", "removed.ts");
    writeFile(deletedFile, "export const x = 1;\n");
    fs.unlinkSync(deletedFile);

    const jail = createWorkspaceJail(ws);
    const validated = jail.assertPathInsideJail("src/removed.ts");
    expect(validated).toBe(path.join(jail.rootReal, "src", "removed.ts"));

    // Deeply nested never-existed / deleted directory path inside root also passes
    const deepDeleted = jail.assertPathInsideJail("gone-dir/nested/old.ts");
    expect(deepDeleted).toBe(path.join(jail.rootReal, "gone-dir", "nested", "old.ts"));
  });

  it("rejects existing outside sibling file (../<workspace>-evil/secret.txt) and '/' with JAIL_ESCAPE", () => {
    const parent = makeTempDir("engine1-jail-parent-");
    const ws = path.join(parent, "workspace");
    const evilSibling = path.join(parent, "workspace-evil");
    fs.mkdirSync(ws, { recursive: true });
    writeFile(path.join(evilSibling, "secret.txt"), "top-secret\n");

    const jail = createWorkspaceJail(ws);

    const siblingRel = "../workspace-evil/secret.txt";
    const siblingAbs = path.join(evilSibling, "secret.txt");

    for (const target of [siblingRel, siblingAbs, "/"]) {
      for (const fn of [
        () => jail.assertExistingInsideJail(target),
        () => jail.assertPathInsideJail(target),
        () => jail.assertSafeWritePath(target),
      ]) {
        let caught: unknown;
        try {
          fn();
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(JailEscapeError);
        expect((caught as JailEscapeError).code).toBe("JAIL_ESCAPE");
      }
    }
  });

  it("refuses writes through a symlinked .secplan directory or symlinked output file", () => {
    const parent = makeTempDir("engine1-jail-secplan-");
    const ws = path.join(parent, "workspace");
    const outsideTarget = path.join(parent, "outside-secplan");
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(outsideTarget, { recursive: true });

    const { fsOps } = setupSymlinks([
      {
        linkPath: path.join(ws, ".secplan"),
        targetPath: outsideTarget,
        type: "dir",
      },
    ]);

    const jail = createWorkspaceJail(ws, fsOps);

    let caught: unknown;
    try {
      jail.assertSafeWritePath(".secplan/map.db");
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(JailEscapeError);
    expect((caught as JailEscapeError).code).toBe("JAIL_ESCAPE");

    // MapCache must also refuse to open when .secplan is symlinked
    expect(() =>
      openMapCache(jail, {
        resolverConfigHash: "hash1",
        engineFingerprint: "fp1",
      }),
    ).toThrow(JailEscapeError);
  });

  it("refuses writes when .secplan is real but the target output file is a symlink", () => {
    const parent = makeTempDir("engine1-jail-filelink-");
    const ws = path.join(parent, "workspace");
    const outsideFile = path.join(parent, "outside.json");
    fs.mkdirSync(path.join(ws, ".secplan"), { recursive: true });
    writeFile(outsideFile, "{}\n");

    const { fsOps } = setupSymlinks([
      {
        linkPath: path.join(ws, ".secplan", "structural-map.json"),
        targetPath: outsideFile,
        type: "file",
      },
    ]);

    const jail = createWorkspaceJail(ws, fsOps);
    expect(() => jail.assertSafeWritePath(".secplan/structural-map.json")).toThrow(
      JailEscapeError,
    );
  });
});

describe("Phase 1: File Walker", () => {
  it("records symlink_escape, symlink_loop, broken_symlink, binary, minified, and oversized in skipped_files", () => {
    const parent = makeTempDir("engine1-walk-parent-");
    const ws = path.join(parent, "workspace");
    const outside = path.join(parent, "workspace-outside");
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(outside, { recursive: true });

    // Valid source file
    writeFile(path.join(ws, "src", "app.ts"), "export const ok = true;\n");

    // Outside file target for symlink_escape
    const outsideFile = path.join(outside, "escape-target.txt");
    writeFile(outsideFile, "outside\n");

    // Binary file (null byte within first 8 KB)
    const binBuf = Buffer.from([0x48, 0x65, 0x6c, 0x00, 0x6f]);
    writeFile(path.join(ws, "assets", "logo.bin"), binBuf);

    // Minified file (avg line length > 500 chars, with trailing newline)
    writeFile(path.join(ws, "dist-bundle", "min.js"), "a".repeat(600) + "\n");

    // Oversized file (> 512 KB)
    writeFile(
      path.join(ws, "large", "big.txt"),
      "x\n".repeat(Math.ceil((MAX_FILE_SIZE_BYTES + 1024) / 2)),
    );

    // Always-skipped directories should NOT appear in files or skipped_files
    writeFile(path.join(ws, ".git", "HEAD"), "ref: refs/heads/main\n");
    writeFile(path.join(ws, "node_modules", "pkg", "index.js"), "module.exports = 1;\n");
    writeFile(path.join(ws, ".secplan", "map.db"), "ignored\n");

    // .gitignore and .dockerignore filtering
    writeFile(path.join(ws, ".gitignore"), "ignored-by-git.ts\n");
    writeFile(path.join(ws, ".dockerignore"), "ignored-by-docker.ts\n");
    writeFile(path.join(ws, "ignored-by-git.ts"), "export const g = 1;\n");
    writeFile(path.join(ws, "ignored-by-docker.ts"), "export const d = 1;\n");

    // Directory for symlink_loop
    fs.mkdirSync(path.join(ws, "sub"), { recursive: true });

    const { fsOps } = setupSymlinks([
      {
        linkPath: path.join(ws, "escape-link.txt"),
        targetPath: outsideFile,
        type: "file",
      },
      {
        linkPath: path.join(ws, "sub", "loop-dir"),
        targetPath: ws,
        type: "dir",
      },
      {
        linkPath: path.join(ws, "broken-link.ts"),
        targetPath: path.join(ws, "does-not-exist-anywhere.ts"),
        type: "file",
      },
    ]);

    const result = walkWorkspace(ws, { fsOps });

    const walkedPaths = result.files.map((f) => f.path);
    expect(walkedPaths).toContain("src/app.ts");
    expect(walkedPaths).not.toContain("ignored-by-git.ts");
    expect(walkedPaths).not.toContain("ignored-by-docker.ts");
    expect(walkedPaths.some((p) => p.startsWith(".git/"))).toBe(false);
    expect(walkedPaths.some((p) => p.startsWith("node_modules/"))).toBe(false);
    expect(walkedPaths.some((p) => p.startsWith(".secplan/"))).toBe(false);

    const skippedMap = new Map(result.skipped_files.map((s) => [s.path, s.reason]));
    expect(skippedMap.get("escape-link.txt")).toBe("symlink_escape");
    expect(skippedMap.get("sub/loop-dir")).toBe("symlink_loop");
    expect(skippedMap.get("broken-link.ts")).toBe("broken_symlink");
    expect(skippedMap.get("assets/logo.bin")).toBe("binary");
    expect(skippedMap.get("dist-bundle/min.js")).toBe("minified");
    expect(skippedMap.get("large/big.txt")).toBe("oversized");
  });

  it("produces identical contentHash for CRLF and LF files", () => {
    const wsLf = makeTempDir("engine1-walk-lf-");
    const wsCrlf = makeTempDir("engine1-walk-crlf-");

    writeFile(path.join(wsLf, "index.ts"), "export function hi() {\n  return 42;\n}\n");
    writeFile(path.join(wsCrlf, "index.ts"), "export function hi() {\r\n  return 42;\r\n}\r\n");

    const resLf = walkWorkspace(wsLf);
    const resCrlf = walkWorkspace(wsCrlf);

    expect(resLf.files[0]?.contentHash).toBe(resCrlf.files[0]?.contentHash);
  });

  it("updates resolver_config_hash on tsconfig.json edit and package.json exports edit (not description edit)", () => {
    const ws = makeTempDir("engine1-walk-cfg-");
    const tsconfigPath = path.join(ws, "tsconfig.json");
    const pkgPath = path.join(ws, "package.json");

    writeFile(tsconfigPath, JSON.stringify({ compilerOptions: { paths: { "@/*": ["./src/*"] } } }, null, 2));
    writeFile(
      pkgPath,
      JSON.stringify({ name: "demo", description: "v1", exports: { ".": "./src/index.ts" } }, null, 2),
    );
    writeFile(path.join(ws, "src", "index.ts"), "export const x = 1;\n");

    const hash1 = walkWorkspace(ws).resolver_config_hash;

    // Editing package.json description (non-resolver field) must NOT change hash
    writeFile(
      pkgPath,
      JSON.stringify({ name: "demo", description: "v2-changed", exports: { ".": "./src/index.ts" } }, null, 2),
    );
    const hashAfterDescEdit = walkWorkspace(ws).resolver_config_hash;
    expect(hashAfterDescEdit).toBe(hash1);

    // Editing tsconfig.json MUST change resolver_config_hash
    writeFile(
      tsconfigPath,
      JSON.stringify({ compilerOptions: { paths: { "@/*": ["./lib/*"] } } }, null, 2),
    );
    const hashAfterTsconfigEdit = walkWorkspace(ws).resolver_config_hash;
    expect(hashAfterTsconfigEdit).not.toBe(hash1);

    // Editing package.json exports MUST change resolver_config_hash
    writeFile(
      pkgPath,
      JSON.stringify({ name: "demo", description: "v2-changed", exports: { ".": "./dist/index.js" } }, null, 2),
    );
    const hashAfterExportsEdit = walkWorkspace(ws).resolver_config_hash;
    expect(hashAfterExportsEdit).not.toBe(hashAfterTsconfigEdit);

    // Adding nested tsconfig.base.json, jsconfig.json, pyproject.toml, and go.mod each change resolver_config_hash
    writeFile(path.join(ws, "packages", "a", "tsconfig.base.json"), '{"compilerOptions":{}}\n');
    const hashAfterNestedTs = walkWorkspace(ws).resolver_config_hash;
    expect(hashAfterNestedTs).not.toBe(hashAfterExportsEdit);

    writeFile(path.join(ws, "jsconfig.json"), '{"compilerOptions":{}}\n');
    const hashAfterJsconfig = walkWorkspace(ws).resolver_config_hash;
    expect(hashAfterJsconfig).not.toBe(hashAfterNestedTs);

    writeFile(path.join(ws, "pyproject.toml"), '[project]\nname = "demo"\n');
    const hashAfterPyproject = walkWorkspace(ws).resolver_config_hash;
    expect(hashAfterPyproject).not.toBe(hashAfterJsconfig);

    writeFile(path.join(ws, "go.mod"), "module example.com/demo\n\ngo 1.22\n");
    const hashAfterGoMod = walkWorkspace(ws).resolver_config_hash;
    expect(hashAfterGoMod).not.toBe(hashAfterPyproject);
  });

  it("sorts walked files using true UTF-8 byte order (\\uE000 before \\u{1F600})", () => {
    const ws = makeTempDir("engine1-walk-utf8-");
    const puaName = "\uE000.ts";
    const emojiName = "\u{1F600}.ts";

    writeFile(path.join(ws, emojiName), "export const emoji = 1;\n");
    writeFile(path.join(ws, puaName), "export const pua = 2;\n");

    const result = walkWorkspace(ws);
    const names = result.files.map((f) => f.path);
    expect(names).toEqual([puaName, emojiName]);
  });

  it("never hashes or exposes .env* secret values (extracts keys only)", () => {
    const ws1 = makeTempDir("engine1-walk-env1-");
    const ws2 = makeTempDir("engine1-walk-env2-");

    writeFile(
      path.join(ws1, ".env"),
      "# Secret config\nDATABASE_URL=postgres://admin:SUPER_SECRET_1@db/app\nexport STRIPE_KEY=sk_live_secret_AAA\n",
    );
    writeFile(
      path.join(ws2, ".env"),
      "# Secret config\nDATABASE_URL=postgres://admin:COMPLETELY_DIFFERENT_2@db/app\nexport STRIPE_KEY=sk_live_secret_BBB\n",
    );

    const r1 = walkWorkspace(ws1);
    const r2 = walkWorkspace(ws2);

    expect(r1.files).toHaveLength(1);
    expect(r1.files[0]?.isEnvFile).toBe(true);
    expect(r1.files[0]?.envKeys).toEqual(["DATABASE_URL", "STRIPE_KEY"]);
    // Hash depends ONLY on key names, NEVER on secret values
    expect(r1.files[0]?.contentHash).toBe(r2.files[0]?.contentHash);
    expect(JSON.stringify(r1)).not.toContain("SUPER_SECRET_1");
    expect(JSON.stringify(r1)).not.toContain("sk_live_secret_AAA");
  });
});

describe("Phase 1: SQLite WAL Cache", () => {
  it("opens WAL mode, creates idx_file_edges_dst, and terminates cleanly on cyclic multi-path reverse dependents", () => {
    const ws = makeTempDir("engine1-cache-cycle-");
    const cache = openMapCache(ws, {
      resolverConfigHash: "cfg-1",
      engineFingerprint: "fp-1",
    });

    try {
      expect(cache.getJournalMode().toLowerCase()).toBe("wal");
      expect(cache.hasIndex("idx_file_edges_dst")).toBe(true);

      // Synthetic cyclic graph:
      // a.ts -> b.ts -> c.ts -> a.ts
      // entry.ts -> a.ts
      // x.ts -> y.ts
      cache.upsertFile("a.ts", "ha", "{}");
      cache.upsertFile("b.ts", "hb", "{}");
      cache.upsertFile("c.ts", "hc", "{}");
      cache.upsertFile("entry.ts", "he", "{}");
      cache.upsertFile("x.ts", "hx", "{}");
      cache.upsertFile("y.ts", "hy", "{}");

      cache.replaceFileEdges("a.ts", ["b.ts"]);
      cache.replaceFileEdges("b.ts", ["c.ts"]);
      cache.replaceFileEdges("c.ts", ["a.ts"]);
      cache.replaceFileEdges("entry.ts", ["a.ts"]);
      cache.replaceFileEdges("x.ts", ["y.ts"]);

      // Multi-path query touching both a cycle and a separate chain
      const rev = cache.getReverseDependents(["b.ts", "y.ts"]);
      expect(rev).toEqual(["a.ts", "b.ts", "c.ts", "entry.ts", "x.ts"]);

      // Acyclic query does not spuriously include seed itself
      expect(cache.getReverseDependents(["y.ts"])).toEqual(["x.ts"]);
      expect(cache.getReverseDependents(["x.ts"])).toEqual([]);
      expect(cache.getReverseDependents([])).toEqual([]);
    } finally {
      cache.close();
    }
  });

  it("finds deleted-file reverse dependents BEFORE deleting ghost rows, edges, and aliases", () => {
    const ws = makeTempDir("engine1-cache-del-");
    const cache = openMapCache(ws, {
      resolverConfigHash: "cfg-1",
      engineFingerprint: "fp-1",
    });

    try {
      // entry.ts -> consumer.ts -> deleted.ts
      cache.upsertFile("entry.ts", "h-entry", "{}");
      cache.upsertFile("consumer.ts", "h-consumer", "{}");
      cache.upsertFile("deleted.ts", "h-deleted", "{}");
      cache.upsertFile("untouched.ts", "h-untouched", "{}");

      cache.replaceFileEdges("entry.ts", ["consumer.ts"]);
      cache.replaceFileEdges("consumer.ts", ["deleted.ts"]);
      cache.replaceImportAliases("consumer.ts", [
        { local_name: "helper", imported_name: "helper", dst_path: "deleted.ts" },
      ]);
      cache.setLlmCache("deleted.ts::helper", "skel-1", '{"tag":"other"}');
      cache.setLlmCache("untouched.ts::fn", "skel-2", '{"tag":"other"}');

      // Now deleted.ts is gone from currentFiles while entry/consumer/untouched remain unchanged
      const plan = cache.applyIncrementalInvalidation([
        { path: "entry.ts", contentHash: "h-entry" },
        { path: "consumer.ts", contentHash: "h-consumer" },
        { path: "untouched.ts", contentHash: "h-untouched" },
      ]);

      expect(plan.deletedFiles).toEqual(["deleted.ts"]);
      // Found BEFORE ghost edges were deleted!
      expect(plan.reverseDependents).toEqual(["consumer.ts", "entry.ts"]);
      expect(plan.dirtyFiles).toEqual(["consumer.ts", "entry.ts"]);

      // Ghost rows, edges, aliases, and deleted file llm_cache entries are cleaned up afterward
      expect(cache.getFile("deleted.ts")).toBeUndefined();
      expect(cache.getFileEdges()).toEqual([
        { src_path: "entry.ts", dst_path: "consumer.ts" },
      ]);
      expect(cache.getImportAliases("consumer.ts")).toEqual([]);
      expect(cache.getLlmCache("deleted.ts::helper", "skel-1")).toBeUndefined();
      expect(cache.getLlmCache("untouched.ts::fn", "skel-2")).toBe('{"tag":"other"}');
    } finally {
      cache.close();
    }
  });

  it("wipes all cache tables when engine_fingerprint or resolver_config_hash changes", () => {
    const ws = makeTempDir("engine1-cache-wipe-");

    const cache1 = openMapCache(ws, {
      resolverConfigHash: "cfg-v1",
      engineFingerprint: "fp-v1",
    });
    expect(cache1.wasWiped).toBe(false);
    cache1.upsertFile("a.ts", "ha", '{"ok":true}');
    cache1.replaceFileEdges("a.ts", ["b.ts"]);
    cache1.replaceUnresolvedImports("a.ts", ["./missing"]);
    cache1.replaceImportAliases("a.ts", [
      { local_name: "ns", imported_name: "*", dst_path: "b.ts" },
    ]);
    cache1.setLlmCache("a.ts::fn", "sk1", '{"kind":"handler"}');
    cache1.close();

    // Same metadata -> cache preserved
    const cacheSame = openMapCache(ws, {
      resolverConfigHash: "cfg-v1",
      engineFingerprint: "fp-v1",
    });
    expect(cacheSame.wasWiped).toBe(false);
    expect(cacheSame.getAllFiles()).toHaveLength(1);
    cacheSame.close();

    // Changed engine_fingerprint -> wipes all tables cleanly
    const cache2 = openMapCache(ws, {
      resolverConfigHash: "cfg-v1",
      engineFingerprint: "fp-v2",
    });
    try {
      expect(cache2.wasWiped).toBe(true);
      expect(cache2.wipeReason).toBe("engine_fingerprint_changed");
      expect(cache2.getAllFiles()).toEqual([]);
      expect(cache2.getFileEdges()).toEqual([]);
      expect(cache2.getUnresolvedImports()).toEqual([]);
      expect(cache2.getImportAliases()).toEqual([]);
      expect(cache2.getLlmCache("a.ts::fn", "sk1")).toBeUndefined();
      expect(cache2.getMeta("engine_fingerprint")).toBe("fp-v2");
    } finally {
      cache2.close();
    }

    // Re-seed and test resolver_config_hash change wipe
    const cache3 = openMapCache(ws, {
      resolverConfigHash: "cfg-v1",
      engineFingerprint: "fp-v2",
    });
    cache3.upsertFile("a.ts", "ha", "{}");
    cache3.close();

    const cache4 = openMapCache(ws, {
      resolverConfigHash: "cfg-v2",
      engineFingerprint: "fp-v2",
    });
    try {
      expect(cache4.wasWiped).toBe(true);
      expect(cache4.wipeReason).toBe("resolver_config_hash_changed");
      expect(cache4.getAllFiles()).toEqual([]);
    } finally {
      cache4.close();
    }
  });

  it("marks importers in unresolved_imports dirty whenever new files are added", () => {
    const ws = makeTempDir("engine1-cache-unres-");
    const cache = openMapCache(ws, {
      resolverConfigHash: "cfg-1",
      engineFingerprint: "fp-1",
    });

    try {
      cache.upsertFile("a.ts", "h-a", "{}");
      cache.upsertFile("clean.ts", "h-clean", "{}");
      cache.replaceUnresolvedImports("a.ts", ["./helper"]);

      // No new files -> a.ts is NOT invalidated
      const planNoAdd = cache.applyIncrementalInvalidation([
        { path: "a.ts", contentHash: "h-a" },
        { path: "clean.ts", contentHash: "h-clean" },
      ]);
      expect(planNoAdd.dirtyFiles).toEqual([]);
      expect(planNoAdd.unresolvedImporters).toEqual([]);

      // New file helper.ts arrives -> a.ts (which had unresolved import) MUST be marked dirty!
      const planWithAdd = cache.applyIncrementalInvalidation([
        { path: "a.ts", contentHash: "h-a" },
        { path: "clean.ts", contentHash: "h-clean" },
        { path: "helper.ts", contentHash: "h-helper" },
      ]);
      expect(planWithAdd.addedFiles).toEqual(["helper.ts"]);
      expect(planWithAdd.unresolvedImporters).toEqual(["a.ts"]);
      expect(planWithAdd.dirtyFiles).toEqual(["a.ts", "helper.ts"]);
    } finally {
      cache.close();
    }
  });

  it("computes deterministic engine_fingerprint sensitive to .scm query content", () => {
    const qDir = makeTempDir("engine1-queries-");
    writeFile(path.join(qDir, "ts.scm"), "(function_declaration) @fn\n");
    const fp1 = computeEngineFingerprint({ queriesDir: qDir });
    expect(fp1).toMatch(/^[0-9a-f]{32}$/);

    // CRLF vs LF yields identical fingerprint
    writeFile(path.join(qDir, "ts.scm"), "(function_declaration) @fn\r\n");
    expect(computeEngineFingerprint({ queriesDir: qDir })).toBe(fp1);

    // Changing query text changes fingerprint
    writeFile(path.join(qDir, "ts.scm"), "(class_declaration) @cls\n");
    expect(computeEngineFingerprint({ queriesDir: qDir })).not.toBe(fp1);
  });
});
