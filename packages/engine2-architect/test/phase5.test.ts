import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  MAX_STRUCTURAL_MAP_BYTES,
  SafePathError,
  UNTRUSTED_DATA_NOTICE,
  compileSecurityArchitecture,
  parseEngine1StructuralMap,
  renderArchitectureMarkdown,
  resolveSafeSecplanReadPath,
  resolveSafeSecplanWritePath,
  type Engine1StructuralMap,
} from "../src/index.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(currentDir, "..");
const cliPath = path.join(pkgRoot, "dist", "cli.js");
const sampleFixturePath = path.join(currentDir, "fixtures", "sample-structural-map.json");

export const PINNED_SAMPLE_ARCHITECTURE_HASH =
  "808748756ca7250faede08c4e5f43b001b273bebd1d31dcd9b87204aaaaf4b70";

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runCliSubprocess(args: string[]): {
  status: number | null;
  stdout: string;
  stderr: string;
} {
  const res = spawnSync(process.execPath, [cliPath, ...args], {
    encoding: "utf8",
  });
  return {
    status: res.status,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function assertSingleLineErrorNoStack(stderr: string): void {
  const trimmed = stderr.trim();
  expect(trimmed.length).toBeGreaterThan(0);
  expect(trimmed.split(/\r?\n/)).toHaveLength(1);
  expect(trimmed).not.toMatch(/\bat\s+\S+\s*\(/);
}

describe("Phase 5.1 — Untrusted-Data Escaping & Control-Char Stripping (JSON & Markdown)", () => {
  it("escapes foo\\|bar -> foo\\\\\\|bar, strips bidi/zero-width/line/paragraph separators, and escapes Markdown metacharacters in MD and JSON", () => {
    const hostileMap: Engine1StructuralMap = {
      schema_version: "1.1.0",
      packages: [{ root_dir: ".", ecosystem: "npm", framework: "express" }],
      files: [
        {
          path: "src/foo\\|bar\u202E\u200B\u2028\u2029`tick`<tag>[link]\r\n.ts",
          directives: [],
          has_multipart: false,
          has_realtime: false,
        },
      ],
      skipped_files: [
        {
          path: "bad\\|file\u202E<img src=x>[pwn]`cmd`",
          reason: "binary\nwith\u200Bnewline",
        },
      ],
      unresolved_imports: [],
      opaque_edges: [],
      entry_points: [
        {
          route_id: "POST /api/foo\\|bar/<id>`x`[y]\u202E::handler",
          framework: "express",
          method: "POST",
          path: "/api/foo\\|bar/<id>`x`[y]\u202E",
          file_path: "src/foo\\|bar\u202E\u200B\u2028\u2029`tick`<tag>[link]\r\n.ts",
          middlewares: [],
          guards: [],
          validators: [],
          body_mode: "json",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
      ],
      next_middlewares: [],
      prisma_models: [],
      sql_tables: [
        {
          name: "tbl_foo\\|bar\u202E\u200B<script>[a]`b`",
          columns: [{ name: "id" }],
          rls_enabled: false,
          rls_forced: false,
        },
      ],
      sql_policies: [],
      external_sdk_calls: [
        {
          provider: "http_client",
          sdk_package: "fetch",
          call_expression: "fetch(`evil|url`)",
          file_path: "src/foo\\|bar\u202E\u200B\u2028\u2029`tick`<tag>[link]\r\n.ts",
        },
      ],
      env_vars: [
        {
          name: "ENV_foo\\|bar\u202E\u200B\u2028\u2029`x`<y>[z]",
          sources: [{ file_path: ".env", kind: "dotenv" }],
        },
      ],
      env_vars_dynamic: [],
      lockfile_dependencies: [
        { ecosystem: "npm", name: "express", version: "5.0.0", is_direct: true },
      ],
    };

    const loaded = parseEngine1StructuralMap(JSON.stringify(hostileMap));
    const arch = compileSecurityArchitecture(loaded, { levelOverride: "L2" });
    const jsonOut = JSON.stringify(arch, null, 2);
    const mdOut = renderArchitectureMarkdown(arch);

    // 1. JSON must carry untrusted_data_notice and contain ZERO raw control/bidi/separator chars
    expect(arch.untrusted_data_notice).toBe(UNTRUSTED_DATA_NOTICE);
    expect(jsonOut).not.toMatch(/[\u202E\u200B\u2028\u2029\u0000]/);

    // 2. Markdown must carry top-level untrusted-data warning banner
    expect(mdOut).toContain(`> **UNTRUSTED DATA WARNING:** ${UNTRUSTED_DATA_NOTICE}`);
    expect(mdOut).not.toMatch(/[\u202E\u200B\u2028\u2029\u0000]/);

    // 3. Exact escaping order probe across routes, tables, env vars, SDK calls, files, and warnings:
    //    `foo\|bar` -> `foo\\\|bar`
    expect(mdOut).toContain("foo\\\\\\|bar");
    expect(mdOut).toContain("\\<script\\>");
    expect(mdOut).toContain("\\[link\\]");
    expect(mdOut).toContain("\\`tick\\`");
    expect(mdOut).toContain("\\<tag\\>");
    expect(mdOut).toContain("ENV_foo\\\\\\|bar");
    expect(mdOut).toContain("fetch(\\`evil\\|url\\`)");
    expect(mdOut).toContain("bad\\\\\\|file\\<img src=x\\>\\[pwn\\]\\`cmd\\`");
    expect(mdOut).not.toContain("<script>");
    expect(mdOut).not.toContain("<img src=x>");
  });
});

describe("Phase 5.2 — CLI Exit Codes & Single-Line Structured Errors (No Stack Traces)", () => {
  it("exits 1 with single-line stderr on missing file, malformed JSON, >50 MB file, missing required fields, and invalid flags", () => {
    const rootDir = makeTempDir("engine2-cli-errors-");
    try {
      // 1. Missing .secplan / structural-map.json
      const missingRes = runCliSubprocess(["--repo", rootDir]);
      expect(missingRes.status).toBe(1);
      assertSingleLineErrorNoStack(missingRes.stderr);

      const secplanDir = path.join(rootDir, ".secplan");
      fs.mkdirSync(secplanDir);
      const mapPath = path.join(secplanDir, "structural-map.json");

      // 2. Malformed JSON
      fs.writeFileSync(mapPath, "{ invalid\njson", "utf8");
      const malformedRes = runCliSubprocess(["--repo", rootDir]);
      expect(malformedRes.status).toBe(1);
      assertSingleLineErrorNoStack(malformedRes.stderr);

      // 3. >50 MB file
      const fd = fs.openSync(mapPath, "w");
      try {
        fs.writeSync(fd, "not-even-json");
        fs.ftruncateSync(fd, MAX_STRUCTURAL_MAP_BYTES + 1);
      } finally {
        fs.closeSync(fd);
      }
      const hugeRes = runCliSubprocess(["--repo", rootDir]);
      expect(hugeRes.status).toBe(1);
      assertSingleLineErrorNoStack(hugeRes.stderr);
      expect(hugeRes.stderr).toContain("FILE_TOO_LARGE");

      // 4. Missing required v1.1.0 fields (`directives`, `packages`, `is_direct`, `ecosystem`) -> "re-run Engine 1"
      const baseSample = JSON.parse(fs.readFileSync(sampleFixturePath, "utf8")) as Record<
        string,
        unknown
      >;
      const missingCases: Array<{
        label: string;
        mutate: (obj: Record<string, unknown>) => void;
      }> = [
        {
          label: "directives",
          mutate: (o) => {
            delete (o.files as Array<Record<string, unknown>>)[0]!.directives;
          },
        },
        {
          label: "packages",
          mutate: (o) => {
            delete o.packages;
          },
        },
        {
          label: "is_direct",
          mutate: (o) => {
            delete (o.lockfile_dependencies as Array<Record<string, unknown>>)[0]!.is_direct;
          },
        },
        {
          label: "ecosystem",
          mutate: (o) => {
            delete (o.packages as Array<Record<string, unknown>>)[0]!.ecosystem;
          },
        },
      ];

      for (const tc of missingCases) {
        const clone = structuredClone(baseSample);
        tc.mutate(clone);
        fs.writeFileSync(mapPath, JSON.stringify(clone), "utf8");
        const res = runCliSubprocess(["--repo", rootDir]);
        expect(res.status, tc.label).toBe(1);
        assertSingleLineErrorNoStack(res.stderr);
        expect(res.stderr, tc.label).toContain("re-run Engine 1");
      }

      // 5. Invalid --domain and invalid --level
      fs.copyFileSync(sampleFixturePath, mapPath);
      const badDomainRes = runCliSubprocess(["--repo", rootDir, "--domain", "invalid_domain"]);
      expect(badDomainRes.status).toBe(1);
      assertSingleLineErrorNoStack(badDomainRes.stderr);

      const badLevelRes = runCliSubprocess(["--repo", rootDir, "--level", "L9"]);
      expect(badLevelRes.status).toBe(1);
      assertSingleLineErrorNoStack(badLevelRes.stderr);
    } finally {
      fs.rmSync(rootDir, { recursive: true, force: true });
    }
  });
});

describe("Phase 5.3 — Symlink & Path-Traversal Guard", () => {
  it("rejects ../ path traversal and symlinked/junctioned .secplan pointing outside repoRoot", () => {
    const parent = makeTempDir("engine2-symlink-test-");
    const repoDir = path.join(parent, "repo");
    const outsideDir = path.join(parent, "outside-secplan");
    fs.mkdirSync(repoDir);
    fs.mkdirSync(outsideDir);
    fs.copyFileSync(sampleFixturePath, path.join(outsideDir, "structural-map.json"));

    try {
      // Traversal guard
      expect(() => resolveSafeSecplanReadPath(repoDir, "../outside-secplan/structural-map.json")).toThrow(
        SafePathError,
      );
      expect(() => resolveSafeSecplanWritePath(repoDir, "../escape.json")).toThrow(
        SafePathError,
      );

      // Real symlink (POSIX) or NTFS junction (Windows, works without elevated privileges)
      const secplanLink = path.join(repoDir, ".secplan");
      let linkCreated = false;
      try {
        const linkType = process.platform === "win32" ? "junction" : "dir";
        fs.symlinkSync(outsideDir, secplanLink, linkType);
        linkCreated = true;
      } catch (err) {
        const code =
          err && typeof err === "object" && "code" in err
            ? String((err as { code?: unknown }).code)
            : "";
        if (code === "EPERM" || code === "EACCES") {
          console.warn(
            `[phase5.test] Skipping real symlink/junction CLI assertion due to OS permission (${code})`,
          );
        } else {
          throw err;
        }
      }

      if (linkCreated) {
        const res = runCliSubprocess(["--repo", repoDir]);
        expect(res.status).toBe(1);
        assertSingleLineErrorNoStack(res.stderr);
        expect(res.stderr).toContain("SYMLINK_ESCAPE");
        // Verify nothing was written into the outside directory
        expect(fs.existsSync(path.join(outsideDir, "security-architecture.json"))).toBe(false);
        expect(fs.existsSync(path.join(outsideDir, "security-architecture.md"))).toBe(false);
      }
    } finally {
      fs.rmSync(parent, { recursive: true, force: true });
    }
  });
});

describe("Phase 5.4 — Determinism, Zero-Edit Guarantee & Pinned Golden Hash", () => {
  it("produces byte-identical JSON/MD outputs and pinned golden architecture_hash across repeated runs with zero edits outside .secplan/", () => {
    const repoDir = makeTempDir("engine2-determinism-");
    try {
      // Seed a user source file outside .secplan/ and structural-map.json inside .secplan/
      const srcDir = path.join(repoDir, "src");
      fs.mkdirSync(srcDir);
      const sentinelFile = path.join(srcDir, "app.ts");
      const sentinelContent = "export const hello = 'world';\n";
      fs.writeFileSync(sentinelFile, sentinelContent, "utf8");

      const secplanDir = path.join(repoDir, ".secplan");
      fs.mkdirSync(secplanDir);
      fs.copyFileSync(sampleFixturePath, path.join(secplanDir, "structural-map.json"));

      // Run 1
      const run1 = runCliSubprocess(["--repo", repoDir]);
      expect(run1.status, run1.stderr).toBe(0);
      const summary1 = JSON.parse(run1.stdout.trim()) as { architecture_hash: string };
      const json1 = fs.readFileSync(path.join(secplanDir, "security-architecture.json"));
      const md1 = fs.readFileSync(path.join(secplanDir, "security-architecture.md"));

      // Run 2
      const run2 = runCliSubprocess(["--repo", repoDir]);
      expect(run2.status, run2.stderr).toBe(0);
      const summary2 = JSON.parse(run2.stdout.trim()) as { architecture_hash: string };
      const json2 = fs.readFileSync(path.join(secplanDir, "security-architecture.json"));
      const md2 = fs.readFileSync(path.join(secplanDir, "security-architecture.md"));

      // Exact determinism & pinned golden hash
      expect(summary1.architecture_hash).toBe(PINNED_SAMPLE_ARCHITECTURE_HASH);
      expect(summary2.architecture_hash).toBe(PINNED_SAMPLE_ARCHITECTURE_HASH);
      expect(Buffer.compare(json1, json2)).toBe(0);
      expect(Buffer.compare(md1, md2)).toBe(0);

      // No leftover .tmp files inside .secplan/
      const secplanFiles = fs.readdirSync(secplanDir).sort();
      expect(secplanFiles).toEqual([
        "security-architecture.json",
        "security-architecture.md",
        "structural-map.json",
      ]);

      // Zero modifications outside .secplan/
      expect(fs.readdirSync(repoDir).sort()).toEqual([".secplan", "src"]);
      expect(fs.readdirSync(srcDir)).toEqual(["app.ts"]);
      expect(fs.readFileSync(sentinelFile, "utf8")).toBe(sentinelContent);
    } finally {
      fs.rmSync(repoDir, { recursive: true, force: true });
    }
  });
});
