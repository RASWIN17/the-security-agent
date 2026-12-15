import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ALL_CATEGORY_IDS,
  ARCHITECTURE_SCHEMA_VERSION,
  ArchitectureOutputSchema,
  Engine1InputError,
  FEATURE_CATEGORY_IDS,
  MAX_STRUCTURAL_MAP_BYTES,
  SafePathError,
  StandardsSchema,
  UNIVERSAL_CATEGORY_IDS,
  UNTRUSTED_DATA_NOTICE,
  byteCompare,
  canonicalJson,
  computeArchitectureHash,
  computeCatalogFingerprint,
  computeSourceStructuralHash,
  escapeMarkdown,
  lintArchitectureProse,
  loadAsvsCatalog,
  loadEngine1StructuralMap,
  mapAsvsRawLevel,
  parseEngine1StructuralMap,
  resolveSafeSecplanReadPath,
  resolveSafeSecplanWritePath,
  sortExcludedCategories,
  sortMatchedSignals,
  sortRequirements,
  sortRouteAuthClassifications,
  sortUnmappedSurfaceWarnings,
  stripControlChars,
  type SafePathFsOps,
} from "../src/index.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(currentDir, "..");
const repoRoot = path.resolve(pkgRoot, "..", "..");
const sampleFixturePath = path.join(currentDir, "fixtures", "sample-structural-map.json");

function loadSampleFixtureRaw(): Record<string, unknown> {
  return JSON.parse(fs.readFileSync(sampleFixturePath, "utf8")) as Record<string, unknown>;
}

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Phase 1 — OWASP ASVS 5.0.0 Vendor & Integrity", () => {
  it("verifies vendored ASVS 5.0.0 SHA-256 and loads all 345 requirements with explicit L1/L2/L3 mapping", () => {
    const asvs = loadAsvsCatalog();
    const expectedSha = fs
      .readFileSync(path.join(pkgRoot, "data", "asvs-5.0.0.sha256"), "utf8")
      .trim()
      .toLowerCase();

    expect(asvs.sha256).toBe(expectedSha);
    expect(asvs.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(asvs.requirements).toHaveLength(345);
    expect(asvs.byId.size).toBe(345);

    expect(mapAsvsRawLevel("1")).toBe("L1");
    expect(mapAsvsRawLevel("2")).toBe("L2");
    expect(mapAsvsRawLevel("3")).toBe("L3");

    const counts = { L1: 0, L2: 0, L3: 0 };
    for (const req of asvs.requirements) {
      expect(["1", "2", "3"]).toContain(req.raw_level);
      expect(req.level).toBe(mapAsvsRawLevel(req.raw_level));
      counts[req.level] += 1;
    }
    expect(counts).toEqual({ L1: 70, L2: 183, L3: 92 });

    const v111 = asvs.byId.get("V1.1.1");
    expect(v111).toBeDefined();
    expect(v111?.raw_level).toBe("2");
    expect(v111?.level).toBe("L2");
  });

  it("throws when vendored ASVS 5.0.0 SHA-256 checksum does not match", () => {
    const dir = makeTempDir("engine2-asvs-tamper-");
    try {
      fs.copyFileSync(
        path.join(pkgRoot, "data", "asvs-5.0.0.json"),
        path.join(dir, "asvs-5.0.0.json"),
      );
      fs.writeFileSync(path.join(dir, "asvs-5.0.0.sha256"), "0".repeat(64) + "\n", "utf8");
      expect(() => loadAsvsCatalog(dir)).toThrow(/SHA-256 mismatch/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("includes CC BY-SA 4.0 attribution in data/LICENSE-ASVS.txt and *.json eol=lf in .gitattributes", () => {
    const licenseText = fs.readFileSync(path.join(pkgRoot, "data", "LICENSE-ASVS.txt"), "utf8");
    expect(licenseText).toMatch(/CC BY-SA 4\.0/i);
    expect(licenseText).toMatch(/OWASP/i);

    const gitattributes = fs.readFileSync(path.join(repoRoot, ".gitattributes"), "utf8");
    expect(gitattributes).toMatch(/^\*\.json text eol=lf$/m);
  });
});

describe("Phase 1 — Engine 1 Input Schema Probes (1.x Grounded)", () => {
  it("parses the grounded sample Engine 1 1.1.0 fixture cleanly", () => {
    const loaded = loadEngine1StructuralMap(sampleFixturePath);
    expect(loaded.map.schema_version).toBe("1.1.0");
    expect(loaded.sourceStructuralHash).toMatch(/^[0-9a-f]{64}$/);
    expect(loaded.map.packages[0]?.framework).toBe("nextjs");
    expect(loaded.map.files.some((f) => f.directives.includes("use client"))).toBe(true);
    expect(loaded.map.entry_points.length).toBeGreaterThan(0);
    expect(loaded.map.sql_tables.length).toBeGreaterThan(0);
    expect(loaded.map.sql_policies.length).toBeGreaterThan(0);
    expect(loaded.map.env_vars.length).toBeGreaterThan(0);
    expect(loaded.map.env_vars_dynamic.length).toBeGreaterThan(0);
    expect(loaded.map.external_sdk_calls.length).toBeGreaterThan(0);
    expect(loaded.map.opaque_edges.length).toBeGreaterThan(0);
    expect(loaded.map.unresolved_imports.length).toBeGreaterThan(0);
    expect(loaded.map.skipped_files.length).toBeGreaterThan(0);
    expect(loaded.map.lockfile_dependencies.some((d) => d.is_direct)).toBe(true);
    expect(loaded.map.lockfile_dependencies.some((d) => !d.is_direct)).toBe(true);
  });

  it("accepts schema_version 1.1.0 and 1.2.3, and rejects 2.0.0", () => {
    const raw110 = loadSampleFixtureRaw();
    expect(parseEngine1StructuralMap(JSON.stringify(raw110)).map.schema_version).toBe("1.1.0");

    const raw123 = { ...loadSampleFixtureRaw(), schema_version: "1.2.3" };
    expect(parseEngine1StructuralMap(JSON.stringify(raw123)).map.schema_version).toBe("1.2.3");

    const raw200 = { ...loadSampleFixtureRaw(), schema_version: "2.0.0" };
    let caught: unknown;
    try {
      parseEngine1StructuralMap(JSON.stringify(raw200));
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(Engine1InputError);
    expect((caught as Engine1InputError).code).toBe("INCOMPATIBLE_SCHEMA");
  });

  it("maps unknown future 1.x framework and ecosystem string values to 'unknown'", () => {
    const raw = loadSampleFixtureRaw();
    raw.packages = [
      {
        root_dir: ".",
        ecosystem: "hex_future",
        framework: "phoenix_future",
      },
    ];
    raw.lockfile_dependencies = [
      {
        name: "plug",
        version: "1.16.0",
        ecosystem: "hex_future",
        is_direct: true,
      },
    ];

    const loaded = parseEngine1StructuralMap(JSON.stringify(raw));
    expect(loaded.map.packages[0]?.ecosystem).toBe("unknown");
    expect(loaded.map.packages[0]?.framework).toBe("unknown");
    expect(loaded.map.lockfile_dependencies[0]?.ecosystem).toBe("unknown");
  });

  it("rejects missing directives, packages, is_direct, or ecosystem with 're-run Engine 1'", () => {
    const cases: Array<{ label: string; mutate: (raw: Record<string, unknown>) => void }> = [
      {
        label: "missing files[].directives",
        mutate: (raw) => {
          const files = raw.files as Array<Record<string, unknown>>;
          delete files[0]!.directives;
        },
      },
      {
        label: "missing top-level packages",
        mutate: (raw) => {
          delete raw.packages;
        },
      },
      {
        label: "missing lockfile_dependencies[].is_direct",
        mutate: (raw) => {
          const deps = raw.lockfile_dependencies as Array<Record<string, unknown>>;
          delete deps[0]!.is_direct;
        },
      },
      {
        label: "missing packages[].ecosystem",
        mutate: (raw) => {
          const pkgs = raw.packages as Array<Record<string, unknown>>;
          delete pkgs[0]!.ecosystem;
        },
      },
      {
        label: "missing lockfile_dependencies[].ecosystem",
        mutate: (raw) => {
          const deps = raw.lockfile_dependencies as Array<Record<string, unknown>>;
          delete deps[0]!.ecosystem;
        },
      },
    ];

    for (const tc of cases) {
      const raw = loadSampleFixtureRaw();
      tc.mutate(raw);
      let caught: unknown;
      try {
        parseEngine1StructuralMap(JSON.stringify(raw));
      } catch (err) {
        caught = err;
      }
      expect(caught, tc.label).toBeInstanceOf(Engine1InputError);
      const err = caught as Engine1InputError;
      expect(err.code, tc.label).toBe("MISSING_REQUIRED_FIELDS");
      expect(err.message, tc.label).toContain("re-run Engine 1");
      expect(err.message, tc.label).not.toMatch(/[\r\n]/);
    }
  });

  it("rejects files > 50 MB via stat().size BEFORE JSON.parse", () => {
    expect(MAX_STRUCTURAL_MAP_BYTES).toBe(50 * 1024 * 1024);

    const dir = makeTempDir("engine2-size-");
    try {
      // 1) Prove default 50 MB guard triggers before JSON.parse on a >50 MB sparse file
      const bigFile = path.join(dir, "huge.json");
      const fd = fs.openSync(bigFile, "w");
      try {
        fs.writeSync(fd, "<<<not valid json>>>");
        fs.ftruncateSync(fd, MAX_STRUCTURAL_MAP_BYTES + 1);
      } finally {
        fs.closeSync(fd);
      }

      let caught: unknown;
      try {
        loadEngine1StructuralMap(bigFile);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(Engine1InputError);
      expect((caught as Engine1InputError).code).toBe("FILE_TOO_LARGE");

      // 2) Prove custom maxBytes guard also fires before JSON.parse
      const smallInvalidFile = path.join(dir, "small-invalid.json");
      fs.writeFileSync(smallInvalidFile, "not-json-at-all-1234567890", "utf8");
      let caughtSmall: unknown;
      try {
        loadEngine1StructuralMap(smallInvalidFile, 10);
      } catch (err) {
        caughtSmall = err;
      }
      expect(caughtSmall).toBeInstanceOf(Engine1InputError);
      expect((caughtSmall as Engine1InputError).code).toBe("FILE_TOO_LARGE");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects missing file and malformed JSON with single-line structured errors", () => {
    const missingPath = path.join(os.tmpdir(), "definitely-missing-engine1-map-xyz.json");
    let caughtMissing: unknown;
    try {
      loadEngine1StructuralMap(missingPath);
    } catch (err) {
      caughtMissing = err;
    }
    expect(caughtMissing).toBeInstanceOf(Engine1InputError);
    expect((caughtMissing as Engine1InputError).code).toBe("FILE_NOT_FOUND");
    expect((caughtMissing as Engine1InputError).message).toContain("re-run Engine 1");

    let caughtMalformed: unknown;
    try {
      parseEngine1StructuralMap("{ broken\njson");
    } catch (err) {
      caughtMalformed = err;
    }
    expect(caughtMalformed).toBeInstanceOf(Engine1InputError);
    expect((caughtMalformed as Engine1InputError).code).toBe("MALFORMED_JSON");
    expect((caughtMalformed as Engine1InputError).message).not.toMatch(/[\r\n]/);
  });
});

describe("Phase 1 — Hash Parity, Canonical JSON & Byte-Order Sorting", () => {
  it("produces identical source_structural_hash for shuffled keys and LF vs CRLF JSON", () => {
    const raw = loadSampleFixtureRaw();
    const entries = Object.entries(raw);
    const reversedObj: Record<string, unknown> = {};
    for (let i = entries.length - 1; i >= 0; i--) {
      const [k, v] = entries[i]!;
      reversedObj[k] = v;
    }

    const lfJson = JSON.stringify(raw, null, 2).replace(/\r\n/g, "\n");
    const crlfJson = lfJson.replace(/\n/g, "\r\n");
    const shuffledJson = JSON.stringify(reversedObj);

    const parsedLf = parseEngine1StructuralMap(lfJson);
    const parsedCrlf = parseEngine1StructuralMap(crlfJson);
    const parsedShuffled = parseEngine1StructuralMap(shuffledJson);

    expect(parsedLf.sourceStructuralHash).toBe(parsedCrlf.sourceStructuralHash);
    expect(parsedLf.sourceStructuralHash).toBe(parsedShuffled.sourceStructuralHash);
    expect(parsedLf.sourceStructuralHash).toBe(computeSourceStructuralHash(raw));
  });

  it("computes source_structural_hash BEFORE Zod strips unknown keys", () => {
    const baseRaw = loadSampleFixtureRaw();
    const extendedRaw = {
      ...loadSampleFixtureRaw(),
      unknown_future_extension_key: { nested_b: 2, nested_a: 1 },
    };

    const baseLoaded = parseEngine1StructuralMap(JSON.stringify(baseRaw));
    const extLoaded = parseEngine1StructuralMap(JSON.stringify(extendedRaw));

    expect(baseLoaded.sourceStructuralHash).not.toBe(extLoaded.sourceStructuralHash);
    expect(canonicalJson({ b: 1, a: { d: 4, c: 3 } })).toBe('{"a":{"c":3,"d":4},"b":1}');
  });

  it("computes deterministic catalog_fingerprint and architecture_hash", () => {
    const catA = [
      { id: "REQ-02", statement: "B MUST hold." },
      { id: "REQ-01", statement: "A MUST hold." },
    ];
    const catB = [catA[1]!, catA[0]!];
    const fp1 = computeCatalogFingerprint("abc123\n", catA);
    const fp2 = computeCatalogFingerprint("  abc123  ", catB);
    expect(fp1).toBe(fp2);
    expect(fp1).toMatch(/^[0-9a-f]{64}$/);

    const obj1 = { schema_version: "4.5.0", architecture_hash: "0".repeat(64), value: 1 };
    const obj2 = { schema_version: "4.5.0", architecture_hash: "f".repeat(64), value: 1 };
    const obj3 = { schema_version: "4.5.0", architecture_hash: "0".repeat(64), value: 2 };
    expect(computeArchitectureHash(obj1)).toBe(computeArchitectureHash(obj2));
    expect(computeArchitectureHash(obj1)).not.toBe(computeArchitectureHash(obj3));
  });

  it("sorts strictly by UTF-8 byte order (Buffer.compare) and required tuple keys", () => {
    // In UTF-8: U+E000 -> EF 80 80 (3 bytes), U+1F600 -> F0 9F 98 80 (4 bytes)
    // Buffer.compare puts U+E000 BEFORE U+1F600 (whereas JS UTF-16 `<` puts U+1F600 first).
    expect(byteCompare("\uE000", "\u{1F600}")).toBeLessThan(0);

    const signals = sortMatchedSignals([
      { domain: "saas_b2b", group: "tenant", signal: "tenants" },
      { domain: "ai_agent", group: "mcp", signal: "mcp" },
      { domain: "ai_agent", group: "agent_run", signal: "agent_runs" },
    ]);
    expect(signals.map((s) => `${s.domain}:${s.group}`)).toEqual([
      "ai_agent:agent_run",
      "ai_agent:mcp",
      "saas_b2b:tenant",
    ]);

    const routes = sortRouteAuthClassifications([
      { route_id: "POST /z" },
      { route_id: "GET /a" },
    ]);
    expect(routes.map((r) => r.route_id)).toEqual(["GET /a", "POST /z"]);

    const excluded = sortExcludedCategories([
      { category: "F9_MULTITENANCY_RBAC" },
      { category: "F10_WEBHOOKS_ASYNC" },
    ]);
    expect(excluded.map((e) => e.category)).toEqual([
      "F10_WEBHOOKS_ASYNC",
      "F9_MULTITENANCY_RBAC",
    ]);

    const warnings = sortUnmappedSurfaceWarnings([
      { code: "SKIPPED_FILE", source: "b.bin", message: "m" },
      { code: "BELOW_L3_THRESHOLD", source: "banking", message: "m" },
      { code: "SKIPPED_FILE", source: "a.bin", message: "m" },
    ]);
    expect(warnings.map((w) => `${w.code}:${w.source}`)).toEqual([
      "BELOW_L3_THRESHOLD:banking",
      "SKIPPED_FILE:a.bin",
      "SKIPPED_FILE:b.bin",
    ]);

    const reqs = sortRequirements([{ id: "U2-01" }, { id: "F1-01" }]);
    expect(reqs.map((r) => r.id)).toEqual(["F1-01", "U2-01"]);
  });
});

describe("Phase 1 — Untrusted-Data Sanitization & OneDrive-Safe Path Guard", () => {
  it("strips Unicode control/format/line/paragraph chars and escapes Markdown in exact order", () => {
    const dirty = "line1\r\n\tline2\u202Eevil\u200B\u2028sep\u2029end\u0000";
    expect(stripControlChars(dirty)).toBe("line1 line2evilsepend");

    // Critical escaping order probe: `\` MUST be escaped BEFORE `|`
    expect(escapeMarkdown("foo\\|bar")).toBe("foo\\\\\\|bar");
    expect(escapeMarkdown("a`b<c>d[e]f|g\\h\n\u202E")).toBe("a\\`b\\<c\\>d\\[e\\]f\\|g\\\\h ");
  });

  it("allows valid .secplan paths, blocks traversal & symlinks, and stays OneDrive-safe", () => {
    const dir = makeTempDir("engine2-safepath-");
    try {
      const secplanDir = path.join(dir, ".secplan");
      fs.mkdirSync(secplanDir);
      const mapFile = path.join(secplanDir, "structural-map.json");
      fs.writeFileSync(mapFile, "{}", "utf8");

      const resolvedRead = resolveSafeSecplanReadPath(dir, "structural-map.json");
      expect(resolvedRead).toBe(fs.realpathSync(mapFile));

      const resolvedWrite = resolveSafeSecplanWritePath(dir, "security-architecture.json");
      expect(resolvedWrite).toBe(path.join(fs.realpathSync(dir), ".secplan", "security-architecture.json"));

      // Path traversal rejections
      for (const bad of ["../package.json", "sub/../../outside.json", path.resolve(dir, "x.json")]) {
        expect(() => resolveSafeSecplanReadPath(dir, bad)).toThrow(SafePathError);
        expect(() => resolveSafeSecplanWritePath(dir, bad)).toThrow(SafePathError);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }

    // OneDrive-safe simulation: repoRoot lexical path differs from realpath (reparse point),
    // yet `.secplan/structural-map.json` inside `<realpath(repoRoot)>/.secplan/` MUST succeed.
    const lexicalRoot = path.resolve("C:\\OneDriveRedirect\\repo");
    const realRoot = path.resolve("D:\\ActualOneDriveStorage\\repo");
    const realSecplan = path.join(realRoot, ".secplan");
    const realMap = path.join(realSecplan, "structural-map.json");

    const onedriveFsOps: SafePathFsOps = {
      realpathSync(p: string): string {
        const norm = path.resolve(p);
        if (norm === lexicalRoot || norm === realRoot) return realRoot;
        if (norm === realSecplan) return realSecplan;
        if (norm === realMap) return realMap;
        const err = new Error(`ENOENT: ${p}`) as NodeJS.ErrnoException;
        err.code = "ENOENT";
        throw err;
      },
      lstatSync(p: string) {
        const norm = path.resolve(p);
        if (norm === realRoot || norm === realSecplan) {
          return { isSymbolicLink: () => false, isDirectory: () => true, isFile: () => false };
        }
        if (norm === realMap) {
          return { isSymbolicLink: () => false, isDirectory: () => false, isFile: () => true };
        }
        const err = new Error(`ENOENT: ${p}`) as NodeJS.ErrnoException;
        err.code = "ENOENT";
        throw err;
      },
    };

    expect(resolveSafeSecplanReadPath(lexicalRoot, "structural-map.json", onedriveFsOps)).toBe(
      realMap,
    );
    expect(
      resolveSafeSecplanWritePath(lexicalRoot, "security-architecture.json", onedriveFsOps),
    ).toBe(path.join(realSecplan, "security-architecture.json"));

    // Symlinked `.secplan` pointing outside repoReal MUST fail with SYMLINK_ESCAPE
    const outsideTarget = path.resolve("D:\\EvilOutsideDir");
    const symlinkFsOps: SafePathFsOps = {
      realpathSync(p: string): string {
        const norm = path.resolve(p);
        if (norm === lexicalRoot || norm === realRoot) return realRoot;
        if (norm === realSecplan) return outsideTarget;
        return path.join(outsideTarget, path.basename(norm));
      },
      lstatSync(p: string) {
        const norm = path.resolve(p);
        if (norm === realRoot) {
          return { isSymbolicLink: () => false, isDirectory: () => true, isFile: () => false };
        }
        if (norm === realSecplan) {
          return { isSymbolicLink: () => true, isDirectory: () => false, isFile: () => false };
        }
        return { isSymbolicLink: false as unknown as () => boolean, isDirectory: () => false, isFile: () => true } as never;
      },
    };

    let readErr: unknown;
    try {
      resolveSafeSecplanReadPath(lexicalRoot, "structural-map.json", symlinkFsOps);
    } catch (err) {
      readErr = err;
    }
    expect(readErr).toBeInstanceOf(SafePathError);
    expect((readErr as SafePathError).code).toBe("SYMLINK_ESCAPE");

    let writeErr: unknown;
    try {
      resolveSafeSecplanWritePath(lexicalRoot, "security-architecture.json", symlinkFsOps);
    } catch (err) {
      writeErr = err;
    }
    expect(writeErr).toBeInstanceOf(SafePathError);
    expect((writeErr as SafePathError).code).toBe("SYMLINK_ESCAPE");
  });
});

describe("Phase 1 — Architecture Output Schema & Prose Linter", () => {
  it("freezes all 18 category IDs and validates ArchitectureOutputSchema & StandardsSchema", () => {
    expect(UNIVERSAL_CATEGORY_IDS).toHaveLength(3);
    expect(FEATURE_CATEGORY_IDS).toHaveLength(15);
    expect(ALL_CATEGORY_IDS).toHaveLength(18);

    expect(
      StandardsSchema.safeParse({
        asvs5: ["V1.1.1", "V8.2.1"],
        owasp_2025: ["A01:2025", "A10:2025"],
        owasp_api: ["API1:2023", "API10:2023"],
        owasp_asi_2026: ["ASI01:2026", "ASI10:2026"],
        cwe: ["CWE-89", "CWE-639"],
      }).success,
    ).toBe(true);

    expect(StandardsSchema.safeParse({ asvs5: ["V1.1"], owasp_2025: [], owasp_api: [], owasp_asi_2026: [], cwe: [] }).success).toBe(false);
    expect(StandardsSchema.safeParse({ asvs5: [], owasp_2025: ["A00:2025"], owasp_api: [], owasp_asi_2026: [], cwe: [] }).success).toBe(false);
    expect(StandardsSchema.safeParse({ asvs5: [], owasp_2025: [], owasp_api: ["API0:2023"], owasp_asi_2026: [], cwe: [] }).success).toBe(false);
    expect(StandardsSchema.safeParse({ asvs5: [], owasp_2025: [], owasp_api: [], owasp_asi_2026: ["ASI00:2026"], cwe: [] }).success).toBe(false);

    const sampleOut = {
      schema_version: ARCHITECTURE_SCHEMA_VERSION,
      untrusted_data_notice: UNTRUSTED_DATA_NOTICE,
      source_structural_hash: "a".repeat(64),
      catalog_fingerprint: "b".repeat(64),
      architecture_hash: "c".repeat(64),
      domain_classification: {
        primary_domain: "ecommerce_marketplace",
        secondary_domains: [],
        assurance_level: "L2",
        confidence: "high",
        override_applied: false,
        escalation_reason: null,
        matched_signals: [],
      },
      route_auth_classifications: [],
      active_categories: ["U1_ACCESS_CONTROL"],
      excluded_categories: [],
      unmapped_surface_warnings: [],
      requirements: [],
    };
    expect(ArchitectureOutputSchema.safeParse(sampleOut).success).toBe(true);
  });

  it("enforces RFC-2119 keywords, permits valid declarative statements, and rejects all 7 forbidden patterns", () => {
    // Required allow cases
    expect(
      lintArchitectureProse("Dependencies that are vulnerable to known CVEs MUST be upgraded").ok,
    ).toBe(true);
    expect(
      lintArchitectureProse(
        "Authenticated responses MUST add `Cache-Control: no-store` to response headers",
      ).ok,
    ).toBe(true);
    expect(
      lintArchitectureProse("Public API endpoints SHOULD enforce rate limiting per caller.").ok,
    ).toBe(true);
    expect(
      lintArchitectureProse("Server handlers MUST NOT reflect untrusted HTML unescaped.").ok,
    ).toBe(true);

    // Missing or lowercase RFC-2119 keyword MUST fail
    const noKeyword = lintArchitectureProse("Server handlers enforce authentication on requests.");
    expect(noKeyword.ok).toBe(false);
    expect(noKeyword.violations.some((v) => v.rule === "missing_rfc2119_keyword")).toBe(true);

    const lowerKeyword = lintArchitectureProse("Server handlers must enforce authentication.");
    expect(lowerKeyword.ok).toBe(false);
    expect(lowerKeyword.violations.some((v) => v.rule === "missing_rfc2119_keyword")).toBe(true);

    // All 7 forbidden patterns MUST fail even when an uppercase RFC-2119 keyword is present
    const forbiddenStatements: Array<{ label: string; text: string; expectedRule: string }> = [
      {
        label: "target is vulnerable",
        text: "This route is vulnerable to SQL injection and MUST use parameterized queries.",
        expectedRule: "target_is_vulnerable",
      },
      {
        label: "codebase is vulnerable",
        text: "The codebase is vulnerable and MUST be hardened.",
        expectedRule: "target_is_vulnerable",
      },
      {
        label: "vulnerability found",
        text: "Vulnerability found in API layer; endpoints MUST check auth.",
        expectedRule: "vulnerability_found",
      },
      {
        label: "failed check",
        text: "Failed check on transport headers; HSTS MUST be enabled.",
        expectedRule: "check_verdict",
      },
      {
        label: "passed check",
        text: "Passed check on cookie flags; session cookies MUST set HttpOnly.",
        expectedRule: "check_verdict",
      },
      {
        label: "route lacks auth",
        text: "This login route lacks auth and MUST enforce session verification.",
        expectedRule: "target_missing_control",
      },
      {
        label: "endpoint is missing validation",
        text: "The endpoint is missing validation and MUST validate request bodies.",
        expectedRule: "target_missing_control",
      },
      {
        label: "handler has no authorization",
        text: "This handler has no authorization and MUST enforce ownership checks.",
        expectedRule: "target_missing_control",
      },
      {
        label: "patch applied",
        text: "Patch applied to auth helper; sessions MUST rotate on login.",
        expectedRule: "patch_action",
      },
      {
        label: "fixed on line",
        text: "Fixed on line 42; queries MUST be parameterized.",
        expectedRule: "patch_action",
      },
      {
        label: "we modified",
        text: "We modified the middleware; responses MUST set CSP.",
        expectedRule: "patch_action",
      },
      {
        label: "replace line",
        text: "Replace line 15; secrets MUST come from environment variables.",
        expectedRule: "patch_action",
      },
      {
        label: "add `...` to file.ext",
        text: "Handlers MUST add `requireAuth()` to route.ts before returning data.",
        expectedRule: "code_file_edit_instruction",
      },
      {
        label: "PoC marker",
        text: "PoC: curl -X DELETE /api/orders/1; endpoints MUST check ownership.",
        expectedRule: "poc_marker",
      },
    ];

    for (const tc of forbiddenStatements) {
      const res = lintArchitectureProse(tc.text);
      expect(res.ok, tc.label).toBe(false);
      expect(
        res.violations.some((v) => v.rule === tc.expectedRule),
        `${tc.label} expected rule ${tc.expectedRule}, got ${JSON.stringify(res.violations)}`,
      ).toBe(true);
    }
  });
});
