import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { ARCHITECTURE_SCHEMA_VERSION, runCli } from "../src/index.js";

const SAMPLE_MAP_PATH = path.resolve(
  import.meta.dirname,
  "fixtures/sample-structural-map.json",
);

describe("G4 — Engine 1 schema_version compatibility & 4.7.0 output", () => {
  it("runs cleanly on Engine 1 1.1.0 maps and warns explicitly without crashing, while omitting compat warnings on 1.2.0 maps", () => {
    const rawSample = JSON.parse(fs.readFileSync(SAMPLE_MAP_PATH, "utf8")) as Record<
      string,
      unknown
    >;

    const tmp110 = fs.mkdtempSync(path.join(os.tmpdir(), "engine2-g4-110-"));
    const tmp120 = fs.mkdtempSync(path.join(os.tmpdir(), "engine2-g4-120-"));
    try {
      // 1.1.0 legacy map
      fs.mkdirSync(path.join(tmp110, ".secplan"), { recursive: true });
      fs.writeFileSync(
        path.join(tmp110, ".secplan", "structural-map.json"),
        JSON.stringify({ ...rawSample, schema_version: "1.1.0" }, null, 2),
        "utf8",
      );

      const stdout110: string[] = [];
      const stderr110: string[] = [];
      const code110 = runCli(["--repo", tmp110], {
        stdout: (l) => stdout110.push(l),
        stderr: (l) => stderr110.push(l),
      });

      expect(code110).toBe(0);
      expect(stderr110.some((l) => l.includes("WARN (COMPAT_MODE)") && l.includes("1.1.0"))).toBe(
        true,
      );

      const out110 = JSON.parse(
        fs.readFileSync(path.join(tmp110, ".secplan", "security-architecture.json"), "utf8"),
      );
      expect(out110.schema_version).toBe(ARCHITECTURE_SCHEMA_VERSION);
      expect(out110.schema_version).toBe("4.7.0");
      expect(out110.compatibility_warnings?.length).toBeGreaterThan(0);
      expect(out110.compatibility_warnings[0]).toContain("1.1.0");

      const md110 = fs.readFileSync(
        path.join(tmp110, ".secplan", "security-architecture.md"),
        "utf8",
      );
      expect(md110).toContain("### Schema Compatibility Warnings");
      expect(md110).toContain("1.1.0");

      // 1.2.0 current map
      fs.mkdirSync(path.join(tmp120, ".secplan"), { recursive: true });
      fs.writeFileSync(
        path.join(tmp120, ".secplan", "structural-map.json"),
        JSON.stringify({ ...rawSample, schema_version: "1.2.0" }, null, 2),
        "utf8",
      );

      const stdout120: string[] = [];
      const stderr120: string[] = [];
      const code120 = runCli(["--repo", tmp120], {
        stdout: (l) => stdout120.push(l),
        stderr: (l) => stderr120.push(l),
      });

      expect(code120).toBe(0);
      expect(stderr120).toEqual([]);

      const out120 = JSON.parse(
        fs.readFileSync(path.join(tmp120, ".secplan", "security-architecture.json"), "utf8"),
      );
      expect(out120.schema_version).toBe("4.7.0");
      expect(out120.compatibility_warnings).toBeUndefined();
    } finally {
      fs.rmSync(tmp110, { recursive: true, force: true });
      fs.rmSync(tmp120, { recursive: true, force: true });
    }
  });

  it("accepts Engine 1 1.3.0 additive fields (packages[].is_test and unresolved_imports[].reason) with zero compat warnings", () => {
    const rawSample = JSON.parse(fs.readFileSync(SAMPLE_MAP_PATH, "utf8")) as Record<
      string,
      unknown
    >;
    const tmp130 = fs.mkdtempSync(path.join(os.tmpdir(), "engine2-g4-130-"));
    try {
      fs.mkdirSync(path.join(tmp130, ".secplan"), { recursive: true });
      const map130 = {
        ...rawSample,
        schema_version: "1.3.0",
        packages: [
          ...((rawSample["packages"] as Array<Record<string, unknown>>) ?? []),
          { root_dir: "tests/UnitTests", ecosystem: "nuget", framework: "unknown", is_test: true },
        ],
        unresolved_imports: [
          {
            src_path: "src/app/api/orders/route.ts",
            specifier: "left-pad",
            reason: "undeclared_dependency",
          },
          {
            src_path: "src/app/api/orders/route.ts",
            specifier: "./does-not-exist",
            reason: "missing_local_target",
          },
        ],
      };
      fs.writeFileSync(
        path.join(tmp130, ".secplan", "structural-map.json"),
        JSON.stringify(map130, null, 2),
        "utf8",
      );

      const stderr130: string[] = [];
      const code130 = runCli(["--repo", tmp130], {
        stdout: () => {},
        stderr: (l) => stderr130.push(l),
      });

      expect(code130).toBe(0);
      expect(stderr130).toEqual([]);

      const out130 = JSON.parse(
        fs.readFileSync(path.join(tmp130, ".secplan", "security-architecture.json"), "utf8"),
      );
      expect(out130.schema_version).toBe("4.7.0");
      expect(out130.compatibility_warnings).toBeUndefined();

      const unresWarnings = (
        out130.unmapped_surface_warnings as Array<{
          code: string;
          source: string;
          message: string;
          reason?: string;
        }>
      ).filter((w) => w.code === "UNRESOLVED_IMPORT");
      expect(unresWarnings).toEqual([
        expect.objectContaining({
          code: "UNRESOLVED_IMPORT",
          source: "src/app/api/orders/route.ts",
          reason: "missing_local_target",
        }),
        expect.objectContaining({
          code: "UNRESOLVED_IMPORT",
          source: "src/app/api/orders/route.ts",
          reason: "undeclared_dependency",
        }),
      ]);
    } finally {
      fs.rmSync(tmp130, { recursive: true, force: true });
    }
  });
});
