import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { ARCHITECTURE_SCHEMA_VERSION, runCli } from "../src/index.js";

const SAMPLE_MAP_PATH = path.resolve(
  import.meta.dirname,
  "fixtures/sample-structural-map.json",
);

describe("G4 — Engine 1 schema_version compatibility & 4.5.0 output", () => {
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
      expect(out110.schema_version).toBe("4.5.0");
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
      expect(out120.schema_version).toBe("4.5.0");
      expect(out120.compatibility_warnings).toBeUndefined();
    } finally {
      fs.rmSync(tmp110, { recursive: true, force: true });
      fs.rmSync(tmp120, { recursive: true, force: true });
    }
  });
});
