import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap } from "../src/compiler.js";

const tempDirs: string[] = [];

function createTempRepo(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "secplan-e1-13-"));
  tempDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    fs.rmSync(d, { recursive: true, force: true });
  }
});

describe("E1-13: lockfile nested node_modules is_direct & nested_under", () => {
  it("marks only root node_modules/<name> as is_direct:true and tags nested copies with nested_under in v3 lockfiles", async () => {
    const repo = createTempRepo({
      "package.json": JSON.stringify({
        name: "lock-v3-demo",
        dependencies: {
          framework: "^1.0.0",
          "@org/ui": "^2.0.0",
        },
        devDependencies: {
          csskit: "^8.5.0",
          "@org/sub": "^3.0.0",
        },
      }),
      "package-lock.json": JSON.stringify(
        {
          name: "lock-v3-demo",
          lockfileVersion: 3,
          packages: {
            "": {
              name: "lock-v3-demo",
              dependencies: { framework: "^1.0.0", "@org/ui": "^2.0.0" },
              devDependencies: { csskit: "^8.5.0", "@org/sub": "^3.0.0" },
            },
            "node_modules/framework": { version: "1.2.0" },
            "node_modules/csskit": { version: "8.5.32" },
            "node_modules/framework/node_modules/csskit": { version: "8.4.31" },
            "node_modules/@org/ui": { version: "2.1.0" },
            "node_modules/@org/sub": { version: "3.0.1" },
            "node_modules/@org/ui/node_modules/@org/sub": { version: "1.5.0" },
            "node_modules/a": { version: "1.0.0" },
            "node_modules/a/node_modules/b": { version: "2.0.0" },
            "node_modules/a/node_modules/b/node_modules/c": { version: "0.9.0" },
          },
        },
        null,
        2,
      ),
    });

    const { map } = await compileCodebaseMap(repo, { writeOutputs: false });
    const csskitRows = map.lockfile_dependencies.filter((d) => d.name === "csskit");
    expect(csskitRows).toEqual([
      {
        name: "csskit",
        version: "8.4.31",
        ecosystem: "npm",
        is_direct: false,
        nested_under: "framework",
      },
      {
        name: "csskit",
        version: "8.5.32",
        ecosystem: "npm",
        is_direct: true,
      },
    ]);

    const scopedRows = map.lockfile_dependencies.filter((d) => d.name === "@org/sub");
    expect(scopedRows).toEqual([
      {
        name: "@org/sub",
        version: "1.5.0",
        ecosystem: "npm",
        is_direct: false,
        nested_under: "@org/ui",
      },
      {
        name: "@org/sub",
        version: "3.0.1",
        ecosystem: "npm",
        is_direct: true,
      },
    ]);

    const deepC = map.lockfile_dependencies.find((d) => d.name === "c");
    expect(deepC).toEqual({
      name: "c",
      version: "0.9.0",
      ecosystem: "npm",
      is_direct: false,
      nested_under: "b",
    });

    const directCount = map.lockfile_dependencies.filter((d) => d.is_direct).length;
    expect(directCount).toBe(4);
  });

  it("marks only top-level dependencies as is_direct:true in lockfile v1", async () => {
    const repo = createTempRepo({
      "package.json": JSON.stringify({
        name: "lock-v1-demo",
        dependencies: {
          parentpkg: "^1.0.0",
          shared: "^2.0.0",
        },
      }),
      "package-lock.json": JSON.stringify(
        {
          name: "lock-v1-demo",
          lockfileVersion: 1,
          dependencies: {
            parentpkg: {
              version: "1.4.0",
              dependencies: {
                shared: { version: "1.1.0" },
              },
            },
            shared: { version: "2.3.0" },
          },
        },
        null,
        2,
      ),
    });

    const { map } = await compileCodebaseMap(repo, { writeOutputs: false });
    const sharedRows = map.lockfile_dependencies.filter((d) => d.name === "shared");
    expect(sharedRows).toEqual([
      {
        name: "shared",
        version: "1.1.0",
        ecosystem: "npm",
        is_direct: false,
        nested_under: "parentpkg",
      },
      {
        name: "shared",
        version: "2.3.0",
        ecosystem: "npm",
        is_direct: true,
      },
    ]);
  });

  it("emits a warning when a root-level lockfile version does not satisfy the declared package.json range", async () => {
    const repo = createTempRepo({
      "package.json": JSON.stringify({
        name: "range-mismatch-demo",
        dependencies: {
          mylib: "^2.0.0",
          goodlib: "~1.2.3",
        },
      }),
      "package-lock.json": JSON.stringify(
        {
          name: "range-mismatch-demo",
          lockfileVersion: 3,
          packages: {
            "": {
              dependencies: { mylib: "^2.0.0", goodlib: "~1.2.3" },
            },
            "node_modules/mylib": { version: "1.9.5" },
            "node_modules/goodlib": { version: "1.2.9" },
          },
        },
        null,
        2,
      ),
    });

    const { map } = await compileCodebaseMap(repo, { writeOutputs: false });
    const warnings = (
      map as unknown as {
        warnings?: Array<{ code: string; message: string; file_path?: string }>;
      }
    ).warnings;
    expect(warnings).toBeDefined();
    expect(
      warnings?.some(
        (w) =>
          w.code === "lockfile_version_mismatch" &&
          w.message.includes("mylib") &&
          w.message.includes("1.9.5"),
      ),
    ).toBe(true);
    expect(
      warnings?.some((w) => w.message.includes("goodlib")),
    ).toBe(false);
  });

  it("handles nested autoprefixer in fixtures/mini-app", async () => {
    const miniAppRoot = path.resolve(
      import.meta.dirname,
      "../../../fixtures/mini-app",
    );
    const { map } = await compileCodebaseMap(miniAppRoot, {
      writeOutputs: false,
    });

    const apRows = map.lockfile_dependencies.filter((d) => d.name === "autoprefixer");
    expect(apRows).toEqual([
      {
        name: "autoprefixer",
        version: "10.4.14",
        ecosystem: "npm",
        is_direct: false,
        nested_under: "next",
      },
      {
        name: "autoprefixer",
        version: "10.4.20",
        ecosystem: "npm",
        is_direct: true,
      },
    ]);
  });
});
