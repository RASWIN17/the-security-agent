import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap } from "../src/compiler.js";
import { createWorkspaceJail } from "../src/jail.js";
import { createCodeParser } from "../src/parser.js";
import {
  buildWorkspaceGraph,
  parseNpmPackageName,
  WorkspaceResolver,
} from "../src/resolver.js";
import { walkWorkspace } from "../src/walker.js";

const tempDirs: string[] = [];
const sharedParser = createCodeParser();

function makeTempWorkspace(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

afterAll(() => {
  sharedParser.dispose();
});

describe("Phase A: parseNpmPackageName exact package parsing", () => {
  it("parses exact unscoped and scoped package names without prefix matching", () => {
    expect(parseNpmPackageName("react")).toEqual({ pkgName: "react", subpath: "" });
    expect(parseNpmPackageName("lodash/merge")).toEqual({ pkgName: "lodash", subpath: "merge" });
    expect(parseNpmPackageName("@scope/pkg")).toEqual({ pkgName: "@scope/pkg", subpath: "" });
    expect(parseNpmPackageName("@scope/pkg/sub/file")).toEqual({
      pkgName: "@scope/pkg",
      subpath: "sub/file",
    });
    expect(parseNpmPackageName("@/components/Button")).toBeNull();
    expect(parseNpmPackageName("~/utils/foo")).toBeNull();
    expect(parseNpmPackageName("#internal/foo")).toBeNull();
    expect(parseNpmPackageName("./local")).toBeNull();
    expect(parseNpmPackageName("../parent")).toBeNull();
    expect(parseNpmPackageName("/abs")).toBeNull();
    expect(parseNpmPackageName("https://cdn.example.com/x.js")).toBeNull();
    expect(parseNpmPackageName("virtual:pwa-register")).toBeNull();
  });
});

describe("Phase A: Planted-error JS/TS resolution suite (with and without node_modules)", () => {
  for (const withNodeModules of [false, true]) {
    it(`flags all planted errors with exact reasons (${withNodeModules ? "with" : "without"} node_modules)`, async () => {
      const ws = makeTempWorkspace(
        withNodeModules ? "phase-a-with-nm-" : "phase-a-no-nm-",
      );

      const fixtureFiles: Record<string, string> = {
        "package.json": JSON.stringify(
          {
            name: "monorepo-root",
            private: true,
            workspaces: ["packages/*"],
            dependencies: {
              react: "^19.0.0",
              lodash: "^4.17.21",
              "@scope/pkg": "^1.0.0",
            },
            devDependencies: {
              "@types/foo": "^1.0.0",
              "@types/acme__types-only": "^1.0.0",
            },
          },
          null,
          2,
        ),
        "tsconfig.json": `{
          // JSONC comment with trailing comma + wildcard alias containing /*
          "compilerOptions": {
            "target": "ES2022",
            "module": "ESNext",
            "moduleResolution": "Bundler",
            "baseUrl": ".",
            "paths": {
              "@app/*": ["packages/a/src/*"],
              "@/*": ["packages/a/src/*"],
            },
          },
        }`,
        "packages/shared/package.json": JSON.stringify(
          {
            name: "@acme/shared",
            version: "1.0.0",
            main: "src/index.ts",
          },
          null,
          2,
        ),
        "packages/shared/src/index.ts": `export function sharedHelper(): string { return "ok"; }\n`,
        "packages/b/package.json": JSON.stringify(
          {
            name: "@acme/b",
            version: "1.0.0",
            dependencies: {
              chalk: "^5.0.0",
            },
          },
          null,
          2,
        ),
        "packages/b/src/index.ts": `import chalk from "chalk";\nexport const msg = chalk;\n`,
        "packages/a/package.json": JSON.stringify(
          {
            name: "@acme/a",
            version: "1.0.0",
            imports: {
              "#internal/ok": "./src/ok.ts",
            },
            dependencies: {
              "@acme/shared": "workspace:*",
              "@acme/broken-ws": "workspace:*",
              "broken-file-dep": "file:../nonexistent-pkg",
            },
          },
          null,
          2,
        ),
        "packages/a/src/ok.ts": `export const okValue = 42;\n`,
        "packages/a/src/valid.ts": [
          `import fs from "fs";`,
          `import path from "node:path";`,
          `import { DatabaseSync } from "node:sqlite";`,
          `import React from "react";`,
          `import merge from "lodash/merge";`,
          `import { sub } from "@scope/pkg/sub";`,
          `import type { FooType } from "foo";`,
          `import type { ScopedType } from "@acme/types-only";`,
          `import { sharedHelper } from "@acme/shared";`,
          `import { okValue } from "@app/ok";`,
          `import { okValue as ok2 } from "#internal/ok";`,
          `export const used = [fs, path, DatabaseSync, React, merge, sub, sharedHelper, okValue, ok2];`,
          `export type T = [FooType, ScopedType];`,
          ``,
        ].join("\n"),
        "packages/a/src/planted-errors.ts": [
          `import reac from "reac";`, // typo'd package
          `import ReactDOM from "react-dom";`, // prefix trap (`react` declared, `react-dom` NOT)
          `import extra from "@scope/pkg-extra";`, // scoped prefix trap
          `import leftPad from "left-pad";`, // undeclared package
          `import sqlitePkg from "sqlite";`, // bare `sqlite` is NOT a Node builtin (only `node:sqlite` is)
          `import { runtimeFoo } from "foo";`, // runtime import backed ONLY by `@types/foo`
          `import { runtimeScoped } from "@acme/types-only";`, // runtime import backed ONLY by `@types/acme__types-only`
          `import chalk from "chalk";`, // declared ONLY in sibling `packages/b`
          `import missingRel from "./does-not-exist";`, // broken relative import
          `import missingAlias from "@app/does-not-exist";`, // broken tsconfig alias (looks like @scope/pkg!)
          `import missingHash from "#internal/missing";`, // broken #subpath import
          `import brokenWs from "@acme/broken-ws";`, // workspace:* with missing target
          `import brokenFile from "broken-file-dep";`, // file: with missing target
          `export const broken = [reac, ReactDOM, extra, leftPad, sqlitePkg, runtimeFoo, runtimeScoped, chalk, missingRel, missingAlias, missingHash, brokenWs, brokenFile];`,
          ``,
        ].join("\n"),
      };

      if (withNodeModules) {
        // Install ONLY declared packages into node_modules (hoisted at root + sibling packages/b/node_modules/chalk)
        fixtureFiles["node_modules/react/package.json"] = JSON.stringify({ name: "react", main: "index.js" });
        fixtureFiles["node_modules/react/index.js"] = "module.exports = {};\n";
        fixtureFiles["node_modules/lodash/package.json"] = JSON.stringify({ name: "lodash", main: "index.js" });
        fixtureFiles["node_modules/lodash/merge.js"] = "module.exports = () => {};\n";
        fixtureFiles["node_modules/@scope/pkg/package.json"] = JSON.stringify({ name: "@scope/pkg", main: "index.js" });
        fixtureFiles["node_modules/@scope/pkg/sub.js"] = "module.exports = { sub: 1 };\n";
        fixtureFiles["node_modules/@types/foo/package.json"] = JSON.stringify({ name: "@types/foo", types: "index.d.ts" });
        fixtureFiles["node_modules/@types/foo/index.d.ts"] = "export interface FooType { x: number; }\n";
        fixtureFiles["node_modules/@types/acme__types-only/package.json"] = JSON.stringify({ name: "@types/acme__types-only", types: "index.d.ts" });
        fixtureFiles["node_modules/@types/acme__types-only/index.d.ts"] = "export interface ScopedType { y: string; }\n";
        // Sibling workspace node_modules (isolated to packages/b)
        fixtureFiles["packages/b/node_modules/chalk/package.json"] = JSON.stringify({ name: "chalk", main: "index.js" });
        fixtureFiles["packages/b/node_modules/chalk/index.js"] = "module.exports = {};\n";
      }

      writeFiles(ws, fixtureFiles);

      const graph = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

      // 1. All valid imports (including `@acme/shared` internal workspace package, builtins, declared packages, @types type-only)
      // must produce 0 unresolved imports for valid.ts and packages/b/src/index.ts
      const validUnres = graph.unresolved_imports.filter(
        (u) => u.src_path === "packages/a/src/valid.ts" || u.src_path === "packages/b/src/index.ts",
      );
      expect(validUnres).toEqual([]);

      // 2. `@acme/shared` must resolve as an internal file edge (NOT treated as external!)
      expect(graph.file_edges).toContainEqual({
        src_path: "packages/a/src/valid.ts",
        dst_path: "packages/shared/src/index.ts",
      });
      expect(graph.file_edges).toContainEqual({
        src_path: "packages/a/src/valid.ts",
        dst_path: "packages/a/src/ok.ts",
      });

      // 3. Every single planted error must be flagged with the exact expected reason
      const planted = graph.unresolved_imports.filter(
        (u) => u.src_path === "packages/a/src/planted-errors.ts",
      );
      const bySpec = new Map(planted.map((u) => [u.specifier, u.reason]));

      expect(bySpec.get("reac")).toBe("undeclared_dependency");
      expect(bySpec.get("react-dom")).toBe("undeclared_dependency");
      expect(bySpec.get("@scope/pkg-extra")).toBe("undeclared_dependency");
      expect(bySpec.get("left-pad")).toBe("undeclared_dependency");
      expect(bySpec.get("sqlite")).toBe("undeclared_dependency");
      expect(bySpec.get("foo")).toBe("undeclared_dependency");
      expect(bySpec.get("@acme/types-only")).toBe("undeclared_dependency");
      expect(bySpec.get("chalk")).toBe("undeclared_dependency");

      expect(bySpec.get("./does-not-exist")).toBe("missing_local_target");
      expect(bySpec.get("@app/does-not-exist")).toBe("missing_local_target");
      expect(bySpec.get("#internal/missing")).toBe("missing_local_target");
      expect(bySpec.get("@acme/broken-ws")).toBe("missing_local_target");
      expect(bySpec.get("broken-file-dep")).toBe("missing_local_target");
      expect(planted.length).toBe(13);
    });
  }
});

describe("Phase A: Nested manifests, tsconfig alias precedence & per-directory caching", () => {
  it("scopes nested frontend/package.json inside a Python repo and caches per-directory lookups", async () => {
    const ws = makeTempWorkspace("phase-a-nested-cache-");
    const files: Record<string, string> = {
      "pyproject.toml": `[project]\nname = "demo"\ndependencies = ["fastapi"]\n`,
      "package.json": JSON.stringify({ name: "root", dependencies: { zod: "^3.23.0" } }),
      "frontend/package.json": JSON.stringify({
        name: "frontend",
        dependencies: { axios: "^1.7.0", "@ui/kit": "^1.0.0" },
      }),
      "frontend/tsconfig.json": JSON.stringify({
        compilerOptions: {
          paths: {
            "@ui/*": ["src/ui/*"],
          },
        },
      }),
      "frontend/src/ui/button.ts": `export const Button = () => "btn";\n`,
      // `@ui/missing` matches tsconfig path `@ui/*` BEFORE declared dep `@ui/kit`
      "frontend/src/App.tsx": [
        `import axios from "axios";`,
        `import { z } from "zod";`, // hoisted from root package.json
        `import { Button } from "@ui/button";`,
        `import { Missing } from "@ui/kit";`, // shadowed by tsconfig `@ui/*` alias!
        `export const App = () => [axios, z, Button, Missing];`,
        ``,
      ].join("\n"),
      // Root file sees `zod` (root) but NOT `axios` (nested inside frontend/)
      "scripts/check.ts": `import { z } from "zod";\nimport axios from "axios";\nexport const x = [z, axios];\n`,
    };

    // Add 30 files across 3 subdirectories to exercise per-directory manifest caching
    for (let i = 0; i < 30; i++) {
      const sub = i % 3;
      files[`frontend/src/mod${sub}/f${i}.ts`] =
        `import axios from "axios";\nimport { z } from "zod";\nexport const v${i} = [axios, z];\n`;
    }

    writeFiles(ws, files);

    const graph = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

    // `@ui/kit` matched tsconfig `@ui/*` alias BEFORE declared-dep fallback -> missing_local_target
    expect(graph.unresolved_imports).toContainEqual({
      src_path: "frontend/src/App.tsx",
      specifier: "@ui/kit",
      reason: "missing_local_target",
    });
    // `scripts/check.ts` must NOT see `axios` from sibling `frontend/package.json`
    expect(graph.unresolved_imports).toContainEqual({
      src_path: "scripts/check.ts",
      specifier: "axios",
      reason: "undeclared_dependency",
    });
    // No unresolved imports in the 30 nested files
    const modUnres = graph.unresolved_imports.filter((u) =>
      u.src_path.startsWith("frontend/src/mod"),
    );
    expect(modUnres).toEqual([]);

    // Directly verify O(1) per-directory manifest cache hits
    const jail = createWorkspaceJail(ws);
    const walked = walkWorkspace(jail);
    const resolver = new WorkspaceResolver(jail, walked.files);
    for (let i = 0; i < 30; i++) {
      const sub = i % 3;
      const rel = `frontend/src/mod${sub}/f${i}.ts`;
      for (const spec of ["axios", "zod", "not-declared"]) {
        resolver.resolveImport(rel, "typescript", {
          specifier: spec,
          is_dynamic: false,
          kind: "default",
          imported_name: "default",
          local_name: "x",
          is_type_only: false,
          start_line: 1,
          start_col: 0,
        });
      }
    }
    const stats = resolver.getManifestCacheStats();
    expect(stats.manifestsIndexed).toBe(2);
    // 90 lookups across 3 leaf dirs (+ 3 shared ancestor dirs = 6 misses max) -> >= 84 cache hits
    expect(stats.misses).toBeLessThanOrEqual(6);
    expect(stats.hits).toBeGreaterThanOrEqual(84);
  });
});

describe("Phase A: C# content-based test project detection (is_test)", () => {
  it("tags test .csproj files by content (IsTestProject / Test SDK / xunit / NUnit / MSTest) rather than folder name", async () => {
    const ws = makeTempWorkspace("phase-a-csharp-is-test-");
    writeFiles(ws, {
      "src/Catalog.API/Catalog.API.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web">
  <ItemGroup>
    <PackageReference Include="Dapper" Version="2.1.35" />
  </ItemGroup>
</Project>`,
      "src/OrderSpecs/OrderSpecs.csproj": `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <IsTestProject>true</IsTestProject>
  </PropertyGroup>
</Project>`,
      "src/UnitChecks/UnitChecks.csproj": `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.11.0" />
    <PackageReference Include="xunit" Version="2.9.0" />
  </ItemGroup>
</Project>`,
      "src/NUnitSuite/NUnitSuite.csproj": `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="NUnit" Version="4.2.0" />
  </ItemGroup>
</Project>`,
      "src/MSTestSuite/MSTestSuite.csproj": `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="MSTest.TestFramework" Version="3.5.0" />
  </ItemGroup>
</Project>`,
      "src/MSTestSdkSuite/MSTestSdkSuite.csproj": `<Project Sdk="MSTest.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
  </PropertyGroup>
</Project>`,
      // Placed inside `tests/` folder intentionally WITHOUT test SDK/flag -> must NOT be tagged is_test!
      "tests/ApiHarness/ApiHarness.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web">
  <ItemGroup>
    <PackageReference Include="Microsoft.AspNetCore.OpenApi" Version="9.0.0" />
  </ItemGroup>
</Project>`,
    });

    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });
    expect(compiled.map.schema_version).toBe("1.4.0");

    const byDir = new Map(compiled.map.packages.map((p) => [p.root_dir, p]));
    expect(byDir.size).toBe(7); // All projects kept in packages[], none dropped

    expect(byDir.get("src/Catalog.API")).toEqual({
      root_dir: "src/Catalog.API",
      ecosystem: "nuget",
      framework: "aspnet_core",
    });
    expect(byDir.get("src/OrderSpecs")?.is_test).toBe(true);
    expect(byDir.get("src/UnitChecks")?.is_test).toBe(true);
    expect(byDir.get("src/NUnitSuite")?.is_test).toBe(true);
    expect(byDir.get("src/MSTestSuite")?.is_test).toBe(true);
    expect(byDir.get("src/MSTestSdkSuite")?.is_test).toBe(true);
    expect(byDir.get("tests/ApiHarness")?.is_test).toBeUndefined();
    expect(byDir.get("tests/ApiHarness")?.framework).toBe("aspnet_core");
  });
});

describe("Phase A: Static AST Vite/Vitest resolve.alias resolution", () => {
  it("resolves object, spread-imported, array, and fileURLToPath aliases into file_edges while flagging broken alias targets", async () => {
    const ws = makeTempWorkspace("phase-a-vite-aliases-");
    writeFiles(ws, {
      "package.json": JSON.stringify({
        name: "vite-demo",
        dependencies: {
          vue: "^3.5.0",
        },
        devDependencies: {
          vite: "^6.0.0",
          vitest: "^3.0.0",
        },
      }),
      "vite.shared.ts": [
        `import path from "node:path";`,
        `export const aliases = {`,
        `  vue: "vue/dist/vue.esm-bundler.js",`,
        `  shared: path.resolve("./app/shared"),`,
        `  portal: path.resolve(import.meta.dirname, "./app/portal"),`,
        `  escaped: path.resolve(__dirname, "../../../../outside-repo"),`,
        `};`,
        ``,
      ].join("\n"),
      "vite.config.ts": [
        `import { fileURLToPath, URL } from "node:url";`,
        `import { defineConfig } from "vite";`,
        `import { aliases } from "./vite.shared";`,
        `export default defineConfig({`,
        `  resolve: {`,
        `    alias: {`,
        `      ...aliases,`,
        `      "@ui": fileURLToPath(new URL("./app/ui", import.meta.url)),`,
        `    },`,
        `  },`,
        `});`,
        ``,
      ].join("\n"),
      "vitest.config.ts": [
        `import path from "node:path";`,
        `import { defineConfig } from "vitest/config";`,
        `import { aliases } from "./vite.shared";`,
        `export default defineConfig({`,
        `  resolve: {`,
        `    alias: { ...aliases, "test-i18n": path.resolve("./test/i18n.js") },`,
        `  },`,
        `});`,
        ``,
      ].join("\n"),
      "subpkg/vite.config.js": [
        `import path from "node:path";`,
        `export default {`,
        `  resolve: {`,
        `    alias: [`,
        `      { find: "~", replacement: path.resolve(__dirname, "lib") },`,
        `    ],`,
        `  },`,
        `};`,
        ``,
      ].join("\n"),
      "app/shared/format.ts": `export const fmt = (x: string) => x.trim();\n`,
      "app/portal/index.ts": `export const portalBoot = () => true;\n`,
      "app/ui/Badge.vue": `<template><span /></template>\n`,
      "test/i18n.js": `export const t = (k) => k;\n`,
      "subpkg/lib/calc.ts": `export const calc = () => 1;\n`,
      "subpkg/main.ts": `import { calc } from "~/calc";\nimport { missing } from "~/missing";\nexport const r = [calc, missing];\n`,
      "app/entry.ts": [
        `import { ref } from "vue";`, // package redirect -> still resolves external via package.json
        `import { fmt } from "shared/format";`, // Vite alias -> internal file_edge
        `import { portalBoot } from "portal";`, // Vite exact alias -> index.ts
        `import Badge from "@ui/Badge.vue";`, // fileURLToPath alias -> .vue internal file_edge
        `import { t } from "test-i18n";`, // vitest.config.ts exact alias -> test/i18n.js
        `import { nope } from "shared/does-not-exist";`, // broken Vite alias -> missing_local_target
        `import { out } from "escaped/secret";`, // jail-rejected alias -> undeclared_dependency (not resolved!)
        `import { phantom } from "undeclared-lib";`, // undeclared bare pkg -> undeclared_dependency
        `export const all = [ref, fmt, portalBoot, Badge, t, nope, out, phantom];`,
        ``,
      ].join("\n"),
    });

    const graph = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

    // All valid Vite/Vitest aliases resolve into real internal file_edges
    expect(graph.file_edges).toContainEqual({
      src_path: "app/entry.ts",
      dst_path: "app/shared/format.ts",
    });
    expect(graph.file_edges).toContainEqual({
      src_path: "app/entry.ts",
      dst_path: "app/portal/index.ts",
    });
    expect(graph.file_edges).toContainEqual({
      src_path: "app/entry.ts",
      dst_path: "app/ui/Badge.vue",
    });
    expect(graph.file_edges).toContainEqual({
      src_path: "app/entry.ts",
      dst_path: "test/i18n.js",
    });
    expect(graph.file_edges).toContainEqual({
      src_path: "subpkg/main.ts",
      dst_path: "subpkg/lib/calc.ts",
    });

    // Broken Vite alias & undeclared pkg stay flagged with exact reasons
    const entryUnres = graph.unresolved_imports.filter((u) => u.src_path === "app/entry.ts");
    const bySpec = new Map(entryUnres.map((u) => [u.specifier, u.reason]));
    expect(bySpec.get("shared/does-not-exist")).toBe("missing_local_target");
    expect(bySpec.get("undeclared-lib")).toBe("undeclared_dependency");
    expect(bySpec.has("escaped/secret")).toBe(true);
    expect(bySpec.has("vue")).toBe(false);
    expect(entryUnres.length).toBe(3);

    const subUnres = graph.unresolved_imports.filter((u) => u.src_path === "subpkg/main.ts");
    expect(subUnres).toEqual([
      { src_path: "subpkg/main.ts", specifier: "~/missing", reason: "missing_local_target" },
    ]);
  });
});
