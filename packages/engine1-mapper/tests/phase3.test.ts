import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import {
  buildWorkspaceGraph,
  createCodeParser,
  type WorkspaceGraph,
} from "../src/index.js";

const tempDirs: string[] = [];
const sharedParser = createCodeParser();

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function writeFile(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

function stripStats(graph: WorkspaceGraph): Omit<WorkspaceGraph, "stats"> {
  const { stats: _stats, ...rest } = graph;
  return rest;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

afterAll(() => {
  sharedParser.dispose();
});

describe("Phase 3: Monorepo Nested tsconfig.json Resolution", () => {
  it("resolves path aliases using the nearest tsconfig.json per package and supports .js -> .ts extensionAlias", async () => {
    const ws = makeTempDir("engine1-p3-mono-");

    // Root tsconfig
    writeFile(
      path.join(ws, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          baseUrl: ".",
          paths: { "@/*": ["./root-src/*"] },
        },
      }),
    );
    writeFile(path.join(ws, "root-src", "util.ts"), "export function rootUtil() { return 0; }\n");
    writeFile(
      path.join(ws, "root-src", "index.ts"),
      'import { rootUtil } from "@/util";\nexport function runRoot() { return rootUtil(); }\n',
    );

    // Package A nested tsconfig
    writeFile(
      path.join(ws, "packages", "app-a", "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          baseUrl: ".",
          paths: { "@/*": ["./src/*"] },
        },
      }),
    );
    writeFile(
      path.join(ws, "packages", "app-a", "src", "util.ts"),
      "export function utilA() { return 'a'; }\n",
    );
    writeFile(
      path.join(ws, "packages", "app-a", "src", "local.ts"),
      "export function localA() { return 1; }\n",
    );
    writeFile(
      path.join(ws, "packages", "app-a", "src", "index.ts"),
      [
        'import { utilA } from "@/util";',
        'import { localA } from "./local.js";', // ESM .js extensionAlias -> .ts
        'import fs from "node:fs";',
        "export function mainA() { fs.existsSync('.'); return utilA() + localA(); }",
      ].join("\n"),
    );

    // Package B nested tsconfig with a different mapping for the same `@/*` alias
    writeFile(
      path.join(ws, "packages", "app-b", "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          baseUrl: ".",
          paths: { "@/*": ["./lib/*"] },
        },
      }),
    );
    writeFile(
      path.join(ws, "packages", "app-b", "lib", "util.ts"),
      "export function utilB() { return 'b'; }\n",
    );
    writeFile(
      path.join(ws, "packages", "app-b", "lib", "main.ts"),
      'import { utilB } from "@/util";\nexport function mainB() { return utilB(); }\n',
    );

    const graph = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

    expect(graph.unresolved_imports).toEqual([]);
    expect(graph.file_edges).toEqual([
      { src_path: "packages/app-a/src/index.ts", dst_path: "packages/app-a/src/local.ts" },
      { src_path: "packages/app-a/src/index.ts", dst_path: "packages/app-a/src/util.ts" },
      { src_path: "packages/app-b/lib/main.ts", dst_path: "packages/app-b/lib/util.ts" },
      { src_path: "root-src/index.ts", dst_path: "root-src/util.ts" },
    ]);

    expect(graph.call_graph).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          caller_symbol_id: "packages/app-a/src/index.ts::mainA",
          callee_symbol_id: "packages/app-a/src/util.ts::utilA",
        }),
        expect.objectContaining({
          caller_symbol_id: "packages/app-a/src/index.ts::mainA",
          callee_symbol_id: "packages/app-a/src/local.ts::localA",
        }),
        expect.objectContaining({
          caller_symbol_id: "packages/app-b/lib/main.ts::mainB",
          callee_symbol_id: "packages/app-b/lib/util.ts::utilB",
        }),
        expect.objectContaining({
          caller_symbol_id: "root-src/index.ts::runRoot",
          callee_symbol_id: "root-src/util.ts::rootUtil",
        }),
      ]),
    );
  });
});

describe("Phase 3: Cyclic Barrels, Namespace/Default Call Graph & Opaque Edges", () => {
  it("flattens cyclic export * barrels cleanly without infinite recursion", async () => {
    const ws = makeTempDir("engine1-p3-cycle-");

    writeFile(
      path.join(ws, "src", "cycle", "a.ts"),
      'export * from "./b";\nexport function fnA() { return 1; }\n',
    );
    writeFile(
      path.join(ws, "src", "cycle", "b.ts"),
      'export * from "./a";\nexport function fnB() { return 2; }\n',
    );
    writeFile(
      path.join(ws, "src", "index.ts"),
      'export * from "./cycle/a";\n',
    );
    writeFile(
      path.join(ws, "src", "consumer.ts"),
      [
        'import { fnA, fnB } from "./index";',
        "export function run() {",
        "  return fnA() + fnB();",
        "}",
      ].join("\n"),
    );

    const graph = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

    expect(graph.call_graph).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          caller_symbol_id: "src/consumer.ts::run",
          callee_symbol_id: "src/cycle/a.ts::fnA",
          dst_path: "src/cycle/a.ts",
        }),
        expect.objectContaining({
          caller_symbol_id: "src/consumer.ts::run",
          callee_symbol_id: "src/cycle/b.ts::fnB",
          dst_path: "src/cycle/b.ts",
        }),
      ]),
    );
  });

  it("persists '*' and 'default' in import_aliases and resolves ns.fn() and defaultFn() in the call graph", async () => {
    const ws = makeTempDir("engine1-p3-nsdef-");

    writeFile(
      path.join(ws, "src", "worker.ts"),
      "export function doWork() { return 'done'; }\n",
    );
    writeFile(
      path.join(ws, "src", "barrel.ts"),
      'export * from "./worker";\nexport * as sub from "./worker";\n',
    );
    writeFile(
      path.join(ws, "src", "default-mod.ts"),
      "export default function runDefault() { return 42; }\n",
    );
    writeFile(
      path.join(ws, "src", "anon-mod.ts"),
      "export default () => 99;\n",
    );
    writeFile(
      path.join(ws, "src", "app.ts"),
      [
        'import * as ns from "./barrel";',
        'import { sub } from "./barrel";',
        'import defaultFn from "./default-mod";',
        'import anonFn from "./anon-mod";',
        "export function execute() {",
        "  ns.doWork();",
        "  ns.sub.doWork();",
        "  sub.doWork();",
        "  defaultFn();",
        "  anonFn();",
        "}",
      ].join("\n"),
    );

    const graph = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

    // Verify import_aliases stores "*" for namespace imports and "default" for default imports
    expect(graph.import_aliases).toEqual(
      expect.arrayContaining([
        { src_path: "src/app.ts", local_name: "ns", imported_name: "*", dst_path: "src/barrel.ts" },
        { src_path: "src/app.ts", local_name: "sub", imported_name: "sub", dst_path: "src/barrel.ts" },
        { src_path: "src/app.ts", local_name: "defaultFn", imported_name: "default", dst_path: "src/default-mod.ts" },
        { src_path: "src/app.ts", local_name: "anonFn", imported_name: "default", dst_path: "src/anon-mod.ts" },
      ]),
    );

    // Verify call graph resolves ns.doWork(), ns.sub.doWork(), sub.doWork(), defaultFn(), anonFn()
    expect(graph.call_graph).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          caller_symbol_id: "src/app.ts::execute",
          callee_symbol_id: "src/worker.ts::doWork",
          call_expression: "ns.doWork",
        }),
        expect.objectContaining({
          caller_symbol_id: "src/app.ts::execute",
          callee_symbol_id: "src/worker.ts::doWork",
          call_expression: "ns.sub.doWork",
        }),
        expect.objectContaining({
          caller_symbol_id: "src/app.ts::execute",
          callee_symbol_id: "src/worker.ts::doWork",
          call_expression: "sub.doWork",
        }),
        expect.objectContaining({
          caller_symbol_id: "src/app.ts::execute",
          callee_symbol_id: "src/default-mod.ts::runDefault",
          call_expression: "defaultFn",
        }),
        expect.objectContaining({
          caller_symbol_id: "src/app.ts::execute",
          callee_symbol_id: "src/anon-mod.ts::default",
          call_expression: "anonFn",
        }),
      ]),
    );
  });

  it("logs dynamic/computed imports in opaque_edges[] and missing targets in unresolved_imports", async () => {
    const ws = makeTempDir("engine1-p3-opaque-");

    writeFile(path.join(ws, "src", "plugin.ts"), "export function init() {}\n");
    writeFile(
      path.join(ws, "src", "loader.ts"),
      [
        'import { missing } from "./does-not-exist";',
        "export async function loadAll(name: string) {",
        '  const staticDyn = await import("./plugin");',
        "  const computedDyn = await import(name);",
        "  const dynReq = require(name);",
        "  return [missing, staticDyn, computedDyn, dynReq];",
        "}",
      ].join("\n"),
    );

    const graph = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

    expect(graph.unresolved_imports).toEqual([
      { src_path: "src/loader.ts", specifier: "./does-not-exist", reason: "missing_local_target" },
    ]);

    expect(graph.opaque_edges).toEqual([
      expect.objectContaining({
        src_path: "src/loader.ts",
        specifier: "./plugin",
        resolved_target: "src/plugin.ts",
      }),
      expect.objectContaining({
        src_path: "src/loader.ts",
        specifier: null,
        raw_expression: "name",
        resolved_target: null,
      }),
      expect.objectContaining({
        src_path: "src/loader.ts",
        specifier: null,
        raw_expression: "name",
        resolved_target: null,
      }),
    ]);

    expect(graph.file_edges).toEqual([
      { src_path: "src/loader.ts", dst_path: "src/plugin.ts" },
    ]);
  });
});

describe("Phase 3: Native Python & Go Module Resolution", () => {
  it("resolves Python relative and package imports into file_edges, import_aliases, and call_graph", async () => {
    const ws = makeTempDir("engine1-p3-py-");

    writeFile(path.join(ws, "pyproject.toml"), '[project]\nname = "demo"\n');
    writeFile(path.join(ws, "app", "__init__.py"), "");
    writeFile(path.join(ws, "app", "services", "__init__.py"), "");
    writeFile(
      path.join(ws, "app", "services", "billing.py"),
      "def charge_card(amount):\n    return amount\n",
    );
    writeFile(
      path.join(ws, "app", "auth.py"),
      "def verify_user(uid):\n    return uid\n",
    );
    writeFile(
      path.join(ws, "app", "routes.py"),
      [
        "import os",
        "from . import auth",
        "from app.services import billing",
        "from .missing_mod import nope",
        "",
        "def checkout(uid, amt):",
        "    auth.verify_user(uid)",
        "    return billing.charge_card(amt)",
      ].join("\n"),
    );

    const graph = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

    // `os` is stdlib (not unresolved); `.missing_mod` IS unresolved
    expect(graph.unresolved_imports).toEqual([
      { src_path: "app/routes.py", specifier: ".missing_mod", reason: "missing_local_target" },
    ]);

    expect(graph.file_edges).toEqual([
      { src_path: "app/routes.py", dst_path: "app/auth.py" },
      { src_path: "app/routes.py", dst_path: "app/services/billing.py" },
    ]);

    expect(graph.call_graph).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          caller_symbol_id: "app/routes.py::checkout",
          callee_symbol_id: "app/auth.py::verify_user",
        }),
        expect.objectContaining({
          caller_symbol_id: "app/routes.py::checkout",
          callee_symbol_id: "app/services/billing.py::charge_card",
        }),
      ]),
    );
  });

  it("resolves Go go.mod multi-file packages into file_edges, import_aliases, and call_graph", async () => {
    const ws = makeTempDir("engine1-p3-go-");

    writeFile(path.join(ws, "go.mod"), "module example.com/acme\n\ngo 1.22\n");
    writeFile(
      path.join(ws, "internal", "auth", "auth.go"),
      "package auth\n\nfunc CheckSession() bool { return true }\n",
    );
    writeFile(
      path.join(ws, "internal", "auth", "jwt.go"),
      "package auth\n\nfunc VerifyJWT() bool { return true }\n",
    );
    writeFile(
      path.join(ws, "cmd", "main.go"),
      [
        "package main",
        "",
        "import (",
        '  "fmt"',
        '  authPkg "example.com/acme/internal/auth"',
        '  "example.com/acme/internal/missing"',
        ")",
        "",
        "func Run() {",
        '  fmt.Println("hi")',
        "  authPkg.CheckSession()",
        "  authPkg.VerifyJWT()",
        "}",
      ].join("\n"),
    );

    const graph = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

    // `fmt` is stdlib; internal missing package IS unresolved
    expect(graph.unresolved_imports).toEqual([
      { src_path: "cmd/main.go", specifier: "example.com/acme/internal/missing", reason: "missing_local_target" },
    ]);

    // Edges exist to BOTH .go files in internal/auth
    expect(graph.file_edges).toEqual([
      { src_path: "cmd/main.go", dst_path: "internal/auth/auth.go" },
      { src_path: "cmd/main.go", dst_path: "internal/auth/jwt.go" },
    ]);

    expect(graph.call_graph).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          caller_symbol_id: "cmd/main.go::Run",
          callee_symbol_id: "internal/auth/auth.go::CheckSession",
        }),
        expect.objectContaining({
          caller_symbol_id: "cmd/main.go::Run",
          callee_symbol_id: "internal/auth/jwt.go::VerifyJWT",
        }),
      ]),
    );
  });
});

describe("Phase 3: Full Incremental === Clean Build Parity", () => {
  it("matches a fresh clean build identically after adding a previously missing target, editing a file, and deleting a file", async () => {
    const ws = makeTempDir("engine1-p3-parity-");

    writeFile(
      path.join(ws, "src", "a.ts"),
      [
        'import { help } from "./helper";', // initially missing!
        'import { keepMe } from "./editable";',
        'import { legacy } from "./deleted";',
        "export function entry() {",
        "  help();",
        "  keepMe();",
        "  legacy();",
        "}",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "src", "editable.ts"),
      "export function keepMe() { return 1; }\n",
    );
    writeFile(
      path.join(ws, "src", "deleted.ts"),
      "export function legacy() { return 2; }\n",
    );
    writeFile(
      path.join(ws, "src", "untouched.ts"),
      "export function stable() { return 3; }\n",
    );

    // Build 1: Initial build
    const initial = await buildWorkspaceGraph(ws, { codeParser: sharedParser });
    expect(initial.unresolved_imports).toEqual([
      { src_path: "src/a.ts", specifier: "./helper", reason: "missing_local_target" },
    ]);
    expect(initial.file_edges).toEqual([
      { src_path: "src/a.ts", dst_path: "src/deleted.ts" },
      { src_path: "src/a.ts", dst_path: "src/editable.ts" },
    ]);

    // Mutate workspace WITHOUT touching src/a.ts or src/untouched.ts:
    // 1. Create previously missing ./helper
    writeFile(
      path.join(ws, "src", "helper.ts"),
      "export function help() { return 'helped'; }\n",
    );
    // 2. Edit src/editable.ts
    writeFile(
      path.join(ws, "src", "editable.ts"),
      "export function keepMe() { return 100; }\nexport function addedFn() { return 200; }\n",
    );
    // 3. Delete src/deleted.ts
    fs.unlinkSync(path.join(ws, "src", "deleted.ts"));

    // Build 2: Incremental build reusing `.secplan/map.db`
    const incremental = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

    // Confirm cache was actually used (src/untouched.ts was NOT re-parsed)
    expect(incremental.stats.cache_was_wiped).toBe(false);
    expect(incremental.stats.cached_files_count).toBeGreaterThanOrEqual(1);

    // Confirm new edge resolved, deleted edge became unresolved, and call graph updated
    expect(incremental.file_edges).toEqual([
      { src_path: "src/a.ts", dst_path: "src/editable.ts" },
      { src_path: "src/a.ts", dst_path: "src/helper.ts" },
    ]);
    expect(incremental.unresolved_imports).toEqual([
      { src_path: "src/a.ts", specifier: "./deleted", reason: "missing_local_target" },
    ]);
    expect(incremental.call_graph).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          caller_symbol_id: "src/a.ts::entry",
          callee_symbol_id: "src/helper.ts::help",
        }),
        expect.objectContaining({
          caller_symbol_id: "src/a.ts::entry",
          callee_symbol_id: "src/editable.ts::keepMe",
        }),
      ]),
    );

    // Build 3: Delete `.secplan` completely and run a fresh clean build
    fs.rmSync(path.join(ws, ".secplan"), { recursive: true, force: true });
    const clean = await buildWorkspaceGraph(ws, { codeParser: sharedParser });

    // STRICT PARITY ASSERTION: incremental === clean identically across every graph artifact!
    expect(stripStats(incremental)).toEqual(stripStats(clean));
  });
});
