import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import {
  compileCodebaseMap,
  createCodeParser,
  detectLanguage,
  getGrammarsDir,
  loadAllLanguages,
  resolveGrammarWasmPath,
  sqlAdapter,
  SUPPORTED_LANGUAGES,
  type SupportedLanguage,
} from "../src/index.js";

const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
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

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

afterAll(() => {
  sharedParser.dispose();
});

describe("v3.1 Phase 1: Vendored 10-Language WASM Grammars & Zero Native Addons", () => {
  it("loads all 10 vendored .wasm grammars cleanly with web-tree-sitter@0.27.3 and parses real snippets", async () => {
    const pkgJson = JSON.parse(
      fs.readFileSync(path.join(pkgRoot, "package.json"), "utf8"),
    ) as { dependencies: Record<string, string>; devDependencies?: Record<string, string> };

    expect(pkgJson.dependencies["web-tree-sitter"]).toBe("0.27.3");
    // Invariant #1: ZERO native tree-sitter-* grammar packages in dependencies
    for (const dep of [
      ...Object.keys(pkgJson.dependencies),
      ...Object.keys(pkgJson.devDependencies ?? {}),
    ]) {
      expect(dep.startsWith("tree-sitter-")).toBe(false);
    }

    expect(SUPPORTED_LANGUAGES).toHaveLength(10);
    const grammarsDir = getGrammarsDir();
    expect(fs.existsSync(grammarsDir)).toBe(true);

    const snippets: Record<SupportedLanguage, string> = {
      typescript: "export function greet(name: string): string { return name; }\n",
      tsx: "export const Card = () => <section>ok</section>;\n",
      javascript: "export function add(a, b) { return a + b; }\n",
      python: "def add(a: int, b: int) -> int:\n    return a + b\n",
      go: "package main\nfunc main() {}\n",
      java: "public class App { public static void main(String[] args) {} }\n",
      php: "<?php\nfunction ping() { return 'pong'; }\n",
      ruby: "class App\n  def run\n    1\n  end\nend\n",
      c_sharp: "public class App { public int Run() { return 1; } }\n",
      rust: "pub fn main() { let _x: i32 = 1; }\n",
    };

    const allLangs = await loadAllLanguages();
    for (const lang of SUPPORTED_LANGUAGES) {
      const wasmPath = resolveGrammarWasmPath(lang);
      expect(fs.existsSync(wasmPath)).toBe(true);
      expect(allLangs[lang]).toBeDefined();

      const hasErr = await sharedParser.withParsedAst(
        snippets[lang],
        lang,
        (parsed) => parsed.tree.rootNode.hasError,
      );
      expect(hasErr).toBe(false);
    }

    expect(detectLanguage("App.java")).toBe("java");
    expect(detectLanguage("routes/web.php")).toBe("php");
    expect(detectLanguage("views/index.blade.php")).toBeNull();
    expect(detectLanguage("config/routes.rb")).toBe("ruby");
    expect(detectLanguage("Controllers/AdminController.cs")).toBe("c_sharp");
    expect(detectLanguage("src/main.rs")).toBe("rust");
  });

  it("wraps libpg-query SQL migration parsing cleanly behind SqlLanguageAdapter", async () => {
    const res = await sqlAdapter.parseFile(
      null,
      "CREATE TABLE invoices (id uuid PRIMARY KEY);\nALTER TABLE invoices ENABLE ROW LEVEL SECURITY;\n",
      "migrations/001.sql",
    );
    expect(res.sqlTables).toHaveLength(1);
    expect(res.sqlTables[0]?.name).toBe("invoices");
    expect(res.sqlTables[0]?.rls_enabled).toBe(true);
  });
});

describe("v3.1 Phase 1: Engine 2 Contract Fields (directives, packages, is_direct, signals, skipped_files)", () => {
  it("emits schema_version 1.2.0, directives, Next.js + Vite + Express monorepo packages[], is_direct deps, JS/TS route params preserved, outbound HTTP, multipart/realtime signals, and unsupported_language skipped_files", async () => {
    const ws = makeTempDir("engine1-v3-p1-");

    // Root monorepo package.json + package-lock.json
    writeFile(
      path.join(ws, "package.json"),
      JSON.stringify({
        name: "monorepo-root",
        private: true,
        workspaces: ["apps/*"],
        dependencies: {
          zod: "^3.24.0",
        },
      }),
    );
    writeFile(
      path.join(ws, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": {
            name: "monorepo-root",
            dependencies: { zod: "^3.24.0" },
          },
          "node_modules/zod": { version: "3.24.2" },
          "node_modules/express": { version: "4.21.2" },
          "node_modules/accepts": { version: "1.3.8" },
          "node_modules/next": { version: "15.2.0" },
          "node_modules/vite": { version: "6.0.0" },
          "node_modules/undici-types": { version: "6.20.0" },
        },
      }),
    );

    // App 1: Next.js web app with "use client", "use server", [...nextauth], multipart & SSE
    writeFile(
      path.join(ws, "apps", "web", "package.json"),
      JSON.stringify({
        name: "web",
        dependencies: { next: "15.2.0", react: "19.0.0" },
      }),
    );
    writeFile(
      path.join(ws, "apps", "web", "src", "components", "LoginForm.tsx"),
      [
        '"use client";',
        "export function LoginForm() {",
        '  const hint = "use server";',
        "  return <form>{hint}</form>;",
        "}",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "apps", "web", "src", "actions", "profile.ts"),
      [
        '"use server";',
        "export async function updateProfile(formData: FormData) {",
        '  await fetch("https://api.internal.example/profile", { method: "POST" });',
        "  return formData;",
        "}",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "apps", "web", "src", "components", "Plain.ts"),
      [
        '// "use client"',
        'export const NOT_A_DIRECTIVE = "use client";',
      ].join("\n"),
    );
    // Catch-all [...nextauth] MUST NEVER be rewritten (Override #1)
    writeFile(
      path.join(ws, "src", "app", "api", "auth", "[...nextauth]", "route.ts"),
      [
        "export async function GET(req: any) {",
        '  return new Response("ok");',
        "}",
        "export async function POST(req: any) {",
        "  const fd = await req.formData();",
        "  return Response.json({ ok: Boolean(fd) });",
        "}",
      ].join("\n"),
    );
    // SSE streaming route
    writeFile(
      path.join(ws, "src", "app", "api", "events", "route.ts"),
      [
        "export async function GET() {",
        '  return new Response(null, { headers: { "Content-Type": "text/event-stream" } });',
        "}",
      ].join("\n"),
    );

    // App 2: Vite SPA
    writeFile(
      path.join(ws, "apps", "admin", "package.json"),
      JSON.stringify({
        name: "admin-spa",
        devDependencies: { vite: "6.0.0" },
        dependencies: { react: "19.0.0" },
      }),
    );

    // App 3: Express API with app.use prefix, :id param preserved, outbound HTTP (got, undici, http.request), WebSocket
    writeFile(
      path.join(ws, "apps", "api", "package.json"),
      JSON.stringify({
        name: "api",
        dependencies: { express: "4.21.2", axios: "1.7.0", got: "14.0.0", undici: "7.0.0", ws: "8.18.0" },
      }),
    );
    writeFile(
      path.join(ws, "apps", "api", "src", "admin.ts"),
      [
        'import { Router } from "express";',
        'import axios from "axios";',
        'import got from "got";',
        'import { request as undiciRequest } from "undici";',
        'import http from "node:http";',
        'import { WebSocketServer } from "ws";',
        "",
        "export async function resetUser(req: any, res: any) {",
        '  await axios.post("https://a.example/reset");',
        '  await got.get("https://b.example/check");',
        '  await undiciRequest("https://c.example/ping");',
        '  http.request("https://d.example/hook");',
        "  const server = http.createServer();",
        "  const wss = new WebSocketServer({ server });",
        "  return res.json({ id: req.params.id, clients: wss.clients.size });",
        "}",
        "const router = Router();",
        'router.post("/users/:id/reset", resetUser);',
        "export default router;",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "apps", "api", "src", "server.ts"),
      [
        'import express from "express";',
        'import adminRouter from "./admin";',
        "const app = express();",
        'app.use("/admin", adminRouter);',
      ].join("\n"),
    );

    // Unsupported-language source files MUST be recorded in skipped_files
    writeFile(path.join(ws, "mobile", "Main.kt"), "fun main() { println(1) }\n");
    writeFile(path.join(ws, "ios", "App.swift"), "import Foundation\nfunc run() {}\n");
    writeFile(path.join(ws, "native", "calc.cpp"), "int add(int a, int b) { return a + b; }\n");

    // Gradle Kotlin DSL build script & Blade template MUST NOT be skipped as unsupported_language
    writeFile(path.join(ws, "android", "build.gradle.kts"), "plugins { java }\n");
    writeFile(path.join(ws, "views", "home.blade.php"), "<h1>{{ $title }}</h1>\n");

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });

    // 1. Schema version 1.2.0
    expect(map.schema_version).toBe("1.2.0");

    // 2. Directives on files[]
    const fileByPath = new Map(map.files.map((f) => [f.path, f]));
    expect(
      fileByPath.get("apps/web/src/components/LoginForm.tsx")?.directives,
    ).toEqual(["use client"]);
    expect(
      fileByPath.get("apps/web/src/actions/profile.ts")?.directives,
    ).toEqual(["use server"]);
    expect(
      fileByPath.get("apps/web/src/components/Plain.ts")?.directives,
    ).toEqual([]);

    // 3. Monorepo packages[] (npm apps + gradle build.gradle.kts)
    expect(map.packages).toEqual([
      { root_dir: ".", ecosystem: "npm", framework: "unknown" },
      { root_dir: "android", ecosystem: "gradle", framework: "unknown" },
      { root_dir: "apps/admin", ecosystem: "npm", framework: "vite_spa" },
      { root_dir: "apps/api", ecosystem: "npm", framework: "express" },
      { root_dir: "apps/web", ecosystem: "npm", framework: "nextjs" },
    ]);

    // 4. lockfile_dependencies[] with accurate is_direct: true / false
    const depByName = new Map(map.lockfile_dependencies.map((d) => [d.name, d]));
    expect(depByName.get("zod")).toEqual({
      name: "zod",
      version: "3.24.2",
      ecosystem: "npm",
      is_direct: true,
    });
    expect(depByName.get("express")?.is_direct).toBe(true);
    expect(depByName.get("next")?.is_direct).toBe(true);
    expect(depByName.get("vite")?.is_direct).toBe(true);
    expect(depByName.get("accepts")).toEqual({
      name: "accepts",
      version: "1.3.8",
      ecosystem: "npm",
      is_direct: false,
    });
    expect(depByName.get("undici-types")?.is_direct).toBe(false);

    // 5. Prefixed Express route + JS/TS parameter syntax preserved (NEVER rewrite [...nextauth] or :id!)
    const routePaths = map.entry_points.map((ep) => `${ep.method} ${ep.path}`);
    expect(routePaths).toContain("POST /admin/users/:id/reset");
    expect(routePaths).toContain("GET /api/auth/[...nextauth]");
    expect(routePaths).toContain("POST /api/auth/[...nextauth]");
    expect(routePaths).not.toContain("GET /api/auth/{...nextauth}");

    // 6. Outbound HTTP calls (axios, got, undici, http.request, fetch — and NOT http.createServer)
    const httpCalls = map.external_sdk_calls.filter(
      (c) => c.provider === "http_client",
    );
    const httpExprs = httpCalls.map((c) => c.call_expression);
    expect(httpExprs).toEqual(
      expect.arrayContaining([
        "fetch",
        "axios.post",
        "got.get",
        "undiciRequest",
        "http.request",
      ]),
    );
    expect(httpExprs).not.toContain("http.createServer");

    // 7. Multipart and Realtime (SSE + WebSocket) signals
    expect(
      fileByPath.get("src/app/api/auth/[...nextauth]/route.ts")?.has_multipart,
    ).toBe(true);
    expect(
      fileByPath.get("src/app/api/events/route.ts")?.has_realtime,
    ).toBe(true);
    expect(
      fileByPath.get("apps/api/src/admin.ts")?.has_realtime,
    ).toBe(true);

    const sseEp = map.entry_points.find((ep) => ep.path === "/api/events");
    expect(sseEp?.has_realtime).toBe(true);
    const uploadEp = map.entry_points.find(
      (ep) => ep.path === "/api/auth/[...nextauth]" && ep.method === "POST",
    );
    expect(uploadEp?.has_multipart).toBe(true);

    // 8. Unsupported-language source files explicitly recorded in skipped_files[]
    const skippedMap = new Map(map.skipped_files.map((s) => [s.path, s.reason]));
    expect(skippedMap.get("mobile/Main.kt")).toBe("unsupported_language");
    expect(skippedMap.get("ios/App.swift")).toBe("unsupported_language");
    expect(skippedMap.get("native/calc.cpp")).toBe("unsupported_language");
    // Gradle Kotlin DSL & Blade templates are NOT skipped
    expect(skippedMap.has("android/build.gradle.kts")).toBe(false);
    expect(skippedMap.has("views/home.blade.php")).toBe(false);
    expect(fileByPath.has("views/home.blade.php")).toBe(true);
  });

  it("cross-references pnpm-lock.yaml importers and detects additional JS/TS SPA & backend frameworks", async () => {
    const ws = makeTempDir("engine1-v3-p1-pnpm-");

    writeFile(
      path.join(ws, "packages", "nest", "package.json"),
      JSON.stringify({ dependencies: { "@nestjs/core": "10.0.0" } }),
    );
    writeFile(
      path.join(ws, "packages", "vue", "package.json"),
      JSON.stringify({ dependencies: { vue: "3.5.0" } }),
    );
    writeFile(
      path.join(ws, "packages", "svelte", "package.json"),
      JSON.stringify({ devDependencies: { svelte: "5.0.0" } }),
    );
    writeFile(
      path.join(ws, "packages", "angular", "package.json"),
      JSON.stringify({ dependencies: { "@angular/core": "19.0.0" } }),
    );
    writeFile(
      path.join(ws, "packages", "cra", "package.json"),
      JSON.stringify({ dependencies: { "react-scripts": "5.0.1" } }),
    );
    writeFile(
      path.join(ws, "pnpm-lock.yaml"),
      [
        "lockfileVersion: '9.0'",
        "importers:",
        "  packages/nest:",
        "    dependencies:",
        "      '@nestjs/core':",
        "        specifier: 10.0.0",
        "        version: 10.0.0",
        "packages:",
        "  '@nestjs/core@10.0.0':",
        "    resolution: { integrity: sha512-aaa }",
        "  'reflect-metadata@0.2.2':",
        "    resolution: { integrity: sha512-bbb }",
      ].join("\n"),
    );

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });

    const fwByDir = new Map(map.packages.map((p) => [p.root_dir, p.framework]));
    expect(fwByDir.get("packages/nest")).toBe("nestjs");
    expect(fwByDir.get("packages/vue")).toBe("vue_spa");
    expect(fwByDir.get("packages/svelte")).toBe("svelte_spa");
    expect(fwByDir.get("packages/angular")).toBe("angular_spa");
    expect(fwByDir.get("packages/cra")).toBe("cra_spa");

    const depByName = new Map(map.lockfile_dependencies.map((d) => [d.name, d]));
    expect(depByName.get("@nestjs/core")?.is_direct).toBe(true);
    expect(depByName.get("reflect-metadata")?.is_direct).toBe(false);
  });
});
