import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import {
  computeEngineFingerprint,
  createCodeParser,
  detectLanguage,
  extractFileSymbols,
  loadAllLanguages,
  parsePostgresSql,
  SUPPORTED_LANGUAGES,
} from "../src/index.js";

const parser = createCodeParser();

afterAll(() => {
  parser.dispose();
});

describe("Phase 2: WASM Grammar & libpg-query Smoke Tests", () => {
  it("loads all 5 tree-sitter-wasms grammars (TS, TSX, JS, Python, Go) and compiles all .scm queries on Node >=22.13.0", async () => {
    const languages = await loadAllLanguages();
    for (const lang of SUPPORTED_LANGUAGES) {
      expect(languages[lang]).toBeDefined();
      expect(languages[lang].nodeTypeCount).toBeGreaterThan(0);

      const query = await parser.getQuery(lang);
      expect(query.patternCount()).toBeGreaterThan(0);
    }

    expect(detectLanguage("src/app.ts")).toBe("typescript");
    expect(detectLanguage("src/Button.tsx")).toBe("tsx");
    expect(detectLanguage("src/index.mjs")).toBe("javascript");
    expect(detectLanguage("src/Page.jsx")).toBe("javascript");
    expect(detectLanguage("app/main.py")).toBe("python");
    expect(detectLanguage("cmd/server.go")).toBe("go");
    expect(detectLanguage("README.md")).toBeNull();
  });

  it("loads libpg-query WASM and parses PostgreSQL DDL, RLS, and CREATE POLICY cleanly", async () => {
    const sql = [
      "CREATE TABLE orders (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, amount int);",
      "ALTER TABLE orders ENABLE ROW LEVEL SECURITY;",
      "CREATE POLICY orders_tenant_isolation ON orders USING (tenant_id = current_setting('app.tenant_id')::uuid);",
    ].join("\n");

    const parsed = await parsePostgresSql(sql);
    const stmts = parsed.stmts ?? [];
    expect(stmts).toHaveLength(3);
    expect(stmts[0]?.stmt && "CreateStmt" in stmts[0].stmt).toBe(true);
    expect(stmts[1]?.stmt && "AlterTableStmt" in stmts[1].stmt).toBe(true);
    expect(stmts[2]?.stmt && "CreatePolicyStmt" in stmts[2].stmt).toBe(true);
  });
});

describe("Phase 2: TypeScript & TSX Symbol Extraction", () => {
  const tsFixture = [
    'import defaultAuth, { verifyToken as checkJwt, requireRole } from "./auth";',
    'import * as dbNs from "./db";',
    'import "./bootstrap";',
    'export * from "./shared";',
    'export * as sharedNs from "./shared-ns";',
    'export { foo as bar } from "./reexport";',
    "",
    '// SECRET_COMMENT_TS: apiKey=sk_live_9999',
    '/* Block comment with fake function fakeInComment() {} */',
    '@Controller("/secret-admin-prefix")',
    "export class UserController {",
    '  @UseGuards(requireRole)',
    '  @Get("/users")',
    "  async listUsers(req: unknown) {",
    '    const apiSecret = "sk_live_LITERAL_SECRET_123";',
    '    const tmpl = `bearer ${apiSecret} TEMPLATE_SECRET_456`;',
    "    return dbNs.findUsers(tmpl);",
    "  }",
    "",
    "  handleWebhook = (payload: string) => {",
    "    return checkJwt(payload);",
    "  };",
    "}",
    "",
    "function internalHelper() {",
    "  return new Date();",
    "}",
    "",
    "export const loadDynamic = async (modName: string) => {",
    '  const staticDyn = await import("./plugin");',
    "  const computedDyn = await import(modName);",
    "  return defaultAuth(staticDyn, computedDyn);",
    "};",
    "",
    "export { internalHelper as helper };",
  ].join("\n");

  it("extracts deterministic symbol_ids, decorators, imports, exports, and call sites", async () => {
    const res = await extractFileSymbols("src/users.ts", tsFixture, parser);
    expect(res.has_syntax_errors).toBe(false);
    expect(res.language).toBe("typescript");

    const byId = new Map(res.symbols.map((s) => [s.symbol_id, s]));
    expect([...byId.keys()]).toEqual([
      "src/users.ts::UserController",
      "src/users.ts::UserController.handleWebhook",
      "src/users.ts::UserController.listUsers",
      "src/users.ts::internalHelper",
      "src/users.ts::loadDynamic",
    ]);

    const ctrl = byId.get("src/users.ts::UserController")!;
    expect(ctrl.kind).toBe("class");
    expect(ctrl.exported).toBe(true);
    expect(ctrl.decorators.map((d) => d.name)).toEqual(["Controller"]);

    const listUsers = byId.get("src/users.ts::UserController.listUsers")!;
    expect(listUsers.kind).toBe("method");
    expect(listUsers.decorators.map((d) => d.name)).toEqual(["UseGuards", "Get"]);

    const fieldMethod = byId.get("src/users.ts::UserController.handleWebhook")!;
    expect(fieldMethod.kind).toBe("method");

    const helper = byId.get("src/users.ts::internalHelper")!;
    expect(helper.kind).toBe("function");
    expect(helper.exported).toBe(true); // marked exported via `export { internalHelper as helper }`

    // Imports (default, named+alias, namespace *, side_effect, export *, export * as, reexport_named, dynamic)
    expect(res.imports).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ specifier: "./auth", kind: "default", imported_name: "default", local_name: "defaultAuth" }),
        expect.objectContaining({ specifier: "./auth", kind: "named", imported_name: "verifyToken", local_name: "checkJwt" }),
        expect.objectContaining({ specifier: "./auth", kind: "named", imported_name: "requireRole", local_name: "requireRole" }),
        expect.objectContaining({ specifier: "./db", kind: "namespace", imported_name: "*", local_name: "dbNs" }),
        expect.objectContaining({ specifier: "./bootstrap", kind: "side_effect", imported_name: null, local_name: null }),
        expect.objectContaining({ specifier: "./shared", kind: "export_all", imported_name: "*", local_name: null }),
        expect.objectContaining({ specifier: "./shared-ns", kind: "export_namespace", imported_name: "*", local_name: "sharedNs" }),
        expect.objectContaining({ specifier: "./reexport", kind: "reexport_named", imported_name: "foo", local_name: "bar" }),
        expect.objectContaining({ specifier: "./plugin", kind: "dynamic", is_dynamic: true }),
        expect.objectContaining({ specifier: null, kind: "dynamic", is_dynamic: true, raw_specifier_expr: "modName" }),
      ]),
    );

    // Exports
    expect(res.exports).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ kind: "export_all", exported_name: "*", source: "./shared" }),
        expect.objectContaining({ kind: "export_namespace", exported_name: "sharedNs", source: "./shared-ns" }),
        expect.objectContaining({ kind: "reexport_named", exported_name: "bar", local_name: "foo", source: "./reexport" }),
        expect.objectContaining({ kind: "named", exported_name: "UserController", symbol_id: "src/users.ts::UserController" }),
        expect.objectContaining({ kind: "named", exported_name: "helper", local_name: "internalHelper", symbol_id: "src/users.ts::internalHelper" }),
      ]),
    );

    // Call sites with enclosing_symbol_id
    expect(res.call_sites).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          callee: "dbNs.findUsers",
          receiver: "dbNs",
          property: "findUsers",
          enclosing_symbol_id: "src/users.ts::UserController.listUsers",
          is_new: false,
        }),
        expect.objectContaining({
          callee: "checkJwt",
          receiver: null,
          property: null,
          enclosing_symbol_id: "src/users.ts::UserController.handleWebhook",
          is_new: false,
        }),
        expect.objectContaining({
          callee: "Date",
          enclosing_symbol_id: "src/users.ts::internalHelper",
          is_new: true,
        }),
        expect.objectContaining({
          callee: "defaultAuth",
          enclosing_symbol_id: "src/users.ts::loadDynamic",
          is_new: false,
        }),
      ]),
    );

    // Secret-free AST skeletons: ZERO comments, ZERO string/template literals, ZERO secrets
    for (const sym of res.symbols) {
      expect(sym.skeleton).not.toContain("SECRET_COMMENT_TS");
      expect(sym.skeleton).not.toContain("sk_live_LITERAL_SECRET_123");
      expect(sym.skeleton).not.toContain("TEMPLATE_SECRET_456");
      expect(sym.skeleton).not.toContain("/secret-admin-prefix");
      expect(sym.skeleton).not.toContain("/users");
      expect(sym.skeleton_hash).toMatch(/^[0-9a-f]{32}$/);
    }
    expect(res.file_skeleton).not.toContain("SECRET_COMMENT_TS");
    expect(res.file_skeleton).not.toContain("sk_live_LITERAL_SECRET_123");
    expect(res.file_skeleton).not.toContain("TEMPLATE_SECRET_456");
    expect(res.file_skeleton).not.toContain("fakeInComment");
    expect(listUsers.skeleton).toContain('const apiSecret = "";');
    expect(listUsers.skeleton).toContain('const tmpl = "";');
    expect(ctrl.skeleton).toContain('@Controller("")');
  });

  it("extracts TSX components and strips JSX string attributes, JSX text, and comments from skeletons", async () => {
    const tsxCode = [
      'import React from "react";',
      "// TSX_SECRET_COMMENT",
      "export function Banner() {",
      '  return <div data-token="SECRET_ATTR_TOKEN">SECRET_JSX_BODY {"SECRET_EXPR_STR"}</div>;',
      "}",
    ].join("\n");

    const res = await extractFileSymbols("src/Banner.tsx", tsxCode, parser);
    expect(res.has_syntax_errors).toBe(false);
    expect(res.symbols.map((s) => s.symbol_id)).toEqual(["src/Banner.tsx::Banner"]);

    const skel = res.symbols[0]!.skeleton;
    expect(skel).not.toContain("TSX_SECRET_COMMENT");
    expect(skel).not.toContain("SECRET_ATTR_TOKEN");
    expect(skel).not.toContain("SECRET_JSX_BODY");
    expect(skel).not.toContain("SECRET_EXPR_STR");
  });
});

describe("Phase 2: JavaScript, Python & Go Fixtures", () => {
  it("extracts JavaScript CommonJS requires, exports, classes, and field methods cleanly", async () => {
    const jsCode = [
      'const cryptoLib = require("./crypto");',
      'const { hash, verify: checkSig } = require("./sig");',
      "const dyn = require(dynamicPath);",
      "",
      "class AuthService {",
      "  validate = (token) => checkSig(token);",
      "  sign(data) {",
      '    // JS_SECRET_COMMENT',
      '    return hash(data, "JS_SECRET_SALT");',
      "  }",
      "}",
      "",
      "module.exports = { AuthService };",
    ].join("\n");

    const res = await extractFileSymbols("lib/auth.js", jsCode, parser);
    expect(res.has_syntax_errors).toBe(false);
    expect(res.symbols.map((s) => s.symbol_id)).toEqual([
      "lib/auth.js::AuthService",
      "lib/auth.js::AuthService.sign",
      "lib/auth.js::AuthService.validate",
    ]);
    expect(res.symbols[0]?.exported).toBe(true);

    expect(res.imports).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ specifier: "./crypto", kind: "require", local_name: "cryptoLib" }),
        expect.objectContaining({ specifier: "./sig", kind: "named", imported_name: "hash", local_name: "hash" }),
        expect.objectContaining({ specifier: "./sig", kind: "named", imported_name: "verify", local_name: "checkSig" }),
        expect.objectContaining({ specifier: null, is_dynamic: true, raw_specifier_expr: "dynamicPath" }),
      ]),
    );
    expect(res.file_skeleton).not.toContain("JS_SECRET_COMMENT");
    expect(res.file_skeleton).not.toContain("JS_SECRET_SALT");
  });

  it("extracts Python decorators, classes, methods, imports, __all__ exports, and strips docstrings/f-strings/comments", async () => {
    const pyCode = [
      "import os, sys as system",
      "from fastapi import APIRouter, Depends as Dep",
      "from .db import *",
      "",
      '__all__ = ["get_user", "UserView"]',
      "",
      '@router.get("/users/{id}")',
      "@login_required",
      "async def get_user(user_id: str):",
      '    """PY_DOCSTRING_SECRET_999"""',
      "    # PY_COMMENT_SECRET_888",
      '    token = f"Bearer {user_id} PY_FSTRING_SECRET_777"',
      '    return fetch_record(token, "PY_PLAIN_SECRET_666")',
      "",
      "def _private_or_unlisted():",
      "    return 1",
      "",
      "@service_tag",
      "class UserView:",
      "    @audit_log",
      "    def delete(self, uid):",
      "        return os.remove(uid)",
    ].join("\n");

    const res = await extractFileSymbols("app/routes.py", pyCode, parser);
    expect(res.has_syntax_errors).toBe(false);

    const byId = new Map(res.symbols.map((s) => [s.symbol_id, s]));
    expect([...byId.keys()]).toEqual([
      "app/routes.py::UserView",
      "app/routes.py::UserView.delete",
      "app/routes.py::_private_or_unlisted",
      "app/routes.py::get_user",
    ]);

    const getUser = byId.get("app/routes.py::get_user")!;
    expect(getUser.kind).toBe("function");
    expect(getUser.exported).toBe(true);
    expect(getUser.decorators.map((d) => d.name)).toEqual([
      "router.get",
      "login_required",
    ]);

    const delMethod = byId.get("app/routes.py::UserView.delete")!;
    expect(delMethod.kind).toBe("method");
    expect(delMethod.decorators.map((d) => d.name)).toEqual(["audit_log"]);

    expect(byId.get("app/routes.py::_private_or_unlisted")?.exported).toBe(false);

    expect(res.imports).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ specifier: "os", kind: "namespace", local_name: "os" }),
        expect.objectContaining({ specifier: "sys", kind: "namespace", local_name: "system" }),
        expect.objectContaining({ specifier: "fastapi", kind: "named", imported_name: "APIRouter", local_name: "APIRouter" }),
        expect.objectContaining({ specifier: "fastapi", kind: "named", imported_name: "Depends", local_name: "Dep" }),
        expect.objectContaining({ specifier: ".db", kind: "namespace", imported_name: "*", local_name: "*" }),
      ]),
    );

    expect(res.call_sites).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ callee: "fetch_record", enclosing_symbol_id: "app/routes.py::get_user" }),
        expect.objectContaining({ callee: "os.remove", receiver: "os", property: "remove", enclosing_symbol_id: "app/routes.py::UserView.delete" }),
      ]),
    );

    for (const secret of [
      "PY_DOCSTRING_SECRET_999",
      "PY_COMMENT_SECRET_888",
      "PY_FSTRING_SECRET_777",
      "PY_PLAIN_SECRET_666",
      "/users/{id}",
    ]) {
      expect(getUser.skeleton).not.toContain(secret);
      expect(res.file_skeleton).not.toContain(secret);
    }
  });

  it("extracts Go structs, interfaces, receiver methods, exports, imports, and strips raw/interpreted strings & comments", async () => {
    const goCode = [
      "package server",
      "",
      "import (",
      '  "fmt"',
      '  httpAlias "net/http"',
      '  . "example.com/dotpkg"',
      '  _ "example.com/sideeffect"',
      ")",
      "",
      "// GO_LINE_SECRET",
      "/* GO_BLOCK_SECRET */",
      "type ApiServer struct{}",
      "type Store interface{}",
      "",
      "func (s *ApiServer) HandleUser(w httpAlias.ResponseWriter) {",
      '  key := "GO_STRING_SECRET_111"',
      "  raw := `GO_RAW_SECRET_222`",
      "  fmt.Println(key, raw)",
      "}",
      "",
      "func (r *Repo[T]) Find() {}",
      "func Start() { httpAlias.ListenAndServe(\":8080\", nil) }",
      "func internalInit() {}",
    ].join("\n");

    const res = await extractFileSymbols("pkg/server.go", goCode, parser);
    expect(res.has_syntax_errors).toBe(false);

    const byId = new Map(res.symbols.map((s) => [s.symbol_id, s]));
    expect([...byId.keys()]).toEqual([
      "pkg/server.go::ApiServer",
      "pkg/server.go::ApiServer.HandleUser",
      "pkg/server.go::Repo.Find",
      "pkg/server.go::Start",
      "pkg/server.go::Store",
      "pkg/server.go::internalInit",
    ]);

    expect(byId.get("pkg/server.go::ApiServer")?.kind).toBe("struct");
    expect(byId.get("pkg/server.go::Store")?.kind).toBe("interface");
    expect(byId.get("pkg/server.go::ApiServer.HandleUser")?.kind).toBe("method");
    expect(byId.get("pkg/server.go::Start")?.exported).toBe(true);
    expect(byId.get("pkg/server.go::internalInit")?.exported).toBe(false);

    expect(res.imports).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ specifier: "fmt", kind: "namespace", local_name: "fmt" }),
        expect.objectContaining({ specifier: "net/http", kind: "namespace", local_name: "httpAlias" }),
        expect.objectContaining({ specifier: "example.com/dotpkg", kind: "namespace", local_name: "." }),
        expect.objectContaining({ specifier: "example.com/sideeffect", kind: "side_effect", local_name: null }),
      ]),
    );

    expect(res.call_sites).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          callee: "fmt.Println",
          receiver: "fmt",
          property: "Println",
          enclosing_symbol_id: "pkg/server.go::ApiServer.HandleUser",
        }),
        expect.objectContaining({
          callee: "httpAlias.ListenAndServe",
          receiver: "httpAlias",
          property: "ListenAndServe",
          enclosing_symbol_id: "pkg/server.go::Start",
        }),
      ]),
    );

    for (const secret of [
      "GO_LINE_SECRET",
      "GO_BLOCK_SECRET",
      "GO_STRING_SECRET_111",
      "GO_RAW_SECRET_222",
    ]) {
      expect(res.file_skeleton).not.toContain(secret);
    }
  });
});

describe("Phase 2: Zero Matches Inside Comments/Strings & Cross-OS Determinism", () => {
  it("produces zero symbol, import, export, or call-site matches from code embedded inside comments or strings", async () => {
    const cases: Array<{ file: string; code: string }> = [
      {
        file: "only-comments.ts",
        code: [
          '// export function ghostTs() { evil(); }',
          '/* import { a } from "./b"; class GhostClass { run() {} } */',
          'const s1 = "export function fakeStr() { callStr(); } import x from \'./y\';";',
          'const s2 = `export class FakeTmpl { m() { boom(); } }`;',
        ].join("\n"),
      },
      {
        file: "only-comments.py",
        code: [
          "# def ghost_py(): evil()",
          "# from secret import leak",
          '"""',
          "class GhostPy:",
          "    def run(self): pass",
          '"""',
          'x = "def fake_in_str(): pass"',
        ].join("\n"),
      },
      {
        file: "only-comments.go",
        code: [
          "package main",
          '// func GhostGo() { panic("x") }',
          '/* import "net/http" \n type GhostStruct struct{} */',
          'var s = "func FakeStr() {}"',
          "var r = `type FakeRaw struct{}`",
        ].join("\n"),
      },
    ];

    for (const c of cases) {
      const res = await extractFileSymbols(c.file, c.code, parser);
      expect(res.symbols).toEqual([]);
      expect(res.imports).toEqual([]);
      expect(res.exports).toEqual([]);
      expect(res.call_sites).toEqual([]);
    }
  });

  it("produces identical skeleton_hash when only comments or secret string literals change", async () => {
    const v1 = [
      "export function verify(input: string) {",
      "  // comment A: internal secret",
      '  const key = "SECRET_V1";',
      '  const msg = `hello ${input} V1`;',
      "  return check(key, msg);",
      "}",
    ].join("\n");

    const v2 = [
      "export function verify(input: string) {",
      '  const key = "COMPLETELY_DIFFERENT_SECRET_V2";',
      '  const msg = `other ${input} V2`;',
      "  return check(key, msg);",
      "}",
    ].join("\n");

    const r1 = await extractFileSymbols("src/v.ts", v1, parser);
    const r2 = await extractFileSymbols("src/v.ts", v2, parser);

    expect(r1.symbols[0]?.skeleton).toBe(r2.symbols[0]?.skeleton);
    expect(r1.symbols[0]?.skeleton_hash).toBe(r2.symbols[0]?.skeleton_hash);
    expect(r1.file_skeleton).toBe(r2.file_skeleton);
    expect(r1.file_skeleton_hash).toBe(r2.file_skeleton_hash);
  });

  it("produces byte-for-byte identical FileParseResult on CRLF vs LF inputs across all 5 languages", async () => {
    const samples: Array<{ file: string; lf: string }> = [
      {
        file: "a.ts",
        lf: 'import { x } from "./x";\nexport function f() {\n  // c\n  return x("s");\n}\n',
      },
      {
        file: "a.tsx",
        lf: 'export const C = () => {\n  return <span id="1">text</span>;\n};\n',
      },
      {
        file: "a.js",
        lf: 'const m = require("./m");\nclass K {\n  run() {\n    return m("v");\n  }\n}\nmodule.exports = K;\n',
      },
      {
        file: "a.py",
        lf: 'from pkg import fn\n@dec("/p")\ndef handler():\n    # c\n    return fn("v")\n',
      },
      {
        file: "a.go",
        lf: 'package main\nimport "fmt"\ntype S struct{}\nfunc (s *S) Run() {\n\tfmt.Println("v")\n}\n',
      },
    ];

    for (const s of samples) {
      const crlf = s.lf.replace(/\n/g, "\r\n");
      const resLf = await extractFileSymbols(s.file, s.lf, parser);
      const resCrlf = await extractFileSymbols(s.file, crlf, parser);
      expect(resCrlf).toEqual(resLf);
    }
  });

  it("includes all 5 compiled .scm files in engine_fingerprint", () => {
    const thisDir = path.dirname(fileURLToPath(import.meta.url));
    const queriesDir = path.resolve(thisDir, "..", "src", "queries");
    const scmFiles = fs.readdirSync(queriesDir).filter((f) => f.endsWith(".scm")).sort();
    expect(scmFiles).toEqual([
      "go.scm",
      "javascript.scm",
      "python.scm",
      "tsx.scm",
      "typescript.scm",
    ]);

    const fp = computeEngineFingerprint({ queriesDir });
    expect(fp).toMatch(/^[0-9a-f]{32}$/);
  });
});
