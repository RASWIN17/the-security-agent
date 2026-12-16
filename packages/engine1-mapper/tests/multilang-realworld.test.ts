import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import {
  compileCodebaseMap,
  createCodeParser,
  walkWorkspace,
} from "../src/index.js";

const tempDirs: string[] = [];
const sharedParser = createCodeParser();

function makeTempDir(prefix: string): string {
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
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

afterAll(() => {
  sharedParser.dispose();
});

describe("Multi-language real-world fixes", () => {
  it("handles Vite ?raw / #fragment imports without crashing on lstat/realpathSync", async () => {
    const ws = makeTempDir("e1-query-import-");
    writeFiles(ws, {
      "package.json": JSON.stringify({ name: "vite-query-app", version: "1.0.0" }),
      "config/locales.rb": "LANGUAGES = ['en', 'fr']\n",
      "src/i18n/index.spec.js": [
        'import localesRaw from "../../config/locales.rb?raw";',
        'import missingVirtual from "./nonexistent.css?inline";',
        "export const len = localesRaw.length;",
      ].join("\n"),
    });

    const compiled = await compileCodebaseMap(ws, {
      codeParser: sharedParser,
      writeOutputs: false,
    });

    expect(
      compiled.map.file_edges.some(
        (e) =>
          e.src_path === "src/i18n/index.spec.js" &&
          e.dst_path === "config/locales.rb",
      ),
    ).toBe(true);
    expect(
      compiled.map.unresolved_imports.some(
        (u) =>
          u.src_path === "src/i18n/index.spec.js" &&
          u.specifier === "./nonexistent.css?inline",
      ),
    ).toBe(true);
  });

  it("preserves source directories when .dockerignore uses allowlist syntax (* + !src)", () => {
    const ws = makeTempDir("e1-dockerignore-allow-");
    writeFiles(ws, {
      ".dockerignore": [
        "*",
        "!src",
        "!Cargo.toml",
        "ignored-temp.log",
      ].join("\n"),
      "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\n',
      "src/main.rs": "fn main() {}\n",
      "ignored-temp.log": "skip me\n",
    });

    const walked = walkWorkspace(ws);
    const paths = walked.files.map((f) => f.path);
    expect(paths).toContain("Cargo.toml");
    expect(paths).toContain("src/main.rs");
    expect(paths).not.toContain("ignored-temp.log");
  });

  it("extracts Rocket framework, .mount() prefixes, and <id> routes while skipping Rust test modules", async () => {
    const ws = makeTempDir("e1-rust-rocket-");
    writeFiles(ws, {
      "Cargo.toml": [
        "[package]",
        'name = "rocket-svc"',
        'version = "0.1.0"',
        "[dependencies]",
        'rocket = "0.5.1"',
      ].join("\n"),
      "Cargo.lock": [
        "[[package]]",
        'name = "rocket"',
        'version = "0.5.1"',
        'source = "registry+https://github.com/rust-lang/crates.io-index"',
      ].join("\n"),
      "src/api.rs": [
        "use rocket::{get, post, routes, Route};",
        "use rocket::serde::json::Json;",
        "pub struct Headers;",
        "",
        '#[get("/items/<item_id>")]',
        "pub fn get_item(_h: Headers, item_id: String) -> &'static str { \"ok\" }",
        "",
        '#[post("/items", data = "<data>")]',
        "pub fn create_item(_h: Headers, data: Json<String>) -> &'static str { \"created\" }",
        "",
        "pub fn api_routes() -> Vec<Route> {",
        "    routes![get_item, create_item]",
        "}",
        "",
        "#[cfg(test)]",
        "mod tests {",
        '    #[get("/test-only")]',
        "    fn mock_handler() {}",
        "}",
      ].join("\n"),
      "src/main.rs": [
        "use rocket::{build, routes};",
        "mod api;",
        "fn rocket() {",
        '    let basepath = "";',
        '    build().mount([basepath, "/v1"].concat(), api::api_routes());',
        "}",
      ].join("\n"),
    });

    const compiled = await compileCodebaseMap(ws, {
      codeParser: sharedParser,
      writeOutputs: false,
    });

    expect(compiled.map.packages).toEqual([
      { root_dir: ".", ecosystem: "cargo", framework: "rocket" },
    ]);
    const routeIds = compiled.map.entry_points.map((ep) => ep.route_id);
    expect(routeIds).toContain("GET /v1/items/{item_id}::src/api.rs::get_item");
    expect(routeIds).toContain("POST /v1/items::src/api.rs::create_item");
    expect(routeIds.some((r) => r.includes("mock_handler"))).toBe(false);

    const postItem = compiled.map.entry_points.find((ep) => ep.method === "POST");
    expect(postItem!.body_mode).toBe("json");
    expect(postItem!.guards).toContain("Headers");
  });

  it("classifies Python PyPI/stdlib imports as external and extracts SQLModel table=True models", async () => {
    const ws = makeTempDir("e1-py-sqlmodel-");
    writeFiles(ws, {
      "backend/pyproject.toml": [
        "[project]",
        'name = "app"',
        'version = "0.1.0"',
        "dependencies = [",
        '  "fastapi>=0.115.0",',
        '  "sqlmodel>=0.0.21",',
        '  "pyjwt>=2.8.0",',
        "]",
      ].join("\n"),
      "backend/app/models.py": [
        "import uuid",
        "import jwt",
        "from sqlmodel import Field, SQLModel",
        "from app.missing_local import broken_helper",
        "",
        "class AccountBase(SQLModel):",
        "    email: str",
        "",
        "class Account(AccountBase, table=True):",
        "    id: uuid.UUID = Field(primary_key=True)",
        "    hashed_password: str",
      ].join("\n"),
      "backend/app/missing_placeholder.py": "# unrelated\n",
    });

    const compiled = await compileCodebaseMap(ws, {
      codeParser: sharedParser,
      writeOutputs: false,
    });

    const unresSpecs = compiled.map.unresolved_imports.map((u) => u.specifier);
    expect(unresSpecs).not.toContain("uuid");
    expect(unresSpecs).not.toContain("jwt");
    expect(unresSpecs).not.toContain("sqlmodel");
    expect(unresSpecs).toContain("app.missing_local");

    const acct = compiled.map.sql_tables.find((t) => t.name === "account");
    expect(acct).toBeDefined();
    expect(acct!.columns.map((c) => c.name)).toEqual(["email", "id", "hashed_password"]);
    expect(acct!.columns.find((c) => c.name === "id")?.primary_key).toBe(true);
  });

  it("excludes Go *_test.go files from entry_points[] while preserving production Go routes", async () => {
    const ws = makeTempDir("e1-go-tests-");
    writeFiles(ws, {
      "go.mod": [
        "module example.com/svc",
        "go 1.23",
        "require github.com/gin-gonic/gin v1.10.0",
      ].join("\n"),
      "server/routes.go": [
        "package server",
        'import "github.com/gin-gonic/gin"',
        "func Register(r *gin.Engine) {",
        '  r.GET("/health", handleHealth)',
        "}",
        "func handleHealth(c *gin.Context) {}",
      ].join("\n"),
      "server/routes_test.go": [
        "package server",
        'import "github.com/gin-gonic/gin"',
        "func TestRoutes() {",
        "  r := gin.Default()",
        '  r.GET("/mock-test-only", func(c *gin.Context) {})',
        "}",
      ].join("\n"),
    });

    const compiled = await compileCodebaseMap(ws, {
      codeParser: sharedParser,
      writeOutputs: false,
    });

    const routePaths = compiled.map.entry_points.map((ep) => ep.path);
    expect(routePaths).toEqual(["/health"]);
  });

  it("extracts Java Spring OpenAPI interface routes, Java interface inheritance, and skips test controllers", async () => {
    const ws = makeTempDir("e1-java-openapi-");
    writeFiles(ws, {
      "pom.xml": [
        "<project>",
        "  <parent>",
        "    <groupId>org.springframework.boot</groupId>",
        "    <artifactId>spring-boot-starter-parent</artifactId>",
        "    <version>3.3.4</version>",
        "  </parent>",
        "</project>",
      ].join("\n"),
      "src/main/resources/openapi.yml": [
        "openapi: 3.0.3",
        "paths:",
        "  /widgets:",
        "    get:",
        "      operationId: listWidgets",
        "    post:",
        "      operationId: createWidget",
        "      requestBody:",
        "        content:",
        "          application/json:",
        "            schema:",
        "              type: object",
      ].join("\n"),
      "src/main/java/com/acme/ManualApi.java": [
        "package com.acme;",
        "import org.springframework.web.bind.annotation.*;",
        "public interface ManualApi {",
        '  @GetMapping("/manual")',
        "  String getManual();",
        "}",
      ].join("\n"),
      "src/main/java/com/acme/WidgetController.java": [
        "package com.acme;",
        "import org.springframework.security.access.prepost.PreAuthorize;",
        "import org.springframework.web.bind.annotation.*;",
        "@RestController",
        '@RequestMapping("/api")',
        "public class WidgetController implements WidgetsApi, ManualApi {",
        '  @PreAuthorize("hasRole(\'ADMIN\')")',
        "  @Override",
        "  public Object listWidgets() { return null; }",
        "  @Override",
        "  public Object createWidget(Object body) { return null; }",
        "  @Override",
        "  public String getManual() { return \"ok\"; }",
        "}",
      ].join("\n"),
      "src/test/java/com/acme/WidgetControllerTests.java": [
        "package com.acme;",
        "import org.springframework.web.bind.annotation.*;",
        "@RestController",
        "public class WidgetControllerTests {",
        '  @GetMapping("/test-fake")',
        "  public String fake() { return \"no\"; }",
        "}",
      ].join("\n"),
    });

    const compiled = await compileCodebaseMap(ws, {
      codeParser: sharedParser,
      writeOutputs: false,
    });

    const routesById = new Map(
      compiled.map.entry_points.map((ep) => [ep.route_id, ep]),
    );
    expect([...routesById.keys()]).toEqual([
      "GET /api/manual::src/main/java/com/acme/WidgetController.java::WidgetController.getManual",
      "GET /api/widgets::src/main/java/com/acme/WidgetController.java::WidgetController.listWidgets",
      "POST /api/widgets::src/main/java/com/acme/WidgetController.java::WidgetController.createWidget",
    ]);
    expect(
      routesById.get(
        "GET /api/widgets::src/main/java/com/acme/WidgetController.java::WidgetController.listWidgets",
      )!.guards,
    ).toEqual(["PreAuthorize"]);
    expect(
      routesById.get(
        "POST /api/widgets::src/main/java/com/acme/WidgetController.java::WidgetController.createWidget",
      )!.body_mode,
    ).toBe("json");
  });
});
