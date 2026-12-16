import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { compileCodebaseMap, createCodeParser } from "../src/index.js";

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

describe("v3.1 Phase 2: Python Adapter (FastAPI, Flask, Django)", () => {
  it("maps a FastAPI fixture with prefixed routes, {name} params, uv.lock is_direct deps, SQLAlchemy/sqlite3 tables, BaseSettings env vars, outbound HTTP/SMTP, multipart/SSE/WebSocket, and deterministic structural_hash", async () => {
    const ws = makeTempDir("engine1-v3-p2-fastapi-");

    writeFile(
      path.join(ws, "pyproject.toml"),
      [
        "[project]",
        'name = "py-api"',
        'version = "0.1.0"',
        "dependencies = [",
        '  "fastapi>=0.115.0",',
        '  "pydantic-settings>=2.0.0",',
        '  "httpx>=0.27.0",',
        '  "requests>=2.32.0",',
        "]",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "uv.lock"),
      [
        "version = 1",
        "[[package]]",
        'name = "fastapi"',
        'version = "0.115.6"',
        "[[package]]",
        'name = "starlette"',
        'version = "0.41.3"',
        "[[package]]",
        'name = "httpx"',
        'version = "0.27.2"',
        "[[package]]",
        'name = "anyio"',
        'version = "4.6.2"',
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "app", "settings.py"),
      [
        "import os",
        "from pydantic_settings import BaseSettings",
        "",
        "class Settings(BaseSettings):",
        "    DATABASE_URL: str",
        '    JWT_SECRET: str = "dev"',
        "",
        "def read_runtime_env(dyn_key: str):",
        '    a = os.environ["API_KEY"]',
        '    b = os.getenv("SMTP_HOST")',
        "    c = os.environ[dyn_key]",
        "    return (a, b, c)",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "app", "models.py"),
      [
        "from sqlalchemy import Column, Integer, String",
        "",
        "class AuditLog:",
        '    __tablename__ = "audit_logs"',
        "    id = Column(Integer, primary_key=True)",
        "    actor = Column(String, nullable=False)",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "app", "admin.py"),
      [
        "import smtplib",
        "import sqlite3",
        "import requests",
        "import httpx",
        "import urllib.request",
        "import aiohttp",
        "from fastapi import APIRouter, Depends, UploadFile, WebSocket",
        "from fastapi.responses import StreamingResponse",
        "",
        'router = APIRouter(prefix="/admin")',
        "",
        "def require_admin():",
        "    return True",
        "",
        '@router.post("/reset-password/{user_id}")',
        "async def reset_password(user_id: str, file: UploadFile, _=Depends(require_admin)):",
        '    requests.post("https://notify.example/reset")',
        '    httpx.get("https://audit.example/ping")',
        '    urllib.request.urlopen("https://legacy.example/check")',
        "    aiohttp.ClientSession()",
        '    smtplib.SMTP("mail.example")',
        '    conn = sqlite3.connect(":memory:")',
        '    conn.execute("INSERT INTO password_resets (user_id) VALUES (?)", (user_id,))',
        "    return {'ok': True}",
        "",
        '@router.get("/events")',
        "async def stream_events():",
        '    return StreamingResponse(iter([]), media_type="text/event-stream")',
        "",
        '@router.websocket("/ws")',
        "async def admin_ws(ws: WebSocket):",
        "    return ws",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "app", "main.py"),
      [
        "from fastapi import FastAPI",
        "from .admin import router as admin_router",
        "",
        "app = FastAPI()",
        "app.include_router(admin_router)",
        "",
        '@app.get("/health")',
        "def health():",
        "    return {'status': 'ok'}",
      ].join("\n"),
    );

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });

    expect(run1.map.schema_version).toBe("1.4.0");
    expect(run2.map.structural_hash).toBe(run1.map.structural_hash);

    // Packages
    expect(run1.map.packages).toEqual([
      { root_dir: ".", ecosystem: "pypi", framework: "fastapi" },
    ]);

    // Lockfile deps with is_direct
    const depByName = new Map(
      run1.map.lockfile_dependencies.map((d) => [d.name, d]),
    );
    expect(depByName.get("fastapi")).toEqual({
      name: "fastapi",
      version: "0.115.6",
      ecosystem: "pypi",
      is_direct: true,
    });
    expect(depByName.get("httpx")?.is_direct).toBe(true);
    expect(depByName.get("starlette")?.is_direct).toBe(false);
    expect(depByName.get("anyio")?.is_direct).toBe(false);

    // Full prefixed routes with {name} params
    const routesByKey = new Map(
      run1.map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]),
    );
    const resetRoute = routesByKey.get("POST /admin/reset-password/{user_id}");
    expect(resetRoute).toBeDefined();
    expect(resetRoute!.framework).toBe("fastapi");
    expect(resetRoute!.guards).toContain("Depends(require_admin)");
    expect(resetRoute!.has_multipart).toBe(true);
    expect(resetRoute!.db_writes).toContain("password_resets");

    expect(routesByKey.get("GET /admin/events")?.has_realtime).toBe(true);
    expect(routesByKey.get("ANY /admin/ws")?.has_realtime).toBe(true);
    expect(routesByKey.get("GET /health")).toBeDefined();

    // SQLAlchemy table
    expect(run1.map.sql_tables.map((t) => t.name)).toContain("audit_logs");

    // Env vars (os.environ, os.getenv, BaseSettings) + dynamic lookup
    const envNames = run1.map.env_vars.map((e) => e.name);
    expect(envNames).toEqual(
      expect.arrayContaining([
        "API_KEY",
        "DATABASE_URL",
        "JWT_SECRET",
        "SMTP_HOST",
      ]),
    );
    expect(run1.map.env_vars_dynamic).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          file_path: "app/settings.py",
          expression: "os.environ[dyn_key]",
        }),
      ]),
    );

    // Outbound HTTP & SMTP
    const sdkPkgs = new Set(run1.map.external_sdk_calls.map((c) => c.sdk_package));
    expect(sdkPkgs.has("requests")).toBe(true);
    expect(sdkPkgs.has("httpx")).toBe(true);
    expect(sdkPkgs.has("urllib")).toBe(true);
    expect(sdkPkgs.has("aiohttp")).toBe(true);
    expect(sdkPkgs.has("smtplib")).toBe(true);
  });

  it("maps Flask Blueprint url_prefix and Django include() + <int:id> params normalized to {id}", async () => {
    const ws = makeTempDir("engine1-v3-p2-flask-django-");

    // Flask Blueprint
    writeFile(
      path.join(ws, "flask_app", "requirements.txt"),
      "flask==3.0.3\n",
    );
    writeFile(
      path.join(ws, "flask_app", "admin_bp.py"),
      [
        "from flask import Blueprint",
        'bp = Blueprint("admin", __name__, url_prefix="/admin")',
        '@bp.route("/reset-password/<int:user_id>", methods=["POST"])',
        "def reset_pw(user_id):",
        "    return str(user_id)",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "flask_app", "server.py"),
      [
        "from flask import Flask",
        "from .admin_bp import bp",
        "app = Flask(__name__)",
        "app.register_blueprint(bp)",
      ].join("\n"),
    );

    // Django include() + models.Model + poetry.lock
    writeFile(
      path.join(ws, "django_app", "pyproject.toml"),
      [
        "[tool.poetry.dependencies]",
        'python = "^3.12"',
        'django = "^5.1"',
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "django_app", "poetry.lock"),
      [
        "[[package]]",
        'name = "django"',
        'version = "5.1.2"',
        "[[package]]",
        'name = "asgiref"',
        'version = "3.8.1"',
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "django_app", "models.py"),
      [
        "from django.db import models",
        "class Invoice(models.Model):",
        "    total = models.IntegerField()",
        "    class Meta:",
        '        db_table = "billing_invoices"',
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "django_app", "admin_views.py"),
      [
        "@login_required",
        "def reset_password(request, user_id):",
        "    return None",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "django_app", "admin_urls.py"),
      [
        "from django.urls import path",
        "from . import admin_views",
        "urlpatterns = [",
        '    path("reset-password/<int:user_id>/", admin_views.reset_password),',
        "]",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "django_app", "urls.py"),
      [
        "from django.urls import include, path",
        "urlpatterns = [",
        '    path("portal/", include("django_app.admin_urls")),',
        "]",
      ].join("\n"),
    );

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });

    const fwByDir = new Map(map.packages.map((p) => [p.root_dir, p.framework]));
    expect(fwByDir.get("flask_app")).toBe("flask");
    expect(fwByDir.get("django_app")).toBe("django");

    const routes = map.entry_points.map((ep) => `${ep.method} ${ep.path}`);
    expect(routes).toContain("POST /admin/reset-password/{user_id}");
    expect(routes).toContain("ANY /portal/reset-password/{user_id}");

    expect(map.sql_tables.map((t) => t.name)).toContain("billing_invoices");

    const depByName = new Map(map.lockfile_dependencies.map((d) => [d.name, d]));
    expect(depByName.get("django")?.is_direct).toBe(true);
    expect(depByName.get("asgiref")?.is_direct).toBe(false);
  });
});

describe("v3.1 Phase 2: Go Adapter (net/http, Gin, Echo, Chi, Fiber)", () => {
  it("maps a Go (Gin + net/http) fixture with prefixed Group routes, {name} params, go.mod direct/indirect full module paths, GORM/SQL tables, env vars, outbound HTTP/SMTP, multipart/SSE/WebSocket, and deterministic structural_hash", async () => {
    const ws = makeTempDir("engine1-v3-p2-go-");

    writeFile(
      path.join(ws, "go.mod"),
      [
        "module github.com/acme/go-service",
        "",
        "go 1.22",
        "",
        "require (",
        "\tgithub.com/gin-gonic/gin v1.10.0",
        "\tgithub.com/gorilla/websocket v1.5.3",
        "\tgolang.org/x/net v0.29.0 // indirect",
        ")",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "go.sum"),
      [
        "github.com/gin-gonic/gin v1.10.0 h1:aaa=",
        "github.com/gin-gonic/gin v1.10.0/go.mod h1:bbb=",
        "github.com/gorilla/websocket v1.5.3 h1:ccc=",
        "golang.org/x/net v0.29.0 h1:ddd=",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "internal", "models", "user.go"),
      [
        "package models",
        "",
        "type UserAccount struct {",
        "\tID    uint   `gorm:\"primaryKey\"`",
        "\tEmail string `gorm:\"not null\"`",
        "}",
        "",
        "func (UserAccount) TableName() string {",
        '\treturn "user_accounts"',
        "}",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "cmd", "server", "main.go"),
      [
        "package main",
        "",
        "import (",
        '\t"database/sql"',
        '\t"net/http"',
        '\t"net/smtp"',
        '\t"os"',
        '\t"github.com/gin-gonic/gin"',
        '\t"github.com/gorilla/websocket"',
        ")",
        "",
        "var upgrader = websocket.Upgrader{}",
        "",
        "func AdminAuthMiddleware(c *gin.Context) {}",
        "",
        "func ResetPassword(c *gin.Context) {",
        '\tsecret := os.Getenv("RESET_SECRET")',
        '\t_, _ = os.LookupEnv("SMTP_PASS")',
        "\t_ = os.Getenv(c.Param(\"k\"))",
        '\t_, _ = http.Post("https://hooks.example/reset", "application/json", nil)',
        '\t_ = smtp.SendMail("smtp.example:25", nil, "a@b", nil, []byte(secret))',
        "\tvar db *sql.DB",
        '\t_, _ = db.Exec("UPDATE user_accounts SET reset_at = NOW() WHERE id = $1", c.Param("user_id"))',
        "\t_ = c.Request.ParseMultipartForm(10 << 20)",
        "}",
        "",
        "func StreamEvents(c *gin.Context) {",
        '\tc.Header("Content-Type", "text/event-stream")',
        "}",
        "",
        "func HealthCheck(w http.ResponseWriter, r *http.Request) {}",
        "",
        "func main() {",
        "\tr := gin.Default()",
        '\tadmin := r.Group("/admin", AdminAuthMiddleware)',
        '\tadmin.POST("/reset-password/:user_id", ResetPassword)',
        '\tadmin.GET("/events", StreamEvents)',
        '\thttp.HandleFunc("GET /health", HealthCheck)',
        "}",
      ].join("\n"),
    );

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });

    expect(run1.map.schema_version).toBe("1.4.0");
    expect(run2.map.structural_hash).toBe(run1.map.structural_hash);

    // Packages
    expect(run1.map.packages).toEqual([
      { root_dir: ".", ecosystem: "go", framework: "go_api" },
    ]);

    // Full Go module paths + direct vs `// indirect`
    const depByName = new Map(
      run1.map.lockfile_dependencies.map((d) => [d.name, d]),
    );
    expect(depByName.get("github.com/gin-gonic/gin")).toEqual({
      name: "github.com/gin-gonic/gin",
      version: "v1.10.0",
      ecosystem: "go",
      is_direct: true,
    });
    expect(depByName.get("github.com/gorilla/websocket")?.is_direct).toBe(true);
    expect(depByName.get("golang.org/x/net")).toEqual({
      name: "golang.org/x/net",
      version: "v0.29.0",
      ecosystem: "go",
      is_direct: false,
    });

    // Full prefixed Gin route with {user_id} param + net/http route
    const routesByKey = new Map(
      run1.map.entry_points.map((ep) => [`${ep.method} ${ep.path}`, ep]),
    );
    const resetRoute = routesByKey.get("POST /admin/reset-password/{user_id}");
    expect(resetRoute).toBeDefined();
    expect(resetRoute!.framework).toBe("go_gin");
    expect(resetRoute!.guards).toContain("AdminAuthMiddleware");
    expect(resetRoute!.has_multipart).toBe(true);
    expect(resetRoute!.has_realtime).toBe(true);
    expect(resetRoute!.db_writes).toContain("user_accounts");

    expect(routesByKey.get("GET /admin/events")).toBeDefined();
    expect(routesByKey.get("GET /health")?.framework).toBe("go_net_http");

    // GORM table
    expect(run1.map.sql_tables.map((t) => t.name)).toContain("user_accounts");

    // Env vars + dynamic env lookup
    const envNames = run1.map.env_vars.map((e) => e.name);
    expect(envNames).toEqual(expect.arrayContaining(["RESET_SECRET", "SMTP_PASS"]));
    expect(run1.map.env_vars_dynamic).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ file_path: "cmd/server/main.go" }),
      ]),
    );

    // Outbound HTTP & SMTP
    const sdkPkgs = new Set(run1.map.external_sdk_calls.map((c) => c.sdk_package));
    expect(sdkPkgs.has("net/http")).toBe(true);
    expect(sdkPkgs.has("net/smtp")).toBe(true);
  });

  it("extracts prefixed routes across Echo, Chi, Fiber, and gorilla/mux with {name} params", async () => {
    const ws = makeTempDir("engine1-v3-p2-go-routers-");
    writeFile(path.join(ws, "go.mod"), "module example.com/routers\n\ngo 1.22\n");
    writeFile(
      path.join(ws, "routers.go"),
      [
        "package main",
        "import (",
        '\t"github.com/labstack/echo/v4"',
        '\t"github.com/go-chi/chi/v5"',
        '\t"github.com/gofiber/fiber/v2"',
        '\t"github.com/gorilla/mux"',
        ")",
        "func mountAll() {",
        "\te := echo.New()",
        '\teAdmin := e.Group("/echo-admin")',
        '\teAdmin.POST("/users/:id", echoHandler)',
        "",
        "\tc := chi.NewRouter()",
        '\tc.Route("/chi-admin", func(r chi.Router) {',
        '\t\tr.Delete("/items/{item_id}", chiHandler)',
        "\t})",
        "",
        "\tf := fiber.New()",
        '\tfAdmin := f.Group("/fiber-admin")',
        '\tfAdmin.Patch("/roles/:role_id", fiberHandler)',
        "",
        "\tm := mux.NewRouter()",
        '\tmSub := m.PathPrefix("/mux-admin").Subrouter()',
        '\tmSub.HandleFunc("/keys/{key_id}", muxHandler).Methods("PUT")',
        "}",
      ].join("\n"),
    );

    const { map } = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const routeKeys = map.entry_points.map((ep) => `${ep.method} ${ep.path}`);
    expect(routeKeys).toEqual(
      expect.arrayContaining([
        "POST /echo-admin/users/{id}",
        "DELETE /chi-admin/items/{item_id}",
        "PATCH /fiber-admin/roles/{role_id}",
        "PUT /mux-admin/keys/{key_id}",
      ]),
    );
  });
});
