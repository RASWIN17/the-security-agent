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

describe("Phase C6: Go source-order .Use(), Chi .With(), cross-file router helpers, net/http wrappers, and DB tracing", () => {
  it("handles Gin source-order .Use(), safe CORS/Logger middlewares, cross-file helper prefixes/guards, cross-file service->store DB tracing, and excludes *_test.go", async () => {
    const ws = makeTempDir("phase-c6-gin-");
    writeFiles(ws, {
      "go.mod": `module example.com/ordersvc

go 1.22

require (
\tgithub.com/gin-gonic/gin v1.10.0
\tgithub.com/go-chi/chi/v5 v5.1.0
)
`,
      "middleware/auth.go": `package middleware

import (
\t"net/http"
\t"github.com/gin-gonic/gin"
)

func CORS() gin.HandlerFunc {
\treturn func(c *gin.Context) { c.Next() }
}

func Logger() gin.HandlerFunc {
\treturn func(c *gin.Context) { c.Next() }
}

func AuthMiddleware() gin.HandlerFunc {
\treturn func(c *gin.Context) {
\t\ttok := c.GetHeader("Authorization")
\t\tif tok == "" {
\t\t\tc.AbortWithStatus(http.StatusUnauthorized)
\t\t\treturn
\t\t}
\t\tc.Next()
\t}
}
`,
      "store/order_store.go": `package store

import "database/sql"

type OrderStore struct {
\tdb *sql.DB
}

func (s *OrderStore) ListOrders() error {
\t_, err := s.db.Query("SELECT id, total FROM customer_orders")
\treturn err
}

func (s *OrderStore) DeleteOrder(id string) error {
\t_, err := s.db.Exec("DELETE FROM customer_orders WHERE id = ?", id)
\treturn err
}
`,
      "service/order_service.go": `package service

import "example.com/ordersvc/store"

type OrderService struct {
\tstore *store.OrderStore
}

func (svc *OrderService) FetchAll() error {
\treturn svc.store.ListOrders()
}

func (svc *OrderService) RemoveOne(id string) error {
\treturn svc.store.DeleteOrder(id)
}
`,
      "routes/admin.go": `package routes

import (
\t"example.com/ordersvc/service"
\t"github.com/gin-gonic/gin"
)

func RegisterAdminRoutes(rg *gin.RouterGroup, svc *service.OrderService) {
\trg.GET("/orders", func(c *gin.Context) {
\t\t_ = svc.FetchAll()
\t\tc.String(200, "ok")
\t})
\trg.DELETE("/orders/:id", func(c *gin.Context) {
\t\t_ = svc.RemoveOne(c.Param("id"))
\t\tc.String(200, "deleted")
\t})
}
`,
      "main.go": `package main

import (
\t"example.com/ordersvc/middleware"
\t"example.com/ordersvc/routes"
\t"example.com/ordersvc/service"
\t"github.com/gin-gonic/gin"
)

func ListOrdersHandler(c *gin.Context) {
\tc.String(200, "list")
}

func main() {
\tsvc := &service.OrderService{}
\tr := gin.New()
\tr.Use(middleware.Logger(), middleware.CORS())

\t// Registered BEFORE AuthMiddleware -> must remain verified_none
\tr.GET("/healthz", func(c *gin.Context) { c.String(200, "ok") })

\tapi := r.Group("/api/v1")
\tapi.GET("/public-ping", ListOrdersHandler)
\tapi.Use(middleware.AuthMiddleware())

\t// Registered AFTER api.Use(AuthMiddleware) -> must be resolved
\tapi.GET("/profile", func(c *gin.Context) { c.String(200, "me") })

\tadmin := api.Group("/admin")
\troutes.RegisterAdminRoutes(admin, svc)
}
`,
      "main_test.go": `package main

import (
\t"testing"
\t"github.com/gin-gonic/gin"
)

func TestFakeRoutes(t *testing.T) {
\tr := gin.New()
\tr.GET("/test-only-route", func(c *gin.Context) { c.String(200, "test") })
}
`,
    });

    const run1 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const run2 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    expect(run1.map.structural_hash).toBe(run2.map.structural_hash);

    const byKey = (method: string, routePath: string) =>
      run1.map.entry_points.find((e) => e.method === method && e.path === routePath);

    // *_test.go routes and unprefixed standalone helper routes MUST NOT appear
    expect(byKey("GET", "/test-only-route")).toBeUndefined();
    expect(byKey("GET", "/orders")).toBeUndefined();
    expect(byKey("DELETE", "/orders/{id}")).toBeUndefined();

    // Pre-Auth routes with only Logger/CORS -> verified_none
    const health = byKey("GET", "/healthz");
    expect(health?.guard_status).toBe("verified_none");
    expect(health?.guards).toEqual([]);

    const pubPing = byKey("GET", "/api/v1/public-ping");
    expect(pubPing?.guard_status).toBe("verified_none");
    expect(pubPing?.guards).toEqual([]);

    // Post-Auth route and cross-file child group -> resolved + inherited prefix & DB tracing
    const profile = byKey("GET", "/api/v1/profile");
    expect(profile?.guard_status).toBe("resolved");
    expect(profile?.guards).toContain("AuthMiddleware");

    const adminList = byKey("GET", "/api/v1/admin/orders");
    expect(adminList?.guard_status).toBe("resolved");
    expect(adminList?.guards).toContain("AuthMiddleware");
    expect(adminList?.db_reads).toContain("customer_orders");

    const adminDelete = byKey("DELETE", "/api/v1/admin/orders/{id}");
    expect(adminDelete?.guard_status).toBe("resolved");
    expect(adminDelete?.guards).toContain("AuthMiddleware");
    expect(adminDelete?.db_writes).toContain("customer_orders");
  });

  it("handles Chi .With() per-route scoping, net/http AuthWrapper vs HandlerFunc, and opaque closure middleware fail-closed", async () => {
    const ws = makeTempDir("phase-c6-chi-http-");
    writeFiles(ws, {
      "go.mod": `module example.com/chisvc

go 1.22

require github.com/go-chi/chi/v5 v5.1.0
`,
      "server.go": `package main

import (
\t"net/http"
\t"github.com/go-chi/chi/v5"
)

func AuthMiddleware(next http.Handler) http.Handler {
\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\tif r.Header.Get("Authorization") == "" {
\t\t\tw.WriteHeader(http.StatusUnauthorized)
\t\t\treturn
\t\t}
\t\tnext.ServeHTTP(w, r)
\t})
}

func AuthWrapper(h http.HandlerFunc) http.HandlerFunc {
\treturn func(w http.ResponseWriter, r *http.Request) {
\t\tif r.Header.Get("X-API-Key") == "" {
\t\t\thttp.Error(w, "unauthorized", 401)
\t\t\treturn
\t\t}
\t\th(w, r)
\t}
}

func publicStatus(w http.ResponseWriter, r *http.Request) {
\t_, _ = w.Write([]byte("ok"))
}

func secretReport(w http.ResponseWriter, r *http.Request) {
\t_, _ = w.Write([]byte("secret"))
}

func buildRouters() {
\tcr := chi.NewRouter()
\tcr.With(AuthMiddleware).Get("/chi/protected", secretReport)
\tcr.Get("/chi/open", publicStatus)

\tmux := http.NewServeMux()
\tmux.Handle("/http/protected", AuthWrapper(secretReport))
\tmux.Handle("/http/open", http.HandlerFunc(publicStatus))

\topaque := chi.NewRouter()
\topaque.Use(func(next http.Handler) http.Handler {
\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
\t\t\tnext.ServeHTTP(w, r)
\t\t})
\t})
\topaque.Get("/chi/opaque", publicStatus)
}
`,
    });

    const res = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const byKey = (method: string, routePath: string) =>
      res.map.entry_points.find((e) => e.method === method && e.path === routePath);

    // Chi .With(AuthMiddleware) scopes ONLY that chained route
    const chiProtected = byKey("GET", "/chi/protected");
    expect(chiProtected?.guard_status).toBe("resolved");
    expect(chiProtected?.guards).toContain("AuthMiddleware");

    const chiOpen = byKey("GET", "/chi/open");
    expect(chiOpen?.guard_status).toBe("verified_none");
    expect(chiOpen?.guards).toEqual([]);

    // net/http wrapper unwrapping
    const httpProtected = byKey("ANY", "/http/protected");
    expect(httpProtected?.guard_status).toBe("resolved");
    expect(httpProtected?.guards).toContain("AuthWrapper");

    const httpOpen = byKey("ANY", "/http/open");
    expect(httpOpen?.guard_status).toBe("verified_none");
    expect(httpOpen?.guards).toEqual([]);

    // Opaque closure middleware -> unresolved_dynamic
    const chiOpaque = byKey("GET", "/chi/opaque");
    expect(chiOpaque?.guard_status).toBe("unresolved_dynamic");
    expect(chiOpaque?.guard_unresolved_reason).toBe("dynamic_wrapper_or_middleware");
  });

  it("handles concatenated Group prefixes, optional-auth passthrough vs abort-based enforcing auth, and avoids cross-struct helper name collisions", async () => {
    const ws = makeTempDir("phase-c6-concat-passthrough-");
    writeFiles(ws, {
      "go.mod": `module example.com/diapp\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.10.0\n`,
      "mw/auth.go": `package mw

import "github.com/gin-gonic/gin"

type AuthMw struct{}

func (m *AuthMw) Auth() gin.HandlerFunc {
\treturn func(ctx *gin.Context) {
\t\ttoken := ctx.GetHeader("Authorization")
\t\tif len(token) == 0 {
\t\t\tctx.Next()
\t\t\treturn
\t\t}
\t\tctx.Next()
\t}
}

func (m *AuthMw) MustAuth() gin.HandlerFunc {
\treturn func(ctx *gin.Context) {
\t\ttoken := ctx.GetHeader("Authorization")
\t\tif len(token) == 0 {
\t\t\tctx.AbortWithStatusJSON(401, gin.H{"error": "unauthorized"})
\t\t\treturn
\t\t}
\t\tctx.Next()
\t}
}
`,
      "routers/routers.go": `package routers

import (
\t"example.com/diapp/mw"
\t"github.com/gin-gonic/gin"
)

type PublicRouter struct{}
type PrivateRouter struct{}

func (p *PublicRouter) Register(r *gin.RouterGroup) {
\tr.GET("/feed", func(ctx *gin.Context) { ctx.String(200, "feed") })
}

func (pr *PrivateRouter) Register(r *gin.RouterGroup) {
\tr.DELETE("/account", func(ctx *gin.Context) { ctx.String(200, "deleted") })
}

func Mount(apiBase string, auth *mw.AuthMw, pub *PublicRouter, priv *PrivateRouter) {
\tr := gin.New()
\topt := r.Group(apiBase + "/public")
\topt.Use(auth.Auth())
\tpub.Register(opt)

\tprot := r.Group(apiBase + "/private")
\tprot.Use(auth.MustAuth())
\tpriv.Register(prot)
}
`,
    });

    const res = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const byKey = (method: string, routePath: string) =>
      res.map.entry_points.find((e) => e.method === method && e.path === routePath);

    // Optional passthrough Auth() leaves GET /public/feed verified_none (and must NOT inherit /private)
    const pubFeed = byKey("GET", "/public/feed");
    expect(pubFeed?.guard_status).toBe("verified_none");
    expect(pubFeed?.guards).toEqual([]);

    // Enforcing MustAuth() protects DELETE /private/account with resolved guard & full suffix prefix
    const privDelete = byKey("DELETE", "/private/account");
    expect(privDelete?.guard_status).toBe("resolved");
    expect(privDelete?.guards).toContain("MustAuth");
  });
});
