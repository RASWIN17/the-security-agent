import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import {
  buildWorkspaceGraph,
  createCodeParser,
  createWorkspaceJail,
  extractDataAccessAndSchemas,
  extractEnvAndConfigs,
  extractRoutesAndGuards,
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

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

afterAll(() => {
  sharedParser.dispose();
});

describe("Phase 4: Routes, Guards & Validators", () => {
  it("resolves Express app.use('/api/v1', router) mount chains, ordered middlewares, body modes, guards, and Zod validators", async () => {
    const ws = makeTempDir("engine1-p4-express-");

    writeFile(
      path.join(ws, "src", "middleware", "auth.ts"),
      "export function requireAuth(req: any, res: any, next: any) { next(); }\nexport function corsCheck(req: any, res: any, next: any) { next(); }\n",
    );
    writeFile(
      path.join(ws, "src", "routes", "orders.ts"),
      [
        'import { Router } from "express";',
        'import express from "express";',
        'import multer from "multer";',
        'import { z } from "zod";',
        'import { requireAuth } from "../middleware/auth";',
        "",
        "const upload = multer();",
        "const CreateOrderSchema = z.object({ total: z.number() });",
        "function validateBody(schema: any) { return (req: any, res: any, next: any) => next(); }",
        "",
        "export function createOrder(req: any, res: any) {",
        "  const data = CreateOrderSchema.parse(req.body);",
        "  return res.json(data);",
        "}",
        "export function handleStripeWebhook(req: any, res: any) { return res.end(); }",
        "export function uploadReceipt(req: any, res: any) { return res.end(); }",
        "",
        "const router = Router();",
        'router.post("/orders", requireAuth, validateBody(CreateOrderSchema), createOrder);',
        'router.post("/webhooks/stripe", express.raw({ type: "application/json" }), handleStripeWebhook);',
        'router.post("/receipts", requireAuth, upload.single("file"), uploadReceipt);',
        "export default router;",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "src", "app.ts"),
      [
        'import express from "express";',
        'import { corsCheck } from "./middleware/auth";',
        'import ordersRouter from "./routes/orders";',
        "",
        "const app = express();",
        "app.use(express.json());",
        'app.use("/api/v1", corsCheck, ordersRouter);',
        'app.get("/health", (req, res) => res.send("ok"));',
      ].join("\n"),
    );

    const jail = createWorkspaceJail(ws);
    const graph = await buildWorkspaceGraph(jail, { codeParser: sharedParser });
    const routes = await extractRoutesAndGuards(graph, jail, sharedParser);

    const byId = new Map(routes.entry_points.map((r) => [r.route_id, r]));

    const createOrderRoute = byId.get(
      "POST /api/v1/orders::src/routes/orders.ts::createOrder",
    );
    expect(createOrderRoute).toBeDefined();
    expect(createOrderRoute!.framework).toBe("express");
    expect(createOrderRoute!.body_mode).toBe("json");
    expect(createOrderRoute!.middlewares).toEqual([
      "express.json",
      "corsCheck",
      "requireAuth",
      "validateBody",
    ]);
    expect(createOrderRoute!.guards).toContain("requireAuth");
    expect(createOrderRoute!.validators).toContain("validateBody(CreateOrderSchema)");

    const webhookRoute = byId.get(
      "POST /api/v1/webhooks/stripe::src/routes/orders.ts::handleStripeWebhook",
    );
    expect(webhookRoute).toBeDefined();
    expect(webhookRoute!.body_mode).toBe("raw");

    const uploadRoute = byId.get(
      "POST /api/v1/receipts::src/routes/orders.ts::uploadReceipt",
    );
    expect(uploadRoute).toBeDefined();
    expect(uploadRoute!.body_mode).toBe("multipart");

    const healthRoute = routes.entry_points.find((r) => r.path === "/health");
    expect(healthRoute).toBeDefined();
    expect(healthRoute!.method).toBe("GET");
    expect(healthRoute!.body_mode).toBe("json");
  });

  it("detects Next.js proxy.ts, middleware.ts + config.matcher, App Router, Pages Router, and 'use server' Server Actions", async () => {
    const ws = makeTempDir("engine1-p4-next-");

    writeFile(
      path.join(ws, "src", "proxy.ts"),
      [
        "export function proxy(req: any) { return req; }",
        'export const config = { matcher: ["/api/:path*", { source: "/admin/:path*" }] };',
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "middleware.ts"),
      [
        "export function middleware(req: any) { return req; }",
        'export const config = { matcher: "/dashboard/:path*" };',
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "src", "app", "(authed)", "api", "users", "[id]", "route.ts"),
      [
        'import { z } from "zod";',
        "const UserPatch = z.object({ name: z.string() });",
        "function withAuth(fn: any) { return fn; }",
        "export async function GET(req: any) { return Response.json({}); }",
        "export const PATCH = withAuth(async (req: any) => {",
        "  const body = await req.json();",
        "  UserPatch.safeParse(body);",
        "  return Response.json(body);",
        "});",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "pages", "api", "billing", "webhook.ts"),
      [
        "function withAuth(fn: any) { return fn; }",
        "function handler(req: any, res: any) { return res.status(200).end(); }",
        "export const config = { api: { bodyParser: false } };",
        "export default withAuth(handler);",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "src", "app", "actions.ts"),
      [
        '"use server";',
        'import { z } from "zod";',
        "const ActionInput = z.object({ id: z.string() });",
        "function requireAuth() {}",
        "export async function deleteAccount(input: unknown) {",
        "  requireAuth();",
        "  ActionInput.parse(input);",
        "}",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "src", "app", "inline-action.ts"),
      [
        "export async function inlineUpdate(data: unknown) {",
        '  "use server";',
        "  return data;",
        "}",
      ].join("\n"),
    );

    const jail = createWorkspaceJail(ws);
    const graph = await buildWorkspaceGraph(jail, { codeParser: sharedParser });
    const routes = await extractRoutesAndGuards(graph, jail, sharedParser);

    // Both proxy.ts and middleware.ts detected with matchers
    expect(routes.next_middlewares).toEqual([
      {
        kind: "middleware",
        file_path: "middleware.ts",
        matchers: ["/dashboard/:path*"],
        exported_symbol_id: "middleware.ts::middleware",
      },
      {
        kind: "proxy",
        file_path: "src/proxy.ts",
        matchers: ["/api/:path*", "/admin/:path*"],
        exported_symbol_id: "src/proxy.ts::proxy",
      },
    ]);

    const byId = new Map(routes.entry_points.map((r) => [r.route_id, r]));

    // App Router strips (authed) route group
    expect(
      byId.get("GET /api/users/[id]::src/app/(authed)/api/users/[id]/route.ts::GET"),
    ).toBeDefined();

    const patchRoute = routes.entry_points.find(
      (r) => r.framework === "nextjs_app" && r.method === "PATCH",
    );
    expect(patchRoute).toBeDefined();
    expect(patchRoute!.path).toBe("/api/users/[id]");
    expect(patchRoute!.guards).toContain("withAuth");
    expect(patchRoute!.validators).toContain("UserPatch.safeParse");
    expect(patchRoute!.body_mode).toBe("json");

    // Pages Router with bodyParser: false -> raw & withAuth guard
    const pagesRoute = byId.get(
      "ANY /api/billing/webhook::pages/api/billing/webhook.ts::handler",
    );
    expect(pagesRoute).toBeDefined();
    expect(pagesRoute!.framework).toBe("nextjs_pages");
    expect(pagesRoute!.guards).toContain("withAuth");
    expect(pagesRoute!.body_mode).toBe("raw");

    // File-level & inline-function-level "use server" Server Actions
    const deleteAction = byId.get(
      "ACTION /src/app/actions/deleteAccount::src/app/actions.ts::deleteAccount",
    );
    expect(deleteAction).toBeDefined();
    expect(deleteAction!.framework).toBe("nextjs_server_action");
    expect(deleteAction!.guards).toContain("requireAuth");
    expect(deleteAction!.validators).toContain("ActionInput.parse");

    const inlineAction = byId.get(
      "ACTION /src/app/inline-action/inlineUpdate::src/app/inline-action.ts::inlineUpdate",
    );
    expect(inlineAction).toBeDefined();
    expect(inlineAction!.framework).toBe("nextjs_server_action");
  });

  it("extracts FastAPI (Depends/Security + Pydantic), Django (urlpatterns + @login_required + permission_classes), and Go (net/http + Gin)", async () => {
    const ws = makeTempDir("engine1-p4-pygo-");

    // FastAPI with APIRouter + include_router + Depends + Security + Pydantic BaseModel
    writeFile(
      path.join(ws, "pyapp", "items.py"),
      [
        "from fastapi import APIRouter, Depends, Security",
        "from pydantic import BaseModel",
        "",
        "class CreateItemPayload(BaseModel):",
        "    title: str",
        "",
        "def get_current_user():",
        "    return {'id': 1}",
        "",
        "def check_scope():",
        "    return True",
        "",
        'router = APIRouter(prefix="/items")',
        "",
        '@router.post("/")',
        "async def create_item(body: CreateItemPayload, user=Depends(get_current_user), _=Security(check_scope)):",
        "    return body",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "pyapp", "main.py"),
      [
        "from fastapi import FastAPI",
        "from .items import router as items_router",
        "",
        "app = FastAPI()",
        'app.include_router(items_router, prefix="/api/v2")',
      ].join("\n"),
    );

    // Django views + urls
    writeFile(
      path.join(ws, "djapp", "views.py"),
      [
        "@login_required",
        '@permission_required("orders.delete_order")',
        "def delete_order(request, order_id):",
        "    return None",
        "",
        "class AdminReportView:",
        "    permission_classes = [IsAdminUser]",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "djapp", "urls.py"),
      [
        "from django.urls import path, re_path",
        "from . import views",
        "",
        "urlpatterns = [",
        '    path("orders/<int:order_id>/delete/", views.delete_order),',
        '    re_path(r"^reports/$", views.AdminReportView.as_view()),',
        "]",
      ].join("\n"),
    );

    // Go net/http + Gin
    writeFile(path.join(ws, "go.mod"), "module example.com/srv\n\ngo 1.22\n");
    writeFile(
      path.join(ws, "cmd", "server.go"),
      [
        "package main",
        "",
        "import (",
        '  "net/http"',
        '  "github.com/gin-gonic/gin"',
        ")",
        "",
        "func AuthMiddleware() {}",
        "func ListUsers(c *gin.Context) {}",
        "func CreateOrder(w http.ResponseWriter, r *http.Request) {}",
        "",
        "func main() {",
        "  r := gin.Default()",
        '  v1 := r.Group("/api/v1", AuthMiddleware)',
        '  v1.GET("/users", ListUsers)',
        '  http.HandleFunc("POST /orders", CreateOrder)',
        "}",
      ].join("\n"),
    );

    const jail = createWorkspaceJail(ws);
    const graph = await buildWorkspaceGraph(jail, { codeParser: sharedParser });
    const routes = await extractRoutesAndGuards(graph, jail, sharedParser);

    const byId = new Map(routes.entry_points.map((r) => [r.route_id, r]));

    // FastAPI mounted full path + Depends + Security + Pydantic
    const faRoute = byId.get("POST /api/v2/items::pyapp/items.py::create_item");
    expect(faRoute).toBeDefined();
    expect(faRoute!.framework).toBe("fastapi");
    expect(faRoute!.guards).toEqual(
      expect.arrayContaining(["Depends(get_current_user)", "Security(check_scope)"]),
    );
    expect(faRoute!.validators).toContain("pydantic:CreateItemPayload");

    // Django function view + decorators
    const djFn = byId.get(
      "ANY /orders/<int:order_id>/delete::djapp/views.py::delete_order",
    );
    expect(djFn).toBeDefined();
    expect(djFn!.framework).toBe("django");
    expect(djFn!.guards).toEqual(["login_required", "permission_required"]);

    // Django class view + permission_classes
    const djCbv = byId.get("ANY /^reports/$::djapp/views.py::AdminReportView");
    expect(djCbv).toBeDefined();
    expect(djCbv!.guards).toContain("permission_classes:IsAdminUser");

    // Go Gin group + middleware guard
    const ginRoute = byId.get("GET /api/v1/users::cmd/server.go::ListUsers");
    expect(ginRoute).toBeDefined();
    expect(ginRoute!.framework).toBe("go_gin");
    expect(ginRoute!.guards).toContain("AuthMiddleware");

    // Go net/http 1.22 method pattern
    const httpRoute = byId.get("POST /orders::cmd/server.go::CreateOrder");
    expect(httpRoute).toBeDefined();
    expect(httpRoute!.framework).toBe("go_net_http");
  });
});

describe("Phase 4: Data Access, Cyclic DB Tracing, Schemas (Prisma & libpg-query RLS) & External SDKs", () => {
  it("traces cyclic call-graph DB reads/writes across Prisma, Drizzle, SQLAlchemy, and raw SQL, parses schema.prisma & SQL RLS/policies, and detects external SDKs", async () => {
    const ws = makeTempDir("engine1-p4-data-");

    // Drizzle schema + cyclic services + Prisma + raw SQL + External SDKs
    writeFile(
      path.join(ws, "src", "db", "schema.ts"),
      [
        'import { pgTable, text } from "drizzle-orm/pg-core";',
        'export const usersTbl = pgTable("app_users", { id: text("id") });',
        'export const auditTbl = pgTable("audit_events", { id: text("id") });',
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "src", "services", "svcA.ts"),
      [
        'import { usersTbl } from "../db/schema";',
        'import { stepB } from "./svcB";',
        "declare const db: any;",
        "declare const prisma: any;",
        "",
        "export async function stepA(id: string) {",
        "  await db.select().from(usersTbl);",
        "  await prisma.invoice.findMany();",
        "  return stepB(id);",
        "}",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "src", "services", "svcB.ts"),
      [
        'import { auditTbl } from "../db/schema";',
        'import { stepA } from "./svcA";', // Deliberate cycle: svcA <-> svcB!
        "declare const db: any;",
        "declare const pool: any;",
        "",
        "export async function stepB(id: string) {",
        "  await db.insert(auditTbl).values({ id });",
        '  await pool.query("UPDATE ledger_entries SET status = $1 WHERE id = $2", ["ok", id]);',
        "  if (false) return stepA(id);",
        "}",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "src", "routes", "checkout.ts"),
      [
        'import { Router } from "express";',
        'import Stripe from "stripe";',
        'import { S3Client, PutObjectCommand } from "@aws-sdk/client-s3";',
        'import OpenAI from "openai";',
        'import Anthropic from "@anthropic-ai/sdk";',
        'import twilio from "twilio";',
        'import { Resend } from "resend";',
        'import axios from "axios";',
        'import { stepA } from "../services/svcA";',
        "",
        'const stripe = new Stripe("sk_test");',
        "const s3 = new S3Client({});",
        "const openai = new OpenAI();",
        "const anthropic = new Anthropic();",
        'const sms = twilio("sid", "tok");',
        'const resend = new Resend("re_key");',
        "",
        "export async function runCheckout(req: any, res: any) {",
        "  await stepA(req.params.id);",
        "  await stripe.checkout.sessions.create({});",
        "  await s3.send(new PutObjectCommand({}));",
        "  await openai.chat.completions.create({});",
        "  await anthropic.messages.create({});",
        "  await sms.messages.create({});",
        "  await resend.emails.send({});",
        '  await fetch("https://example.com/hook");',
        '  await axios.post("https://example.com/notify", {});',
        "  return res.json({ ok: true });",
        "}",
        "",
        "const router = Router();",
        'router.post("/checkout/:id", runCheckout);',
        "export default router;",
      ].join("\n"),
    );

    // Python SQLAlchemy route
    writeFile(
      path.join(ws, "pyapp", "billing.py"),
      [
        "from fastapi import FastAPI",
        "from sqlalchemy import select",
        "",
        "app = FastAPI()",
        "",
        '@app.post("/py-charge")',
        "def charge_user(session):",
        "    session.execute(select(Customer))",
        "    entry = PaymentRecord(amount=10)",
        "    session.add(entry)",
        "    return entry",
      ].join("\n"),
    );

    // schema.prisma
    writeFile(
      path.join(ws, "prisma", "schema.prisma"),
      [
        "model User {",
        "  id    String  @id @default(uuid())",
        "  email String  @unique",
        "  notes String?",
        "  posts Post[]",
        '  @@map("users")',
        "}",
      ].join("\n"),
    );

    // SQL migration with CREATE TABLE, ENABLE ROW LEVEL SECURITY, CREATE POLICY
    writeFile(
      path.join(ws, "migrations", "001_init.sql"),
      [
        "CREATE TABLE public.orders (",
        "  id uuid PRIMARY KEY,",
        "  tenant_id uuid NOT NULL,",
        "  total integer",
        ");",
        "ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;",
        "CREATE POLICY orders_tenant_read ON public.orders",
        "  FOR SELECT TO authenticated",
        "  USING (tenant_id = current_setting('app.tenant_id')::uuid);",
      ].join("\n"),
    );

    const jail = createWorkspaceJail(ws);
    const graph = await buildWorkspaceGraph(jail, { codeParser: sharedParser });
    const routes = await extractRoutesAndGuards(graph, jail, sharedParser);
    const data = await extractDataAccessAndSchemas(
      graph,
      routes.entry_points,
      jail,
      sharedParser,
    );

    // Cyclic call-graph transitive DB trace terminates cleanly and captures Drizzle + Prisma + Raw SQL
    const checkoutTrace = data.entry_point_traces.find(
      (t) => t.route_id === "POST /checkout/:id::src/routes/checkout.ts::runCheckout",
    );
    expect(checkoutTrace).toBeDefined();
    expect(checkoutTrace!.db_reads).toEqual(["app_users", "invoice"]);
    expect(checkoutTrace!.db_writes).toEqual(["audit_events", "ledger_entries"]);

    // SQLAlchemy trace
    const pyTrace = data.entry_point_traces.find(
      (t) => t.route_id === "POST /py-charge::pyapp/billing.py::charge_user",
    );
    expect(pyTrace).toBeDefined();
    expect(pyTrace!.db_reads).toContain("Customer");
    expect(pyTrace!.db_writes).toContain("PaymentRecord");

    // Prisma schema models/fields/@@map
    expect(data.prisma_models).toEqual([
      {
        name: "User",
        mapped_table: "users",
        file_path: "prisma/schema.prisma",
        fields: [
          { name: "id", type: "String", optional: false, is_list: false, attributes: ["@id", "@default"] },
          { name: "email", type: "String", optional: false, is_list: false, attributes: ["@unique"] },
          { name: "notes", type: "String", optional: true, is_list: false, attributes: [] },
          { name: "posts", type: "Post", optional: false, is_list: true, attributes: [] },
        ],
      },
    ]);

    // libpg-query SQL tables + RLS + policies
    expect(data.sql_tables).toEqual([
      {
        name: "orders",
        schema: "public",
        rls_enabled: true,
        rls_forced: false,
        file_path: "migrations/001_init.sql",
        dialect: "postgres",
        source_kind: "sql_file",
        columns: [
          { name: "id", type: "uuid", nullable: false, primary_key: true },
          { name: "tenant_id", type: "uuid", nullable: false, primary_key: false },
          { name: "total", type: "int4", nullable: true, primary_key: false },
        ],
      },
    ]);
    expect(data.sql_policies).toEqual([
      {
        name: "orders_tenant_read",
        table: "orders",
        schema: "public",
        command: "SELECT",
        permissive: true,
        roles: ["authenticated"],
        has_using: true,
        has_with_check: false,
        file_path: "migrations/001_init.sql",
      },
    ]);

    // External SDK providers all detected
    const providers = new Set(data.external_sdk_calls.map((c) => c.provider));
    expect([...providers].sort()).toEqual([
      "anthropic",
      "aws",
      "http_client",
      "openai",
      "resend",
      "stripe",
      "twilio",
    ]);
  });

  it("traces transitive Supabase JS (.from/.rpc), SQLite (.prepare/.exec), and in-handler/transitive auth guards", async () => {
    const ws = makeTempDir("engine1-p4-supa-sqlite-");

    // Auth helper calling supabase.auth.getUser()
    writeFile(
      path.join(ws, "src", "lib", "auth.ts"),
      [
        "declare const supabase: any;",
        "export async function getAuthenticatedUser() {",
        "  const { data } = await supabase.auth.getUser();",
        "  return data.user;",
        "}",
      ].join("\n"),
    );

    // Supabase DB helpers
    writeFile(
      path.join(ws, "src", "lib", "supabase-db.ts"),
      [
        "declare const supabase: any;",
        "export async function getAgentEmailConnectionDb(agentId: string) {",
        '  return supabase.from("email_connections").select("*").eq("agent_id", agentId);',
        "}",
        "export async function deleteApiKeyDb(id: string) {",
        '  await supabase.from("api_keys").delete().eq("id", id);',
        '  return supabase.rpc("revoke_key_tokens", { key_id: id });',
        "}",
      ].join("\n"),
    );

    // Next.js App Router handlers calling transitive auth + Supabase helpers
    writeFile(
      path.join(ws, "src", "app", "api", "keys", "[id]", "route.ts"),
      [
        'import { getAuthenticatedUser } from "../../../../lib/auth";',
        'import { deleteApiKeyDb, getAgentEmailConnectionDb } from "../../../../lib/supabase-db";',
        "",
        "export async function GET(req: any) {",
        "  const user = await getAuthenticatedUser();",
        "  const conn = await getAgentEmailConnectionDb(user.id);",
        "  return Response.json(conn);",
        "}",
        "",
        "export async function DELETE(req: any) {",
        "  const user = await getAuthenticatedUser();",
        "  await deleteApiKeyDb(user.id);",
        "  return Response.json({ deleted: true });",
        "}",
      ].join("\n"),
    );

    // SQLite (`node:sqlite` / `better-sqlite3`) helpers + Express routes
    writeFile(
      path.join(ws, "src", "lib", "sqlite-db.ts"),
      [
        'import { DatabaseSync } from "node:sqlite";',
        'const db = new DatabaseSync(":memory:");',
        "",
        "export function listUsersSqlite() {",
        '  db.exec("PRAGMA journal_mode = WAL");',
        '  return db.prepare("SELECT * FROM users").all();',
        "}",
        "export function deleteApiKeySqlite(id: string) {",
        '  return db.prepare("DELETE FROM api_keys WHERE id = ?").run(id);',
        "}",
        "export function runDynamicSqlite(query: string) {",
        "  return db.prepare(query).run();",
        "}",
        "export function parseWithRegex(input: string) {",
        "  const re = /abc/;",
        '  return re.exec("hello world" + input);',
        "}",
      ].join("\n"),
    );

    writeFile(
      path.join(ws, "src", "routes", "sqlite.ts"),
      [
        'import { Router } from "express";',
        'import { deleteApiKeySqlite, listUsersSqlite, parseWithRegex, runDynamicSqlite } from "../lib/sqlite-db";',
        "declare function getServerSession(): Promise<any>;",
        "declare function verifySession(token: string): boolean;",
        "",
        "export async function handleListUsers(req: any, res: any) {",
        "  await getServerSession();",
        "  parseWithRegex(req.query.q);",
        "  return res.json(listUsersSqlite());",
        "}",
        "export async function handleDeleteKey(req: any, res: any) {",
        "  verifySession(req.headers.cookie);",
        "  deleteApiKeySqlite(req.params.id);",
        "  runDynamicSqlite(req.body.sql);",
        "  return res.json({ ok: true });",
        "}",
        "const router = Router();",
        'router.get("/sqlite/users", handleListUsers);',
        'router.delete("/sqlite/keys/:id", handleDeleteKey);',
        "export default router;",
      ].join("\n"),
    );

    const jail = createWorkspaceJail(ws);
    const graph = await buildWorkspaceGraph(jail, { codeParser: sharedParser });
    const routes = await extractRoutesAndGuards(graph, jail, sharedParser);
    const data = await extractDataAccessAndSchemas(
      graph,
      routes.entry_points,
      jail,
      sharedParser,
    );

    const routeById = new Map(routes.entry_points.map((r) => [r.route_id, r]));
    const traceById = new Map(data.entry_point_traces.map((t) => [t.route_id, t]));

    // Supabase GET: transitive db_reads + transitive auth guards (`auth.getUser` & `getAuthenticatedUser`)
    const supaGetId = "GET /api/keys/[id]::src/app/api/keys/[id]/route.ts::GET";
    expect(routeById.get(supaGetId)?.guards).toEqual([
      "auth.getUser",
      "getAuthenticatedUser",
    ]);
    expect(traceById.get(supaGetId)?.db_reads).toEqual([
      "supabase:email_connections",
    ]);
    expect(traceById.get(supaGetId)?.db_writes).toEqual([]);

    // Supabase DELETE: transitive db_writes (table + rpc) + transitive auth guards
    const supaDelId =
      "DELETE /api/keys/[id]::src/app/api/keys/[id]/route.ts::DELETE";
    expect(routeById.get(supaDelId)?.guards).toEqual([
      "auth.getUser",
      "getAuthenticatedUser",
    ]);
    expect(traceById.get(supaDelId)?.db_writes).toEqual([
      "supabase:api_keys",
      "supabase_rpc:revoke_key_tokens",
    ]);

    // SQLite GET: transitive SELECT users (PRAGMA excluded per E1-01), regex .exec NOT in db_writes, in-handler getServerSession guard
    const sqGetId = "GET /sqlite/users::src/routes/sqlite.ts::handleListUsers";
    expect(routeById.get(sqGetId)?.guards).toContain("getServerSession");
    expect(traceById.get(sqGetId)?.db_reads).toEqual(["users"]);
    expect(traceById.get(sqGetId)?.db_writes).toEqual([]);

    // SQLite DELETE: transitive DELETE api_keys + dynamic prepare recorded in db_dynamic[] (not db_writes per E1-01), in-handler verifySession guard
    const sqDelId =
      "DELETE /sqlite/keys/:id::src/routes/sqlite.ts::handleDeleteKey";
    expect(routeById.get(sqDelId)?.guards).toContain("verifySession");
    expect(traceById.get(sqDelId)?.db_writes).toEqual(["api_keys"]);
    expect(traceById.get(sqDelId)?.db_dynamic).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ file: "src/lib/sqlite-db.ts", line: 12 }),
      ]),
    );
  });
});

describe("Phase 4: Env Vars (Key-Only + Dynamic), YAML/Dockerfile Configs & Lockfiles", () => {
  it("extracts .env keys ONLY (zero secret leakage), logs dynamic env lookups, parses YAML/Dockerfile configs, and parses all 4 lockfile formats", async () => {
    const ws = makeTempDir("engine1-p4-envcfg-");

    // .env file with high-entropy fake secrets that MUST NEVER appear in output
    writeFile(
      path.join(ws, ".env"),
      [
        "# Secrets",
        "DATABASE_URL=postgres://root:ULTRA_SECRET_DB_PASS_999@db:5432/prod",
        "export STRIPE_SECRET_KEY=sk_live_NEVER_LEAK_THIS_TOKEN",
      ].join("\n"),
    );

    // TS, Python, Go static + dynamic env lookups
    writeFile(
      path.join(ws, "src", "config.ts"),
      [
        "export function loadConfig(dynKey: string) {",
        "  const a = process.env.JWT_SECRET;",
        '  const b = process.env["REDIS_URL"];',
        "  const { SENTRY_DSN } = process.env;",
        "  const c = process.env[dynKey];",
        "  return [a, b, SENTRY_DSN, c];",
        "}",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "app", "settings.py"),
      [
        "import os",
        "def read_env(k):",
        '    a = os.environ["PY_API_KEY"]',
        '    b = os.getenv("PY_REGION")',
        "    c = os.environ[k]",
        "    return (a, b, c)",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "cmd", "cfg.go"),
      [
        "package main",
        'import "os"',
        "func ReadGoEnv(k string) (string, string) {",
        '  return os.Getenv("GO_SECRET_KEY"), os.Getenv(k)',
        "}",
      ].join("\n"),
    );

    // Dockerfile
    writeFile(
      path.join(ws, "Dockerfile"),
      [
        "FROM node:22-alpine AS builder",
        "ARG NPM_TOKEN=ARG_SECRET_NEVER_STORE",
        "ENV NODE_ENV=production API_TOKEN=ENV_SECRET_NEVER_STORE",
        "FROM node:22-alpine AS runner",
        "USER node",
        "EXPOSE 3000 8443/tcp",
      ].join("\n"),
    );

    // docker-compose.yml
    writeFile(
      path.join(ws, "docker-compose.yml"),
      [
        "services:",
        "  api:",
        "    build: .",
        "    ports:",
        '      - "3000:3000"',
        "    privileged: false",
        "    user: '1000:1000'",
        "    environment:",
        "      - COMPOSE_SECRET=COMPOSE_VAL_NEVER_STORE",
      ].join("\n"),
    );

    // GitHub Actions workflow
    writeFile(
      path.join(ws, ".github", "workflows", "ci.yml"),
      [
        "name: CI",
        "on: [push, pull_request]",
        "permissions:",
        "  contents: read",
        "jobs:",
        "  test:",
        "    runs-on: ubuntu-latest",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "      - run: npm test",
        "        env:",
        "          CI_TOKEN: CI_SECRET_NEVER_STORE",
      ].join("\n"),
    );

    // Kubernetes manifest
    writeFile(
      path.join(ws, "k8s", "deploy.yaml"),
      [
        "apiVersion: apps/v1",
        "kind: Deployment",
        "metadata:",
        "  name: web-api",
        "  namespace: prod",
        "spec:",
        "  template:",
        "    spec:",
        "      securityContext:",
        "        runAsNonRoot: true",
        "      containers:",
        "        - name: app",
        "          image: ghcr.io/acme/web:1.0.0",
        "          ports:",
        "            - containerPort: 8080",
        "          env:",
        "            - name: K8S_DB_PASS",
        "              value: K8S_SECRET_NEVER_STORE",
      ].join("\n"),
    );

    // Lockfiles: package-lock.json, pnpm-lock.yaml, uv.lock, go.sum
    writeFile(
      path.join(ws, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": { name: "app", version: "1.0.0" },
          "node_modules/express": { version: "4.21.2" },
          "node_modules/@types/node": { version: "22.15.0" },
        },
      }),
    );
    writeFile(
      path.join(ws, "pnpm-lock.yaml"),
      [
        "lockfileVersion: '9.0'",
        "packages:",
        "  zod@3.24.2:",
        "    resolution: { integrity: sha512-abc }",
        "  '@scope/lib@1.2.3(react@19.0.0)':",
        "    resolution: { integrity: sha512-def }",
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
        'name = "pydantic"',
        'version = "2.10.4"',
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "go.sum"),
      [
        "github.com/gin-gonic/gin v1.10.0 h1:abc=",
        "github.com/gin-gonic/gin v1.10.0/go.mod h1:def=",
      ].join("\n"),
    );

    const jail = createWorkspaceJail(ws);
    const graph = await buildWorkspaceGraph(jail, { codeParser: sharedParser });
    const result = await extractEnvAndConfigs(graph, jail, sharedParser);

    // Assert NO secret values appear ANYWHERE in serialized output!
    const serialized = JSON.stringify(result);
    for (const secret of [
      "ULTRA_SECRET_DB_PASS_999",
      "sk_live_NEVER_LEAK_THIS_TOKEN",
      "ARG_SECRET_NEVER_STORE",
      "ENV_SECRET_NEVER_STORE",
      "COMPOSE_VAL_NEVER_STORE",
      "CI_SECRET_NEVER_STORE",
      "K8S_SECRET_NEVER_STORE",
    ]) {
      expect(serialized).not.toContain(secret);
    }

    // Static env var keys extracted across .env, TS, Python, Go
    const envNames = result.env_vars.map((e) => e.name);
    expect(envNames).toEqual([
      "DATABASE_URL",
      "GO_SECRET_KEY",
      "JWT_SECRET",
      "PY_API_KEY",
      "PY_REGION",
      "REDIS_URL",
      "SENTRY_DSN",
      "STRIPE_SECRET_KEY",
    ]);

    // Dynamic env lookups logged across TS, Python, Go
    expect(result.env_vars_dynamic).toEqual([
      expect.objectContaining({ file_path: "app/settings.py", expression: "os.environ[k]" }),
      expect.objectContaining({ file_path: "cmd/cfg.go", expression: "os.Getenv(k)" }),
      expect.objectContaining({ file_path: "src/config.ts", expression: "process.env[dynKey]" }),
    ]);

    // Dockerfile parsed
    expect(result.dockerfiles).toEqual([
      {
        file_path: "Dockerfile",
        stages: [
          { image: "node:22-alpine", alias: "builder", line: 1 },
          { image: "node:22-alpine", alias: "runner", line: 4 },
        ],
        users: [{ user: "node", line: 5 }],
        exposed_ports: ["3000", "8443/tcp"],
        env_keys: ["API_TOKEN", "NODE_ENV"],
        arg_keys: ["NPM_TOKEN"],
      },
    ]);

    // Docker Compose, GitHub Workflows, K8s parsed with key-only envs
    expect(result.docker_compose_services).toEqual([
      {
        name: "api",
        image: null,
        build: ".",
        ports: ["3000:3000"],
        privileged: false,
        user: "1000:1000",
        env_keys: ["COMPOSE_SECRET"],
        file_path: "docker-compose.yml",
      },
    ]);
    expect(result.github_workflows[0]).toEqual({
      name: "CI",
      file_path: ".github/workflows/ci.yml",
      triggers: ["pull_request", "push"],
      permissions: { contents: "read" },
      jobs: [
        {
          id: "test",
          runs_on: ["ubuntu-latest"],
          uses_actions: ["actions/checkout@v4"],
          permissions: null,
          env_keys: ["CI_TOKEN"],
        },
      ],
    });
    expect(result.k8s_manifests[0]).toEqual({
      api_version: "apps/v1",
      kind: "Deployment",
      name: "web-api",
      namespace: "prod",
      file_path: "k8s/deploy.yaml",
      containers: [
        {
          name: "app",
          image: "ghcr.io/acme/web:1.0.0",
          privileged: null,
          run_as_non_root: true,
          run_as_user: null,
          ports: [8080],
          env_keys: ["K8S_DB_PASS"],
        },
      ],
    });

    // All 4 lockfile formats parsed to exact `name@version` records
    const depIds = result.dependencies.map((d) => `${d.ecosystem}:${d.id}`);
    expect(depIds).toEqual(
      expect.arrayContaining([
        "npm:@types/node@22.15.0",
        "npm:express@4.21.2",
        "npm:@scope/lib@1.2.3",
        "npm:zod@3.24.2",
        "pypi:fastapi@0.115.6",
        "pypi:pydantic@2.10.4",
        "go:github.com/gin-gonic/gin@v1.10.0",
      ]),
    );
  });
});
