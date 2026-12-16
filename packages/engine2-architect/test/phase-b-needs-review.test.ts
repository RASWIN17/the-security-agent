import { describe, expect, it } from "vitest";
import {
  ARCHITECTURE_SCHEMA_VERSION,
  ArchitectureOutputSchema,
  compileSecurityArchitecture,
  parseEngine1StructuralMap,
  renderArchitectureMarkdown,
} from "../src/index.js";

function makeV140Loaded(overrides: Record<string, unknown>) {
  const raw = {
    schema_version: "1.4.0",
    packages: [{ root_dir: ".", ecosystem: "npm", framework: "nextjs" }],
    files: [],
    skipped_files: [],
    file_edges: [],
    unresolved_imports: [],
    opaque_edges: [],
    entry_points: [],
    next_middlewares: [],
    prisma_models: [],
    sql_tables: [],
    sql_policies: [],
    external_sdk_calls: [],
    os_command_calls: [],
    env_vars: [],
    env_vars_dynamic: [],
    lockfile_dependencies: [
      { ecosystem: "npm", name: "next", version: "15.0.0", is_direct: true },
    ],
    ...overrides,
  };
  return parseEngine1StructuralMap(JSON.stringify(raw));
}

describe("Phase B: Engine 2 needs_review policy for unresolved_dynamic (schema 4.6.0)", () => {
  it("preserves fail-closed bindings, tags review_status=needs_review, emits UNRESOLVED_DYNAMIC_GUARD, updates OS command sink guard_status, and respects overrides", () => {
    const loaded = makeV140Loaded({
      packages: [
        { root_dir: ".", ecosystem: "npm", framework: "nextjs" },
        { root_dir: "backend", ecosystem: "pypi", framework: "fastapi" },
      ],
      lockfile_dependencies: [
        { ecosystem: "npm", name: "next", version: "15.0.0", is_direct: true },
        { ecosystem: "npm", name: "next-auth", version: "4.24.0", is_direct: true },
      ],
      files: [
        { path: "src/app/api/orders/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/catalog/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/billing/invoices/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/tools/run/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "src/app/api/override-ok/route.ts", directives: [], has_multipart: false, has_realtime: false },
        { path: "backend/app/routes.py", directives: [], has_multipart: false, has_realtime: false },
      ],
      os_command_calls: [
        {
          api: "child_process.spawn",
          file: "src/app/api/tools/run/route.ts",
          line: 12,
          command: "python3",
          command_dynamic: false,
          shell: false,
          shell_expr: null,
          implicit_shell: false,
        },
      ],
      entry_points: [
        // 1. resolved
        {
          route_id: "POST /api/orders::src/app/api/orders/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/orders",
          file_path: "src/app/api/orders/route.ts",
          middlewares: [],
          guards: ["getAuthenticatedUser"],
          guard_status: "resolved",
          validators: [],
          body_mode: "json",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
        // 2. verified_none
        {
          route_id: "GET /api/catalog::src/app/api/catalog/route.ts::GET",
          framework: "nextjs_app",
          method: "GET",
          path: "/api/catalog",
          file_path: "src/app/api/catalog/route.ts",
          middlewares: [],
          guards: [],
          guard_status: "verified_none",
          validators: [],
          body_mode: "none",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
        // 3. unresolved_dynamic (code-level dynamic wrapper)
        {
          route_id: "GET /api/billing/invoices::src/app/api/billing/invoices/route.ts::GET",
          framework: "nextjs_app",
          method: "GET",
          path: "/api/billing/invoices",
          file_path: "src/app/api/billing/invoices/route.ts",
          middlewares: [],
          guards: [],
          guard_status: "unresolved_dynamic",
          guard_unresolved_reason: "dynamic_wrapper_or_middleware",
          validators: [],
          body_mode: "none",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
        // 4. unresolved_dynamic with OS command sink -> sink guard_status must be unresolved_dynamic (never unguarded)
        {
          route_id: "POST /api/tools/run::src/app/api/tools/run/route.ts::POST",
          framework: "nextjs_app",
          method: "POST",
          path: "/api/tools/run",
          file_path: "src/app/api/tools/run/route.ts",
          middlewares: [],
          guards: [],
          guard_status: "unresolved_dynamic",
          guard_unresolved_reason: "global_filter_unparsed",
          validators: [],
          body_mode: "json",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
          os_command_calls: [
            {
              api: "child_process.spawn",
              file: "src/app/api/tools/run/route.ts",
              line: 12,
              command: "python3",
              command_dynamic: false,
              shell: false,
              shell_expr: null,
              implicit_shell: false,
            },
          ],
        },
        // 5. unresolved_dynamic overridden via --config route_overrides
        {
          route_id: "GET /api/override-ok::src/app/api/override-ok/route.ts::GET",
          framework: "nextjs_app",
          method: "GET",
          path: "/api/override-ok",
          file_path: "src/app/api/override-ok/route.ts",
          middlewares: [],
          guards: [],
          guard_status: "unresolved_dynamic",
          guard_unresolved_reason: "dynamic_wrapper_or_middleware",
          validators: [],
          body_mode: "none",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
        // 6-7. Two FastAPI routes with adapter_guard_pass_pending -> grouped into 1 package warning
        {
          route_id: "GET /users::backend/app/routes.py::list_users",
          framework: "fastapi",
          method: "GET",
          path: "/users",
          file_path: "backend/app/routes.py",
          middlewares: [],
          guards: [],
          guard_status: "unresolved_dynamic",
          guard_unresolved_reason: "adapter_guard_pass_pending",
          validators: [],
          body_mode: "none",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
        {
          route_id: "POST /users::backend/app/routes.py::create_user",
          framework: "fastapi",
          method: "POST",
          path: "/users",
          file_path: "backend/app/routes.py",
          middlewares: [],
          guards: [],
          guard_status: "unresolved_dynamic",
          guard_unresolved_reason: "adapter_guard_pass_pending",
          validators: [],
          body_mode: "json",
          db_reads: [],
          db_writes: [],
          traced_symbols: [],
          has_multipart: false,
          has_realtime: false,
        },
      ],
    });

    const out = compileSecurityArchitecture(loaded, {
      routeOverrides: {
        "GET /api/override-ok": {
          class: "public_catalog",
          reason: "Manually verified public feed",
        },
      },
    });

    expect(out.schema_version).toBe(ARCHITECTURE_SCHEMA_VERSION);
    expect(out.schema_version).toBe("4.7.0");
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    const byId = new Map(out.route_auth_classifications.map((r) => [r.route_id, r]));

    // Resolved & verified_none carry guard_status without needs_review
    expect(byId.get("POST /api/orders::src/app/api/orders/route.ts::POST")).toMatchObject({
      guard_status: "resolved",
    });
    expect(byId.get("POST /api/orders::src/app/api/orders/route.ts::POST")?.review_status).toBeUndefined();
    expect(byId.get("GET /api/catalog::src/app/api/catalog/route.ts::GET")).toMatchObject({
      guard_status: "verified_none",
    });

    // Dynamic unresolved route stays fail-closed (session_protected_required) + needs_review
    const billingRoute = byId.get("GET /api/billing/invoices::src/app/api/billing/invoices/route.ts::GET")!;
    expect(billingRoute.auth_class).toBe("session_protected_required");
    expect(billingRoute.guard_status).toBe("unresolved_dynamic");
    expect(billingRoute.review_status).toBe("needs_review");
    expect(billingRoute.review_reason).toBe("dynamic_wrapper_or_middleware");

    // Fail-closed binding: stays in U1-01, F1-01
    const u1 = out.requirements.find((r) => r.id === "U1-01")!;
    const f1 = out.requirements.find((r) => r.id === "F1-01")!;
    expect(u1.targets.route_ids).toContain(billingRoute.route_id);
    expect(f1.targets.route_ids).toContain(billingRoute.route_id);

    // Overridden route loses review_status & does NOT trigger warning
    const overrideRoute = byId.get("GET /api/override-ok::src/app/api/override-ok/route.ts::GET")!;
    expect(overrideRoute.class_source).toBe("override");
    expect(overrideRoute.review_status).toBeUndefined();

    // OS command sink reflects unresolved_dynamic rather than falsely saying unguarded
    const u202 = out.requirements.find((r) => r.id === "U2-02")!;
    expect(u202.targets.os_command_sinks).toEqual([
      expect.objectContaining({
        route_id: "POST /api/tools/run::src/app/api/tools/run/route.ts::POST",
        guard_status: "unresolved_dynamic",
      }),
    ]);

    // Warnings: 2 per-route code-level warnings (billing + tools), 0 for override-ok, and 1 package-level summary for backend
    const guardWarns = out.unmapped_surface_warnings.filter(
      (w) => w.code === "UNRESOLVED_DYNAMIC_GUARD",
    );
    expect(guardWarns).toHaveLength(3);
    expect(guardWarns.some((w) => w.source === billingRoute.route_id && w.reason === "dynamic_wrapper_or_middleware")).toBe(true);
    expect(guardWarns.some((w) => w.source === "POST /api/tools/run::src/app/api/tools/run/route.ts::POST" && w.reason === "global_filter_unparsed")).toBe(true);
    expect(guardWarns.some((w) => w.source === "backend" && w.reason === "adapter_guard_pass_pending" && w.message.includes("2 runtime route(s)"))).toBe(true);
    expect(guardWarns.some((w) => w.source === overrideRoute.route_id)).toBe(false);

    // Markdown renders needs_review badge cleanly in Section 3
    const md = renderArchitectureMarkdown(out);
    expect(md).toContain("default (`needs_review`: `dynamic_wrapper_or_middleware`)");
    expect(md).toContain("guard_status=unresolved_dynamic");
  });

  it("collapses >25 code-level unresolved routes in a single file into 1 grouped warning while preserving per-route review_status=needs_review", () => {
    const routes = Array.from({ length: 28 }, (_, i) => ({
      route_id: `GET /items/${i}::app/controllers/items_controller.rb::action_${i}`,
      framework: "rails",
      method: "GET",
      path: `/items/${i}`,
      file_path: "app/controllers/items_controller.rb",
      middlewares: [],
      guards: [],
      guard_status: "unresolved_dynamic",
      guard_unresolved_reason: "unresolved_superclass_or_concern",
      validators: [],
      body_mode: "none",
      db_reads: [],
      db_writes: [],
      traced_symbols: [],
      has_multipart: false,
      has_realtime: false,
    }));

    const loaded = makeV140Loaded({
      packages: [{ root_dir: ".", ecosystem: "bundler", framework: "rails" }],
      files: [{ path: "app/controllers/items_controller.rb", directives: [], has_multipart: false, has_realtime: false }],
      entry_points: routes,
    });

    const out = compileSecurityArchitecture(loaded);
    expect(out.route_auth_classifications).toHaveLength(28);
    expect(out.route_auth_classifications.every((r) => r.review_status === "needs_review")).toBe(true);

    const guardWarns = out.unmapped_surface_warnings.filter(
      (w) => w.code === "UNRESOLVED_DYNAMIC_GUARD",
    );
    expect(guardWarns).toEqual([
      expect.objectContaining({
        code: "UNRESOLVED_DYNAMIC_GUARD",
        source: "app/controllers/items_controller.rb",
        reason: "unresolved_superclass_or_concern",
      }),
    ]);
    expect(guardWarns[0]!.message).toContain("28 routes");
  });
});
