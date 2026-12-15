import { describe, expect, it } from "vitest";
import {
  ArchitectureOutputSchema,
  classifyRouteAuth,
  compileSecurityArchitecture,
  parseEngine1StructuralMap,
} from "../src/index.js";

function makeLoaded(overrides: Record<string, unknown>) {
  const raw = {
    schema_version: "1.2.0",
    packages: [{ root_dir: ".", ecosystem: "npm", framework: "nextjs" }],
    files: [
      { path: "src/app/routes.ts", directives: [], has_multipart: false, has_realtime: false },
    ],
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
    env_vars: [],
    env_vars_dynamic: [],
    lockfile_dependencies: [
      { ecosystem: "npm", name: "next", version: "15.0.0", is_direct: true },
    ],
    ...overrides,
  };
  return parseEngine1StructuralMap(JSON.stringify(raw));
}

const mkRoute = (
  method: string,
  routePath: string,
  extras: Record<string, unknown> = {},
) => ({
  route_id: `${method} ${routePath}::src/app/routes.ts::${method.toLowerCase()}`,
  framework: "nextjs_app",
  method,
  path: routePath,
  file_path: "src/app/routes.ts",
  middlewares: [],
  guards: [],
  validators: [],
  body_mode: "json",
  db_reads: [],
  db_writes: [],
  traced_symbols: [],
  has_multipart: false,
  has_realtime: false,
  ...extras,
});

describe("E2-07 — session_termination class & tightened F1-07 recovery/callback binding", () => {
  it("classifies logout/signout routes and signOut-only routes as session_termination, excludes from F1-07, and keeps POST bound in U3-04", () => {
    expect(classifyRouteAuth("POST", "/api/auth/logout").auth_class).toBe(
      "session_termination",
    );
    expect(classifyRouteAuth("POST", "/auth/sign-out").auth_class).toBe(
      "session_termination",
    );
    expect(classifyRouteAuth("GET", "/logout").auth_class).toBe(
      "session_termination",
    );

    const loaded = makeLoaded({
      entry_points: [
        // Logout by path (non-Supabase stack)
        mkRoute("POST", "/api/auth/sign-out"),
        // Logout by signOut-only auth_sdk_calls
        mkRoute("POST", "/api/session/end", {
          auth_sdk_calls: [{ method: "signOut" }],
        }),
        // Account deletion calling signOut alongside admin/session SDK calls -> stays session_protected_required
        mkRoute("POST", "/api/auth/remove-account", {
          guards: ["getAuthenticatedUser"],
          guard_details: [{ name: "getAuthenticatedUser", guard_kind: "session" }],
          auth_sdk_calls: [
            { method: "getUser" },
            { method: "admin.deleteUser" },
            { method: "signOut" },
          ],
        }),
        // Real recovery/verification/callback routes
        mkRoute("GET", "/auth/callback", {
          auth_sdk_calls: [{ method: "exchangeCodeForSession" }],
        }),
        mkRoute("POST", "/api/auth/resend-verification"),
        mkRoute("GET", "/account/verify"),
        mkRoute("POST", "/api/invite/send", {
          auth_sdk_calls: [{ method: "admin.generateLink" }],
        }),
        // Non-auth lookalikes that MUST NOT bind F1-07
        mkRoute("POST", "/api/reports/verify-v2"),
        mkRoute("POST", "/api/webhooks/paypal/callback"),
        mkRoute("POST", "/api/orders/confirm"),
      ],
    });

    const out = compileSecurityArchitecture(loaded, { levelOverride: "L2" });
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);

    const byPath = new Map(
      out.route_auth_classifications.map((r) => [r.raw_path, r.auth_class]),
    );
    expect(byPath.get("/api/auth/sign-out")).toBe("session_termination");
    expect(byPath.get("/api/session/end")).toBe("session_termination");
    expect(byPath.get("/api/auth/remove-account")).toBe("session_protected_required");

    const f107 = out.requirements.find((r) => r.id === "F1-07")!;
    expect(f107.targets.route_ids).toEqual([
      "GET /account/verify::src/app/routes.ts::get",
      "GET /auth/callback::src/app/routes.ts::get",
      "POST /api/auth/resend-verification::src/app/routes.ts::post",
      "POST /api/invite/send::src/app/routes.ts::post",
    ]);

    const u304 = out.requirements.find((r) => r.id === "U3-04")!;
    expect(u304.targets.route_ids).toContain(
      "POST /api/auth/sign-out::src/app/routes.ts::post",
    );
    expect(u304.targets.route_ids).toContain(
      "POST /api/session/end::src/app/routes.ts::post",
    );
    expect(u304.targets.route_ids).toContain(
      "POST /api/auth/remove-account::src/app/routes.ts::post",
    );
  });
});
