import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import {
  MAX_CALL_DEPTH,
  WorkspaceSymbolIndex,
  compileCodebaseMap,
  type ExtractedSymbol,
  type SymbolFileContribution,
} from "../src/index.js";
import { createCodeParser } from "../src/parser.js";
import { registerLanguageAdapter } from "../src/languages/registry.js";
import type { LanguageAdapter } from "../src/languages/adapter.js";
import { rustAdapter } from "../src/languages/rust.js";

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

function makeSym(
  filePath: string,
  name: string,
  kind: ExtractedSymbol["kind"],
  qual?: string,
  exported = true,
): ExtractedSymbol {
  const q = qual ?? name;
  return {
    symbol_id: `${filePath}::${q}`,
    name,
    qualified_name: q,
    kind,
    start_line: 1,
    end_line: 5,
    start_col: 0,
    exported,
    decorators: [],
    skeleton: `${kind} ${q}() {}`,
    skeleton_hash: "0".repeat(32),
  };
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

describe("Phase B: WorkspaceSymbolIndex cross-file resolution, confidence & bounds", () => {
  it("resolves superclass + concern chains, discriminates FastAPI Annotated auth vs DB resource aliases, and rejects unknown superclasses safely", () => {
    const index = new WorkspaceSymbolIndex({
      contributions: [
        {
          file_path: "app/controllers/concerns/authenticatable.rb",
          symbols: [makeSym("app/controllers/concerns/authenticatable.rb", "Authenticatable", "class")],
        },
        {
          file_path: "app/controllers/application_controller.rb",
          symbols: [makeSym("app/controllers/application_controller.rb", "ApplicationController", "class")],
          type_relations: [
            {
              child_symbol_id: "app/controllers/application_controller.rb::ApplicationController",
              parent_ref: "ActionController::API", // Known external framework class
              relation: "extends",
              file_path: "app/controllers/application_controller.rb",
              start_line: 1,
            },
            {
              child_symbol_id: "app/controllers/application_controller.rb::ApplicationController",
              parent_ref: "Authenticatable", // Autoloaded local concern (`heuristic`)
              relation: "includes_concern",
              file_path: "app/controllers/application_controller.rb",
              start_line: 2,
            },
          ],
        },
        {
          file_path: "app/controllers/admin/base_controller.rb",
          symbols: [makeSym("app/controllers/admin/base_controller.rb", "BaseController", "class", "Admin::BaseController")],
          type_relations: [
            {
              child_symbol_id: "app/controllers/admin/base_controller.rb::Admin::BaseController",
              parent_ref: "ApplicationController",
              relation: "extends",
              file_path: "app/controllers/admin/base_controller.rb",
              start_line: 1,
            },
          ],
        },
        {
          file_path: "app/controllers/admin/broken_controller.rb",
          symbols: [makeSym("app/controllers/admin/broken_controller.rb", "BrokenController", "class", "Admin::BrokenController")],
          type_relations: [
            {
              child_symbol_id: "app/controllers/admin/broken_controller.rb::Admin::BrokenController",
              parent_ref: "MissingExternalOrLocalBase",
              relation: "extends",
              file_path: "app/controllers/admin/broken_controller.rb",
              start_line: 1,
            },
          ],
        },
        // Python FastAPI deps.py pattern
        {
          file_path: "backend/app/api/deps.py",
          symbols: [
            makeSym("backend/app/api/deps.py", "get_db", "function"),
            makeSym("backend/app/api/deps.py", "get_current_user", "function"),
            makeSym("backend/app/api/deps.py", "get_current_active_superuser", "function"),
          ],
          value_aliases: [
            {
              symbol_id: "backend/app/api/deps.py::SessionDep",
              file_path: "backend/app/api/deps.py",
              name: "SessionDep",
              exported: true,
              kind: "type_alias",
              target_refs: ["get_db"],
              start_line: 26,
            },
            {
              symbol_id: "backend/app/api/deps.py::TokenDep",
              file_path: "backend/app/api/deps.py",
              name: "TokenDep",
              exported: true,
              kind: "type_alias",
              target_refs: ["OAuth2PasswordBearer"],
              auth_primitive: "OAuth2PasswordBearer",
              start_line: 27,
            },
            {
              symbol_id: "backend/app/api/deps.py::CurrentUser",
              file_path: "backend/app/api/deps.py",
              name: "CurrentUser",
              exported: true,
              kind: "type_alias",
              target_refs: ["get_current_user"],
              start_line: 49,
            },
          ],
          symbol_auth_facts: new Map([
            [
              "backend/app/api/deps.py::get_current_user",
              { has_cred_read: true, has_unauth_outcome: true },
            ],
            [
              "backend/app/api/deps.py::get_db",
              { has_cred_read: false, has_unauth_outcome: false },
            ],
          ]),
        },
        {
          file_path: "backend/app/api/routes/users.py",
          symbols: [makeSym("backend/app/api/routes/users.py", "delete_user_me", "function")],
          imports: [
            {
              specifier: "..missing_guard",
              is_dynamic: false,
              kind: "named",
              imported_name: "MissingGuardDep",
              local_name: "MissingGuardDep",
              is_type_only: false,
              start_line: 2,
              start_col: 0,
            },
          ],
        },
      ],
      import_aliases: [
        {
          src_path: "backend/app/api/routes/users.py",
          local_name: "CurrentUser",
          imported_name: "CurrentUser",
          dst_path: "backend/app/api/deps.py",
        },
        {
          src_path: "backend/app/api/routes/users.py",
          local_name: "SessionDep",
          imported_name: "SessionDep",
          dst_path: "backend/app/api/deps.py",
        },
      ],
      unresolved_imports: [
        {
          src_path: "backend/app/api/routes/users.py",
          specifier: "..missing_guard",
          reason: "missing_local_target",
        },
      ],
      existing_call_edges: [
        {
          caller_symbol_id: "backend/app/api/deps.py::get_current_active_superuser",
          callee_symbol_id: "backend/app/api/deps.py::get_current_user",
          src_path: "backend/app/api/deps.py",
          dst_path: "backend/app/api/deps.py",
          call_expression: "CurrentUser",
          start_line: 52,
          start_col: 0,
          confidence: "resolved",
        },
      ],
    });

    // 1. Inheritance chain ignores ActionController::API and resolves Admin::BaseController -> ApplicationController -> Authenticatable
    const chain = index.resolveInheritanceChain(
      "app/controllers/admin/base_controller.rb::Admin::BaseController",
    );
    expect(chain.has_unresolved_ancestor).toBe(false);
    expect(chain.ancestors.map((a) => a.symbol_id)).toEqual([
      "app/controllers/application_controller.rb::ApplicationController",
      "app/controllers/concerns/authenticatable.rb::Authenticatable",
    ]);

    // Unknown local/superclass flags has_unresolved_ancestor = true
    const brokenChain = index.resolveInheritanceChain(
      "app/controllers/admin/broken_controller.rb::Admin::BrokenController",
    );
    expect(brokenChain.has_unresolved_ancestor).toBe(true);
    expect(brokenChain.unresolved_refs).toEqual(["MissingExternalOrLocalBase"]);

    // 2. FastAPI CurrentUser (Annotated[User, Depends(get_current_user)]) -> auth_guard
    const curUserRole = index.classifyDependencyAuthRole(
      "backend/app/api/routes/users.py",
      "CurrentUser",
    );
    expect(curUserRole).toEqual({
      role: "auth_guard",
      guards: ["get_current_user"],
      confidence: "resolved",
    });

    // Nested Depends: get_current_active_superuser -> get_current_user -> auth_guard
    const superRole = index.classifyDependencyAuthRole(
      "backend/app/api/deps.py",
      "get_current_active_superuser",
    );
    expect(superRole).toEqual({
      role: "auth_guard",
      guards: ["get_current_user"],
      confidence: "resolved",
    });

    // SessionDep (DB session alias) -> non_auth_resource (NO false "guarded"!)
    const dbRole = index.classifyDependencyAuthRole(
      "backend/app/api/routes/users.py",
      "SessionDep",
    );
    expect(dbRole).toEqual({ role: "non_auth_resource", guards: [] });

    // Unresolved dependency import -> unresolved_dynamic
    const missingRole = index.classifyDependencyAuthRole(
      "backend/app/api/routes/users.py",
      "MissingGuardDep",
    );
    expect(missingRole).toEqual({
      role: "unresolved_dynamic",
      reason: "unresolved_import",
      guards: [],
    });
  });

  it("assigns resolved / heuristic / ambiguous confidence labels, caps >4 ambiguous method dispatches, and refuses ambiguous edges in guard tracing", () => {
    const contribs: SymbolFileContribution[] = [
      // Caller controller with resolved call, single-impl DI (`heuristic`), 2-impl DI (`ambiguous`), and >4 `.save()` call
      {
        file_path: "src/Service.java",
        symbols: [
          makeSym("src/Service.java", "Service", "class"),
          makeSym("src/Service.java", "handle", "method", "Service.handle"),
          makeSym("src/Service.java", "localHelper", "method", "Service.localHelper"),
        ],
        call_sites: [
          {
            callee: "this.localHelper",
            receiver: "this",
            property: "localHelper",
            enclosing_symbol_id: "src/Service.java::Service.handle",
            is_new: false,
            start_line: 2,
            start_col: 4,
          },
          {
            callee: "singleRepo.find",
            receiver: "SingleRepo",
            property: "find",
            enclosing_symbol_id: "src/Service.java::Service.handle",
            is_new: false,
            start_line: 3,
            start_col: 4,
          },
          {
            callee: "dualAuth.check",
            receiver: "DualAuth",
            property: "check",
            enclosing_symbol_id: "src/Service.java::Service.handle",
            is_new: false,
            start_line: 4,
            start_col: 4,
          },
          {
            callee: "entity.save",
            receiver: "entity",
            property: "save",
            enclosing_symbol_id: "src/Service.java::Service.handle",
            is_new: false,
            start_line: 5,
            start_col: 4,
          },
        ],
      },
      // Single-impl DI interface -> `heuristic`
      {
        file_path: "src/SingleRepo.java",
        symbols: [makeSym("src/SingleRepo.java", "SingleRepo", "interface")],
      },
      {
        file_path: "src/SingleRepoImpl.java",
        symbols: [
          makeSym("src/SingleRepoImpl.java", "SingleRepoImpl", "class"),
          makeSym("src/SingleRepoImpl.java", "find", "method", "SingleRepoImpl.find"),
        ],
        type_relations: [
          {
            child_symbol_id: "src/SingleRepoImpl.java::SingleRepoImpl",
            parent_ref: "SingleRepo",
            relation: "implements",
            file_path: "src/SingleRepoImpl.java",
            start_line: 1,
          },
        ],
      },
      // Dual-impl DI interface -> `ambiguous` (2 impls <= 4)
      {
        file_path: "src/DualAuth.java",
        symbols: [makeSym("src/DualAuth.java", "DualAuth", "interface")],
      },
      {
        file_path: "src/JwtDualAuth.java",
        symbols: [
          makeSym("src/JwtDualAuth.java", "JwtDualAuth", "class"),
          makeSym("src/JwtDualAuth.java", "check", "method", "JwtDualAuth.check"),
        ],
        type_relations: [
          {
            child_symbol_id: "src/JwtDualAuth.java::JwtDualAuth",
            parent_ref: "DualAuth",
            relation: "implements",
            file_path: "src/JwtDualAuth.java",
            start_line: 1,
          },
        ],
      },
      {
        file_path: "src/NoopDualAuth.java",
        symbols: [
          makeSym("src/NoopDualAuth.java", "NoopDualAuth", "class"),
          makeSym("src/NoopDualAuth.java", "check", "method", "NoopDualAuth.check"),
        ],
        type_relations: [
          {
            child_symbol_id: "src/NoopDualAuth.java::NoopDualAuth",
            parent_ref: "DualAuth",
            relation: "implements",
            file_path: "src/NoopDualAuth.java",
            start_line: 1,
          },
        ],
      },
      // 6 unrelated classes all defining `.save()` -> exceeds MAX_AMBIGUOUS_TARGETS (4)
      ...Array.from({ length: 6 }, (_, i) => ({
        file_path: `src/Model${i}.java`,
        symbols: [
          makeSym(`src/Model${i}.java`, `Model${i}`, "class"),
          makeSym(`src/Model${i}.java`, "save", "method", `Model${i}.save`),
        ],
      })),
    ];

    const index = new WorkspaceSymbolIndex({ contributions: contribs });
    const built = index.buildAdapterCallEdges();

    expect(built.edges).toContainEqual(
      expect.objectContaining({
        caller_symbol_id: "src/Service.java::Service.handle",
        callee_symbol_id: "src/Service.java::Service.localHelper",
        confidence: "resolved",
      }),
    );
    expect(built.edges).toContainEqual(
      expect.objectContaining({
        caller_symbol_id: "src/Service.java::Service.handle",
        callee_symbol_id: "src/SingleRepoImpl.java::SingleRepoImpl.find",
        confidence: "heuristic",
      }),
    );
    expect(built.edges).toContainEqual(
      expect.objectContaining({
        caller_symbol_id: "src/Service.java::Service.handle",
        callee_symbol_id: "src/JwtDualAuth.java::JwtDualAuth.check",
        confidence: "ambiguous",
      }),
    );
    expect(built.edges).toContainEqual(
      expect.objectContaining({
        caller_symbol_id: "src/Service.java::Service.handle",
        callee_symbol_id: "src/NoopDualAuth.java::NoopDualAuth.check",
        confidence: "ambiguous",
      }),
    );

    // 6-way `.save()` must NOT emit any Model*.save edges and must be logged in ambiguous_dispatches_skipped
    expect(built.edges.some((e) => e.callee_symbol_id.endsWith(".save"))).toBe(false);
    expect(built.ambiguous_dispatches_skipped).toEqual([
      {
        caller_symbol_id: "src/Service.java::Service.handle",
        src_path: "src/Service.java",
        call_expression: "entity.save",
        start_line: 5,
        candidate_count: 6,
      },
    ]);

    // Guard trace skips `"ambiguous"` edges while flagging crossed_ambiguous_edge; data trace traverses them
    const guardTrace = index.traceFromSymbol("src/Service.java::Service.handle", "guard");
    expect(guardTrace.crossed_ambiguous_edge).toBe(true);
    expect(guardTrace.visited_symbols).toContain("src/SingleRepoImpl.java::SingleRepoImpl.find");
    expect(guardTrace.visited_symbols).not.toContain("src/JwtDualAuth.java::JwtDualAuth.check");

    const dataTrace = index.traceFromSymbol("src/Service.java::Service.handle", "data");
    expect(dataTrace.visited_symbols).toContain("src/JwtDualAuth.java::JwtDualAuth.check");
    expect(dataTrace.visited_symbols).toContain("src/NoopDualAuth.java::NoopDualAuth.check");
  });

  it("enforces MAX_CALL_DEPTH and cycle termination during BFS tracing", () => {
    const chainLength = MAX_CALL_DEPTH + 4;
    const symbols = Array.from({ length: chainLength }, (_, i) =>
      makeSym("src/chain.ts", `fn${i}`, "function"),
    );
    const edges = Array.from({ length: chainLength - 1 }, (_, i) => ({
      caller_symbol_id: `src/chain.ts::fn${i}`,
      callee_symbol_id: `src/chain.ts::fn${i + 1}`,
      src_path: "src/chain.ts",
      dst_path: "src/chain.ts",
      call_expression: `fn${i + 1}`,
      start_line: i + 1,
      start_col: 0,
      confidence: "resolved" as const,
    }));
    // Add cycle back to fn0
    edges.push({
      caller_symbol_id: `src/chain.ts::fn${chainLength - 1}`,
      callee_symbol_id: "src/chain.ts::fn0",
      src_path: "src/chain.ts",
      dst_path: "src/chain.ts",
      call_expression: "fn0",
      start_line: 99,
      start_col: 0,
      confidence: "resolved",
    });

    const index = new WorkspaceSymbolIndex({
      contributions: [{ file_path: "src/chain.ts", symbols, generate_call_edges: false }],
      existing_call_edges: edges,
    });
    const res = index.traceFromSymbol("src/chain.ts::fn0", "data");
    expect(res.hit_depth_limit).toBe(true);
    expect(res.visited_symbols).toContain(`src/chain.ts::fn${MAX_CALL_DEPTH}`);
    expect(res.visited_symbols).not.toContain(`src/chain.ts::fn${MAX_CALL_DEPTH + 1}`);
  });
});

describe("Phase B: Tri-state guard_status in compileCodebaseMap (schema 1.4.0)", () => {
  it("emits resolved, verified_none, dynamic_wrapper_or_middleware, unresolved_import, and global_filter_unparsed for JS/TS routes", async () => {
    const ws = makeTempWorkspace("phase-b-js-tristate-");
    writeFiles(ws, {
      "package.json": JSON.stringify({
        name: "tristate-app",
        dependencies: { next: "15.0.0" },
      }),
      "src/middleware.ts": [
        `export function middleware(req: Request) { return req; }`,
        `export const config = { matcher: ["/api/private/:path*"] };`,
        ``,
      ].join("\n"),
      "src/lib/guards.ts": [
        `export function withAuth(fn: any) { return fn; }`,
        ``,
      ].join("\n"),
      // 1. resolved
      "src/app/api/orders/route.ts": [
        `import { withAuth } from "../../../lib/guards";`,
        `export const POST = withAuth(async (req: Request) => new Response("ok"));`,
        ``,
      ].join("\n"),
      // 2. verified_none (public path NOT matched by /api/private/:path*)
      "src/app/api/public/ping/route.ts": [
        `export async function GET() { return new Response("pong"); }`,
        ``,
      ].join("\n"),
      // 3. global_filter_unparsed (matched by /api/private/:path* in middleware.ts, no handler guard)
      "src/app/api/private/data/route.ts": [
        `export async function GET() { return new Response("data"); }`,
        ``,
      ].join("\n"),
      // 4. dynamic_wrapper_or_middleware (opaque wrapper call)
      "src/app/api/custom/route.ts": [
        `function opaqueWrapper(fn: any) { return fn; }`,
        `export const POST = opaqueWrapper(async () => new Response("custom"));`,
        ``,
      ].join("\n"),
      // 5. unresolved_import wrapper
      "src/app/api/missing/route.ts": [
        `import { missingGuard } from "./does-not-exist";`,
        `export const POST = missingGuard(async () => new Response("x"));`,
        ``,
      ].join("\n"),
    });

    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });
    expect(compiled.map.schema_version).toBe("1.4.0");
    expect(compiled.map.call_graph.every((e) => e.confidence === "resolved" || e.confidence === "heuristic" || e.confidence === "ambiguous")).toBe(true);

    const byPath = new Map(compiled.map.entry_points.map((e) => [e.path, e]));

    expect(byPath.get("/api/orders")?.guard_status).toBe("resolved");
    expect(byPath.get("/api/orders")?.guard_unresolved_reason).toBeUndefined();

    expect(byPath.get("/api/public/ping")?.guard_status).toBe("verified_none");
    expect(byPath.get("/api/public/ping")?.guard_unresolved_reason).toBeUndefined();

    expect(byPath.get("/api/private/data")?.guard_status).toBe("unresolved_dynamic");
    expect(byPath.get("/api/private/data")?.guard_unresolved_reason).toBe("global_filter_unparsed");

    expect(byPath.get("/api/custom")?.guard_status).toBe("unresolved_dynamic");
    expect(byPath.get("/api/custom")?.guard_unresolved_reason).toBe("dynamic_wrapper_or_middleware");

    expect(byPath.get("/api/missing")?.guard_status).toBe("unresolved_dynamic");
    expect(byPath.get("/api/missing")?.guard_unresolved_reason).toBe("unresolved_import");
  });

  it("emits unresolved_dynamic (adapter_guard_pass_pending) on ungraduated non-JS/TS routes without guards, while wiring adapter call_sites + ambiguous_dispatches_skipped", async () => {
    const ws = makeTempWorkspace("phase-b-adapter-pending-");
    writeFiles(ws, {
      "Cargo.toml": `[package]\nname = "pending_app"\nversion = "0.1.0"\n\n[dependencies]\naxum = "0.7"\n`,
      "src/main.rs": [
        `use axum::{routing::get, Router};`,
        `async fn public_ping() {}`,
        `fn build_router() -> Router {`,
        `    Router::new().route("/public", get(public_ping))`,
        `}`,
        ``,
      ].join("\n"),
    });

    const ungraduatedRust: LanguageAdapter = Object.assign(
      Object.create(Object.getPrototypeOf(rustAdapter)),
      rustAdapter,
      { supportsVerifiedNoneGuards: false },
    );
    registerLanguageAdapter(ungraduatedRust);
    let compiled;
    try {
      compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });
    } finally {
      registerLanguageAdapter(rustAdapter);
    }
    const pub = compiled.map.entry_points.find((e) => e.path === "/public");

    expect(pub?.guard_status).toBe("unresolved_dynamic");
    expect(pub?.guard_unresolved_reason).toBe("adapter_guard_pass_pending");
  });
});
