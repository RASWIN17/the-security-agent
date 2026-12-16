import { describe, expect, it } from "vitest";
import { classifyFileScope } from "../src/classifiers/file-scope.js";
import { renderArchitectureMarkdown } from "../src/render/markdown.js";
import { parseEngine1StructuralMap } from "../src/schemas/engine1-input.js";
import { compileSecurityArchitecture } from "../src/binder/target-binder.js";
import { ArchitectureOutputSchema } from "../src/schemas/architecture-output.js";

function makeBaseMap(overrides: Record<string, unknown> = {}) {
  return {
    schema_version: "1.4.0",
    structural_hash: "0".repeat(32),
    resolver_config_hash: "1".repeat(32),
    packages: [{ root_dir: ".", ecosystem: "npm", framework: "nextjs" }],
    files: [],
    skipped_files: [],
    file_edges: [],
    unresolved_imports: [],
    opaque_edges: [],
    entry_points: [],
    next_middlewares: [],
    symbols: [],
    call_graph: [],
    direct_db_operations: [],
    prisma_models: [],
    sql_tables: [],
    sql_policies: [],
    external_sdk_calls: [],
    os_command_calls: [],
    env_vars: [],
    env_vars_dynamic: [],
    lockfile_dependencies: [],
    ...overrides,
  };
}

describe("Phase D — File Scope & Domain Disambiguation + Config Loaders Inventory", () => {
  it("classifies monorepo manifests, AI dotfolders, legacy migrations, and UI scripts cleanly", () => {
    expect(classifyFileScope({ path: "pnpm-workspace.yaml", framework: "nextjs" })).toBe("infra_config");
    expect(classifyFileScope({ path: "ui/pnpm-workspace.yaml", framework: "go_api" })).toBe("infra_config");
    expect(classifyFileScope({ path: "lerna.json", framework: "nextjs" })).toBe("infra_config");
    expect(classifyFileScope({ path: "nx.json", framework: "nextjs" })).toBe("infra_config");
    expect(classifyFileScope({ path: "turbo.json", framework: "nextjs" })).toBe("infra_config");

    expect(classifyFileScope({ path: ".ai/guidelines/laravel/core.md", framework: "laravel" })).toBe("non_runtime");
    expect(classifyFileScope({ path: ".junie/mcp/mcp.json", framework: "laravel" })).toBe("non_runtime");
    expect(classifyFileScope({ path: ".amazonq/rules/security.md", framework: "nextjs" })).toBe("non_runtime");
    expect(classifyFileScope({ path: "db/old_migrations/01_materialize_confidence_order.rb", framework: "rails" })).toBe("non_runtime");
    expect(classifyFileScope({ path: "ui/scripts/check-plugin-i18n-order.js", framework: "go_api" })).toBe("non_runtime");

    // Genuine runtime source code remains runtime
    expect(classifyFileScope({ path: "src/app/api/orders/route.ts", framework: "nextjs" })).toBe("runtime_server");
    expect(classifyFileScope({ path: "src/hooks/useAuth.ts", framework: "nextjs" })).toBe("runtime_client");
  });

  it("assigns web_api_service to generic backend APIs while keeping 0-route static sites content_marketing_static", () => {
    // 0-route static site -> content_marketing_static L1
    const staticLoaded = parseEngine1StructuralMap(
      JSON.stringify(
        makeBaseMap({
          packages: [{ root_dir: ".", ecosystem: "npm", framework: "unknown" }],
          files: [
            { path: "src/app/page.tsx", kind: "code", language: "tsx", directives: ["use client"] },
          ],
        }),
      ),
    );
    const staticOut = compileSecurityArchitecture(staticLoaded);
    expect(staticOut.domain_classification.primary_domain).toBe("content_marketing_static");
    expect(staticOut.domain_classification.assurance_level).toBe("L1");

    // Generic unauthenticated microservice (FastAPI + DB, no auth/PII) -> web_api_service L1
    const unauthApiLoaded = parseEngine1StructuralMap(
      JSON.stringify(
        makeBaseMap({
          packages: [{ root_dir: ".", ecosystem: "pypi", framework: "fastapi" }],
          files: [
            { path: "app/main.py", kind: "code", language: "python", directives: [] },
            { path: "app/routes/items.py", kind: "code", language: "python", directives: [] },
          ],
          entry_points: [
            {
              route_id: "GET /api/v1/items::app/routes/items.py::list_items",
              framework: "fastapi",
              method: "GET",
              path: "/api/v1/items",
              file_path: "app/routes/items.py",
              handler_symbol_id: "app/routes/items.py::list_items",
              guard_status: "verified_none",
              guards: [],
              validators: [],
              middlewares: [],
              body_mode: "none",
              db_reads: ["items"],
              db_writes: [],
              traced_symbols: [],
              has_multipart: false,
              has_realtime: false,
            },
          ],
          sql_tables: [
            {
              name: "items",
              dialect: "postgres",
              file_path: "migrations/001.sql",
              rls_enabled: false,
              columns: [{ name: "id", nullable: false, primary_key: true }],
            },
          ],
        }),
      ),
    );
    const unauthApiOut = compileSecurityArchitecture(unauthApiLoaded);
    expect(unauthApiOut.domain_classification.primary_domain).toBe("web_api_service");
    expect(unauthApiOut.domain_classification.secondary_domains).toEqual([]);
    expect(unauthApiOut.domain_classification.assurance_level).toBe("L1");

    // Authenticated backend REST API (FastAPI + DB + auth) -> web_api_service + L2 floor
    const apiLoaded = parseEngine1StructuralMap(
      JSON.stringify(
        makeBaseMap({
          packages: [{ root_dir: ".", ecosystem: "pypi", framework: "fastapi" }],
          files: [
            { path: "app/main.py", kind: "code", language: "python", directives: [] },
            { path: "app/routes/items.py", kind: "code", language: "python", directives: [] },
          ],
          entry_points: [
            {
              route_id: "GET /api/v1/items::app/routes/items.py::list_items",
              framework: "fastapi",
              method: "GET",
              path: "/api/v1/items",
              file_path: "app/routes/items.py",
              handler_symbol_id: "app/routes/items.py::list_items",
              guard_status: "resolved",
              guards: ["get_current_user"],
              guard_details: [{ name: "get_current_user", guard_source: "inferred", guard_kind: "session" }],
              validators: [],
              middlewares: [],
              body_mode: "none",
              db_reads: ["items", "users"],
              db_writes: [],
              traced_symbols: [],
              has_multipart: false,
              has_realtime: false,
            },
          ],
          sql_tables: [
            {
              name: "users",
              dialect: "postgres",
              file_path: "migrations/001.sql",
              rls_enabled: false,
              columns: [
                { name: "id", nullable: false, primary_key: true },
                { name: "password_hash", nullable: false },
              ],
            },
          ],
        }),
      ),
    );
    const apiOut = compileSecurityArchitecture(apiLoaded);
    expect(apiOut.domain_classification.primary_domain).toBe("web_api_service");
    expect(apiOut.domain_classification.secondary_domains).toEqual([]);
    expect(apiOut.domain_classification.assurance_level).toBe("L2");
    expect(apiOut.domain_classification.escalation_reason).toBe("l2_floor_auth_multitenant_or_pii");

    // Specialized commerce domain still outranks web_api_service and never includes web_api_service as secondary
    const commerceLoaded = parseEngine1StructuralMap(
      JSON.stringify(
        makeBaseMap({
          entry_points: [
            {
              route_id: "POST /api/orders::src/app/api/orders/route.ts::POST",
              framework: "nextjs_app",
              method: "POST",
              path: "/api/orders",
              file_path: "src/app/api/orders/route.ts",
              handler_symbol_id: "src/app/api/orders/route.ts::POST",
              guard_status: "resolved",
              guards: ["requireSession"],
              validators: ["zod"],
              middlewares: [],
              body_mode: "json",
              db_reads: [],
              db_writes: ["orders"],
              traced_symbols: [],
              has_multipart: false,
              has_realtime: false,
            },
          ],
          sql_tables: [
            {
              name: "orders",
              dialect: "postgres",
              file_path: "migrations/001.sql",
              rls_enabled: true,
              columns: [{ name: "order_total", nullable: false }],
            },
          ],
          lockfile_dependencies: [{ name: "stripe", version: "14.0.0", ecosystem: "npm", is_direct: true }],
        }),
      ),
    );
    const commerceOut = compileSecurityArchitecture(commerceLoaded);
    expect(commerceOut.domain_classification.primary_domain).toBe("ecommerce_marketplace");
    expect(commerceOut.domain_classification.secondary_domains).not.toContain("web_api_service");
  });

  it("blocks false domain positives from ordering columns, workspaces, AI dotfolders, TUI prompts, UI hooks, and @playwright/mcp", () => {
    const noisyLoaded = parseEngine1StructuralMap(
      JSON.stringify(
        makeBaseMap({
          packages: [{ root_dir: ".", ecosystem: "go", framework: "go_api" }],
          files: [
            { path: "ui/pnpm-workspace.yaml", kind: "config", language: null, directives: [] },
            { path: ".ai/guidelines/agent.md", kind: "config", language: null, directives: [] },
            { path: ".junie/mcp/mcp.json", kind: "config", language: null, directives: [] },
            { path: "app/Enums/SmartPlaylistOrder.php", kind: "code", language: "php", directives: [] },
            { path: "db/old_migrations/01_materialize_confidence_order.rb", kind: "code", language: "ruby", directives: [] },
            { path: "ui/scripts/check-plugin-i18n-order.js", kind: "code", language: "javascript", directives: [] },
            { path: "ui/src/hooks/usePrompt/index.tsx", kind: "code", language: "tsx", directives: ["use client"] },
            { path: "app/javascript/components/UnverifiedLinkPrompt.vue", kind: "code", language: "javascript", directives: [] },
            { path: "internal/api/items.go", kind: "code", language: "go", directives: [] },
          ],
          sql_tables: [
            {
              name: "playlists",
              dialect: "postgres",
              file_path: "migrations/001.sql",
              rls_enabled: false,
              columns: [
                { name: "order", nullable: false },
                { name: "sort_order", nullable: false },
                { name: "assignment_order", nullable: false },
              ],
            },
          ],
          lockfile_dependencies: [
            { name: "@playwright/mcp", version: "0.0.10", ecosystem: "npm", is_direct: true },
            { name: "laravel/prompts", version: "0.3.0", ecosystem: "composer", is_direct: true },
            { name: "github.com/spf13/viper", version: "1.19.0", ecosystem: "go", is_direct: true },
          ],
          entry_points: [
            {
              route_id: "GET /api/items::internal/api/items.go::GetItems",
              framework: "gin",
              method: "GET",
              path: "/api/items",
              file_path: "internal/api/items.go",
              handler_symbol_id: "internal/api/items.go::GetItems",
              guard_status: "verified_none",
              guards: [],
              validators: [],
              middlewares: [],
              body_mode: "none",
              db_reads: ["playlists"],
              db_writes: [],
              traced_symbols: [],
              has_multipart: false,
              has_realtime: false,
            },
          ],
        }),
      ),
    );

    const out = compileSecurityArchitecture(noisyLoaded);
    expect(out.domain_classification.primary_domain).toBe("web_api_service");
    expect(out.domain_classification.secondary_domains).toEqual([]);
    const matchedTerms = out.domain_classification.matched_signals.map(
      (s) => `${s.domain}:${s.group}`,
    );
    expect(matchedTerms).not.toContain("ecommerce_marketplace:order");
    expect(matchedTerms).not.toContain("saas_b2b:workspace");
    expect(matchedTerms).not.toContain("ai_agent:mcp");
    expect(matchedTerms).not.toContain("ai_agent:prompt");
  });

  it("passes sanitized config_loaders[] through cleanly and renders Section 9 without influencing domain scores", () => {
    const loaded = parseEngine1StructuralMap(
      JSON.stringify(
        makeBaseMap({
          packages: [{ root_dir: ".", ecosystem: "cargo", framework: "axum" }],
          files: [
            { path: "Cargo.toml", kind: "config", language: null, directives: [] },
            { path: "src/config.rs", kind: "code", language: "rust", directives: [] },
            { path: "tests/cfg_test.rs", kind: "code", language: "rust", directives: [], non_runtime: true },
          ],
          lockfile_dependencies: [
            { name: "clap", version: "4.5.0", ecosystem: "cargo", is_direct: true },
            { name: "figment", version: "0.10.19", ecosystem: "cargo", is_direct: true },
          ],
          config_loaders: [
            {
              loader: "figment",
              ecosystem: "cargo",
              file_path: "src/config.rs",
              start_line: 12,
              detection_source: "code_pattern",
              binding_target: "AppConfig",
            },
            {
              loader: "clap",
              ecosystem: "cargo",
              file_path: "Cargo.toml",
              start_line: 7,
              detection_source: "dependency",
            },
            {
              loader: "clap",
              ecosystem: "cargo",
              file_path: "tests/cfg_test.rs",
              start_line: 3,
              detection_source: "code_pattern",
            },
          ],
          entry_points: [
            {
              route_id: "GET /v1/health::src/config.rs::health",
              framework: "axum",
              method: "GET",
              path: "/v1/health",
              file_path: "src/config.rs",
              handler_symbol_id: "src/config.rs::health",
              guard_status: "verified_none",
              guards: [],
              validators: [],
              middlewares: [],
              body_mode: "none",
              db_reads: [],
              db_writes: [],
              traced_symbols: [],
              has_multipart: false,
              has_realtime: false,
            },
          ],
        }),
      ),
    );

    const out = compileSecurityArchitecture(loaded);
    expect(ArchitectureOutputSchema.safeParse(out).success).toBe(true);
    expect(out.domain_classification.primary_domain).toBe("web_api_service");
    expect(out.config_loaders).toBeDefined();
    expect(out.config_loaders?.length).toBe(2);
    expect(out.config_loaders?.some((l) => l.file_path.startsWith("tests/"))).toBe(false);

    const md = renderArchitectureMarkdown(out);
    expect(md).toContain("## 9. Config & Environment Loaders Inventory (2)");
    expect(md).toContain("`figment`");
    expect(md).toContain("`clap`");
  });
});
