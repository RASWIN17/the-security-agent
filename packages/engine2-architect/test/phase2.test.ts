import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ALL_CATEGORY_IDS,
  canonicalizeIdentifier,
  classifyFileScope,
  classifyRouteAuth,
  detectFeatures,
  loadEngine1StructuralMap,
  matchesPackagePattern,
  normalizePackageName,
  resolveFrameworkForFile,
  singularizeWord,
  type ClassifyFileScopeInput,
  type Engine1StructuralMap,
  type FileScope,
  type RouteAuthClass,
} from "../src/index.js";

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const sampleFixturePath = path.join(currentDir, "fixtures", "sample-structural-map.json");

function makeMinimalMap(
  overrides: Partial<Engine1StructuralMap> = {},
): Engine1StructuralMap {
  return {
    schema_version: "1.1.0",
    packages: [],
    files: [],
    skipped_files: [],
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
    lockfile_dependencies: [],
    ...overrides,
  };
}

describe("Phase 2.1 — Shared Canonicalizer, Irregular Singularizer & Package Normalizer", () => {
  it("singularizes all required irregular plurals before generic -ies/-s stripping", () => {
    const expected: Record<string, string> = {
      diagnoses: "diagnosis",
      analyses: "analysis",
      indices: "index",
      matrices: "matrix",
      people: "person",
      children: "child",
      entries: "entry",
      categories: "category",
      currencies: "currency",
      policies: "policy",
      beneficiaries: "beneficiary",
      pharmacies: "pharmacy",
      allergies: "allergy",
      therapies: "therapy",
      surgeries: "surgery",
    };

    for (const [plural, singular] of Object.entries(expected)) {
      expect(singularizeWord(plural), plural).toBe(singular);
    }
    expect(singularizeWord("patients")).toBe("patient");
    expect(singularizeWord("prescriptions")).toBe("prescription");
    expect(singularizeWord("status")).toBe("status");
  });

  it("splits delimiters & camelCase/PascalCase and emits exact, single-word, and 2/3-word n-grams", () => {
    const t1 = canonicalizeIdentifier("patientDiagnoses");
    expect(t1.words.has("patient")).toBe(true);
    expect(t1.words.has("diagnosis")).toBe(true);
    expect(t1.ngrams.has("patient_diagnosis")).toBe(true);

    const t2 = canonicalizeIdentifier("date_of_birth");
    expect(t2.ngrams.has("date_of_birth")).toBe(true);
    expect(t2.all.has("date_of_birth")).toBe(true);

    const t3 = canonicalizeIdentifier("ledger_entries");
    expect(t3.all.has("ledger_entry")).toBe(true);

    const t4 = canonicalizeIdentifier("github.com/google/wire");
    expect(t4.all.has("wire")).toBe(true);
    expect(t4.all.has("wire_transfer")).toBe(false);
  });

  it("normalizes PyPI package names per PEP 503 and matches trailing '*' prefix patterns", () => {
    expect(normalizePackageName("pypi", "PyJWT")).toBe("pyjwt");
    expect(normalizePackageName("pypi", "django_allauth")).toBe("django-allauth");
    expect(normalizePackageName("pypi", "zope.interface")).toBe("zope-interface");

    expect(matchesPackagePattern("pypi", "PyJWT", "pyjwt")).toBe(true);
    expect(matchesPackagePattern("pypi", "paddle_billing", "paddle-billing")).toBe(true);
    expect(matchesPackagePattern("pypi", "paddlepaddle", "paddle-*")).toBe(false);
    expect(matchesPackagePattern("pypi", "PaddleOCR", "paddle-*")).toBe(false);
    expect(matchesPackagePattern("go", "github.com/stripe/stripe-go/v79", "github.com/stripe/stripe-go*")).toBe(true);
    expect(matchesPackagePattern("nuget", "Stripe.net", "stripe.net")).toBe(true);
  });
});

describe("Phase 2.2 — File-Scope Classifier (All 45 Probes Verbatim)", () => {
  const probes: Array<{
    id: number;
    input: ClassifyFileScopeInput;
    expected: FileScope;
  }> = [
    // 1–6 (infra_config)
    { id: 1, input: { path: "package.json" }, expected: "infra_config" },
    { id: 2, input: { path: "go.mod" }, expected: "infra_config" },
    { id: 3, input: { path: "pom.xml" }, expected: "infra_config" },
    { id: 4, input: { path: "composer.lock" }, expected: "infra_config" },
    { id: 5, input: { path: "Dockerfile" }, expected: "infra_config" },
    { id: 6, input: { path: ".github/workflows/ci.yml" }, expected: "infra_config" },

    // 7–16 (Java/C#/PHP case-sensitive)
    { id: 7, input: { path: "src/main/java/com/bank/Deposit.java" }, expected: "runtime_server" },
    { id: 8, input: { path: "Credit.java" }, expected: "runtime_server" },
    { id: 9, input: { path: "Audit.java" }, expected: "runtime_server" },
    { id: 10, input: { path: "src/test/java/com/bank/DepositTest.java" }, expected: "non_runtime" },
    { id: 11, input: { path: "DepositIT.java" }, expected: "non_runtime" },
    { id: 12, input: { path: "Controllers/Contest.cs" }, expected: "runtime_server" },
    { id: 13, input: { path: "Controllers/Attest.cs" }, expected: "runtime_server" },
    { id: 14, input: { path: "Tests/ContestTests.cs" }, expected: "non_runtime" },
    { id: 15, input: { path: "app/Models/Contest.php" }, expected: "runtime_server" },
    { id: 16, input: { path: "tests/Feature/ContestTest.php" }, expected: "non_runtime" },

    // 17–22 (Unanchored tests & Python)
    { id: 17, input: { path: "backend/tests/test_auth.py" }, expected: "non_runtime" },
    { id: 18, input: { path: "backend/app/tests/api/test_login.py" }, expected: "non_runtime" },
    { id: 19, input: { path: "backend/conftest.py" }, expected: "non_runtime" },
    { id: 20, input: { path: "src/tests/helpers.ts" }, expected: "non_runtime" },
    { id: 21, input: { path: "server/test/utils.ts" }, expected: "non_runtime" },
    { id: 22, input: { path: "test/helpers.ts" }, expected: "non_runtime" },

    // 23–28 (Root-anchored & API exemptions)
    { id: 23, input: { path: "src/lib/audit/logger.ts" }, expected: "runtime_server" },
    { id: 24, input: { path: "src/app/api/docs/route.ts" }, expected: "runtime_server" },
    { id: 25, input: { path: "src/app/api/migrations/route.ts" }, expected: "runtime_server" },
    { id: 26, input: { path: "src/app/api/spec/route.ts" }, expected: "runtime_server" },
    { id: 27, input: { path: "src/app/api/tests/route.ts" }, expected: "runtime_server" },
    { id: 28, input: { path: "src/app/api/users/route.test.ts" }, expected: "non_runtime" },

    // 29–32 (e2e/cypress/mocks/services)
    { id: 29, input: { path: "e2e/login.ts" }, expected: "non_runtime" },
    { id: 30, input: { path: "cypress/support/commands.ts" }, expected: "non_runtime" },
    { id: 31, input: { path: "src/__mocks__/stripe.ts" }, expected: "non_runtime" },
    { id: 32, input: { path: "services/billing/migrations/001_init.sql" }, expected: "non_runtime" },

    // 33–37 (Templates -> runtime_client)
    { id: 33, input: { path: "resources/views/orders/show.blade.php" }, expected: "runtime_client" },
    { id: 34, input: { path: "app/views/orders/show.html.erb" }, expected: "runtime_client" },
    { id: 35, input: { path: "Views/Home/Index.cshtml" }, expected: "runtime_client" },
    { id: 36, input: { path: "src/main/resources/templates/index.html" }, expected: "runtime_client" },
    { id: 37, input: { path: "app/templates/dashboard.html" }, expected: "runtime_client" },

    // 38–45 (Next.js & SPA server overrides)
    { id: 38, input: { path: "src/components/CheckoutForm.tsx", framework: "nextjs", directives: [] }, expected: "runtime_client" },
    { id: 39, input: { path: "src/hooks/useAuth.ts", framework: "nextjs", directives: [] }, expected: "runtime_client" },
    { id: 40, input: { path: "src/components/ServerAction.tsx", framework: "nextjs", directives: ["use server"] }, expected: "runtime_server" },
    { id: 41, input: { path: "src/App.tsx", framework: "vite_spa" }, expected: "runtime_client" },
    { id: 42, input: { path: "supabase/functions/send-email/index.ts", framework: "vite_spa" }, expected: "runtime_server" },
    { id: 43, input: { path: "netlify/functions/checkout.ts", framework: "vite_spa" }, expected: "runtime_server" },
    { id: 44, input: { path: "api/health.ts", framework: "vite_spa" }, expected: "runtime_server" },
    { id: 45, input: { path: "server/index.ts", framework: "cra_spa" }, expected: "runtime_server" },
  ];

  it("passes all 45 verbatim file-scope probes", () => {
    expect(probes).toHaveLength(45);
    for (const probe of probes) {
      expect(
        classifyFileScope(probe.input),
        `Probe #${probe.id}: ${probe.input.path}`,
      ).toBe(probe.expected);
    }
  });

  it("resolves per-package framework accurately in monorepos and normalizes ./ without stripping dotfiles", () => {
    const pkgs = [
      { root_dir: ".", framework: "unknown" as const },
      { root_dir: "apps/web", framework: "nextjs" as const },
      { root_dir: "apps/spa", framework: "vite_spa" as const },
    ];
    expect(resolveFrameworkForFile("apps/web/src/components/Nav.tsx", pkgs)).toBe("nextjs");
    expect(resolveFrameworkForFile("apps/spa/src/App.tsx", pkgs)).toBe("vite_spa");
    expect(classifyFileScope({ path: "./.github/workflows/deploy.yml" })).toBe("infra_config");
    expect(classifyFileScope({ path: "vite.config.ts" })).toBe("non_runtime");
  });

  it("passes non_runtime polish regression probes (AI/IDE dotfolders, meta dotfiles, static assets, workspace dirs) while preserving infra_config, templates, and API routes", () => {
    // Must remain infra_config / runtime_client / runtime_server
    expect(classifyFileScope({ path: "requirements.txt" })).toBe("infra_config");
    expect(classifyFileScope({ path: ".github/workflows/ci.yml" })).toBe("infra_config");
    expect(classifyFileScope({ path: "app/templates/dashboard.html" })).toBe("runtime_client");
    expect(classifyFileScope({ path: "src/app/api/docs/route.ts" })).toBe("runtime_server");

    // All non_runtime regression probes
    const nonRuntimeProbes = [
      ".agents/skills/stripe/DESIGN.md",
      ".agents/skills/swift.svg",
      ".cursor/rules/billing.mdc",
      ".claude/commands/deploy.md",
      ".vscode/settings.json",
      "CLAUDE.md",
      ".cursorrules",
      "public/icons/ui-shopping-cart.svg",
      "static/fonts/inter.woff2",
      "examples/stripe-demo/index.ts",
      "dist/server.js",
    ];

    for (const p of nonRuntimeProbes) {
      expect(classifyFileScope({ path: p, framework: "nextjs" }), p).toBe("non_runtime");
    }
  });

  it("classifies strictly root-anchored audit/ and scratch/ as non_runtime without touching nested or hyphenated app audit paths", () => {
    expect(
      classifyFileScope({
        path: "audit/outcome1/data/parked-corpus/p4d_26_Shopify_402_Expired.html",
        framework: "nextjs",
      }),
    ).toBe("non_runtime");
    expect(classifyFileScope({ path: "scratch/probe.ts", framework: "nextjs" })).toBe(
      "non_runtime",
    );

    // Must NOT become non_runtime
    expect(
      classifyFileScope({ path: "src/lib/audit/logger.ts", framework: "nextjs" }),
    ).toBe("runtime_server");
    expect(
      classifyFileScope({ path: "src/app/api/audit/route.ts", framework: "nextjs" }),
    ).toBe("runtime_server");
    expect(
      classifyFileScope({ path: "app/audit/page.tsx", framework: "nextjs" }),
    ).toBe("runtime_server");
    expect(
      classifyFileScope({
        path: "app/audit/page.tsx",
        framework: "nextjs",
        directives: ["use client"],
      }),
    ).toBe("runtime_client");
    expect(
      classifyFileScope({ path: "packages/api/src/audit/index.ts", framework: "express" }),
    ).toBe("runtime_server");
    expect(
      classifyFileScope({ path: "audit-logs/service.ts", framework: "express" }),
    ).toBe("runtime_server");
  });
});

describe("Phase 2.3 — Route Auth Classifier (All 43 Probes Verbatim + Addendum)", () => {
  const probes: Array<{
    id: number;
    method: string;
    path: string;
    expectedClass: RouteAuthClass;
    expectedNorm?: string;
  }> = [
    // 1–3 (Hard floor)
    { id: 1, method: "DELETE", path: "/api/developer/webhooks/[id]", expectedClass: "session_protected_required" },
    { id: 2, method: "PUT", path: "/api/health", expectedClass: "session_protected_required" },
    { id: 3, method: "PATCH", path: "/api/users/login", expectedClass: "session_protected_required" },

    // 4–8 (ANY by path)
    { id: 4, method: "ANY", path: "/api/health", expectedClass: "public_unauthenticated" },
    { id: 5, method: "ANY", path: "/graphql", expectedClass: "graphql_endpoint" },
    { id: 6, method: "ANY", path: "/api/webhooks/stripe", expectedClass: "public_webhook_signature_required" },
    { id: 7, method: "ANY", path: "/api/auth/[...nextauth]", expectedClass: "public_auth_endpoint" },
    { id: 8, method: "ANY", path: "/api/orders", expectedClass: "session_protected_required" },

    // 9–10 (Whole-segment strip)
    { id: 9, method: "GET", path: "/api-keys", expectedClass: "session_protected_required", expectedNorm: "/api-keys" },
    { id: 10, method: "GET", path: "/v1beta/models", expectedClass: "session_protected_required", expectedNorm: "/v1beta/models" },

    // 11–13 (Auth namespace safety)
    { id: 11, method: "POST", path: "/auth/change-password", expectedClass: "session_protected_required" },
    { id: 12, method: "POST", path: "/auth/mfa/disable", expectedClass: "session_protected_required" },
    { id: 13, method: "GET", path: "/auth/me", expectedClass: "session_protected_required" },

    // 14–16 (Django/user login vs admin)
    { id: 14, method: "POST", path: "/accounts/login", expectedClass: "public_auth_endpoint" },
    { id: 15, method: "POST", path: "/user/login", expectedClass: "public_auth_endpoint" },
    { id: 16, method: "POST", path: "/api/admin/users/[id]/reset-password", expectedClass: "session_protected_required" },

    // 17–26 (Webhook precision)
    { id: 17, method: "GET", path: "/webhooks", expectedClass: "session_protected_required" },
    { id: 18, method: "POST", path: "/webhooks", expectedClass: "session_protected_required" },
    { id: 19, method: "POST", path: "/api/webhooks/test", expectedClass: "session_protected_required" },
    { id: 20, method: "POST", path: "/api/user/webhook", expectedClass: "session_protected_required" },
    { id: 21, method: "POST", path: "/api/webhooks/stripe", expectedClass: "public_webhook_signature_required" },
    { id: 22, method: "POST", path: "/webhooks/github", expectedClass: "public_webhook_signature_required" },
    { id: 23, method: "POST", path: "/stripe/webhook", expectedClass: "public_webhook_signature_required" },
    { id: 24, method: "POST", path: "/clerk/webhook", expectedClass: "public_webhook_signature_required" },
    { id: 25, method: "POST", path: "/payments/webhook", expectedClass: "public_webhook_signature_required" },
    { id: 26, method: "POST", path: "/billing/webhook", expectedClass: "public_webhook_signature_required" },

    // 27–33 (Protected lookalikes)
    { id: 27, method: "GET", path: "/api/products/[id]/orders", expectedClass: "session_protected_required" },
    { id: 28, method: "GET", path: "/api/docs/[id]", expectedClass: "session_protected_required" },
    { id: 29, method: "GET", path: "/api/posts/[id]", expectedClass: "session_protected_required" },
    { id: 30, method: "POST", path: "/api/confirm", expectedClass: "session_protected_required" },
    { id: 31, method: "POST", path: "/api/devices/register", expectedClass: "session_protected_required" },
    { id: 32, method: "POST", path: "/api/status", expectedClass: "session_protected_required" },
    { id: 33, method: "GET", path: "/api/admin/health", expectedClass: "session_protected_required" },

    // 34–37 (Public unauth)
    { id: 34, method: "GET", path: "/api/health", expectedClass: "public_unauthenticated" },
    { id: 35, method: "GET", path: "/api/v1/healthz", expectedClass: "public_unauthenticated" },
    { id: 36, method: "GET", path: "/.well-known/jwks.json", expectedClass: "public_unauthenticated" },
    { id: 37, method: "GET", path: "/api/status", expectedClass: "public_unauthenticated" },

    // 38–43 (Public auth)
    { id: 38, method: "POST", path: "/api/users/login", expectedClass: "public_auth_endpoint" },
    { id: 39, method: "POST", path: "/api/v1/users/signup", expectedClass: "public_auth_endpoint" },
    { id: 40, method: "GET", path: "/api/auth/[...nextauth]", expectedClass: "public_auth_endpoint" },
    { id: 41, method: "GET", path: "/auth/confirm", expectedClass: "public_auth_endpoint" },
    { id: 42, method: "POST", path: "/api/v1/login/access-token", expectedClass: "public_auth_endpoint" },
    { id: 43, method: "POST", path: "/api/forgot-password", expectedClass: "public_auth_endpoint" },
  ];

  it("passes all 43 verbatim route-auth probes", () => {
    expect(probes).toHaveLength(43);
    for (const probe of probes) {
      const res = classifyRouteAuth(probe.method, probe.path);
      expect(
        res.auth_class,
        `Probe #${probe.id}: ${probe.method} ${probe.path} (norm=${res.normalized_path})`,
      ).toBe(probe.expectedClass);
      if (probe.expectedNorm !== undefined) {
        expect(res.normalized_path, `Probe #${probe.id} normalized_path`).toBe(probe.expectedNorm);
      }
    }
  });

  it("treats Section 2.3 Addendum paths (/auth/resend-confirmation, /auth/oauth/{provider}/callback, /auth/oauth2/{provider}/callback) as public_auth_endpoint", () => {
    expect(classifyRouteAuth("POST", "/api/auth/resend-confirmation").auth_class).toBe(
      "public_auth_endpoint",
    );
    expect(classifyRouteAuth("GET", "/api/auth/oauth/google/callback").auth_class).toBe(
      "public_auth_endpoint",
    );
    expect(classifyRouteAuth("GET", "/api/auth/oauth2/github/callback").auth_class).toBe(
      "public_auth_endpoint",
    );
    // Mutations still obey the hard floor even on addendum paths
    expect(classifyRouteAuth("DELETE", "/api/auth/resend-confirmation").auth_class).toBe(
      "session_protected_required",
    );

    // Resend verification / confirmation / verify routes
    expect(classifyRouteAuth("POST", "/api/auth/resend-verification").auth_class).toBe(
      "public_auth_endpoint",
    );
    expect(classifyRouteAuth("POST", "/resend-verification").auth_class).toBe(
      "public_auth_endpoint",
    );
    expect(classifyRouteAuth("POST", "/resend-confirmation").auth_class).toBe(
      "public_auth_endpoint",
    );
    expect(classifyRouteAuth("POST", "/api/auth/resend-verify").auth_class).toBe(
      "public_auth_endpoint",
    );
    // Negative probes: protected auth routes stay session_protected_required
    expect(classifyRouteAuth("GET", "/api/auth/me").auth_class).toBe(
      "session_protected_required",
    );
    expect(classifyRouteAuth("POST", "/api/auth/change-password").auth_class).toBe(
      "session_protected_required",
    );
  });
});

describe("Phase 2.4 — Multi-Language Feature Detector (U1–U3, F1–F15) & Blind-Spot Warnings", () => {
  it("activates F3_PAYMENTS_BILLING across Composer, Go, Maven, NuGet, and Cargo direct packages", () => {
    const paymentPackages = [
      { ecosystem: "composer" as const, name: "stripe/stripe-php", version: "15.0.0" },
      { ecosystem: "go" as const, name: "github.com/stripe/stripe-go/v79", version: "79.0.0" },
      { ecosystem: "maven" as const, name: "com.stripe:stripe-java", version: "26.0.0" },
      { ecosystem: "nuget" as const, name: "Stripe.net", version: "45.0.0" },
      { ecosystem: "cargo" as const, name: "async-stripe", version: "0.38.0" },
    ];

    for (const dep of paymentPackages) {
      const map = makeMinimalMap({
        lockfile_dependencies: [{ ...dep, is_direct: true }],
      });
      const res = detectFeatures(map);
      expect(
        res.active_categories,
        `${dep.ecosystem}:${dep.name} must activate F3`,
      ).toContain("F3_PAYMENTS_BILLING");
    }
  });

  it("does NOT activate F3_PAYMENTS_BILLING for pypi:paddlepaddle or pypi:PaddleOCR (while pypi:paddle-billing does)", () => {
    const mlMap = makeMinimalMap({
      lockfile_dependencies: [
        { ecosystem: "pypi", name: "paddlepaddle", version: "2.6.0", is_direct: true },
        { ecosystem: "pypi", name: "PaddleOCR", version: "2.7.0", is_direct: true },
      ],
    });
    const mlRes = detectFeatures(mlMap);
    expect(mlRes.active_categories).not.toContain("F3_PAYMENTS_BILLING");
    expect(mlRes.excluded_categories.some((e) => e.category === "F3_PAYMENTS_BILLING")).toBe(true);

    const billingMap = makeMinimalMap({
      lockfile_dependencies: [
        { ecosystem: "pypi", name: "paddle-billing", version: "1.0.0", is_direct: true },
      ],
    });
    expect(detectFeatures(billingMap).active_categories).toContain("F3_PAYMENTS_BILLING");
  });

  it("does NOT activate F4_FILE_UPLOAD_STORAGE for transitive npm:busboy (is_direct: false)", () => {
    const transitiveMap = makeMinimalMap({
      lockfile_dependencies: [
        { ecosystem: "npm", name: "busboy", version: "1.6.0", is_direct: false },
      ],
    });
    expect(detectFeatures(transitiveMap).active_categories).not.toContain(
      "F4_FILE_UPLOAD_STORAGE",
    );

    const directMap = makeMinimalMap({
      lockfile_dependencies: [
        { ecosystem: "npm", name: "busboy", version: "1.6.0", is_direct: true },
      ],
    });
    expect(detectFeatures(directMap).active_categories).toContain(
      "F4_FILE_UPLOAD_STORAGE",
    );
  });

  it("does NOT activate F13_LOGGING_AUDIT_ERRORS or F5_OUTBOUND_HTTP_SSRF on an infra_config-only repo", () => {
    const infraOnly = makeMinimalMap({
      files: [
        { path: "package.json", directives: [], has_multipart: false, has_realtime: false },
        { path: "Dockerfile", directives: [], has_multipart: false, has_realtime: false },
        { path: ".github/workflows/ci.yml", directives: [], has_multipart: false, has_realtime: false },
      ],
      lockfile_dependencies: [
        { ecosystem: "npm", name: "axios", version: "1.7.0", is_direct: true },
      ],
      external_sdk_calls: [
        {
          provider: "http",
          sdk_package: "fetch",
          call_expression: "fetch",
          file_path: ".github/workflows/ci.yml",
        },
      ],
    });

    const res = detectFeatures(infraOnly);
    expect(res.active_categories).not.toContain("F13_LOGGING_AUDIT_ERRORS");
    expect(res.active_categories).not.toContain("F5_OUTBOUND_HTTP_SSRF");
    expect(res.active_categories).not.toContain("U1_ACCESS_CONTROL");
    expect(res.active_categories).toContain("U2_INPUT_VALIDATION_INJECTION");
    expect(res.active_categories).toContain("U3_TRANSPORT_HEADERS_CONFIG");
    expect(res.active_categories).toContain("F11_SUPPLY_CHAIN_DEPS");
    expect(res.active_categories.length + res.excluded_categories.length).toBe(
      ALL_CATEGORY_IDS.length,
    );
  });

  it("activates F5_OUTBOUND_HTTP_SSRF only for runtime_server files, not runtime_client SPA fetch calls", () => {
    const spaClientFetch = makeMinimalMap({
      packages: [{ root_dir: ".", ecosystem: "npm", framework: "vite_spa" }],
      files: [
        { path: "src/App.tsx", directives: [], has_multipart: false, has_realtime: false },
      ],
      external_sdk_calls: [
        {
          provider: "http",
          sdk_package: "fetch",
          call_expression: "fetch",
          file_path: "src/App.tsx",
        },
      ],
    });
    const spaRes = detectFeatures(spaClientFetch);
    expect(spaRes.active_categories).not.toContain("F5_OUTBOUND_HTTP_SSRF");
    expect(spaRes.active_categories).toContain("F15_FRONTEND_TEMPLATES");

    const serverFetch = makeMinimalMap({
      packages: [{ root_dir: ".", ecosystem: "npm", framework: "vite_spa" }],
      files: [
        { path: "api/proxy.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      external_sdk_calls: [
        {
          provider: "http",
          sdk_package: "fetch",
          call_expression: "fetch",
          file_path: "api/proxy.ts",
        },
      ],
    });
    expect(detectFeatures(serverFetch).active_categories).toContain("F5_OUTBOUND_HTTP_SSRF");
  });

  it("partitions all 18 categories and surfaces all 4 Engine 1 static blind spots on the grounded sample fixture", () => {
    const { map } = loadEngine1StructuralMap(sampleFixturePath);
    const res = detectFeatures(map);

    expect(res.active_categories.length + res.excluded_categories.length).toBe(18);
    expect(res.active_categories).toEqual(
      expect.arrayContaining([
        "U1_ACCESS_CONTROL",
        "U2_INPUT_VALIDATION_INJECTION",
        "U3_TRANSPORT_HEADERS_CONFIG",
        "F1_AUTH_SESSIONS",
        "F2_DATABASE_SQL_ORM",
        "F3_PAYMENTS_BILLING",
        "F5_OUTBOUND_HTTP_SSRF",
        "F7_PUBLIC_API_GRAPHQL",
        "F8_SECRETS_ENV_CONFIG",
        "F9_MULTITENANCY_RBAC",
        "F10_WEBHOOKS_ASYNC",
        "F11_SUPPLY_CHAIN_DEPS",
        "F13_LOGGING_AUDIT_ERRORS",
        "F15_FRONTEND_TEMPLATES",
      ]),
    );
    expect(res.active_categories).not.toContain("F4_FILE_UPLOAD_STORAGE");
    expect(res.active_categories).not.toContain("F6_AI_LLM_AGENTS");
    expect(res.active_categories).not.toContain("F12_CRYPTO_PII");
    expect(res.active_categories).not.toContain("F14_REALTIME_STREAMING");

    const warningCodes = new Set(res.unmapped_surface_warnings.map((w) => w.code));
    expect(warningCodes).toEqual(
      new Set([
        "DYNAMIC_ENV_LOOKUP",
        "OPAQUE_DYNAMIC_EDGE",
        "UNRESOLVED_IMPORT",
      ]),
    );
    expect(res.non_runtime_summary).toEqual({ public: 1 });
  });

  it("activates F4 (multipart), F6 (AI env), F9 (RLS), F12 (PII column), and F14 (realtime) from grounded Engine 1 signals", () => {
    const multiSignal = makeMinimalMap({
      files: [
        { path: "src/upload.ts", directives: [], has_multipart: true, has_realtime: false },
        { path: "src/stream.ts", directives: [], has_multipart: false, has_realtime: true },
      ],
      sql_tables: [
        {
          name: "profiles",
          columns: [{ name: "date_of_birth" }],
          rls_enabled: true,
          rls_forced: false,
        },
      ],
      env_vars: [
        {
          name: "OPENAI_API_KEY",
          sources: [
            { file_path: "src/stream.ts", kind: "code", start_line: 3 },
            { file_path: ".env", kind: "dotenv" },
          ],
        },
      ],
    });

    const res = detectFeatures(multiSignal);
    expect(res.active_categories).toContain("F4_FILE_UPLOAD_STORAGE");
    expect(res.active_categories).toContain("F6_AI_LLM_AGENTS");
    expect(res.active_categories).toContain("F9_MULTITENANCY_RBAC");
    expect(res.active_categories).toContain("F12_CRYPTO_PII");
    expect(res.active_categories).toContain("F14_REALTIME_STREAMING");
  });

  it("activates F12_CRYPTO_PII on encrypted SQL columns, camelCase Prisma fields, and runtime encryption env vars while rejecting negative probes", () => {
    // Positive 1: SQL snake_case encrypted column
    const sqlEnc = makeMinimalMap({
      sql_tables: [
        {
          name: "agent_email_connections",
          columns: [{ name: "encrypted_refresh_token" }],
          rls_enabled: false,
          rls_forced: false,
        },
      ],
    });
    expect(detectFeatures(sqlEnc).active_categories).toContain("F12_CRYPTO_PII");

    // Positive 2: Prisma camelCase encrypted field
    const prismaEnc = makeMinimalMap({
      prisma_models: [
        {
          name: "AgentEmailConnection",
          fields: [{ name: "encryptedRefreshToken", type: "String" }],
        },
      ],
    });
    expect(detectFeatures(prismaEnc).active_categories).toContain("F12_CRYPTO_PII");

    // Positive 3: Runtime code env vars (TOKEN_ENCRYPTION_KEY, bare ENCRYPTION_KEY, DATA_MASTER_KEY)
    for (const envName of ["TOKEN_ENCRYPTION_KEY", "ENCRYPTION_KEY", "DATA_MASTER_KEY"]) {
      const envMap = makeMinimalMap({
        files: [
          { path: "src/lib/crypto.ts", directives: [], has_multipart: false, has_realtime: false },
        ],
        env_vars: [
          {
            name: envName,
            sources: [{ file_path: "src/lib/crypto.ts", kind: "code", start_line: 4 }],
          },
        ],
      });
      expect(detectFeatures(envMap).active_categories, envName).toContain("F12_CRYPTO_PII");
    }

    // Negative 1: password_hash alone must NOT activate F12_CRYPTO_PII
    const pwHashOnly = makeMinimalMap({
      sql_tables: [
        {
          name: "users",
          columns: [{ name: "password_hash" }, { name: "password_salt" }, { name: "token" }],
          rls_enabled: false,
          rls_forced: false,
        },
      ],
    });
    expect(detectFeatures(pwHashOnly).active_categories).not.toContain("F12_CRYPTO_PII");

    // Negative 2: RAILS_MASTER_KEY and STRIPE_HMAC_SECRET in runtime code must NOT activate F12_CRYPTO_PII
    for (const envName of ["RAILS_MASTER_KEY", "STRIPE_HMAC_SECRET"]) {
      const negEnv = makeMinimalMap({
        files: [
          { path: "src/lib/config.ts", directives: [], has_multipart: false, has_realtime: false },
        ],
        env_vars: [
          {
            name: envName,
            sources: [{ file_path: "src/lib/config.ts", kind: "code", start_line: 2 }],
          },
        ],
      });
      expect(detectFeatures(negEnv).active_categories, envName).not.toContain("F12_CRYPTO_PII");
    }

    // Negative 3: TOKEN_ENCRYPTION_KEY referenced ONLY in a non_runtime test file must NOT activate F12_CRYPTO_PII
    const nonRuntimeOnly = makeMinimalMap({
      files: [
        { path: "tests/crypto.test.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      env_vars: [
        {
          name: "TOKEN_ENCRYPTION_KEY",
          sources: [{ file_path: "tests/crypto.test.ts", kind: "code", start_line: 10 }],
        },
      ],
    });
    expect(detectFeatures(nonRuntimeOnly).active_categories).not.toContain("F12_CRYPTO_PII");

    // Negative 4: TOKEN_ENCRYPTION_KEY referenced ONLY in .env.example (dotenv) + non_runtime test file must NOT activate F12_CRYPTO_PII
    const dotenvPlusTestOnly = makeMinimalMap({
      files: [
        { path: ".env.example", directives: [], has_multipart: false, has_realtime: false },
        { path: "tests/crypto.test.ts", directives: [], has_multipart: false, has_realtime: false },
      ],
      env_vars: [
        {
          name: "TOKEN_ENCRYPTION_KEY",
          sources: [
            { file_path: ".env.example", kind: "dotenv" },
            { file_path: "tests/crypto.test.ts", kind: "code", start_line: 10 },
          ],
        },
      ],
    });
    expect(detectFeatures(dotenvPlusTestOnly).active_categories).not.toContain("F12_CRYPTO_PII");
  });
});
