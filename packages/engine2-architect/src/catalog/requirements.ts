import type {
  AssuranceLevel,
  CategoryId,
  RequirementPriority,
  Standards,
  TargetScope,
} from "../schemas/architecture-output.js";
import { sortStrings } from "../utils/hash.js";

export type RequirementCondition =
  | "always_when_category_active"
  | "csrf_applicable"
  | "nextjs_with_f1"
  | "has_graphql_endpoint"
  | "has_cron_or_job_route"
  | "has_container_or_cicd_infra";

export interface CatalogRequirement {
  id: string;
  category: CategoryId;
  priority: RequirementPriority;
  asvs_level: AssuranceLevel;
  default_target_scope: TargetScope;
  condition: RequirementCondition;
  standards: Standards;
  statement: string;
  verification_intent: string;
}

function makeStandards(input: Standards): Standards {
  return {
    asvs5: sortStrings(input.asvs5),
    owasp_2025: sortStrings(input.owasp_2025),
    owasp_api: sortStrings(input.owasp_api),
    owasp_asi_2026: sortStrings(input.owasp_asi_2026),
    cwe: sortStrings(input.cwe),
  };
}

/**
 * Complete static declarative security requirement catalog covering all 18 frozen
 * categories (`U1–U3` universal + `F1–F15` feature) across ASVS 5.0.0 L1, L2, and L3,
 * OWASP Top 10:2025, OWASP API Top 10:2023, OWASP Agentic Top 10 (ASI01–ASI10:2026),
 * and CWE.
 *
 * Every ASVS 5.0.0 ID and `asvs_level` is verified directly against
 * `data/asvs-5.0.0.json`. When `standards.asvs5` is non-empty, `asvs_level`
 * equals the lowest mapped `L` (`"1"->"L1"`, `"2"->"L2"`, `"3"->"L3"`).
 */
export const REQUIREMENT_CATALOG: readonly CatalogRequirement[] = [
  // =========================================================================
  // U1 — Access Control (ASVS 5.0.0 V8)
  // =========================================================================
  {
    id: "U1-01",
    category: "U1_ACCESS_CONTROL",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V8.2.1", "V8.3.1"],
      owasp_2025: ["A01:2025"],
      owasp_api: ["API5:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-285", "CWE-862"],
    }),
    statement:
      "Protected routes and operations MUST require authentication and authorization unless explicitly documented as a public endpoint, and MUST enforce function-level permissions at a trusted server-side layer.",
    verification_intent:
      "Verify that every route classified as session_protected_required or graphql_endpoint enforces server-side identity and function-level authorization checks rather than relying on client-side controls.",
  },
  {
    id: "U1-02",
    category: "U1_ACCESS_CONTROL",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V8.2.2"],
      owasp_2025: ["A01:2025"],
      owasp_api: ["API1:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-639"],
    }),
    statement:
      "Data-access handlers MUST verify object-level ownership or explicit per-record permissions before reading or mutating records to prevent IDOR and BOLA.",
    verification_intent:
      "Verify that parameterized object lookups scope reads and writes by the authenticated caller's subject or explicit entitlement to the referenced record identifier.",
  },
  {
    id: "U1-03",
    category: "U1_ACCESS_CONTROL",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V8.2.3", "V15.3.3"],
      owasp_2025: ["A01:2025"],
      owasp_api: ["API3:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-915"],
    }),
    statement:
      "Endpoints accepting user-controlled object payloads MUST restrict readable and writable fields via explicit allowlists to prevent BOPLA and mass assignment.",
    verification_intent:
      "Verify that request bodies are mapped through explicit field allowlists before persistence and that privileged attributes (such as role, balance, or ownership) cannot be set by unprivileged callers.",
  },
  {
    id: "U1-04",
    category: "U1_ACCESS_CONTROL",
    priority: "MUST_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V8.3.2", "V8.3.3"],
      owasp_2025: ["A01:2025"],
      owasp_api: ["API1:2023", "API5:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-613", "CWE-863"],
    }),
    statement:
      "High-assurance authorization checks MUST evaluate the originating subject's permissions rather than intermediary service credentials and MUST apply permission revocations immediately.",
    verification_intent:
      "Verify that downstream service calls propagate and evaluate the originating caller's authorization context and that revoked roles or entitlements take effect without stale token windows.",
  },

  // =========================================================================
  // U2 — Input Validation & Injection (ASVS 5.0.0 V1 & V2)
  // =========================================================================
  {
    id: "U2-01",
    category: "U2_INPUT_VALIDATION_INJECTION",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V2.2.1", "V2.2.2"],
      owasp_2025: ["A05:2025", "A06:2025"],
      owasp_api: ["API3:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-20"],
    }),
    statement:
      "All externally supplied inputs MUST be validated on a trusted server-side layer against positive schemas, types, formats, and bounds before business processing.",
    verification_intent:
      "Verify that route parameters, query parameters, headers, and request bodies are validated with strict server-side schemas rather than relying solely on client-side checks.",
  },
  {
    id: "U2-02",
    category: "U2_INPUT_VALIDATION_INJECTION",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V1.2.4", "V1.2.5", "V1.3.2"],
      owasp_2025: ["A05:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-78", "CWE-89", "CWE-94"],
    }),
    statement:
      "Server-side code MUST use parameterized interfaces for database and OS invocations and MUST NOT pass untrusted input into dynamic code execution primitives such as eval().",
    verification_intent:
      "Verify that shell commands use argument arrays without shell interpolation, queries use bound parameters, and dynamic code evaluation primitives are avoided.",
  },
  {
    id: "U2-03",
    category: "U2_INPUT_VALIDATION_INJECTION",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V1.5.1"],
      owasp_2025: ["A02:2025", "A05:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-611"],
    }),
    statement:
      "Any XML or structured document parser handling untrusted input MUST disable external entity resolution and DTD processing to prevent XXE injection.",
    verification_intent:
      "Verify that XML parsers across the application disable external entities, DTD resolution, and XInclude expansion.",
  },
  {
    id: "U2-04",
    category: "U2_INPUT_VALIDATION_INJECTION",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V1.1.1", "V1.5.2"],
      owasp_2025: ["A08:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-502"],
    }),
    statement:
      "Untrusted payloads MUST be canonicalized once before validation and MUST NOT be passed to unsafe deserialization mechanisms without strict type allowlists.",
    verification_intent:
      "Verify that decoding occurs once prior to validation and that native binary/object deserializers (such as pickle, Java ObjectInputStream, PHP unserialize, or BinaryFormatter) are never fed untrusted bytes.",
  },
  {
    id: "U2-05",
    category: "U2_INPUT_VALIDATION_INJECTION",
    priority: "SHOULD_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V1.3.12", "V1.5.3"],
      owasp_2025: ["A05:2025", "A06:2025"],
      owasp_api: ["API4:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-436", "CWE-1333"],
    }),
    statement:
      "Regular expressions evaluating untrusted input SHOULD avoid catastrophic backtracking to mitigate ReDoS, and parsers for shared data formats SHOULD enforce consistent parsing across components.",
    verification_intent:
      "Verify that regex patterns applied to untrusted strings execute in linear time or bounded timeouts and that JSON/URI parsers behave consistently across gateways and services.",
  },

  // =========================================================================
  // U3 — Transport, Security Headers & Configuration (ASVS 5.0.0 V3.4, V12, V13)
  // =========================================================================
  {
    id: "U3-01",
    category: "U3_TRANSPORT_HEADERS_CONFIG",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "repo_wide",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V3.4.1", "V12.1.1", "V12.2.1"],
      owasp_2025: ["A02:2025", "A04:2025"],
      owasp_api: ["API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-319", "CWE-523"],
    }),
    statement:
      "All external-facing HTTP traffic MUST enforce TLS 1.2 or TLS 1.3 without unencrypted fallback and MUST emit Strict-Transport-Security headers with a max-age of at least one year.",
    verification_intent:
      "Verify that ingress, reverse proxy, and application configs terminate TLS 1.2+ only and include Strict-Transport-Security with max-age >= 31536000 (and includeSubDomains at L2+).",
  },
  {
    id: "U3-02",
    category: "U3_TRANSPORT_HEADERS_CONFIG",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "repo_wide",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V3.4.2", "V4.1.1", "V13.4.1"],
      owasp_2025: ["A02:2025"],
      owasp_api: ["API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-538", "CWE-942"],
    }),
    statement:
      "HTTP responses MUST restrict CORS Access-Control-Allow-Origin to explicit trusted origins, declare accurate Content-Type headers with charset, and exclude source-control metadata such as .git from deployments.",
    verification_intent:
      "Verify CORS origin validation rejects arbitrary reflected origins for sensitive responses, Content-Type includes explicit charset, and deployment artifacts exclude .git metadata.",
  },
  {
    id: "U3-03",
    category: "U3_TRANSPORT_HEADERS_CONFIG",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "repo_wide",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V3.4.3", "V3.4.4", "V3.4.5", "V3.4.6", "V13.4.2"],
      owasp_2025: ["A02:2025"],
      owasp_api: ["API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-489", "CWE-693", "CWE-1021"],
    }),
    statement:
      "Production responses MUST set Content-Security-Policy (including object-src 'none', base-uri 'none', and frame-ancestors), X-Content-Type-Options: nosniff, and Referrer-Policy, and MUST disable debug modes.",
    verification_intent:
      "Verify production HTTP headers include CSP with restrictive directives and frame-ancestors, X-Content-Type-Options: nosniff, and Referrer-Policy, and verify debug flags are disabled.",
  },
  {
    id: "U3-04",
    category: "U3_TRANSPORT_HEADERS_CONFIG",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "csrf_applicable",
    standards: makeStandards({
      asvs5: ["V3.5.1", "V3.5.2", "V3.5.3"],
      owasp_2025: ["A01:2025"],
      owasp_api: ["API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-352"],
    }),
    statement:
      "State-changing browser-accessible routes MUST use non-safe HTTP methods and MUST enforce anti-CSRF defenses via synchronizer tokens, non-safelisted custom headers, or strict Origin and Sec-Fetch validation.",
    verification_intent:
      "Verify that state-changing routes cannot be triggered via GET/HEAD or simple cross-origin browser requests without validated anti-CSRF tokens or Origin/Sec-Fetch checks.",
  },
  {
    id: "U3-05",
    category: "U3_TRANSPORT_HEADERS_CONFIG",
    priority: "SHOULD_HAVE",
    asvs_level: "L3",
    default_target_scope: "repo_wide",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V3.4.8", "V12.1.4", "V13.4.6"],
      owasp_2025: ["A02:2025"],
      owasp_api: ["API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-200", "CWE-693"],
    }),
    statement:
      "High-assurance deployments SHOULD emit Cross-Origin-Opener-Policy on HTML documents, enable OCSP stapling for TLS certificates, and suppress detailed backend version headers.",
    verification_intent:
      "Verify HTML document responses include Cross-Origin-Opener-Policy, TLS ingress enables OCSP stapling, and Server/X-Powered-By version banners are stripped.",
  },

  // =========================================================================
  // F1 — Authentication & Session Management (ASVS 5.0.0 V6, V7, V9, V10)
  // =========================================================================
  {
    id: "F1-01",
    category: "F1_AUTH_SESSIONS",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V6.3.1", "V7.2.1", "V7.2.4", "V7.4.1"],
      owasp_2025: ["A07:2025"],
      owasp_api: ["API2:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-287", "CWE-307", "CWE-384", "CWE-613"],
    }),
    statement:
      "Authentication endpoints MUST enforce brute-force and credential-stuffing protections, validate session tokens on a trusted backend, rotate session identifiers upon authentication, and invalidate sessions upon logout or expiration.",
    verification_intent:
      "Verify rate limiting on login/recovery endpoints, server-side session token verification, regeneration on login to prevent session fixation, and server-side revocation on logout.",
  },
  {
    id: "F1-02",
    category: "F1_AUTH_SESSIONS",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V9.1.1", "V9.1.2", "V9.1.3", "V9.2.1"],
      owasp_2025: ["A07:2025", "A08:2025"],
      owasp_api: ["API2:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-347"],
    }),
    statement:
      "Self-contained tokens such as JWTs MUST verify cryptographic signatures against trusted pre-configured keys using an explicit algorithm allowlist excluding 'none' and MUST enforce exp and nbf validity windows.",
    verification_intent:
      "Verify JWT verification pins expected signing algorithms and trusted issuer keys (rejecting untrusted jku/x5u/jwk headers) and enforces exp/nbf claim checks.",
  },
  {
    id: "F1-03",
    category: "F1_AUTH_SESSIONS",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V3.3.2", "V3.3.4", "V7.3.1", "V7.3.2", "V14.3.2"],
      owasp_2025: ["A07:2025"],
      owasp_api: ["API2:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-613", "CWE-614", "CWE-1004"],
    }),
    statement:
      "Session cookies MUST set HttpOnly, Secure, and appropriate SameSite attributes, sessions MUST enforce idle and absolute timeouts, and authenticated responses MUST add `Cache-Control: no-store` to response headers.",
    verification_intent:
      "Verify Set-Cookie flags for session cookies, configured inactivity and absolute session lifetimes, and Cache-Control: no-store on authenticated responses.",
  },
  {
    id: "F1-04",
    category: "F1_AUTH_SESSIONS",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V6.3.3", "V6.8.2", "V10.1.2", "V11.4.2"],
      owasp_2025: ["A04:2025", "A07:2025"],
      owasp_api: ["API2:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-308", "CWE-916"],
    }),
    statement:
      "Stored passwords MUST use an approved computationally intensive password hashing function, federated assertions MUST validate signatures and OAuth state or PKCE bindings, and MFA MUST be supported for account access.",
    verification_intent:
      "Verify Argon2id/scrypt/bcrypt password hashing, OAuth state/nonce/PKCE verification on callback routes, IdP signature validation, and MFA support.",
  },
  {
    id: "F1-05",
    category: "F1_AUTH_SESSIONS",
    priority: "MUST_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V6.3.8", "V7.5.3"],
      owasp_2025: ["A07:2025"],
      owasp_api: ["API2:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-204", "CWE-308"],
    }),
    statement:
      "Authentication, registration, and password-recovery flows MUST prevent account enumeration across error responses and timing, and high-value transactions MUST require step-up re-authentication.",
    verification_intent:
      "Verify uniform status codes, messages, and response timings across auth/recovery endpoints and verify step-up factor enforcement prior to high-risk mutations.",
  },
  {
    id: "F1-06",
    category: "F1_AUTH_SESSIONS",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "nextjs_with_f1",
    standards: makeStandards({
      asvs5: ["V8.3.1"],
      owasp_2025: ["A01:2025"],
      owasp_api: ["API5:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-285", "CWE-863"],
    }),
    statement:
      "Next.js applications MUST enforce authentication and authorization within server-side data-access layers and route handlers and MUST NOT rely solely on middleware.ts or proxy.ts for access control.",
    verification_intent:
      "Verify that protected Next.js Route Handlers, Server Actions, and data-access functions independently validate caller identity and permissions rather than assuming middleware.ts or proxy.ts cannot be bypassed (CVE-2025-29927 context).",
  },
  {
    id: "F1-07",
    category: "F1_AUTH_SESSIONS",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V4.1.3", "V6.4.3", "V6.5.1", "V6.5.5", "V11.5.1"],
      owasp_2025: ["A07:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-640"],
    }),
    statement:
      "Password-reset, email-verification, and magic-link generators MUST construct callback URLs from a fixed server-configured canonical origin, MUST NOT trust client-supplied Host or X-Forwarded-Host headers, and MUST issue single-use, short-lived cryptographic tokens.",
    verification_intent:
      "Verify that recovery, confirmation, and magic-link URLs are built exclusively from a fixed server-configured canonical origin rather than Host or X-Forwarded-Host headers, and that generated tokens are CSPRNG-derived, single-use, and short-lived.",
  },

  // =========================================================================
  // F2 — Database, SQL & ORM
  // =========================================================================
  {
    id: "F2-01",
    category: "F2_DATABASE_SQL_ORM",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V1.2.4"],
      owasp_2025: ["A05:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-89"],
    }),
    statement:
      "All SQL and ORM queries MUST bind untrusted parameters via parameterized queries or prepared statements and MUST NOT interpolate untrusted strings into query syntax.",
    verification_intent:
      "Verify that ORM raw-query escape hatches and database client calls bind user-controlled values strictly via placeholders and validate any dynamic identifiers against static allowlists.",
  },
  {
    id: "F2-02",
    category: "F2_DATABASE_SQL_ORM",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V12.3.1", "V13.2.2", "V13.2.3"],
      owasp_2025: ["A02:2025", "A04:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-250", "CWE-319", "CWE-798"],
    }),
    statement:
      "Database connections MUST use encrypted transport (TLS), authenticate with non-default least-privilege service accounts, and isolate administrative schema privileges from runtime application credentials.",
    verification_intent:
      "Verify database connection settings enforce TLS verification and use dedicated least-privilege runtime database roles distinct from migration or superuser roles.",
  },
  {
    id: "F2-03",
    category: "F2_DATABASE_SQL_ORM",
    priority: "SHOULD_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V13.2.6", "V15.4.2"],
      owasp_2025: ["A06:2025", "A10:2025"],
      owasp_api: ["API4:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-362", "CWE-367"],
    }),
    statement:
      "High-assurance data mutations SHOULD enforce atomic check-and-act database transactions to prevent TOCTOU race conditions and SHOULD bound database connection pool limits and query timeouts.",
    verification_intent:
      "Verify critical state transitions wrap permission/state checks and writes inside serializable or locked transactions with bounded connection pool and statement timeouts.",
  },

  // =========================================================================
  // F3 — Payments & Billing
  // =========================================================================
  {
    id: "F3-01",
    category: "F3_PAYMENTS_BILLING",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V2.3.1"],
      owasp_2025: ["A06:2025"],
      owasp_api: ["API6:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-840", "CWE-841"],
    }),
    statement:
      "Payment and checkout workflows MUST calculate prices, taxes, currency, and entitlement state on the trusted server and MUST enforce sequential business-flow transitions without trusting client-supplied amounts.",
    verification_intent:
      "Verify that checkout, billing, and subscription handlers derive line-item pricing from authoritative server records and enforce valid payment state transitions.",
  },
  {
    id: "F3-02",
    category: "F3_PAYMENTS_BILLING",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V2.3.3", "V2.3.4"],
      owasp_2025: ["A06:2025"],
      owasp_api: ["API6:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-362", "CWE-840"],
    }),
    statement:
      "Monetary ledger updates, refunds, and inventory-bound checkouts MUST execute atomically with idempotency keys and concurrency locking to prevent double-spend or partial-state corruption.",
    verification_intent:
      "Verify that payment provider calls pass deterministic idempotency keys and local ledger/order writes execute inside atomic locked transactions.",
  },
  {
    id: "F3-03",
    category: "F3_PAYMENTS_BILLING",
    priority: "MUST_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V2.3.5", "V4.1.5"],
      owasp_2025: ["A06:2025", "A08:2025"],
      owasp_api: ["API6:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-345", "CWE-840"],
    }),
    statement:
      "High-value financial transfers and disbursement flows MUST enforce dual-control approval thresholds and cryptographic transaction integrity protections.",
    verification_intent:
      "Verify that transfers or payouts exceeding risk thresholds require multi-party authorization and preserve end-to-end cryptographic integrity across services.",
  },

  // =========================================================================
  // F4 — File Upload & Storage (ASVS 5.0.0 V5)
  // =========================================================================
  {
    id: "F4-01",
    category: "F4_FILE_UPLOAD_STORAGE",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V5.2.1", "V5.2.2", "V5.3.1", "V5.3.2"],
      owasp_2025: ["A01:2025", "A05:2025"],
      owasp_api: ["API4:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-22", "CWE-434"],
    }),
    statement:
      "File upload handlers MUST enforce maximum size limits, verify file content magic bytes against an explicit extension allowlist, store uploads outside executable paths, and generate server-controlled storage keys to prevent path traversal.",
    verification_intent:
      "Verify upload middleware enforces byte size caps, inspects content signatures (magic bytes), ignores untrusted client filenames for storage paths, and prevents direct script execution.",
  },
  {
    id: "F4-02",
    category: "F4_FILE_UPLOAD_STORAGE",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V5.2.3", "V5.4.1", "V5.4.2", "V5.4.3"],
      owasp_2025: ["A05:2025", "A08:2025"],
      owasp_api: ["API4:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-409", "CWE-434"],
    }),
    statement:
      "Uploaded archives MUST enforce decompressed size and entry-count limits before extraction, downloads MUST emit sanitized Content-Disposition headers, and untrusted uploads MUST be scanned for malware before serving.",
    verification_intent:
      "Verify archive unpackers guard against zip bombs, download endpoints sanitize Content-Disposition filenames per RFC 6266, and untrusted blobs undergo malware scanning.",
  },
  {
    id: "F4-03",
    category: "F4_FILE_UPLOAD_STORAGE",
    priority: "SHOULD_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V5.2.4", "V5.2.5", "V5.3.3"],
      owasp_2025: ["A01:2025", "A06:2025"],
      owasp_api: ["API4:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-22", "CWE-59", "CWE-770"],
    }),
    statement:
      "High-assurance upload pipelines SHOULD enforce per-user storage quotas, reject symlinks within archives, and discard untrusted archive path prefixes to prevent Zip Slip.",
    verification_intent:
      "Verify per-account upload count and byte quotas and confirm archive extractors reject symlink entries and relative traversal paths.",
  },

  // =========================================================================
  // F5 — Outbound HTTP & SSRF
  // =========================================================================
  {
    id: "F5-01",
    category: "F5_OUTBOUND_HTTP_SSRF",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V1.3.6", "V13.2.4", "V15.3.2"],
      owasp_2025: ["A01:2025"],
      owasp_api: ["API7:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-918"],
    }),
    statement:
      "Server-side outbound HTTP requests MUST validate target URLs against an explicit scheme, host, and port allowlist, block private, loopback, and link-local metadata IP ranges after DNS resolution, and disable automatic redirects unless explicitly required.",
    verification_intent:
      "Verify outbound HTTP helpers enforce egress allowlists, resolve and block RFC1918/loopback/169.254.169.254 addresses prior to connect, and disable unvalidated redirect following.",
  },
  {
    id: "F5-02",
    category: "F5_OUTBOUND_HTTP_SSRF",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V12.3.1", "V12.3.2"],
      owasp_2025: ["A04:2025"],
      owasp_api: ["API10:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-295", "CWE-319"],
    }),
    statement:
      "Outbound server-side HTTP clients MUST enforce TLS certificate and hostname verification and MUST NOT disable certificate validation or silently downgrade to plaintext HTTP.",
    verification_intent:
      "Verify outbound client configurations retain default TLS certificate verification and enforce HTTPS endpoints for external API calls.",
  },
  {
    id: "F5-03",
    category: "F5_OUTBOUND_HTTP_SSRF",
    priority: "SHOULD_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V13.1.3", "V13.2.6"],
      owasp_2025: ["A10:2025"],
      owasp_api: ["API10:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-400", "CWE-755"],
    }),
    statement:
      "Synchronous outbound HTTP calls SHOULD enforce strict connect and read timeouts, bounded retry policies with backoff, and circuit breakers to prevent cascading resource exhaustion.",
    verification_intent:
      "Verify outbound HTTP requests configure explicit timeouts, maximum retry caps, and graceful degradation when upstream providers stall.",
  },

  // =========================================================================
  // F6 — AI, LLM & Agentic Applications (OWASP Agentic Top 10 ASI01–ASI10:2026)
  // =========================================================================
  {
    id: "F6-01",
    category: "F6_AI_LLM_AGENTS",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: [],
      owasp_2025: ["A05:2025"],
      owasp_api: [],
      owasp_asi_2026: ["ASI01:2026", "ASI06:2026"],
      cwe: ["CWE-74", "CWE-77"],
    }),
    statement:
      "AI agent prompts and retrieval pipelines MUST segregate trusted system instructions from untrusted user or external tool data and MUST validate ingested memory or RAG records to mitigate goal hijack and context poisoning.",
    verification_intent:
      "Verify that untrusted content from users, web pages, or tool outputs is strictly delimited as data and that persistent agent memory/RAG writes enforce provenance, scoping, and validation.",
  },
  {
    id: "F6-02",
    category: "F6_AI_LLM_AGENTS",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: [],
      owasp_2025: ["A01:2025", "A05:2025"],
      owasp_api: ["API5:2023"],
      owasp_asi_2026: ["ASI02:2026", "ASI05:2026"],
      cwe: ["CWE-78", "CWE-285"],
    }),
    statement:
      "Agent tool invocations and MCP tool handlers MUST validate every model-supplied argument against strict schemas, restrict permitted tool actions via allowlists, and isolate any code or command execution inside a sandbox.",
    verification_intent:
      "Verify that tool dispatchers validate LLM-generated arguments deterministically before execution and run any dynamically generated code or commands in an isolated sandbox.",
  },
  {
    id: "F6-03",
    category: "F6_AI_LLM_AGENTS",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: [],
      owasp_2025: ["A01:2025", "A03:2025"],
      owasp_api: ["API1:2023", "API5:2023"],
      owasp_asi_2026: ["ASI03:2026", "ASI04:2026"],
      cwe: ["CWE-269", "CWE-829"],
    }),
    statement:
      "Autonomous agents MUST operate under least-privilege caller-scoped credentials rather than ambient administrative keys and MUST pin and verify third-party MCP servers, plugins, and tool manifests before execution.",
    verification_intent:
      "Verify that agent tool executions inherit scoped per-user permissions without privilege escalation and that external MCP servers, prompts, and tool packages are pinned and integrity-checked.",
  },
  {
    id: "F6-04",
    category: "F6_AI_LLM_AGENTS",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: [],
      owasp_2025: ["A06:2025", "A10:2025"],
      owasp_api: ["API4:2023"],
      owasp_asi_2026: ["ASI07:2026", "ASI08:2026"],
      cwe: ["CWE-345", "CWE-400"],
    }),
    statement:
      "Multi-agent workflows MUST authenticate and integrity-verify inter-agent messages and MUST enforce step budgets, token limits, and circuit breakers to prevent runaway loops and cascading failures.",
    verification_intent:
      "Verify authenticated channels between collaborating agents and verify hard limits on recursion depth, tool-call counts, token budgets, and error propagation.",
  },
  {
    id: "F6-05",
    category: "F6_AI_LLM_AGENTS",
    priority: "SHOULD_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: [],
      owasp_2025: ["A06:2025", "A09:2025"],
      owasp_api: ["API6:2023"],
      owasp_asi_2026: ["ASI09:2026", "ASI10:2026"],
      cwe: ["CWE-284", "CWE-778"],
    }),
    statement:
      "Irreversible or high-impact agent actions SHOULD require explicit human-in-the-loop confirmation displaying exact action parameters and SHOULD emit immutable behavioral audit trails with kill-switch controls to contain rogue agent drift.",
    verification_intent:
      "Verify that destructive or financial agent actions pause for explicit user approval with transparent parameter previews and that operators can halt and audit agent execution traces.",
  },

  // =========================================================================
  // F7 — Public API & GraphQL (ASVS 5.0.0 V4)
  // =========================================================================
  {
    id: "F7-01",
    category: "F7_PUBLIC_API_GRAPHQL",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V14.2.1", "V15.3.1"],
      owasp_2025: ["A01:2025", "A04:2025"],
      owasp_api: ["API3:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-200", "CWE-598"],
    }),
    statement:
      "API endpoints MUST transmit sensitive tokens and credentials only in headers or request bodies rather than URL query strings and MUST return only the minimal explicitly selected subset of response fields.",
    verification_intent:
      "Verify that API keys and tokens are not accepted in query parameters and that response serializers project explicit DTO allowlists rather than raw database models.",
  },
  {
    id: "F7-02",
    category: "F7_PUBLIC_API_GRAPHQL",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V2.4.1", "V4.1.3", "V15.3.4"],
      owasp_2025: ["A02:2025", "A06:2025"],
      owasp_api: ["API4:2023", "API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-290", "CWE-770"],
    }),
    statement:
      "API endpoints MUST enforce rate limiting and anti-automation quotas per caller and MUST ensure proxy-injected identity or client-IP headers cannot be spoofed by end users.",
    verification_intent:
      "Verify per-caller rate limits on API routes and confirm trusted-proxy configuration prevents client-supplied X-Forwarded-For or X-User-ID spoofing.",
  },
  {
    id: "F7-03",
    category: "F7_PUBLIC_API_GRAPHQL",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "has_graphql_endpoint",
    standards: makeStandards({
      asvs5: ["V4.3.1", "V4.3.2"],
      owasp_2025: ["A02:2025", "A06:2025"],
      owasp_api: ["API4:2023", "API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-200", "CWE-400"],
    }),
    statement:
      "GraphQL endpoints MUST enforce query depth, complexity, or persisted-query allowlist limits to prevent nested-query DoS and MUST disable schema introspection in production unless intentionally public.",
    verification_intent:
      "Verify GraphQL server configuration enforces maximum query depth/cost and disables __schema/__type introspection in production.",
  },
  {
    id: "F7-04",
    category: "F7_PUBLIC_API_GRAPHQL",
    priority: "SHOULD_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V4.1.4", "V4.2.3"],
      owasp_2025: ["A02:2025"],
      owasp_api: ["API8:2023", "API9:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-444", "CWE-749"],
    }),
    statement:
      "High-assurance API endpoints SHOULD explicitly reject unsupported HTTP methods and connection-specific hop-by-hop headers on HTTP/2 and HTTP/3 transports to mitigate request smuggling.",
    verification_intent:
      "Verify router and gateway rules allow only explicitly defined HTTP methods per endpoint and reject malformed hop-by-hop headers.",
  },
  {
    id: "F7-05",
    category: "F7_PUBLIC_API_GRAPHQL",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "has_cron_or_job_route",
    standards: makeStandards({
      asvs5: ["V13.2.1"],
      owasp_2025: ["A01:2025"],
      owasp_api: ["API5:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-862"],
    }),
    statement:
      "Scheduled cron and background-job trigger endpoints MUST authenticate callers using a verified server-side secret or signed scheduler identity token rather than relying on obscurity or unverified headers, and MUST enforce idempotent execution.",
    verification_intent:
      "Verify that scheduled cron, job, task, worker, and queue endpoints authenticate requests with a constant-time verified server-side secret or signed scheduler identity token (such as OIDC/JWT) and safely handle duplicate triggers idempotently.",
  },

  // =========================================================================
  // F8 — Secrets & Environment Configuration (ASVS 5.0.0 V13.3)
  // =========================================================================
  {
    id: "F8-01",
    category: "F8_SECRETS_ENV_CONFIG",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V13.3.1", "V13.3.2"],
      owasp_2025: ["A02:2025", "A04:2025"],
      owasp_api: ["API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-522", "CWE-798"],
    }),
    statement:
      "Backend secrets and API credentials MUST be provisioned from a dedicated secrets management store with least-privilege access and MUST NOT be committed in source code or embedded in client bundles.",
    verification_intent:
      "Verify that sensitive environment variables are injected solely at runtime from a managed secrets store and never prefixed or bundled into client-exposed assets.",
  },
  {
    id: "F8-02",
    category: "F8_SECRETS_ENV_CONFIG",
    priority: "SHOULD_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V13.1.4", "V13.3.4"],
      owasp_2025: ["A02:2025", "A04:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-324", "CWE-522"],
    }),
    statement:
      "Critical application secrets SHOULD be inventoried with explicit expiration windows and automated rotation schedules aligned with the system's threat model.",
    verification_intent:
      "Verify secret rotation policies, key-version overlap handling, and documented expiration lifetimes for critical credentials.",
  },

  // =========================================================================
  // F9 — Multi-Tenancy & RBAC (ASVS 5.0.0 V8.4)
  // =========================================================================
  {
    id: "F9-01",
    category: "F9_MULTITENANCY_RBAC",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V8.4.1"],
      owasp_2025: ["A01:2025"],
      owasp_api: ["API1:2023", "API5:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-284", "CWE-639"],
    }),
    statement:
      "Multi-tenant queries and mutations MUST enforce server-derived tenant isolation boundaries (such as scoped foreign-key filters or database Row-Level Security policies) so callers cannot access or modify another tenant's data.",
    verification_intent:
      "Verify tenant identifiers are bound from verified server-side session membership rather than untrusted request parameters and that RLS policies cover SELECT, INSERT, UPDATE, and DELETE.",
  },
  {
    id: "F9-02",
    category: "F9_MULTITENANCY_RBAC",
    priority: "SHOULD_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V8.4.2"],
      owasp_2025: ["A01:2025"],
      owasp_api: ["API5:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-285", "CWE-863"],
    }),
    statement:
      "Administrative and cross-tenant privileged interfaces SHOULD enforce layered access controls including continuous identity verification and contextual risk checks rather than relying solely on network location.",
    verification_intent:
      "Verify administrative consoles and cross-tenant endpoints require strong MFA, role verification, and contextual posture checks independent of VPN or IP allowlists.",
  },

  // =========================================================================
  // F10 — Webhooks & Asynchronous Processing
  // =========================================================================
  {
    id: "F10-01",
    category: "F10_WEBHOOKS_ASYNC",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V9.1.1", "V11.4.1"],
      owasp_2025: ["A08:2025"],
      owasp_api: ["API2:2023", "API10:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-345", "CWE-347"],
    }),
    statement:
      "Public webhook receivers MUST cryptographically verify provider HMAC or digital signatures over the raw unparsed request body using approved hash algorithms before executing side effects.",
    verification_intent:
      "Verify webhook endpoints read raw body bytes, validate provider signature headers with constant-time comparison against the configured webhook secret, and reject invalid signatures with 4xx.",
  },
  {
    id: "F10-02",
    category: "F10_WEBHOOKS_ASYNC",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V2.3.3", "V15.2.2"],
      owasp_2025: ["A06:2025", "A08:2025"],
      owasp_api: ["API4:2023", "API10:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-294", "CWE-400"],
    }),
    statement:
      "Webhook handlers MUST validate event timestamp tolerance windows and enforce idempotent event-ID deduplication to prevent replay attacks and duplicate asynchronous processing.",
    verification_intent:
      "Verify timestamp skew checks reject stale deliveries and persistent event-ID deduplication prevents duplicate state mutations on retried or replayed webhooks.",
  },

  // =========================================================================
  // F11 — Supply Chain & Dependencies (ASVS 5.0.0 V15.1–V15.2)
  // =========================================================================
  {
    id: "F11-01",
    category: "F11_SUPPLY_CHAIN_DEPS",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V15.1.1", "V15.2.1"],
      owasp_2025: ["A03:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-1104", "CWE-1395"],
    }),
    statement:
      "Dependencies that are vulnerable to known CVEs MUST be upgraded within documented risk-based remediation timeframes and pinned deterministically in lockfiles.",
    verification_intent:
      "Verify lockfiles are committed, CI audits dependencies against known vulnerability advisories, and remediation SLAs are enforced.",
  },
  {
    id: "F11-02",
    category: "F11_SUPPLY_CHAIN_DEPS",
    priority: "SHOULD_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V15.1.2"],
      owasp_2025: ["A03:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-829", "CWE-1395"],
    }),
    statement:
      "Build pipelines SHOULD generate and maintain a Software Bill of Materials (SBOM) tracking all direct and transitive third-party components from trusted registries.",
    verification_intent:
      "Verify automated SBOM generation (CycloneDX/SPDX) and registry allowlisting during release builds.",
  },
  {
    id: "F11-03",
    category: "F11_SUPPLY_CHAIN_DEPS",
    priority: "MUST_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V15.2.4"],
      owasp_2025: ["A03:2025", "A08:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-427", "CWE-829"],
    }),
    statement:
      "High-assurance builds MUST verify package provenance and registry scoping for all direct and transitive dependencies to prevent dependency confusion and supply-chain tampering.",
    verification_intent:
      "Verify scoped private registry routing, lockfile integrity checksum enforcement, and build provenance attestations.",
  },
  {
    id: "F11-04",
    category: "F11_SUPPLY_CHAIN_DEPS",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "has_container_or_cicd_infra",
    standards: makeStandards({
      asvs5: [],
      owasp_2025: ["A02:2025", "A03:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-250", "CWE-829"],
    }),
    statement:
      "Container images MUST run as a non-root user, and CI/CD workflows MUST declare least-privilege token permissions, pin third-party actions to immutable commit SHAs, and MUST NOT execute untrusted PR code under pull_request_target.",
    verification_intent:
      "Verify Dockerfiles and Kubernetes manifests drop root privileges (explicit non-root USER / runAsNonRoot), and verify CI/CD workflows restrict GITHUB_TOKEN permissions, pin third-party actions to full commit SHAs, and avoid executing untrusted PR code under pull_request_target.",
  },

  // =========================================================================
  // F12 — Cryptography & PII/PHI Protection (ASVS 5.0.0 V11 & V14)
  // =========================================================================
  {
    id: "F12-01",
    category: "F12_CRYPTO_PII",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V11.3.1", "V11.3.2", "V11.4.1"],
      owasp_2025: ["A04:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-327", "CWE-328"],
    }),
    statement:
      "Cryptographic operations MUST use approved authenticated encryption modes (such as AES-GCM) and approved hash algorithms, and MUST NOT use ECB mode, weak padding, or disallowed hashes such as MD5.",
    verification_intent:
      "Verify symmetric encryption uses authenticated modes (AES-GCM/ChaCha20-Poly1305) and cryptographic digests use SHA-256 or stronger rather than MD5/SHA-1.",
  },
  {
    id: "F12-02",
    category: "F12_CRYPTO_PII",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V11.2.3", "V11.5.1", "V14.2.4"],
      owasp_2025: ["A04:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-311", "CWE-330", "CWE-338"],
    }),
    statement:
      "Sensitive PII and PHI records MUST enforce encryption and retention controls matching their data classification level, cryptographic keys MUST provide at least 128 bits of security, and security-sensitive random values MUST be generated with a CSPRNG.",
    verification_intent:
      "Verify PII/PHI fields are encrypted at rest and in transit with >= 128-bit security primitives and security tokens/nonces use CSPRNG APIs rather than non-cryptographic PRNGs.",
  },
  {
    id: "F12-03",
    category: "F12_CRYPTO_PII",
    priority: "MUST_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V11.2.4", "V11.3.4", "V13.3.3", "V14.2.6"],
      owasp_2025: ["A04:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-208", "CWE-323", "CWE-359"],
    }),
    statement:
      "High-assurance cryptographic comparisons MUST execute in constant time, single-use nonces or IVs MUST NOT be reused under the same key, key material MUST be isolated inside a KMS or HSM, and UI responses MUST mask sensitive PII fields by default.",
    verification_intent:
      "Verify constant-time MAC/secret comparisons, unique per-message nonces/IVs, isolated KMS/HSM cryptographic operations, and default masking of PII/account numbers in responses.",
  },

  // =========================================================================
  // F13 — Security Logging, Audit Trails & Error Handling (ASVS 5.0.0 V16)
  // =========================================================================
  {
    id: "F13-01",
    category: "F13_LOGGING_AUDIT_ERRORS",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V16.2.5", "V16.3.1", "V16.3.2", "V16.4.1"],
      owasp_2025: ["A09:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-117", "CWE-532", "CWE-778"],
    }),
    statement:
      "Server-side security logging MUST record authentication attempts and authorization failures using log-injection-safe encoding and MUST NOT log credentials, payment instruments, or unmasked session tokens.",
    verification_intent:
      "Verify structured audit logging captures authn/authz events with UTC timestamps and redacts secrets, passwords, PANs, and session tokens while encoding untrusted fields.",
  },
  {
    id: "F13-02",
    category: "F13_LOGGING_AUDIT_ERRORS",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V16.5.1", "V16.5.3"],
      owasp_2025: ["A10:2025"],
      owasp_api: ["API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-209", "CWE-636", "CWE-755"],
    }),
    statement:
      "Exception handlers MUST fail closed without bypassing security checks and MUST return generic client error responses that omit stack traces, SQL queries, and internal secrets.",
    verification_intent:
      "Verify error middleware and catch blocks deny access on unexpected failures and strip internal stack traces, query text, and credentials from client responses.",
  },
  {
    id: "F13-03",
    category: "F13_LOGGING_AUDIT_ERRORS",
    priority: "SHOULD_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V16.5.4"],
      owasp_2025: ["A09:2025", "A10:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-755"],
    }),
    statement:
      "High-assurance server runtimes SHOULD install a global last-resort error handler to capture unhandled exceptions into structured security logs without terminating the process or leaking internal diagnostics.",
    verification_intent:
      "Verify top-level unhandled exception/rejection handlers record structured diagnostics to server logs while returning safe generic responses.",
  },

  // =========================================================================
  // F14 — Real-Time Streaming & WebSockets (ASVS 5.0.0 V4.4)
  // =========================================================================
  {
    id: "F14-01",
    category: "F14_REALTIME_STREAMING",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V4.4.1"],
      owasp_2025: ["A04:2025"],
      owasp_api: ["API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-319"],
    }),
    statement:
      "All WebSocket and real-time event streaming channels MUST run exclusively over TLS (WSS or HTTPS) without unencrypted fallback.",
    verification_intent:
      "Verify WebSocket upgrades and SSE streams reject plaintext ws:// or http:// connections in production.",
  },
  {
    id: "F14-02",
    category: "F14_REALTIME_STREAMING",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V2.4.1", "V4.4.2", "V4.4.3", "V4.4.4"],
      owasp_2025: ["A01:2025", "A07:2025"],
      owasp_api: ["API2:2023", "API4:2023", "API8:2023"],
      owasp_asi_2026: [],
      cwe: ["CWE-346", "CWE-400", "CWE-1385"],
    }),
    statement:
      "Real-time streaming and WebSocket endpoints MUST authenticate connections prior to stream initialization, validate Origin headers against an allowlist on browser-initiated streams, enforce per-user rate limits and concurrency caps, enforce bounded stream timeout and client abort handling, and apply slow-consumer backpressure controls.",
    verification_intent:
      "Verify WebSocket, SSE, NDJSON, and ReadableStream handlers authenticate callers prior to opening the stream, enforce Origin allowlists where applicable, apply per-user rate limits and concurrency caps, propagate timeout/abort signals cleanly, handle consumer backpressure, and audit transport metadata (kind, max_duration_s, proxy_buffering_disabled).",
  },

  // =========================================================================
  // F15 — Frontend & Server-Rendered Templates (ASVS 5.0.0 V1, V3, V14.3)
  // =========================================================================
  {
    id: "F15-01",
    category: "F15_FRONTEND_TEMPLATES",
    priority: "MUST_HAVE",
    asvs_level: "L1",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V1.2.1", "V1.2.2", "V1.3.1", "V3.2.2"],
      owasp_2025: ["A05:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-79"],
    }),
    statement:
      "Frontend components and server-rendered templates MUST apply context-aware output encoding, disallow unsafe URL schemes such as javascript:, and sanitize any untrusted HTML with an established sanitization library to prevent XSS.",
    verification_intent:
      "Verify template auto-escaping is enabled, unsafe raw-HTML sinks (such as dangerouslySetInnerHTML, v-html, or unescaped Blade/ERB output) sanitize untrusted content, and dynamic href/src URLs allow only safe schemes.",
  },
  {
    id: "F15-02",
    category: "F15_FRONTEND_TEMPLATES",
    priority: "MUST_HAVE",
    asvs_level: "L2",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V1.3.7", "V3.5.5", "V14.3.3"],
      owasp_2025: ["A01:2025", "A05:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-79", "CWE-922", "CWE-1336"],
    }),
    statement:
      "Client and template code MUST NOT build template strings dynamically from untrusted input, MUST validate trusted origins on window.postMessage handlers, and MUST NOT persist sensitive data in localStorage or sessionStorage.",
    verification_intent:
      "Verify server templates never compile user input as template source, postMessage listeners check event.origin strictly, and browser storage omits sensitive PII or credentials.",
  },
  {
    id: "F15-03",
    category: "F15_FRONTEND_TEMPLATES",
    priority: "SHOULD_HAVE",
    asvs_level: "L3",
    default_target_scope: "bound_targets",
    condition: "always_when_category_active",
    standards: makeStandards({
      asvs5: ["V3.2.3", "V3.6.1"],
      owasp_2025: ["A03:2025", "A08:2025"],
      owasp_api: [],
      owasp_asi_2026: [],
      cwe: ["CWE-353", "CWE-829"],
    }),
    statement:
      "High-assurance frontends SHOULD protect external CDN scripts and stylesheets with Subresource Integrity (SRI) hashes and SHOULD avoid DOM clobbering through strict namespace isolation.",
    verification_intent:
      "Verify third-party CDN script/link tags carry integrity and crossorigin attributes and client-side JavaScript avoids unguarded global DOM element lookups.",
  },
];
