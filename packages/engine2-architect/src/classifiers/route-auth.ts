import type { RouteOverrideEntry, RouteOverridesMap } from "../config.js";
import type {
  RouteAuthClass,
  RouteAuthClassification,
} from "../schemas/architecture-output.js";
import type { Engine1StructuralMap } from "../schemas/engine1-input.js";
import { sortRouteAuthClassifications } from "../utils/hash.js";
import { stripControlChars } from "../utils/sanitize.js";

export const RECOVERY_AUTH_SDK_METHODS = new Set<string>([
  "resetPasswordForEmail",
  "exchangeCodeForSession",
  "verifyOtp",
  "signInWithOtp",
  "resend",
  "admin.generateLink",
]);

export const LOGOUT_SIGNOUT_SEGMENT_REGEX =
  /(?:^|\/)((?:log|sign)[-_]?out)(?:\/|$)/i;

const RECOVERY_PATH_TOKEN_REGEX =
  /(?:^|[-_])(callback|reset|recover|confirm|magic|verify|verification)(?:[-_]|$)/i;

const AUTH_PREFIX_PATH_REGEX = /(?:^|\/)(?:auth|accounts?)(?:\/|$)/i;

export function hasRecoveryPathSegment(routePath: string): boolean {
  const segs = routePath
    .split("/")
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && !(s.startsWith("{") && s.endsWith("}")) && !(s.startsWith("[") && s.endsWith("]")));
  return segs.some((seg) => RECOVERY_PATH_TOKEN_REGEX.test(seg));
}

export function hasAuthPathPrefix(routePath: string): boolean {
  return AUTH_PREFIX_PATH_REGEX.test(routePath);
}

export function hasRecoveryAuthSdkCall(
  calls?: ReadonlyArray<{ method: string }>,
): boolean {
  if (!calls || calls.length === 0) return false;
  return calls.some((c) =>
    RECOVERY_AUTH_SDK_METHODS.has(stripControlChars(c.method).trim()),
  );
}

export function hasSignOutOnlyAuthSdkCalls(
  calls?: ReadonlyArray<{ method: string }>,
): boolean {
  if (!calls || calls.length === 0) return false;
  const methods = calls
    .map((c) => stripControlChars(c.method).trim())
    .filter(Boolean);
  return methods.length > 0 && methods.every((m) => m === "signOut");
}

const PUBLIC_AUTH_EXACT_PATHS = new Set<string>([
  "/login",
  "/signin",
  "/sign-in",
  "/signup",
  "/sign-up",
  "/register",
  "/token",
  "/refresh",
  "/refresh-token",
  "/forgot-password",
  "/reset-password",
  "/verify-email",
  "/resend-verification",
  "/resend-confirmation",
  "/resend-verify",
  "/users/login",
  "/users/signin",
  "/users/signup",
  "/users/register",
  "/user/login",
  "/user/signin",
  "/user/signup",
  "/user/register",
  "/accounts/login",
  "/accounts/signin",
  "/accounts/signup",
  "/accounts/register",
  "/accounts/password/reset",
  "/login/access-token",
  "/auth/login",
  "/auth/signin",
  "/auth/sign-in",
  "/auth/signup",
  "/auth/sign-up",
  "/auth/register",
  "/auth/callback",
  "/auth/confirm",
  "/auth/verify",
  "/auth/verify-email",
  "/auth/resend-confirmation",
  "/auth/resend-verification",
  "/auth/resend-verify",
  "/auth/forgot-password",
  "/auth/reset-password",
  "/auth/token",
  "/auth/refresh",
  "/auth/csrf",
  "/auth/providers",
  "/auth/session",
  "/oauth/authorize",
  "/oauth/token",
  "/oauth/callback",
  "/oauth2/authorize",
  "/oauth2/token",
  "/oauth2/callback",
  "/sso/callback",
  "/saml/acs",
  "/saml/metadata",
  "/oidc/callback",
]);

const WEBHOOK_NON_PROVIDER_SEG1 = new Set<string>([
  "test",
  "verify",
  "manage",
  "list",
  "create",
  "subscriptions",
]);

const WEBHOOK_NON_PROVIDER_SEG0 = new Set<string>([
  "user",
  "users",
  "account",
  "accounts",
  "admin",
  "internal",
  "developer",
  "developers",
  "test",
]);

const PROTECTED_FIRST_SEGMENTS = new Set<string>([
  "developer",
  "developers",
  "account",
  "accounts",
  "user",
  "me",
  "dashboard",
  "settings",
  "billing",
  "orders",
]);

const PUBLIC_UNAUTH_EXACT_PATHS = new Set<string>([
  "/health",
  "/healthz",
  "/ready",
  "/readyz",
  "/live",
  "/livez",
  "/ping",
  "/version",
  "/status",
  "/openapi.json",
  "/swagger.json",
  "/docs",
  "/robots.txt",
  "/sitemap.xml",
]);

/**
 * Whole-segment route path normalization:
 * 1. Ensure leading `/`, collapse `//`, strip trailing `/` (unless `/`).
 * 2. Loop-strip `/api` and `/v[0-9]+` strictly on whole-segment boundaries
 *    (so `/api-keys` stays `/api-keys` and `/v1beta/models` stays `/v1beta/models`).
 * 3. Normalize dynamic parameter syntax (`:param`, `[param]`, `[...param]`,
 *    `[[...param]]`, `<type:param>`, `<param>`, `{param:constraint}`) to `{param}`.
 * 4. Lowercase.
 */
export function normalizeRoutePath(rawPath: string): string {
  let p = stripControlChars(rawPath).trim();
  if (!p.startsWith("/")) {
    p = `/${p}`;
  }
  p = p.replace(/\/{2,}/g, "/");
  if (p.length > 1 && p.endsWith("/")) {
    p = p.replace(/\/+$/, "") || "/";
  }

  let changed = true;
  while (changed) {
    changed = false;
    if (/^\/api(?=\/|$)/i.test(p)) {
      p = p.replace(/^\/api(?=\/|$)/i, "") || "/";
      changed = true;
    }
    if (/^\/v[0-9]+(?=\/|$)/i.test(p)) {
      p = p.replace(/^\/v[0-9]+(?=\/|$)/i, "") || "/";
      changed = true;
    }
  }

  // Normalize per-segment dynamic parameters
  const segments = p.split("/").map((seg) => {
    if (!seg) return seg;
    // Optional / catch-all Next.js: [[...param]] or [...param]
    const catchAll = /^\[\[\.\.\.([^\]]+)\]\]$|^\[\.\.\.([^\]]+)\]$/.exec(seg);
    if (catchAll) {
      return `{${catchAll[1] ?? catchAll[2]}}`;
    }
    // Bracket param: [param]
    const bracket = /^\[([^\]]+)\]$/.exec(seg);
    if (bracket) {
      return `{${bracket[1]}}`;
    }
    // Flask/Django angle param: <type:param> or <param>
    const angle = /^<(?:[^:>]+:)?([^>]+)>$/.exec(seg);
    if (angle) {
      return `{${angle[1]}}`;
    }
    // Express/Rails/Sinatra/Go colon param: :param
    const colon = /^:([A-Za-z0-9_]+)$/.exec(seg);
    if (colon) {
      return `{${colon[1]}}`;
    }
    // Curly param with optional constraint: {param:int} or {param?}
    const curly = /^\{([A-Za-z0-9_]+)(?::[^}]+|\?)?\}$/.exec(seg);
    if (curly) {
      return `{${curly[1]}}`;
    }
    return seg;
  });

  const joined = segments.join("/") || "/";
  return joined.toLowerCase();
}

export interface ClassifyRouteAuthResult {
  normalized_path: string;
  auth_class: RouteAuthClass;
}

/**
 * Classifies an HTTP route `(method, rawPath)` into one of 5 canonical auth classes
 * using the exact 8-step precedence order (default-deny).
 */
export function classifyRouteAuth(
  method: string,
  rawPath: string,
): ClassifyRouteAuthResult {
  const methodUpper = stripControlChars(method).trim().toUpperCase();
  const norm = normalizeRoutePath(rawPath);
  const segs = norm.split("/").filter((s) => s.length > 0);

  // 1. Hard floor (mutations ONLY — NOT "ANY")
  if (
    methodUpper === "DELETE" ||
    methodUpper === "PUT" ||
    methodUpper === "PATCH"
  ) {
    return { normalized_path: norm, auth_class: "session_protected_required" };
  }

  // 2. Admin / internal always protected (BEFORE public auth & session_termination)
  if (segs[0] === "admin" || segs[0] === "internal") {
    return { normalized_path: norm, auth_class: "session_protected_required" };
  }

  // 2b. Explicit logout / signout routes with no recovery/verification path segment
  if (LOGOUT_SIGNOUT_SEGMENT_REGEX.test(norm) && !hasRecoveryPathSegment(norm)) {
    return { normalized_path: norm, auth_class: "session_termination" };
  }

  // 3. Public auth endpoints (EXACT allowlist — NEVER blanket /auth/*)
  const is3SegCallback =
    segs.length === 3 &&
    (segs[0] === "auth" || segs[0] === "oauth" || segs[0] === "oauth2") &&
    segs[1] === "callback";

  // Section 2.3 Addendum: 4-segment /auth/oauth/{provider}/callback and /auth/oauth2/{provider}/callback
  const is4SegAuthOauthCallback =
    segs.length === 4 &&
    segs[0] === "auth" &&
    (segs[1] === "oauth" || segs[1] === "oauth2") &&
    segs[3] === "callback";

  if (
    /nextauth/i.test(rawPath) ||
    PUBLIC_AUTH_EXACT_PATHS.has(norm) ||
    is3SegCallback ||
    is4SegAuthOauthCallback
  ) {
    return { normalized_path: norm, auth_class: "public_auth_endpoint" };
  }

  // 4. Public webhooks (POST or ANY ONLY; MUST have provider segment, NOT bare /webhooks)
  if (methodUpper === "POST" || methodUpper === "ANY") {
    const isPrefixWebhook =
      segs.length === 2 &&
      (segs[0] === "webhook" || segs[0] === "webhooks") &&
      segs[1] !== undefined &&
      !WEBHOOK_NON_PROVIDER_SEG1.has(segs[1]);

    const isSuffixWebhook =
      segs.length === 2 &&
      (segs[1] === "webhook" || segs[1] === "webhooks") &&
      segs[0] !== undefined &&
      !WEBHOOK_NON_PROVIDER_SEG0.has(segs[0]);

    if (isPrefixWebhook || isSuffixWebhook) {
      return {
        normalized_path: norm,
        auth_class: "public_webhook_signature_required",
      };
    }
  }

  // 5. Other protected prefixes
  if (segs[0] !== undefined && PROTECTED_FIRST_SEGMENTS.has(segs[0])) {
    return { normalized_path: norm, auth_class: "session_protected_required" };
  }

  // 6. GraphQL
  if (norm === "/graphql" || norm === "/gql") {
    return { normalized_path: norm, auth_class: "graphql_endpoint" };
  }

  // 7. Public unauthenticated (GET, HEAD, ANY ONLY — NOT POST)
  if (
    methodUpper === "GET" ||
    methodUpper === "HEAD" ||
    methodUpper === "ANY"
  ) {
    if (
      PUBLIC_UNAUTH_EXACT_PATHS.has(norm) ||
      norm.startsWith("/.well-known/")
    ) {
      return { normalized_path: norm, auth_class: "public_unauthenticated" };
    }
  }

  // 8. Default deny
  return { normalized_path: norm, auth_class: "session_protected_required" };
}

function resolveRouteOverride(
  routeOverrides: RouteOverridesMap | undefined,
  routeId: string,
  methodUpper: string,
  rawPath: string,
): RouteOverrideEntry | undefined {
  if (!routeOverrides) return undefined;
  if (routeOverrides[routeId]) return routeOverrides[routeId];
  const cleanRaw = rawPath.trim() || "/";
  const exactMethodPath = `${methodUpper} ${cleanRaw}`;
  if (routeOverrides[exactMethodPath]) return routeOverrides[exactMethodPath];
  const noTrailing = cleanRaw.length > 1 ? cleanRaw.replace(/\/+$/, "") : cleanRaw;
  return routeOverrides[`${methodUpper} ${noTrailing}`];
}

function classifyGuardOverride(
  baseClass: RouteAuthClass,
  guardDetails?: ReadonlyArray<{ guard_kind?: string }>,
): RouteAuthClass {
  if (baseClass !== "session_protected_required") {
    return baseClass;
  }
  if (!guardDetails || guardDetails.length === 0) {
    return baseClass;
  }
  const kinds = new Set(
    guardDetails.map((g) => g.guard_kind).filter((k): k is string => Boolean(k)),
  );
  // Mixed session/cookie + bearer routes must retain session protection (and CSRF U3-04 binding)
  if (kinds.has("session")) {
    return "session_protected_required";
  }
  if (kinds.has("api_key_bearer")) {
    return "api_key_bearer";
  }
  if (kinds.has("secret_bearer")) {
    return "cron_secret_bearer";
  }
  return baseClass;
}

/**
 * Classifies all `entry_points[]` from an Engine 1 structural map, applying
 * explicit `route_overrides` first (emitting `class_source: "override"`), then
 * positive `guard_details` bearer classification (`api_key_bearer` /
 * `cron_secret_bearer`), sanitizing strings and sorting by `route_id`.
 */
export function classifyAllRoutes(
  entryPoints: Engine1StructuralMap["entry_points"],
  routeOverrides?: RouteOverridesMap,
): RouteAuthClassification[] {
  const results: RouteAuthClassification[] = entryPoints.map((ep) => {
    const method = stripControlChars(ep.method).trim().toUpperCase();
    const rawPath = stripControlChars(ep.path);
    const routeId = stripControlChars(ep.route_id);
    const guardStatus = ep.guard_status;
    const override = resolveRouteOverride(routeOverrides, routeId, method, rawPath);
    if (override) {
      return {
        route_id: routeId,
        method,
        raw_path: rawPath,
        normalized_path: normalizeRoutePath(rawPath),
        auth_class: override.class,
        class_source: "override",
        override_reason: stripControlChars(override.reason),
        ...(guardStatus ? { guard_status: guardStatus } : {}),
      };
    }

    const base = classifyRouteAuth(method, rawPath);
    const hasRecoverySignal =
      hasRecoveryAuthSdkCall(ep.auth_sdk_calls) ||
      hasRecoveryPathSegment(base.normalized_path) ||
      hasRecoveryPathSegment(rawPath);

    let refinedClass = classifyGuardOverride(base.auth_class, ep.guard_details);
    if (!hasRecoverySignal) {
      if (
        base.auth_class === "session_termination" ||
        hasSignOutOnlyAuthSdkCalls(ep.auth_sdk_calls)
      ) {
        refinedClass = "session_termination";
      }
    } else if (base.auth_class === "session_termination" && PUBLIC_AUTH_EXACT_PATHS.has(base.normalized_path)) {
      refinedClass = "public_auth_endpoint";
    } else if (base.auth_class === "session_termination") {
      refinedClass = "public_auth_endpoint";
    }

    const needsReview = guardStatus === "unresolved_dynamic";
    const reviewReason = needsReview
      ? stripControlChars(ep.guard_unresolved_reason ?? "unresolved_dynamic").trim() ||
        "unresolved_dynamic"
      : undefined;

    return {
      route_id: routeId,
      method,
      raw_path: rawPath,
      normalized_path: base.normalized_path,
      auth_class: refinedClass,
      ...(guardStatus ? { guard_status: guardStatus } : {}),
      ...(needsReview ? { review_status: "needs_review" as const } : {}),
      ...(reviewReason ? { review_reason: reviewReason } : {}),
    };
  });

  return sortRouteAuthClassifications(results);
}
