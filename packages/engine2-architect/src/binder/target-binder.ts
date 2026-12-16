import {
  ARCHITECTURE_SCHEMA_VERSION,
  ArchitectureOutputSchema,
  type ArchitectureOutput,
  type AssuranceLevel,
  type CategoryId,
  type OsCommandSinkTarget,
  type RealtimeStreamTarget,
  type Requirement,
  type RequirementTargets,
  type RouteAuthClassification,
  type SqlTableTarget,
  type TargetScope,
  type ConfigLoaderInventoryItem,
} from "../schemas/architecture-output.js";
import {
  getEngine1CompatibilityWarnings,
  type Engine1StructuralMap,
  type LoadedEngine1Map,
} from "../schemas/engine1-input.js";
import { loadAsvsCatalog } from "../data/asvs-loader.js";
import type { RouteOverridesMap } from "../config.js";
import {
  REQUIREMENT_CATALOG,
  type CatalogRequirement,
} from "../catalog/requirements.js";
import {
  assuranceLevelRank,
  classifyDomain,
  type ClassifyDomainOptions,
} from "../classifiers/domain.js";
import {
  classifyFileScope,
  normalizeRepoFilePath,
  resolveFrameworkForFile,
  type FileScope,
} from "../classifiers/file-scope.js";
import {
  hasAuthPathPrefix,
  hasRecoveryAuthSdkCall,
  hasRecoveryPathSegment,
} from "../classifiers/route-auth.js";
import {
  detectFeatures,
  isEncryptedColumnName,
  type FeatureDetectionResult,
  type TableRecord,
} from "../detectors/features.js";
import {
  canonicalizeIdentifier,
  singularizeWord,
} from "../utils/canonicalize.js";
import {
  byteCompare,
  computeArchitectureHash,
  computeCatalogFingerprint,
  sortRequirements,
  sortStrings,
  sortUniqueStrings,
  sortUnmappedSurfaceWarnings,
  sortConfigLoaders,
} from "../utils/hash.js";
import { UNTRUSTED_DATA_NOTICE, stripControlChars } from "../utils/sanitize.js";

const AUTH_TABLE_TERMS = new Set([
  "user",
  "session",
  "account",
  "credential",
  "login",
]);
const AUTH_RATE_LIMIT_TABLE_REGEX =
  /(?:^|_)(?:auth|login|session|credential).*rate[_-]?limit|rate[_-]?limit.*(?:auth|login|session|credential)/i;
const PASSWORD_COLUMN_REGEX = /^password(?:_hash|_digest)?$/i;
const AUTH_ENV_REGEX =
  /^(?:AUTH|JWT|SESSION|NEXTAUTH|CLERK|SUPABASE|OAUTH|OIDC|SSO|SAML|COOKIE|SIGNING)[A-Z0-9_]*$|_(?:AUTH|JWT|SESSION|TOKEN)_/i;

const DB_ENV_REGEX =
  /^(?:DATABASE_URL|DIRECT_URL|DB_[A-Z0-9_]+|POSTGRES_[A-Z0-9_]+|PG[A-Z0-9_]+|MYSQL_[A-Z0-9_]+|MONGO[A-Z0-9_]*|SQLITE[A-Z0-9_]*|PRISMA[A-Z0-9_]*)$/i;

const PAYMENT_TABLE_TERMS = new Set([
  "payment",
  "invoice",
  "subscription",
  "billing",
  "checkout",
  "payout",
  "ledger",
]);
const PAYMENT_ROUTE_SEGMENTS = new Set([
  "billing",
  "checkout",
  "payment",
  "stripe",
  "invoice",
  "subscription",
  "payout",
]);
const PAYMENT_ENV_REGEX =
  /^(?:STRIPE|PAYPAL|PADDLE|BRAINTREE|ADYEN|RAZORPAY)_[A-Z0-9_]+$/i;

const UPLOAD_ROUTE_SEGMENTS = new Set([
  "upload",
  "file",
  "media",
  "attachment",
  "avatar",
  "import",
]);
const STORAGE_ENV_REGEX =
  /^(?:S3|AWS|STORAGE|GCS|BUCKET|UPLOADTHING|R2|BLOB)_[A-Z0-9_]+$/i;

const AI_SDK_REGEX =
  /(?:openai|anthropic|gemini|google[-_]?gen|langchain|langgraph|mcp|modelcontextprotocol|crewai|autogen|groq|cohere|mistral|deepseek|openrouter|\bai\b)/i;
const AI_ENV_REGEX =
  /^(?:OPENAI|ANTHROPIC|GEMINI|GOOGLE_GENERATIVE_AI|GOOGLE_AI|GROQ|OPENROUTER|DEEPSEEK|MISTRAL|COHERE)_[A-Z0-9_]+$/i;
const AI_STRONG_ROUTE_SEGMENTS = new Set([
  "ai",
  "chat",
  "llm",
  "mcp",
  "prompt",
  "completion",
  "generate",
  "assistant",
  "copilot",
  "rag",
  "embed",
  "inference",
  "infer",
]);
const AGENT_CRUD_LEAF_SEGMENTS = new Set([
  "history",
  "activity",
  "recent-activity",
  "audit",
  "log",
  "logs",
  "feedback",
  "location",
  "settings",
  "config",
  "preferences",
  "profile",
  "connection",
  "email-connection",
  "status",
  "health",
  "metrics",
  "keys",
  "key",
]);

const JWT_PKG_REGEX =
  /^(?:jsonwebtoken|jose|pyjwt|python-jose|authlib|firebase\/php-jwt|tymon\/jwt-auth|lcobucci\/jwt|github\.com\/golang-jwt\/jwt|io\.jsonwebtoken:|system\.identitymodel\.tokens\.jwt|jwt)$/i;
const JWT_GUARD_OR_PATH_REGEX = /(?:jwt|jose|oidc|bearer[_-]?jwt)/i;
const CREDENTIAL_OAUTH_MFA_PATH_REGEX =
  /(?:^|\/)(?:oauth|oidc|saml|sso|mfa|totp|2fa|webauthn|passkey|password|change-password|reset-password|forgot-password|login|signin|sign-in|signup|sign-up|register|callback)(?:\/|$)/i;
const CREDENTIAL_OAUTH_MFA_GUARD_REGEX =
  /(?:oauth|oidc|saml|sso|mfa|totp|2fa|webauthn|passkey|password)/i;
const F104_PASSIVE_SESSION_SDK_METHODS = new Set([
  "getUser",
  "getSession",
  "refreshSession",
]);

const MULTITENANCY_TERMS = new Set([
  "tenant",
  "organization",
  "org",
  "workspace",
  "team",
  "role",
  "permission",
  "membership",
]);

const WEBHOOK_ENV_REGEX = /WEBHOOK|SVIX/i;

const PII_TERMS = new Set([
  "ssn",
  "national_id",
  "passport",
  "dob",
  "date_of_birth",
  "credit_card",
  "tax_id",
  "medical_record",
  "patient",
  "health_record",
  "phone_number",
  "home_address",
]);
const CRYPTO_ENV_REGEX = /KEY|SECRET|KMS|ENCRYPT/i;
const PUBLIC_CLIENT_ENV_PREFIX_REGEX =
  /^(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC|PUBLIC)_/i;
const PUBLIC_KEY_SUFFIX_REGEX = /_(?:ANON|PUBLIC|PUBLISHABLE)_KEY$/i;
const NON_CRYPTO_API_KEY_ENV_REGEX = /_API_KEY$/i;
const NON_PASSWORD_HASH_COLUMN_REGEX =
  /(?:^|_)(?:key|token|secret|api_key)_(?:hash|digest)$/i;
const PII_CONTACT_COLUMN_REGEX =
  /^(?:phone(?:_e164|_number)?|mobile(?:_number)?|email(?:_address)?)$/i;

function isCryptoEnvVar(name: string): boolean {
  if (!CRYPTO_ENV_REGEX.test(name)) return false;
  if (PUBLIC_CLIENT_ENV_PREFIX_REGEX.test(name)) return false;
  if (PUBLIC_KEY_SUFFIX_REGEX.test(name)) return false;
  if (NON_CRYPTO_API_KEY_ENV_REGEX.test(name)) return false;
  return true;
}

const REALTIME_ROUTE_SEGMENTS = new Set(["stream", "events", "ws", "socket"]);

const CSRF_SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

const CRON_JOB_ROUTE_REGEX = /(?:^|\/)(?:cron|jobs|tasks|worker|queue)(?:\/|$)/i;

const CONTAINER_CICD_INFRA_BASENAME_REGEX =
  /^(?:dockerfile(?:\.[^/]+)?|docker-compose[^/]*\.ya?ml)$/i;
const CONTAINER_CICD_INFRA_EXT_REGEX = /\.tf$/i;
const CONTAINER_CICD_INFRA_PATH_REGEX =
  /(?:^|\/)(?:\.github\/workflows\/|k8s\/)/i;

function isCronOrJobRoute(route: RouteAuthClassification): boolean {
  return (
    CRON_JOB_ROUTE_REGEX.test(route.raw_path) ||
    CRON_JOB_ROUTE_REGEX.test(route.normalized_path)
  );
}

function isContainerOrCicdInfraFile(filePath: string): boolean {
  const norm = normalizeRepoFilePath(filePath);
  const lastSlash = norm.lastIndexOf("/");
  const basename = lastSlash >= 0 ? norm.slice(lastSlash + 1) : norm;
  return (
    CONTAINER_CICD_INFRA_BASENAME_REGEX.test(basename) ||
    CONTAINER_CICD_INFRA_EXT_REGEX.test(basename) ||
    CONTAINER_CICD_INFRA_PATH_REGEX.test(norm)
  );
}

function emptyTargets(): RequirementTargets {
  return {
    route_ids: [],
    sql_tables: [],
    env_vars: [],
    sdk_calls: [],
    files: [],
  };
}

function finalizeTargets(raw: RequirementTargets): RequirementTargets {
  const dedupSqlTargets = new Map<string, SqlTableTarget>();
  for (const st of raw.sql_table_targets ?? []) {
    const cleanName = stripControlChars(st.name);
    if (!cleanName) continue;
    dedupSqlTargets.set(`${st.dialect}::${cleanName}`, {
      dialect: st.dialect,
      name: cleanName,
    });
  }
  const sortedSqlTargets = [...dedupSqlTargets.values()].sort(
    (a, b) => byteCompare(a.dialect, b.dialect) || byteCompare(a.name, b.name),
  );
  const out: RequirementTargets = {
    route_ids: sortUniqueStrings(raw.route_ids.map(stripControlChars).filter(Boolean)),
    sql_tables: sortUniqueStrings(
      [...raw.sql_tables, ...sortedSqlTargets.map((t) => t.name)]
        .map(stripControlChars)
        .filter(Boolean),
    ),
    env_vars: sortUniqueStrings(raw.env_vars.map(stripControlChars).filter(Boolean)),
    sdk_calls: sortUniqueStrings(raw.sdk_calls.map(stripControlChars).filter(Boolean)),
    files: sortUniqueStrings(raw.files.map(stripControlChars).filter(Boolean)),
  };
  if (sortedSqlTargets.length > 0) {
    out.sql_table_targets = sortedSqlTargets;
  }
  if (raw.realtime_streams && raw.realtime_streams.length > 0) {
    out.realtime_streams = [...raw.realtime_streams]
      .map((s) => ({
        route_id: stripControlChars(s.route_id),
        kinds: sortUniqueStrings(s.kinds.map(stripControlChars).filter(Boolean)),
        ...(s.max_duration_s !== undefined ? { max_duration_s: s.max_duration_s } : {}),
        ...(s.proxy_buffering_disabled !== undefined
          ? { proxy_buffering_disabled: s.proxy_buffering_disabled }
          : {}),
      }))
      .filter((s) => s.route_id.length > 0)
      .sort((a, b) => byteCompare(a.route_id, b.route_id));
  }
  if (raw.os_command_sinks && raw.os_command_sinks.length > 0) {
    out.os_command_sinks = [...raw.os_command_sinks]
      .map((sink) => {
        const cleanFile = normalizeRepoFilePath(stripControlChars(sink.file));
        return {
          route_id: sink.route_id ? stripControlChars(sink.route_id) : null,
          file: cleanFile,
          line: sink.line,
          location: `${cleanFile}:${sink.line}`,
          api: stripControlChars(sink.api),
          command_dynamic: Boolean(sink.command_dynamic),
          shell: sink.shell,
          shell_expr: sink.shell_expr ? stripControlChars(sink.shell_expr) : null,
          guard_status: sink.guard_status,
          guards: sortUniqueStrings(sink.guards.map(stripControlChars).filter(Boolean)),
          sql_tables: sortUniqueStrings(
            sink.sql_tables.map(stripControlChars).filter(Boolean),
          ),
        };
      })
      .filter((s) => s.file.length > 0 && s.api.length > 0)
      .sort(
        (a, b) =>
          byteCompare(a.route_id ?? "", b.route_id ?? "") ||
          byteCompare(a.file, b.file) ||
          a.line - b.line ||
          byteCompare(a.api, b.api),
      );
  }
  return out;
}

function bindTablesList(tables: readonly TableRecord[]): {
  sql_tables: string[];
  sql_table_targets: SqlTableTarget[];
} {
  return {
    sql_tables: tables.map((t) => t.name),
    sql_table_targets: tables.map((t) => ({ dialect: t.dialect, name: t.name })),
  };
}

function extractRouteTouchedTables(
  ep: Engine1StructuralMap["entry_points"][number],
): string[] {
  const names: string[] = [];
  for (const raw of [...ep.db_reads, ...ep.db_writes]) {
    const clean = stripControlChars(raw).trim();
    if (!clean) continue;
    if (clean === "sqlite:dynamic" || clean.startsWith("supabase_rpc:")) continue;
    names.push(clean.startsWith("supabase:") ? clean.slice("supabase:".length) : clean);
  }
  return sortUniqueStrings(names.filter(Boolean));
}

function buildOsCommandSinks(
  routes: readonly RouteAuthClassification[],
  entryPointById: ReadonlyMap<string, Engine1StructuralMap["entry_points"][number]>,
  map: Engine1StructuralMap,
  features: FeatureDetectionResult,
): OsCommandSinkTarget[] {
  const sinks: OsCommandSinkTarget[] = [];
  const coveredCallKeys = new Set<string>();

  for (const route of routes) {
    const ep = entryPointById.get(route.route_id);
    if (!ep || !ep.os_command_calls || ep.os_command_calls.length === 0) continue;
    if (resolveFileScope(ep.file_path, map, features) === "non_runtime") continue;

    const guards = sortUniqueStrings(
      (ep.guards ?? []).map(stripControlChars).filter(Boolean),
    );
    const guard_status: OsCommandSinkTarget["guard_status"] =
      guards.length > 0
        ? "guarded"
        : ep.guard_status === "unresolved_dynamic"
          ? "unresolved_dynamic"
          : "unguarded";
    const touchedTables = extractRouteTouchedTables(ep);

    for (const call of ep.os_command_calls) {
      const cleanFile = normalizeRepoFilePath(stripControlChars(call.file));
      const cleanApi = stripControlChars(call.api);
      if (!cleanFile || !cleanApi) continue;
      if (resolveFileScope(cleanFile, map, features) === "non_runtime") continue;
      coveredCallKeys.add(`${cleanFile}::${call.line}::${cleanApi}`);
      sinks.push({
        route_id: route.route_id,
        file: cleanFile,
        line: call.line,
        location: `${cleanFile}:${call.line}`,
        api: cleanApi,
        command_dynamic: Boolean(call.command_dynamic),
        shell: call.shell ?? "unset",
        shell_expr: call.shell_expr ? stripControlChars(call.shell_expr) : null,
        guard_status,
        guards,
        sql_tables: touchedTables,
      });
    }
  }

  for (const call of map.os_command_calls ?? []) {
    const cleanFile = normalizeRepoFilePath(stripControlChars(call.file));
    const cleanApi = stripControlChars(call.api);
    if (!cleanFile || !cleanApi) continue;
    const scope = resolveFileScope(cleanFile, map, features);
    if (scope !== "runtime_server" && scope !== "runtime_client") continue;
    const key = `${cleanFile}::${call.line}::${cleanApi}`;
    if (coveredCallKeys.has(key)) continue;
    sinks.push({
      route_id: null,
      file: cleanFile,
      line: call.line,
      location: `${cleanFile}:${call.line}`,
      api: cleanApi,
      command_dynamic: Boolean(call.command_dynamic),
      shell: call.shell ?? "unset",
      shell_expr: call.shell_expr ? stripControlChars(call.shell_expr) : null,
      guard_status: "unguarded",
      guards: [],
      sql_tables: [],
    });
  }

  return sinks;
}

function isAuthSecurityTable(table: TableRecord): boolean {
  if (identifierHasAnyTerm(table.name, AUTH_TABLE_TERMS)) return true;
  if (AUTH_RATE_LIMIT_TABLE_REGEX.test(table.name)) return true;
  if (table.columns.some((col) => PASSWORD_COLUMN_REGEX.test(col))) return true;
  if (
    (table.column_records ?? []).some(
      (cr) => cr.sensitive_hint === "password",
    )
  ) {
    return true;
  }
  return false;
}

function countTargets(t: RequirementTargets): number {
  return (
    t.route_ids.length +
    t.sql_tables.length +
    t.env_vars.length +
    t.sdk_calls.length +
    t.files.length
  );
}

function routePathHasAnySegment(
  normalizedPath: string,
  segments: ReadonlySet<string>,
  singularize: boolean,
): boolean {
  const segs = normalizedPath
    .split("/")
    .filter((s) => s.length > 0 && !(s.startsWith("{") && s.endsWith("}")));
  for (const s of segs) {
    const lower = s.toLowerCase();
    if (segments.has(lower)) return true;
    if (singularize && segments.has(singularizeWord(lower))) return true;
  }
  return false;
}

function identifierHasAnyTerm(
  value: string,
  terms: ReadonlySet<string>,
): boolean {
  const tokens = canonicalizeIdentifier(value).all;
  for (const tok of tokens) {
    if (terms.has(tok)) return true;
  }
  return false;
}

function isConditionMet(
  req: CatalogRequirement,
  map: Engine1StructuralMap,
  features: FeatureDetectionResult,
  activeSet: ReadonlySet<CategoryId>,
): boolean {
  switch (req.condition) {
    case "always_when_category_active":
      return activeSet.has(req.category);
    case "csrf_applicable":
      return (
        activeSet.has("F1_AUTH_SESSIONS") ||
        (activeSet.has("F15_FRONTEND_TEMPLATES") && map.entry_points.length > 0)
      );
    case "nextjs_with_f1":
      return (
        activeSet.has("F1_AUTH_SESSIONS") &&
        map.packages.some((p) => p.framework === "nextjs")
      );
    case "has_graphql_endpoint":
      return (
        activeSet.has(req.category) &&
        features.route_auth_classifications.some(
          (r) => r.auth_class === "graphql_endpoint",
        )
      );
    case "has_cron_or_job_route":
      return (
        activeSet.has(req.category) &&
        features.route_auth_classifications.some(isCronOrJobRoute)
      );
    case "has_container_or_cicd_infra":
      return (
        activeSet.has(req.category) &&
        features.infra_config_files.some(isContainerOrCicdInfraFile)
      );
  }
}

function resolveFileScope(
  rawPath: string,
  map: Engine1StructuralMap,
  features: FeatureDetectionResult,
): FileScope {
  const norm = normalizeRepoFilePath(stripControlChars(rawPath));
  const existing =
    features.file_scopes.get(norm) ?? features.file_scopes.get(rawPath);
  if (existing) return existing;
  const framework = resolveFrameworkForFile(norm, map.packages);
  return classifyFileScope({ path: norm, directives: [], framework });
}

/**
 * Resolves exact Engine 1 target pointers for a catalog requirement according to
 * the 18-category Target Binding Matrix.
 */
function bindTargetsForRequirement(
  req: CatalogRequirement,
  map: Engine1StructuralMap,
  features: FeatureDetectionResult,
): RequirementTargets {
  if (req.default_target_scope === "repo_wide") {
    return emptyTargets();
  }

  const routes = features.route_auth_classifications;
  const entryPointById = new Map<string, Engine1StructuralMap["entry_points"][number]>();
  for (const ep of map.entry_points) {
    entryPointById.set(stripControlChars(ep.route_id), ep);
  }

  const allRouteIds = routes.map((r) => r.route_id);
  const protectedRouteIds = routes
    .filter(
      (r) =>
        r.auth_class === "session_protected_required" ||
        r.auth_class === "api_key_bearer",
    )
    .map((r) => r.route_id);
  const protectedOrGraphqlRouteIds = routes
    .filter(
      (r) =>
        r.auth_class === "session_protected_required" ||
        r.auth_class === "api_key_bearer" ||
        r.auth_class === "cron_secret_bearer" ||
        r.auth_class === "graphql_endpoint",
    )
    .map((r) => r.route_id);
  const allEnvNames = features.runtime_env_vars.map((e) => e.name);
  const authOrProtectedRouteIds = routes
    .filter(
      (r) =>
        r.auth_class === "public_auth_endpoint" ||
        r.auth_class === "session_termination" ||
        r.auth_class === "session_protected_required" ||
        r.auth_class === "api_key_bearer",
    )
    .map((r) => r.route_id);
  const sessionAndAuthRouteIds = routes
    .filter(
      (r) =>
        r.auth_class === "public_auth_endpoint" ||
        r.auth_class === "session_termination" ||
        r.auth_class === "session_protected_required",
    )
    .map((r) => r.route_id);
  const hasJwtInfra =
    map.lockfile_dependencies.some((d) => JWT_PKG_REGEX.test(d.name)) ||
    allEnvNames.some((n) => /(?:^|_)JWT(?:_|$)/i.test(n));
  const jwtRouteIds = routes
    .filter((r) => {
      if (
        r.auth_class === "public_auth_endpoint" ||
        r.auth_class === "session_termination" ||
        r.auth_class === "session_protected_required"
      ) {
        return true;
      }
      if (r.auth_class === "api_key_bearer") {
        const ep = entryPointById.get(r.route_id);
        const hasRouteJwtSignal =
          JWT_GUARD_OR_PATH_REGEX.test(r.normalized_path) ||
          JWT_GUARD_OR_PATH_REGEX.test(r.raw_path) ||
          (ep?.guards ?? []).some((g) => JWT_GUARD_OR_PATH_REGEX.test(g));
        return hasRouteJwtSignal || (sessionAndAuthRouteIds.length === 0 && hasJwtInfra);
      }
      return false;
    })
    .map((r) => r.route_id);
  const matchedCredentialOauthMfaIds = routes
    .filter((r) => {
      if (r.auth_class === "session_termination") return false;
      const ep = entryPointById.get(r.route_id);
      if (r.auth_class === "public_auth_endpoint") return true;
      if (
        (ep?.auth_sdk_calls ?? []).some(
          (c) => !F104_PASSIVE_SESSION_SDK_METHODS.has(c.method),
        )
      ) {
        return true;
      }
      if (
        CREDENTIAL_OAUTH_MFA_PATH_REGEX.test(r.normalized_path) ||
        CREDENTIAL_OAUTH_MFA_PATH_REGEX.test(r.raw_path)
      ) {
        return true;
      }
      return (ep?.guards ?? []).some((g) => CREDENTIAL_OAUTH_MFA_GUARD_REGEX.test(g));
    })
    .map((r) => r.route_id);
  const f1CredentialOauthMfaRouteIds =
    matchedCredentialOauthMfaIds.length > 0
      ? matchedCredentialOauthMfaIds
      : sessionAndAuthRouteIds;
  // Browser-CSRF applies strictly to cookie/session endpoints (including session termination), excluding bearer-only & safe HTTP methods
  const csrfRouteIds = routes
    .filter(
      (r) =>
        (r.auth_class === "public_auth_endpoint" ||
          r.auth_class === "session_termination" ||
          r.auth_class === "session_protected_required") &&
        !CSRF_SAFE_METHODS.has(r.method.trim().toUpperCase()),
    )
    .map((r) => r.route_id);
  // F1-07 binds strictly to routes with recovery, verification, or callback evidence (excludes session_termination)
  const f1RecoveryCallbackRouteIds = routes
    .filter((r) => {
      if (r.auth_class === "session_termination") return false;
      const ep = entryPointById.get(r.route_id);
      if (hasRecoveryAuthSdkCall(ep?.auth_sdk_calls)) return true;
      const isAuthContext =
        r.auth_class === "public_auth_endpoint" ||
        hasAuthPathPrefix(r.normalized_path) ||
        hasAuthPathPrefix(r.raw_path);
      return (
        isAuthContext &&
        (hasRecoveryPathSegment(r.normalized_path) ||
          hasRecoveryPathSegment(r.raw_path))
      );
    })
    .map((r) => r.route_id);
  const cronOrJobRouteIds = routes
    .filter(isCronOrJobRoute)
    .map((r) => r.route_id);
  const graphqlRouteIds = routes
    .filter((r) => r.auth_class === "graphql_endpoint")
    .map((r) => r.route_id);
  const webhookRouteIds = routes
    .filter((r) => r.auth_class === "public_webhook_signature_required")
    .map((r) => r.route_id);

  const allTablesBound = bindTablesList(features.tables);

  // Precompute server outbound SDK calls
  const serverSdkCalls = map.external_sdk_calls.filter(
    (c) => resolveFileScope(c.file_path, map, features) === "runtime_server",
  );
  const formatSdkCall = (c: Engine1StructuralMap["external_sdk_calls"][number]): string =>
    `${normalizeRepoFilePath(stripControlChars(c.file_path))}::${stripControlChars(c.call_expression)}`;

  switch (req.category) {
    case "U1_ACCESS_CONTROL":
      return finalizeTargets({
        route_ids: protectedOrGraphqlRouteIds,
        ...allTablesBound,
        env_vars: [],
        sdk_calls: [],
        files: [],
      });

    case "U2_INPUT_VALIDATION_INJECTION": {
      const osCommandSinks =
        req.id === "U2-02"
          ? buildOsCommandSinks(routes, entryPointById, map, features)
          : undefined;
      return finalizeTargets({
        route_ids: allRouteIds,
        ...allTablesBound,
        env_vars: [],
        sdk_calls: [],
        files: [],
        ...(osCommandSinks && osCommandSinks.length > 0
          ? { os_command_sinks: osCommandSinks }
          : {}),
      });
    }

    case "U3_TRANSPORT_HEADERS_CONFIG":
      // Only U3-04 (CSRF) uses bound_targets; others are repo_wide.
      return finalizeTargets({
        route_ids: req.id === "U3-04" ? csrfRouteIds : authOrProtectedRouteIds,
        sql_tables: [],
        env_vars: [],
        sdk_calls: [],
        files: [],
      });

    case "F1_AUTH_SESSIONS": {
      if (req.id === "F1-06") {
        // Next.js Middleware Advisory
        return finalizeTargets({
          route_ids: protectedRouteIds,
          sql_tables: [],
          env_vars: [],
          sdk_calls: [],
          files: map.next_middlewares.map((m) =>
            normalizeRepoFilePath(stripControlChars(m.file_path)),
          ),
        });
      }
      if (req.id === "F1-07") {
        // Password-reset, email-verification, and magic-link canonical origin & token safety
        return finalizeTargets({
          route_ids: f1RecoveryCallbackRouteIds,
          sql_tables: [],
          env_vars: [],
          sdk_calls: [],
          files: [],
        });
      }
      const authTables = bindTablesList(
        features.tables.filter(isAuthSecurityTable),
      );
      const authEnvs = allEnvNames.filter((n) => AUTH_ENV_REGEX.test(n));
      const f1RouteIds =
        req.id === "F1-03"
          ? sessionAndAuthRouteIds
          : req.id === "F1-02"
            ? jwtRouteIds
            : req.id === "F1-04"
              ? f1CredentialOauthMfaRouteIds
              : authOrProtectedRouteIds;
      return finalizeTargets({
        route_ids: f1RouteIds,
        ...authTables,
        env_vars: authEnvs,
        sdk_calls: [],
        files: [],
      });
    }

    case "F2_DATABASE_SQL_ORM": {
      // Per docs/finding-dialect-matrix.md: F2-02 (TLS DB transport + service accounts) is postgres-only;
      // F2-01 and F2-03 are dialect-agnostic across Postgres and SQLite.
      const dbTables =
        req.id === "F2-02"
          ? bindTablesList(features.tables.filter((t) => t.dialect === "postgres"))
          : allTablesBound;
      return finalizeTargets({
        route_ids: [],
        ...dbTables,
        env_vars: allEnvNames.filter((n) => DB_ENV_REGEX.test(n)),
        sdk_calls: [],
        files: [],
      });
    }

    case "F3_PAYMENTS_BILLING": {
      const paymentRoutes = routes
        .filter((r) =>
          routePathHasAnySegment(r.normalized_path, PAYMENT_ROUTE_SEGMENTS, true),
        )
        .map((r) => r.route_id);
      const paymentTables = bindTablesList(
        features.tables.filter((t) => identifierHasAnyTerm(t.name, PAYMENT_TABLE_TERMS)),
      );
      const paymentEnvs = allEnvNames.filter((n) => PAYMENT_ENV_REGEX.test(n));
      return finalizeTargets({
        route_ids: paymentRoutes,
        ...paymentTables,
        env_vars: paymentEnvs,
        sdk_calls: [],
        files: [],
      });
    }

    case "F4_FILE_UPLOAD_STORAGE": {
      const uploadRoutes = routes
        .filter((r) => {
          const ep = entryPointById.get(r.route_id);
          if (ep && (ep.has_multipart || ep.body_mode.toLowerCase() === "multipart")) {
            return true;
          }
          return routePathHasAnySegment(
            r.normalized_path,
            UPLOAD_ROUTE_SEGMENTS,
            true,
          );
        })
        .map((r) => r.route_id);
      const storageEnvs = allEnvNames.filter((n) => STORAGE_ENV_REGEX.test(n));
      return finalizeTargets({
        route_ids: uploadRoutes,
        sql_tables: [],
        env_vars: storageEnvs,
        sdk_calls: [],
        files: [],
      });
    }

    case "F5_OUTBOUND_HTTP_SSRF":
      return finalizeTargets({
        route_ids: [],
        sql_tables: [],
        env_vars: [],
        sdk_calls: serverSdkCalls.map(formatSdkCall),
        files: serverSdkCalls.map((c) =>
          normalizeRepoFilePath(stripControlChars(c.file_path)),
        ),
      });

    case "F6_AI_LLM_AGENTS": {
      const aiCalls = map.external_sdk_calls.filter(
        (c) =>
          AI_SDK_REGEX.test(c.provider) ||
          AI_SDK_REGEX.test(c.sdk_package) ||
          AI_SDK_REGEX.test(c.call_expression),
      );
      const aiFiles = new Set(
        aiCalls.map((c) => normalizeRepoFilePath(stripControlChars(c.file_path))),
      );
      const aiSymbols = new Set(
        aiCalls
          .map((c) => stripControlChars(c.enclosing_symbol_id ?? ""))
          .filter(Boolean),
      );
      const aiEnvs = allEnvNames.filter((n) => AI_ENV_REGEX.test(n));
      const aiRoutes = routes
        .filter((r) => {
          const ep = entryPointById.get(r.route_id);
          if (ep) {
            const hitsTracedAi =
              ep.traced_symbols.some((s) => aiSymbols.has(stripControlChars(s))) ||
              [
                normalizeRepoFilePath(stripControlChars(ep.file_path)),
                ...ep.traced_symbols.map((s) => {
                  const sep = s.indexOf("::");
                  return sep >= 0 ? normalizeRepoFilePath(stripControlChars(s.slice(0, sep))) : "";
                }),
              ].some((fp) => fp.length > 0 && aiFiles.has(fp));
            if (hitsTracedAi) return true;
          }
          if (routePathHasAnySegment(r.normalized_path, AI_STRONG_ROUTE_SEGMENTS, true)) {
            return true;
          }
          if (!routePathHasAnySegment(r.normalized_path, new Set(["agent"]), true)) {
            return false;
          }
          if ((ep?.os_command_calls?.length ?? 0) > 0) return true;
          const segs = r.normalized_path
            .split("/")
            .filter((s) => s.length > 0 && !(s.startsWith("{") && s.endsWith("}")));
          const leaf = (segs[segs.length - 1] ?? "").toLowerCase();
          if (AGENT_CRUD_LEAF_SEGMENTS.has(leaf)) return false;
          if (
            r.method.trim().toUpperCase() === "GET" &&
            (leaf === "agent" || leaf === "agents" || leaf === "run" || leaf === "runs")
          ) {
            return false;
          }
          return true;
        })
        .map((r) => r.route_id);
      return finalizeTargets({
        route_ids: aiRoutes,
        sql_tables: [],
        env_vars: aiEnvs,
        sdk_calls: aiCalls.map(formatSdkCall),
        files: [],
      });
    }

    case "F7_PUBLIC_API_GRAPHQL":
      return finalizeTargets({
        route_ids:
          req.id === "F7-03"
            ? graphqlRouteIds
            : req.id === "F7-05"
              ? cronOrJobRouteIds
              : allRouteIds,
        sql_tables: [],
        env_vars: [],
        sdk_calls: [],
        files: [],
      });

    case "F8_SECRETS_ENV_CONFIG":
      return finalizeTargets({
        route_ids: [],
        sql_tables: [],
        env_vars: allEnvNames,
        sdk_calls: [],
        files: [],
      });

    case "F9_MULTITENANCY_RBAC": {
      // RLS policies and `rls_enabled` apply strictly to postgres tables (SQLite has no RLS);
      // tenant/org/workspace/role/permission columns/tables match across both dialects.
      const postgresRlsTables = new Set<string>([
        ...map.sql_tables
          .filter((t) => t.dialect !== "sqlite" && t.rls_enabled)
          .map((t) => stripControlChars(t.name)),
        ...map.sql_policies.map((p) => stripControlChars(p.table)),
      ]);
      const tenantTables = bindTablesList(
        features.tables.filter(
          (t) =>
            (t.dialect === "postgres" && postgresRlsTables.has(t.name)) ||
            identifierHasAnyTerm(t.name, MULTITENANCY_TERMS) ||
            t.columns.some((c) => identifierHasAnyTerm(c, MULTITENANCY_TERMS)),
        ),
      );
      return finalizeTargets({
        route_ids: protectedRouteIds,
        ...tenantTables,
        env_vars: [],
        sdk_calls: [],
        files: [],
      });
    }

    case "F10_WEBHOOKS_ASYNC":
      return finalizeTargets({
        route_ids: webhookRouteIds,
        sql_tables: [],
        env_vars: allEnvNames.filter((n) => WEBHOOK_ENV_REGEX.test(n)),
        sdk_calls: [],
        files: [],
      });

    case "F11_SUPPLY_CHAIN_DEPS":
      return finalizeTargets({
        route_ids: [],
        sql_tables: [],
        env_vars: [],
        sdk_calls: [],
        files:
          req.id === "F11-04"
            ? features.infra_config_files.filter(isContainerOrCicdInfraFile)
            : features.infra_config_files,
      });

    case "F12_CRYPTO_PII": {
      const includePiiContactCols = req.id !== "F12-01";
      const piiOrEncryptedTables = bindTablesList(
        features.tables.filter(
          (t) =>
            identifierHasAnyTerm(t.name, PII_TERMS) ||
            t.columns.some(
              (c) =>
                identifierHasAnyTerm(c, PII_TERMS) ||
                isEncryptedColumnName(c) ||
                NON_PASSWORD_HASH_COLUMN_REGEX.test(c) ||
                (includePiiContactCols && PII_CONTACT_COLUMN_REGEX.test(c)),
            ) ||
            (t.column_records ?? []).some(
              (cr) => cr.sensitive_hint === "pii" || cr.sensitive_hint === "encryption_key",
            ),
        ),
      );
      const cryptoEnvs = allEnvNames.filter(isCryptoEnvVar);
      return finalizeTargets({
        route_ids: [],
        ...piiOrEncryptedTables,
        env_vars: cryptoEnvs,
        sdk_calls: [],
        files: [],
      });
    }

    case "F13_LOGGING_AUDIT_ERRORS": {
      const entryFiles = map.entry_points
        .map((ep) => normalizeRepoFilePath(stripControlChars(ep.file_path)))
        .filter(
          (fp) => resolveFileScope(fp, map, features) === "runtime_server",
        );
      const serverTargets =
        entryFiles.length > 0 ? entryFiles : features.runtime_server_files;
      return finalizeTargets({
        route_ids: [],
        sql_tables: [],
        env_vars: [],
        sdk_calls: [],
        files: serverTargets,
      });
    }

    case "F14_REALTIME_STREAMING": {
      const matchedRealtime = routes.filter((r) => {
        const ep = entryPointById.get(r.route_id);
        if (ep && (ep.has_realtime || (ep.realtime?.length ?? 0) > 0)) return true;
        return routePathHasAnySegment(
          r.normalized_path,
          REALTIME_ROUTE_SEGMENTS,
          false,
        );
      });
      const realtimeRoutes = matchedRealtime.map((r) => r.route_id);
      const realtimeStreams: RealtimeStreamTarget[] = [];
      for (const r of matchedRealtime) {
        const ep = entryPointById.get(r.route_id);
        if (!ep) continue;
        const kinds =
          ep.realtime && ep.realtime.length > 0
            ? sortUniqueStrings(
                ep.realtime.map((item) => stripControlChars(item.kind)).filter(Boolean),
              )
            : ep.has_realtime
              ? ["realtime"]
              : ["route_pattern"];
        realtimeStreams.push({
          route_id: r.route_id,
          kinds: kinds.length > 0 ? kinds : ["realtime"],
          max_duration_s: ep.route_config?.max_duration_s ?? null,
          proxy_buffering_disabled: Boolean(ep.proxy_buffering_disabled),
        });
      }
      return finalizeTargets({
        route_ids: realtimeRoutes,
        sql_tables: [],
        env_vars: [],
        sdk_calls: [],
        files: [],
        realtime_streams: realtimeStreams,
      });
    }

    case "F15_FRONTEND_TEMPLATES":
      return finalizeTargets({
        route_ids: [],
        sql_tables: [],
        env_vars: [],
        sdk_calls: [],
        files: features.runtime_client_files,
      });
  }
}

/**
 * Filters the static requirement catalog by active categories, gating conditions,
 * and `assurance_level`, binds targets according to the 18-category Target Binding
 * Matrix, enforces the Zero-Target Demotion Rule (`bound_targets` -> `repo_wide`
 * when all 5 target arrays are empty), and sorts by `id` in UTF-8 byte order.
 */
export function selectAndBindRequirements(
  map: Engine1StructuralMap,
  features: FeatureDetectionResult,
  assuranceLevel: AssuranceLevel,
  catalog: readonly CatalogRequirement[] = REQUIREMENT_CATALOG,
): Requirement[] {
  const activeSet = new Set<CategoryId>(features.active_categories);
  const maxRank = assuranceLevelRank(assuranceLevel);

  const emitted: Requirement[] = [];

  for (const catReq of catalog) {
    if (!isConditionMet(catReq, map, features, activeSet)) continue;
    if (assuranceLevelRank(catReq.asvs_level) > maxRank) continue;

    const targets = bindTargetsForRequirement(catReq, map, features);

    // Zero-Target Demotion Rule: if bound_targets resolves to zero targets across
    // all 5 arrays, automatically emit with target_scope: "repo_wide".
    const finalScope: TargetScope =
      catReq.default_target_scope === "bound_targets" &&
      countTargets(targets) === 0
        ? "repo_wide"
        : catReq.default_target_scope;

    let verificationIntent = catReq.verification_intent;
    if (
      catReq.category === "F14_REALTIME_STREAMING" &&
      targets.realtime_streams &&
      targets.realtime_streams.length > 0
    ) {
      const streamNotes = targets.realtime_streams
        .map(
          (s) =>
            `${stripControlChars(s.route_id)} (kind=${s.kinds.join("|")}, max_duration_s=${s.max_duration_s ?? "unset"}, proxy_buffering_disabled=${String(Boolean(s.proxy_buffering_disabled))})`,
        )
        .join("; ");
      verificationIntent = `${catReq.verification_intent} Stream evidence: ${streamNotes}.`;
    }

    emitted.push({
      id: catReq.id,
      category: catReq.category,
      priority: catReq.priority,
      asvs_level: catReq.asvs_level,
      target_scope: finalScope,
      standards: {
        asvs5: sortStrings(catReq.standards.asvs5),
        owasp_2025: sortStrings(catReq.standards.owasp_2025),
        owasp_api: sortStrings(catReq.standards.owasp_api),
        owasp_asi_2026: sortStrings(catReq.standards.owasp_asi_2026),
        cwe: sortStrings(catReq.standards.cwe),
      },
      statement: catReq.statement,
      verification_intent: verificationIntent,
      targets,
    });
  }

  return sortRequirements(emitted);
}

export interface CompileArchitectureOptions extends ClassifyDomainOptions {
  routeOverrides?: RouteOverridesMap;
}

/**
 * End-to-end deterministic Engine 2 architecture compiler combining Phases 1–4
 * into a fully sorted, Zod-validated `ArchitectureOutput` with exact
 * `source_structural_hash`, `catalog_fingerprint`, and `architecture_hash`.
 */
export function compileSecurityArchitecture(
  loaded: LoadedEngine1Map,
  options: CompileArchitectureOptions = {},
): ArchitectureOutput {
  const asvs = loadAsvsCatalog();
  const features = detectFeatures(loaded.map, {
    routeOverrides: options.routeOverrides,
  });
  const domainOut = classifyDomain(loaded.map, features, options);

  const allWarnings = sortUnmappedSurfaceWarnings([
    ...features.unmapped_surface_warnings,
    ...domainOut.below_l3_warnings,
  ]);

  const requirements = selectAndBindRequirements(
    loaded.map,
    features,
    domainOut.domain_classification.assurance_level,
    REQUIREMENT_CATALOG,
  );

  const catalogFingerprint = computeCatalogFingerprint(
    asvs.sha256,
    REQUIREMENT_CATALOG,
  );

  const compatibilityWarnings = getEngine1CompatibilityWarnings(
    loaded.map.schema_version,
  );

  const configLoaderDedup = new Map<string, ConfigLoaderInventoryItem>();
  for (const cl of loaded.map.config_loaders ?? []) {
    const scope = features.file_scopes.get(cl.file_path);
    if (scope === "non_runtime") continue;
    const item: ConfigLoaderInventoryItem = {
      loader: stripControlChars(cl.loader),
      ecosystem: stripControlChars(cl.ecosystem),
      file_path: stripControlChars(cl.file_path),
      start_line: cl.start_line,
      detection_source: cl.detection_source,
      ...(cl.binding_target !== undefined
        ? { binding_target: stripControlChars(cl.binding_target) }
        : {}),
    };
    const key = [
      item.ecosystem,
      item.loader,
      item.detection_source,
      item.file_path,
      String(item.start_line),
      item.binding_target ?? "",
    ].join("\0");
    if (!configLoaderDedup.has(key)) configLoaderDedup.set(key, item);
  }
  const configLoaders = sortConfigLoaders([...configLoaderDedup.values()]);

  const draftWithoutHash = {
    schema_version: ARCHITECTURE_SCHEMA_VERSION,
    untrusted_data_notice: UNTRUSTED_DATA_NOTICE,
    source_structural_hash: loaded.sourceStructuralHash,
    catalog_fingerprint: catalogFingerprint,
    domain_classification: domainOut.domain_classification,
    route_auth_classifications: features.route_auth_classifications,
    active_categories: features.active_categories,
    excluded_categories: features.excluded_categories,
    unmapped_surface_warnings: allWarnings,
    non_runtime_summary: features.non_runtime_summary,
    non_runtime_env_vars: features.non_runtime_env_vars,
    ...(configLoaders.length > 0 ? { config_loaders: configLoaders } : {}),
    ...(compatibilityWarnings.length > 0
      ? { compatibility_warnings: sortStrings(compatibilityWarnings) }
      : {}),
    ...(features.table_metadata.length > 0
      ? { tables: features.table_metadata }
      : {}),
    requirements,
  };

  const architectureHash = computeArchitectureHash(draftWithoutHash);

  return ArchitectureOutputSchema.parse({
    ...draftWithoutHash,
    architecture_hash: architectureHash,
  });
}

// Re-export helper type for tests
export type { RouteAuthClassification };
