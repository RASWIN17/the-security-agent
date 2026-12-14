import { openMapCache } from "./cache.js";
import { writeAtomicSafe, type StructuralMap } from "./compiler.js";
import type { ExtractedSymbol } from "./extractors/symbols.js";
import { createWorkspaceJail, type WorkspaceJail } from "./jail.js";
import type { WorkspaceGraph } from "./resolver.js";
import { utf8Compare } from "./utils/determinism.js";
import { z } from "zod";

export const SEMANTIC_ANNOTATIONS_SCHEMA_VERSION = "1.0.0" as const;

export const DEFAULT_LLM_RPM = 20;
export const DEFAULT_LLM_TPM = 6_000;
export const DEFAULT_LLM_MAX_CANDIDATES = 25;
export const DEFAULT_LLM_REQUEST_TIMEOUT_MS = 30_000;
export const MAX_RETRY_SLEEP_MS = 15_000;
export const MAX_SKELETON_CHARS = 1_200;
export const CIRCUIT_BREAKER_THRESHOLD = 3;

export const REASONING_MODEL_REGEX = /gpt-oss|o1|o3|o4/i;

export const SEMANTIC_ROLE_VALUES = [
  "auth_middleware",
  "authz_guard",
  "input_validator",
  "rate_limiter",
  "webhook_verifier",
  "route_handler",
  "data_access",
  "error_handler",
  "logging_telemetry",
  "other",
] as const;

export const AUTH_MECHANISM_VALUES = [
  "jwt",
  "session",
  "api_key",
  "oauth",
  "hmac_signature",
  "rbac",
  "custom",
  "none",
] as const;

export const DATA_SENSITIVITY_VALUES = [
  "auth_credentials",
  "payment",
  "pii",
  "admin",
  "internal",
  "public",
  "unknown",
] as const;

export const CONFIDENCE_BAND_VALUES = ["high", "medium", "low"] as const;

/**
 * Closed-set enum schema ONLY (strict mode rejects any extra prose/explanation fields).
 */
export const SemanticClassificationSchema = z
  .object({
    role: z.enum(SEMANTIC_ROLE_VALUES),
    auth_mechanism: z.enum(AUTH_MECHANISM_VALUES),
    data_sensitivity: z.enum(DATA_SENSITIVITY_VALUES),
    confidence: z.enum(CONFIDENCE_BAND_VALUES),
  })
  .strict();

export type SemanticClassification = z.infer<typeof SemanticClassificationSchema>;

export type LlmProviderKind = "openai-compatible" | "anthropic";

export type AnnotatorStopReason =
  | "auth_error"
  | "circuit_breaker_tripped"
  | null;

export interface LlmAdapterConfig {
  provider: LlmProviderKind;
  baseUrl: string;
  apiKey: string;
  model: string;
  rpm: number;
  tpm: number;
  maxRetries: number;
  baseBackoffMs: number;
  maxCandidates: number;
  requestTimeoutMs: number;
}

export interface SemanticAnnotationRecord {
  symbol_id: string;
  file_path: string;
  skeleton_hash: string;
  source: "llm_unverified";
  classification: SemanticClassification;
}

export interface SemanticAnnotationsFile {
  schema_version: typeof SEMANTIC_ANNOTATIONS_SCHEMA_VERSION;
  provider: LlmProviderKind;
  model: string;
  partial: boolean;
  stop_reason?: Exclude<AnnotatorStopReason, null>;
  completed_count: number;
  cached_count: number;
  failed_count: number;
  annotations: SemanticAnnotationRecord[];
}

export interface CandidateSymbol {
  symbol_id: string;
  file_path: string;
  skeleton: string;
  skeleton_hash: string;
}

export interface AnnotateOptions {
  withLlm: boolean;
  env?: NodeJS.ProcessEnv;
  configOverride?: Partial<LlmAdapterConfig>;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
  nowImpl?: () => number;
  stderr?: (msg: string) => void;
  signal?: AbortSignal;
  engineFingerprint?: string;
  queriesDir?: string;
  writeOutput?: boolean;
}

export interface AnnotateResult {
  ran: boolean;
  outputPath: string | null;
  annotationsFile: SemanticAnnotationsFile | null;
  retryDelaysMs: number[];
  rejectedResponses: number;
  stopReason: AnnotatorStopReason;
}

const DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1";
const DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com";
const DEFAULT_OPENAI_MODEL = "gpt-4o-mini";
const DEFAULT_ANTHROPIC_MODEL = "claude-3-5-haiku-latest";

const SYSTEM_PROMPT = [
  "Classify the provided AST code skeleton into a strict JSON object with ONLY these 4 keys and closed-set enum values (no prose, no extra keys):",
  `- role: ${SEMANTIC_ROLE_VALUES.join(" | ")}`,
  `- auth_mechanism: ${AUTH_MECHANISM_VALUES.join(" | ")}`,
  `- data_sensitivity: ${DATA_SENSITIVITY_VALUES.join(" | ")}`,
  `- confidence: ${CONFIDENCE_BAND_VALUES.join(" | ")}`,
  "Respond with valid JSON ONLY.",
].join("\n");

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

/**
 * Truncates an already AST-sanitized skeleton to at most `maxChars` characters
 * so a single large function never saturates a free-tier TPM window.
 */
export function truncateSkeleton(
  skeleton: string,
  maxChars: number = MAX_SKELETON_CHARS,
): string {
  if (skeleton.length <= maxChars) {
    return skeleton;
  }
  return skeleton.slice(0, maxChars);
}

/**
 * Resolves BYOK LLM adapter configuration from environment variables and optional overrides.
 * Returns `null` if `SECPLAN_LLM_API_KEY` (and `configOverride.apiKey`) is unset.
 */
export function resolveLlmConfig(
  env: NodeJS.ProcessEnv = process.env,
  override: Partial<LlmAdapterConfig> = {},
): LlmAdapterConfig | null {
  const apiKey = (override.apiKey ?? env["SECPLAN_LLM_API_KEY"] ?? "").trim();
  if (apiKey.length === 0) {
    return null;
  }

  const rawBaseUrl = (override.baseUrl ?? env["SECPLAN_LLM_BASE_URL"] ?? "").trim();
  const rawModel = (override.model ?? env["SECPLAN_LLM_MODEL"] ?? "").trim();
  const rawProvider = (override.provider ?? env["SECPLAN_LLM_PROVIDER"] ?? "")
    .trim()
    .toLowerCase();

  let provider: LlmProviderKind;
  if (rawProvider === "anthropic") {
    provider = "anthropic";
  } else if (rawProvider === "openai-compatible" || rawProvider === "openai") {
    provider = "openai-compatible";
  } else if (
    rawBaseUrl.includes("api.anthropic.com") ||
    (rawBaseUrl.length === 0 && rawModel.toLowerCase().startsWith("claude"))
  ) {
    provider = "anthropic";
  } else {
    provider = "openai-compatible";
  }

  const baseUrl =
    rawBaseUrl.length > 0
      ? rawBaseUrl.replace(/\/+$/, "")
      : provider === "anthropic"
        ? DEFAULT_ANTHROPIC_BASE_URL
        : DEFAULT_OPENAI_BASE_URL;

  const model =
    rawModel.length > 0
      ? rawModel
      : provider === "anthropic"
        ? DEFAULT_ANTHROPIC_MODEL
        : DEFAULT_OPENAI_MODEL;

  const rpm =
    override.rpm ?? parsePositiveInt(env["SECPLAN_LLM_RPM"], DEFAULT_LLM_RPM);
  const tpm =
    override.tpm ?? parsePositiveInt(env["SECPLAN_LLM_TPM"], DEFAULT_LLM_TPM);
  const maxRetries =
    override.maxRetries ?? parsePositiveInt(env["SECPLAN_LLM_MAX_RETRIES"], 3);
  const baseBackoffMs =
    override.baseBackoffMs ??
    parsePositiveInt(env["SECPLAN_LLM_BASE_BACKOFF_MS"], 250);
  const maxCandidates =
    override.maxCandidates ??
    parsePositiveInt(
      env["SECPLAN_LLM_MAX_CANDIDATES"],
      DEFAULT_LLM_MAX_CANDIDATES,
    );
  const requestTimeoutMs =
    override.requestTimeoutMs ??
    parsePositiveInt(
      env["SECPLAN_LLM_TIMEOUT_MS"],
      DEFAULT_LLM_REQUEST_TIMEOUT_MS,
    );

  return {
    provider,
    baseUrl,
    apiKey,
    model,
    rpm,
    tpm,
    maxRetries,
    baseBackoffMs,
    maxCandidates,
    requestTimeoutMs,
  };
}

/**
 * Dual token-bucket rate limiter enforcing both Requests-Per-Minute (RPM) and
 * Tokens-Per-Minute (TPM).
 */
export class DualTokenBucket {
  private rpmTokens: number;
  private tpmTokens: number;
  private lastRefillMs: number;
  private readonly rpmCap: number;
  private readonly tpmCap: number;
  private readonly nowFn: () => number;
  private readonly sleepFn: (ms: number) => Promise<void>;

  constructor(
    rpm: number,
    tpm: number,
    nowFn: () => number = () => Date.now(),
    sleepFn: (ms: number) => Promise<void> = (ms) =>
      new Promise((resolve) => setTimeout(resolve, ms)),
  ) {
    this.rpmCap = Math.max(1, rpm);
    this.tpmCap = Math.max(1, tpm);
    this.rpmTokens = this.rpmCap;
    this.tpmTokens = this.tpmCap;
    this.nowFn = nowFn;
    this.sleepFn = sleepFn;
    this.lastRefillMs = this.nowFn();
  }

  private refill(): void {
    const now = this.nowFn();
    const elapsedMs = Math.max(0, now - this.lastRefillMs);
    if (elapsedMs === 0) return;
    this.rpmTokens = Math.min(
      this.rpmCap,
      this.rpmTokens + (elapsedMs * this.rpmCap) / 60_000,
    );
    this.tpmTokens = Math.min(
      this.tpmCap,
      this.tpmTokens + (elapsedMs * this.tpmCap) / 60_000,
    );
    this.lastRefillMs = now;
  }

  public async acquire(estimatedTokens: number): Promise<void> {
    const tokenCost = Math.min(this.tpmCap, Math.max(1, estimatedTokens));

    for (;;) {
      this.refill();
      if (this.rpmTokens >= 1 && this.tpmTokens >= tokenCost) {
        this.rpmTokens -= 1;
        this.tpmTokens -= tokenCost;
        return;
      }

      const rpmWaitMs =
        this.rpmTokens < 1
          ? ((1 - this.rpmTokens) * 60_000) / this.rpmCap
          : 0;
      const tpmWaitMs =
        this.tpmTokens < tokenCost
          ? ((tokenCost - this.tpmTokens) * 60_000) / this.tpmCap
          : 0;
      const waitMs = Math.max(1, Math.ceil(Math.max(rpmWaitMs, tpmWaitMs)));
      await this.sleepFn(waitMs);
      // Advance virtual clock fallback if sleep didn't advance mocked nowFn
      if (this.nowFn() === this.lastRefillMs) {
        this.rpmTokens = Math.max(this.rpmTokens, 1);
        this.tpmTokens = Math.max(this.tpmTokens, tokenCost);
      }
    }
  }
}

/**
 * Selects truly ambiguous custom middleware and handler symbols for optional BYOK
 * classification. Skips handlers/symbols that Phase 4 already classified with explicit
 * known guards or validators, sorts deterministically with `utf8Compare`, and caps
 * total candidates to `maxCandidates` (default 25).
 */
export function selectAmbiguousCandidates(
  map: StructuralMap,
  graph: WorkspaceGraph,
  maxCandidates: number = DEFAULT_LLM_MAX_CANDIDATES,
): CandidateSymbol[] {
  const symbolById = new Map<string, { sym: ExtractedSymbol; file_path: string }>();
  const symbolsByShortName = new Map<
    string,
    Array<{ sym: ExtractedSymbol; file_path: string }>
  >();

  for (const pf of graph.parsed_files) {
    for (const sym of pf.symbols) {
      symbolById.set(sym.symbol_id, { sym, file_path: pf.path });
      let byName = symbolsByShortName.get(sym.name);
      if (!byName) {
        byName = [];
        symbolsByShortName.set(sym.name, byName);
      }
      byName.push({ sym, file_path: pf.path });
    }
  }

  // Track handlers and explicit known guards already classified deterministically by Phase 4
  const entryPointHandlerIds = new Set<string>(
    map.entry_points.map((ep) => ep.handler_symbol_id),
  );
  const deterministicallyClassifiedIds = new Set<string>();
  const knownGuardNames = new Set<string>();

  function isNestedInsideEntryPointHandler(symbolId: string): boolean {
    const sepIdx = symbolId.indexOf("::");
    if (sepIdx < 0) return false;
    const filePart = symbolId.slice(0, sepIdx);
    const qualName = symbolId.slice(sepIdx + 2);
    let dotIdx = qualName.indexOf(".");
    while (dotIdx > 0) {
      const ancestorId = `${filePart}::${qualName.slice(0, dotIdx)}`;
      if (entryPointHandlerIds.has(ancestorId)) {
        return true;
      }
      dotIdx = qualName.indexOf(".", dotIdx + 1);
    }
    return false;
  }

  for (const ep of map.entry_points) {
    if (ep.guards.length > 0 || ep.validators.length > 0) {
      deterministicallyClassifiedIds.add(ep.handler_symbol_id);
    }
    for (const gLabel of ep.guards) {
      knownGuardNames.add(gLabel);
      const clean = gLabel.replace(/^.*:/, "").replace(/\(.*$/, "");
      knownGuardNames.add(clean);
      const shortClean = clean.split(".").pop() ?? clean;
      knownGuardNames.add(shortClean);
      const matches = symbolsByShortName.get(shortClean);
      if (matches) {
        for (const m of matches) {
          deterministicallyClassifiedIds.add(m.sym.symbol_id);
        }
      }
    }
  }

  const candidateIds = new Set<string>();

  // 1. Ambiguous entry-point handlers (no explicit Phase 4 guards/validators)
  //    and custom middlewares NOT already recognized as known guards
  for (const ep of map.entry_points) {
    if (
      ep.guards.length === 0 &&
      ep.validators.length === 0 &&
      symbolById.has(ep.handler_symbol_id)
    ) {
      candidateIds.add(ep.handler_symbol_id);
    }
    for (const mwLabel of ep.middlewares) {
      const shortName = mwLabel.split(".").pop() ?? mwLabel;
      if (knownGuardNames.has(mwLabel) || knownGuardNames.has(shortName)) {
        continue;
      }
      const matches = symbolsByShortName.get(shortName);
      if (matches) {
        for (const m of matches) {
          if (!deterministicallyClassifiedIds.has(m.sym.symbol_id)) {
            candidateIds.add(m.sym.symbol_id);
          }
        }
      }
    }
  }

  // 2. Next.js proxy / middleware exported functions
  for (const mw of map.next_middlewares) {
    if (
      mw.exported_symbol_id &&
      symbolById.has(mw.exported_symbol_id) &&
      !deterministicallyClassifiedIds.has(mw.exported_symbol_id)
    ) {
      candidateIds.add(mw.exported_symbol_id);
    }
  }

  // 3. Standalone ambiguous custom middleware / guard / handler functions not already classified
  for (const pf of graph.parsed_files) {
    const lowerPath = pf.path.toLowerCase();
    const isMiddlewareFile =
      lowerPath.includes("middleware") ||
      lowerPath.includes("guard") ||
      lowerPath.includes("handler") ||
      lowerPath.includes("auth");
    if (!isMiddlewareFile) continue;

    const classOrStructNames = new Set(
      pf.symbols
        .filter((s) => s.kind === "class" || s.kind === "struct")
        .map((s) => s.qualified_name),
    );

    for (const sym of pf.symbols) {
      if (deterministicallyClassifiedIds.has(sym.symbol_id)) {
        continue;
      }

      const lastDot = sym.qualified_name.lastIndexOf(".");
      if (sym.kind === "function") {
        // Keep only top-level functions (skip inner helpers/callbacks nested inside functions)
        if (lastDot !== -1) continue;
        candidateIds.add(sym.symbol_id);
      } else if (sym.kind === "method") {
        // Keep only methods directly owned by a class/struct (skip object-literal callbacks like POST.getAll)
        if (lastDot === -1) continue;
        const parentQual = sym.qualified_name.slice(0, lastDot);
        if (!classOrStructNames.has(parentQual)) continue;
        candidateIds.add(sym.symbol_id);
      }
    }
  }

  const candidates: CandidateSymbol[] = [];
  for (const id of candidateIds) {
    if (isNestedInsideEntryPointHandler(id)) continue;
    const entry = symbolById.get(id);
    if (!entry) continue;
    candidates.push({
      symbol_id: entry.sym.symbol_id,
      file_path: entry.file_path,
      skeleton: entry.sym.skeleton,
      skeleton_hash: entry.sym.skeleton_hash,
    });
  }

  candidates.sort((a, b) => utf8Compare(a.symbol_id, b.symbol_id));
  const cap = Math.max(1, maxCandidates);
  return candidates.slice(0, cap);
}

/**
 * Strictly parses LLM output into closed-set enum `SemanticClassification`.
 * Rejects prose, unknown enum values, or any extra keys.
 */
export function parseStrictClassificationResponse(
  rawText: string,
): SemanticClassification | null {
  let trimmed = rawText.trim();

  // Allow ONLY an exact JSON code fence with zero surrounding prose
  const exactFence = /^```(?:json)?\r?\n(\{[\s\S]*\})\r?\n```$/.exec(trimmed);
  if (exactFence && exactFence[1]) {
    trimmed = exactFence[1].trim();
  }

  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return null;
  }

  const validated = SemanticClassificationSchema.safeParse(parsed);
  return validated.success ? validated.data : null;
}

function buildUserPrompt(candidate: CandidateSymbol): string {
  const truncatedSkeleton = truncateSkeleton(candidate.skeleton, MAX_SKELETON_CHARS);
  return [
    `symbol_id: ${candidate.symbol_id}`,
    `file_path: ${candidate.file_path}`,
    "ast_skeleton:",
    truncatedSkeleton,
  ].join("\n");
}

function resolveOpenAiEndpoint(baseUrl: string): string {
  if (baseUrl.endsWith("/chat/completions")) {
    return baseUrl;
  }
  return `${baseUrl}/chat/completions`;
}

function resolveAnthropicEndpoint(baseUrl: string): string {
  if (baseUrl.endsWith("/v1/messages")) {
    return baseUrl;
  }
  if (baseUrl.endsWith("/v1")) {
    return `${baseUrl}/messages`;
  }
  return `${baseUrl}/v1/messages`;
}

async function callLlmAdapterOnce(
  config: LlmAdapterConfig,
  userPrompt: string,
  fetchImpl: typeof fetch,
  customSignal?: AbortSignal,
): Promise<{ status: number; retryAfterHeader: string | null; text: string | null }> {
  const signal = customSignal ?? AbortSignal.timeout(config.requestTimeoutMs);

  if (config.provider === "anthropic") {
    const url = resolveAnthropicEndpoint(config.baseUrl);
    const resp = await fetchImpl(url, {
      method: "POST",
      signal,
      headers: {
        "Content-Type": "application/json",
        "x-api-key": config.apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model: config.model,
        max_tokens: 256,
        temperature: 0,
        system: SYSTEM_PROMPT,
        messages: [{ role: "user", content: userPrompt }],
      }),
    });

    if (!resp.ok) {
      return {
        status: resp.status,
        retryAfterHeader: resp.headers.get("retry-after"),
        text: null,
      };
    }

    const data = (await resp.json()) as {
      content?: Array<{ type?: string; text?: string }>;
    };
    const text =
      data.content
        ?.filter((b) => b.type === "text" && typeof b.text === "string")
        .map((b) => b.text!)
        .join("") ?? null;

    return { status: resp.status, retryAfterHeader: null, text };
  }

  // `openai-compatible` adapter
  const url = resolveOpenAiEndpoint(config.baseUrl);
  const payload: Record<string, unknown> = {
    model: config.model,
    temperature: 0,
    max_completion_tokens: 256,
    response_format: { type: "json_object" },
    messages: [
      { role: "system", content: SYSTEM_PROMPT },
      { role: "user", content: userPrompt },
    ],
  };

  if (REASONING_MODEL_REGEX.test(config.model)) {
    payload["reasoning_effort"] = "low";
  }

  const resp = await fetchImpl(url, {
    method: "POST",
    signal,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${config.apiKey}`,
    },
    body: JSON.stringify(payload),
  });

  if (!resp.ok) {
    return {
      status: resp.status,
      retryAfterHeader: resp.headers.get("retry-after"),
      text: null,
    };
  }

  const data = (await resp.json()) as {
    choices?: Array<{ message?: { content?: string | null } }>;
  };
  const text = data.choices?.[0]?.message?.content ?? null;
  return { status: resp.status, retryAfterHeader: null, text };
}

/**
 * Computes bounded retry delay in milliseconds.
 * Returns `null` if `Retry-After` exceeds `MAX_RETRY_SLEEP_MS` (15,000 ms),
 * signaling that retries for this item stop immediately.
 */
function computeBackoffDelayMs(
  attempt: number,
  baseBackoffMs: number,
  retryAfterHeader: string | null,
): number | null {
  if (retryAfterHeader) {
    const secs = Number.parseFloat(retryAfterHeader);
    if (Number.isFinite(secs) && secs >= 0) {
      const retryMs = Math.round(secs * 1000);
      if (retryMs > MAX_RETRY_SLEEP_MS) {
        return null;
      }
      return Math.max(baseBackoffMs, retryMs);
    }
  }
  return Math.min(MAX_RETRY_SLEEP_MS, baseBackoffMs * 2 ** attempt);
}

/**
 * Optional BYOK Semantic Sidecar annotator.
 *
 * Runs ONLY when `options.withLlm === true` AND `SECPLAN_LLM_API_KEY` is set.
 * Never modifies `.secplan/structural-map.json`.
 * Sends ONLY comment-stripped, string-stripped, <=1,200-char AST skeletons, validates
 * closed-set enums with Zod, tags every record `"source": "llm_unverified"`, caches in
 * SQLite `llm_cache`, enforces free-tier-safe RPM/TPM token buckets with bounded 429
 * backoff, fails fast on 401/403, trips a circuit breaker after 3 consecutive failed
 * symbols, and writes atomically to `.secplan/semantic-annotations.json`.
 */
export async function annotateCodebase(
  fixedRootOrJail: string | WorkspaceJail,
  map: StructuralMap,
  graph: WorkspaceGraph,
  options: AnnotateOptions,
): Promise<AnnotateResult> {
  if (!options.withLlm) {
    return {
      ran: false,
      outputPath: null,
      annotationsFile: null,
      retryDelaysMs: [],
      rejectedResponses: 0,
      stopReason: null,
    };
  }

  const config = resolveLlmConfig(
    options.env ?? process.env,
    options.configOverride,
  );
  if (!config) {
    return {
      ran: false,
      outputPath: null,
      annotationsFile: null,
      retryDelaysMs: [],
      rejectedResponses: 0,
      stopReason: null,
    };
  }

  const jail =
    typeof fixedRootOrJail === "string"
      ? createWorkspaceJail(fixedRootOrJail)
      : fixedRootOrJail;

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const sleepImpl =
    options.sleepImpl ??
    ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const nowImpl = options.nowImpl ?? (() => Date.now());
  const logStderr = options.stderr ?? (() => {});

  const bucket = new DualTokenBucket(config.rpm, config.tpm, nowImpl, sleepImpl);
  const candidates = selectAmbiguousCandidates(map, graph, config.maxCandidates);

  const cache = openMapCache(jail, {
    resolverConfigHash: map.resolver_config_hash,
    engineFingerprint: options.engineFingerprint,
    queriesDir: options.queriesDir,
  });

  const annotations: SemanticAnnotationRecord[] = [];
  const retryDelaysMs: number[] = [];
  let completedCount = 0;
  let cachedCount = 0;
  let failedCount = 0;
  let rejectedResponses = 0;
  let consecutiveFailures = 0;
  let stopReason: AnnotatorStopReason = null;

  try {
    // Pre-check SQLite cache hits for accurate startup progress reporting
    const preCachedMap = new Map<string, SemanticClassification>();
    for (const candidate of candidates) {
      const cachedRaw = cache.getLlmCache(
        candidate.symbol_id,
        candidate.skeleton_hash,
      );
      if (cachedRaw !== undefined) {
        const parsedCached = parseStrictClassificationResponse(cachedRaw);
        if (parsedCached) {
          preCachedMap.set(candidate.symbol_id, parsedCached);
        }
      }
    }

    const total = candidates.length;
    const plannedApiCalls = total - preCachedMap.size;
    logStderr(
      `[secplan-map][llm] candidates=${total} cache_hits=${preCachedMap.size} api_calls=${plannedApiCalls} model=${config.model}`,
    );

    for (let idx = 0; idx < candidates.length; idx++) {
      const candidate = candidates[idx]!;
      const stepLabel = `[${idx + 1}/${total}]`;

      // 1. SQLite `llm_cache(symbol_id, skeleton_hash)` hit
      const cachedHit = preCachedMap.get(candidate.symbol_id);
      if (cachedHit) {
        annotations.push({
          symbol_id: candidate.symbol_id,
          file_path: candidate.file_path,
          skeleton_hash: candidate.skeleton_hash,
          source: "llm_unverified",
          classification: cachedHit,
        });
        cachedCount++;
        logStderr(
          `[secplan-map][llm] ${stepLabel} ${candidate.symbol_id} -> cached (${cachedHit.role})`,
        );
        continue;
      }

      // 2. Call BYOK adapter with RPM/TPM pacing, 30s timeout, fail-fast 401/403, bounded 429 backoff
      const userPrompt = buildUserPrompt(candidate);
      const estimatedTokens =
        Math.ceil((SYSTEM_PROMPT.length + userPrompt.length) / 4) + 256;

      let classified: SemanticClassification | null = null;
      let failureTag = "error";
      let authFailed = false;

      for (let attempt = 0; attempt <= config.maxRetries; attempt++) {
        await bucket.acquire(estimatedTokens);

        let res: {
          status: number;
          retryAfterHeader: string | null;
          text: string | null;
        };
        try {
          res = await callLlmAdapterOnce(
            config,
            userPrompt,
            fetchImpl,
            options.signal,
          );
        } catch {
          failureTag = "network_or_timeout";
          if (attempt < config.maxRetries) {
            const delay = computeBackoffDelayMs(
              attempt,
              config.baseBackoffMs,
              null,
            );
            if (delay !== null) {
              retryDelaysMs.push(delay);
              await sleepImpl(delay);
              continue;
            }
          }
          break;
        }

        // Fail-fast on 401/403 auth errors (0 retries)
        if (res.status === 401 || res.status === 403) {
          authFailed = true;
          failureTag = `auth_http_${res.status}`;
          stopReason = "auth_error";
          logStderr(
            `[secplan-map][llm] ${stepLabel} ${candidate.symbol_id} -> auth error (HTTP ${res.status}); stopping semantic sidecar`,
          );
          break;
        }

        if (res.status === 429 || res.status === 502 || res.status === 503) {
          failureTag = res.status === 429 ? "rate_limited" : `http_${res.status}`;
          if (attempt < config.maxRetries) {
            const delay = computeBackoffDelayMs(
              attempt,
              config.baseBackoffMs,
              res.retryAfterHeader,
            );
            if (delay === null) {
              // Retry-After exceeded 15,000 ms cap -> stop retrying this item immediately
              break;
            }
            retryDelaysMs.push(delay);
            await sleepImpl(delay);
            continue;
          }
          break;
        }

        if (res.status >= 200 && res.status < 300 && res.text !== null) {
          classified = parseStrictClassificationResponse(res.text);
          if (!classified) {
            rejectedResponses++;
            failureTag = "invalid_schema";
          }
          break;
        }

        // Non-retryable HTTP error (e.g., 400/404)
        failureTag = `http_${res.status}`;
        break;
      }

      if (authFailed) {
        failedCount++;
        break;
      }

      if (classified) {
        consecutiveFailures = 0;
        cache.setLlmCache(
          candidate.symbol_id,
          candidate.skeleton_hash,
          JSON.stringify(classified),
        );
        annotations.push({
          symbol_id: candidate.symbol_id,
          file_path: candidate.file_path,
          skeleton_hash: candidate.skeleton_hash,
          source: "llm_unverified",
          classification: classified,
        });
        completedCount++;
        logStderr(
          `[secplan-map][llm] ${stepLabel} ${candidate.symbol_id} -> ${classified.role} (${classified.auth_mechanism}/${classified.data_sensitivity}/${classified.confidence})`,
        );
      } else {
        failedCount++;
        consecutiveFailures++;
        logStderr(
          `[secplan-map][llm] ${stepLabel} ${candidate.symbol_id} -> skipped: ${failureTag}`,
        );

        if (consecutiveFailures >= CIRCUIT_BREAKER_THRESHOLD) {
          stopReason = "circuit_breaker_tripped";
          logStderr(
            `[secplan-map][llm] Circuit breaker tripped after ${consecutiveFailures} consecutive failures; saving partial results`,
          );
          break;
        }
      }
    }
  } finally {
    cache.close();
  }

  annotations.sort((a, b) => utf8Compare(a.symbol_id, b.symbol_id));

  const partial =
    failedCount > 0 ||
    stopReason !== null ||
    annotations.length < candidates.length;

  const annotationsFile: SemanticAnnotationsFile = {
    schema_version: SEMANTIC_ANNOTATIONS_SCHEMA_VERSION,
    provider: config.provider,
    model: config.model,
    partial,
    ...(stopReason !== null ? { stop_reason: stopReason } : {}),
    completed_count: completedCount,
    cached_count: cachedCount,
    failed_count: failedCount,
    annotations,
  };

  let outputPath: string | null = null;
  if (options.writeOutput !== false) {
    outputPath = writeAtomicSafe(
      jail,
      ".secplan/semantic-annotations.json",
      JSON.stringify(annotationsFile, null, 2) + "\n",
    );
  }

  return {
    ran: true,
    outputPath,
    annotationsFile,
    retryDelaysMs,
    rejectedResponses,
    stopReason,
  };
}
