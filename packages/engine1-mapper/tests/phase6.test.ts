import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import {
  annotateCodebase,
  compileCodebaseMap,
  createCodeParser,
  DEFAULT_LLM_MAX_CANDIDATES,
  DEFAULT_LLM_RPM,
  DEFAULT_LLM_TPM,
  DualTokenBucket,
  MAX_SKELETON_CHARS,
  parseStrictClassificationResponse,
  resolveLlmConfig,
  runCli,
  selectAmbiguousCandidates,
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

function createPhase6Fixture(prefix: string): string {
  const ws = makeTempDir(prefix);

  writeFile(
    path.join(ws, ".env"),
    "JWT_SECRET=DOTENV_ULTRA_SECRET_DO_NOT_SEND\n",
  );
  writeFile(
    path.join(ws, "src", "middleware", "customGate.ts"),
    [
      "// COMMENT_SECRET_TOKEN: Bearer sk_live_COMMENT_999",
      "/* BLOCK_COMMENT_SECRET: internal_password_888 */",
      "export function customGate(req: any, res: any, next: any) {",
      '  const hardcodedSecret = "LITERAL_SECRET_777";',
      '  const header = `Bearer ${hardcodedSecret} TEMPLATE_SECRET_666`;',
      "  if (!req.headers.authorization || header.length === 0) {",
      '    return res.status(401).json({ msg: "UNAUTHORIZED_SECRET_555" });',
      "  }",
      "  return next();",
      "}",
    ].join("\n"),
  );
  writeFile(
    path.join(ws, "src", "routes", "payments.ts"),
    [
      'import { Router } from "express";',
      'import { customGate } from "../middleware/customGate";',
      "",
      "// ROUTE_COMMENT_SECRET_444",
      "export async function chargeOrder(req: any, res: any) {",
      '  const stripeKey = "sk_live_CHARGE_SECRET_333";',
      "  return res.json({ ok: Boolean(stripeKey) });",
      "}",
      "",
      "const router = Router();",
      'router.post("/charge", customGate, chargeOrder);',
      "export default router;",
    ].join("\n"),
  );
  writeFile(
    path.join(ws, "src", "app.ts"),
    [
      'import express from "express";',
      'import paymentsRouter from "./routes/payments";',
      "const app = express();",
      "app.use(express.json());",
      'app.use("/api/v1", paymentsRouter);',
    ].join("\n"),
  );

  return ws;
}

function makeJsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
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

describe("Phase 6: BYOK Semantic Sidecar", () => {
  it("does NOT run unless both --with-llm is true AND SECPLAN_LLM_API_KEY is set", async () => {
    const ws = createPhase6Fixture("engine1-p6-optin-");
    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });
    let fetchCalls = 0;
    const mockFetch: typeof fetch = async () => {
      fetchCalls++;
      return makeJsonResponse({});
    };

    // Case 1: withLlm = false, API key set -> must NOT run
    const r1 = await annotateCodebase(ws, compiled.map, compiled.graph, {
      withLlm: false,
      env: { SECPLAN_LLM_API_KEY: "test-key" },
      fetchImpl: mockFetch,
    });
    expect(r1.ran).toBe(false);
    expect(fetchCalls).toBe(0);

    // Case 2: withLlm = true, API key unset -> must NOT run
    const r2 = await annotateCodebase(ws, compiled.map, compiled.graph, {
      withLlm: true,
      env: {},
      fetchImpl: mockFetch,
    });
    expect(r2.ran).toBe(false);
    expect(fetchCalls).toBe(0);
    expect(fs.existsSync(path.join(ws, ".secplan", "semantic-annotations.json"))).toBe(false);
  });

  it("supports openai-compatible adapter, sends ZERO comments/string literals/secrets, and tags records source='llm_unverified'", async () => {
    const ws = createPhase6Fixture("engine1-p6-openai-");
    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });

    const capturedRequests: Array<{
      url: string;
      headers: NonNullable<Parameters<typeof fetch>[1]>["headers"];
      body: string;
    }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const bodyStr = typeof init?.body === "string" ? init.body : "";
      capturedRequests.push({ url, headers: init?.headers, body: bodyStr });

      const role = bodyStr.includes("customGate") ? "auth_middleware" : "route_handler";
      const sensitivity = bodyStr.includes("customGate") ? "auth_credentials" : "payment";

      return makeJsonResponse({
        choices: [
          {
            message: {
              content: JSON.stringify({
                role,
                auth_mechanism: role === "auth_middleware" ? "api_key" : "none",
                data_sensitivity: sensitivity,
                confidence: "high",
              }),
            },
          },
        ],
      });
    };

    const result = await annotateCodebase(ws, compiled.map, compiled.graph, {
      withLlm: true,
      env: {
        SECPLAN_LLM_API_KEY: "sk-openai-test-key",
        SECPLAN_LLM_BASE_URL: "https://mock.groq.example/openai/v1",
        SECPLAN_LLM_MODEL: "llama-3.3-70b-versatile",
      },
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
    });

    expect(result.ran).toBe(true);
    expect(capturedRequests.length).toBeGreaterThanOrEqual(2);
    expect(capturedRequests[0]!.url).toBe("https://mock.groq.example/openai/v1/chat/completions");

    const allSentBodies = capturedRequests.map((r) => r.body).join("\n");
    for (const secret of [
      "DOTENV_ULTRA_SECRET_DO_NOT_SEND",
      "COMMENT_SECRET_TOKEN",
      "sk_live_COMMENT_999",
      "BLOCK_COMMENT_SECRET",
      "internal_password_888",
      "LITERAL_SECRET_777",
      "TEMPLATE_SECRET_666",
      "UNAUTHORIZED_SECRET_555",
      "ROUTE_COMMENT_SECRET_444",
      "sk_live_CHARGE_SECRET_333",
    ]) {
      expect(allSentBodies).not.toContain(secret);
    }

    expect(result.annotationsFile).not.toBeNull();
    expect(result.annotationsFile!.provider).toBe("openai-compatible");
    expect(result.annotationsFile!.partial).toBe(false);
    expect(result.annotationsFile!.annotations.length).toBeGreaterThanOrEqual(2);
    for (const rec of result.annotationsFile!.annotations) {
      expect(rec.source).toBe("llm_unverified");
      expect(rec.skeleton_hash).toMatch(/^[0-9a-f]{32}$/);
    }

    const diskPath = path.join(ws, ".secplan", "semantic-annotations.json");
    expect(fs.existsSync(diskPath)).toBe(true);
    const onDisk = fs.readFileSync(diskPath, "utf8");
    expect(onDisk).not.toContain("sk-openai-test-key");
  });

  it("supports native anthropic /v1/messages adapter with comment-free & string-free skeletons", async () => {
    const ws = createPhase6Fixture("engine1-p6-anthropic-");
    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });

    const capturedRequests: Array<{ url: string; headers: Record<string, string>; body: string }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const bodyStr = typeof init?.body === "string" ? init.body : "";
      capturedRequests.push({
        url,
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: bodyStr,
      });

      return makeJsonResponse({
        content: [
          {
            type: "text",
            text: JSON.stringify({
              role: "auth_middleware",
              auth_mechanism: "jwt",
              data_sensitivity: "auth_credentials",
              confidence: "medium",
            }),
          },
        ],
      });
    };

    const config = resolveLlmConfig({
      SECPLAN_LLM_API_KEY: "sk-ant-test-key",
      SECPLAN_LLM_MODEL: "claude-3-5-haiku-latest",
    });
    expect(config?.provider).toBe("anthropic");

    const result = await annotateCodebase(ws, compiled.map, compiled.graph, {
      withLlm: true,
      env: {
        SECPLAN_LLM_API_KEY: "sk-ant-test-key",
        SECPLAN_LLM_PROVIDER: "anthropic",
        SECPLAN_LLM_BASE_URL: "https://mock.anthropic.example",
        SECPLAN_LLM_MODEL: "claude-3-5-haiku-latest",
      },
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
    });

    expect(result.ran).toBe(true);
    expect(capturedRequests[0]!.url).toBe("https://mock.anthropic.example/v1/messages");
    expect(capturedRequests[0]!.headers["x-api-key"]).toBe("sk-ant-test-key");
    expect(capturedRequests[0]!.headers["anthropic-version"]).toBe("2023-06-01");

    const allBodies = capturedRequests.map((r) => r.body).join("\n");
    expect(allBodies).not.toContain("LITERAL_SECRET_777");
    expect(allBodies).not.toContain("COMMENT_SECRET_TOKEN");
    expect(allBodies).not.toContain("sk_live_CHARGE_SECRET_333");

    expect(result.annotationsFile!.provider).toBe("anthropic");
    expect(result.annotationsFile!.annotations.every((a) => a.source === "llm_unverified")).toBe(
      true,
    );
  });

  it("handles 429 exponential backoff and completes gracefully with partial results", async () => {
    const ws = createPhase6Fixture("engine1-p6-429-");
    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });

    const attemptsBySymbol = new Map<string, number>();
    const mockFetch: typeof fetch = async (_input, init) => {
      const bodyStr = typeof init?.body === "string" ? init.body : "";
      const symKey = bodyStr.includes("customGate") ? "customGate" : "chargeOrder";
      const attempt = (attemptsBySymbol.get(symKey) ?? 0) + 1;
      attemptsBySymbol.set(symKey, attempt);

      // customGate: 429 twice, then 200 OK
      if (symKey === "customGate") {
        if (attempt <= 2) {
          return makeJsonResponse({ error: "rate_limited" }, 429);
        }
        return makeJsonResponse({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  role: "auth_middleware",
                  auth_mechanism: "custom",
                  data_sensitivity: "auth_credentials",
                  confidence: "high",
                }),
              },
            },
          ],
        });
      }

      // chargeOrder: persistent 429 exhausting retries -> graceful partial completion
      return makeJsonResponse({ error: "rate_limited" }, 429);
    };

    const result = await annotateCodebase(ws, compiled.map, compiled.graph, {
      withLlm: true,
      env: {
        SECPLAN_LLM_API_KEY: "sk-test",
        SECPLAN_LLM_MAX_RETRIES: "2",
        SECPLAN_LLM_BASE_BACKOFF_MS: "10",
      },
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
    });

    expect(result.ran).toBe(true);
    // Exponential backoff recorded: 10ms, 20ms for customGate + 10ms, 20ms for chargeOrder
    expect(result.retryDelaysMs).toEqual([10, 20, 10, 20]);
    expect(result.annotationsFile!.partial).toBe(true);
    expect(result.annotationsFile!.completed_count).toBe(1);
    expect(result.annotationsFile!.failed_count).toBe(1);
    expect(result.annotationsFile!.annotations).toHaveLength(1);
    expect(result.annotationsFile!.annotations[0]!.symbol_id).toBe(
      "src/middleware/customGate.ts::customGate",
    );
  });

  it("rejects prose, unknown enum values, and extra keys via Zod without poisoning llm_cache", async () => {
    // Unit-level Zod validation checks
    expect(
      parseStrictClassificationResponse(
        "This function is an auth middleware and you should fix its token handling.",
      ),
    ).toBeNull();
    expect(
      parseStrictClassificationResponse(
        JSON.stringify({
          role: "invalid_invented_role",
          auth_mechanism: "jwt",
          data_sensitivity: "pii",
          confidence: "high",
        }),
      ),
    ).toBeNull();
    expect(
      parseStrictClassificationResponse(
        JSON.stringify({
          role: "auth_middleware",
          auth_mechanism: "jwt",
          data_sensitivity: "auth_credentials",
          confidence: "high",
          explanation: "Prose field must be rejected by .strict()",
        }),
      ),
    ).toBeNull();

    // End-to-end rejection inside annotator
    const ws = createPhase6Fixture("engine1-p6-zod-");
    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });

    const mockFetch: typeof fetch = async (_input, init) => {
      const bodyStr = typeof init?.body === "string" ? init.body : "";
      if (bodyStr.includes("customGate")) {
        // Invalid prose + unknown enum
        return makeJsonResponse({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  role: "magic_prose_role",
                  auth_mechanism: "jwt",
                  data_sensitivity: "pii",
                  confidence: "high",
                  notes: "Should fix this insecure code",
                }),
              },
            },
          ],
        });
      }
      // Valid closed-set enum response
      return makeJsonResponse({
        choices: [
          {
            message: {
              content: JSON.stringify({
                role: "route_handler",
                auth_mechanism: "none",
                data_sensitivity: "payment",
                confidence: "high",
              }),
            },
          },
        ],
      });
    };

    const res = await annotateCodebase(ws, compiled.map, compiled.graph, {
      withLlm: true,
      env: { SECPLAN_LLM_API_KEY: "sk-test" },
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
    });

    expect(res.rejectedResponses).toBe(1);
    expect(res.annotationsFile!.partial).toBe(true);
    expect(res.annotationsFile!.failed_count).toBe(1);
    expect(res.annotationsFile!.completed_count).toBe(1);
    expect(res.annotationsFile!.annotations.map((a) => a.symbol_id)).toEqual([
      "src/routes/payments.ts::chargeOrder",
    ]);
  });

  it("hits SQLite llm_cache(symbol_id, skeleton_hash) with zero HTTP calls on repeat runs and comment/string-only edits", async () => {
    const ws = createPhase6Fixture("engine1-p6-cache-");
    const compiled1 = await compileCodebaseMap(ws, { codeParser: sharedParser });

    let fetchCount = 0;
    const mockFetch: typeof fetch = async () => {
      fetchCount++;
      return makeJsonResponse({
        choices: [
          {
            message: {
              content: JSON.stringify({
                role: "auth_middleware",
                auth_mechanism: "custom",
                data_sensitivity: "auth_credentials",
                confidence: "high",
              }),
            },
          },
        ],
      });
    };

    const run1 = await annotateCodebase(ws, compiled1.map, compiled1.graph, {
      withLlm: true,
      env: { SECPLAN_LLM_API_KEY: "sk-test" },
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
    });
    expect(fetchCount).toBe(2);
    expect(run1.annotationsFile!.completed_count).toBe(2);
    expect(run1.annotationsFile!.cached_count).toBe(0);

    // Edit ONLY comments and string literals inside customGate.ts — skeleton_hash remains identical!
    const gatePath = path.join(ws, "src", "middleware", "customGate.ts");
    const edited = fs
      .readFileSync(gatePath, "utf8")
      .replace("LITERAL_SECRET_777", "ROTATED_SECRET_999")
      .replace("COMMENT_SECRET_TOKEN", "UPDATED_COMMENT");
    fs.writeFileSync(gatePath, edited, "utf8");

    const compiled2 = await compileCodebaseMap(ws, { codeParser: sharedParser });
    fetchCount = 0;
    const run2 = await annotateCodebase(ws, compiled2.map, compiled2.graph, {
      withLlm: true,
      env: { SECPLAN_LLM_API_KEY: "sk-test" },
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
    });

    expect(fetchCount).toBe(0);
    expect(run2.annotationsFile!.completed_count).toBe(0);
    expect(run2.annotationsFile!.cached_count).toBe(2);
    expect(run2.annotationsFile!.annotations).toEqual(run1.annotationsFile!.annotations);
  });

  it("enforces RPM/TPM token-bucket pacing and guarantees structural_hash is byte-for-byte identical with or without --with-llm", async () => {
    // Verify token bucket triggers sleep when RPM is exhausted
    const sleeps: number[] = [];
    let fakeNow = 1_000_000;
    const bucket = new DualTokenBucket(
      2,
      10_000,
      () => fakeNow,
      async (ms) => {
        sleeps.push(ms);
        fakeNow += ms;
      },
    );
    await bucket.acquire(100);
    await bucket.acquire(100);
    expect(sleeps).toEqual([]);
    await bucket.acquire(100); // 3rd request exceeds RPM=2 -> sleeps for refill
    expect(sleeps.length).toBe(1);
    expect(sleeps[0]!).toBeGreaterThan(0);

    // Verify CLI produces byte-for-byte identical structural-map.json and structural_hash
    // with and without --with-llm
    const ws = createPhase6Fixture("engine1-p6-parity-");
    const outNoLlm: string[] = [];
    const code1 = await runCli([ws], {
      stdout: (m) => outNoLlm.push(m),
      stderr: () => {},
      env: {},
    });
    expect(code1).toBe(0);

    const mapBytesNoLlm = fs.readFileSync(
      path.join(ws, ".secplan", "structural-map.json"),
    );
    const hashNoLlm = (JSON.parse(outNoLlm[0]!) as { structural_hash: string })
      .structural_hash;
    expect(
      fs.existsSync(path.join(ws, ".secplan", "semantic-annotations.json")),
    ).toBe(false);

    const outWithLlm: string[] = [];
    const code2 = await runCli([ws, "--with-llm"], {
      stdout: (m) => outWithLlm.push(m),
      stderr: () => {},
      env: { SECPLAN_LLM_API_KEY: "sk-parity-test" },
      fetchImpl: async () =>
        makeJsonResponse({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  role: "route_handler",
                  auth_mechanism: "none",
                  data_sensitivity: "payment",
                  confidence: "high",
                }),
              },
            },
          ],
        }),
      sleepImpl: async () => {},
    });
    expect(code2).toBe(0);

    const mapBytesWithLlm = fs.readFileSync(
      path.join(ws, ".secplan", "structural-map.json"),
    );
    const hashWithLlm = (
      JSON.parse(outWithLlm[0]!) as { structural_hash: string }
    ).structural_hash;

    // Strict Truth Separation proof:
    expect(hashWithLlm).toBe(hashNoLlm);
    expect(Buffer.compare(mapBytesNoLlm, mapBytesWithLlm)).toBe(0);
    expect(
      fs.existsSync(path.join(ws, ".secplan", "semantic-annotations.json")),
    ).toBe(true);
    const sidecar = JSON.parse(
      fs.readFileSync(
        path.join(ws, ".secplan", "semantic-annotations.json"),
        "utf8",
      ),
    ) as { annotations: Array<{ source: string }> };
    expect(sidecar.annotations.length).toBeGreaterThanOrEqual(2);
    expect(sidecar.annotations.every((a) => a.source === "llm_unverified")).toBe(
      true,
    );
  });

  it("enforces free-tier defaults, 1,200-char skeleton truncation, max_completion_tokens + reasoning_effort for gpt-oss-120b, and AbortSignal timeout", async () => {
    const defaults = resolveLlmConfig({ SECPLAN_LLM_API_KEY: "sk-test" });
    expect(defaults?.rpm).toBe(DEFAULT_LLM_RPM);
    expect(defaults?.rpm).toBe(20);
    expect(defaults?.tpm).toBe(DEFAULT_LLM_TPM);
    expect(defaults?.tpm).toBe(6_000);
    expect(defaults?.maxCandidates).toBe(DEFAULT_LLM_MAX_CANDIDATES);
    expect(defaults?.maxCandidates).toBe(25);
    expect(defaults?.requestTimeoutMs).toBe(30_000);

    const ws = makeTempDir("engine1-p6-trunc-");
    // Create an intentionally huge handler (> 2,500 chars of stripped AST code)
    const bigLines = ["export function massiveHandler(req: any, res: any) {"];
    for (let i = 0; i < 80; i++) {
      bigLines.push(`  const step_${i} = computeValue_${i}(req.body, ${i});`);
    }
    bigLines.push("  return res.json(step_0);");
    bigLines.push("}");
    writeFile(
      path.join(ws, "src", "routes", "big.ts"),
      [
        'import { Router } from "express";',
        ...bigLines,
        "const router = Router();",
        'router.post("/big", massiveHandler);',
        "export default router;",
      ].join("\n"),
    );

    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });

    const captured: Array<{
      body: Record<string, unknown>;
      hasSignal: boolean;
    }> = [];
    const mockFetch: typeof fetch = async (_input, init) => {
      const parsedBody = JSON.parse(String(init?.body ?? "{}")) as Record<
        string,
        unknown
      >;
      captured.push({ body: parsedBody, hasSignal: init?.signal !== undefined });
      return makeJsonResponse({
        choices: [
          {
            message: {
              content: JSON.stringify({
                role: "route_handler",
                auth_mechanism: "none",
                data_sensitivity: "internal",
                confidence: "medium",
              }),
            },
          },
        ],
      });
    };

    const res = await annotateCodebase(ws, compiled.map, compiled.graph, {
      withLlm: true,
      env: {
        SECPLAN_LLM_API_KEY: "sk-groq-test",
        SECPLAN_LLM_BASE_URL: "https://api.groq.com/openai/v1",
        SECPLAN_LLM_MODEL: "openai/gpt-oss-120b",
      },
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
    });

    expect(res.ran).toBe(true);
    expect(captured).toHaveLength(1);
    expect(captured[0]!.hasSignal).toBe(true);
    expect(captured[0]!.body["max_completion_tokens"]).toBe(256);
    expect(captured[0]!.body["reasoning_effort"]).toBe("low");

    const messages = captured[0]!.body["messages"] as Array<{
      role: string;
      content: string;
    }>;
    const userMsg = messages.find((m) => m.role === "user")!.content;
    const skeletonMarker = "ast_skeleton:\n";
    const sentSkeleton = userMsg.slice(
      userMsg.indexOf(skeletonMarker) + skeletonMarker.length,
    );
    expect(sentSkeleton.length).toBe(MAX_SKELETON_CHARS);
    expect(sentSkeleton.length).toBe(1_200);
  });

  it("fails fast with 0 retries on HTTP 401 and logs auth error to stderr", async () => {
    const ws = createPhase6Fixture("engine1-p6-401-");
    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });

    let fetchCalls = 0;
    const stderrLines: string[] = [];

    const res = await annotateCodebase(ws, compiled.map, compiled.graph, {
      withLlm: true,
      env: {
        SECPLAN_LLM_API_KEY: "sk-invalid-key",
        SECPLAN_LLM_MAX_RETRIES: "3",
      },
      fetchImpl: async () => {
        fetchCalls++;
        return makeJsonResponse({ error: "unauthorized" }, 401);
      },
      sleepImpl: async () => {},
      stderr: (m) => stderrLines.push(m),
    });

    expect(fetchCalls).toBe(1); // 0 retries and stopped before 2nd candidate
    expect(res.retryDelaysMs).toEqual([]);
    expect(res.stopReason).toBe("auth_error");
    expect(res.annotationsFile!.partial).toBe(true);
    expect(res.annotationsFile!.stop_reason).toBe("auth_error");
    expect(stderrLines.some((l) => l.includes("401"))).toBe(true);
    expect(stderrLines.join("\n")).not.toContain("sk-invalid-key");
  });

  it("trips circuit breaker after 3 consecutive 429 symbols, honors 15s Retry-After cap, and saves partial annotations", async () => {
    const ws = makeTempDir("engine1-p6-breaker-");
    writeFile(
      path.join(ws, "src", "routes", "multi.ts"),
      [
        'import { Router } from "express";',
        "export function h1(req: any, res: any) { return res.end(); }",
        "export function h2(req: any, res: any) { return res.end(); }",
        "export function h3(req: any, res: any) { return res.end(); }",
        "export function h4(req: any, res: any) { return res.end(); }",
        "export function h5(req: any, res: any) { return res.end(); }",
        "const router = Router();",
        'router.get("/1", h1);',
        'router.get("/2", h2);',
        'router.get("/3", h3);',
        'router.get("/4", h4);',
        'router.get("/5", h5);',
        "export default router;",
      ].join("\n"),
    );

    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });

    const calledSymbols: string[] = [];
    const stderrLines: string[] = [];
    const mockFetch: typeof fetch = async (_input, init) => {
      const bodyStr = String(init?.body ?? "");
      const m = /::(h\d)/.exec(bodyStr);
      const sym = m?.[1] ?? "unknown";
      calledSymbols.push(sym);

      if (sym === "h1") {
        return makeJsonResponse({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  role: "route_handler",
                  auth_mechanism: "none",
                  data_sensitivity: "public",
                  confidence: "high",
                }),
              },
            },
          ],
        });
      }
      // Return 429 with Retry-After: 45 (> 15s cap -> must stop retrying item immediately!)
      return makeJsonResponse({ error: "rate_limited" }, 429, {
        "Retry-After": "45",
      });
    };

    const res = await annotateCodebase(ws, compiled.map, compiled.graph, {
      withLlm: true,
      env: {
        SECPLAN_LLM_API_KEY: "sk-test",
        SECPLAN_LLM_MAX_RETRIES: "3",
        SECPLAN_LLM_BASE_BACKOFF_MS: "10",
      },
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
      stderr: (m) => stderrLines.push(m),
    });

    // h1 succeeded, h2/h3/h4 hit 429 with Retry-After > 15s (0 sleeps each -> 3 consecutive failures -> breaker trips!), h5 NEVER called!
    expect(calledSymbols).toEqual(["h1", "h2", "h3", "h4"]);
    expect(res.retryDelaysMs).toEqual([]);
    expect(res.stopReason).toBe("circuit_breaker_tripped");
    expect(res.annotationsFile!.partial).toBe(true);
    expect(res.annotationsFile!.stop_reason).toBe("circuit_breaker_tripped");
    expect(res.annotationsFile!.completed_count).toBe(1);
    expect(res.annotationsFile!.failed_count).toBe(3);
    expect(res.annotationsFile!.annotations.map((a) => a.symbol_id)).toEqual([
      "src/routes/multi.ts::h1",
    ]);

    const onDisk = JSON.parse(
      fs.readFileSync(
        path.join(ws, ".secplan", "semantic-annotations.json"),
        "utf8",
      ),
    ) as { partial: boolean; stop_reason: string; annotations: unknown[] };
    expect(onDisk.partial).toBe(true);
    expect(onDisk.stop_reason).toBe("circuit_breaker_tripped");
    expect(onDisk.annotations).toHaveLength(1);
    expect(stderrLines.some((l) => l.includes("rate_limited"))).toBe(true);
    expect(stderrLines.some((l) => l.includes("Circuit breaker"))).toBe(true);
  });

  it("skips Phase-4 guarded/validated routes, respects SECPLAN_LLM_MAX_CANDIDATES cap, and prints progress strictly to stderr", async () => {
    const ws = makeTempDir("engine1-p6-cap-");
    writeFile(
      path.join(ws, "src", "routes", "mixed.ts"),
      [
        'import { Router } from "express";',
        'import { z } from "zod";',
        "const InputSchema = z.object({ id: z.string() });",
        "export function requireAuth(req: any, res: any, next: any) { next(); }",
        "export function protectedHandler(req: any, res: any) { InputSchema.parse(req.body); return res.end(); }",
        "export function ambigA(req: any, res: any) { return res.end(); }",
        "export function ambigB(req: any, res: any) { return res.end(); }",
        "export function ambigC(req: any, res: any) { return res.end(); }",
        "export function ambigD(req: any, res: any) { return res.end(); }",
        "const router = Router();",
        'router.post("/protected", requireAuth, protectedHandler);',
        'router.get("/a", ambigA);',
        'router.get("/b", ambigB);',
        'router.get("/c", ambigC);',
        'router.get("/d", ambigD);',
        "export default router;",
      ].join("\n"),
    );

    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });

    // Uncapped selection skips both `protectedHandler` (guarded+validated) and `requireAuth` (explicit known guard)
    const allAmbig = selectAmbiguousCandidates(compiled.map, compiled.graph, 25);
    const allIds = allAmbig.map((c) => c.symbol_id);
    expect(allIds).not.toContain("src/routes/mixed.ts::protectedHandler");
    expect(allIds).not.toContain("src/routes/mixed.ts::requireAuth");
    expect(allIds).toEqual([
      "src/routes/mixed.ts::ambigA",
      "src/routes/mixed.ts::ambigB",
      "src/routes/mixed.ts::ambigC",
      "src/routes/mixed.ts::ambigD",
    ]);

    // Capped via SECPLAN_LLM_MAX_CANDIDATES=2 through CLI + verify stderr progress (never stdout)
    const stdoutLines: string[] = [];
    const stderrLines: string[] = [];
    let fetchCount = 0;

    const exitCode = await runCli([ws, "--with-llm"], {
      stdout: (m) => stdoutLines.push(m),
      stderr: (m) => stderrLines.push(m),
      env: {
        SECPLAN_LLM_API_KEY: "sk-cap-test",
        SECPLAN_LLM_MODEL: "gpt-4o-mini",
        SECPLAN_LLM_MAX_CANDIDATES: "2",
      },
      fetchImpl: async () => {
        fetchCount++;
        return makeJsonResponse({
          choices: [
            {
              message: {
                content: JSON.stringify({
                  role: "route_handler",
                  auth_mechanism: "none",
                  data_sensitivity: "public",
                  confidence: "high",
                }),
              },
            },
          ],
        });
      },
      sleepImpl: async () => {},
    });

    expect(exitCode).toBe(0);
    expect(fetchCount).toBe(2);

    // stdout stays clean JSON with zero progress lines
    expect(stdoutLines).toHaveLength(1);
    expect(() => JSON.parse(stdoutLines[0]!)).not.toThrow();

    // stderr has deterministic map summary + llm summary + per-symbol progress
    const stderrAll = stderrLines.join("\n");
    expect(stderrAll).toContain("Deterministic map complete:");
    expect(stderrAll).toContain("structural_hash=");
    expect(stderrAll).toContain("candidates=2");
    expect(stderrAll).toContain("[1/2] src/routes/mixed.ts::ambigA");
    expect(stderrAll).toContain("[2/2] src/routes/mixed.ts::ambigB");
  });

  it("filters out function-nested object-literal callbacks (e.g. POST.getAll / POST.setAll) while keeping top-level functions and class methods", async () => {
    const ws = makeTempDir("engine1-p6-nested-cb-");
    writeFile(
      path.join(ws, "src", "app", "api", "auth", "callback", "route.ts"),
      [
        "declare function createServerClient(u: string, k: string, opts: any): any;",
        "export async function POST(req: any) {",
        "  const helperNested = () => true;",
        '  const supabase = createServerClient("u", "k", {',
        "    cookies: {",
        "      getAll() { return []; },",
        "      setAll(list: any[]) { return list; },",
        "    },",
        "  });",
        "  return Response.json({ ok: helperNested(), supabase });",
        "}",
      ].join("\n"),
    );
    writeFile(
      path.join(ws, "src", "auth", "service.ts"),
      [
        "export class AuthService {",
        "  verifySession(token: string) { return Boolean(token); }",
        "}",
      ].join("\n"),
    );

    const compiled = await compileCodebaseMap(ws, { codeParser: sharedParser });
    const candidates = selectAmbiguousCandidates(compiled.map, compiled.graph, 25);
    const ids = candidates.map((c) => c.symbol_id);

    expect(ids).toContain("src/app/api/auth/callback/route.ts::POST");
    expect(ids).toContain("src/auth/service.ts::AuthService.verifySession");
    expect(ids).not.toContain("src/app/api/auth/callback/route.ts::POST.getAll");
    expect(ids).not.toContain("src/app/api/auth/callback/route.ts::POST.setAll");
    expect(ids).not.toContain("src/app/api/auth/callback/route.ts::POST.helperNested");
  });
});
