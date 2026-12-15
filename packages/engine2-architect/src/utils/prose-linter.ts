/**
 * Build-time prose guardrail for Engine 2 declarative requirement statements.
 * Enforces RFC-2119 specification language and forbids vulnerability findings,
 * pass/fail judgements, or patch/fix instructions.
 */

export const RFC_2119_KEYWORD_REGEX = /\b(?:MUST NOT|MUST|SHOULD NOT|SHOULD|MAY)\b/;

export const FORBIDDEN_PROSE_PATTERNS: ReadonlyArray<{
  name: string;
  regex: RegExp;
}> = [
  {
    name: "target_is_vulnerable",
    regex:
      /\b(?:this|the)\s+(?:route|endpoint|handler|file|app|codebase|service)\s+(?:is|are)\s+vulnerable\b/i,
  },
  {
    name: "vulnerability_found",
    regex: /\bvulnerability\s+found\b/i,
  },
  {
    name: "check_verdict",
    regex: /\b(?:failed|passed)\s+check\b/i,
  },
  {
    name: "target_missing_control",
    regex:
      /\b(?:this|the)\s+(?:[^\s]+\s+)?(?:route|endpoint|handler|file)\s+(?:lacks|is\s+missing|has\s+no)\s+(?:auth|authentication|authorization|validation)\b/i,
  },
  {
    name: "patch_action",
    regex: /\b(?:patch\s+applied|fixed\s+on\s+line|we\s+modified|replace\s+line)\b/i,
  },
  {
    name: "code_file_edit_instruction",
    regex: /\badd\s+`[^`]+`\s+to\s+[^\s]+\.[a-z]{1,4}\b/i,
  },
  {
    name: "poc_marker",
    regex: /\bpoc:/i,
  },
];

export interface ProseLintViolation {
  rule: string;
  match: string;
}

export interface ProseLintResult {
  ok: boolean;
  violations: ProseLintViolation[];
}

/**
 * Lints a single declarative requirement statement.
 * - Requires at least one uppercase RFC-2119 keyword (`MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`, `MAY`).
 * - Rejects finding verdicts, vulnerability assertions against specific repo targets,
 *   patch/edit instructions, and PoC markers.
 * - Permits declarative statements such as:
 *   - "Dependencies that are vulnerable to known CVEs MUST be upgraded"
 *   - "Authenticated responses MUST add `Cache-Control: no-store` to response headers"
 */
export function lintArchitectureProse(
  statement: string,
  options?: { requireRfc2119?: boolean },
): ProseLintResult {
  const violations: ProseLintViolation[] = [];
  const requireRfc = options?.requireRfc2119 ?? true;

  if (requireRfc && !RFC_2119_KEYWORD_REGEX.test(statement)) {
    violations.push({
      rule: "missing_rfc2119_keyword",
      match: statement,
    });
  }

  for (const pattern of FORBIDDEN_PROSE_PATTERNS) {
    const m = pattern.regex.exec(statement);
    if (m) {
      violations.push({
        rule: pattern.name,
        match: m[0],
      });
    }
  }

  return {
    ok: violations.length === 0,
    violations,
  };
}
