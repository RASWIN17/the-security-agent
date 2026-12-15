import type { Engine1Ecosystem } from "../schemas/engine1-input.js";

/**
 * Irregular plural -> singular map applied BEFORE generic `-ies` / `-s` stripping.
 */
export const IRREGULAR_SINGULARS: Readonly<Record<string, string>> = {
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
  skus: "sku",
};

const INVARIANT_S_WORDS = new Set([
  "status",
  "redis",
  "postgres",
  "express",
  "access",
  "address",
  "process",
  "progress",
  "business",
  "pass",
  "class",
  "cors",
  "aws",
  "tls",
  "rls",
  "sms",
  "cms",
  "k8s",
  "saas",
  "paas",
  "iaas",
  "ios",
  "macos",
  "https",
  "ws",
  "wss",
  "dns",
  "kms",
  "hsts",
  "xss",
  "csrf",
  "ssrf",
  "idor",
  "bola",
  "rbac",
  "abac",
  "oauth",
  "oidc",
  "saml",
  "sso",
  "mfa",
  "totp",
  "jwt",
  "jwks",
  "acs",
  "fhir",
  "hl7",
  "ehr",
  "emr",
  "hipaa",
  "dicom",
  "swift",
  "iban",
  "ach",
  "kyc",
  "aml",
  "pci",
  "pii",
  "phi",
  "ssn",
  "dob",
  "mcp",
  "llm",
  "rag",
  "ai",
  "api",
  "sdk",
  "sql",
  "orm",
  "db",
  "js",
  "ts",
  "css",
  "scss",
  "less",
  "mjs",
  "cjs",
  "tsx",
  "jsx",
  "cs",
  "rs",
  "go",
  "py",
  "rb",
  "php",
  "java",
  "bus",
  "plus",
  "minus",
  "focus",
  "radius",
  "virus",
  "campus",
  "census",
  "nexus",
  "corpus",
  "bonus",
  "versus",
  "anonymous",
  "synchronous",
  "asynchronous",
  "previous",
  "continuous",
  "analytics",
  "metrics",
  "diagnostics",
  "graphics",
  "physics",
  "news",
  "series",
  "species",
]);

/**
 * Singularizes a single lowercase word using the irregular singularization map
 * first, then standard English `-ies` / `-es` / `-s` suffix rules.
 */
export function singularizeWord(word: string): string {
  const lower = word.trim().toLowerCase();
  if (!lower) return "";

  const irregular = IRREGULAR_SINGULARS[lower];
  if (irregular !== undefined) {
    return irregular;
  }

  if (lower.length <= 3 || INVARIANT_S_WORDS.has(lower)) {
    return lower;
  }

  if (lower.endsWith("ies") && lower.length > 4) {
    return lower.slice(0, -3) + "y";
  }

  if (/(?:sses|shes|ches|xes|zes)$/.test(lower) && lower.length > 4) {
    return lower.slice(0, -2);
  }

  if (
    lower.endsWith("s") &&
    !lower.endsWith("ss") &&
    !lower.endsWith("us") &&
    !lower.endsWith("is") &&
    !lower.endsWith("os")
  ) {
    return lower.slice(0, -1);
  }

  return lower;
}

/**
 * Splits a single identifier chunk on camelCase / PascalCase boundaries.
 * Examples:
 * - "wireTransfer" -> ["wire", "transfer"]
 * - "XMLHttpRequest" -> ["xml", "http", "request"]
 * - "bankAccountId" -> ["bank", "account", "id"]
 */
function splitCamelCase(chunk: string): string[] {
  const spaced = chunk
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2");
  return spaced
    .split(/\s+/)
    .map((w) => w.toLowerCase())
    .filter((w) => w.length > 0);
}

export interface CanonicalTokens {
  /** Exact normalized forms (raw lowercased + singularized forms). */
  exact: Set<string>;
  /** Individual words (raw lowercased + singularized). */
  words: Set<string>;
  /** 2-word and 3-word underscore n-grams (built from both raw & singularized words). */
  ngrams: Set<string>;
  /** Union of `exact`, `words`, and `ngrams`. */
  all: Set<string>;
}

/**
 * Splits an identifier (table name, column name, route path, env var, file path,
 * or package name) on `/`, `-`, `_`, `.`, `:`, brackets/whitespace, and
 * camelCase/PascalCase boundaries, emitting exact tokens, single words
 * (raw + irregular-singularized), and 2-word / 3-word underscore n-grams.
 */
export function canonicalizeIdentifier(raw: string): CanonicalTokens {
  const exact = new Set<string>();
  const words = new Set<string>();
  const ngrams = new Set<string>();

  const trimmed = raw.trim();
  if (!trimmed) {
    return { exact, words, ngrams, all: new Set<string>() };
  }

  const lowerTrimmed = trimmed.toLowerCase();
  exact.add(lowerTrimmed);

  // Split on path/identifier delimiters
  const rawChunks = trimmed
    .split(/[\/\-_.:{}\[\]<>()?\s]+/)
    .filter((c) => c.length > 0);

  const wordSeqRaw: string[] = [];
  const wordSeqSing: string[] = [];

  for (const chunk of rawChunks) {
    const chunkLower = chunk.toLowerCase();
    exact.add(chunkLower);
    const chunkSing = singularizeWord(chunkLower);
    if (chunkSing) exact.add(chunkSing);

    const subWords = splitCamelCase(chunk);
    for (const w of subWords) {
      const s = singularizeWord(w);
      words.add(w);
      if (s) words.add(s);
      wordSeqRaw.push(w);
      wordSeqSing.push(s || w);
    }
  }

  // Emit 2-word and 3-word underscore n-grams for both raw and singularized sequences
  const emitNgrams = (seq: readonly string[]) => {
    for (let i = 0; i < seq.length; i++) {
      if (i + 1 < seq.length) {
        ngrams.add(`${seq[i]}_${seq[i + 1]}`);
      }
      if (i + 2 < seq.length) {
        ngrams.add(`${seq[i]}_${seq[i + 1]}_${seq[i + 2]}`);
      }
    }
  };

  emitNgrams(wordSeqRaw);
  emitNgrams(wordSeqSing);

  // Also add full joined underscore sequence if 2-3 words
  if (wordSeqSing.length > 1 && wordSeqSing.length <= 3) {
    exact.add(wordSeqSing.join("_"));
  }

  const all = new Set<string>([...exact, ...words, ...ngrams]);
  return { exact, words, ngrams, all };
}

/**
 * Normalizes a package name according to its ecosystem:
 * - Always lowercased.
 * - For `pypi`, normalizes `_` and `.` to `-` per PEP 503 (e.g. `PyJWT` -> `pyjwt`,
 *   `django_allauth` -> `django-allauth`).
 */
export function normalizePackageName(
  ecosystem: Engine1Ecosystem | string,
  name: string,
): string {
  const lower = name.trim().toLowerCase();
  if (ecosystem.toLowerCase() === "pypi") {
    return lower.replace(/[_.]+/g, "-");
  }
  return lower;
}

/**
 * Matches a package name against a canonical pattern for the given ecosystem.
 * - Trailing `*` performs prefix matching on the normalized package name.
 * - Otherwise requires exact equality on the normalized package name.
 */
export function matchesPackagePattern(
  ecosystem: Engine1Ecosystem | string,
  packageName: string,
  pattern: string,
): boolean {
  const normName = normalizePackageName(ecosystem, packageName);
  const normPattern = normalizePackageName(ecosystem, pattern);
  if (normPattern.endsWith("*")) {
    const prefix = normPattern.slice(0, -1);
    return normName.startsWith(prefix);
  }
  return normName === normPattern;
}
