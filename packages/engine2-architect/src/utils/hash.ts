import crypto from "node:crypto";

/**
 * True UTF-8 byte-order comparator (`Buffer.compare`), NEVER `localeCompare` or `Intl.Collator`.
 */
export function byteCompare(a: string, b: string): number {
  if (a === b) return 0;
  const len = a.length < b.length ? a.length : b.length;
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca >= 0x80 || cb >= 0x80) {
      return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
    }
    if (ca !== cb) return ca - cb;
  }
  return a.length - b.length;
}

/**
 * Returns a new string array sorted in deterministic UTF-8 byte order.
 */
export function sortStrings(items: readonly string[]): string[] {
  return [...items].sort(byteCompare);
}

/**
 * Returns a deduplicated string array sorted in deterministic UTF-8 byte order.
 */
export function sortUniqueStrings(items: readonly string[]): string[] {
  return sortStrings([...new Set(items)]);
}

/**
 * Deterministic canonical JSON serializer with recursively byte-order sorted object keys.
 * Preserves array order; omits `undefined` object properties per standard JSON semantics.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    let out = "[";
    for (let i = 0; i < value.length; i++) {
      if (i > 0) out += ",";
      const item = value[i];
      out += item === undefined ? "null" : canonicalJson(item);
    }
    return out + "]";
  }
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec).sort(byteCompare);
  let out = "{";
  let first = true;
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i]!;
    const propVal = rec[key];
    if (propVal === undefined) continue;
    if (!first) out += ",";
    first = false;
    out += JSON.stringify(key) + ":" + canonicalJson(propVal);
  }
  return out + "}";
}

/**
 * Computes lowercase 64-char hex SHA-256 over a UTF-8 string or Buffer.
 */
export function sha256Hex(input: string | Buffer): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return crypto.createHash("sha256").update(buf).digest("hex");
}

/**
 * Computes `source_structural_hash` = `sha256(canonicalJson(rawParsedJson))`
 * on the raw `JSON.parse()` object BEFORE Zod strips unknown keys.
 * Ensures LF vs CRLF checkouts and shuffled object keys yield identical hashes.
 */
export function computeSourceStructuralHash(rawParsedJson: unknown): string {
  return sha256Hex(canonicalJson(rawParsedJson));
}

/**
 * Computes `catalog_fingerprint` = `sha256(canonicalJson({ asvs_sha256, catalog }))`
 * where `asvs_sha256` is the trimmed contents of `data/asvs-5.0.0.sha256` and `catalog`
 * is the full static requirement catalog sorted by `id` (byte-order) before filtering/binding.
 */
export function computeCatalogFingerprint<T extends { id: string }>(
  asvsSha256: string,
  catalog: readonly T[],
): string {
  const sortedCatalog = [...catalog].sort((a, b) => byteCompare(a.id, b.id));
  return sha256Hex(
    canonicalJson({
      asvs_sha256: asvsSha256.trim(),
      catalog: sortedCatalog,
    }),
  );
}

/**
 * Computes `architecture_hash` = `sha256(canonicalJson(outputWithoutArchitectureHash))`
 * on the final, fully sorted, Zod-validated output object with ONLY top-level
 * `architecture_hash` omitted.
 */
export function computeArchitectureHash(
  output: Record<string, unknown>,
): string {
  const withoutHash: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(output)) {
    if (k === "architecture_hash") continue;
    withoutHash[k] = v;
  }
  return sha256Hex(canonicalJson(withoutHash));
}

export function sortMatchedSignals<
  T extends { domain: string; group: string; signal: string },
>(items: readonly T[]): T[] {
  return [...items].sort(
    (a, b) =>
      byteCompare(a.domain, b.domain) ||
      byteCompare(a.group, b.group) ||
      byteCompare(a.signal, b.signal),
  );
}

export function sortRouteAuthClassifications<T extends { route_id: string }>(
  items: readonly T[],
): T[] {
  return [...items].sort((a, b) => byteCompare(a.route_id, b.route_id));
}

export function sortExcludedCategories<T extends { category: string }>(
  items: readonly T[],
): T[] {
  return [...items].sort((a, b) => byteCompare(a.category, b.category));
}

export function sortUnmappedSurfaceWarnings<
  T extends {
    code: string;
    source: string;
    message: string;
    severity?: string;
    reason?: string;
  },
>(items: readonly T[]): T[] {
  return [...items].sort(
    (a, b) =>
      byteCompare(a.code, b.code) ||
      byteCompare(a.source, b.source) ||
      byteCompare(a.message, b.message) ||
      byteCompare(a.severity ?? "warn", b.severity ?? "warn") ||
      byteCompare(a.reason ?? "", b.reason ?? ""),
  );
}

export function sortRequirements<T extends { id: string }>(
  items: readonly T[],
): T[] {
  return [...items].sort((a, b) => byteCompare(a.id, b.id));
}

export function sortNonRuntimeEnvVars<
  T extends { name: string; files: readonly string[] },
>(items: readonly T[]): { name: string; files: string[] }[] {
  return [...items]
    .map((item) => ({
      name: item.name,
      files: sortUniqueStrings(item.files),
    }))
    .sort((a, b) => byteCompare(a.name, b.name));
}

export function sortConfigLoaders<
  T extends {
    ecosystem: string;
    loader: string;
    file_path: string;
    start_line: number;
    detection_source: string;
    binding_target?: string;
  },
>(items: readonly T[]): T[] {
  return [...items].sort(
    (a, b) =>
      byteCompare(a.ecosystem, b.ecosystem) ||
      byteCompare(a.loader, b.loader) ||
      byteCompare(a.file_path, b.file_path) ||
      a.start_line - b.start_line ||
      byteCompare(a.detection_source, b.detection_source) ||
      byteCompare(a.binding_target ?? "", b.binding_target ?? ""),
  );
}
