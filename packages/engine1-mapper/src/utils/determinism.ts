import { createHash } from "node:crypto";

/**
 * Converts path separators to POSIX forward slashes (`/`).
 */
export function toPosix(p: string): string {
  return p.replace(/\\/g, "/");
}

/**
 * Normalizes Windows CRLF (`\r\n`) line endings to Unix LF (`\n`).
 */
export function normalizeLF(text: string): string {
  return text.replace(/\r\n/g, "\n");
}

/**
 * Computes a 16-byte (32 lowercase hex character) blake2b512 digest
 * over LF-normalized UTF-8 text.
 */
export function hashContent(text: string): string {
  const normalized = normalizeLF(text);
  return createHash("blake2b512")
    .update(normalized, "utf8")
    .digest()
    .subarray(0, 16)
    .toString("hex");
}

/**
 * Compares two strings strictly by UTF-8 byte order (never localeCompare, never UTF-16 `<`).
 */
export function utf8Compare(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

/**
 * Returns a new array sorted in deterministic UTF-8 byte order.
 */
export function sortUtf8(items: readonly string[]): string[] {
  return [...items].sort(utf8Compare);
}

/**
 * Deterministic JSON serialization with object keys sorted by UTF-8 byte order.
 */
export function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => (item === undefined ? "null" : stableStringify(item))).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort(utf8Compare);
  const entries: string[] = [];
  for (const key of keys) {
    const val = obj[key];
    if (val !== undefined) {
      entries.push(`${JSON.stringify(key)}:${stableStringify(val)}`);
    }
  }
  return "{" + entries.join(",") + "}";
}
