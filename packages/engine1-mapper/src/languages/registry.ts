import path from "node:path";
import type { SupportedLanguage } from "../parser.js";
import type { LanguageAdapter } from "./adapter.js";
import { csharpAdapter } from "./csharp.js";
import { goAdapter } from "./go.js";
import { javaAdapter } from "./java.js";
import { javascriptAdapter } from "./javascript.js";
import { phpAdapter } from "./php.js";
import { pythonAdapter } from "./python.js";
import { rubyAdapter } from "./ruby.js";
import { rustAdapter } from "./rust.js";
import { sqlAdapter } from "./sql.js";

const registeredAdapters: LanguageAdapter[] = [
  javascriptAdapter,
  sqlAdapter,
  pythonAdapter,
  goAdapter,
  javaAdapter,
  csharpAdapter,
  phpAdapter,
  rubyAdapter,
  rustAdapter,
];

export function registerLanguageAdapter(adapter: LanguageAdapter): void {
  const idx = registeredAdapters.findIndex((a) => a.id === adapter.id);
  if (idx >= 0) {
    registeredAdapters[idx] = adapter;
  } else {
    registeredAdapters.push(adapter);
  }
}

export function getRegisteredAdapters(): readonly LanguageAdapter[] {
  return registeredAdapters;
}

export function getAdapterForLanguage(
  language: SupportedLanguage,
): LanguageAdapter | null {
  for (const adapter of registeredAdapters) {
    if (adapter.languages.includes(language)) {
      return adapter;
    }
  }
  return null;
}

export function getAdapterForFile(filePath: string): LanguageAdapter | null {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".blade.php")) {
    return null;
  }
  const ext = path.posix.extname(lower);
  if (!ext) return null;
  for (const adapter of registeredAdapters) {
    if (adapter.extensions.includes(ext)) {
      return adapter;
    }
  }
  return null;
}
