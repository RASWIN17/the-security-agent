import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Language, Parser, Query, type Tree } from "web-tree-sitter";
import { loadModule as loadPgQueryModule, parse as parsePgSql, type ParseResult as PgParseResult } from "libpg-query";
import { normalizeLF } from "./utils/determinism.js";

export const SUPPORTED_LANGUAGES = [
  "typescript",
  "tsx",
  "javascript",
  "python",
  "go",
] as const;

export type SupportedLanguage = (typeof SUPPORTED_LANGUAGES)[number];

const WASM_FILES: Record<SupportedLanguage, string> = {
  typescript: "tree-sitter-wasms/out/tree-sitter-typescript.wasm",
  tsx: "tree-sitter-wasms/out/tree-sitter-tsx.wasm",
  javascript: "tree-sitter-wasms/out/tree-sitter-javascript.wasm",
  python: "tree-sitter-wasms/out/tree-sitter-python.wasm",
  go: "tree-sitter-wasms/out/tree-sitter-go.wasm",
};

const EXTENSION_TO_LANGUAGE: Record<string, SupportedLanguage> = {
  ".ts": "typescript",
  ".mts": "typescript",
  ".cts": "typescript",
  ".tsx": "tsx",
  ".js": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".jsx": "javascript",
  ".py": "python",
  ".pyi": "python",
  ".go": "go",
};

const require = createRequire(import.meta.url);
const currentDir = path.dirname(fileURLToPath(import.meta.url));
const defaultQueriesDir = path.join(currentDir, "queries");

let treeSitterInitPromise: Promise<void> | null = null;
let pgQueryInitPromise: Promise<void> | null = null;
const languageCache = new Map<SupportedLanguage, Promise<Language>>();

/**
 * Detects the supported Tree-Sitter language for a file path by extension.
 */
export function detectLanguage(filePath: string): SupportedLanguage | null {
  const ext = path.extname(filePath).toLowerCase();
  return EXTENSION_TO_LANGUAGE[ext] ?? null;
}

/**
 * Resolves the absolute path to a grammar `.wasm` file inside `tree-sitter-wasms`
 * via `createRequire(import.meta.url).resolve(...)`.
 */
export function resolveGrammarWasmPath(language: SupportedLanguage): string {
  return require.resolve(WASM_FILES[language]);
}

/**
 * Initializes `web-tree-sitter` runtime WASM once per process.
 */
export function initTreeSitter(): Promise<void> {
  if (!treeSitterInitPromise) {
    const runtimeWasmPath = require.resolve("web-tree-sitter/tree-sitter.wasm");
    treeSitterInitPromise = Parser.init({
      locateFile: () => runtimeWasmPath,
    });
  }
  return treeSitterInitPromise;
}

/**
 * Loads and caches a single `tree-sitter-wasms` grammar.
 */
export async function loadLanguage(language: SupportedLanguage): Promise<Language> {
  await initTreeSitter();
  let pending = languageCache.get(language);
  if (!pending) {
    const wasmPath = resolveGrammarWasmPath(language);
    pending = Language.load(wasmPath);
    languageCache.set(language, pending);
  }
  return pending;
}

/**
 * Loads all 5 supported `tree-sitter-wasms` grammars (TS, TSX, JS, Python, Go).
 */
export async function loadAllLanguages(): Promise<Record<SupportedLanguage, Language>> {
  const entries = await Promise.all(
    SUPPORTED_LANGUAGES.map(async (lang) => [lang, await loadLanguage(lang)] as const),
  );
  return Object.fromEntries(entries) as Record<SupportedLanguage, Language>;
}

/**
 * Initializes `libpg-query` WASM module once per process.
 */
export function initSqlParser(): Promise<void> {
  if (!pgQueryInitPromise) {
    pgQueryInitPromise = loadPgQueryModule();
  }
  return pgQueryInitPromise;
}

/**
 * Parses PostgreSQL SQL via `libpg-query` WASM after LF normalization.
 */
export async function parsePostgresSql(sql: string): Promise<PgParseResult> {
  await initSqlParser();
  return parsePgSql(normalizeLF(sql));
}

export interface ParsedSource {
  language: SupportedLanguage;
  normalizedSource: string;
  tree: Tree;
}

/**
 * Reusable WASM Tree-Sitter parser and compiled `.scm` query manager.
 */
export class CodeParser {
  private readonly queriesDir: string;
  private readonly compiledQueries = new Map<SupportedLanguage, Query>();
  private parser: Parser | null = null;
  private disposed = false;

  constructor(options?: { queriesDir?: string }) {
    this.queriesDir = options?.queriesDir ?? defaultQueriesDir;
  }

  private async ensureParser(): Promise<Parser> {
    if (this.disposed) {
      throw new Error("CodeParser has already been disposed");
    }
    await initTreeSitter();
    if (!this.parser) {
      this.parser = new Parser();
    }
    return this.parser;
  }

  public async getLanguage(language: SupportedLanguage): Promise<Language> {
    return loadLanguage(language);
  }

  public async getQuery(language: SupportedLanguage): Promise<Query> {
    if (this.disposed) {
      throw new Error("CodeParser has already been disposed");
    }
    const existing = this.compiledQueries.get(language);
    if (existing) {
      return existing;
    }
    const lang = await loadLanguage(language);
    const scmPath = path.join(this.queriesDir, `${language}.scm`);
    const scmSource = normalizeLF(fs.readFileSync(scmPath, "utf8"));
    const compiled = new Query(lang, scmSource);
    this.compiledQueries.set(language, compiled);
    return compiled;
  }

  /**
   * Normalizes CRLF to LF and parses `source` into a Tree-Sitter syntax tree.
   * Caller MUST invoke `tree.delete()` when finished (or use `withParsedTree`).
   */
  public async parse(source: string, language: SupportedLanguage): Promise<ParsedSource> {
    const parser = await this.ensureParser();
    const lang = await loadLanguage(language);
    parser.setLanguage(lang);
    const normalizedSource = normalizeLF(source);
    const tree = parser.parse(normalizedSource);
    if (!tree) {
      throw new Error(`Tree-sitter failed to parse source as ${language}`);
    }
    return { language, normalizedSource, tree };
  }

  /**
   * Parses `source`, passes the resulting tree and compiled query to `fn`,
   * and deterministically frees the WASM `Tree` in `finally`.
   */
  public async withParsedTree<T>(
    source: string,
    language: SupportedLanguage,
    fn: (parsed: ParsedSource, query: Query) => T | Promise<T>,
  ): Promise<T> {
    const [parsed, query] = await Promise.all([
      this.parse(source, language),
      this.getQuery(language),
    ]);
    try {
      return await fn(parsed, query);
    } finally {
      parsed.tree.delete();
    }
  }

  /**
   * Frees native WASM memory held by this parser and its compiled queries.
   */
  public dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    for (const q of this.compiledQueries.values()) {
      q.delete();
    }
    this.compiledQueries.clear();
    if (this.parser) {
      this.parser.delete();
      this.parser = null;
    }
  }
}

export function createCodeParser(options?: { queriesDir?: string }): CodeParser {
  return new CodeParser(options);
}
