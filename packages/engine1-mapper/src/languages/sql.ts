import type { Tree } from "web-tree-sitter";
import { parseSqlMigrations } from "../extractors/data.js";
import {
  emptyAdapterFileResult,
  type AdapterFileResult,
  type AdapterManifestResult,
  type LanguageAdapter,
} from "./adapter.js";

/**
 * Wraps Engine 1's existing `libpg-query` WASM SQL DDL/RLS/policy parser
 * behind the `LanguageAdapter` interface without rewriting it.
 */
export class SqlLanguageAdapter implements LanguageAdapter {
  public readonly id = "sql";
  public readonly languages = [] as const;
  public readonly extensions = [".sql"] as const;
  public readonly authoritativeExtractor = false;

  public async parseFile(
    _ast: Tree | null,
    source: string,
    filePath: string,
  ): Promise<AdapterFileResult> {
    const base = emptyAdapterFileResult();
    const { tables, policies } = await parseSqlMigrations([
      { path: filePath, content: source },
    ]);
    base.sqlTables = tables;
    base.sqlPolicies = policies;
    return base;
  }

  public parseManifests(): AdapterManifestResult {
    return { packages: [], dependencies: [] };
  }
}

export const sqlAdapter = new SqlLanguageAdapter();
