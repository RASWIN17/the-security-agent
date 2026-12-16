import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { createWorkspaceJail, type WorkspaceJail } from "./jail.js";
import {
  hashContent,
  normalizeLF,
  sortUtf8,
  toPosix,
  utf8Compare,
} from "./utils/determinism.js";

export interface CachedFileRow {
  path: string;
  content_hash: string;
  parsed_json: string;
}

export interface FileEdgeRow {
  src_path: string;
  dst_path: string;
}

export type UnresolvedImportReason =
  | "undeclared_dependency"
  | "missing_local_target"
  | "unresolved";

export interface UnresolvedImportRow {
  src_path: string;
  specifier: string;
  reason?: UnresolvedImportReason;
}

export interface ImportAliasRow {
  src_path: string;
  local_name: string;
  imported_name: string;
  dst_path: string;
}

export interface InvalidationPlan {
  addedFiles: string[];
  modifiedFiles: string[];
  deletedFiles: string[];
  unchangedFiles: string[];
  reverseDependents: string[];
  unresolvedImporters: string[];
  dirtyFiles: string[];
}

export type CacheWipeReason =
  | "engine_fingerprint_changed"
  | "resolver_config_hash_changed"
  | "meta_missing"
  | null;

export interface OpenMapCacheOptions {
  resolverConfigHash: string;
  engineFingerprint?: string;
  queriesDir?: string;
}

const GRAMMAR_PACKAGES = [
  "web-tree-sitter",
  "libpg-query",
] as const;

const vendoredGrammarDigestCache = new Map<string, string>();

function getVendoredGrammarDigest(pkgRoot: string): string {
  const cached = vendoredGrammarDigestCache.get(pkgRoot);
  if (cached !== undefined) {
    return cached;
  }
  const grammarsDir = path.join(pkgRoot, "grammars");
  const vendoredGrammars: string[] = [];
  if (fs.existsSync(grammarsDir)) {
    const wasmNames = fs
      .readdirSync(grammarsDir)
      .filter((f) => f.endsWith(".wasm"))
      .sort(utf8Compare);
    for (const wasmName of wasmNames) {
      try {
        const buf = fs.readFileSync(path.join(grammarsDir, wasmName));
        const digest = crypto
          .createHash("blake2b512")
          .update(buf)
          .digest("hex")
          .slice(0, 16);
        vendoredGrammars.push(`${wasmName}:${buf.byteLength}:${digest}`);
      } catch {
        // Ignore unreadable grammar
      }
    }
  }
  const joined = vendoredGrammars.join(",");
  vendoredGrammarDigestCache.set(pkgRoot, joined);
  return joined;
}

function readJsonVersion(jsonPath: string): string | null {
  try {
    const raw = fs.readFileSync(jsonPath, "utf8");
    const parsed = JSON.parse(raw) as { version?: unknown };
    return typeof parsed.version === "string" ? parsed.version : null;
  } catch {
    return null;
  }
}

function collectScmFilesRecursive(
  rootDir: string,
  currentDir: string,
  out: Array<{ rel: string; content: string }>,
): void {
  if (!fs.existsSync(currentDir)) {
    return;
  }
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    const abs = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      collectScmFilesRecursive(rootDir, abs, out);
    } else if (entry.isFile() && entry.name.endsWith(".scm")) {
      const rel = toPosix(path.relative(rootDir, abs));
      const content = normalizeLF(fs.readFileSync(abs, "utf8"));
      out.push({ rel, content });
    }
  }
}

/**
 * Computes a deterministic engine fingerprint from:
 * - package version
 * - grammar versions (`web-tree-sitter`, `tree-sitter-wasms`, `libpg-query`)
 * - sorted LF-normalized `.scm` query contents
 */
export function computeEngineFingerprint(options?: { queriesDir?: string }): string {
  const currentFile = fileURLToPath(import.meta.url);
  const srcOrDistDir = path.dirname(currentFile);
  const pkgRoot = path.resolve(srcOrDistDir, "..");
  const pkgJsonPath = path.join(pkgRoot, "package.json");

  let pkgVersion = "0.0.0";
  let deps: Record<string, string> = {};
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, "utf8")) as {
      version?: string;
      dependencies?: Record<string, string>;
    };
    if (typeof pkg.version === "string") {
      pkgVersion = pkg.version;
    }
    if (pkg.dependencies && typeof pkg.dependencies === "object") {
      deps = pkg.dependencies;
    }
  } catch {
    // Fallback to defaults if package.json cannot be read
  }

  const grammarVersions: string[] = [];
  for (const pkgName of GRAMMAR_PACKAGES) {
    const installedVersion = readJsonVersion(
      path.join(pkgRoot, "node_modules", pkgName, "package.json"),
    );
    const ver = installedVersion ?? deps[pkgName] ?? "unknown";
    grammarVersions.push(`${pkgName}@${ver}`);
  }

  const vendoredDigest = getVendoredGrammarDigest(pkgRoot);

  const queriesDir = options?.queriesDir ?? path.join(srcOrDistDir, "queries");
  const scmFiles: Array<{ rel: string; content: string }> = [];
  collectScmFilesRecursive(queriesDir, queriesDir, scmFiles);
  scmFiles.sort((a, b) => utf8Compare(a.rel, b.rel));

  let payload = `pkg:${pkgVersion}\n`;
  payload += `parse_format:e1-04-c7-v1\n`;
  payload += `grammars:${grammarVersions.join(",")}\n`;
  payload += `vendored_wasm:${vendoredDigest}\n`;
  for (const scm of scmFiles) {
    payload += `scm:${scm.rel}\0${scm.content.length}\0${scm.content}\n`;
  }

  return hashContent(payload);
}

function escapeSqlLike(input: string): string {
  return input.replace(/\\/g, "\\\\").replace(/%/g, "\\%").replace(/_/g, "\\_");
}

export class MapCache {
  public readonly jail: WorkspaceJail;
  public readonly dbPath: string;
  public readonly engineFingerprint: string;
  public readonly resolverConfigHash: string;
  public readonly wasWiped: boolean;
  public readonly wipeReason: CacheWipeReason;
  private readonly db: DatabaseSync;
  private closed = false;
  private txDepth = 0;

  constructor(fixedRootOrJail: string | WorkspaceJail, options: OpenMapCacheOptions) {
    this.jail =
      typeof fixedRootOrJail === "string"
        ? createWorkspaceJail(fixedRootOrJail)
        : fixedRootOrJail;

    // Validate `.secplan` and all SQLite WAL sidecar files through assertSafeWritePath
    // before touching the filesystem so symlinked `.secplan` or output files are refused.
    const secplanDir = this.jail.assertSafeWritePath(".secplan");
    const dbPath = this.jail.assertSafeWritePath(".secplan/map.db");
    this.jail.assertSafeWritePath(".secplan/map.db-wal");
    this.jail.assertSafeWritePath(".secplan/map.db-shm");

    fs.mkdirSync(secplanDir, { recursive: true });
    // Re-verify after mkdirSync in case of concurrent creation
    this.dbPath = this.jail.assertSafeWritePath(".secplan/map.db");

    this.db = new DatabaseSync(this.dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS files (
        path TEXT PRIMARY KEY,
        content_hash TEXT NOT NULL,
        parsed_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS file_edges (
        src_path TEXT NOT NULL,
        dst_path TEXT NOT NULL,
        PRIMARY KEY (src_path, dst_path)
      );

      CREATE INDEX IF NOT EXISTS idx_file_edges_dst ON file_edges(dst_path);

      CREATE TABLE IF NOT EXISTS unresolved_imports (
        src_path TEXT NOT NULL,
        specifier TEXT NOT NULL,
        reason TEXT,
        PRIMARY KEY (src_path, specifier)
      );

      CREATE TABLE IF NOT EXISTS import_aliases (
        src_path TEXT NOT NULL,
        local_name TEXT NOT NULL,
        imported_name TEXT NOT NULL,
        dst_path TEXT NOT NULL,
        PRIMARY KEY (src_path, local_name)
      );

      CREATE TABLE IF NOT EXISTS llm_cache (
        symbol_id TEXT NOT NULL,
        skeleton_hash TEXT NOT NULL,
        result_json TEXT NOT NULL,
        PRIMARY KEY (symbol_id, skeleton_hash)
      );
    `);

    const unresCols = this.db
      .prepare("PRAGMA table_info(unresolved_imports)")
      .all() as Array<{ name: string }>;
    if (!unresCols.some((c) => c.name === "reason")) {
      this.db.exec("ALTER TABLE unresolved_imports ADD COLUMN reason TEXT");
    }

    this.engineFingerprint =
      options.engineFingerprint ??
      computeEngineFingerprint({ queriesDir: options.queriesDir });
    this.resolverConfigHash = options.resolverConfigHash;

    const { wiped, reason } = this.validateMetadataOrWipe();
    this.wasWiped = wiped;
    this.wipeReason = reason;
  }

  private validateMetadataOrWipe(): { wiped: boolean; reason: CacheWipeReason } {
    const storedEngine = this.getMeta("engine_fingerprint");
    const storedResolver = this.getMeta("resolver_config_hash");

    if (storedEngine === undefined && storedResolver === undefined) {
      const hasExistingData = this.hasAnyCachedRows();
      if (hasExistingData) {
        this.wipeAllCacheTables();
        this.setMeta("engine_fingerprint", this.engineFingerprint);
        this.setMeta("resolver_config_hash", this.resolverConfigHash);
        return { wiped: true, reason: "meta_missing" };
      }
      this.setMeta("engine_fingerprint", this.engineFingerprint);
      this.setMeta("resolver_config_hash", this.resolverConfigHash);
      return { wiped: false, reason: null };
    }

    if (storedEngine !== this.engineFingerprint) {
      this.wipeAllCacheTables();
      this.setMeta("engine_fingerprint", this.engineFingerprint);
      this.setMeta("resolver_config_hash", this.resolverConfigHash);
      return { wiped: true, reason: "engine_fingerprint_changed" };
    }

    if (storedResolver !== this.resolverConfigHash) {
      this.wipeAllCacheTables();
      this.setMeta("engine_fingerprint", this.engineFingerprint);
      this.setMeta("resolver_config_hash", this.resolverConfigHash);
      return { wiped: true, reason: "resolver_config_hash_changed" };
    }

    return { wiped: false, reason: null };
  }

  private hasAnyCachedRows(): boolean {
    const tables = [
      "files",
      "file_edges",
      "unresolved_imports",
      "import_aliases",
      "llm_cache",
    ] as const;
    for (const table of tables) {
      const row = this.db
        .prepare(`SELECT 1 AS present FROM ${table} LIMIT 1`)
        .get() as { present?: number } | undefined;
      if (row !== undefined) {
        return true;
      }
    }
    return false;
  }

  public wipeAllCacheTables(): void {
    this.runInTransaction(() => {
      this.db.exec(`
        DELETE FROM files;
        DELETE FROM file_edges;
        DELETE FROM unresolved_imports;
        DELETE FROM import_aliases;
        DELETE FROM llm_cache;
      `);
    });
  }

  public runInTransaction<T>(fn: () => T): T {
    if (this.txDepth > 0) {
      return fn();
    }
    this.txDepth += 1;
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.db.exec("COMMIT");
      return result;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // Ignore rollback failure if connection already rolled back
      }
      throw err;
    } finally {
      this.txDepth -= 1;
    }
  }

  public getMeta(key: string): string | undefined {
    const row = this.db
      .prepare("SELECT value FROM meta WHERE key = ?")
      .get(key) as { value: string } | undefined;
    return row?.value;
  }

  public setMeta(key: string, value: string): void {
    this.db
      .prepare(
        "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      )
      .run(key, value);
  }

  public getJournalMode(): string {
    const row = this.db.prepare("PRAGMA journal_mode").get() as
      | { journal_mode: string }
      | undefined;
    return row?.journal_mode ?? "";
  }

  public hasIndex(indexName: string): boolean {
    const row = this.db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?")
      .get(indexName) as { name: string } | undefined;
    return row !== undefined;
  }

  public getFile(filePath: string): CachedFileRow | undefined {
    const norm = toPosix(filePath);
    return this.db
      .prepare("SELECT path, content_hash, parsed_json FROM files WHERE path = ?")
      .get(norm) as CachedFileRow | undefined;
  }

  public getAllFiles(): CachedFileRow[] {
    const rows = this.db
      .prepare("SELECT path, content_hash, parsed_json FROM files")
      .all() as unknown as CachedFileRow[];
    return rows.sort((a, b) => utf8Compare(a.path, b.path));
  }

  public upsertFile(filePath: string, contentHash: string, parsedJson: string): void {
    const norm = toPosix(filePath);
    this.db
      .prepare(
        `INSERT INTO files (path, content_hash, parsed_json)
         VALUES (?, ?, ?)
         ON CONFLICT(path) DO UPDATE SET
           content_hash = excluded.content_hash,
           parsed_json = excluded.parsed_json`,
      )
      .run(norm, contentHash, parsedJson);
  }

  public replaceFileEdges(srcPath: string, dstPaths: readonly string[]): void {
    const normSrc = toPosix(srcPath);
    const uniqueDsts = sortUtf8([...new Set(dstPaths.map(toPosix))]);
    this.runInTransaction(() => {
      this.db.prepare("DELETE FROM file_edges WHERE src_path = ?").run(normSrc);
      const insert = this.db.prepare(
        "INSERT OR IGNORE INTO file_edges (src_path, dst_path) VALUES (?, ?)",
      );
      for (const dst of uniqueDsts) {
        insert.run(normSrc, dst);
      }
    });
  }

  public getFileEdges(): FileEdgeRow[] {
    const rows = this.db
      .prepare("SELECT src_path, dst_path FROM file_edges")
      .all() as unknown as FileEdgeRow[];
    return rows.sort(
      (a, b) =>
        utf8Compare(a.src_path, b.src_path) || utf8Compare(a.dst_path, b.dst_path),
    );
  }

  public replaceUnresolvedImports(
    srcPath: string,
    items: readonly (
      | string
      | { specifier: string; reason?: UnresolvedImportReason }
    )[],
  ): void {
    const normSrc = toPosix(srcPath);
    const bySpec = new Map<string, UnresolvedImportReason | null>();
    for (const item of items) {
      const spec = typeof item === "string" ? item : item.specifier;
      const reason = typeof item === "string" ? null : (item.reason ?? null);
      const existing = bySpec.get(spec);
      if (existing === undefined || (existing === null && reason !== null)) {
        bySpec.set(spec, reason);
      } else if (
        existing === "unresolved" &&
        reason !== null &&
        reason !== "unresolved"
      ) {
        bySpec.set(spec, reason);
      }
    }
    const sortedSpecs = sortUtf8([...bySpec.keys()]);
    this.runInTransaction(() => {
      this.db
        .prepare("DELETE FROM unresolved_imports WHERE src_path = ?")
        .run(normSrc);
      const insert = this.db.prepare(
        "INSERT OR REPLACE INTO unresolved_imports (src_path, specifier, reason) VALUES (?, ?, ?)",
      );
      for (const spec of sortedSpecs) {
        insert.run(normSrc, spec, bySpec.get(spec) ?? null);
      }
    });
  }

  public getUnresolvedImports(): UnresolvedImportRow[] {
    const rows = this.db
      .prepare("SELECT src_path, specifier, reason FROM unresolved_imports")
      .all() as unknown as Array<{
      src_path: string;
      specifier: string;
      reason: UnresolvedImportReason | null;
    }>;
    return rows
      .map((r) =>
        r.reason
          ? { src_path: r.src_path, specifier: r.specifier, reason: r.reason }
          : { src_path: r.src_path, specifier: r.specifier },
      )
      .sort(
        (a, b) =>
          utf8Compare(a.src_path, b.src_path) ||
          utf8Compare(a.specifier, b.specifier),
      );
  }

  public replaceImportAliases(
    srcPath: string,
    aliases: readonly Omit<ImportAliasRow, "src_path">[],
  ): void {
    const normSrc = toPosix(srcPath);
    this.runInTransaction(() => {
      this.db.prepare("DELETE FROM import_aliases WHERE src_path = ?").run(normSrc);
      const insert = this.db.prepare(
        `INSERT OR REPLACE INTO import_aliases (src_path, local_name, imported_name, dst_path)
         VALUES (?, ?, ?, ?)`,
      );
      for (const alias of aliases) {
        insert.run(
          normSrc,
          alias.local_name,
          alias.imported_name,
          toPosix(alias.dst_path),
        );
      }
    });
  }

  public getImportAliases(srcPath?: string): ImportAliasRow[] {
    const rows = (
      srcPath !== undefined
        ? this.db
            .prepare(
              "SELECT src_path, local_name, imported_name, dst_path FROM import_aliases WHERE src_path = ?",
            )
            .all(toPosix(srcPath))
        : this.db
            .prepare(
              "SELECT src_path, local_name, imported_name, dst_path FROM import_aliases",
            )
            .all()
    ) as unknown as ImportAliasRow[];
    return rows.sort(
      (a, b) =>
        utf8Compare(a.src_path, b.src_path) ||
        utf8Compare(a.local_name, b.local_name),
    );
  }

  public getLlmCache(symbolId: string, skeletonHash: string): string | undefined {
    const row = this.db
      .prepare(
        "SELECT result_json FROM llm_cache WHERE symbol_id = ? AND skeleton_hash = ?",
      )
      .get(symbolId, skeletonHash) as { result_json: string } | undefined;
    return row?.result_json;
  }

  public setLlmCache(
    symbolId: string,
    skeletonHash: string,
    resultJson: string,
  ): void {
    this.db
      .prepare(
        `INSERT INTO llm_cache (symbol_id, skeleton_hash, result_json)
         VALUES (?, ?, ?)
         ON CONFLICT(symbol_id, skeleton_hash) DO UPDATE SET
           result_json = excluded.result_json`,
      )
      .run(symbolId, skeletonHash, resultJson);
  }

  /**
   * Finds all transitive reverse dependents for the provided POSIX file paths using
   * a single-column `UNION` recursive CTE with `json_each(?)` (cycle-safe, no UNION ALL,
   * no depth column inside UNION).
   */
  public getReverseDependents(paths: readonly string[]): string[] {
    if (paths.length === 0) {
      return [];
    }
    const normalized = sortUtf8([...new Set(paths.map(toPosix))]);
    const rows = this.db
      .prepare(
        `WITH RECURSIVE rev(path) AS (
           SELECT fe.src_path
           FROM file_edges fe
           JOIN json_each(?) seed ON fe.dst_path = seed.value
           UNION
           SELECT fe.src_path
           FROM file_edges fe
           JOIN rev r ON fe.dst_path = r.path
         )
         SELECT path FROM rev`,
      )
      .all(JSON.stringify(normalized)) as unknown as Array<{ path: string }>;

    return sortUtf8(rows.map((r) => r.path));
  }

  /**
   * Executes the strict incremental invalidation sequence:
   * (a) query reverse dependents for modified + deleted files BEFORE deleting ghost rows/edges;
   * (b) if any new files were added, invalidate all `src_path` entries in `unresolved_imports`;
   * (c) delete ghost rows/edges/aliases for deleted files.
   */
  public applyIncrementalInvalidation(
    currentFiles: ReadonlyArray<{ path: string; contentHash: string }>,
  ): InvalidationPlan {
    const currentMap = new Map<string, string>();
    for (const f of currentFiles) {
      currentMap.set(toPosix(f.path), f.contentHash);
    }

    const cachedRows = this.getAllFiles();
    const cachedMap = new Map<string, string>();
    for (const row of cachedRows) {
      cachedMap.set(row.path, row.content_hash);
    }

    const addedFiles: string[] = [];
    const modifiedFiles: string[] = [];
    const unchangedFiles: string[] = [];
    const deletedFiles: string[] = [];

    for (const [filePath, hash] of currentMap.entries()) {
      const prevHash = cachedMap.get(filePath);
      if (prevHash === undefined) {
        addedFiles.push(filePath);
      } else if (prevHash !== hash) {
        modifiedFiles.push(filePath);
      } else {
        unchangedFiles.push(filePath);
      }
    }

    for (const prevPath of cachedMap.keys()) {
      if (!currentMap.has(prevPath)) {
        deletedFiles.push(prevPath);
      }
    }

    // (a) Query reverse dependents for modified + deleted files BEFORE deleting ghost rows/edges.
    const changedOrDeleted = [...modifiedFiles, ...deletedFiles];
    const reverseDependents =
      changedOrDeleted.length > 0
        ? this.getReverseDependents(changedOrDeleted)
        : [];

    // (b) If any new files were added, invalidate all src_path entries in unresolved_imports.
    let unresolvedImporters: string[] = [];
    if (addedFiles.length > 0) {
      const rows = this.db
        .prepare("SELECT DISTINCT src_path FROM unresolved_imports")
        .all() as unknown as Array<{ src_path: string }>;
      unresolvedImporters = sortUtf8(
        rows.map((r) => r.src_path).filter((p) => currentMap.has(p)),
      );
    }

    // (c) Delete ghost rows/edges/aliases (and llm_cache entries) for deleted files.
    if (deletedFiles.length > 0) {
      this.runInTransaction(() => {
        const delFile = this.db.prepare("DELETE FROM files WHERE path = ?");
        const delEdges = this.db.prepare(
          "DELETE FROM file_edges WHERE src_path = ? OR dst_path = ?",
        );
        const delUnresolved = this.db.prepare(
          "DELETE FROM unresolved_imports WHERE src_path = ?",
        );
        const delAliases = this.db.prepare(
          "DELETE FROM import_aliases WHERE src_path = ? OR dst_path = ?",
        );
        const delLlm = this.db.prepare(
          "DELETE FROM llm_cache WHERE symbol_id LIKE ? ESCAPE '\\'",
        );

        for (const deletedPath of deletedFiles) {
          delFile.run(deletedPath);
          delEdges.run(deletedPath, deletedPath);
          delUnresolved.run(deletedPath);
          delAliases.run(deletedPath, deletedPath);
          delLlm.run(`${escapeSqlLike(deletedPath)}::%`);
        }
      });
    }

    const dirtySet = new Set<string>();
    for (const p of addedFiles) dirtySet.add(p);
    for (const p of modifiedFiles) dirtySet.add(p);
    for (const p of reverseDependents) {
      if (currentMap.has(p)) {
        dirtySet.add(p);
      }
    }
    for (const p of unresolvedImporters) {
      if (currentMap.has(p)) {
        dirtySet.add(p);
      }
    }

    return {
      addedFiles: sortUtf8(addedFiles),
      modifiedFiles: sortUtf8(modifiedFiles),
      deletedFiles: sortUtf8(deletedFiles),
      unchangedFiles: sortUtf8(unchangedFiles),
      reverseDependents: sortUtf8(reverseDependents),
      unresolvedImporters,
      dirtyFiles: sortUtf8([...dirtySet]),
    };
  }

  public close(): void {
    if (!this.closed) {
      this.closed = true;
      this.db.close();
    }
  }
}

export function openMapCache(
  fixedRootOrJail: string | WorkspaceJail,
  options: OpenMapCacheOptions,
): MapCache {
  return new MapCache(fixedRootOrJail, options);
}
