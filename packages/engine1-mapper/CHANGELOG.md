# Changelog — `@secplan/engine1-mapper`

## Phase D (Schema `1.4.0`)

- **Config & Environment Loader Inventory (`config_loaders[]`):** Added optional `config_loaders?: ConfigLoaderRecord[]` field to `structural-map.json` (preserving backwards-compatible `schema_version: "1.4.0"`, omitted when empty) plus `Config and Environment Loaders` section in `codebase-report.md`.
- Extracted explicit dependency and AST code-pattern config/environment loaders across all 8 languages (`clap`, `figment`, `envy`, `dotenvy`, `viper`, `envconfig`, `caarlos0/env`, `godotenv`, `@ConfigurationProperties`, `@PropertySource`, `spring-boot-configuration-processor`, `pydantic-settings`, `python-dotenv`, `dynaconf`, `environs`, `IConfiguration`, `IOptions<T>`, `vlucas/phpdotenv`, `symfony/dotenv`, `figaro`, `anyway_config`, `Rails.application.config_for`, `dotenv`, `@t3-oss/env`, `envalid`, `convict`, `@nestjs/config`).

## 1.2.0 (Schema `1.2.0`)

Additive precision & recall upgrade across all 13 Engine 1 tasks (`E1-01`–`E1-13`):

- **E1-01:** Added SQL statement splitter & DML/DDL/PRAGMA/TXN/CTE classifier (`src/extractors/sql-statements.ts`); boot-time DDL no longer leaks into per-route `db_writes`; separated `schema_ddl[]` (`context: "init" | "runtime"`), `db_dynamic[]`, and `warnings[]`.
- **E1-02:** Added embedded runtime SQLite `CREATE TABLE` and `ALTER TABLE ... ADD COLUMN` extraction into `sql_tables[]` with dual-dialect `(dialect, schema, name)` keying, column constraints, `temporary`, and `sensitive_hint`.
- **E1-03:** Added object-literal and class-instance factory detection (`Factory#method`) with cycle-safe `exact` and `over_approx` call-graph linking.
- **E1-04:** Added workspace-wide Supabase client tracking (`src/extractors/supabase-clients.ts`) supporting static/dynamic imports, helper-returned clients, runtime constructor-injected stores (ignoring un-instantiated classes), PL/pgSQL `CREATE FUNCTION` RPC body classification, `db_rpc[]`, `db_read_details[]`/`db_write_details[]`, and `client_role`.
- **E1-05:** Added full Next.js App Router re-export resolution (named, aliased, `export *`, import+export, namespace/default-object member, chains, tsconfig `paths`, cycle detection with `reexport_cycle` warning) and `reexport_of: { file, export }`.
- **E1-06:** Added AST-based NDJSON / `ReadableStream` / `TransformStream` / SSE / WebSocket detection (`src/extractors/realtime.ts`) with per-route `realtime[]`, `proxy_buffering_disabled`, and `route_config`.
- **E1-07:** Added AST OS-command sink extractor (`src/extractors/os-commands.ts`) across all 6 module binding forms (`child_process`, `node:child_process`, `execa`, `cross-spawn`, `shelljs`, and `config.os_command_modules`) with transitive route attachment.
- **E1-08:** Added `config.auth_guards` and deterministic 3-condition AST guard inference (`src/extractors/guard-inference.ts`) with `guard_details[]` (`guard_source`, `guard_kind`).
- **E1-09:** Added per-route Supabase Auth SDK call tracking (`auth_sdk_calls[]` defaulting to `[]`) with `receiver_origin` and documented `SUPABASE_AUTH_AFFECTS_MAP`.
- **E1-10:** Added rollback/down/undo migration exclusion (`excluded[]`, `reason: "rollback_migration"`) and lexicographic forward migration replay (`DROP COLUMN`, `RENAME`, `DROP TABLE`, `DROP POLICY`), plus `--config <path>` CLI support (`src/config.ts`).
- **E1-11:** Added configurable `walker.non_runtime_globs` (`skip_parse` built-in default for `.agents/**`, `.cursor/**`, `.claude/**`, `.windsurf/**`, `.codex/**`, `.aider/**`; `tag_only` support) cutting wall time by >50% while preserving file inventory and `.env*` key-only extraction.
- **E1-12:** Replaced response-sensitive `body_mode` heuristic with incoming request-parameter AST dataflow (`src/extractors/body-mode.ts`) across aliases and transitive helpers, adding `body_modes[]`.
- **E1-13:** Fixed `package-lock.json` v2/v3 and v1 `is_direct` detection for nested `node_modules`, adding `nested_under` and semver range mismatch warnings.

## 1.0.0 (Schema `1.1.0`)

- Initial multi-language Engine 1 (`v3.1`) release with 10 vendored WASM Tree-sitter grammars, `libpg-query`, `oxc-resolver`, SQLite WAL cache, MCP server, and BYOK semantic sidecar.
