# Engine 1 Structural Map Schema (`1.2.0`)

Schema `1.2.0` is **strictly additive** over `1.1.0`: no existing field was removed or renamed, and all new fields are optional (except `entry_points[].auth_sdk_calls`, which defaults to `[]`).

## Top-Level Additive Fields

| Field | Type | Introduced In | Description |
| --- | --- | --- | --- |
| `schema_version` | `"1.2.0"` | G4 | Bumped from `"1.1.0"`. |
| `excluded?` | `ExcludedEntry[]` | E1-10, E1-11 | Policy exclusions (kept separate from `skipped_files` failures): `{ reason: "rollback_migration" \| "non_runtime_dir", path?, dir?, file_count? }`. |
| `warnings?` | `MapWarning[]` | E1-01..E1-13 | Explicit non-fatal warnings: `{ code, file_path?, line?, message }` (e.g. `unknown_sql_statement`, `dynamic_sql`, `dynamic_ddl`, `dynamic_supabase_import`, `reexport_cycle`, `lockfile_version_mismatch`). |
| `schema_ddl?` | `SchemaDdlRecord[]` | E1-01 | Separated DDL statements: `{ dialect: "sqlite" \| "postgres", verb, table, file, line, context: "init" \| "runtime" }`. Never merged into `db_writes`. |
| `db_dynamic?` | `DbDynamicRecord[]` | E1-01, E1-04 | Statically unresolvable SQL / dynamic Supabase import expressions: `{ file, line, symbol_id, expression }`. |
| `os_command_calls?` | `OsCommandCall[]` | E1-07 | All AST-detected OS-command execution sinks (`child_process`, `node:child_process`, `execa`, `cross-spawn`, `shelljs`, or configured `os_command_modules`). |

## Updated Array Element Fields (Additive)

### `files[]`
- `non_runtime?: boolean` (E1-11): Set to `true` for files matching a `walker.non_runtime_globs` rule (`skip_parse` or `tag_only`).

### `call_graph[]`
- `resolution?: "exact" | "over_approx"` (E1-03): Set on factory-method call edges (`exact` for direct/local/destructured/fallback factory calls; `over_approx` for factory instances passed as arguments).

### `direct_db_operations[]`
- `kind?: "table" | "rpc"` (E1-04): Distinguishes table accesses vs SQL function RPC calls.
- `client_role?: "service_role" | "anon" | "unknown"` (E1-04): Provenance of the tracked Supabase client used to execute the operation.

### `sql_tables[]`
- `dialect?: "postgres" | "sqlite"` (E1-02): Defaults to `"postgres"` for `.sql` migrations; `"sqlite"` for embedded runtime TS/JS SQLite DDL.
- `source_kind?: "sql_file" | "embedded_ts"` (E1-02)
- `temporary?: boolean` (E1-02): `true` for `CREATE TEMP[ORARY] TABLE`.
- `columns[]` additive fields (E1-02): `primary_key?`, `not_null?`, `unique?`, `references?`, `sensitive_hint?: "password" | "token" | "secret" | "encryption_key" | "pii"`.
  - **`sensitive_hint` column-name regex rules** (case-insensitive):
    - `"password"`: `/password|passwd|pwd_hash|pass_hash/i`
    - `"token"`: `/token|refresh_token|access_token|api_key|apikey/i`
    - `"secret"`: `/secret|private_key|signing_key/i`
    - `"encryption_key"`: `/encrypt|cipher|kms_key|dek|kek/i`
    - `"pii"`: `/email|phone|ssn|dob|date_of_birth|address|ip_address/i`

### `lockfile_dependencies[]`
- `nested_under?: string` (E1-13): Parent package name for nested `node_modules/<parent>/node_modules/<pkg>` copies (always paired with `is_direct: false`).

### `entry_points[]`
- `reexport_of?: { file: string; export: string }` (E1-05): Defining file and export name for re-exported Next.js App Router handlers.
- `db_rpc?: Array<{ fn: string; client_role: "service_role" | "anon" | "unknown"; classification?: "write" | "read" | "unknown" }>` (E1-04)
- `db_read_details?: Array<{ target: string; kind?: "table" | "rpc"; client_role?: "service_role" | "anon" | "unknown" }>` (E1-04)
- `db_write_details?: Array<{ target: string; kind?: "table" | "rpc"; client_role?: "service_role" | "anon" | "unknown" }>` (E1-04)
- `db_ddl?: SchemaDdlRecord[]` (E1-01): Request-time DDL reachable from the route (never merged into `db_writes`).
- `db_dynamic?: DbDynamicRecord[]` (E1-01, E1-04)
- `realtime?: Array<{ kind: "sse" | "ndjson" | "readable_stream" | "websocket"; content_type?: string; file: string; line: number }>` (E1-06)
- `proxy_buffering_disabled?: boolean` (E1-06): `true` when `X-Accel-Buffering: no` is set.
- `route_config?: { max_duration_s?: number; runtime?: string; dynamic?: string }` (E1-06)
- `os_command_calls?: OsCommandCall[]` (E1-07): Transitively attached OS command sinks `{ api, file, line, command, command_dynamic, command_snippet?, args_dynamic, shell, shell_expr, implicit_shell }`.
- `guard_details?: Array<{ name: string; guard_source: "builtin" | "config" | "inferred"; guard_kind: "session" | "api_key_bearer" | "secret_bearer" | "unknown" }>` (E1-08)
- `auth_sdk_calls: Array<{ method: string; receiver_origin: "tracked_client" | "helper_client" | "ctor_injected" | "name_heuristic"; file: string; line: number; affects: string[] }>` (E1-09, default `[]`)
  - **`SUPABASE_AUTH_AFFECTS_MAP`**:
    - `signUp` → `["auth.users", "auth.identities", "auth.sessions"]`
    - `signInWithPassword` → `["auth.users", "auth.sessions"]`
    - `signInWithOtp` → `["auth.users", "auth.one_time_tokens", "auth.sessions"]`
    - `signInWithOAuth` → `["auth.users", "auth.identities", "auth.sessions"]`
    - `signOut` → `["auth.sessions", "auth.refresh_tokens"]`
    - `resetPasswordForEmail` → `["auth.users", "auth.one_time_tokens"]`
    - `resend` → `["auth.users", "auth.one_time_tokens"]`
    - `updateUser` → `["auth.users"]`
    - `getUser` → `["auth.users"]`
    - `getSession` → `["auth.sessions"]`
    - `refreshSession` → `["auth.sessions", "auth.refresh_tokens"]`
    - `exchangeCodeForSession` → `["auth.sessions", "auth.refresh_tokens"]`
    - `verifyOtp` → `["auth.users", "auth.one_time_tokens", "auth.sessions"]`
    - `setSession` → `["auth.sessions", "auth.refresh_tokens"]`
    - `admin.generateLink` → `["auth.users", "auth.one_time_tokens"]`
    - `admin.createUser` → `["auth.users", "auth.identities"]`
    - `admin.deleteUser` → `["auth.users", "auth.identities", "auth.sessions"]`
    - `admin.updateUserById`, `admin.getUserById`, `admin.listUsers`, other `admin.*` → `["auth.users"]`
    - `admin.inviteUserByEmail` → `["auth.users", "auth.one_time_tokens"]`
    - `admin.signOut` → `["auth.sessions", "auth.refresh_tokens"]`
- `body_modes?: string[]` (E1-12): Sorted list of request-body read modes (`"json"`, `"form"`, `"text"`, `"binary"`, `"stream"`). `body_mode` selects the highest priority (`json > form > text > binary > stream`, else `"none"`).

## Engine 1 Config File (`--config <path>`)

```json
{
  "engine1": {
    "walker": {
      "non_runtime_globs": [
        { "glob": "audit/**", "mode": "tag_only" }
      ]
    },
    "migrations": {
      "extra_rollback_patterns": []
    },
    "os_command_modules": [
      "child_process",
      "node:child_process",
      "execa",
      "cross-spawn",
      "shelljs"
    ],
    "auth_guards": [
      { "name": "myApiKeyGuard", "kind": "api_key_bearer" }
    ]
  }
}
```
