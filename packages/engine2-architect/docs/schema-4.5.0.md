# Engine 2 Security Architecture Schema (`4.5.0`)

Schema `4.5.0` is **strictly additive** over `4.4.0`: no existing field was removed or renamed, `sql_tables: string[]` remains intact, and all new output fields are optional or carry deterministic defaults.

## Version & Compatibility (`G4`)

- `schema_version`: `"4.5.0"` (bumped from `"4.4.0"`).
- Accepted Engine 1 inputs: `/^1\.\d+\.\d+$/`.
- When Engine 1 `structural-map.json` has `schema_version < "1.2.0"` (e.g. `1.1.0`), Engine 2 runs without crashing, emits an explicit CLI `WARN (COMPAT_MODE)` line on `stderr`, and sets top-level `compatibility_warnings[]` detailing absent Engine 1 `1.2.0` metadata.

## Top-Level Additive Output Fields

| Field | Type | Introduced In | Description |
| --- | --- | --- | --- |
| `compatibility_warnings?` | `string[]` | G4 | Populated only when Engine 1 `schema_version < "1.2.0"`. |
| `non_runtime_summary` | `Record<string, number>` | E2-02 | Counts of non-runtime blind spots by workspace directory (defaults to `{}`). |
| `non_runtime_env_vars` | `Array<{ name: string; files: string[] }>` | E2-01 | Environment variable keys referenced only in `.env*` files or non-runtime scripts (defaults to `[]`). |
| `tables?` | `ArchitectureTableMetadata[]` | E2-08 | Deterministic database table inventory (`{ dialect, name, rls?: { enabled, policy_count, pattern, access_clients } }`). |

### `tables[].rls` Patterns (`E2-08`)

- `"disabled"` — Postgres table with `rls_enabled === false`.
- `"policies"` — Postgres table with `rls_enabled === true` and `policy_count > 0`.
- `"deny_all_service_role_only"` — Postgres table with `rls_enabled === true`, `policy_count === 0`, and runtime `access_clients` subset of `["service_role"]` (including `[]` after ignoring un-instantiated classes and non-runtime scripts).
- `"enabled_no_policies_unverified"` — Postgres table with `rls_enabled === true`, `policy_count === 0`, and non-`service_role` runtime access (`anon`, `unknown`, etc.).
- SQLite tables omit `rls`.

## Updated Array & Object Fields

### `route_auth_classifications[]` (`E2-06`, `E2-07`)

- Expanded `auth_class` enum:
  - Existing: `"public_unauthenticated"`, `"public_auth_endpoint"`, `"public_webhook_signature_required"`, `"session_protected_required"`, `"graphql_endpoint"`
  - Added: `"api_key_bearer"`, `"cron_secret_bearer"`, `"public_catalog"`, `"session_termination"`
- Additive fields:
  - `class_source?: "default" | "override"`
  - `override_reason?: string`

### `unmapped_surface_warnings[]` (`E2-02`)

- Additive fields:
  - `severity?: "warn" | "info"` (CLI summary and Markdown Section 6 heading count only entries where `severity !== "info"`).
  - `reason?: string`

### `requirements[].targets` (`E2-03`, `E2-04`, `E2-05`)

- `sql_table_targets?: Array<{ dialect: "postgres" | "sqlite"; name: string }>` (`E2-04`; existing `sql_tables: string[]` preserved cleanly).
- `realtime_streams?: Array<{ route_id: string; kind: "sse" | "ndjson" | "readable_stream" | "websocket"; max_duration_s?: number; proxy_buffering_disabled: boolean; file: string; line: number }>` (`E2-03`, on `F14_REALTIME_STREAMING`).
- `os_command_sinks?: Array<{ route_id: string | null; location: string; api: string; command_dynamic: boolean; shell: boolean; shell_expr: string | null; implicit_shell: boolean; guard_status: "guarded" | "unguarded"; guards: string[]; sql_tables: string[] }>` (`E2-05`, on `U2-02`).

## CLI Config (`--config <path>`, `E2-06`)

```json
{
  "engine2": {
    "route_overrides": {
      "GET /api/example": {
        "auth_class": "public_catalog",
        "reason": "Intentional unauthenticated read-only catalog"
      }
    }
  }
}
```
