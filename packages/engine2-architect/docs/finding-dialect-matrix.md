# Finding Dialect Matrix (`packages/engine2-architect`)

This matrix defines how Engine 2 classifies every catalog requirement that binds SQL/ORM tables (`sql_tables[]` and additive `sql_table_targets[]`) across database dialects (`postgres`, `sqlite`).

Dialect classes:
- `dialect-agnostic`: Control applies identically regardless of SQL engine (parameterized queries, injection prevention, object-level access control, credentials/PII at rest, authentication throttling tables, billing integrity, tenant foreign-key/role scoping).
- `postgres-only`: Control applies exclusively to networked PostgreSQL / Supabase PostgREST architecture (Row-Level Security policies, `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`, `service_role` / `anon` role separation, TLS transport sockets, client-server DB service accounts). SQLite tables MUST NEVER appear in `postgres-only` findings.
- `sqlite-only`: Control applies exclusively to embedded SQLite storage semantics (if any).

| Requirement ID | Category | ASVS Level | Dialect Classification | Table Predicate | Justification |
| --- | --- | --- | --- | --- | --- |
| `U1-01` | `U1_ACCESS_CONTROL` | `L1` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | Default-deny authorization governs data access in both Postgres and SQLite stores. |
| `U1-02` | `U1_ACCESS_CONTROL` | `L1` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | Object-level ownership/IDOR checks apply to records queried from any SQL dialect. |
| `U1-03` | `U1_ACCESS_CONTROL` | `L2` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | Field-allowlist / mass-assignment defenses apply regardless of persistence dialect. |
| `U1-04` | `U1_ACCESS_CONTROL` | `L3` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | High-assurance caller privilege evaluation governs all backing tables across dialects. |
| `U2-01` | `U2_INPUT_VALIDATION_INJECTION` | `L1` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | Server-side schema validation protects all persisted columns across SQL engines. |
| `U2-02` | `U2_INPUT_VALIDATION_INJECTION` | `L1` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | Parameterized queries and SQL injection defenses apply equally to Postgres and SQLite. |
| `U2-03` | `U2_INPUT_VALIDATION_INJECTION` | `L1` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | Preserves baseline `U2-03` table bindings across dialects without altering XXE scope. |
| `U2-04` | `U2_INPUT_VALIDATION_INJECTION` | `L2` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | Unsafe query/deserialization protections apply to data loaded from any SQL table. |
| `U2-05` | `U2_INPUT_VALIDATION_INJECTION` | `L3` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | Re-parsing/content-type validation applies across all backing stores. |
| `F1-01` | `F1_AUTH_SESSIONS` | `L1` | `dialect-agnostic` | Auth tables (`user`/`session`/`account`/`credential`/`login`), `sensitive_hint="password"` / password columns, or auth rate-limit/lockout tables | Authentication, session lifecycle, and credential brute-force throttling tables exist across both Postgres and SQLite. |
| `F1-02` | `F1_AUTH_SESSIONS` | `L1` | `dialect-agnostic` | Same auth/credential/rate-limit predicate | Identity token and credential tables share session security scope regardless of dialect. |
| `F1-03` | `F1_AUTH_SESSIONS` | `L2` | `dialect-agnostic` | Same auth/credential/rate-limit predicate | Session state and expiration tracking apply to Postgres and SQLite auth tables alike. |
| `F1-04` | `F1_AUTH_SESSIONS` | `L2` | `dialect-agnostic` | Same auth/credential/rate-limit predicate | Password hashing at rest governs `password_hash` credential columns in any dialect. |
| `F1-05` | `F1_AUTH_SESSIONS` | `L3` | `dialect-agnostic` | Same auth/credential/rate-limit predicate | Anti-enumeration and step-up auth apply to identity tables in both dialects. |
| `F2-01` | `F2_DATABASE_SQL_ORM` | `L1` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | Parameterized SQL and prepared statements prevent injection in Postgres and SQLite alike. |
| `F2-02` | `F2_DATABASE_SQL_ORM` | `L2` | `postgres-only` | `dialect === "postgres"` tables only | Encrypted TLS network database transport and least-privilege DB service accounts apply to networked Postgres servers, not local embedded SQLite files. |
| `F2-03` | `F2_DATABASE_SQL_ORM` | `L3` | `dialect-agnostic` | All tables (`postgres`, `sqlite`) | Atomic check-and-act transactions and query/busy timeouts apply to both Postgres and SQLite. |
| `F3-01` | `F3_PAYMENTS_BILLING` | `L1` | `dialect-agnostic` | Payment/billing/ledger tables | Server-side price/state calculation governs billing tables in any SQL dialect. |
| `F3-02` | `F3_PAYMENTS_BILLING` | `L2` | `dialect-agnostic` | Payment/billing/ledger tables | Idempotency and atomic ledger locks apply to Postgres and SQLite payment tables. |
| `F3-03` | `F3_PAYMENTS_BILLING` | `L3` | `dialect-agnostic` | Payment/billing/ledger tables | High-value disbursement integrity governs payment tables across dialects. |
| `F9-01` | `F9_MULTITENANCY_RBAC` | `L2` | `dialect-agnostic` (with `postgres-only` RLS predicate) | `(dialect === "postgres" && hasRlsOrPolicy)` OR tenant/org/workspace/role/permission tables or columns in either dialect | Multi-tenant foreign-key/role isolation applies across both dialects, whereas Row-Level Security (`rls_enabled` / `sql_policies`) evaluates strictly against Postgres tables. |
| `F9-02` | `F9_MULTITENANCY_RBAC` | `L3` | `dialect-agnostic` (with `postgres-only` RLS predicate) | Same `F9-01` predicate | High-assurance cross-tenant RBAC checks match tenant-scoped tables in both dialects and Postgres RLS tables. |
| `F12-01` | `F12_CRYPTO_PII` | `L1` | `dialect-agnostic` | PII or encrypted/ciphertext tables/columns (`postgres`, `sqlite`) | Approved authenticated encryption applies equally to encrypted columns stored in Postgres or SQLite. |
| `F12-02` | `F12_CRYPTO_PII` | `L2` | `dialect-agnostic` | PII or encrypted/ciphertext tables/columns (`postgres`, `sqlite`) | Encryption-at-rest and CSPRNG token requirements govern sensitive columns across both dialects. |
| `F12-03` | `F12_CRYPTO_PII` | `L3` | `dialect-agnostic` | PII or encrypted/ciphertext tables/columns (`postgres`, `sqlite`) | Hardware/KMS key management and key separation govern encrypted tables across both dialects. |

---

## Route Authentication Class Binding Matrix (`E2-06` / `E2-07`)

This matrix documents how each `RouteAuthClass` binds to route-scoped requirements:

| Auth Class | Assigned How | `U1` (Access Control) | `U2` (Input Validation) | `U3-04` (Browser CSRF) | `F1-01..05` (Auth/Token Controls) | `F1-06` / `F9` (Tenant/Session Boundaries) | `F7` (API Rate Limit & Inventory) | `F7-05` (Cron Auth) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `session_protected_required` | Default-deny or `guard_kind="session"` (including mixed session+bearer) | Bound | Bound | Bound (if not `GET`/`HEAD`/`OPTIONS`) | Bound | Bound | Bound | Bound if path matches cron/job |
| `api_key_bearer` | Positive `guard_details` `guard_kind="api_key_bearer"` without `session` | Bound | Bound | **Excluded** (bearer-only, no ambient browser cookie) | Bound (token verification/expiration) | Bound (caller/tenant API key isolation) | Bound | Bound if path matches cron/job |
| `cron_secret_bearer` | Positive `guard_details` `guard_kind="secret_bearer"` without `session` | Bound | Bound | **Excluded** (bearer secret, server-to-server) | **Excluded** (not user session/OAuth flow) | **Excluded** (non-tenant scheduled task) | Bound | **Bound** (`B-09`) |
| `public_catalog` | Explicit `engine2.route_overrides` config ONLY (never inferred) | **Excluded** | Bound (parameters/filters) | **Excluded** | **Excluded** | **Excluded** | Bound (public read inventory/rate limiting) | Excluded |
| `public_auth_endpoint` | Exact allowlisted login/signup/OAuth/recovery paths | Excluded | Bound | Bound (if not `GET`/`HEAD`/`OPTIONS`) | Bound (plus `F1-07` on recovery/callback) | Excluded | Bound | Excluded |
| `session_termination` | Logout/signout segment or `signOut`-only auth SDK calls (no recovery signals) | Excluded | Bound | **Bound** (cookie-authenticated state-changing POST) | Bound (`F1-01`/`F1-03`, **excluded from `F1-07`**) | Excluded | Bound | Excluded |
| `public_unauthenticated` | Explicit health/status/public well-known allowlist | Excluded | Bound | Excluded | Excluded | Excluded | Bound | Excluded |
| `public_webhook_signature_required` | Provider webhook paths (`POST`/`ANY`) | Excluded | Bound | Excluded (`F10` HMAC verification) | Excluded | Excluded | Bound | Excluded |
| `graphql_endpoint` | `/graphql`, `/gql` | Bound | Bound | Excluded | Excluded | Excluded | Bound (`F7-03`/`F7-04`) | Excluded |

