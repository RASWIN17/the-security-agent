# Schema Versioning Policy (`@secplan/engine1-mapper` & `@secplan/engine2-architect`)

This document defines the SemVer contract governing `structural-map.json` (Engine 1) and `security-architecture.json` (Engine 2).

## 1. Engine 1 (`structural-map.json`) — Current Schema `1.4.0`

- **Major (`2.0.0`):** Removing or renaming required top-level fields, changing the meaning of `structural_hash`, or breaking compatibility with existing Engine 2 consumers.
- **Minor (`1.x.0`):** Adding new required top-level or nested contract fields that Engine 2 requires (`directives`, `packages[].ecosystem`, `lockfile_dependencies[].is_direct`, `guard_status`) or expanding closed-set route/guard enums.
- **Additive Optional Extensions (Backwards-Compatible Within `1.4.x`):** Adding purely optional, secret-free inventory fields such as `config_loaders?: ConfigLoaderRecord[]`. Existing strict `1.4.0` consumers that ignore unknown/optional properties continue operating without error, and Engine 2 (`/^1\.\d+\.\d+$/`) ingests all `1.x` inputs seamlessly.

## 2. Engine 2 (`security-architecture.json`) — Bumped `4.6.0` -> `4.7.0`

- **Major (`5.0.0`):** Removing/renaming required output fields, removing category IDs (`U1–U3`, `F1–F15`), or relaxing deterministic sorting / hash invariants.
- **Minor (`4.7.0`):**
  1. **Closed-Set Enum Expansions:** Adding `"web_api_service"` to `DOMAIN_IDS` (`DomainIdSchema`) alters strict downstream consumers validating against `4.6.0`'s 6-value domain enum, therefore requiring a minor bump from `4.6.0` to `4.7.0`.
  2. **Policy & Compatibility:**
     - Engine 2 `4.7.0` accepts all Engine 1 `1.1.0–1.4.x` maps (`1.1.0` maps emit `compatibility_warnings[]`; `>= 1.2.0` run cleanly).
     - Strict `4.6.0` downstream consumers MUST upgrade their `DomainIdSchema` enum validator before consuming `4.7.0` outputs containing `web_api_service`.
     - Additive optional inventory arrays (`config_loaders?: ConfigLoaderInventoryItem[]`) are sanitized and sorted deterministically (`byteCompare`) without altering domain scoring or L3 escalation logic.
- **Patch (`4.7.z`):** Factual signal disambiguation fixes, `file-scope` noise filtering, and binding refinements that preserve exact schema shapes and closed enums.
