import { z } from "zod";
import { UNTRUSTED_DATA_NOTICE } from "../utils/sanitize.js";

export const ARCHITECTURE_SCHEMA_VERSION = "4.7.0" as const;

export const UNIVERSAL_CATEGORY_IDS = [
  "U1_ACCESS_CONTROL",
  "U2_INPUT_VALIDATION_INJECTION",
  "U3_TRANSPORT_HEADERS_CONFIG",
] as const;

export const FEATURE_CATEGORY_IDS = [
  "F1_AUTH_SESSIONS",
  "F2_DATABASE_SQL_ORM",
  "F3_PAYMENTS_BILLING",
  "F4_FILE_UPLOAD_STORAGE",
  "F5_OUTBOUND_HTTP_SSRF",
  "F6_AI_LLM_AGENTS",
  "F7_PUBLIC_API_GRAPHQL",
  "F8_SECRETS_ENV_CONFIG",
  "F9_MULTITENANCY_RBAC",
  "F10_WEBHOOKS_ASYNC",
  "F11_SUPPLY_CHAIN_DEPS",
  "F12_CRYPTO_PII",
  "F13_LOGGING_AUDIT_ERRORS",
  "F14_REALTIME_STREAMING",
  "F15_FRONTEND_TEMPLATES",
] as const;

export const ALL_CATEGORY_IDS = [
  ...UNIVERSAL_CATEGORY_IDS,
  ...FEATURE_CATEGORY_IDS,
] as const;

export const CategoryIdSchema = z.enum(ALL_CATEGORY_IDS);
export type CategoryId = z.infer<typeof CategoryIdSchema>;

export const DOMAIN_IDS = [
  "banking_fintech",
  "healthcare_phi",
  "ai_agent",
  "ecommerce_marketplace",
  "saas_b2b",
  "web_api_service",
  "content_marketing_static",
] as const;

export const DomainIdSchema = z.enum(DOMAIN_IDS);
export type DomainId = z.infer<typeof DomainIdSchema>;

export const AssuranceLevelSchema = z.enum(["L1", "L2", "L3"]);
export type AssuranceLevel = z.infer<typeof AssuranceLevelSchema>;

export const ConfidenceSchema = z.enum(["high", "medium", "low"]);
export type Confidence = z.infer<typeof ConfidenceSchema>;

export const EscalationReasonSchema = z
  .enum([
    "l2_floor_auth_multitenant_or_pii",
    "l3_domain_threshold_met",
    "cli_domain_override",
    "cli_level_override",
  ])
  .nullable();
export type EscalationReason = z.infer<typeof EscalationReasonSchema>;

export const MatchedSignalSchema = z.object({
  domain: DomainIdSchema,
  group: z.string().min(1),
  signal: z.string().min(1),
  weight: z.number(),
  source_field: z.string().min(1),
});
export type MatchedSignal = z.infer<typeof MatchedSignalSchema>;

export const DomainClassificationSchema = z.object({
  primary_domain: DomainIdSchema,
  secondary_domains: z.array(DomainIdSchema),
  assurance_level: AssuranceLevelSchema,
  confidence: ConfidenceSchema,
  override_applied: z.boolean(),
  escalation_reason: EscalationReasonSchema,
  matched_signals: z.array(MatchedSignalSchema),
});
export type DomainClassification = z.infer<typeof DomainClassificationSchema>;

export const RouteAuthClassSchema = z.enum([
  "public_unauthenticated",
  "public_auth_endpoint",
  "session_termination",
  "public_webhook_signature_required",
  "public_catalog",
  "session_protected_required",
  "api_key_bearer",
  "cron_secret_bearer",
  "graphql_endpoint",
]);
export type RouteAuthClass = z.infer<typeof RouteAuthClassSchema>;

export const RouteGuardStatusSchema = z.enum([
  "resolved",
  "verified_none",
  "unresolved_dynamic",
]);
export type RouteGuardStatus = z.infer<typeof RouteGuardStatusSchema>;

export const RouteReviewStatusSchema = z.enum(["needs_review"]);
export type RouteReviewStatus = z.infer<typeof RouteReviewStatusSchema>;

export const RouteAuthClassificationSchema = z.object({
  route_id: z.string().min(1),
  method: z.string().min(1),
  raw_path: z.string().min(1),
  normalized_path: z.string().min(1),
  auth_class: RouteAuthClassSchema,
  class_source: z.enum(["override"]).optional(),
  override_reason: z.string().min(1).optional(),
  guard_status: RouteGuardStatusSchema.optional(),
  review_status: RouteReviewStatusSchema.optional(),
  review_reason: z.string().min(1).optional(),
});
export type RouteAuthClassification = z.infer<
  typeof RouteAuthClassificationSchema
>;

export const ExcludedCategorySchema = z.object({
  category: CategoryIdSchema,
  reason: z.string().min(1),
});
export type ExcludedCategory = z.infer<typeof ExcludedCategorySchema>;

export const UnmappedSurfaceWarningCodeSchema = z.enum([
  "DYNAMIC_ENV_LOOKUP",
  "OPAQUE_DYNAMIC_EDGE",
  "UNRESOLVED_IMPORT",
  "SKIPPED_FILE",
  "BELOW_L3_THRESHOLD",
  "UNRESOLVED_DYNAMIC_GUARD",
]);
export type UnmappedSurfaceWarningCode = z.infer<
  typeof UnmappedSurfaceWarningCodeSchema
>;

export const UnmappedSurfaceWarningSeveritySchema = z.enum(["warn", "info"]);
export type UnmappedSurfaceWarningSeverity = z.infer<
  typeof UnmappedSurfaceWarningSeveritySchema
>;

export const UnmappedSurfaceWarningSchema = z.object({
  code: UnmappedSurfaceWarningCodeSchema,
  source: z.string().min(1),
  message: z.string().min(1),
  severity: UnmappedSurfaceWarningSeveritySchema.default("warn"),
  reason: z.string().min(1).optional(),
});
export type UnmappedSurfaceWarning = z.infer<
  typeof UnmappedSurfaceWarningSchema
>;

export const StandardsSchema = z.object({
  asvs5: z.array(z.string().regex(/^V\d+\.\d+\.\d+$/)),
  owasp_2025: z.array(z.string().regex(/^A(?:0[1-9]|10):2025$/)),
  owasp_api: z.array(z.string().regex(/^API(?:[1-9]|10):2023$/)),
  owasp_asi_2026: z.array(z.string().regex(/^ASI(?:0[1-9]|10):2026$/)),
  cwe: z.array(z.string().regex(/^CWE-\d+$/)),
});
export type Standards = z.infer<typeof StandardsSchema>;

export const SqlDialectSchema = z.enum(["postgres", "sqlite"]);
export type SqlDialect = z.infer<typeof SqlDialectSchema>;

export const SqlTableTargetSchema = z.object({
  dialect: SqlDialectSchema,
  name: z.string().min(1),
});
export type SqlTableTarget = z.infer<typeof SqlTableTargetSchema>;

export const RealtimeStreamTargetSchema = z.object({
  route_id: z.string().min(1),
  kinds: z.array(z.string().min(1)),
  max_duration_s: z.number().nullable().optional(),
  proxy_buffering_disabled: z.boolean().optional(),
});
export type RealtimeStreamTarget = z.infer<typeof RealtimeStreamTargetSchema>;

export const OsCommandSinkTargetSchema = z.object({
  route_id: z.string().nullable(),
  file: z.string().min(1),
  line: z.number().int().nonnegative(),
  location: z.string().min(1),
  api: z.string().min(1),
  command_dynamic: z.boolean(),
  shell: z.union([z.boolean(), z.literal("conditional"), z.literal("unset")]),
  shell_expr: z.string().nullable(),
  guard_status: z.enum(["guarded", "unguarded", "unresolved_dynamic"]),
  guards: z.array(z.string()),
  sql_tables: z.array(z.string()),
});
export type OsCommandSinkTarget = z.infer<typeof OsCommandSinkTargetSchema>;

export const RequirementTargetsSchema = z.object({
  route_ids: z.array(z.string()),
  sql_tables: z.array(z.string()),
  sql_table_targets: z.array(SqlTableTargetSchema).optional(),
  env_vars: z.array(z.string()),
  sdk_calls: z.array(z.string()),
  files: z.array(z.string()),
  realtime_streams: z.array(RealtimeStreamTargetSchema).optional(),
  os_command_sinks: z.array(OsCommandSinkTargetSchema).optional(),
});
export type RequirementTargets = z.infer<typeof RequirementTargetsSchema>;

export const RequirementPrioritySchema = z.enum(["MUST_HAVE", "SHOULD_HAVE"]);
export type RequirementPriority = z.infer<typeof RequirementPrioritySchema>;

export const TargetScopeSchema = z.enum(["repo_wide", "bound_targets"]);
export type TargetScope = z.infer<typeof TargetScopeSchema>;

export const RequirementSchema = z.object({
  id: z.string().min(1),
  category: CategoryIdSchema,
  priority: RequirementPrioritySchema,
  asvs_level: AssuranceLevelSchema,
  target_scope: TargetScopeSchema,
  standards: StandardsSchema,
  statement: z.string().min(1),
  verification_intent: z.string().min(1),
  targets: RequirementTargetsSchema,
});
export type Requirement = z.infer<typeof RequirementSchema>;

export const TableRlsPatternSchema = z.enum([
  "deny_all_service_role_only",
  "enabled_no_policies_unverified",
  "enabled_no_policies",
  "policies",
  "disabled",
]);
export type TableRlsPattern = z.infer<typeof TableRlsPatternSchema>;

export const TableRlsMetadataSchema = z.object({
  enabled: z.boolean(),
  policy_count: z.number().int().nonnegative(),
  pattern: TableRlsPatternSchema,
  access_clients: z.array(z.string()),
});
export type TableRlsMetadata = z.infer<typeof TableRlsMetadataSchema>;

export const ArchitectureTableMetadataSchema = z.object({
  dialect: SqlDialectSchema,
  name: z.string().min(1),
  rls: TableRlsMetadataSchema.optional(),
});
export type ArchitectureTableMetadata = z.infer<
  typeof ArchitectureTableMetadataSchema
>;

export const NonRuntimeEnvVarSchema = z.object({
  name: z.string().min(1),
  files: z.array(z.string().min(1)),
});
export type NonRuntimeEnvVar = z.infer<typeof NonRuntimeEnvVarSchema>;

export const ConfigLoaderInventorySchema = z.object({
  loader: z.string(),
  ecosystem: z.string(),
  file_path: z.string(),
  start_line: z.number().int().positive(),
  detection_source: z.enum(["dependency", "code_pattern"]),
  binding_target: z.string().optional(),
});
export type ConfigLoaderInventoryItem = z.infer<typeof ConfigLoaderInventorySchema>;

export const ArchitectureOutputSchema = z.object({
  schema_version: z.literal(ARCHITECTURE_SCHEMA_VERSION),
  untrusted_data_notice: z.literal(UNTRUSTED_DATA_NOTICE),
  source_structural_hash: z.string().regex(/^[0-9a-f]{64}$/),
  catalog_fingerprint: z.string().regex(/^[0-9a-f]{64}$/),
  architecture_hash: z.string().regex(/^[0-9a-f]{64}$/),
  domain_classification: DomainClassificationSchema,
  route_auth_classifications: z.array(RouteAuthClassificationSchema),
  active_categories: z.array(CategoryIdSchema),
  excluded_categories: z.array(ExcludedCategorySchema),
  unmapped_surface_warnings: z.array(UnmappedSurfaceWarningSchema),
  non_runtime_summary: z.record(z.string(), z.number().int().nonnegative()).default({}),
  non_runtime_env_vars: z.array(NonRuntimeEnvVarSchema).default([]),
  config_loaders: z.array(ConfigLoaderInventorySchema).optional(),
  compatibility_warnings: z.array(z.string()).optional(),
  tables: z.array(ArchitectureTableMetadataSchema).optional(),
  requirements: z.array(RequirementSchema),
});

export type ArchitectureOutput = z.infer<typeof ArchitectureOutputSchema>;
