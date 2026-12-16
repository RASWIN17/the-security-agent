export {
  loadAsvsCatalog,
  mapAsvsRawLevel,
  getAsvsDataDir,
  type AsvsLevel,
  type AsvsRequirement,
  type AsvsCatalogData,
} from "./data/asvs-loader.js";

export {
  MAX_STRUCTURAL_MAP_BYTES,
  KNOWN_ECOSYSTEMS,
  KNOWN_FRAMEWORKS,
  Engine1InputError,
  Engine1EcosystemSchema,
  Engine1FrameworkSchema,
  Engine1PackageSchema,
  Engine1FileSchema,
  Engine1LockfileDependencySchema,
  Engine1EntryPointSchema,
  Engine1SqlColumnSchema,
  Engine1SqlTableSchema,
  Engine1SqlPolicySchema,
  Engine1PrismaModelSchema,
  Engine1ExternalSdkCallSchema,
  Engine1OsCommandCallSchema,
  Engine1EnvVarSourceSchema,
  Engine1EnvVarSchema,
  Engine1DynamicEnvLookupSchema,
  Engine1OpaqueEdgeSchema,
  Engine1UnresolvedImportSchema,
  Engine1SkippedFileSchema,
  Engine1NextMiddlewareSchema,
  Engine1StructuralMapSchema,
  parseEngine1StructuralMap,
  loadEngine1StructuralMap,
  isLegacyEngine1SchemaVersion,
  getEngine1CompatibilityWarnings,
  type Engine1InputErrorCode,
  type Engine1Ecosystem,
  type Engine1Framework,
  type Engine1StructuralMap,
  type LoadedEngine1Map,
} from "./schemas/engine1-input.js";

export {
  ARCHITECTURE_SCHEMA_VERSION,
  UNIVERSAL_CATEGORY_IDS,
  FEATURE_CATEGORY_IDS,
  ALL_CATEGORY_IDS,
  DOMAIN_IDS,
  CategoryIdSchema,
  DomainIdSchema,
  AssuranceLevelSchema,
  ConfidenceSchema,
  EscalationReasonSchema,
  MatchedSignalSchema,
  DomainClassificationSchema,
  RouteAuthClassSchema,
  RouteGuardStatusSchema,
  RouteReviewStatusSchema,
  RouteAuthClassificationSchema,
  ExcludedCategorySchema,
  UnmappedSurfaceWarningCodeSchema,
  UnmappedSurfaceWarningSeveritySchema,
  UnmappedSurfaceWarningSchema,
  NonRuntimeEnvVarSchema,
  TableRlsPatternSchema,
  TableRlsMetadataSchema,
  ArchitectureTableMetadataSchema,
  StandardsSchema,
  SqlDialectSchema,
  SqlTableTargetSchema,
  RealtimeStreamTargetSchema,
  OsCommandSinkTargetSchema,
  RequirementTargetsSchema,
  RequirementPrioritySchema,
  TargetScopeSchema,
  RequirementSchema,
  ArchitectureOutputSchema,
  type CategoryId,
  type DomainId,
  type AssuranceLevel,
  type Confidence,
  type EscalationReason,
  type MatchedSignal,
  type DomainClassification,
  type RouteAuthClass,
  type RouteGuardStatus,
  type RouteReviewStatus,
  type RouteAuthClassification,
  type ExcludedCategory,
  type UnmappedSurfaceWarningCode,
  type UnmappedSurfaceWarningSeverity,
  type UnmappedSurfaceWarning,
  type NonRuntimeEnvVar,
  type TableRlsPattern,
  type TableRlsMetadata,
  type ArchitectureTableMetadata,
  type Standards,
  type SqlDialect,
  type SqlTableTarget,
  type RealtimeStreamTarget,
  type OsCommandSinkTarget,
  type RequirementTargets,
  type RequirementPriority,
  type TargetScope,
  type Requirement,
  type ArchitectureOutput,
} from "./schemas/architecture-output.js";

export {
  byteCompare,
  sortStrings,
  sortUniqueStrings,
  canonicalJson,
  sha256Hex,
  computeSourceStructuralHash,
  computeCatalogFingerprint,
  computeArchitectureHash,
  sortMatchedSignals,
  sortRouteAuthClassifications,
  sortExcludedCategories,
  sortUnmappedSurfaceWarnings,
  sortRequirements,
  sortNonRuntimeEnvVars,
} from "./utils/hash.js";

export {
  UNTRUSTED_DATA_NOTICE,
  stripControlChars,
  escapeMarkdown,
} from "./utils/sanitize.js";

export {
  SafePathError,
  resolveRepoRootReal,
  resolveSafeSecplanReadPath,
  resolveSafeSecplanWritePath,
  type SafePathErrorCode,
  type SafePathFsOps,
} from "./utils/safe-path.js";

export {
  RFC_2119_KEYWORD_REGEX,
  FORBIDDEN_PROSE_PATTERNS,
  lintArchitectureProse,
  type ProseLintViolation,
  type ProseLintResult,
} from "./utils/prose-linter.js";

export {
  IRREGULAR_SINGULARS,
  singularizeWord,
  canonicalizeIdentifier,
  normalizePackageName,
  matchesPackagePattern,
  type CanonicalTokens,
} from "./utils/canonicalize.js";

export {
  FEATURE_DIRECT_PACKAGES,
  findMatchingDirectPackages,
  type EcosystemPackageRules,
  type DependencyLike,
} from "./data/ecosystem-packages.js";

export {
  normalizeRepoFilePath,
  resolveFrameworkForFile,
  classifyFileScope,
  type FileScope,
  type FileScopePackageLike,
  type ClassifyFileScopeInput,
} from "./classifiers/file-scope.js";

export {
  RECOVERY_AUTH_SDK_METHODS,
  LOGOUT_SIGNOUT_SEGMENT_REGEX,
  hasRecoveryPathSegment,
  hasAuthPathPrefix,
  hasRecoveryAuthSdkCall,
  hasSignOutOnlyAuthSdkCalls,
  normalizeRoutePath,
  classifyRouteAuth,
  classifyAllRoutes,
  type ClassifyRouteAuthResult,
} from "./classifiers/route-auth.js";

export {
  collectEngine1BlindSpotWarnings,
  collectEngine1BlindSpotWarningsAndSummary,
  detectFeatures,
  type DetectFeaturesOptions,
  type SqlTableDialect,
  type TableColumnRecord,
  type TableRecord,
  type PartitionedEnvVar,
  type FeatureDetectionResult,
} from "./detectors/features.js";

export {
  DOMAIN_DEFAULT_LEVEL,
  DOMAIN_ACTIVATION_THRESHOLD,
  DOMAIN_TIE_BREAK_RANK,
  DOMAIN_SIGNAL_DEFINITIONS,
  assuranceLevelRank,
  classifyDomain,
  type DomainSignalDefinition,
  type ClassifyDomainOptions,
  type DomainClassificationOutput,
} from "./classifiers/domain.js";

export {
  OWASP_2025_NAMES,
  OWASP_API_2023_NAMES,
  OWASP_ASI_2026_NAMES,
  CWE_NAMES,
} from "./catalog/standard-names.js";

export {
  REQUIREMENT_CATALOG,
  type RequirementCondition,
  type CatalogRequirement,
} from "./catalog/requirements.js";

export {
  selectAndBindRequirements,
  compileSecurityArchitecture,
  type CompileArchitectureOptions,
} from "./binder/target-binder.js";

export {
  ConfigLoadError,
  loadEngine2Config,
  RouteOverrideEntrySchema,
  type RouteOverrideEntry,
  type RouteOverridesMap,
  type LoadedEngine2Config,
} from "./config.js";

export { renderArchitectureMarkdown } from "./render/markdown.js";

export {
  CliUsageError,
  parseCliArgs,
  runCli,
  type ParsedCliArgs,
  type CliRunStreams,
} from "./cli.js";
