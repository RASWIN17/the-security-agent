export {
  toPosix,
  normalizeLF,
  hashContent,
  utf8Compare,
  sortUtf8,
  stableStringify,
} from "./utils/determinism.js";

export {
  JailEscapeError,
  createWorkspaceJail,
  type JailFsOps,
  type WorkspaceJail,
} from "./jail.js";

export {
  DEFAULT_ROLLBACK_MIGRATION_REGEX,
  DEFAULT_NON_RUNTIME_GLOBS,
  compileGlobToRegex,
  resolveEffectiveNonRuntimeGlobs,
  matchNonRuntimeRule,
  excludedDirForRule,
  isRollbackMigrationPath,
  loadEngine1Config,
  type ExcludeReason,
  type ExcludedEntry,
  type MapWarning,
  type NonRuntimeGlobMode,
  type NonRuntimeGlobRule,
  type CompiledNonRuntimeRule,
  type AuthGuardKind,
  type AuthGuardConfigEntry,
  type Engine1Config,
} from "./config.js";

export {
  MAX_FILE_SIZE_BYTES,
  BINARY_PROBE_BYTES,
  MAX_AVG_LINE_LENGTH,
  UNSUPPORTED_SOURCE_EXTENSIONS,
  isUnsupportedSourceLanguage,
  walkWorkspace,
  computeResolverConfigHash,
  extractEnvKeysFromBuffer,
  type SkipReason,
  type SkippedFile,
  type WalkedFile,
  type WalkResult,
  type StatLike,
  type WalkerFsOps,
  type WalkOptions,
} from "./walker.js";

export {
  MapCache,
  openMapCache,
  computeEngineFingerprint,
  type CachedFileRow,
  type FileEdgeRow,
  type UnresolvedImportRow,
  type ImportAliasRow,
  type InvalidationPlan,
  type CacheWipeReason,
  type OpenMapCacheOptions,
} from "./cache.js";

export {
  SUPPORTED_LANGUAGES,
  detectLanguage,
  getGrammarsDir,
  resolveGrammarWasmPath,
  initTreeSitter,
  loadLanguage,
  loadAllLanguages,
  initSqlParser,
  parsePostgresSql,
  CodeParser,
  createCodeParser,
  type SupportedLanguage,
  type ParsedSource,
} from "./parser.js";

export {
  emptyAdapterFileResult,
  joinRoutePath,
  normalizeNonJsRouteParams,
  type DirectiveKind,
  type PackageEcosystem,
  type PackageFramework,
  type PackageRecord,
  type Engine2DependencyRecord,
  type AdapterEnvVarOccurrence,
  type TypeRelationKind,
  type ExtractedTypeRelation,
  type ValueAliasKind,
  type ExtractedValueAlias,
  type AutoloadConvention,
  type ExtractedNamespaceDecl,
  type SymbolAuthFact,
  type AdapterWorkspaceContext,
  type AdapterFileResult,
  type RepoFileInput,
  type AdapterManifestResult,
  type AdapterWorkspaceFile,
  type LanguageAdapter,
} from "./languages/adapter.js";

export {
  JavaScriptLanguageAdapter,
  javascriptAdapter,
  extractJsDirectivesFromTree,
  detectJsMultipartAndRealtime,
} from "./languages/javascript.js";

export { SqlLanguageAdapter, sqlAdapter } from "./languages/sql.js";
export { PythonLanguageAdapter, pythonAdapter } from "./languages/python.js";
export { GoLanguageAdapter, goAdapter } from "./languages/go.js";
export { JavaLanguageAdapter, javaAdapter } from "./languages/java.js";
export { CSharpLanguageAdapter, csharpAdapter } from "./languages/csharp.js";
export { PhpLanguageAdapter, phpAdapter } from "./languages/php.js";
export { RubyLanguageAdapter, rubyAdapter } from "./languages/ruby.js";
export { RustLanguageAdapter, rustAdapter } from "./languages/rust.js";

export {
  registerLanguageAdapter,
  getRegisteredAdapters,
  getAdapterForLanguage,
  getAdapterForFile,
} from "./languages/registry.js";

export {
  buildAstSkeleton,
  extractFileSymbolsFromTree,
  extractFileSymbols,
  type SymbolKind,
  type ExtractedDecorator,
  type ExtractedSymbol,
  type ImportKind,
  type ExtractedImport,
  type ExportKind,
  type ExtractedExport,
  type ExtractedCallSite,
  type ExtractedFactoryMethod,
  type ExtractedFactoryInfo,
  type ExtractedFactoryBinding,
  type ExtractedFunctionParams,
  type FileParseResult,
} from "./extractors/symbols.js";

export {
  WorkspaceResolver,
  BarrelExportResolver,
  buildWorkspaceGraph,
  type OpaqueEdge,
  type CallEdgeConfidence,
  type CallEdge,
  type ResolvedExportTarget,
  type BarrelExportEntry,
  type ModuleResolutionResult,
  type WorkspaceGraphStats,
  type WorkspaceGraph,
  type BuildWorkspaceGraphOptions,
} from "./resolver.js";

export {
  BODY_MODE_PRIORITY,
  pickPrimaryBodyMode,
  extractDirectRequestBodyModesFromFn,
  extractJsBodyReadData,
  resolveHandlerBodyModes,
  type RequestBodyMode,
  type ForwardedRequestCall,
  type FunctionBodyReadSummary,
} from "./extractors/body-mode.js";

export {
  classifyBuiltinGuardKind,
  extractJsGuardInferenceData,
  inferGuardsForHandler,
  mergeRouteGuardDetails,
  type GuardSource,
  type GuardKind,
  type RouteGuardDetail,
  type SymbolGuardFacts,
  type HandlerGuardGateCandidate,
  type FileGuardInferenceData,
} from "./extractors/guard-inference.js";

export {
  DEFAULT_OS_COMMAND_MODULES,
  resolveOsCommandModules,
  extractJsOsCommandCalls,
  sortOsCommandCalls,
  type OsCommandShellOption,
  type OsCommandCall,
  type FileOsCommandAnalysis,
} from "./extractors/os-commands.js";

export {
  extractJsRealtimeAndRouteConfig,
  extractRouteConfigFromTree,
  sortRealtimeSignals,
  type RealtimeKind,
  type RouteRealtimeSignal,
  type RouteConfigRecord,
  type FileRealtimeAnalysis,
} from "./extractors/realtime.js";

export {
  MAX_CALL_DEPTH,
  MAX_INHERITANCE_DEPTH,
  MAX_ALIAS_DEPTH,
  MAX_AMBIGUOUS_TARGETS,
  WorkspaceSymbolIndex,
  type SymbolFileContribution,
  type AmbiguousDispatchSkip,
  type ResolvedSymbolMatch,
  type InheritanceResolution,
  type DependencyAuthRole,
  type BoundedTraceResult,
  type WorkspaceSymbolIndexInput,
} from "./symbols/workspace-symbol-index.js";

export {
  extractRoutesAndGuards,
  doesNextMiddlewareCoverRoute,
  type HttpBodyMode,
  type FrameworkKind,
  type NextMiddlewareRecord,
  type ReexportOrigin,
  type RouteGuardStatus,
  type UnresolvedGuardReason,
  type RouteEntryPoint,
  type RoutesExtractionResult,
} from "./extractors/routes.js";

export {
  parsePrismaSchema,
  parseSqlMigrations,
  extractDataAccessAndSchemas,
  SUPABASE_AUTH_DIRECT_METHODS,
  SUPABASE_AUTH_AFFECTS_MAP,
  type AuthSdkReceiverOrigin,
  type AuthSdkCall,
  type DbOrmKind,
  type DirectDbOperation,
  type RouteRpcCall,
  type RouteDbAccessDetail,
  type SchemaDdlRecord,
  type DbDynamicRecord,
  type EntryPointDataTrace,
  type PrismaField,
  type PrismaModel,
  type SqlColumn,
  type SqlPolicy,
  type SqlTable,
  type ExternalSdkProvider,
  type ExternalSdkCall,
  type DataExtractionResult,
} from "./extractors/data.js";

export {
  parseDockerfile,
  parsePackageLockDetailed,
  parsePackageLockJson,
  type DetailedNpmLockEntry,
  parsePnpmLockYaml,
  parseUvLock,
  parseGoSum,
  extractEnvAndConfigs,
  type EnvVarSource,
  type EnvVarRecord,
  type DynamicEnvLookup,
  type DockerComposeService,
  type GithubWorkflowJob,
  type GithubWorkflowConfig,
  type K8sContainerSpec,
  type K8sManifestConfig,
  type DockerfileStage,
  type DockerfileUserDirective,
  type DockerfileConfig,
  type LockfileDependency,
  type EnvAndConfigsResult,
} from "./extractors/env-and-configs.js";

export {
  extractConfigLoaders,
  extractConfigLoadersFromAst,
  type ConfigLoaderDetectionSource,
  type ConfigLoaderRecord,
  type ExtractConfigLoadersAstOptions,
  type ExtractConfigLoadersOptions,
} from "./extractors/config-loaders.js";

export {
  STRUCTURAL_MAP_SCHEMA_VERSION,
  FORBIDDEN_PROSE_REGEX,
  ProseLintError,
  stripMarkdownCode,
  lintReportProse,
  writeAtomicSafe,
  renderCodebaseReport,
  compileCodebaseMap,
  type StructuralMapFileRecord,
  type StructuralMapSymbolRecord,
  type StructuralMapEntryPoint,
  type StructuralMapBody,
  type StructuralMap,
  type CompileCodebaseOptions,
  type CompileCodebaseResult,
} from "./compiler.js";

export {
  parseCliArgs,
  runCli,
  type ParsedCliArgs,
} from "./cli.js";

export {
  MissingWorkspaceRootError,
  resolveExplicitWorkspaceRoot,
  createEngine1McpServer,
  startMcpStdioServer,
  type GetEntryPointResult,
  type GetReverseDependentsResult,
  type Engine1McpHandlers,
  type Engine1McpServerInstance,
} from "./mcp-server.js";

export {
  SEMANTIC_ANNOTATIONS_SCHEMA_VERSION,
  DEFAULT_LLM_RPM,
  DEFAULT_LLM_TPM,
  DEFAULT_LLM_MAX_CANDIDATES,
  DEFAULT_LLM_REQUEST_TIMEOUT_MS,
  MAX_RETRY_SLEEP_MS,
  MAX_SKELETON_CHARS,
  CIRCUIT_BREAKER_THRESHOLD,
  REASONING_MODEL_REGEX,
  SEMANTIC_ROLE_VALUES,
  AUTH_MECHANISM_VALUES,
  DATA_SENSITIVITY_VALUES,
  CONFIDENCE_BAND_VALUES,
  SemanticClassificationSchema,
  truncateSkeleton,
  resolveLlmConfig,
  DualTokenBucket,
  selectAmbiguousCandidates,
  parseStrictClassificationResponse,
  annotateCodebase,
  type SemanticClassification,
  type LlmProviderKind,
  type AnnotatorStopReason,
  type LlmAdapterConfig,
  type SemanticAnnotationRecord,
  type SemanticAnnotationsFile,
  type CandidateSymbol,
  type AnnotateOptions,
  type AnnotateResult,
} from "./annotator.js";
