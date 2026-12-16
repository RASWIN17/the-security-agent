import type { Engine1Framework } from "../schemas/engine1-input.js";
import { byteCompare } from "../utils/hash.js";

export type FileScope =
  | "infra_config"
  | "non_runtime"
  | "runtime_client"
  | "runtime_server";

export interface FileScopePackageLike {
  root_dir: string;
  framework: Engine1Framework;
}

const INFRA_BASENAME_REGEX =
  /^(?:package\.json|package-lock\.json|pnpm-lock\.yaml|pnpm-workspace\.ya?ml|yarn\.lock|bun\.lockb|lerna\.json|nx\.json|turbo\.json|rush\.json|biome\.jsonc?|requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|pipfile(?:\.lock)?|go\.mod|go\.sum|pom\.xml|(?:build|settings)\.gradle(?:\.kts)?|composer\.(?:json|lock)|gemfile(?:\.lock)?|packages\.lock\.json|cargo\.(?:toml|lock)|dockerfile(?:\.[^/]+)?|docker-compose[^/]*\.ya?ml|vercel\.json|netlify\.toml|fly\.toml|render\.ya?ml)$/i;

const INFRA_EXT_REGEX = /\.(?:csproj|sln|tf)$/i;
const INFRA_PATH_REGEX =
  /(?:^|\/)(?:\.github\/workflows\/|k8s\/|supabase\/config\.toml$)/i;

// AI, IDE, editor & build-cache dotfolders (checked right after infra_config)
const DOTFOLDER_NON_RUNTIME_REGEX =
  /(?:^|\/)(?:\.agents|\.agent|\.ai|\.junie|\.amazonq|\.continue|\.zed|\.sourcegraph|\.replit|\.bolt|\.lovable|\.cursor|\.claude|\.windsurf|\.codex|\.gemini|\.copilot|\.aider(?:-desk)?|\.roo|\.cline|\.kiro|\.antigravity|\.vscode|\.idea|\.devcontainer|\.husky|\.changeset|\.storybook|\.next|\.nuxt|\.svelte-kit|\.turbo|\.cache|\.parcel-cache|\.vite|\.gradle|\.mvn|\.pytest_cache|\.mypy_cache|\.ruff_cache|__pycache__)\//i;

// Repo dot-config & meta files (checked right after infra_config)
const META_DOTFILE_NON_RUNTIME_REGEX =
  /(?:^|\/)(?:\.cursorrules|\.windsurfrules|\.clinerules|\.editorconfig|\.gitignore|\.gitattributes|\.dockerignore|\.npmrc|\.nvmrc|\.prettierrc[^/]*|\.eslintrc[^/]*|\.browserslistrc|LICENSE(?:\.[^/]+)?|README(?:\.[^/]+)?|CHANGELOG(?:\.[^/]+)?)$/i;

// Static non-code media, font, doc, map & archive extensions (checked after infra_config and server-rendered templates)
const STATIC_ASSET_NON_RUNTIME_EXT_REGEX =
  /\.(?:svg|png|jpe?g|gif|webp|avif|ico|bmp|tiff|psd|fig|sketch|woff2?|ttf|otf|eot|mp4|webm|mov|avi|mp3|wav|ogg|m4a|flac|md|mdx|mdc|rst|adoc|txt|pdf|docx|xlsx|pptx|csv|map|wasm|zip|tar|gz|tgz|7z|rar|br)$/i;

// Case-sensitive test suffixes for Java, PHP, C#
const TEST_SUFFIX_CASE_SENSITIVE_REGEX =
  /(?:Test|Tests|IT)\.java$|Test\.php$|Tests?\.cs$/;

// Lowercase test suffixes & Python test basenames
const TEST_SUFFIX_LOWER_REGEX =
  /(?:\.(?:test|spec)\.[a-z0-9]+|_test\.(?:go|py|rb)|_spec\.rb|\.stories\.[a-z0-9]+)$/;
const PYTHON_TEST_FILE_REGEX = /(?:^|\/)(?:test_[^/]+\.py|conftest\.py)$/;

const API_ROUTE_EXEMPT_REGEX = /(?:^|\/)(?:app|pages)\/api\//i;

const UNANCHORED_NON_RUNTIME_DIR_REGEX =
  /(?:^|\/)(?:tests?|__tests__|__mocks__|mocks|e2e|cypress|spec|src\/test)\//i;

const ROOT_ANCHORED_NON_RUNTIME_DIR_REGEX =
  /^(?:(?:apps|packages|services)\/[^/]+\/)?(?:fixtures|benchmarks|baselines|docs|scripts|migrations|db\/migrate|db\/old_migrations|prisma\/migrations|alembic\/versions|examples|samples|demos|storybook|stories|coverage|reports|dist|build|out|target|vendor|(?:ui|frontend|web|client|backend|server)\/scripts)\//i;

const REPO_ROOT_ONLY_NON_RUNTIME_DIR_REGEX = /^(?:audit|scratch)\//i;
const ROOT_DATA_ARTIFACT_REGEX =
  /^data\/.*\.(?:json|jsonl|ndjson|db|sqlite3?|bak(?:-[^/]+)?)$/i;

const BUILD_TOOLING_CONFIG_REGEX =
  /(?:^|\/)(?:vite|next|tailwind|postcss|jest|vitest|webpack|rollup|eslint|prettier|babel|tsconfig|playwright|cypress)\.config\.[a-z0-9]+$/i;

const TEMPLATE_EXT_REGEX =
  /\.(?:blade\.php|erb|cshtml|razor|jinja|jinja2|j2|twig|hbs|ejs|pug)$/i;
const TEMPLATES_HTML_REGEX = /(?:^|\/)templates\/.+\.html$/i;

const SERVER_OVERRIDE_DIR_REGEX =
  /(?:^|\/)(?:supabase\/functions|netlify\/functions|api|server)\//i;

const NEXTJS_CLIENT_FOLDER_REGEX = /(?:^|\/)(?:components|hooks)\//i;

const PURE_SPA_FRAMEWORKS = new Set<Engine1Framework>([
  "vite_spa",
  "cra_spa",
  "angular_spa",
  "vue_spa",
  "svelte_spa",
]);

/**
 * Normalizes a repository-relative path without stripping leading `.` from
 * dotfiles such as `.github/workflows/ci.yml`.
 */
export function normalizeRepoFilePath(filePath: string): string {
  return filePath.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "");
}

/**
 * Resolves the owning package framework for a file path in single-package or
 * monorepo layouts by picking the longest matching `root_dir`.
 */
export function resolveFrameworkForFile(
  filePath: string,
  packages: readonly FileScopePackageLike[],
): Engine1Framework {
  const normFile = normalizeRepoFilePath(filePath);
  let bestFramework: Engine1Framework = "unknown";
  let bestLen = -1;
  let bestRoot = "";

  for (const pkg of packages) {
    const rawRoot = normalizeRepoFilePath(pkg.root_dir).replace(/\/+$/, "");
    const isRepoRoot = rawRoot === "" || rawRoot === ".";

    if (isRepoRoot) {
      if (bestLen < 0) {
        bestLen = 0;
        bestRoot = "";
        bestFramework = pkg.framework;
      }
      continue;
    }

    if (normFile === rawRoot || normFile.startsWith(`${rawRoot}/`)) {
      if (
        rawRoot.length > bestLen ||
        (rawRoot.length === bestLen && byteCompare(rawRoot, bestRoot) < 0)
      ) {
        bestLen = rawRoot.length;
        bestRoot = rawRoot;
        bestFramework = pkg.framework;
      }
    }
  }

  return bestFramework;
}

export interface ClassifyFileScopeInput {
  path: string;
  directives?: readonly string[];
  framework?: Engine1Framework;
}

/**
 * Classifies a repository file into one of 4 scopes in the exact 10-step precedence order:
 * 1. `infra_config`
 * 2. Explicit test file suffixes (`non_runtime`)
 * 3. Non-runtime directories (`non_runtime`, exempting `(app|pages)/api/`)
 * 4. Build/tooling config files (`non_runtime`)
 * 5. Directives (`"use server"` -> `runtime_server`; `"use client"` -> `runtime_client`)
 * 6. Server-rendered templates (`runtime_client`)
 * 7. Server overrides BEFORE SPA rule (`runtime_server`)
 * 8. Next.js client folders without directive (`runtime_client`)
 * 9. Pure SPA frameworks (`runtime_client`)
 * 10. Default (`runtime_server`)
 */
export function classifyFileScope(input: ClassifyFileScopeInput): FileScope {
  const norm = normalizeRepoFilePath(input.path);
  const normLower = norm.toLowerCase();
  const lastSlash = norm.lastIndexOf("/");
  const basename = lastSlash >= 0 ? norm.slice(lastSlash + 1) : norm;
  const directives = input.directives ?? [];
  const framework: Engine1Framework = input.framework ?? "unknown";

  // 1. infra_config (MUST remain Rule #1)
  if (
    INFRA_BASENAME_REGEX.test(basename) ||
    INFRA_EXT_REGEX.test(basename) ||
    INFRA_PATH_REGEX.test(norm)
  ) {
    return "infra_config";
  }

  // 1b. AI, IDE, editor & build-cache dotfolders and repo dot-config/meta files (non_runtime)
  if (
    DOTFOLDER_NON_RUNTIME_REGEX.test(norm) ||
    META_DOTFILE_NON_RUNTIME_REGEX.test(norm)
  ) {
    return "non_runtime";
  }

  // 2. Explicit test file suffixes (non_runtime)
  if (
    TEST_SUFFIX_CASE_SENSITIVE_REGEX.test(norm) ||
    TEST_SUFFIX_LOWER_REGEX.test(normLower) ||
    PYTHON_TEST_FILE_REGEX.test(normLower)
  ) {
    return "non_runtime";
  }

  // 3. Non-runtime directories (exempting API routes under (app|pages)/api/)
  const isApiRoute = API_ROUTE_EXEMPT_REGEX.test(norm);
  if (!isApiRoute) {
    if (
      UNANCHORED_NON_RUNTIME_DIR_REGEX.test(norm) ||
      ROOT_ANCHORED_NON_RUNTIME_DIR_REGEX.test(norm) ||
      REPO_ROOT_ONLY_NON_RUNTIME_DIR_REGEX.test(norm) ||
      ROOT_DATA_ARTIFACT_REGEX.test(norm)
    ) {
      return "non_runtime";
    }
  }

  // 4. Build/tooling config files (non_runtime)
  if (BUILD_TOOLING_CONFIG_REGEX.test(norm)) {
    return "non_runtime";
  }

  // 5. Directives
  if (directives.includes("use server")) {
    return "runtime_server";
  }
  if (directives.includes("use client")) {
    return "runtime_client";
  }

  // 6. Server-rendered templates (runtime_client)
  if (TEMPLATE_EXT_REGEX.test(norm) || TEMPLATES_HTML_REGEX.test(norm)) {
    return "runtime_client";
  }

  // 6b. Static non-code media, font, doc, map & archive extensions (non_runtime)
  if (STATIC_ASSET_NON_RUNTIME_EXT_REGEX.test(norm)) {
    return "non_runtime";
  }

  // 7. Server overrides BEFORE SPA rule (runtime_server)
  if (SERVER_OVERRIDE_DIR_REGEX.test(norm)) {
    return "runtime_server";
  }

  // 8. Next.js client folders without directive (runtime_client)
  if (
    framework === "nextjs" &&
    !isApiRoute &&
    NEXTJS_CLIENT_FOLDER_REGEX.test(norm)
  ) {
    return "runtime_client";
  }

  // 9. Pure SPA frameworks (runtime_client)
  if (PURE_SPA_FRAMEWORKS.has(framework)) {
    return "runtime_client";
  }

  // 10. Default
  return "runtime_server";
}
