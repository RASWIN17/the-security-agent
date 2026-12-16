import path from "node:path";
import type { Node, Tree } from "web-tree-sitter";
import type {
  Engine2DependencyRecord,
  PackageEcosystem,
  PackageRecord,
} from "../languages/adapter.js";
import type { CodeParser, SupportedLanguage } from "../parser.js";
import { utf8Compare } from "../utils/determinism.js";
import type { WalkedFile } from "../walker.js";

export type ConfigLoaderDetectionSource = "dependency" | "code_pattern";

export interface ConfigLoaderRecord {
  loader: string;
  ecosystem: PackageEcosystem;
  file_path: string;
  start_line: number;
  detection_source: ConfigLoaderDetectionSource;
  binding_target?: string;
}

interface KnownLoaderSpec {
  ecosystem: PackageEcosystem;
  loader: string;
  exactNames?: string[];
  prefixes?: string[];
}

const KNOWN_DEPENDENCY_LOADERS: KnownLoaderSpec[] = [
  // Rust (cargo)
  { ecosystem: "cargo", loader: "clap", exactNames: ["clap"] },
  { ecosystem: "cargo", loader: "figment", exactNames: ["figment"] },
  { ecosystem: "cargo", loader: "envy", exactNames: ["envy"] },
  { ecosystem: "cargo", loader: "dotenvy", exactNames: ["dotenvy"] },
  { ecosystem: "cargo", loader: "dotenv", exactNames: ["dotenv"] },

  // Go (go)
  { ecosystem: "go", loader: "viper", exactNames: ["github.com/spf13/viper"] },
  { ecosystem: "go", loader: "envconfig", exactNames: ["github.com/kelseyhightower/envconfig"] },
  {
    ecosystem: "go",
    loader: "caarlos0/env",
    exactNames: ["github.com/caarlos0/env"],
    prefixes: ["github.com/caarlos0/env/"],
  },
  { ecosystem: "go", loader: "godotenv", exactNames: ["github.com/joho/godotenv"] },

  // Java (maven / gradle)
  {
    ecosystem: "maven",
    loader: "spring-boot-configuration-processor",
    exactNames: ["org.springframework.boot:spring-boot-configuration-processor"],
  },
  {
    ecosystem: "gradle",
    loader: "spring-boot-configuration-processor",
    exactNames: ["org.springframework.boot:spring-boot-configuration-processor"],
  },
  {
    ecosystem: "maven",
    loader: "dotenv-java",
    exactNames: ["io.github.cdimascio:dotenv-java", "me.paulschwarz:spring-dotenv"],
  },
  {
    ecosystem: "gradle",
    loader: "dotenv-java",
    exactNames: ["io.github.cdimascio:dotenv-java", "me.paulschwarz:spring-dotenv"],
  },

  // Python (pypi)
  { ecosystem: "pypi", loader: "pydantic-settings", exactNames: ["pydantic-settings"] },
  { ecosystem: "pypi", loader: "python-dotenv", exactNames: ["python-dotenv"] },
  { ecosystem: "pypi", loader: "dynaconf", exactNames: ["dynaconf"] },
  { ecosystem: "pypi", loader: "environs", exactNames: ["environs"] },
  { ecosystem: "pypi", loader: "django-environ", exactNames: ["django-environ"] },

  // C# (nuget)
  {
    ecosystem: "nuget",
    loader: "Microsoft.Extensions.Configuration",
    exactNames: ["microsoft.extensions.configuration"],
    prefixes: ["microsoft.extensions.configuration."],
  },
  {
    ecosystem: "nuget",
    loader: "Microsoft.Extensions.Options",
    exactNames: ["microsoft.extensions.options"],
    prefixes: ["microsoft.extensions.options."],
  },
  { ecosystem: "nuget", loader: "DotNetEnv", exactNames: ["dotnetenv"] },

  // PHP (composer)
  { ecosystem: "composer", loader: "vlucas/phpdotenv", exactNames: ["vlucas/phpdotenv"] },
  { ecosystem: "composer", loader: "symfony/dotenv", exactNames: ["symfony/dotenv"] },

  // Ruby (bundler)
  { ecosystem: "bundler", loader: "figaro", exactNames: ["figaro"] },
  { ecosystem: "bundler", loader: "anyway_config", exactNames: ["anyway_config"] },
  { ecosystem: "bundler", loader: "dotenv", exactNames: ["dotenv", "dotenv-rails"] },

  // JS/TS (npm)
  { ecosystem: "npm", loader: "dotenv", exactNames: ["dotenv", "dotenv-safe", "dotenv-expand"] },
  {
    ecosystem: "npm",
    loader: "@t3-oss/env",
    exactNames: ["@t3-oss/env-nextjs", "@t3-oss/env-core", "@t3-oss/env-nuxt"],
  },
  { ecosystem: "npm", loader: "envalid", exactNames: ["envalid"] },
  { ecosystem: "npm", loader: "convict", exactNames: ["convict"] },
  { ecosystem: "npm", loader: "@nestjs/config", exactNames: ["@nestjs/config"] },
];

const MANIFEST_PATTERNS_BY_ECOSYSTEM: Record<PackageEcosystem, RegExp[]> = {
  cargo: [/(?:^|\/)Cargo\.toml$/i, /(?:^|\/)Cargo\.lock$/i],
  go: [/(?:^|\/)go\.mod$/i, /(?:^|\/)go\.sum$/i],
  maven: [/(?:^|\/)pom\.xml$/i],
  gradle: [/(?:^|\/)(?:build|settings)\.gradle(?:\.kts)?$/i, /(?:^|\/)gradle\.lockfile$/i],
  pypi: [
    /(?:^|\/)pyproject\.toml$/i,
    /(?:^|\/)requirements[^/]*\.txt$/i,
    /(?:^|\/)Pipfile$/i,
    /(?:^|\/)uv\.lock$/i,
    /(?:^|\/)poetry\.lock$/i,
  ],
  nuget: [/\.csproj$/i, /(?:^|\/)Directory\.Packages\.props$/i, /(?:^|\/)packages\.lock\.json$/i],
  composer: [/(?:^|\/)composer\.json$/i, /(?:^|\/)composer\.lock$/i],
  bundler: [/(?:^|\/)Gemfile$/i, /(?:^|\/)Gemfile\.lock$/i, /\.gemspec$/i],
  npm: [
    /(?:^|\/)package\.json$/i,
    /(?:^|\/)pnpm-lock\.yaml$/i,
    /(?:^|\/)package-lock\.json$/i,
    /(?:^|\/)yarn\.lock$/i,
  ],
};

function isTestOrNonRuntimeCodePath(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  if (
    /(?:^|\/)(?:test|tests|__tests__|spec|specs|fixtures|__fixtures__|examples|samples|demos)\//.test(
      lower,
    )
  ) {
    return true;
  }
  if (/\.(?:test|spec)\.[^/]+$/.test(lower)) return true;
  if (/_test\.(?:go|py|rs)$/.test(lower)) return true;
  if (/\/test_[^/]+\.py$/.test(lower)) return true;
  if (/tests?\.cs$/.test(lower)) return true;
  if (/tests?\.java$/.test(lower)) return true;
  return false;
}

function matchDependencyLoader(dep: Engine2DependencyRecord): string | null {
  const norm = dep.ecosystem === "npm" || dep.ecosystem === "go"
    ? dep.name
    : dep.name.toLowerCase();
  const normLower = dep.name.toLowerCase();

  for (const spec of KNOWN_DEPENDENCY_LOADERS) {
    if (spec.ecosystem !== dep.ecosystem) continue;
    const candidate = spec.ecosystem === "nuget" || spec.ecosystem === "pypi" ? normLower : norm;
    if (spec.exactNames?.some((n) => n === candidate)) {
      return spec.loader;
    }
    if (spec.prefixes?.some((p) => candidate.startsWith(p))) {
      return spec.loader;
    }
  }
  return null;
}

function findManifestLocationForDep(
  dep: Engine2DependencyRecord,
  files: WalkedFile[],
  readSource: (relPath: string) => string,
): { file_path: string; start_line: number } | null {
  const patterns = MANIFEST_PATTERNS_BY_ECOSYSTEM[dep.ecosystem] ?? [];
  const candidates = files
    .filter(
      (f) =>
        !f.isEnvFile &&
        !f.skipParse &&
        !f.nonRuntime &&
        patterns.some((re) => re.test(f.path)),
    )
    .sort((a, b) => utf8Compare(a.path, b.path));

  if (candidates.length === 0) return null;

  // Prefer primary manifest files over lockfiles and check for exact dependency name mention
  const lockfileOrder = (p: string): number =>
    /(?:\.lock|lock\.json|lock\.yaml|go\.sum)$/i.test(p) ? 1 : 0;

  const sortedCandidates = [...candidates].sort(
    (a, b) => lockfileOrder(a.path) - lockfileOrder(b.path) || utf8Compare(a.path, b.path),
  );

  // Build search tokens (e.g. Maven "group:artifact" might appear by artifactId in XML)
  const searchNames = [dep.name];
  if ((dep.ecosystem === "maven" || dep.ecosystem === "gradle") && dep.name.includes(":")) {
    const [, artifact] = dep.name.split(":");
    if (artifact) searchNames.push(artifact);
  }

  for (const cand of sortedCandidates) {
    let text = "";
    try {
      text = readSource(cand.path);
    } catch {
      continue;
    }
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] ?? "";
      for (const token of searchNames) {
        if (line.includes(token)) {
          return { file_path: cand.path, start_line: i + 1 };
        }
      }
    }
  }

  return sortedCandidates[0] ? { file_path: sortedCandidates[0].path, start_line: 1 } : null;
}

function walkTreeNodes(root: Node, visitor: (node: Node) => void): void {
  const stack: Node[] = [root];
  while (stack.length > 0) {
    const node = stack.pop()!;
    visitor(node);
    for (let i = node.namedChildCount - 1; i >= 0; i--) {
      const child = node.namedChild(i);
      if (child) stack.push(child);
    }
  }
}

function findEnclosingBindingName(node: Node): string | undefined {
  let cur: Node | null = node.parent;
  while (cur) {
    if (
      cur.type === "variable_declarator" ||
      cur.type === "assignment" ||
      cur.type === "short_var_declaration"
    ) {
      const lhs = cur.childForFieldName("name") ?? cur.childForFieldName("left") ?? cur.namedChild(0);
      if (lhs && lhs.text.length > 0 && lhs.text.length <= 64 && !lhs.text.includes("\n")) {
        return lhs.text.trim();
      }
    }
    if (
      cur.type === "class_declaration" ||
      cur.type === "class_definition" ||
      cur.type === "class" ||
      cur.type === "struct_item" ||
      cur.type === "enum_item" ||
      cur.type === "function_declaration" ||
      cur.type === "function_definition" ||
      cur.type === "function_item" ||
      cur.type === "method_declaration"
    ) {
      const nameNode = cur.childForFieldName("name") ?? cur.childForFieldName("declarator");
      if (nameNode && nameNode.text.length > 0 && nameNode.text.length <= 64) {
        return nameNode.text.trim();
      }
    }
    cur = cur.parent;
  }
  return undefined;
}

function getCalleeText(node: Node): string {
  const fnNode =
    node.childForFieldName("function") ??
    node.childForFieldName("name") ??
    node.childForFieldName("method") ??
    node.namedChild(0);
  return fnNode ? fnNode.text.trim() : "";
}

function extractRustConfigLoaders(root: Node, filePath: string): ConfigLoaderRecord[] {
  const out: ConfigLoaderRecord[] = [];
  walkTreeNodes(root, (node) => {
    const line = node.startPosition.row + 1;
    // #[derive(..., Parser, ...)] or #[command(...)]
    if (node.type === "attribute_item") {
      const txt = node.text;
      if (
        (/\bderive\s*\([^)]*\bParser\b/.test(txt) ||
          /^\s*#\[\s*(?:command|clap)\s*(?:\(|$)/.test(txt)) &&
        !txt.includes("\n\n")
      ) {
        // Find following struct/enum sibling
        let next = node.nextNamedSibling;
        while (next && next.type === "attribute_item") {
          next = next.nextNamedSibling;
        }
        const target =
          next && (next.type === "struct_item" || next.type === "enum_item")
            ? next.childForFieldName("name")?.text
            : undefined;
        out.push({
          loader: "clap",
          ecosystem: "cargo",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      }
      return;
    }

    if (node.type === "use_declaration") {
      const txt = node.text;
      if (/\bclap::Parser\b/.test(txt)) {
        out.push({
          loader: "clap",
          ecosystem: "cargo",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      } else if (/\bfigment::(?:Figment|providers::Env)\b/.test(txt)) {
        out.push({
          loader: "figment",
          ecosystem: "cargo",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      } else if (/\benvy::/.test(txt)) {
        out.push({
          loader: "envy",
          ecosystem: "cargo",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      }
      return;
    }

    if (node.type === "call_expression") {
      const callee = getCalleeText(node);
      if (/^(?:figment::)?Figment::(?:new|from)\b/.test(callee) || callee === "Env::prefixed" || callee === "Env::raw") {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "figment",
          ecosystem: "cargo",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      } else if (/^envy::(?:from_env|prefixed)/.test(callee)) {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "envy",
          ecosystem: "cargo",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      } else if (/^dotenvy::dotenv(?:_override)?$/.test(callee)) {
        out.push({
          loader: "dotenvy",
          ecosystem: "cargo",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      } else if (/^dotenv::dotenv$/.test(callee)) {
        out.push({
          loader: "dotenv",
          ecosystem: "cargo",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      }
    }
  });
  return out;
}

function extractJavaConfigLoaders(
  root: Node,
  filePath: string,
  javaEcosystem: "maven" | "gradle",
): ConfigLoaderRecord[] {
  const out: ConfigLoaderRecord[] = [];
  walkTreeNodes(root, (node) => {
    if (node.type === "annotation" || node.type === "marker_annotation") {
      const nameNode = node.childForFieldName("name");
      const annName = nameNode?.text ?? "";
      const simpleName = annName.includes(".") ? annName.split(".").pop()! : annName;
      if (simpleName === "ConfigurationProperties" || simpleName === "PropertySource") {
        const line = node.startPosition.row + 1;
        const target = findEnclosingBindingName(node);
        out.push({
          loader: `@${simpleName}`,
          ecosystem: javaEcosystem,
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      }
    }
  });
  return out;
}

function extractPythonConfigLoaders(root: Node, filePath: string): ConfigLoaderRecord[] {
  const out: ConfigLoaderRecord[] = [];
  let importsDotenv = false;
  let importsEnvironments = false;
  let importsDynaconf = false;

  walkTreeNodes(root, (node) => {
    const line = node.startPosition.row + 1;
    if (node.type === "import_from_statement" || node.type === "import_statement") {
      const txt = node.text;
      if (/\bdotenv\b/.test(txt)) importsDotenv = true;
      if (/\benvirons\b/.test(txt)) importsEnvironments = true;
      if (/\bdynaconf\b/.test(txt)) importsDynaconf = true;
      return;
    }
    if (node.type === "class_definition") {
      const superclasses = node.childForFieldName("superclasses");
      if (superclasses && /\bBaseSettings\b/.test(superclasses.text)) {
        const target = node.childForFieldName("name")?.text;
        out.push({
          loader: "pydantic-settings",
          ecosystem: "pypi",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      }
      return;
    }
    if (node.type === "call") {
      const callee = getCalleeText(node);
      if (callee === "Dynaconf" || callee.endsWith(".Dynaconf") || importsDynaconf && callee === "LazySettings") {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "dynaconf",
          ecosystem: "pypi",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      } else if (callee === "load_dotenv" || callee === "dotenv_values" || (importsDotenv && callee.endsWith(".load_dotenv"))) {
        out.push({
          loader: "python-dotenv",
          ecosystem: "pypi",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      } else if (callee === "Env" && importsEnvironments) {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "environs",
          ecosystem: "pypi",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      }
    }
  });
  return out;
}

function extractGoConfigLoaders(root: Node, filePath: string): ConfigLoaderRecord[] {
  const out: ConfigLoaderRecord[] = [];
  let importsCaarlosEnv = false;

  walkTreeNodes(root, (node) => {
    const line = node.startPosition.row + 1;
    if (node.type === "import_spec") {
      const txt = node.text;
      if (txt.includes("github.com/caarlos0/env")) {
        importsCaarlosEnv = true;
      }
      return;
    }
    if (node.type === "call_expression") {
      const callee = getCalleeText(node);
      if (/^(?:viper\.(?:New|AutomaticEnv|ReadInConfig|Unmarshal|BindEnv|SetEnvPrefix))$/.test(callee)) {
        const args = node.childForFieldName("arguments");
        const argTarget =
          callee === "viper.Unmarshal" && args && args.namedChildCount > 0
            ? args.namedChild(0)!.text.replace(/^&/, "").trim()
            : findEnclosingBindingName(node);
        out.push({
          loader: "viper",
          ecosystem: "go",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(argTarget ? { binding_target: argTarget } : {}),
        });
      } else if (/^envconfig\.(?:Process|MustProcess)$/.test(callee)) {
        const args = node.childForFieldName("arguments");
        const argTarget =
          args && args.namedChildCount > 1
            ? args.namedChild(1)!.text.replace(/^&/, "").trim()
            : findEnclosingBindingName(node);
        out.push({
          loader: "envconfig",
          ecosystem: "go",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(argTarget ? { binding_target: argTarget } : {}),
        });
      } else if (importsCaarlosEnv && /^env\.Parse(?:As|WithOptions)?$/.test(callee)) {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "caarlos0/env",
          ecosystem: "go",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      } else if (/^godotenv\.(?:Load|Overload)$/.test(callee)) {
        out.push({
          loader: "godotenv",
          ecosystem: "go",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      }
    }
  });
  return out;
}

function extractCSharpConfigLoaders(root: Node, filePath: string): ConfigLoaderRecord[] {
  const out: ConfigLoaderRecord[] = [];
  walkTreeNodes(root, (node) => {
    const line = node.startPosition.row + 1;
    if (node.type === "generic_name") {
      const id = node.namedChild(0)?.text;
      if (id === "IOptions" || id === "IOptionsSnapshot" || id === "IOptionsMonitor") {
        const typeArgs = node.namedChild(1);
        const typeTarget = typeArgs?.namedChild(0)?.text;
        out.push({
          loader: "IOptions",
          ecosystem: "nuget",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(typeTarget ? { binding_target: typeTarget } : {}),
        });
      }
      return;
    }
    if (node.type === "parameter") {
      const typeNode = node.childForFieldName("type");
      if (typeNode?.text === "IConfiguration") {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "IConfiguration",
          ecosystem: "nuget",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      }
      return;
    }
    if (node.type === "invocation_expression") {
      const callee = getCalleeText(node);
      if (/\.AddEnvironmentVariables$/.test(callee)) {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "IConfiguration",
          ecosystem: "nuget",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      } else if (/(?:DotNetEnv\.)?Env\.Load$/.test(callee)) {
        out.push({
          loader: "DotNetEnv",
          ecosystem: "nuget",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      }
    }
  });
  return out;
}

function extractPhpConfigLoaders(root: Node, filePath: string): ConfigLoaderRecord[] {
  const out: ConfigLoaderRecord[] = [];
  let usesVlucasDotenv = false;
  let usesSymfonyDotenv = false;

  walkTreeNodes(root, (node) => {
    const line = node.startPosition.row + 1;
    if (node.type === "namespace_use_declaration") {
      const txt = node.text;
      if (txt.includes("Dotenv\\Dotenv")) usesVlucasDotenv = true;
      if (txt.includes("Symfony\\Component\\Dotenv")) usesSymfonyDotenv = true;
      return;
    }
    if (node.type === "scoped_call_expression") {
      const txt = node.text;
      if (
        (usesVlucasDotenv || txt.includes("Dotenv\\Dotenv")) &&
        /Dotenv::create(?:Immutable|Mutable|UnsafeImmutable|UnsafeMutable)\b/.test(txt)
      ) {
        out.push({
          loader: "vlucas/phpdotenv",
          ecosystem: "composer",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      }
      return;
    }
    if (node.type === "member_call_expression") {
      if (usesSymfonyDotenv && /->load(?:Env|Overload)?\s*\(/.test(node.text)) {
        out.push({
          loader: "symfony/dotenv",
          ecosystem: "composer",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      }
    }
  });
  return out;
}

function extractRubyConfigLoaders(root: Node, filePath: string): ConfigLoaderRecord[] {
  const out: ConfigLoaderRecord[] = [];
  walkTreeNodes(root, (node) => {
    const line = node.startPosition.row + 1;
    if (node.type === "class") {
      const sup = node.childForFieldName("superclass")?.text ?? "";
      if (/\bAnyway::Config\b/.test(sup)) {
        const target = node.childForFieldName("name")?.text;
        out.push({
          loader: "anyway_config",
          ecosystem: "bundler",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      }
      return;
    }
    if (node.type === "call") {
      const txt = node.text;
      if (/^Rails\.application\.config_for\b/.test(txt)) {
        const args = node.childForFieldName("arguments")?.namedChild(0)?.text;
        const target = args ? args.replace(/^[:'"]|['"]$/g, "") : undefined;
        out.push({
          loader: "Rails.application.config_for",
          ecosystem: "bundler",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      } else if (/^Dotenv\.load\b/.test(txt)) {
        out.push({
          loader: "dotenv",
          ecosystem: "bundler",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      } else if (/^Figaro\.env\b/.test(txt)) {
        out.push({
          loader: "figaro",
          ecosystem: "bundler",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      }
    }
  });
  return out;
}

function extractJsTsConfigLoaders(root: Node, filePath: string): ConfigLoaderRecord[] {
  const out: ConfigLoaderRecord[] = [];
  const importedLoaders = new Map<string, string>();
  let usesT3Env = false;
  let usesEnvalid = false;
  let usesConvict = false;
  let usesNestConfig = false;
  let usesDotenv = false;

  walkTreeNodes(root, (node) => {
    const line = node.startPosition.row + 1;
    if (node.type === "import_statement") {
      const sourceNode = node.childForFieldName("source");
      const mod = sourceNode?.text.replace(/^['"]|['"]$/g, "") ?? "";
      if (mod === "dotenv/config") {
        out.push({
          loader: "dotenv",
          ecosystem: "npm",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      } else if (mod === "dotenv") {
        usesDotenv = true;
      } else if (mod.startsWith("@t3-oss/env")) {
        usesT3Env = true;
        importedLoaders.set("createEnv", "@t3-oss/env");
      } else if (mod === "envalid") {
        usesEnvalid = true;
        importedLoaders.set("cleanEnv", "envalid");
      } else if (mod === "convict") {
        usesConvict = true;
      } else if (mod === "@nestjs/config") {
        usesNestConfig = true;
      }
      return;
    }

    if (node.type === "call_expression") {
      const callee = getCalleeText(node);
      if (usesT3Env && callee === "createEnv") {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "@t3-oss/env",
          ecosystem: "npm",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      } else if (usesEnvalid && (callee === "cleanEnv" || callee.endsWith(".cleanEnv"))) {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "envalid",
          ecosystem: "npm",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      } else if (usesConvict && callee === "convict") {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "convict",
          ecosystem: "npm",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      } else if (usesNestConfig && callee === "ConfigModule.forRoot") {
        const target = findEnclosingBindingName(node);
        out.push({
          loader: "@nestjs/config",
          ecosystem: "npm",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
          ...(target ? { binding_target: target } : {}),
        });
      } else if (usesDotenv && callee.endsWith(".config")) {
        out.push({
          loader: "dotenv",
          ecosystem: "npm",
          file_path: filePath,
          start_line: line,
          detection_source: "code_pattern",
        });
      }
    }
  });
  return out;
}

export interface ExtractConfigLoadersAstOptions {
  packages?: PackageRecord[];
}

/**
 * Pure AST extractor for config & environment loaders across all 8 supported languages.
 * Never touches `.env*` files, comments, or arbitrary string literals.
 */
export function extractConfigLoadersFromAst(
  tree: Tree,
  filePath: string,
  language: SupportedLanguage,
  options: ExtractConfigLoadersAstOptions = {},
): ConfigLoaderRecord[] {
  if (isTestOrNonRuntimeCodePath(filePath)) {
    return [];
  }
  const root = tree.rootNode;
  switch (language) {
    case "rust":
      return extractRustConfigLoaders(root, filePath);
    case "java": {
      const hasGradle = options.packages?.some((p) => p.ecosystem === "gradle") ?? false;
      const hasMaven = options.packages?.some((p) => p.ecosystem === "maven") ?? false;
      const eco: "maven" | "gradle" = hasGradle && !hasMaven ? "gradle" : "maven";
      return extractJavaConfigLoaders(root, filePath, eco);
    }
    case "python":
      return extractPythonConfigLoaders(root, filePath);
    case "go":
      return extractGoConfigLoaders(root, filePath);
    case "c_sharp":
      return extractCSharpConfigLoaders(root, filePath);
    case "php":
      return extractPhpConfigLoaders(root, filePath);
    case "ruby":
      return extractRubyConfigLoaders(root, filePath);
    case "typescript":
    case "tsx":
    case "javascript":
      return extractJsTsConfigLoaders(root, filePath);
    default:
      return [];
  }
}

export interface ExtractConfigLoadersOptions {
  lockfileDependencies: Engine2DependencyRecord[];
  files: WalkedFile[];
  readSource: (relPath: string) => string;
  packages?: PackageRecord[];
  preExtractedCodeLoaders?: ConfigLoaderRecord[];
  codeParser?: CodeParser;
}

const EXT_TO_LANG: Record<string, SupportedLanguage> = {
  ".ts": "typescript",
  ".mts": "typescript",
  ".cts": "typescript",
  ".tsx": "tsx",
  ".js": "javascript",
  ".jsx": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".py": "python",
  ".go": "go",
  ".java": "java",
  ".php": "php",
  ".rb": "ruby",
  ".cs": "c_sharp",
  ".rs": "rust",
};

/**
 * Extracts config & environment loader inventory (`config_loaders[]`) from direct
 * manifest/lockfile dependencies and AST code patterns across all 8 languages.
 */
export async function extractConfigLoaders(
  options: ExtractConfigLoadersOptions,
): Promise<ConfigLoaderRecord[]> {
  const records: ConfigLoaderRecord[] = [];

  // 1. Dependency-based detections (direct dependencies only, attributed to manifest file)
  for (const dep of options.lockfileDependencies) {
    if (!dep.is_direct) continue;
    const loader = matchDependencyLoader(dep);
    if (!loader) continue;
    const loc = findManifestLocationForDep(dep, options.files, options.readSource);
    if (!loc) continue;
    records.push({
      loader,
      ecosystem: dep.ecosystem,
      file_path: loc.file_path,
      start_line: loc.start_line,
      detection_source: "dependency",
    });
  }

  // 1b. Fallback manifest scan for Cargo.toml and Gemfile when Cargo.lock / Gemfile.lock is absent
  const seenDepLoaders = new Set(
    records
      .filter((r) => r.detection_source === "dependency")
      .map((r) => `${r.ecosystem}\0${r.loader}`),
  );
  for (const f of options.files) {
    if (f.isEnvFile || f.skipParse || f.nonRuntime) continue;
    const base = path.posix.basename(f.path);
    if (base === "Cargo.toml") {
      let src = "";
      try {
        src = options.readSource(f.path);
      } catch {
        continue;
      }
      const lines = src.split(/\r?\n/);
      let inDeps = false;
      for (let i = 0; i < lines.length; i++) {
        const raw = (lines[i] ?? "").replace(/#.*$/, "").trim();
        if (!raw) continue;
        if (raw.startsWith("[")) {
          inDeps = /^\[(?:workspace\.)?dependencies(?:\.[^\]]+)?\]$/i.test(raw);
          continue;
        }
        if (!inDeps) continue;
        const eq = raw.match(/^([a-z0-9_-]+)\s*=/i);
        if (!eq?.[1]) continue;
        const crate = eq[1].toLowerCase();
        const loader = matchDependencyLoader({
          name: crate,
          version: "*",
          ecosystem: "cargo",
          is_direct: true,
        });
        if (loader && !seenDepLoaders.has(`cargo\0${loader}`)) {
          records.push({
            loader,
            ecosystem: "cargo",
            file_path: f.path,
            start_line: i + 1,
            detection_source: "dependency",
          });
        }
      }
    } else if (base === "Gemfile") {
      let src = "";
      try {
        src = options.readSource(f.path);
      } catch {
        continue;
      }
      const lines = src.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const raw = (lines[i] ?? "").replace(/#.*$/, "").trim();
        if (!raw) continue;
        const m = raw.match(/^gem\s+["']([^"']+)["']/);
        if (!m?.[1]) continue;
        const gemName = m[1].toLowerCase();
        const loader = matchDependencyLoader({
          name: gemName,
          version: "*",
          ecosystem: "bundler",
          is_direct: true,
        });
        if (loader && !seenDepLoaders.has(`bundler\0${loader}`)) {
          records.push({
            loader,
            ecosystem: "bundler",
            file_path: f.path,
            start_line: i + 1,
            detection_source: "dependency",
          });
        }
      }
    } else if (base === "package.json") {
      let src = "";
      try {
        src = options.readSource(f.path);
      } catch {
        continue;
      }
      let parsedPkg: { dependencies?: Record<string, unknown> } | null = null;
      try {
        parsedPkg = JSON.parse(src) as { dependencies?: Record<string, unknown> };
      } catch {
        continue;
      }
      const depNames = Object.keys(parsedPkg?.dependencies ?? {}).sort(utf8Compare);
      const lines = src.split(/\r?\n/);
      for (const pkgName of depNames) {
        const loader = matchDependencyLoader({
          name: pkgName,
          version: "*",
          ecosystem: "npm",
          is_direct: true,
        });
        if (!loader || seenDepLoaders.has(`npm\0${loader}`)) continue;
        let lineNum = 1;
        for (let i = 0; i < lines.length; i++) {
          if ((lines[i] ?? "").includes(`"${pkgName}"`)) {
            lineNum = i + 1;
            break;
          }
        }
        seenDepLoaders.add(`npm\0${loader}`);
        records.push({
          loader,
          ecosystem: "npm",
          file_path: f.path,
          start_line: lineNum,
          detection_source: "dependency",
        });
      }
    }
  }

  // 2. AST-based code pattern detections (pre-extracted during compiler pass, or parsed if codeParser supplied)
  if (options.preExtractedCodeLoaders) {
    records.push(...options.preExtractedCodeLoaders);
  } else if (options.codeParser) {
    for (const f of options.files) {
      if (f.isEnvFile || f.skipParse || f.nonRuntime) continue;
      if (isTestOrNonRuntimeCodePath(f.path)) continue;
      const ext = path.extname(f.path).toLowerCase();
      const lang = EXT_TO_LANG[ext];
      if (!lang) continue;
      let source = "";
      try {
        source = options.readSource(f.path);
      } catch {
        continue;
      }
      const extracted = await options.codeParser.withParsedAst(source, lang, (parsed) =>
        extractConfigLoadersFromAst(parsed.tree, f.path, lang, {
          packages: options.packages,
        }),
      );
      records.push(...extracted);
    }
  }

  // Deduplicate and sort deterministically in UTF-8 byte order
  const dedup = new Map<string, ConfigLoaderRecord>();
  for (const r of records) {
    const key = [
      r.ecosystem,
      r.loader,
      r.detection_source,
      r.file_path,
      String(r.start_line),
      r.binding_target ?? "",
    ].join("\0");
    if (!dedup.has(key)) {
      dedup.set(key, r);
    }
  }

  return [...dedup.values()].sort(
    (a, b) =>
      utf8Compare(a.ecosystem, b.ecosystem) ||
      utf8Compare(a.loader, b.loader) ||
      utf8Compare(a.file_path, b.file_path) ||
      a.start_line - b.start_line ||
      utf8Compare(a.detection_source, b.detection_source) ||
      utf8Compare(a.binding_target ?? "", b.binding_target ?? ""),
  );
}
