import fs from "node:fs";
import path from "node:path";
import type { Node } from "web-tree-sitter";
import YAML from "yaml";
import type { WorkspaceJail } from "../jail.js";
import type { CodeParser } from "../parser.js";
import type { WorkspaceGraph } from "../resolver.js";
import { normalizeLF, sortUtf8, utf8Compare } from "../utils/determinism.js";
import { extractEnvKeysFromBuffer } from "../walker.js";
import { buildAstSkeleton, type FileParseResult } from "./symbols.js";

export interface EnvVarSource {
  file_path: string;
  kind: "dotenv" | "code";
  start_line?: number;
}

export interface EnvVarRecord {
  name: string;
  sources: EnvVarSource[];
}

export interface DynamicEnvLookup {
  file_path: string;
  expression: string;
  enclosing_symbol_id: string | null;
  start_line: number;
  start_col: number;
}

export interface DockerComposeService {
  name: string;
  image: string | null;
  build: string | null;
  ports: string[];
  privileged: boolean;
  user: string | null;
  env_keys: string[];
  file_path: string;
}

export interface GithubWorkflowJob {
  id: string;
  runs_on: string[];
  uses_actions: string[];
  permissions: Record<string, string> | string | null;
  env_keys: string[];
}

export interface GithubWorkflowConfig {
  name: string | null;
  file_path: string;
  triggers: string[];
  permissions: Record<string, string> | string | null;
  jobs: GithubWorkflowJob[];
}

export interface K8sContainerSpec {
  name: string;
  image: string | null;
  privileged: boolean | null;
  run_as_non_root: boolean | null;
  run_as_user: number | null;
  ports: number[];
  env_keys: string[];
}

export interface K8sManifestConfig {
  api_version: string;
  kind: string;
  name: string | null;
  namespace: string | null;
  file_path: string;
  containers: K8sContainerSpec[];
}

export interface DockerfileStage {
  image: string;
  alias: string | null;
  line: number;
}

export interface DockerfileUserDirective {
  user: string;
  line: number;
}

export interface DockerfileConfig {
  file_path: string;
  stages: DockerfileStage[];
  users: DockerfileUserDirective[];
  exposed_ports: string[];
  env_keys: string[];
  arg_keys: string[];
}

export interface LockfileDependency {
  id: string;
  name: string;
  version: string;
  ecosystem: "npm" | "pypi" | "go";
  lockfile: string;
}

export interface EnvAndConfigsResult {
  env_vars: EnvVarRecord[];
  env_vars_dynamic: DynamicEnvLookup[];
  docker_compose_services: DockerComposeService[];
  github_workflows: GithubWorkflowConfig[];
  k8s_manifests: K8sManifestConfig[];
  dockerfiles: DockerfileConfig[];
  dependencies: LockfileDependency[];
}

function unquoteStaticString(node: Node): string | null {
  if (node.type === "string") {
    let hasPyStart = false;
    let hasInterpolation = false;
    let content = "";
    for (const child of node.children) {
      if (!child) continue;
      if (child.type === "string_start") hasPyStart = true;
      else if (child.type === "interpolation") hasInterpolation = true;
      else if (child.type === "string_content") content += child.text;
    }
    if (hasInterpolation) return null;
    if (hasPyStart) return content;
  }
  if (
    node.type === "string" ||
    node.type === "interpreted_string_literal" ||
    node.type === "raw_string_literal"
  ) {
    const t = node.text;
    if (t.length >= 2) {
      const a = t[0];
      const b = t[t.length - 1];
      if ((a === '"' && b === '"') || (a === "'" && b === "'") || (a === "`" && b === "`")) {
        return t.slice(1, -1);
      }
    }
  }
  return null;
}

function isProcessOrImportMetaEnv(node: Node): boolean {
  if (node.type !== "member_expression") return false;
  const obj = node.childForFieldName("object");
  const prop = node.childForFieldName("property");
  if (!obj || !prop || prop.text !== "env") return false;
  if (obj.type === "identifier" && obj.text === "process") return true;
  if (
    obj.type === "member_expression" &&
    obj.childForFieldName("object")?.text === "import" &&
    obj.childForFieldName("property")?.text === "meta"
  ) {
    return true;
  }
  if (obj.type === "meta_property" && obj.text === "import.meta") {
    return true;
  }
  return false;
}

function findEnclosingSymbol(pf: FileParseResult, line: number): string | null {
  let best: string | null = null;
  let bestSpan = Number.POSITIVE_INFINITY;
  for (const sym of pf.symbols) {
    if (line >= sym.start_line && line <= sym.end_line) {
      const span = sym.end_line - sym.start_line;
      if (span < bestSpan) {
        bestSpan = span;
        best = sym.symbol_id;
      }
    }
  }
  return best;
}

/**
 * Lightweight line/token parser for `Dockerfile` (`FROM`, `USER`, `EXPOSE`, plus key-only `ENV`/`ARG`).
 */
export function parseDockerfile(
  filePath: string,
  content: string,
): DockerfileConfig {
  const normalized = normalizeLF(content);
  const rawLines = normalized.split("\n");

  const logicalLines: Array<{ text: string; startLine: number }> = [];
  let accum = "";
  let accumLine = 1;

  for (let i = 0; i < rawLines.length; i++) {
    const raw = rawLines[i]!;
    const trimmedStart = raw.trimStart();
    if (accum === "" && (trimmedStart.length === 0 || trimmedStart.startsWith("#"))) {
      continue;
    }
    if (accum === "") {
      accumLine = i + 1;
    }
    // Inside a continuation, comment lines are ignored per Dockerfile spec
    if (accum !== "" && trimmedStart.startsWith("#")) {
      continue;
    }
    const trimmedEnd = raw.trimEnd();
    if (trimmedEnd.endsWith("\\")) {
      accum += trimmedEnd.slice(0, -1) + " ";
    } else {
      accum += trimmedEnd;
      logicalLines.push({ text: accum.trim(), startLine: accumLine });
      accum = "";
    }
  }
  if (accum.trim().length > 0) {
    logicalLines.push({ text: accum.trim(), startLine: accumLine });
  }

  const stages: DockerfileStage[] = [];
  const users: DockerfileUserDirective[] = [];
  const exposedPorts = new Set<string>();
  const envKeys = new Set<string>();
  const argKeys = new Set<string>();

  for (const entry of logicalLines) {
    const tokens = entry.text.split(/\s+/).filter(Boolean);
    const instr = tokens[0]?.toUpperCase();
    if (!instr) continue;

    if (instr === "FROM") {
      // Skip flags like `--platform=...`
      const args = tokens.slice(1).filter((t) => !t.startsWith("--"));
      const image = args[0];
      if (image) {
        let alias: string | null = null;
        if (args[1]?.toUpperCase() === "AS" && args[2]) {
          alias = args[2];
        }
        stages.push({ image, alias, line: entry.startLine });
      }
    } else if (instr === "USER") {
      const userVal = tokens[1];
      if (userVal) {
        users.push({ user: userVal, line: entry.startLine });
      }
    } else if (instr === "EXPOSE") {
      for (const portTok of tokens.slice(1)) {
        exposedPorts.add(portTok);
      }
    } else if (instr === "ENV") {
      // Extract ONLY keys (never values!): supports both `ENV K=V K2=V2` and legacy `ENV K V`
      const rest = entry.text.slice(tokens[0]!.length).trim();
      if (rest.includes("=")) {
        const keyParts = extractKeyEqualsTokens(rest);
        for (const k of keyParts) envKeys.add(k);
      } else {
        const key = tokens[1];
        if (key) envKeys.add(key);
      }
    } else if (instr === "ARG") {
      for (const tok of tokens.slice(1)) {
        const eqIdx = tok.indexOf("=");
        const key = eqIdx > 0 ? tok.slice(0, eqIdx) : tok;
        if (key) argKeys.add(key);
      }
    }
  }

  return {
    file_path: filePath,
    stages,
    users,
    exposed_ports: sortUtf8([...exposedPorts]),
    env_keys: sortUtf8([...envKeys]),
    arg_keys: sortUtf8([...argKeys]),
  };
}

function extractKeyEqualsTokens(rest: string): string[] {
  const keys: string[] = [];
  let i = 0;
  const n = rest.length;
  while (i < n) {
    while (i < n && (rest[i] === " " || rest[i] === "\t")) i++;
    const keyStart = i;
    while (i < n && rest[i] !== "=" && rest[i] !== " " && rest[i] !== "\t") i++;
    const key = rest.slice(keyStart, i);
    if (i < n && rest[i] === "=") {
      if (key.length > 0) keys.push(key);
      i++; // skip '='
      // Skip value (respecting quotes) without storing it
      let inQuote: string | null = null;
      while (i < n) {
        const ch = rest[i]!;
        if (inQuote) {
          if (ch === "\\" && i + 1 < n) {
            i += 2;
            continue;
          }
          if (ch === inQuote) inQuote = null;
          i++;
        } else {
          if (ch === '"' || ch === "'") {
            inQuote = ch;
            i++;
          } else if (ch === " " || ch === "\t") {
            break;
          } else {
            i++;
          }
        }
      }
    } else {
      while (i < n && rest[i] !== " " && rest[i] !== "\t") i++;
    }
  }
  return keys;
}

function extractYamlEnvKeys(envVal: unknown): string[] {
  const keys = new Set<string>();
  if (Array.isArray(envVal)) {
    for (const item of envVal) {
      if (typeof item === "string") {
        const eqIdx = item.indexOf("=");
        const k = (eqIdx >= 0 ? item.slice(0, eqIdx) : item).trim();
        if (k) keys.add(k);
      } else if (item && typeof item === "object" && "name" in item) {
        const name = (item as { name?: unknown }).name;
        if (typeof name === "string" && name.trim().length > 0) {
          keys.add(name.trim());
        }
      }
    }
  } else if (envVal && typeof envVal === "object") {
    for (const k of Object.keys(envVal as Record<string, unknown>)) {
      if (k.trim().length > 0) keys.add(k.trim());
    }
  }
  return sortUtf8([...keys]);
}

function parseDockerComposeYaml(
  filePath: string,
  doc: Record<string, unknown>,
): DockerComposeService[] {
  const servicesObj = doc["services"];
  if (!servicesObj || typeof servicesObj !== "object" || Array.isArray(servicesObj)) {
    return [];
  }

  const services: DockerComposeService[] = [];
  for (const [svcName, rawSvc] of Object.entries(servicesObj as Record<string, unknown>)) {
    if (!rawSvc || typeof rawSvc !== "object" || Array.isArray(rawSvc)) continue;
    const svc = rawSvc as Record<string, unknown>;

    const image = typeof svc["image"] === "string" ? svc["image"] : null;
    let build: string | null = null;
    if (typeof svc["build"] === "string") {
      build = svc["build"];
    } else if (svc["build"] && typeof svc["build"] === "object") {
      const ctx = (svc["build"] as Record<string, unknown>)["context"];
      if (typeof ctx === "string") build = ctx;
    }

    const ports: string[] = [];
    if (Array.isArray(svc["ports"])) {
      for (const p of svc["ports"]) {
        if (typeof p === "string" || typeof p === "number") {
          ports.push(String(p));
        } else if (p && typeof p === "object") {
          const pr = p as Record<string, unknown>;
          const pub = pr["published"] !== undefined ? String(pr["published"]) : "";
          const tgt = pr["target"] !== undefined ? String(pr["target"]) : "";
          if (pub || tgt) ports.push(pub ? `${pub}:${tgt}` : tgt);
        }
      }
    }

    services.push({
      name: svcName,
      image,
      build,
      ports: sortUtf8([...new Set(ports)]),
      privileged: svc["privileged"] === true,
      user:
        typeof svc["user"] === "string" || typeof svc["user"] === "number"
          ? String(svc["user"])
          : null,
      env_keys: extractYamlEnvKeys(svc["environment"]),
      file_path: filePath,
    });
  }

  services.sort((a, b) => utf8Compare(a.name, b.name));
  return services;
}

function normalizePermissions(
  raw: unknown,
): Record<string, string> | string | null {
  if (typeof raw === "string") return raw;
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const out: Record<string, string> = {};
    for (const k of sortUtf8(Object.keys(raw as Record<string, unknown>))) {
      const v = (raw as Record<string, unknown>)[k];
      if (typeof v === "string") out[k] = v;
    }
    return out;
  }
  return null;
}

function parseGithubWorkflowYaml(
  filePath: string,
  doc: Record<string, unknown>,
): GithubWorkflowConfig | null {
  const jobsRaw = doc["jobs"];
  if (!jobsRaw || typeof jobsRaw !== "object" || Array.isArray(jobsRaw)) {
    return null;
  }

  const triggers: string[] = [];
  const onVal = doc["on"] ?? doc["true"]; // YAML 1.1 quirk safeguard
  if (typeof onVal === "string") {
    triggers.push(onVal);
  } else if (Array.isArray(onVal)) {
    for (const item of onVal) {
      if (typeof item === "string") triggers.push(item);
    }
  } else if (onVal && typeof onVal === "object") {
    triggers.push(...Object.keys(onVal as Record<string, unknown>));
  }

  const jobs: GithubWorkflowJob[] = [];
  for (const [jobId, rawJob] of Object.entries(jobsRaw as Record<string, unknown>)) {
    if (!rawJob || typeof rawJob !== "object" || Array.isArray(rawJob)) continue;
    const job = rawJob as Record<string, unknown>;

    const runsOn: string[] = [];
    if (typeof job["runs-on"] === "string") {
      runsOn.push(job["runs-on"]);
    } else if (Array.isArray(job["runs-on"])) {
      for (const r of job["runs-on"]) {
        if (typeof r === "string") runsOn.push(r);
      }
    }

    const usesActions = new Set<string>();
    const jobEnvKeys = new Set<string>(extractYamlEnvKeys(job["env"]));
    if (typeof job["uses"] === "string") {
      usesActions.add(job["uses"]);
    }
    if (Array.isArray(job["steps"])) {
      for (const step of job["steps"]) {
        if (!step || typeof step !== "object") continue;
        const st = step as Record<string, unknown>;
        if (typeof st["uses"] === "string") usesActions.add(st["uses"]);
        for (const k of extractYamlEnvKeys(st["env"])) jobEnvKeys.add(k);
      }
    }

    jobs.push({
      id: jobId,
      runs_on: sortUtf8([...new Set(runsOn)]),
      uses_actions: sortUtf8([...usesActions]),
      permissions: normalizePermissions(job["permissions"]),
      env_keys: sortUtf8([...jobEnvKeys]),
    });
  }

  jobs.sort((a, b) => utf8Compare(a.id, b.id));
  return {
    name: typeof doc["name"] === "string" ? doc["name"] : null,
    file_path: filePath,
    triggers: sortUtf8([...new Set(triggers)]),
    permissions: normalizePermissions(doc["permissions"]),
    jobs,
  };
}

function extractK8sPodSpec(doc: Record<string, unknown>): Record<string, unknown> | null {
  const spec = doc["spec"] as Record<string, unknown> | undefined;
  if (!spec || typeof spec !== "object") return null;

  // Pod directly
  if (Array.isArray(spec["containers"])) return spec;

  // Deployment / StatefulSet / DaemonSet / ReplicaSet / Job: spec.template.spec
  const tmpl = spec["template"] as Record<string, unknown> | undefined;
  if (tmpl?.["spec"] && typeof tmpl["spec"] === "object") {
    return tmpl["spec"] as Record<string, unknown>;
  }

  // CronJob: spec.jobTemplate.spec.template.spec
  const jobTmpl = spec["jobTemplate"] as Record<string, unknown> | undefined;
  const jtSpec = jobTmpl?.["spec"] as Record<string, unknown> | undefined;
  const jtTmpl = jtSpec?.["template"] as Record<string, unknown> | undefined;
  if (jtTmpl?.["spec"] && typeof jtTmpl["spec"] === "object") {
    return jtTmpl["spec"] as Record<string, unknown>;
  }

  return null;
}

function parseK8sManifestDoc(
  filePath: string,
  doc: Record<string, unknown>,
): K8sManifestConfig | null {
  const apiVersion = doc["apiVersion"];
  const kind = doc["kind"];
  if (typeof apiVersion !== "string" || typeof kind !== "string") {
    return null;
  }

  const metadata = (doc["metadata"] ?? {}) as Record<string, unknown>;
  const name = typeof metadata["name"] === "string" ? metadata["name"] : null;
  const namespace =
    typeof metadata["namespace"] === "string" ? metadata["namespace"] : null;

  const containers: K8sContainerSpec[] = [];
  const podSpec = extractK8sPodSpec(doc);
  if (podSpec) {
    const podSecCtx = (podSpec["securityContext"] ?? {}) as Record<string, unknown>;
    const rawContainers = [
      ...(Array.isArray(podSpec["initContainers"]) ? podSpec["initContainers"] : []),
      ...(Array.isArray(podSpec["containers"]) ? podSpec["containers"] : []),
    ];
    for (const rawC of rawContainers) {
      if (!rawC || typeof rawC !== "object") continue;
      const c = rawC as Record<string, unknown>;
      const secCtx = (c["securityContext"] ?? {}) as Record<string, unknown>;
      const ports: number[] = [];
      if (Array.isArray(c["ports"])) {
        for (const p of c["ports"]) {
          if (p && typeof p === "object" && typeof (p as Record<string, unknown>)["containerPort"] === "number") {
            ports.push((p as Record<string, unknown>)["containerPort"] as number);
          }
        }
      }

      const privileged =
        typeof secCtx["privileged"] === "boolean" ? secCtx["privileged"] : null;
      const runAsNonRoot =
        typeof secCtx["runAsNonRoot"] === "boolean"
          ? secCtx["runAsNonRoot"]
          : typeof podSecCtx["runAsNonRoot"] === "boolean"
            ? podSecCtx["runAsNonRoot"]
            : null;
      const runAsUser =
        typeof secCtx["runAsUser"] === "number"
          ? secCtx["runAsUser"]
          : typeof podSecCtx["runAsUser"] === "number"
            ? podSecCtx["runAsUser"]
            : null;

      containers.push({
        name: typeof c["name"] === "string" ? c["name"] : "unnamed",
        image: typeof c["image"] === "string" ? c["image"] : null,
        privileged,
        run_as_non_root: runAsNonRoot,
        run_as_user: runAsUser,
        ports: [...new Set(ports)].sort((a, b) => a - b),
        env_keys: extractYamlEnvKeys(c["env"]),
      });
    }
  }

  containers.sort((a, b) => utf8Compare(a.name, b.name));
  return {
    api_version: apiVersion,
    kind,
    name,
    namespace,
    file_path: filePath,
    containers,
  };
}

export interface DetailedNpmLockEntry {
  name: string;
  version: string;
  isTopLevel: boolean;
  nestedUnder?: string;
}

/**
 * Parses `package-lock.json` (v1/v2/v3) preserving nesting topology so callers
 * can accurately distinguish root `node_modules/<name>` direct entries from
 * nested `.../node_modules/<parent>/node_modules/<name>` copies.
 */
export function parsePackageLockDetailed(
  content: string,
): DetailedNpmLockEntry[] {
  const entries: DetailedNpmLockEntry[] = [];
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(normalizeLF(content)) as Record<string, unknown>;
  } catch {
    return [];
  }

  const packages = parsed["packages"];
  if (packages && typeof packages === "object" && !Array.isArray(packages)) {
    const marker = "node_modules/";
    for (const [pkgKey, rawInfo] of Object.entries(packages as Record<string, unknown>)) {
      if (pkgKey === "" || !rawInfo || typeof rawInfo !== "object") continue;
      const info = rawInfo as Record<string, unknown>;
      const version = info["version"];
      if (typeof version !== "string" || version.length === 0) continue;

      const lastIdx = pkgKey.lastIndexOf(marker);
      const tailName = lastIdx >= 0 ? pkgKey.slice(lastIdx + marker.length) : null;
      const explicitName =
        typeof info["name"] === "string" && info["name"].length > 0
          ? info["name"]
          : null;
      const name = explicitName ?? tailName;
      if (!name) continue;

      if (lastIdx === 0) {
        // Exactly `node_modules/<name>` (including `node_modules/@scope/name`)
        entries.push({ name, version, isTopLevel: true });
      } else if (lastIdx > 0) {
        // Contains a prefix before the final `node_modules/`
        const before = pkgKey.slice(0, lastIdx).replace(/\/+$/, "");
        const prevIdx = before.lastIndexOf(marker);
        if (prevIdx >= 0) {
          const parentPkg = before.slice(prevIdx + marker.length);
          entries.push({
            name,
            version,
            isTopLevel: false,
            nestedUnder: parentPkg,
          });
        } else {
          // Workspace-local `packages/<ws>/node_modules/<name>` (not nested under a package)
          entries.push({ name, version, isTopLevel: true });
        }
      } else {
        // Workspace self entry without `node_modules/`
        entries.push({ name, version, isTopLevel: false });
      }
    }
  } else if (
    parsed["dependencies"] &&
    typeof parsed["dependencies"] === "object" &&
    !Array.isArray(parsed["dependencies"])
  ) {
    const visitV1 = (
      tree: Record<string, unknown>,
      parentName: string | undefined,
    ): void => {
      for (const [name, rawInfo] of Object.entries(tree)) {
        if (!rawInfo || typeof rawInfo !== "object") continue;
        const info = rawInfo as Record<string, unknown>;
        if (typeof info["version"] === "string" && info["version"].length > 0) {
          entries.push({
            name,
            version: info["version"],
            isTopLevel: parentName === undefined,
            ...(parentName !== undefined ? { nestedUnder: parentName } : {}),
          });
        }
        if (info["dependencies"] && typeof info["dependencies"] === "object") {
          visitV1(info["dependencies"] as Record<string, unknown>, name);
        }
      }
    };
    visitV1(parsed["dependencies"] as Record<string, unknown>, undefined);
  }

  return entries;
}

/**
 * Parses `package-lock.json` (v1/v2/v3) into exact `name@version` records.
 */
export function parsePackageLockJson(
  lockfilePath: string,
  content: string,
): LockfileDependency[] {
  const deps = new Map<string, LockfileDependency>();
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(normalizeLF(content)) as Record<string, unknown>;
  } catch {
    return [];
  }

  const packages = parsed["packages"];
  if (packages && typeof packages === "object" && !Array.isArray(packages)) {
    for (const [pkgKey, rawInfo] of Object.entries(packages as Record<string, unknown>)) {
      if (pkgKey === "" || !rawInfo || typeof rawInfo !== "object") continue;
      const info = rawInfo as Record<string, unknown>;
      const version = info["version"];
      if (typeof version !== "string" || version.length === 0) continue;

      let name = typeof info["name"] === "string" ? info["name"] : null;
      if (!name) {
        const marker = "node_modules/";
        const idx = pkgKey.lastIndexOf(marker);
        if (idx >= 0) {
          name = pkgKey.slice(idx + marker.length);
        }
      }
      if (!name) continue;
      const id = `${name}@${version}`;
      deps.set(id, { id, name, version, ecosystem: "npm", lockfile: lockfilePath });
    }
  } else if (
    parsed["dependencies"] &&
    typeof parsed["dependencies"] === "object" &&
    !Array.isArray(parsed["dependencies"])
  ) {
    const visitV1 = (tree: Record<string, unknown>): void => {
      for (const [name, rawInfo] of Object.entries(tree)) {
        if (!rawInfo || typeof rawInfo !== "object") continue;
        const info = rawInfo as Record<string, unknown>;
        if (typeof info["version"] === "string" && info["version"].length > 0) {
          const id = `${name}@${info["version"]}`;
          deps.set(id, {
            id,
            name,
            version: info["version"],
            ecosystem: "npm",
            lockfile: lockfilePath,
          });
        }
        if (info["dependencies"] && typeof info["dependencies"] === "object") {
          visitV1(info["dependencies"] as Record<string, unknown>);
        }
      }
    };
    visitV1(parsed["dependencies"] as Record<string, unknown>);
  }

  return [...deps.values()].sort((a, b) => utf8Compare(a.id, b.id));
}

/**
 * Parses `pnpm-lock.yaml` (v6/v9) via `yaml` into exact `name@version` records.
 */
export function parsePnpmLockYaml(
  lockfilePath: string,
  content: string,
): LockfileDependency[] {
  const deps = new Map<string, LockfileDependency>();
  let parsed: unknown;
  try {
    parsed = YAML.parse(normalizeLF(content));
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];
  const doc = parsed as Record<string, unknown>;
  const packages = doc["packages"] ?? doc["snapshots"];
  if (!packages || typeof packages !== "object" || Array.isArray(packages)) {
    return [];
  }

  for (const rawKey of Object.keys(packages as Record<string, unknown>)) {
    // Examples: `/zod@3.24.0`, `zod@3.24.0`, `/@types/node@22.15.0(peer@1.0.0)`, `@scope/pkg@1.2.3`
    let key = rawKey.startsWith("/") ? rawKey.slice(1) : rawKey;
    const parenIdx = key.indexOf("(");
    if (parenIdx > 0) {
      key = key.slice(0, parenIdx);
    }
    const atIdx = key.lastIndexOf("@");
    if (atIdx <= 0 || atIdx === key.length - 1) continue;
    const name = key.slice(0, atIdx);
    const version = key.slice(atIdx + 1);
    const id = `${name}@${version}`;
    deps.set(id, { id, name, version, ecosystem: "npm", lockfile: lockfilePath });
  }

  return [...deps.values()].sort((a, b) => utf8Compare(a.id, b.id));
}

/**
 * Parses `uv.lock` `[[package]]` entries into exact `name@version` records.
 */
export function parseUvLock(
  lockfilePath: string,
  content: string,
): LockfileDependency[] {
  const deps = new Map<string, LockfileDependency>();
  const lines = normalizeLF(content).split("\n");

  let inPackage = false;
  let curName: string | null = null;
  let curVersion: string | null = null;

  const flush = (): void => {
    if (curName && curVersion) {
      const id = `${curName}@${curVersion}`;
      deps.set(id, {
        id,
        name: curName,
        version: curVersion,
        ecosystem: "pypi",
        lockfile: lockfilePath,
      });
    }
    curName = null;
    curVersion = null;
  };

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    if (trimmed === "[[package]]") {
      flush();
      inPackage = true;
      continue;
    }
    if (trimmed.startsWith("[")) {
      flush();
      inPackage = false;
      continue;
    }
    if (!inPackage) continue;

    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    let val = trimmed.slice(eqIdx + 1).trim();
    if (
      val.length >= 2 &&
      ((val.startsWith('"') && val.endsWith('"')) ||
        (val.startsWith("'") && val.endsWith("'")))
    ) {
      val = val.slice(1, -1);
    }

    if (key === "name") curName = val;
    else if (key === "version") curVersion = val;
  }
  flush();

  return [...deps.values()].sort((a, b) => utf8Compare(a.id, b.id));
}

/**
 * Parses `go.sum` into deduplicated exact `module@version` records.
 */
export function parseGoSum(
  lockfilePath: string,
  content: string,
): LockfileDependency[] {
  const deps = new Map<string, LockfileDependency>();
  const lines = normalizeLF(content).split("\n");

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 2) continue;
    const name = parts[0]!;
    let version = parts[1]!;
    if (version.endsWith("/go.mod")) {
      version = version.slice(0, -"/go.mod".length);
    }
    const id = `${name}@${version}`;
    deps.set(id, { id, name, version, ecosystem: "go", lockfile: lockfilePath });
  }

  return [...deps.values()].sort((a, b) => utf8Compare(a.id, b.id));
}

function isDockerfileName(basename: string): boolean {
  const lower = basename.toLowerCase();
  return (
    lower === "dockerfile" ||
    lower.startsWith("dockerfile.") ||
    lower.endsWith(".dockerfile")
  );
}

function isDockerComposeName(basename: string): boolean {
  const lower = basename.toLowerCase();
  return (
    (lower.startsWith("docker-compose") || lower.startsWith("compose")) &&
    (lower.endsWith(".yml") || lower.endsWith(".yaml"))
  );
}

function isGithubWorkflowPath(relPosix: string): boolean {
  return (
    relPosix.startsWith(".github/workflows/") &&
    (relPosix.endsWith(".yml") || relPosix.endsWith(".yaml"))
  );
}

export interface ExtractEnvAndConfigsOptions {
  readSource?: (relPath: string) => string;
  preExtractedJsTsEnv?: {
    filesProcessed: ReadonlySet<string>;
    envOccurrences: Array<{ name: string; source: EnvVarSource }>;
    dynamicLookups: DynamicEnvLookup[];
  };
}

/**
 * Extracts JS/TS `process.env` / `import.meta.env` static and dynamic lookups from an AST root
 * in a single cursor pass (zero regex on source code).
 */
export function extractJsTsEnvLookupsFromRoot(
  root: Node,
  normSrc: string,
  pf: FileParseResult,
  addOccurrence: (keyName: string, source: EnvVarSource) => void,
  dynamicLookups: DynamicEnvLookup[],
): void {
  const cursor = root.walk();
  try {
    let visiting = true;
    while (visiting) {
      const node = cursor.currentNode;
      if (node.type === "member_expression") {
        const obj = node.childForFieldName("object");
        const prop = node.childForFieldName("property");
        if (obj && prop && isProcessOrImportMetaEnv(obj)) {
          addOccurrence(prop.text, {
            file_path: pf.path,
            kind: "code",
            start_line: node.startPosition.row + 1,
          });
        }
      } else if (node.type === "subscript_expression") {
        const obj = node.childForFieldName("object");
        const index = node.childForFieldName("index");
        if (obj && index && isProcessOrImportMetaEnv(obj)) {
          const staticKey = unquoteStaticString(index);
          if (staticKey !== null) {
            addOccurrence(staticKey, {
              file_path: pf.path,
              kind: "code",
              start_line: node.startPosition.row + 1,
            });
          } else {
            const line = node.startPosition.row + 1;
            dynamicLookups.push({
              file_path: pf.path,
              expression: buildAstSkeleton(node, normSrc),
              enclosing_symbol_id: findEnclosingSymbol(pf, line),
              start_line: line,
              start_col: node.startPosition.column,
            });
          }
        }
      } else if (node.type === "variable_declarator") {
        const nameNode = node.childForFieldName("name");
        const valNode = node.childForFieldName("value");
        if (
          nameNode?.type === "object_pattern" &&
          valNode &&
          isProcessOrImportMetaEnv(valNode)
        ) {
          for (const prop of nameNode.namedChildren) {
            if (!prop) continue;
            if (prop.type === "shorthand_property_identifier_pattern") {
              addOccurrence(prop.text, {
                file_path: pf.path,
                kind: "code",
                start_line: prop.startPosition.row + 1,
              });
            } else if (prop.type === "pair_pattern") {
              const keyNode = prop.childForFieldName("key");
              if (keyNode) {
                const keyText =
                  keyNode.type === "string"
                    ? (unquoteStaticString(keyNode) ?? keyNode.text)
                    : keyNode.text;
                addOccurrence(keyText, {
                  file_path: pf.path,
                  kind: "code",
                  start_line: prop.startPosition.row + 1,
                });
              }
            }
          }
        }
      }
      if (cursor.gotoFirstChild()) continue;
      while (!cursor.gotoNextSibling()) {
        if (!cursor.gotoParent()) {
          visiting = false;
          break;
        }
      }
    }
  } finally {
    cursor.delete();
  }
}

/**
 * Extracts static env var key names (source AST + `.env*` keys ONLY), dynamic env lookups,
 * YAML configs (docker-compose, GitHub Actions, k8s manifests), Dockerfiles, and lockfile dependencies.
 */
export async function extractEnvAndConfigs(
  graph: WorkspaceGraph,
  jail: WorkspaceJail,
  codeParser: CodeParser,
  options: ExtractEnvAndConfigsOptions = {},
): Promise<EnvAndConfigsResult> {
  const envMap = new Map<string, EnvVarSource[]>();
  const dynamicLookups: DynamicEnvLookup[] = [];
  const readSourceText =
    options.readSource ??
    ((relPath: string) =>
      fs.readFileSync(jail.assertExistingInsideJail(relPath), "utf8"));

  function addEnvKey(keyName: string, source: EnvVarSource): void {
    if (!keyName) return;
    let list = envMap.get(keyName);
    if (!list) {
      list = [];
      envMap.set(keyName, list);
    }
    list.push(source);
  }

  // 1. Extract key names ONLY from `.env*` files (Invariant #3: NEVER read/store values!)
  for (const f of graph.files) {
    if (!f.isEnvFile) continue;
    const keys =
      f.envKeys ??
      extractEnvKeysFromBuffer(
        fs.readFileSync(jail.assertExistingInsideJail(f.path)),
      );
    for (const k of keys) {
      addEnvKey(k, { file_path: f.path, kind: "dotenv" });
    }
  }

  if (options.preExtractedJsTsEnv) {
    for (const occ of options.preExtractedJsTsEnv.envOccurrences) {
      addEnvKey(occ.name, occ.source);
    }
    dynamicLookups.push(...options.preExtractedJsTsEnv.dynamicLookups);
  }

  // 2. Extract static & dynamic env lookups from source code AST
  for (const pf of graph.parsed_files) {
    if (options.preExtractedJsTsEnv?.filesProcessed.has(pf.path)) {
      continue;
    }
    const source = readSourceText(pf.path);

    await codeParser.withParsedAst(source, pf.language, (parsed) => {
      const root = parsed.tree.rootNode;
      const normSrc = parsed.normalizedSource;

      if (
        pf.language === "typescript" ||
        pf.language === "tsx" ||
        pf.language === "javascript"
      ) {
        extractJsTsEnvLookupsFromRoot(root, normSrc, pf, addEnvKey, dynamicLookups);
      } else if (pf.language === "python") {
        // `os.environ["KEY"]` vs `os.environ[key]`
        for (const sub of root.descendantsOfType("subscript")) {
          if (!sub) continue;
          const val = sub.childForFieldName("value");
          const subscript = sub.childForFieldName("subscript");
          if (!val || !subscript) continue;
          if (val.text !== "os.environ" && val.text !== "environ") continue;

          const staticKey = unquoteStaticString(subscript);
          if (staticKey !== null) {
            addEnvKey(staticKey, {
              file_path: pf.path,
              kind: "code",
              start_line: sub.startPosition.row + 1,
            });
          } else {
            const line = sub.startPosition.row + 1;
            dynamicLookups.push({
              file_path: pf.path,
              expression: buildAstSkeleton(sub, normSrc),
              enclosing_symbol_id: findEnclosingSymbol(pf, line),
              start_line: line,
              start_col: sub.startPosition.column,
            });
          }
        }

        // `os.getenv("KEY")`, `os.environ.get("KEY")`
        for (const call of root.descendantsOfType("call")) {
          if (!call) continue;
          const fn = call.childForFieldName("function");
          const args = call.childForFieldName("arguments");
          if (!fn || !args) continue;
          const fnText = fn.text;
          if (
            fnText !== "os.getenv" &&
            fnText !== "getenv" &&
            fnText !== "os.environ.get" &&
            fnText !== "environ.get"
          ) {
            continue;
          }
          const firstArg = args.namedChildren.find(
            (c): c is Node => c !== null && c.type !== "keyword_argument",
          );
          if (!firstArg) continue;
          const staticKey = unquoteStaticString(firstArg);
          if (staticKey !== null) {
            addEnvKey(staticKey, {
              file_path: pf.path,
              kind: "code",
              start_line: call.startPosition.row + 1,
            });
          } else {
            const line = call.startPosition.row + 1;
            dynamicLookups.push({
              file_path: pf.path,
              expression: buildAstSkeleton(call, normSrc),
              enclosing_symbol_id: findEnclosingSymbol(pf, line),
              start_line: line,
              start_col: call.startPosition.column,
            });
          }
        }
      } else if (pf.language === "go") {
        // `os.Getenv("KEY")`, `os.LookupEnv("KEY")`
        for (const call of root.descendantsOfType("call_expression")) {
          if (!call) continue;
          const fn = call.childForFieldName("function");
          const args = call.childForFieldName("arguments");
          if (!fn || !args || fn.type !== "selector_expression") continue;
          const operand = fn.childForFieldName("operand")?.text;
          const field = fn.childForFieldName("field")?.text;
          if (operand !== "os" || (field !== "Getenv" && field !== "LookupEnv")) {
            continue;
          }
          const firstArg = args.namedChildren.find((c): c is Node => c !== null);
          if (!firstArg) continue;
          const staticKey = unquoteStaticString(firstArg);
          if (staticKey !== null) {
            addEnvKey(staticKey, {
              file_path: pf.path,
              kind: "code",
              start_line: call.startPosition.row + 1,
            });
          } else {
            const line = call.startPosition.row + 1;
            dynamicLookups.push({
              file_path: pf.path,
              expression: buildAstSkeleton(call, normSrc),
              enclosing_symbol_id: findEnclosingSymbol(pf, line),
              start_line: line,
              start_col: call.startPosition.column,
            });
          }
        }
      }
    });
  }

  // 3. Parse YAML configs, Dockerfiles, and lockfiles
  const dockerComposeServices: DockerComposeService[] = [];
  const githubWorkflows: GithubWorkflowConfig[] = [];
  const k8sManifests: K8sManifestConfig[] = [];
  const dockerfiles: DockerfileConfig[] = [];
  const dependencies: LockfileDependency[] = [];

  for (const f of graph.files) {
    if (f.isEnvFile || f.skipParse) continue;
    const base = path.posix.basename(f.path);

    if (isDockerfileName(base)) {
      const content = readSourceText(f.path);
      dockerfiles.push(parseDockerfile(f.path, content));
      continue;
    }

    if (base === "package-lock.json") {
      const content = readSourceText(f.path);
      dependencies.push(...parsePackageLockJson(f.path, content));
      continue;
    }
    if (base === "pnpm-lock.yaml") {
      const content = readSourceText(f.path);
      dependencies.push(...parsePnpmLockYaml(f.path, content));
      continue;
    }
    if (base === "uv.lock") {
      const content = readSourceText(f.path);
      dependencies.push(...parseUvLock(f.path, content));
      continue;
    }
    if (base === "go.sum") {
      const content = readSourceText(f.path);
      dependencies.push(...parseGoSum(f.path, content));
      continue;
    }

    if (f.path.endsWith(".yml") || f.path.endsWith(".yaml")) {
      const content = readSourceText(f.path);
      let docs: unknown[] = [];
      try {
        docs = YAML.parseAllDocuments(normalizeLF(content))
          .filter((d) => d.errors.length === 0)
          .map((d) => d.toJS());
      } catch {
        continue;
      }

      for (const doc of docs) {
        if (!doc || typeof doc !== "object" || Array.isArray(doc)) continue;
        const rec = doc as Record<string, unknown>;

        if (isDockerComposeName(base)) {
          dockerComposeServices.push(...parseDockerComposeYaml(f.path, rec));
        } else if (isGithubWorkflowPath(f.path)) {
          const wf = parseGithubWorkflowYaml(f.path, rec);
          if (wf) githubWorkflows.push(wf);
        } else if (typeof rec["apiVersion"] === "string" && typeof rec["kind"] === "string") {
          const k8s = parseK8sManifestDoc(f.path, rec);
          if (k8s) k8sManifests.push(k8s);
        }
      }
    }
  }

  // Sort everything strictly by UTF-8 byte order
  const envVars: EnvVarRecord[] = [...envMap.entries()]
    .sort(([a], [b]) => utf8Compare(a, b))
    .map(([name, sources]) => {
      const dedup = new Map<string, EnvVarSource>();
      for (const s of sources) {
        const key = `${s.file_path}\0${s.kind}\0${s.start_line ?? -1}`;
        if (!dedup.has(key)) dedup.set(key, s);
      }
      const sortedSources = [...dedup.values()].sort(
        (a, b) =>
          utf8Compare(a.file_path, b.file_path) ||
          utf8Compare(a.kind, b.kind) ||
          (a.start_line ?? 0) - (b.start_line ?? 0),
      );
      return { name, sources: sortedSources };
    });

  dynamicLookups.sort(
    (a, b) =>
      utf8Compare(a.file_path, b.file_path) ||
      a.start_line - b.start_line ||
      a.start_col - b.start_col ||
      utf8Compare(a.expression, b.expression),
  );

  dockerComposeServices.sort(
    (a, b) =>
      utf8Compare(a.file_path, b.file_path) || utf8Compare(a.name, b.name),
  );

  githubWorkflows.sort((a, b) => utf8Compare(a.file_path, b.file_path));

  k8sManifests.sort(
    (a, b) =>
      utf8Compare(a.file_path, b.file_path) ||
      utf8Compare(a.kind, b.kind) ||
      utf8Compare(a.name ?? "", b.name ?? ""),
  );

  dockerfiles.sort((a, b) => utf8Compare(a.file_path, b.file_path));

  dependencies.sort(
    (a, b) =>
      utf8Compare(a.lockfile, b.lockfile) || utf8Compare(a.id, b.id),
  );

  return {
    env_vars: envVars,
    env_vars_dynamic: dynamicLookups,
    docker_compose_services: dockerComposeServices,
    github_workflows: githubWorkflows,
    k8s_manifests: k8sManifests,
    dockerfiles,
    dependencies,
  };
}
