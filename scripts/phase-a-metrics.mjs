#!/usr/bin/env node
/**
 * Phase A Before/After Metrics & Removal Audit Harness
 *
 * Usage:
 *   node scripts/phase-a-metrics.mjs --capture-before
 *   node scripts/phase-a-metrics.mjs --compare
 */

import fs from "node:fs";
import path from "node:path";
import { builtinModules } from "node:module";
import { execSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");
const BASELINE_FILE = path.join(REPO_ROOT, ".fix-baseline", "phase-a-before.json");

const REPOS = [
  { name: "agent-market", dir: "C:\\Users\\Raswin\\OneDrive\\Desktop\\agent market" },
  { name: "python-fastapi", dir: "C:\\test-repos\\python-fastapi" },
  { name: "go-memos", dir: "C:\\test-repos\\go-memos" },
  { name: "java-spring", dir: "C:\\test-repos\\java-spring" },
  { name: "csharp-eshop", dir: "C:\\test-repos\\csharp-eshop" },
  { name: "php-laravel", dir: "C:\\test-repos\\php-laravel" },
  { name: "ruby-rails", dir: "C:\\test-repos\\ruby-rails" },
  { name: "rust-vault", dir: "C:\\test-repos\\rust-vault" },
];

const BUILTIN_SET = new Set(
  builtinModules.flatMap((m) => (m.startsWith("node:") ? [m, m.slice(5)] : [m, `node:${m}`])),
);

function getGitHead(repoDir) {
  try {
    return execSync(`git -C "${repoDir}" rev-parse HEAD`, { encoding: "utf8" }).trim();
  } catch {
    return "unknown";
  }
}

function parseNpmPackageName(specifier) {
  const clean = specifier.split(/[?#]/)[0] ?? "";
  if (!clean || clean.startsWith(".") || clean.startsWith("/") || clean.startsWith("#")) {
    return null;
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(clean)) return null;
  if (clean.startsWith("@")) {
    const parts = clean.split("/");
    if (parts.length < 2 || !parts[0] || !parts[1] || parts[0] === "@") return null;
    return `${parts[0]}/${parts[1]}`;
  }
  const first = clean.split("/")[0];
  return first || null;
}

function toTypesPackageName(pkgName) {
  if (pkgName.startsWith("@")) {
    const [scope, name] = pkgName.slice(1).split("/");
    if (!scope || !name) return null;
    return `@types/${scope}__${name}`;
  }
  return `@types/${pkgName}`;
}

function loadRepoPackageManifests(repoDir, filesList) {
  const byDir = new Map();
  const workspaceNames = new Set();
  for (const f of filesList) {
    if (path.posix.basename(f.path) !== "package.json") continue;
    const abs = path.join(repoDir, f.path);
    try {
      const json = JSON.parse(fs.readFileSync(abs, "utf8"));
      const dir = path.posix.dirname(f.path);
      const normDir = dir === "." ? "" : dir;
      if (typeof json.name === "string" && json.name.trim()) {
        workspaceNames.add(json.name.trim());
      }
      const declared = new Map();
      for (const sec of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
        const obj = json[sec];
        if (obj && typeof obj === "object") {
          for (const [k, v] of Object.entries(obj)) {
            declared.set(k, typeof v === "string" ? v : "");
          }
        }
      }
      byDir.set(normDir, declared);
    } catch {
      // ignore invalid JSON
    }
  }
  return { byDir, workspaceNames };
}

function lookupAncestorDeclared(srcRelPosix, byDir) {
  const merged = new Map();
  let cur = path.posix.dirname(srcRelPosix);
  if (cur === ".") cur = "";
  const visited = [];
  for (;;) {
    visited.push(cur);
    if (cur === "") break;
    const next = path.posix.dirname(cur);
    cur = next === "." ? "" : next;
  }
  // Root first so closer package.json overrides ancestor version spec
  for (let i = visited.length - 1; i >= 0; i--) {
    const m = byDir.get(visited[i]);
    if (m) {
      for (const [k, v] of m.entries()) merged.set(k, v);
    }
  }
  return merged;
}

function classifyRemovedRow(row, repoDir, manifests, afterMap, edgesBySrc) {
  const spec = row.specifier;
  const cleanSpec = spec.split(/[?#]/)[0] ?? spec;
  if (BUILTIN_SET.has(cleanSpec)) {
    return "builtin";
  }
  const pkgName = parseNpmPackageName(spec);
  const dsts = edgesBySrc.get(row.src_path) ?? [];
  if (pkgName && manifests.workspaceNames.has(pkgName)) {
    return dsts.length > 0 ? "workspace_internal" : "workspace_internal_other";
  }
  // Check if resolved to a verified on-disk internal file edge (e.g. Vite resolve.alias)
  if (dsts.length > 0) {
    const specParts = cleanSpec.split("/").filter(Boolean);
    const lastSeg = specParts[specParts.length - 1] ?? "";
    const lastStem = lastSeg.replace(/\.[^.]+$/, "");
    for (const dst of dsts) {
      const dstBase = path.posix.basename(dst);
      const dstStem = dstBase.replace(/\.[^.]+$/, "");
      const dstParent = path.posix.basename(path.posix.dirname(dst));
      const suffixMatch =
        dstBase === lastSeg ||
        dstStem === lastStem ||
        (dstStem === "index" && dstParent === lastStem) ||
        // Exact alias like `test-i18n` -> `vitest.i18n.js` (single-segment alias)
        (specParts.length === 1 && !pkgName);
      if (suffixMatch && fs.existsSync(path.join(repoDir, dst))) {
        return "vite_alias_resolved";
      }
      // Single-segment bare alias (e.g., `test-i18n` -> `vitest.i18n.js`)
      if (specParts.length === 1 && fs.existsSync(path.join(repoDir, dst))) {
        const declared = lookupAncestorDeclared(row.src_path, manifests.byDir);
        if (!declared.has(cleanSpec) && dstBase.toLowerCase().includes(lastStem.toLowerCase().split("-").pop())) {
          return "vite_alias_resolved";
        }
      }
    }
  }
  if (pkgName) {
    const declared = lookupAncestorDeclared(row.src_path, manifests.byDir);
    if (declared.has(pkgName)) {
      const ver = declared.get(pkgName) ?? "";
      if (/^(?:workspace:|link:|file:)/i.test(ver)) {
        return "workspace_internal";
      }
      return "declared_external";
    }
    const typesName = toTypesPackageName(pkgName);
    if (typesName && declared.has(typesName)) {
      return "type_only_types_pkg";
    }
  }
  return "UNKNOWN_NEEDS_AUDIT";
}

function readRepoSnapshot(repo) {
  const smPath = path.join(repo.dir, ".secplan", "structural-map.json");
  const saPath = path.join(repo.dir, ".secplan", "security-architecture.json");
  const sm = JSON.parse(fs.readFileSync(smPath, "utf8"));
  const sa = JSON.parse(fs.readFileSync(saPath, "utf8"));
  const e2UnresWarns = (sa.unmapped_surface_warnings ?? []).filter(
    (w) => w.code === "UNRESOLVED_IMPORT" && w.severity !== "info",
  );
  return {
    name: repo.name,
    dir: repo.dir,
    git_head: getGitHead(repo.dir),
    schema_version: sm.schema_version,
    structural_hash: sm.structural_hash,
    architecture_hash: sa.architecture_hash,
    files_count: (sm.files ?? []).length,
    routes_count: (sm.entry_points ?? []).length,
    tables_count: (sm.sql_tables ?? []).length,
    packages: sm.packages ?? [],
    e1_unresolved_count: (sm.unresolved_imports ?? []).length,
    e1_unresolved: sm.unresolved_imports ?? [],
    e2_unresolved_warn_count: e2UnresWarns.length,
    e2_unresolved_warns: e2UnresWarns,
  };
}

const mode = process.argv[2];
if (mode === "--capture-before") {
  const snapshot = {
    captured_at: new Date().toISOString(),
    repos: REPOS.map(readRepoSnapshot),
  };
  fs.mkdirSync(path.dirname(BASELINE_FILE), { recursive: true });
  fs.writeFileSync(BASELINE_FILE, JSON.stringify(snapshot, null, 2), "utf8");
  console.log(`Captured Phase A BEFORE baseline to ${BASELINE_FILE}`);
  for (const r of snapshot.repos) {
    console.log(
      `  ${r.name.padEnd(15)} SHA=${r.git_head.slice(0, 10)} E1_unres=${String(r.e1_unresolved_count).padStart(4)} E2_unres_warn=${String(r.e2_unresolved_warn_count).padStart(4)} E1_hash=${r.structural_hash.slice(0, 12)} E2_hash=${r.architecture_hash.slice(0, 12)}`,
    );
  }
} else if (mode === "--compare") {
  if (!fs.existsSync(BASELINE_FILE)) {
    console.error(`Missing baseline file ${BASELINE_FILE}. Run --capture-before first.`);
    process.exit(1);
  }
  const before = JSON.parse(fs.readFileSync(BASELINE_FILE, "utf8"));
  const beforeByName = new Map(before.repos.map((r) => [r.name, r]));

  console.log("=== PHASE A BEFORE vs AFTER METRICS ===");
  let unknownTotal = 0;
  for (const repo of REPOS) {
    const b = beforeByName.get(repo.name);
    const a = readRepoSnapshot(repo);
    const smAfter = JSON.parse(
      fs.readFileSync(path.join(repo.dir, ".secplan", "structural-map.json"), "utf8"),
    );

    const beforeKeys = new Map(b.e1_unresolved.map((u) => [`${u.src_path}\0${u.specifier}`, u]));
    const afterKeys = new Map(a.e1_unresolved.map((u) => [`${u.src_path}\0${u.specifier}`, u]));

    const removed = [];
    for (const [k, row] of beforeKeys.entries()) {
      if (!afterKeys.has(k)) removed.push(row);
    }
    const added = [];
    for (const [k, row] of afterKeys.entries()) {
      if (!beforeKeys.has(k)) added.push(row);
    }

    const manifests = loadRepoPackageManifests(repo.dir, smAfter.files ?? []);
    const edgesBySrc = new Map();
    for (const e of smAfter.file_edges ?? []) {
      let arr = edgesBySrc.get(e.src_path);
      if (!arr) {
        arr = [];
        edgesBySrc.set(e.src_path, arr);
      }
      arr.push(e.dst_path);
    }
    const removedClassCounts = {};
    const classifiedRemoved = removed.map((row) => {
      const cls = classifyRemovedRow(row, repo.dir, manifests, smAfter, edgesBySrc);
      removedClassCounts[cls] = (removedClassCounts[cls] || 0) + 1;
      if (cls === "UNKNOWN_NEEDS_AUDIT") unknownTotal += 1;
      return { ...row, classification: cls };
    });

    const afterReasonCounts = {};
    for (const row of a.e1_unresolved) {
      const rsn = row.reason ?? "<none>";
      afterReasonCounts[rsn] = (afterReasonCounts[rsn] || 0) + 1;
    }

    const pctDrop =
      b.e1_unresolved_count > 0
        ? (((b.e1_unresolved_count - a.e1_unresolved_count) / b.e1_unresolved_count) * 100).toFixed(1)
        : "0.0";

    console.log(`\n--- ${repo.name} (SHA=${a.git_head.slice(0, 10)}, shaSame=${b.git_head === a.git_head}) ---`);
    console.log(
      `  E1 unresolved: ${b.e1_unresolved_count} -> ${a.e1_unresolved_count} (-${removed.length}, +${added.length}, drop=${pctDrop}%) | reasons=${JSON.stringify(afterReasonCounts)}`,
    );
    console.log(
      `  E2 UNRESOLVED_IMPORT warns: ${b.e2_unresolved_warn_count} -> ${a.e2_unresolved_warn_count}`,
    );
    console.log(
      `  Hashes: E1 ${b.structural_hash === a.structural_hash ? "SAME" : `${b.structural_hash.slice(0, 12)} -> ${a.structural_hash.slice(0, 12)}`} | E2 ${b.architecture_hash === a.architecture_hash ? "SAME" : `${b.architecture_hash.slice(0, 12)} -> ${a.architecture_hash.slice(0, 12)}`}`,
    );
    if (removed.length > 0) {
      console.log(`  Removed classification: ${JSON.stringify(removedClassCounts)}`);
      const sampleCount = Math.min(50, classifiedRemoved.length);
      console.log(`  Removed sample (${sampleCount}/${classifiedRemoved.length}):`);
      // Deterministic evenly-spaced sample across sorted removed list
      const step = classifiedRemoved.length / sampleCount;
      for (let i = 0; i < sampleCount; i++) {
        const item = classifiedRemoved[Math.floor(i * step)];
        console.log(`    [${item.classification}] ${item.src_path} -> ${item.specifier}`);
      }
    }
    if (a.e1_unresolved.length > 0) {
      console.log(`  Remaining unresolved sample (up to 15/${a.e1_unresolved.length}):`);
      for (const item of a.e1_unresolved.slice(0, 15)) {
        console.log(`    [${item.reason ?? "<none>"}] ${item.src_path} -> ${item.specifier}`);
      }
    }
    if (repo.name === "csharp-eshop") {
      const testPkgs = a.packages.filter((p) => p.is_test === true).map((p) => p.root_dir);
      const prodPkgs = a.packages.filter((p) => !p.is_test).map((p) => `${p.root_dir}:${p.framework}`);
      console.log(`  C# is_test packages (${testPkgs.length}): ${testPkgs.join(", ")}`);
      console.log(`  C# non-test packages (${prodPkgs.length}): ${prodPkgs.join(", ")}`);
    }
  }
  console.log(`\nTotal UNKNOWN_NEEDS_AUDIT removals across all repos: ${unknownTotal}`);
} else {
  console.error("Usage: node scripts/phase-a-metrics.mjs --capture-before | --compare");
  process.exit(1);
}
