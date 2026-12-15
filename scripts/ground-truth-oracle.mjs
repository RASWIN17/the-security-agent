#!/usr/bin/env node
/**
 * Independent Ground-Truth Oracle (Phase 0.2)
 *
 * Recomputes B-01 through B-11 directly from $TARGET using ONLY the TypeScript
 * Compiler API and Node.js built-ins. MUST NEVER import any code from
 * packages/engine1-mapper or packages/engine2-architect.
 */

import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const require = createRequire(import.meta.url);
const ts = require(
  path.join(REPO_ROOT, "packages", "engine1-mapper", "node_modules", "typescript", "lib", "typescript.js")
);

const HTTP_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const SOURCE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const IGNORE_DIRS = new Set([".git", "node_modules", ".next", ".secplan"]);

function parseArgs(argv) {
  const args = {
    target: process.env.SECPLAN_TARGET || "C:\\Users\\Raswin\\OneDrive\\Desktop\\agent market",
    mapPath: null,
    archPath: null,
    compareMapPath: null,
    compareArchPath: null,
    secplanDir: null,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "--target" && argv[i + 1]) {
      args.target = argv[++i];
    } else if (token === "--map" && argv[i + 1]) {
      args.mapPath = argv[++i];
    } else if (token === "--arch" && argv[i + 1]) {
      args.archPath = argv[++i];
    } else if (token === "--compare-map" && argv[i + 1]) {
      args.compareMapPath = argv[++i];
    } else if (token === "--compare-arch" && argv[i + 1]) {
      args.compareArchPath = argv[++i];
    } else if (token === "--secplan-dir" && argv[i + 1]) {
      args.secplanDir = argv[++i];
    } else if (token === "--json") {
      args.json = true;
    }
  }
  const secplan = args.secplanDir ? path.resolve(args.secplanDir) : path.join(args.target, ".secplan");
  args.secplanDir = secplan;
  args.mapPath = args.mapPath ? path.resolve(args.mapPath) : path.join(secplan, "structural-map.json");
  args.archPath = args.archPath ? path.resolve(args.archPath) : path.join(secplan, "security-architecture.json");
  return args;
}

function toPosix(p) {
  return p.split(path.sep).join("/");
}

function walkDir(rootDir, subRel = "", out = []) {
  const fullDir = subRel ? path.join(rootDir, subRel) : rootDir;
  if (!fs.existsSync(fullDir)) return out;
  for (const entry of fs.readdirSync(fullDir, { withFileTypes: true })) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const rel = subRel ? `${subRel}/${entry.name}` : entry.name;
    const full = path.join(fullDir, entry.name);
    let st;
    try {
      st = fs.lstatSync(full);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      walkDir(rootDir, rel, out);
    } else if (st.isFile()) {
      out.push(rel);
    }
  }
  return out;
}

function parseTsFile(fullPath) {
  const text = fs.readFileSync(fullPath, "utf8");
  const ext = path.extname(fullPath).toLowerCase();
  const scriptKind =
    ext === ".tsx"
      ? ts.ScriptKind.TSX
      : ext === ".jsx"
        ? ts.ScriptKind.JSX
        : ext === ".js" || ext === ".mjs" || ext === ".cjs"
          ? ts.ScriptKind.JS
          : ts.ScriptKind.TS;
  return ts.createSourceFile(fullPath, text, ts.ScriptTarget.Latest, true, scriptKind);
}

function getTopLevelDirectives(sourceFile) {
  const directives = new Set();
  for (const stmt of sourceFile.statements) {
    if (!ts.isExpressionStatement(stmt)) break;
    if (!ts.isStringLiteral(stmt.expression)) break;
    const val = stmt.expression.text;
    if (val === "use client" || val === "use server") {
      directives.add(val);
    }
  }
  return directives;
}

function extractRouteHandlersFromAst(sourceFile) {
  const handlers = new Set();
  let isOneLineReexport = false;
  const nonEmptyLines = sourceFile.text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("//"));

  for (const stmt of sourceFile.statements) {
    const mods = ts.canHaveModifiers(stmt) ? ts.getModifiers(stmt) : undefined;
    const isExported = Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));

    if (ts.isFunctionDeclaration(stmt) && isExported && stmt.name && HTTP_METHODS.has(stmt.name.text)) {
      handlers.add(stmt.name.text);
    } else if (ts.isVariableStatement(stmt) && isExported) {
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && HTTP_METHODS.has(decl.name.text)) {
          handlers.add(decl.name.text);
        }
      }
    } else if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
      for (const elem of stmt.exportClause.elements) {
        const exportedName = elem.name.text;
        if (HTTP_METHODS.has(exportedName)) {
          handlers.add(exportedName);
          if (stmt.moduleSpecifier && nonEmptyLines.length === 1) {
            isOneLineReexport = true;
          }
        }
      }
    }
  }
  return { handlers: [...handlers].sort(), isOneLineReexport };
}

function extractEnvAndFetchFromAst(sourceFile) {
  const staticEnvKeys = new Set();
  const dynamicEnvLines = [];
  let hasFetchCall = false;

  function isProcessEnvExpr(node) {
    return (
      ts.isPropertyAccessExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "process" &&
      node.name.text === "env"
    );
  }

  function visit(node) {
    // process.env.KEY
    if (ts.isPropertyAccessExpression(node) && isProcessEnvExpr(node.expression)) {
      staticEnvKeys.add(node.name.text);
    }
    // process.env["KEY"] or process.env[dynamicExpr]
    if (ts.isElementAccessExpression(node) && isProcessEnvExpr(node.expression)) {
      const arg = node.argumentExpression;
      if (arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) {
        staticEnvKeys.add(arg.text);
      } else if (arg) {
        const { line } = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
        dynamicEnvLines.push({ line: line + 1, expr: node.getText(sourceFile) });
      }
    }
    // fetch(...) / globalThis.fetch(...) / window.fetch(...)
    if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (ts.isIdentifier(expr) && expr.text === "fetch") {
        hasFetchCall = true;
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        expr.name.text === "fetch" &&
        ts.isIdentifier(expr.expression) &&
        (expr.expression.text === "globalThis" || expr.expression.text === "window")
      ) {
        hasFetchCall = true;
      }
    }
    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
  return { staticEnvKeys, dynamicEnvLines, hasFetchCall };
}

function parseForwardPostgresMigrations(targetDir) {
  const migDir = path.join(targetDir, "supabase", "migrations");
  const allSqlFiles = fs
    .readdirSync(migDir)
    .filter((f) => f.endsWith(".sql"))
    .sort();
  const forwardFiles = allSqlFiles.filter((f) => !/(?:^|[._-])(rollback|down|undo)\.sql$/i.test(f));

  const tables = new Set();
  const policies = new Set();

  for (const fname of forwardFiles) {
    const raw = fs.readFileSync(path.join(migDir, fname), "utf8");
    const stripped = raw
      .replace(/\/\*[\s\S]*?\*\//g, " ")
      .replace(/--[^\r\n]*/g, " ");

    const stmtRe =
      /\b(?:CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:(?:"?[a-zA-Z0-9_]+"?)\.)?"?([a-zA-Z0-9_]+)"?|DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:(?:"?[a-zA-Z0-9_]+"?)\.)?"?([a-zA-Z0-9_]+)"?|CREATE\s+POLICY\s+(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+(?:(?:"?[a-zA-Z0-9_]+"?)\.)?"?([a-zA-Z0-9_]+)"?|DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+(?:(?:"?[a-zA-Z0-9_]+"?)\.)?"?([a-zA-Z0-9_]+)"?)/gi;

    for (const m of stripped.matchAll(stmtRe)) {
      if (m[1]) {
        tables.add(m[1].toLowerCase());
      } else if (m[2]) {
        tables.delete(m[2].toLowerCase());
      } else if (m[5]) {
        const polName = m[3] || m[4];
        policies.add(`${m[5].toLowerCase()}::${polName}`);
      } else if (m[8]) {
        const polName = m[6] || m[7];
        policies.delete(`${m[8].toLowerCase()}::${polName}`);
      }
    }
  }

  return {
    allSqlFiles: allSqlFiles.map((f) => `supabase/migrations/${f}`),
    forwardFiles: forwardFiles.map((f) => `supabase/migrations/${f}`),
    tables: [...tables].sort(),
    policies: [...policies].sort(),
  };
}

function setDiff(aSet, bSet) {
  const onlyA = [...aSet].filter((x) => !bSet.has(x)).sort();
  const onlyB = [...bSet].filter((x) => !aSet.has(x)).sort();
  return { onlyA, onlyB };
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const targetDir = path.resolve(args.target);

  if (!fs.existsSync(targetDir)) {
    console.error(`Target directory not found: ${targetDir}`);
    process.exit(1);
  }
  if (!fs.existsSync(args.mapPath)) {
    console.error(`Engine 1 structural-map.json not found: ${args.mapPath}`);
    process.exit(1);
  }
  if (!fs.existsSync(args.archPath)) {
    console.error(`Engine 2 security-architecture.json not found: ${args.archPath}`);
    process.exit(1);
  }

  const map = JSON.parse(fs.readFileSync(args.mapPath, "utf8"));
  const arch = JSON.parse(fs.readFileSync(args.archPath, "utf8"));

  // Walk src/ and repo root directly
  const srcFiles = walkDir(targetDir, "src").sort();
  const srcCodeFiles = srcFiles.filter((f) => SOURCE_EXT_RE.test(f));

  const routeFiles = [];
  const diskHandlers = new Set();
  let oneLineReexportCount = 0;
  const diskUseClient = new Set();
  const diskUseServer = new Set();
  const diskStaticEnv = new Set();
  const diskDynamicEnvFiles = new Set();
  const diskFetchServer = new Set();
  const diskFetchClient = new Set();
  const templateFalsePosFiles = new Set([
    "src/components/workspace/AgentAPIView.tsx",
    "src/components/landing/DeveloperSection.tsx",
  ]);
  const templateEnvKeys = new Set();

  for (const rel of srcCodeFiles) {
    const full = path.join(targetDir, rel);
    const sf = parseTsFile(full);
    const directives = getTopLevelDirectives(sf);
    if (directives.has("use client")) diskUseClient.add(rel);
    if (directives.has("use server")) diskUseServer.add(rel);

    if (/^src\/app\/.*\/route\.(?:ts|tsx|js|jsx|mjs)$/.test(rel)) {
      const { handlers, isOneLineReexport } = extractRouteHandlersFromAst(sf);
      if (handlers.length > 0) {
        routeFiles.push(rel);
        if (isOneLineReexport) oneLineReexportCount += 1;
        for (const m of handlers) {
          diskHandlers.add(`${m}::${rel}`);
        }
      }
    }

    const { staticEnvKeys, dynamicEnvLines, hasFetchCall } = extractEnvAndFetchFromAst(sf);
    for (const k of staticEnvKeys) {
      diskStaticEnv.add(k);
      if (templateFalsePosFiles.has(rel)) templateEnvKeys.add(k);
    }
    if (dynamicEnvLines.length > 0) {
      diskDynamicEnvFiles.add(rel);
    }
    if (hasFetchCall) {
      if (directives.has("use client")) diskFetchClient.add(rel);
      else diskFetchServer.add(rel);
    }
  }

  // Check root and src middleware/proxy files
  const rootEntries = fs.readdirSync(targetDir);
  const diskMiddleware = [
    ...rootEntries.filter((e) => /^(?:middleware|proxy)\.(?:ts|tsx|js|jsx|mjs)$/.test(e)),
    ...srcFiles.filter((f) => /^src\/(?:middleware|proxy)\.(?:ts|tsx|js|jsx|mjs)$/.test(f)),
  ];

  // Migrations ground truth
  const migGt = parseForwardPostgresMigrations(targetDir);

  // package.json direct deps ground truth
  const pkgJson = JSON.parse(fs.readFileSync(path.join(targetDir, "package.json"), "utf8"));
  const prodDeps = Object.keys(pkgJson.dependencies || {});
  const devDeps = Object.keys(pkgJson.devDependencies || {});
  const directDepsGt = new Set([...prodDeps, ...devDeps]);

  const results = [];
  function check(id, pass, detail) {
    results.push({ id, pass: Boolean(pass), detail });
  }

  // B-01: 36 route.ts files exporting 45 HTTP handlers (one is a 1-line re-export)
  const mapHandlers = new Set(map.entry_points.map((ep) => `${ep.method}::${ep.file_path}`));
  const b01Diff = setDiff(diskHandlers, mapHandlers);
  check(
    "B-01",
    routeFiles.length === 36 &&
      diskHandlers.size === 45 &&
      oneLineReexportCount === 1 &&
      map.entry_points.length === 45 &&
      b01Diff.onlyA.length === 0 &&
      b01Diff.onlyB.length === 0,
    `diskRouteFiles=${routeFiles.length}, diskHandlers=${diskHandlers.size} (1-line reexports=${oneLineReexportCount}), engine1EntryPoints=${map.entry_points.length}, diff=${JSON.stringify(b01Diff)}`
  );

  // B-02: 0 middleware.ts/proxy.ts, 0 "use server" files
  const mapMiddlewareCount = (map.next_middleware || []).length;
  const mapUseServer = (map.files || []).filter((f) => (f.directives || []).includes("use server"));
  check(
    "B-02",
    diskMiddleware.length === 0 &&
      diskUseServer.size === 0 &&
      mapMiddlewareCount === 0 &&
      mapUseServer.length === 0,
    `diskMiddleware=${diskMiddleware.length}, engine1Middleware=${mapMiddlewareCount}, diskUseServer=${diskUseServer.size}, engine1UseServer=${mapUseServer.length}`
  );

  // B-03: 36 "use client" files in src/
  const mapUseClient = new Set(
    (map.files || [])
      .filter((f) => f.path.startsWith("src/") && (f.directives || []).includes("use client"))
      .map((f) => f.path)
  );
  const b03Diff = setDiff(diskUseClient, mapUseClient);
  check(
    "B-03",
    diskUseClient.size === 36 && mapUseClient.size === 36 && b03Diff.onlyA.length === 0 && b03Diff.onlyB.length === 0,
    `diskUseClient=${diskUseClient.size}, engine1UseClient=${mapUseClient.size}, diff=${JSON.stringify(b03Diff)}`
  );

  // B-04: 177 src/ files and 9 supabase/migrations/*.sql files: 0 skipped, 0 unresolved imports in src/
  const mapSrcFiles = new Set((map.files || []).filter((f) => f.path.startsWith("src/")).map((f) => f.path));
  const mapSkippedSrc = (map.skipped_files || []).filter((s) => s.path.startsWith("src/"));
  const mapSkippedSupa = (map.skipped_files || []).filter((s) => s.path.startsWith("supabase/"));
  const mapUnresolvedSrc = (map.unresolved_imports || []).filter((u) => u.src_path.startsWith("src/"));
  const mapSupaIndexed = (map.files || []).filter((f) => /^supabase\/migrations\/.*\.sql$/i.test(f.path));
  const mapSupaExcluded = (map.excluded || []).filter(
    (e) => typeof e.path === "string" && /^supabase\/migrations\/.*\.sql$/i.test(e.path)
  );
  const supaAccounted = new Set([...mapSupaIndexed.map((f) => f.path), ...mapSupaExcluded.map((e) => e.path)]);
  check(
    "B-04",
    srcFiles.length === 177 &&
      mapSrcFiles.size === 177 &&
      migGt.allSqlFiles.length === 9 &&
      supaAccounted.size === 9 &&
      mapSkippedSrc.length === 0 &&
      mapSkippedSupa.length === 0 &&
      mapUnresolvedSrc.length === 0,
    `diskSrc=${srcFiles.length}, engine1Src=${mapSrcFiles.size}, diskSql=${migGt.allSqlFiles.length}, engine1SqlAccounted=${supaAccounted.size} (indexed=${mapSupaIndexed.length}, excluded=${mapSupaExcluded.length}), skippedSrc=${mapSkippedSrc.length}, skippedSupa=${mapSkippedSupa.length}, unresolvedSrc=${mapUnresolvedSrc.length}`
  );

  // B-05: 41 static process.env.* keys in src/ plus 1 dynamic (versioning.ts); 0 false positives from template strings
  const mapSrcEnvKeys = new Set();
  const mapTemplateEnvFp = [];
  for (const ev of map.env_vars || []) {
    const srcSources = (ev.sources || []).filter((s) => s.kind === "code" && s.file_path.startsWith("src/"));
    if (srcSources.length > 0) {
      mapSrcEnvKeys.add(ev.name);
      for (const s of srcSources) {
        if (templateFalsePosFiles.has(s.file_path)) {
          mapTemplateEnvFp.push(`${ev.name}@${s.file_path}`);
        }
      }
    }
  }
  const mapSrcDynEnv = (map.env_vars_dynamic || []).filter((d) => d.file_path.startsWith("src/"));
  const b05Diff = setDiff(diskStaticEnv, mapSrcEnvKeys);
  check(
    "B-05",
    diskStaticEnv.size === 41 &&
      mapSrcEnvKeys.size === 41 &&
      b05Diff.onlyA.length === 0 &&
      b05Diff.onlyB.length === 0 &&
      diskDynamicEnvFiles.size === 1 &&
      diskDynamicEnvFiles.has("src/lib/services/finding/versioning.ts") &&
      mapSrcDynEnv.length === 1 &&
      mapSrcDynEnv[0].file_path === "src/lib/services/finding/versioning.ts" &&
      templateEnvKeys.size === 0 &&
      mapTemplateEnvFp.length === 0,
    `diskStaticEnv=${diskStaticEnv.size}, engine1SrcEnv=${mapSrcEnvKeys.size}, diff=${JSON.stringify(b05Diff)}, diskDyn=${[...diskDynamicEnvFiles].join(",")}, engine1Dyn=${mapSrcDynEnv.map((d) => d.file_path).join(",")}, templateFP=${mapTemplateEnvFp.length}`
  );

  // B-06: 24 real fetch() files in src/ (13 server, 11 client); Engine 2 F5-01/F5-02 bind 13/13 server SSRF sinks
  const diskFetchAll = new Set([...diskFetchServer, ...diskFetchClient]);
  const mapFetchSrcFiles = new Set(
    (map.external_sdk_calls || [])
      .filter((c) => c.sdk_package === "fetch" && c.file_path.startsWith("src/"))
      .map((c) => c.file_path)
  );
  const f501 = (arch.requirements || []).find((r) => r.id === "F5-01");
  const f502 = (arch.requirements || []).find((r) => r.id === "F5-02");
  const f501Files = new Set(f501?.targets?.files || []);
  const f502Files = new Set(f502?.targets?.files || []);
  const b06MapDiff = setDiff(diskFetchAll, mapFetchSrcFiles);
  const b06F501Diff = setDiff(diskFetchServer, f501Files);
  const b06F502Diff = setDiff(diskFetchServer, f502Files);
  check(
    "B-06",
    diskFetchAll.size === 24 &&
      diskFetchServer.size === 13 &&
      diskFetchClient.size === 11 &&
      b06MapDiff.onlyA.length === 0 &&
      b06MapDiff.onlyB.length === 0 &&
      b06F501Diff.onlyA.length === 0 &&
      b06F501Diff.onlyB.length === 0 &&
      b06F502Diff.onlyA.length === 0 &&
      b06F502Diff.onlyB.length === 0,
    `diskFetch=${diskFetchAll.size} (server=${diskFetchServer.size}, client=${diskFetchClient.size}), engine1Fetch=${mapFetchSrcFiles.size}, F5-01=${f501Files.size}, F5-02=${f502Files.size}`
  );

  // B-07: 14 Postgres CREATE TABLE (filtering sql_tables by (t.dialect ?? "postgres") === "postgres"), 20 CREATE POLICY
  const mapPgTables = new Set(
    (map.sql_tables || [])
      .filter((t) => (t.dialect ?? "postgres") === "postgres")
      .map((t) => t.name.toLowerCase())
  );
  const mapPoliciesCount = (map.sql_policies || []).length;
  const b07Diff = setDiff(new Set(migGt.tables), mapPgTables);
  check(
    "B-07",
    migGt.tables.length === 14 &&
      migGt.policies.length === 20 &&
      mapPgTables.size === 14 &&
      b07Diff.onlyA.length === 0 &&
      b07Diff.onlyB.length === 0 &&
      mapPoliciesCount === 20,
    `diskPgTables=${migGt.tables.length}, engine1PgTables=${mapPgTables.size}, diff=${JSON.stringify(b07Diff)}, diskPolicies=${migGt.policies.length}, engine1Policies=${mapPoliciesCount}`
  );

  // B-08: 29 unique direct deps (18 prod + 11 dev), still found after E1-13
  const mapDirectNames = new Set(
    (map.lockfile_dependencies || []).filter((d) => d.is_direct).map((d) => d.name)
  );
  const b08Diff = setDiff(directDepsGt, mapDirectNames);
  check(
    "B-08",
    prodDeps.length === 18 &&
      devDeps.length === 11 &&
      directDepsGt.size === 29 &&
      mapDirectNames.size === 29 &&
      b08Diff.onlyA.length === 0 &&
      b08Diff.onlyB.length === 0,
    `pkgProd=${prodDeps.length}, pkgDev=${devDeps.length}, uniqueDirectGt=${directDepsGt.size}, engine1UniqueDirect=${mapDirectNames.size}, diff=${JSON.stringify(b08Diff)}`
  );

  // B-09: F12_CRYPTO_PII binds agent_email_connections; F7-05 binds GET /api/cron/finding-v2-cleanup; U3-04 excludes every GET route
  const f12Reqs = (arch.requirements || []).filter((r) => r.category === "F12_CRYPTO_PII");
  const f12BindsEmailConn =
    f12Reqs.length > 0 && f12Reqs.every((r) => (r.targets?.sql_tables || []).includes("agent_email_connections"));
  const f705 = (arch.requirements || []).find((r) => r.id === "F7-05");
  const f705BindsCron = Boolean(
    f705?.targets?.route_ids?.includes(
      "GET /api/cron/finding-v2-cleanup::src/app/api/cron/finding-v2-cleanup/route.ts::GET"
    )
  );
  const u304 = (arch.requirements || []).find((r) => r.id === "U3-04");
  const u304Routes = u304?.targets?.route_ids || [];
  const u304GetRoutes = u304Routes.filter((r) => /^GET\s+/i.test(r));
  check(
    "B-09",
    f12BindsEmailConn && f705BindsCron && u304Routes.length > 0 && u304GetRoutes.length === 0,
    `F12Reqs=${f12Reqs.length} bindsAgentEmailConn=${f12BindsEmailConn}, F7-05BindsCron=${f705BindsCron}, U3-04Routes=${u304Routes.length} (GET=${u304GetRoutes.length})`
  );

  // B-10: Hashes identical across repeated runs
  const hashShapeOk =
    typeof map.structural_hash === "string" &&
    /^[0-9a-f]{32}$/.test(map.structural_hash) &&
    typeof arch.architecture_hash === "string" &&
    /^[0-9a-f]{64}$/.test(arch.architecture_hash);
  let compareOk = true;
  let compareMsg = "single-snapshot hash format verified";
  if (args.compareMapPath && fs.existsSync(args.compareMapPath)) {
    const m2 = JSON.parse(fs.readFileSync(args.compareMapPath, "utf8"));
    if (m2.structural_hash !== map.structural_hash) {
      compareOk = false;
      compareMsg = `structural_hash mismatch: ${map.structural_hash} vs ${m2.structural_hash}`;
    } else {
      compareMsg = `structural_hash matched (${map.structural_hash})`;
    }
  }
  if (args.compareArchPath && fs.existsSync(args.compareArchPath)) {
    const a2 = JSON.parse(fs.readFileSync(args.compareArchPath, "utf8"));
    if (a2.architecture_hash !== arch.architecture_hash) {
      compareOk = false;
      compareMsg += `; architecture_hash mismatch: ${arch.architecture_hash} vs ${a2.architecture_hash}`;
    } else {
      compareMsg += `; architecture_hash matched (${arch.architecture_hash})`;
    }
  }
  check("B-10", hashShapeOk && compareOk, `${compareMsg}`);

  // B-11: Zero .env* secret values in outputs, and .agents/ & audit/ remain in file inventory with any .env* keys extracted
  const secplanOutputTexts = [
    fs.readFileSync(args.mapPath, "utf8"),
    fs.readFileSync(args.archPath, "utf8"),
    ...[
      path.join(args.secplanDir, "codebase-report.md"),
      path.join(args.secplanDir, "security-architecture.md"),
      path.join(args.secplanDir, "semantic-annotations.json"),
    ]
      .filter((p) => fs.existsSync(p))
      .map((p) => fs.readFileSync(p, "utf8")),
  ];

  // Check actual secret-key values from .env* files (NEVER print values!)
  const leakedKeys = [];
  const envFilesOnDisk = walkDir(targetDir).filter((rel) => {
    const base = path.posix.basename(rel);
    return base === ".env" || base.startsWith(".env.");
  });
  for (const rel of envFilesOnDisk) {
    if (path.posix.basename(rel) === ".env.example") continue;
    const raw = fs.readFileSync(path.join(targetDir, rel), "utf8");
    for (const line of raw.split(/\r?\n/)) {
      const t = line.trim();
      if (!t || t.startsWith("#")) continue;
      const eq = t.indexOf("=");
      if (eq <= 0) continue;
      const key = t.slice(0, eq).trim();
      const val = t.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
      if (val.length < 12) continue;
      if (!/(?:key|secret|token|password|passwd|pwd|auth|credential|dsn|private)/i.test(key)) continue;
      if (secplanOutputTexts.some((txt) => txt.includes(val))) {
        leakedKeys.push(`${rel}:${key}`);
      }
    }
  }

  // Check .agents/ and audit/ remain in inventory (files[] or excluded[])
  const hasAgentsInInventory =
    (map.files || []).some((f) => f.path.startsWith(".agents/")) ||
    (map.excluded || []).some(
      (e) =>
        (typeof e.path === "string" && e.path.startsWith(".agents/")) ||
        (typeof e.dir === "string" && (e.dir === ".agents" || e.dir.startsWith(".agents/")))
    );
  const hasAuditInInventory =
    (map.files || []).some((f) => f.path.startsWith("audit/")) ||
    (map.excluded || []).some(
      (e) =>
        (typeof e.path === "string" && e.path.startsWith("audit/")) ||
        (typeof e.dir === "string" && (e.dir === "audit" || e.dir.startsWith("audit/")))
    );

  // If any .env* files live under .agents/ or audit/, confirm their keys were extracted
  const nonRuntimeEnvMissingKeys = [];
  const allMapEnvNames = new Set((map.env_vars || []).map((e) => e.name));
  for (const rel of envFilesOnDisk) {
    if (!rel.startsWith(".agents/") && !rel.startsWith("audit/")) continue;
    const raw = fs.readFileSync(path.join(targetDir, rel), "utf8");
    for (const line of raw.split(/\r?\n/)) {
      const t = line.trim();
      if (!t || t.startsWith("#")) continue;
      const eq = t.indexOf("=");
      if (eq <= 0) continue;
      const key = t.slice(0, eq).trim();
      if (key && !allMapEnvNames.has(key)) {
        nonRuntimeEnvMissingKeys.push(`${rel}:${key}`);
      }
    }
  }

  check(
    "B-11",
    leakedKeys.length === 0 &&
      hasAgentsInInventory &&
      hasAuditInInventory &&
      nonRuntimeEnvMissingKeys.length === 0,
    `leakedSecretKeys=${leakedKeys.length}, agentsInInventory=${hasAgentsInInventory}, auditInInventory=${hasAuditInInventory}, nonRuntimeDotenvMissingKeys=${nonRuntimeEnvMissingKeys.length}`
  );

  const failed = results.filter((r) => !r.pass);
  if (args.json) {
    console.log(JSON.stringify({ ok: failed.length === 0, results }, null, 2));
  } else {
    for (const r of results) {
      console.log(`[${r.pass ? "PASS" : "FAIL"}] ${r.id}: ${r.detail}`);
    }
    console.log(`\nOracle Summary: ${results.length - failed.length}/${results.length} passed.`);
  }
  process.exit(failed.length === 0 ? 0 : 1);
}

main();
