#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  compileCodebaseMap,
  type StructuralMap,
  type StructuralMapEntryPoint,
} from "./compiler.js";
import {
  createWorkspaceJail,
  JailEscapeError,
  type WorkspaceJail,
} from "./jail.js";
import { sortUtf8, toPosix } from "./utils/determinism.js";

export class MissingWorkspaceRootError extends Error {
  public readonly code = "MISSING_WORKSPACE_ROOT" as const;

  constructor() {
    super(
      "MCP server refuses to start without an explicit workspace root. Provide --root <dir> or set SECPLAN_WORKSPACE_ROOT.",
    );
    this.name = "MissingWorkspaceRootError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/**
 * Resolves the mandatory explicit workspace root from CLI `--root <dir>` or
 * `SECPLAN_WORKSPACE_ROOT`. Refuses to start (throws) if neither is provided.
 */
export function resolveExplicitWorkspaceRoot(
  argv: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): string {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--root") {
      const next = argv[i + 1];
      if (next && next.trim().length > 0 && !next.startsWith("--")) {
        return next.trim();
      }
      throw new MissingWorkspaceRootError();
    }
    if (arg.startsWith("--root=")) {
      const val = arg.slice("--root=".length).trim();
      if (val.length > 0) {
        return val;
      }
      throw new MissingWorkspaceRootError();
    }
  }

  const fromEnv = env["SECPLAN_WORKSPACE_ROOT"]?.trim();
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv;
  }

  throw new MissingWorkspaceRootError();
}

export interface GetEntryPointResult {
  found: boolean;
  route_id: string;
  entry_point: StructuralMapEntryPoint | null;
}

export interface GetReverseDependentsResult {
  file_paths: string[];
  reverse_dependents: string[];
}

export interface Engine1McpHandlers {
  mapCodebase(): Promise<StructuralMap>;
  getEntryPoint(args: { route_id: string }): Promise<GetEntryPointResult>;
  getReverseDependents(args: {
    file_paths: string[];
  }): Promise<GetReverseDependentsResult>;
}

export interface Engine1McpServerInstance {
  server: McpServer;
  jail: WorkspaceJail;
  handlers: Engine1McpHandlers;
}

function queryReverseDependentsFromExistingDb(
  jail: WorkspaceJail,
  posixPaths: readonly string[],
): string[] | null {
  let dbAbs: string;
  try {
    dbAbs = jail.assertExistingInsideJail(".secplan/map.db");
  } catch (err) {
    if (err instanceof JailEscapeError) {
      throw err;
    }
    return null;
  }

  const db = new DatabaseSync(dbAbs, { readOnly: true });
  try {
    if (posixPaths.length === 0) return [];
    const normalized = sortUtf8([...new Set(posixPaths.map(toPosix))]);
    const rows = db
      .prepare(
        `WITH RECURSIVE rev(path) AS (
           SELECT fe.src_path
           FROM file_edges fe
           JOIN json_each(?) seed ON fe.dst_path = seed.value
           UNION
           SELECT fe.src_path
           FROM file_edges fe
           JOIN rev r ON fe.dst_path = r.path
         )
         SELECT path FROM rev`,
      )
      .all(JSON.stringify(normalized)) as unknown as Array<{ path: string }>;

    return sortUtf8(rows.map((r) => r.path));
  } finally {
    db.close();
  }
}

function readExistingStructuralMap(jail: WorkspaceJail): StructuralMap | null {
  try {
    const mapAbs = jail.assertExistingInsideJail(".secplan/structural-map.json");
    const raw = fs.readFileSync(mapAbs, "utf8");
    return JSON.parse(raw) as StructuralMap;
  } catch (err) {
    if (err instanceof JailEscapeError) {
      throw err;
    }
    return null;
  }
}

/**
 * Creates a fixed-root, read-only jailed Engine 1 MCP server exposing:
 * - `map_codebase()`
 * - `get_entry_point({ route_id })`
 * - `get_reverse_dependents({ file_paths: string[] })`
 */
export function createEngine1McpServer(
  explicitRootOrJail: string | WorkspaceJail,
): Engine1McpServerInstance {
  if (
    typeof explicitRootOrJail === "string" &&
    explicitRootOrJail.trim().length === 0
  ) {
    throw new MissingWorkspaceRootError();
  }

  // Lock workspace root ONCE at startup.
  const jail =
    typeof explicitRootOrJail === "string"
      ? createWorkspaceJail(explicitRootOrJail)
      : explicitRootOrJail;

  const handlers: Engine1McpHandlers = {
    async mapCodebase(): Promise<StructuralMap> {
      const compiled = await compileCodebaseMap(jail);
      return compiled.map;
    },

    async getEntryPoint(args: {
      route_id: string;
    }): Promise<GetEntryPointResult> {
      let map = readExistingStructuralMap(jail);
      if (!map) {
        map = (await compileCodebaseMap(jail)).map;
      }
      const hit =
        map.entry_points.find((ep) => ep.route_id === args.route_id) ?? null;
      return {
        found: hit !== null,
        route_id: args.route_id,
        entry_point: hit,
      };
    },

    async getReverseDependents(args: {
      file_paths: string[];
    }): Promise<GetReverseDependentsResult> {
      // Validate EVERY path against the fixed workspace jail using `assertPathInsideJail`
      // so deleted files inside root succeed while any outside escape throws JAIL_ESCAPE.
      const validatedRelPosix: string[] = [];
      for (const rawPath of args.file_paths) {
        const validatedAbs = jail.assertPathInsideJail(rawPath);
        const rel = toPosix(path.relative(jail.rootReal, validatedAbs));
        validatedRelPosix.push(rel);
      }

      const sortedInput = sortUtf8([...new Set(validatedRelPosix)]);

      // Query existing SQLite DB directly so edges targeting recently deleted files
      // remain queryable prior to cleanup. Compile once only if map.db does not exist.
      let rev = queryReverseDependentsFromExistingDb(jail, sortedInput);
      if (rev === null) {
        await compileCodebaseMap(jail);
        rev = queryReverseDependentsFromExistingDb(jail, sortedInput) ?? [];
      }

      return {
        file_paths: sortedInput,
        reverse_dependents: rev,
      };
    },
  };

  const server = new McpServer({
    name: "secplan-engine1-mapper",
    version: "1.0.0",
  });

  server.registerTool(
    "map_codebase",
    {
      description:
        "Maps the locked workspace codebase deterministically and returns the structural map JSON.",
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
      },
    },
    async () => {
      try {
        const map = await handlers.mapCodebase();
        return {
          content: [{ type: "text", text: JSON.stringify(map, null, 2) }],
        };
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "get_entry_point",
    {
      description:
        "Retrieves factual metadata, middlewares, guards, validators, and traced DB reads/writes for a specific route_id.",
      inputSchema: {
        route_id: z.string().min(1),
      },
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
      },
    },
    async ({ route_id }) => {
      try {
        const res = await handlers.getEntryPoint({ route_id });
        return {
          content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
        };
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  server.registerTool(
    "get_reverse_dependents",
    {
      description:
        "Returns transitive reverse dependents for workspace file paths (including deleted paths inside the locked root).",
      inputSchema: {
        file_paths: z.array(z.string().min(1)),
      },
      annotations: {
        readOnlyHint: true,
        idempotentHint: true,
      },
    },
    async ({ file_paths }) => {
      try {
        const res = await handlers.getReverseDependents({ file_paths });
        return {
          content: [{ type: "text", text: JSON.stringify(res, null, 2) }],
        };
      } catch (err) {
        return formatToolError(err);
      }
    },
  );

  return { server, jail, handlers };
}

function formatToolError(err: unknown): {
  isError: true;
  content: Array<{ type: "text"; text: string }>;
} {
  if (err instanceof JailEscapeError) {
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: JSON.stringify({
            error: err.code,
            message: err.message,
            target_path: err.targetPath,
          }),
        },
      ],
    };
  }
  const message = err instanceof Error ? err.message : String(err);
  return {
    isError: true,
    content: [{ type: "text", text: JSON.stringify({ error: "INTERNAL_ERROR", message }) }],
  };
}

export async function startMcpStdioServer(
  argv: readonly string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env,
): Promise<Engine1McpServerInstance> {
  const explicitRoot = resolveExplicitWorkspaceRoot(argv, env);
  const instance = createEngine1McpServer(explicitRoot);
  const transport = new StdioServerTransport();
  await instance.server.connect(transport);
  return instance;
}

function isExecutedDirectly(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    const selfPath = fs.realpathSync(fileURLToPath(import.meta.url));
    const argPath = fs.realpathSync(entry);
    return process.platform === "win32"
      ? selfPath.toLowerCase() === argPath.toLowerCase()
      : selfPath === argPath;
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  try {
    await startMcpStdioServer(process.argv.slice(2), process.env);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error: ${message}\n`);
    process.exitCode = 1;
  }
}
