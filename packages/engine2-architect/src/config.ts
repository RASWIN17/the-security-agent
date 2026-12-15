import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import {
  RouteAuthClassSchema,
  type RouteAuthClass,
} from "./schemas/architecture-output.js";
import { stripControlChars } from "./utils/sanitize.js";

export class ConfigLoadError extends Error {
  public readonly code = "CONFIG_LOAD_ERROR" as const;

  constructor(message: string) {
    super(message.replace(/[\r\n]+/g, " ").trim());
    this.name = "ConfigLoadError";
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export const RouteOverrideEntrySchema = z.object({
  class: RouteAuthClassSchema,
  reason: z.string().min(1),
});

export type RouteOverrideEntry = z.infer<typeof RouteOverrideEntrySchema>;
export type RouteOverridesMap = Readonly<Record<string, RouteOverrideEntry>>;

const Engine2SectionSchema = z.object({
  route_overrides: z.record(z.string(), RouteOverrideEntrySchema).default({}),
});

const Engine2ConfigFileSchema = z.union([
  z.object({
    engine2: Engine2SectionSchema,
  }),
  Engine2SectionSchema,
]);

export interface LoadedEngine2Config {
  route_overrides: Record<string, RouteOverrideEntry>;
}

/**
 * Loads and validates an Engine 2 JSON configuration file (`--config <path>`),
 * supporting both unified `{ engine2: { route_overrides } }` repo configs and
 * standalone `{ route_overrides }` Engine 2 configs.
 */
export function loadEngine2Config(configPath: string): LoadedEngine2Config {
  const resolved = path.resolve(configPath);
  if (!fs.existsSync(resolved)) {
    throw new ConfigLoadError(
      `Configuration file not found: ${configPath}`,
    );
  }

  let rawText: string;
  try {
    rawText = fs.readFileSync(resolved, "utf8");
  } catch (err) {
    throw new ConfigLoadError(
      `Unable to read configuration file "${configPath}": ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch (err) {
    throw new ConfigLoadError(
      `Malformed JSON in configuration file "${configPath}": ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }

  const validated = Engine2ConfigFileSchema.safeParse(parsedJson);
  if (!validated.success) {
    const first = validated.error.issues[0];
    throw new ConfigLoadError(
      `Invalid configuration file "${configPath}" (${first?.path.join(".") || "root"}): ${first?.message ?? "validation failed"}`,
    );
  }

  const section =
    "engine2" in validated.data ? validated.data.engine2 : validated.data;

  const cleanedOverrides: Record<string, RouteOverrideEntry> = {};
  for (const [rawKey, entry] of Object.entries(section.route_overrides)) {
    const cleanKey = stripControlChars(rawKey).trim();
    const cleanReason = stripControlChars(entry.reason).trim();
    if (!cleanKey || !cleanReason) {
      throw new ConfigLoadError(
        `Invalid route_override entry in "${configPath}": key and reason must be non-empty.`,
      );
    }
    const authClass: RouteAuthClass = entry.class;
    cleanedOverrides[cleanKey] = {
      class: authClass,
      reason: cleanReason,
    };
  }

  return { route_overrides: cleanedOverrides };
}
