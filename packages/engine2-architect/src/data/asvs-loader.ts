import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { sha256Hex } from "../utils/hash.js";

export type AsvsLevel = "L1" | "L2" | "L3";

const RawAsvsRequirementSchema = z.object({
  chapter_id: z.string(),
  chapter_name: z.string(),
  section_id: z.string(),
  section_name: z.string(),
  req_id: z.string().regex(/^V\d+\.\d+\.\d+$/),
  req_description: z.string().min(1),
  L: z.enum(["1", "2", "3"]),
});

const RawAsvsFlatFileSchema = z.object({
  requirements: z.array(RawAsvsRequirementSchema).min(1),
});

export interface AsvsRequirement {
  chapter_id: string;
  chapter_name: string;
  section_id: string;
  section_name: string;
  req_id: string;
  req_description: string;
  raw_level: "1" | "2" | "3";
  level: AsvsLevel;
}

export interface AsvsCatalogData {
  sha256: string;
  requirements: readonly AsvsRequirement[];
  byId: ReadonlyMap<string, AsvsRequirement>;
}

const LEVEL_MAP: Record<"1" | "2" | "3", AsvsLevel> = {
  "1": "L1",
  "2": "L2",
  "3": "L3",
};

/**
 * Explicit ASVS 5.0.0 level mapping: `"1" -> "L1"`, `"2" -> "L2"`, `"3" -> "L3"`.
 */
export function mapAsvsRawLevel(raw: "1" | "2" | "3"): AsvsLevel {
  return LEVEL_MAP[raw];
}

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const defaultDataDir = path.resolve(currentDir, "..", "..", "data");

let cachedAsvs: AsvsCatalogData | null = null;

export function getAsvsDataDir(): string {
  return defaultDataDir;
}

/**
 * Loads the vendored official OWASP ASVS 5.0.0 flat JSON, verifies its
 * LF-normalized SHA-256 against `data/asvs-5.0.0.sha256`, and maps `L`
 * (`"1"|"2"|"3"`) to `"L1"|"L2"|"L3"`.
 */
export function loadAsvsCatalog(dataDir: string = defaultDataDir): AsvsCatalogData {
  if (dataDir === defaultDataDir && cachedAsvs) {
    return cachedAsvs;
  }

  const jsonPath = path.join(dataDir, "asvs-5.0.0.json");
  const shaPath = path.join(dataDir, "asvs-5.0.0.sha256");

  const rawJsonText = fs.readFileSync(jsonPath, "utf8").replace(/\r\n/g, "\n");
  const expectedSha = fs.readFileSync(shaPath, "utf8").trim().toLowerCase();
  const actualSha = sha256Hex(rawJsonText);

  if (actualSha !== expectedSha) {
    throw new Error(
      `Vendored ASVS 5.0.0 SHA-256 mismatch: expected ${expectedSha}, got ${actualSha}`,
    );
  }

  const parsed = RawAsvsFlatFileSchema.parse(JSON.parse(rawJsonText));
  const requirements: AsvsRequirement[] = parsed.requirements.map((r) => ({
    chapter_id: r.chapter_id,
    chapter_name: r.chapter_name,
    section_id: r.section_id,
    section_name: r.section_name,
    req_id: r.req_id,
    req_description: r.req_description,
    raw_level: r.L,
    level: mapAsvsRawLevel(r.L),
  }));

  const byId = new Map<string, AsvsRequirement>();
  for (const req of requirements) {
    byId.set(req.req_id, req);
  }

  const result: AsvsCatalogData = {
    sha256: expectedSha,
    requirements,
    byId,
  };

  if (dataDir === defaultDataDir) {
    cachedAsvs = result;
  }
  return result;
}
