import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { findBearerRecordByHash } from "@/lib/localDb";

export interface BearerAuthOutcome {
  valid: boolean;
  userId?: string;
  statusCode?: number;
}

export function errorJson(message: string, status: number): NextResponse {
  return NextResponse.json({ error: message }, { status });
}

export async function requireBearer(authHeader?: string | null): Promise<BearerAuthOutcome> {
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return { valid: false, statusCode: 401 };
  }
  const rawToken = authHeader.slice(7).trim();
  const digest = crypto.createHash("sha256").update(rawToken).digest("hex");
  const record = findBearerRecordByHash(digest);
  if (!record) {
    return { valid: false, statusCode: 401 };
  }
  return { valid: true, userId: record.id };
}

export function checkCronAuth(req: NextRequest): boolean {
  const secret = (process.env.SCHEDULER_TOKEN || "").trim();
  if (!secret) return false;
  const header = req.headers.get("authorization") || "";
  if (!header.startsWith("Bearer ")) return false;
  const candidate = header.slice(7).trim();
  if (candidate.length !== secret.length) return false;
  return crypto.timingSafeEqual(Buffer.from(candidate, "utf8"), Buffer.from(secret, "utf8"));
}
