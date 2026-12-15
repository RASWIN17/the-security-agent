import { NextRequest, NextResponse } from "next/server";
import { checkCronAuth, errorJson } from "@/lib/guards";
import { makeStore } from "@/lib/stores";

export async function GET(req: NextRequest) {
  if (!checkCronAuth(req)) {
    return errorJson("Unauthorized", 401);
  }
  const store = await makeStore();
  await store.pruneExpired();
  return NextResponse.json({ ok: true });
}
