import { NextRequest, NextResponse } from "next/server";
import { requireBearer } from "@/lib/guards";
import { makeStore } from "@/lib/stores";
import { insertLocalUser } from "@/lib/localDb";

export async function POST(req: NextRequest) {
  const authHeader = req.headers.get("authorization");
  const auth = await requireBearer(authHeader);
  if (!auth.valid || !auth.userId) {
    return NextResponse.json({ error: "Unauthorized" }, { status: auth.statusCode || 401 });
  }
  const payload = await req.json();
  const store = await makeStore();
  await store.saveLedgerRow(String(payload.jobKey || "job"));
  insertLocalUser(auth.userId, String(payload.email || "user@example.com"), "hash");
  return NextResponse.json({ ok: true });
}
