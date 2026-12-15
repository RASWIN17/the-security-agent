import { NextRequest, NextResponse } from "next/server";
import { findLocalUser } from "@/lib/localDb";

export async function GET(req: NextRequest) {
  const userId = req.nextUrl.searchParams.get("id") || "anon";
  const user = findLocalUser(userId);
  return NextResponse.json({ user });
}
