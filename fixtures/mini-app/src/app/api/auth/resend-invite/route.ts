import { NextRequest, NextResponse } from "next/server";
import { createServerClient } from "@supabase/ssr";
import { findLocalUser } from "@/lib/localDb";

export async function POST(req: NextRequest) {
  const body = await req.json();
  findLocalUser(String(body.userId || ""));
  const supabase = createServerClient(
    process.env.SUPABASE_URL || "",
    process.env.SUPABASE_ANON_KEY || "",
    { cookies: { getAll: () => [], setAll: () => {} } }
  );
  await supabase.auth.resend({ type: "signup", email: String(body.email || "") });
  return NextResponse.json({ resent: true });
}
