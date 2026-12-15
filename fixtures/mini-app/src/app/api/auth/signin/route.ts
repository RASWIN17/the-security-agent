import { NextRequest, NextResponse } from "next/server";
import { createServerClient } from "@supabase/ssr";

export async function POST(req: NextRequest) {
  const body = await req.json();
  const supabase = createServerClient(
    process.env.SUPABASE_URL || "",
    process.env.SUPABASE_ANON_KEY || "",
    { cookies: { getAll: () => [], setAll: () => {} } }
  );
  const { data } = await supabase.auth.signInWithPassword({
    email: String(body.email || ""),
    password: String(body.password || ""),
  });
  return NextResponse.json({ session: Boolean(data?.session) });
}
