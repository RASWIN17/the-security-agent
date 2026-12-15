import { NextRequest, NextResponse } from "next/server";
import { createServerClient } from "@supabase/ssr";

export async function POST(_req: NextRequest) {
  const supabase = createServerClient(
    process.env.SUPABASE_URL || "",
    process.env.SUPABASE_ANON_KEY || "",
    { cookies: { getAll: () => [], setAll: () => {} } }
  );
  await supabase.auth.signOut();
  return NextResponse.json({ signedOut: true });
}
