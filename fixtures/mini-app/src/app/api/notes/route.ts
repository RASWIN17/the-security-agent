import { NextRequest, NextResponse } from "next/server";
import { createAnonNotesStore, createLedgerRepo } from "@/lib/stores";
import { fetchPartnerSummary } from "@/lib/externalClient";
import { readDynamicFlag } from "@/lib/flags";

export async function GET(req: NextRequest) {
  const slug = req.nextUrl.searchParams.get("slug") || "welcome";
  const notes = await createAnonNotesStore();
  const note = await notes.readNote(slug);
  const ledger = await createLedgerRepo();
  const recent = await ledger.listRecent();
  const summary = readDynamicFlag("ENABLE_PARTNER_SYNC")
    ? await fetchPartnerSummary("https://partner.example.com/summary")
    : "";
  return NextResponse.json({ note, recent, summary });
}
