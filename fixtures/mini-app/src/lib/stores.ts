export class LedgerRepository {
  constructor(
    private readonly supabaseClient: { from(table: string): any },
    private readonly tableName = "job_ledger"
  ) {}

  async listRecent() {
    return this.supabaseClient.from(this.tableName).select("id, job_key").limit(10);
  }
}

export class AnonNotesStore {
  constructor(
    private readonly supabaseClient: { from(table: string): any },
    private readonly tableName = "public_notes_cache"
  ) {}

  async readNote(slug: string) {
    return this.supabaseClient.from(this.tableName).select("body").eq("slug", slug).maybeSingle();
  }
}

export class DormantMetricsStore {
  constructor(
    private readonly supabaseClient: { rpc(fn: string, args: Record<string, unknown>): any }
  ) {}

  async ping() {
    return this.supabaseClient.rpc("touch_dormant_metrics", {});
  }
}

export async function makeStore() {
  const url = process.env.SUPABASE_URL || "";
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
  const { createClient } = await import("@supabase/supabase-js");
  const client = createClient(url, serviceKey, { auth: { persistSession: false } });

  return {
    async saveLedgerRow(jobKey: string) {
      return client.from("job_ledger").insert({ job_key: jobKey });
    },
    async pruneExpired() {
      return client.rpc("prune_job_ledger", {});
    },
  };
}

export async function createLedgerRepo(): Promise<LedgerRepository> {
  const url = process.env.SUPABASE_URL || "";
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
  const { createClient } = await import("@supabase/supabase-js");
  const client = createClient(url, serviceKey, { auth: { persistSession: false } });
  return new LedgerRepository(client);
}

export async function createAnonNotesStore(): Promise<AnonNotesStore> {
  const url = process.env.SUPABASE_URL || "";
  const anonKey = process.env.SUPABASE_ANON_KEY || "";
  const { createClient } = await import("@supabase/supabase-js");
  const client = createClient(url, anonKey, { auth: { persistSession: false } });
  return new AnonNotesStore(client);
}
