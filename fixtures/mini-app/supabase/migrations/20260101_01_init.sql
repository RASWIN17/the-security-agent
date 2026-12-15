CREATE TABLE IF NOT EXISTS public.accounts (
  id UUID PRIMARY KEY,
  email TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Accounts view own row"
  ON public.accounts FOR SELECT
  USING (auth.uid() = id);

CREATE POLICY "Accounts update own row"
  ON public.accounts FOR UPDATE
  USING (auth.uid() = id);

CREATE TABLE IF NOT EXISTS public.vault_secrets (
  id UUID PRIMARY KEY,
  account_id UUID NOT NULL,
  encrypted_token TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.vault_secrets ENABLE ROW LEVEL SECURITY;

CREATE POLICY "Vault secrets view own"
  ON public.vault_secrets FOR SELECT
  USING (auth.uid() = account_id);

CREATE POLICY "Vault secrets insert own"
  ON public.vault_secrets FOR INSERT
  WITH CHECK (auth.uid() = account_id);

CREATE TABLE IF NOT EXISTS public.job_ledger (
  id BIGSERIAL PRIMARY KEY,
  job_key TEXT NOT NULL,
  legacy_bucket TEXT NOT NULL,
  finished_at TIMESTAMPTZ NULL
);

ALTER TABLE public.job_ledger ENABLE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS public.public_notes_cache (
  slug TEXT PRIMARY KEY,
  body TEXT NOT NULL
);

ALTER TABLE public.public_notes_cache ENABLE ROW LEVEL SECURITY;

CREATE TABLE IF NOT EXISTS public.dormant_metrics (
  id TEXT PRIMARY KEY,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.dormant_metrics ENABLE ROW LEVEL SECURITY;
