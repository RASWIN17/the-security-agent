ALTER TABLE public.job_ledger DROP COLUMN IF EXISTS legacy_bucket;

CREATE OR REPLACE FUNCTION public.prune_job_ledger()
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  DELETE FROM public.job_ledger WHERE finished_at < NOW();
END;
$$;

CREATE OR REPLACE FUNCTION public.touch_dormant_metrics()
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  INSERT INTO public.dormant_metrics (id) VALUES ('ping') ON CONFLICT DO NOTHING;
END;
$$;
