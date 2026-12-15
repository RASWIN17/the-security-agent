ALTER TABLE public.job_ledger ADD COLUMN IF NOT EXISTS legacy_bucket TEXT;
DROP FUNCTION IF EXISTS public.prune_job_ledger();
DROP FUNCTION IF EXISTS public.touch_dormant_metrics();
