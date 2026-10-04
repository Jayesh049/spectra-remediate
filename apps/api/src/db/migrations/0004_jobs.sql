-- Phase 0, WP-0.5: how a background worker takes work without seeing across tenants.
--
-- The worker has no session, so it has no tenant, and row-level security shows it nothing. It takes
-- one job at a time through this function, which hands back the job together with the tenant that
-- owns it; the worker then opens a transaction for that tenant and does the work there. The tenant
-- comes from the job row, never from anything the job payload says.

CREATE OR REPLACE FUNCTION spectra.claim_job()
  RETURNS TABLE (id text, tenant_id text, type text, payload_json text)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = spectra, public
  AS $$
  DECLARE
    picked spectra.jobs%ROWTYPE;
  BEGIN
    SELECT * INTO picked
      FROM spectra.jobs
     WHERE status = 'queued'
     ORDER BY created_at
     FOR UPDATE SKIP LOCKED
     LIMIT 1;

    IF NOT FOUND THEN
      RETURN;
    END IF;

    UPDATE spectra.jobs
       SET status = 'running', updated_at = to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
     WHERE spectra.jobs.id = picked.id;

    id := picked.id;
    tenant_id := picked.tenant_id;
    type := picked.type;
    payload_json := picked.payload_json;
    RETURN NEXT;
  END;
  $$;

REVOKE ALL ON FUNCTION spectra.claim_job() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION spectra.claim_job() TO aise_app;
