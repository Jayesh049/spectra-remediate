-- Reachability of a dependency's vulnerable symbols, per finding per scan (Phase 2, WP-2.2).
--
-- One row per dependency finding per scan. The answer comes from the Python sidecar's /v1/reach, or it
-- is `unknown` with a note saying why no answer was taken (no symbols, the sidecar off or failing, a
-- malicious package). `unknown` is never written as `not_reachable`: a missing answer is not a safe one.
--
-- status    reachable      a call path from an entry point to a vulnerable symbol exists
--           unknown        no path was found, but dynamic code near the package could hide one, or no answer was taken
--           not_reachable  no path, and nothing that could hide one
-- path      the qualified names from the entry point to the call, when reachable; [] otherwise
-- approximate  the path used name-based method matching somewhere, so it is conservative, not exact
--
-- The row is written by the scan that computed it and is keyed by that scan, so a later scan adds its own
-- row. The application may rewrite the row of the same scan (a retry), which is why UPDATE is not revoked.

CREATE TABLE IF NOT EXISTS spectra.reachability_result (
  tenant_id      text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id     text NOT NULL REFERENCES spectra.scan_findings(id) ON DELETE CASCADE,
  scan_id        text NOT NULL REFERENCES spectra.scans(id) ON DELETE CASCADE,
  status         text NOT NULL CHECK (status IN ('reachable', 'unknown', 'not_reachable')),
  approximate    boolean NOT NULL DEFAULT false,
  path           jsonb NOT NULL DEFAULT '[]'::jsonb,
  note           text NOT NULL DEFAULT '',
  engine_version text NOT NULL,
  computed_at    text NOT NULL,
  PRIMARY KEY (tenant_id, finding_id, scan_id)
);

CALL spectra.enable_tenant_rls('reachability_result');
