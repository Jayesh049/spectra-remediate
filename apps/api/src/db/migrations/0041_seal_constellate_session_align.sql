-- Additive perfection gaps (Phases 4–7): SEAL expiry, CONSTELLATE stop weight, session reauth.

ALTER TABLE spectra.approval_requests
  ADD COLUMN IF NOT EXISTS expires_at text;

ALTER TABLE spectra.entities
  ADD COLUMN IF NOT EXISTS is_stop boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS popularity integer NOT NULL DEFAULT 0;

ALTER TABLE spectra.incident_alerts
  ADD COLUMN IF NOT EXISTS linked_by text;

ALTER TABLE spectra.sessions
  ADD COLUMN IF NOT EXISTS reauth_at text,
  ADD COLUMN IF NOT EXISTS idle_timeout_seconds integer NOT NULL DEFAULT 43200,
  ADD COLUMN IF NOT EXISTS absolute_timeout_seconds integer NOT NULL DEFAULT 86400;
