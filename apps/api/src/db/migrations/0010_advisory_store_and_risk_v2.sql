-- Phase 2, WP-2.1 and WP-2.3: the advisory store, the exploit feeds, and risk v2 for every finding.
--
-- Advisory, EPSS and KEV rows are public reference data: no tenant_id, no row-level security, and the
-- application role may only read them. The feed import writes them through the owning role, the same
-- way migrations and seeding do. The risk tables are tenant data and get forced row-level security
-- like every other tenant table.
--
-- Everything is additive. Risk v1 stays in scan_findings.risk and extra.risk, untouched, so nothing
-- that reads it changes. Scores and probabilities are double precision so they come back as numbers.

-- 1. Advisories, as OSV publishes them -----------------------------------------------------------

-- COLLATE "C" orders ids by their bytes, which is the order of OSV's zip files, so the snapshot the
-- scanner reads can be exported in exactly the order the refresh used to write it.
CREATE TABLE IF NOT EXISTS spectra.advisory (
  id            text COLLATE "C" PRIMARY KEY,
  aliases       text[] NOT NULL DEFAULT '{}',
  summary       text NOT NULL DEFAULT '',
  modified      timestamptz NOT NULL,
  -- Kept as OSV wrote it, so the exported snapshot is unchanged byte for byte.
  published     text,
  withdrawn     timestamptz,
  cvss_vector   text,
  cvss_score    double precision CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)),
  cvss_source   text CHECK (cvss_source IS NULL OR cvss_source IN ('vector','label')),
  is_malicious  boolean NOT NULL DEFAULT false,
  cwe_ids       integer[] NOT NULL DEFAULT '{}',
  -- The record itself; NULL when the import's raw policy leaves it out (malicious-package records
  -- are most of npm and add little). raw_sha256 identifies the record either way.
  raw           jsonb,
  raw_sha256    text NOT NULL,
  imported_at   timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_advisory_aliases ON spectra.advisory USING gin (aliases);

-- One row per affected entry of a record, per ecosystem. entry_index is the entry's position in the
-- record: some records name the same package more than once, with different ranges.
CREATE TABLE IF NOT EXISTS spectra.advisory_affected (
  advisory_id  text COLLATE "C" NOT NULL REFERENCES spectra.advisory(id) ON DELETE CASCADE,
  ecosystem    text NOT NULL CHECK (ecosystem IN ('npm','PyPI','Maven','NuGet','Go','crates.io','Packagist','RubyGems')),
  entry_index  smallint NOT NULL,
  package      text NOT NULL,
  ranges       jsonb NOT NULL DEFAULT '[]'::jsonb,
  versions     text[] NOT NULL DEFAULT '{}',
  PRIMARY KEY (advisory_id, ecosystem, entry_index)
);
CREATE INDEX IF NOT EXISTS idx_advisory_affected_package ON spectra.advisory_affected (ecosystem, package);

-- Which functions an advisory is about: from the ecosystem's own data, from fix commits, or reviewed
-- by a person. Reachability (WP-2.2) reads this; no symbols means "unknown", never "not reachable".
CREATE TABLE IF NOT EXISTS spectra.vulnerable_symbol (
  advisory_id   text COLLATE "C" NOT NULL REFERENCES spectra.advisory(id) ON DELETE CASCADE,
  ecosystem     text NOT NULL CHECK (ecosystem IN ('npm','PyPI','Maven','NuGet','Go','crates.io','Packagist','RubyGems')),
  package       text NOT NULL,
  symbol        text NOT NULL,
  source        text NOT NULL CHECK (source IN ('curated','fix_diff','metadata')),
  confidence    text NOT NULL CHECK (confidence IN ('high','medium','low')),
  evidence_url  text,
  reviewed_by   text,
  note          text,
  imported_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (advisory_id, ecosystem, package, symbol)
);
CREATE INDEX IF NOT EXISTS idx_vulnerable_symbol_package ON spectra.vulnerable_symbol (ecosystem, package);

-- Packages whose import name is not their package name (pyyaml is imported as yaml).
CREATE TABLE IF NOT EXISTS spectra.package_import_name (
  ecosystem    text NOT NULL CHECK (ecosystem IN ('npm','PyPI','Maven','NuGet','Go','crates.io','Packagist','RubyGems')),
  package      text NOT NULL,
  import_name  text NOT NULL,
  source       text NOT NULL CHECK (source IN ('curated','metadata','rule')),
  PRIMARY KEY (ecosystem, package, import_name)
);

-- 2. Exploit intelligence ------------------------------------------------------------------------

-- EPSS by day, so a change in a finding's rank can be traced to the score that caused it.
CREATE TABLE IF NOT EXISTS spectra.epss_score (
  cve            text NOT NULL,
  score_date     date NOT NULL,
  epss           double precision NOT NULL CHECK (epss >= 0 AND epss <= 1),
  percentile     double precision NOT NULL CHECK (percentile >= 0 AND percentile <= 1),
  model_version  text NOT NULL,
  PRIMARY KEY (cve, score_date)
);
CREATE INDEX IF NOT EXISTS idx_epss_score_latest ON spectra.epss_score (cve, score_date DESC);

CREATE OR REPLACE VIEW spectra.epss_latest AS
  SELECT DISTINCT ON (cve) cve, score_date, epss, percentile, model_version
    FROM spectra.epss_score
   ORDER BY cve, score_date DESC;

-- The CISA Known Exploited Vulnerabilities catalogue. removed_at marks an entry that left the
-- catalogue; it no longer counts as exploited from then on.
CREATE TABLE IF NOT EXISTS spectra.kev_entry (
  cve                 text PRIMARY KEY,
  date_added          date NOT NULL,
  due_date            date,
  ransomware          boolean NOT NULL DEFAULT false,
  vendor_project      text,
  product             text,
  vulnerability_name  text,
  catalog_version     text,
  removed_at          timestamptz,
  imported_at         timestamptz NOT NULL DEFAULT now()
);

-- One row per import run, so every score can say which feed data it used.
CREATE TABLE IF NOT EXISTS spectra.feed_import (
  id           text PRIMARY KEY,
  feed         text NOT NULL CHECK (feed IN ('osv','epss','kev','symbols','import_names')),
  source       text NOT NULL,
  sha256       text,
  started_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz,
  records      integer NOT NULL DEFAULT 0,
  inserted     integer NOT NULL DEFAULT 0,
  updated      integer NOT NULL DEFAULT 0,
  unchanged    integer NOT NULL DEFAULT 0,
  detail       jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_feed_import_latest ON spectra.feed_import (feed, finished_at DESC);

-- Reference data: the application reads it and never writes it.
GRANT SELECT ON spectra.advisory, spectra.advisory_affected, spectra.vulnerable_symbol, spectra.package_import_name,
  spectra.epss_score, spectra.epss_latest, spectra.kev_entry, spectra.feed_import TO aise_app;

-- 3. How important a project is: 1 low (x0.8), 2 normal (x1.0), 3 crown jewel (x1.25) --------------

ALTER TABLE spectra.projects ADD COLUMN IF NOT EXISTS criticality smallint NOT NULL DEFAULT 2;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'projects_criticality_check') THEN
    ALTER TABLE spectra.projects ADD CONSTRAINT projects_criticality_check CHECK (criticality BETWEEN 1 AND 3);
  END IF;
END $$;

-- 4. Risk v2 per finding ---------------------------------------------------------------------------

-- The current bucket, score and reasons. previous_bucket and bucket_since change only when the
-- bucket does, so "moved up from Attend on 2 Oct" stays readable however often it is re-scored.
CREATE TABLE IF NOT EXISTS spectra.finding_risk (
  tenant_id        text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id       text NOT NULL REFERENCES spectra.scan_findings(id) ON DELETE CASCADE,
  bucket           text NOT NULL CHECK (bucket IN ('act','attend','track_star','track')),
  bucket_rank      smallint NOT NULL CHECK (bucket_rank BETWEEN 0 AND 3),
  score            double precision NOT NULL CHECK (score >= 0 AND score <= 100),
  override         text CHECK (override IS NULL OR override IN ('malicious','hygiene')),
  inputs           jsonb NOT NULL DEFAULT '{}'::jsonb,
  reasons          jsonb NOT NULL DEFAULT '[]'::jsonb,
  notes            jsonb NOT NULL DEFAULT '[]'::jsonb,
  previous_bucket  text CHECK (previous_bucket IS NULL OR previous_bucket IN ('act','attend','track_star','track')),
  bucket_since     text NOT NULL,
  engine_version   text NOT NULL,
  feeds            jsonb NOT NULL DEFAULT '{}'::jsonb,
  computed_at      text NOT NULL,
  PRIMARY KEY (tenant_id, finding_id)
);

-- Every change of bucket, append only. A score that moves within its bucket is not a new entry.
CREATE TABLE IF NOT EXISTS spectra.finding_risk_history (
  id               text PRIMARY KEY,
  tenant_id        text NOT NULL REFERENCES spectra.tenants(id) ON DELETE CASCADE,
  finding_id       text NOT NULL REFERENCES spectra.scan_findings(id) ON DELETE CASCADE,
  bucket           text NOT NULL CHECK (bucket IN ('act','attend','track_star','track')),
  previous_bucket  text CHECK (previous_bucket IS NULL OR previous_bucket IN ('act','attend','track_star','track')),
  score            double precision NOT NULL CHECK (score >= 0 AND score <= 100),
  inputs           jsonb NOT NULL DEFAULT '{}'::jsonb,
  reasons          jsonb NOT NULL DEFAULT '[]'::jsonb,
  engine_version   text NOT NULL,
  trigger          text NOT NULL CHECK (trigger IN ('scan','feeds','criticality')),
  scan_id          text,
  computed_at      text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_finding_risk_history ON spectra.finding_risk_history (tenant_id, finding_id, computed_at DESC);

CALL spectra.enable_tenant_rls('finding_risk', 'finding_risk_history');
-- The history is appended to, never rewritten.
REVOKE UPDATE, DELETE ON spectra.finding_risk_history FROM aise_app;
