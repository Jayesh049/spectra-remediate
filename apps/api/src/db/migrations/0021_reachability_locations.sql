-- The file and line of each hop of a reachability path (Phase 2, WP-2.3: clickable hops in the Findings UI).
--
-- locations holds one entry per name in path: {qualname, path, line} for a project function, and nulls
-- for a library symbol such as yaml.load. An empty array for rows written before this column existed,
-- and for every unknown or not_reachable row, which has no path.

ALTER TABLE spectra.reachability_result ADD COLUMN IF NOT EXISTS locations jsonb NOT NULL DEFAULT '[]'::jsonb;
