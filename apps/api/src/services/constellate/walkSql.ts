/**
 * PostgreSQL recursive WALK CTE (starter-kit parity for WP-4.2 / T-P4-GR-01..04).
 * Entity ids are text; edges are directed rows (insert both directions for undirected).
 */

export const ENTITY_GRAPH_WALK_SQL = `
WITH RECURSIVE walk (entity_id, depth, path) AS (
    SELECT $2::text, 0, ARRAY[$2::text]
  UNION ALL
    SELECT nxt.dst, w.depth + 1, w.path || nxt.dst
      FROM walk w
      CROSS JOIN LATERAL (
            SELECT e.dst
              FROM entity_edges e
              JOIN entities x ON x.tenant_id = e.tenant_id AND x.id = e.dst
             WHERE e.tenant_id = $1
               AND e.src = w.entity_id
               AND ($5::timestamptz IS NULL OR e.ts >= $5::timestamptz)
               AND ($6::timestamptz IS NULL OR e.ts <= $6::timestamptz)
               AND COALESCE(x.is_stop, false) = false
             ORDER BY e.weight DESC, e.ts DESC
             LIMIT $4
      ) nxt
     WHERE w.depth < $3
       AND NOT nxt.dst = ANY (w.path)
)
SELECT entity_id, min(depth)::int AS depth
  FROM walk
 GROUP BY entity_id
 ORDER BY depth, entity_id
`;
