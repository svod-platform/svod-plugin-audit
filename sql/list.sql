SELECT id, to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS occurred_at,
       category, method, scope, action, actor_id, status, trace_id, graphql
FROM svod_audit_events
WHERE ($1::bigint IS NULL OR id < $1)
  AND ($2::text IS NULL OR category = $2)
  AND ($3::text IS NULL OR actor_id = $3)
  AND ($4::smallint IS NULL OR status = $4)
  AND ($5::uuid IS NULL OR trace_id = $5)
  AND ($6::bigint IS NULL OR occurred_at >= to_timestamp($6::double precision / 1000))
  AND ($7::bigint IS NULL OR occurred_at < to_timestamp($7::double precision / 1000))
ORDER BY id DESC
LIMIT $8
