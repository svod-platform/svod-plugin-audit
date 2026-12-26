INSERT INTO svod_audit_events (category, method, scope, action, actor_id, status, occurred_at, trace_id, graphql)
SELECT $1, $2, $3, $4, $5, $6, to_timestamp($7::bigint::double precision / 1000), $8,
       CASE WHEN c.revision = $9 THEN $10::jsonb END
FROM svod_audit_config c
WHERE c.singleton AND $1 = ANY(c.categories)
