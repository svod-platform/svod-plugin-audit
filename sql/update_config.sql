WITH updated AS (
    UPDATE svod_audit_config
    SET categories = $1, graphql_mode = $2, revision = revision + 1
    WHERE singleton
    RETURNING revision, categories, graphql_mode
), logged AS (
    INSERT INTO svod_audit_events (category, method, scope, action, actor_id, status, occurred_at, trace_id)
    SELECT 'settings_permissions', 'PUT', '/audit/config', 'configure', $3, 200, clock_timestamp(), $4
    FROM updated
)
SELECT revision, categories, graphql_mode FROM updated
