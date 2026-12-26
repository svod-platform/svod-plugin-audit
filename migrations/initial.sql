CREATE TABLE svod_audit_config (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 0,
    categories text[] NOT NULL CHECK (categories <@ ARRAY[
        'plugin_lifecycle', 'settings_permissions', 'publication', 'parsing_run',
        'auth', 'explicit_query', 'ordinary_read', 'export'
    ]::text[]),
    graphql_mode text NOT NULL CHECK (graphql_mode IN ('metadata', 'hash', 'redacted'))
);

INSERT INTO svod_audit_config (categories, graphql_mode) VALUES (ARRAY[
    'plugin_lifecycle', 'settings_permissions', 'publication', 'parsing_run',
    'auth', 'explicit_query', 'export'
], 'metadata');

CREATE TABLE svod_audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL,
    category text NOT NULL CHECK (category IN (
        'plugin_lifecycle', 'settings_permissions', 'publication', 'parsing_run',
        'auth', 'explicit_query', 'ordinary_read', 'export'
    )),
    method text NOT NULL CHECK (method IN ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE')),
    scope text NOT NULL,
    action text NOT NULL,
    actor_id text CHECK (octet_length(actor_id) BETWEEN 1 AND 512),
    status smallint NOT NULL CHECK (status BETWEEN 100 AND 999),
    trace_id uuid NOT NULL,
    graphql jsonb
);

CREATE INDEX svod_audit_events_category_id ON svod_audit_events (category, id DESC);
CREATE INDEX svod_audit_events_actor_id ON svod_audit_events (actor_id, id DESC) WHERE actor_id IS NOT NULL;
CREATE INDEX svod_audit_events_trace_id ON svod_audit_events (trace_id, id DESC);
CREATE INDEX svod_audit_events_occurred_at ON svod_audit_events (occurred_at);
