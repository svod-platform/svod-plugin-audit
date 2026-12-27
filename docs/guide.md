# Integration and operations

[Back to overview](../README.md)

## Request capture

The middleware observes GET, HEAD, POST, PUT, PATCH and DELETE requests whose matched Axum route is available. It records the HTTP response status after processing, not the success or failure of a domain transaction. Authentication endpoints, lifecycle operations, publication and parsing are classified separately from ordinary reads. Other mutations fall into the settings/permissions category. Classification is based on route and action; it does not inspect a domain action's payload.

| Category | Examples | Initial state |
| --- | --- | --- |
| `plugin_lifecycle` | Install, activate, stop, update plugins | Enabled |
| `settings_permissions` | Settings, administration and RBAC changes | Enabled |
| `publication` | Publication, revocation and rollback commands | Enabled |
| `parsing_run` | Run, execute, parse, import and related commands | Enabled |
| `auth` | Sign-in, tokens, sessions and account security | Enabled |
| `explicit_query` | Explicit GraphQL, history and integration queries | Enabled |
| `ordinary_read` | Other ordinary GET/HEAD requests | Disabled |
| `export` | Export and download routes | Enabled |

A record includes an event ID, UTC timestamp, category, method, matched route template (scope), classified action, optional actor ID, HTTP status and trace ID. The actor is the authenticated session user, or the result of Bearer identity resolution subject to a 100 ms timeout. An unauthenticated or unresolved actor is null. The route template does not store raw path or query parameters.

The production host attaches audit via the product layer, so rejected requests in an outer host layer, unmatched routes and probe endpoints need not be recorded. An audit event does not prove a specific record was changed or an operation committed in a database. Add application-level domain events separately if needed.

## Configuring capture

Initial policy is installed by the migration. It is persisted in `svod_audit_config`, shared across instances that use the same PostgreSQL database. There are no audit-specific environment variables; the host supplies `Storage`, the product chooses whether to register the plugin and layer, and the admin API controls event capture.

As an administrator, read the current configuration with `GET /api/v1/audit/config`. To replace the entire category set, send a JSON body with `PUT /api/v1/audit/config`; supply the current session CSRF header for state-changing requests when using managed sessions.

Example: capture account/security changes, publication and explicit queries with a hashed GraphQL query document:

```json
{
  "categories": ["auth", "settings_permissions", "publication", "explicit_query"],
  "graphqlMode": "hash"
}
```

Omitted categories are disabled. Repeated categories are rejected. The configuration change and its own audit event are written in one SQL statement regardless of whether the new category set includes settings/permissions. Each process refreshes its policy cache every two seconds; storage-side checks prevent disabled events and stale GraphQL details from being inserted under an old policy revision.

## GraphQL capture modes

For POSTs to `/graphql` and `/ui/connections/{id}/graphql`, the middleware inspects the body without changing the GraphQL endpoint's body limit.

| Mode | Additional stored data |
| --- | --- |
| `metadata` (default) | Operation kind and, when available, operation name (at most 80 bytes) |
| `hash` | Operation kind and SHA-256 of the query string |
| `redacted` | Operation kind and bounded token structure with user-provided identifiers and literals redacted |

Bodies beyond the 64 KiB observation ceiling, malformed bodies or operations that cannot be determined may result in a normal audit event without GraphQL details. Redacted operation text is limited to 2,048 bytes. Variables and raw request/response bodies are not stored by the audit event schema. GraphQL errors can still use HTTP 200.

Avoid putting secrets or personal data in GraphQL operation names. The metadata mode does not redact valid operation names, and a hash is not an anonymity guarantee.

## Searching events

`GET /api/v1/audit/events?category=auth&limit=50` returns JSON with `events` and `nextBefore` (null if no further page). Events are sorted by descending ID. To fetch the next page, preserve the existing filters and set `before` to the returned `nextBefore`.

| Parameter | Meaning |
| --- | --- |
| `before` | Exclusive positive event ID cursor |
| `limit` | 1–100, default 50 |
| `category` | One of the eight category strings |
| `actorId` | Stable, non-empty actor ID (at most 512 bytes, no control characters) |
| `status` | HTTP response status, integer 100–999 |
| `traceId` | Correlation UUID |
| `fromMs` | Inclusive UTC Unix milliseconds |
| `untilMs` | Exclusive UTC Unix milliseconds |

For example, the following combines a correlation ID with a response status filter:

```http
GET /api/v1/audit/events?traceId=11111111-2222-4333-8444-555555555555&status=403
```

Responses have `Cache-Control: no-store`. Invalid filters return 400, unauthenticated access returns 401, and callers without the admin capability receive 403. Authorized requests return 503 if storage is unavailable or the query times out.

## Reliability and data handling

The writer uses a queue of 256 entries and attempts each database write with a two-second timeout. Request recording is best effort, not fail-closed: queue overflow or write failure does not reject the primary request. The telemetry counters `audit.queue_dropped`, `audit.write_failed`, `audit.config_read_failed`, `audit.actor_resolution_timeout`, and `audit.api_unavailable` (component/event names) help identify degraded capture. The actual metric names depend on the telemetry implementation.

`flush` waits up to ten seconds for queued work to be processed; it does not retry failed writes or guarantee durability. Abrupt termination may lose pending entries. A successful configuration update is recorded synchronously, unlike ordinary events. The migration creates indexed tables `svod_audit_events` and `svod_audit_config`, but no automatic purge/retention job or immutable external journal is provided. Establish a database backup, retention and access policy appropriate to the deployment. Audit metadata can still contain personal information (such as stable actor IDs and timestamps).

The [SQL integration test](../tests/postgres.sh) checks filtered paging, configuration revision handling, and persistence across a PostgreSQL restart. Unit tests cover access checks, classification, GraphQL capture and redaction.
