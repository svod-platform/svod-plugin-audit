#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
scratch=$(mktemp -d "${TMPDIR:-/tmp}/svod-audit-pg.XXXXXX")
trap 'pg_ctl -D "$scratch/db" -m fast -w stop >/dev/null 2>&1 || :; rm -rf "$scratch"' EXIT
export PGUSER=postgres PGPORT=5432 LC_ALL=C
initdb -D "$scratch/db" -U "$PGUSER" -A trust --no-locale >/dev/null
server_options="-k '$scratch' -h ''"
pg_ctl -D "$scratch/db" -l "$scratch/postgres.log" -o "$server_options" -w start >/dev/null
psql_args=(-X -v ON_ERROR_STOP=1 -h "$scratch" -d postgres)

psql "${psql_args[@]}" -q -f migrations/initial.sql
{
    printf '%s\n' 'PREPARE audit_append(text,text,text,text,text,smallint,bigint,uuid,bigint,jsonb) AS'
    cat sql/insert.sql
    printf ';\n%s\n' 'PREPARE audit_config(text[],text,text,uuid) AS'
    cat sql/update_config.sql
    cat <<'SQL'
;
EXECUTE audit_append('explicit_query','POST','/graphql','query','admin',200,1760000000000,'11111111-2222-4333-8444-555555555555',0,'{"mode":"metadata","kind":"query","operationName":"Inventory"}');
EXECUTE audit_append('ordinary_read','GET','/objects/{id}','read','admin',200,1760000000000,'11111111-2222-4333-8444-555555555555',0,NULL);
EXECUTE audit_config(ARRAY['explicit_query'],'hash','admin','11111111-2222-4333-8444-555555555555');
EXECUTE audit_append('explicit_query','POST','/graphql','query','admin',400,1760000000001,'11111111-2222-4333-8444-555555555555',0,'{"mode":"metadata","operationName":"Stale"}');
EXECUTE audit_append('explicit_query','POST','/graphql','query','admin',200,1760000000002,'11111111-2222-4333-8444-555555555555',1,'{"mode":"hash","kind":"query","sha256":"example"}');
SQL
} | psql "${psql_args[@]}" -q >/dev/null

pg_ctl -D "$scratch/db" -l "$scratch/postgres.log" -o "$server_options" -m fast -w restart >/dev/null
{
    printf '%s\n' 'PREPARE audit_list(bigint,text,text,smallint,uuid,bigint,bigint,bigint) AS'
    cat sql/list.sql
    cat <<'SQL'
;
CREATE TEMP TABLE page_one AS EXECUTE audit_list(NULL,'explicit_query','admin',NULL,'11111111-2222-4333-8444-555555555555',1760000000000,1760000000003,2);
CREATE TEMP TABLE page_two AS EXECUTE audit_list(3,'explicit_query','admin',200,'11111111-2222-4333-8444-555555555555',1760000000000,1760000000001,2);
SELECT 1 / CASE WHEN (SELECT array_agg(id ORDER BY id DESC) FROM page_one) = ARRAY[4,3]::bigint[]
    AND (SELECT graphql->>'sha256' FROM page_one WHERE id = 4) = 'example'
    AND (SELECT status = 400 AND graphql IS NULL FROM page_one WHERE id = 3)
    AND (SELECT array_agg(id) FROM page_two) = ARRAY[1]::bigint[]
    AND (SELECT graphql->>'operationName' FROM page_two) = 'Inventory'
    AND (SELECT occurred_at FROM page_two) = '2025-10-09T08:53:20.000Z'
    AND (SELECT count(*) FROM svod_audit_events WHERE category = 'ordinary_read') = 0
    AND (SELECT count(*) FROM svod_audit_events WHERE category = 'settings_permissions' AND actor_id = 'admin' AND scope = '/audit/config') = 1
    AND (SELECT revision = 1 AND graphql_mode = 'hash' AND categories = ARRAY['explicit_query'] FROM svod_audit_config)
    THEN 1 ELSE 0 END;
SQL
} | psql "${psql_args[@]}" -q >/dev/null
printf '%s\n' 'Audit SQL: filtered pages, redaction policy, and configuration survived a PostgreSQL restart.'
