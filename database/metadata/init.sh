#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username postgres --dbname datasentinel_metadata \
  --set=metadata_password="$DS_METADATA_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE ds_metadata LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', :'metadata_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ds_metadata')\gexec
REVOKE ALL ON DATABASE datasentinel_metadata FROM PUBLIC;
GRANT CONNECT ON DATABASE datasentinel_metadata TO ds_metadata;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA metadata AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA metadata FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA metadata TO ds_metadata;
CREATE TABLE metadata.audit_events(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, event_type text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE metadata.audit_events OWNER TO ds_metadata;
ALTER ROLE ds_metadata SET statement_timeout = '5s';
SQL
