#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username postgres --dbname datasentinel_sandbox \
  --set=sandbox_password="$DS_SANDBOX_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE ds_sandbox LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', :'sandbox_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ds_sandbox')\gexec
REVOKE ALL ON DATABASE datasentinel_sandbox FROM PUBLIC;
GRANT CONNECT,TEMPORARY ON DATABASE datasentinel_sandbox TO ds_sandbox;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA replay AUTHORIZATION ds_sandbox;
REVOKE ALL ON SCHEMA replay FROM PUBLIC;
GRANT USAGE,CREATE ON SCHEMA replay TO ds_sandbox;
CREATE TABLE replay.orders(order_id text PRIMARY KEY, status text NOT NULL, purchase_date date NOT NULL);
ALTER TABLE replay.orders OWNER TO ds_sandbox;
ALTER ROLE ds_sandbox SET statement_timeout = '5s';
ALTER ROLE ds_sandbox SET lock_timeout = '1s';
SQL
