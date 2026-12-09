#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username postgres --dbname datasentinel_source \
  --set=runtime_password="$DS_RUNTIME_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE ds_runtime LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT', :'runtime_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ds_runtime')\gexec
REVOKE ALL ON DATABASE datasentinel_source FROM PUBLIC;
GRANT CONNECT ON DATABASE datasentinel_source TO ds_runtime;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA source AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA source FROM PUBLIC;
GRANT USAGE ON SCHEMA source TO ds_runtime;
ALTER DEFAULT PRIVILEGES IN SCHEMA source GRANT SELECT ON TABLES TO ds_runtime;
CREATE TABLE source.orders(order_id text PRIMARY KEY, status text NOT NULL, purchase_date date NOT NULL);
CREATE TABLE source.order_items(order_id text NOT NULL, item_id integer NOT NULL, price_cents bigint, freight_cents bigint, PRIMARY KEY(order_id,item_id));
CREATE TABLE source.order_payments(order_id text NOT NULL, payment_sequence integer NOT NULL, payment_cents bigint, PRIMARY KEY(order_id,payment_sequence));
INSERT INTO source.orders VALUES ('o1','delivered','2026-01-05'),('o2','delivered','2026-01-06'),('o3','canceled','2026-01-07'),('o4','delivered','2026-02-01');
INSERT INTO source.order_items VALUES ('o1',1,10000,2000),('o1',2,5000,500),('o2',1,15000,0),('o3',1,99900,0),('o4',1,8000,1000);
INSERT INTO source.order_payments VALUES ('o1',1,10000),('o1',2,7500),('o2',1,15000),('o3',1,99900),('o4',1,9000);
GRANT SELECT ON ALL TABLES IN SCHEMA source TO ds_runtime;
ALTER ROLE ds_runtime SET statement_timeout = '5s';
ALTER ROLE ds_runtime SET lock_timeout = '1s';
SQL
