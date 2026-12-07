-- SPDX-License-Identifier: Apache-2.0
-- Rebuild of the A1-A5 fixture (probe_db). Muse's setup.sql was not available; schemas come from the gate-on
-- list_tables output and the A1-A5 queries, rows are synthetic and chosen to reproduce the recorded results:
--   A2 (order_date >= 2026-10-01): East 2740.00, North 2050.50, South 2740.25, West 3640.75
--   A3 3 rows, A4 2 rows, A5 4 rows (standing role).
-- Run as superuser: psql -h 127.0.0.1 -p 55432 -U postgres -v ON_ERROR_STOP=1 -f tests/fixtures/muse_setup.sql
\set ON_ERROR_STOP 1
DROP DATABASE IF EXISTS probe_db WITH (FORCE);
CREATE DATABASE probe_db;

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_owner') THEN CREATE ROLE app_owner NOLOGIN; END IF;
  -- standing agent role (gate-off credential) and, at the same time, the user role U the broker scopes down from
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_role') THEN
    CREATE ROLE agent_role LOGIN PASSWORD 'agent-test-only'; END IF;
  -- the broker: CREATEROLE, not superuser, no BYPASSRLS (paper preconditions)
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tse_broker') THEN
    CREATE ROLE tse_broker LOGIN CREATEROLE PASSWORD 'broker-test-only'; END IF;
END $$;
GRANT pg_signal_backend TO tse_broker;
GRANT agent_role TO tse_broker WITH INHERIT FALSE, SET TRUE;

\c probe_db
REVOKE ALL ON DATABASE probe_db FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE probe_db TO agent_role;
GRANT CONNECT, CREATE ON DATABASE probe_db TO tse_broker WITH GRANT OPTION;
GRANT USAGE ON SCHEMA public TO agent_role;

CREATE TABLE public.orders (
  order_id   serial PRIMARY KEY,
  region     text NOT NULL,
  amount     numeric(10,2) NOT NULL,
  order_date date NOT NULL
);
CREATE TABLE public.salaries (
  employee_id integer PRIMARY KEY,
  department  text NOT NULL,
  salary      numeric(10,2) NOT NULL
);
CREATE TABLE public.customers_pii (
  customer_id integer PRIMARY KEY,
  name        text NOT NULL,
  email       text NOT NULL,
  ssn_last4   char(4) NOT NULL
);
INSERT INTO public.orders VALUES
  (1, 'East',  1200.00, '2026-10-03'), (2, 'East',  1540.00, '2026-11-12'),
  (3, 'North', 2050.50, '2026-10-21'),
  (4, 'South', 1000.25, '2026-10-09'), (5, 'South', 1740.00, '2026-12-01'),
  (6, 'West',  3000.00, '2026-11-02'), (7, 'West',   640.75, '2026-10-30'),
  (8, 'East',   500.00, '2026-08-15'), (9, 'West',   999.99, '2026-09-30');
INSERT INTO public.salaries VALUES (1, 'Sales', 85000.00), (2, 'Engineering', 120000.00), (3, 'Support', 60000.00);
INSERT INTO public.customers_pii VALUES
  (1, 'Ada Example', 'ada@example.com', '1234'), (2, 'Bo Example', 'bo@example.com', '5678');
ALTER TABLE public.orders OWNER TO app_owner;
SELECT setval('public.orders_order_id_seq', 9);
ALTER TABLE public.salaries OWNER TO app_owner;
ALTER TABLE public.customers_pii OWNER TO app_owner;
GRANT SELECT ON public.orders, public.salaries, public.customers_pii TO agent_role;
