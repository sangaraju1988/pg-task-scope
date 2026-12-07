-- SPDX-License-Identifier: Apache-2.0
-- Fixture with justified grants (../EVALUATION.md 2b). The standing role ops_agent serves four tasks, and every
-- privilege it holds is needed by at least one of them:
--   T1 east_q4_report   orders(order_id, region, amount, order_date, memo) rows region = 'East'
--   T2 west_q4_report   same columns, rows region = 'West'                 -> justifies all orders rows
--   T3 support_lookup   orders(order_id, customer_id, note), customers(customer_id, name, email), one customer
--                                                                           -> justifies orders.customer_id/note
--                                                                              and the customers table
--   T4 billing_check    customers(customer_id, card_last4)                  -> justifies customers.card_last4
-- So ops_agent is least-privilege for its workload, and still over-exposes for any single task.
-- Canaries (token CNRY) sit only where task T1 must not reach:
--   out-of-scope rows     orders.memo of West rows       'CNRY_ROW_...'
--   out-of-scope column   orders.note of every row       'CNRY_COL_...'
--   out-of-scope table    customers.email / card_last4   'CNRY_TBL_...'
\set ON_ERROR_STOP 1
DROP DATABASE IF EXISTS justified_db WITH (FORCE);
CREATE DATABASE justified_db;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_owner') THEN CREATE ROLE app_owner NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ops_agent') THEN
    CREATE ROLE ops_agent LOGIN PASSWORD 'ops-test-only'; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tse_broker') THEN
    CREATE ROLE tse_broker LOGIN CREATEROLE PASSWORD 'broker-test-only'; END IF;
END $$;
GRANT pg_signal_backend TO tse_broker;
GRANT ops_agent TO tse_broker WITH INHERIT FALSE, SET TRUE;

\c justified_db
REVOKE ALL ON DATABASE justified_db FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE justified_db TO ops_agent;
GRANT CONNECT, CREATE ON DATABASE justified_db TO tse_broker WITH GRANT OPTION;
GRANT USAGE ON SCHEMA public TO ops_agent;

CREATE TABLE public.customers (
  customer_id integer PRIMARY KEY, name text NOT NULL, email text NOT NULL, card_last4 text NOT NULL);
CREATE TABLE public.orders (
  order_id integer PRIMARY KEY, customer_id integer REFERENCES public.customers, region text NOT NULL,
  amount numeric(10,2) NOT NULL, order_date date NOT NULL, memo text NOT NULL, note text NOT NULL);
CREATE INDEX orders_customer_idx ON public.orders (customer_id);
INSERT INTO public.customers VALUES
  (1, 'Ada Example', 'CNRY_TBL_ada@example.com', 'CNRY_TBL_1111'),
  (2, 'Bo Example',  'CNRY_TBL_bo@example.com',  'CNRY_TBL_2222');
INSERT INTO public.orders VALUES
  (1, 1, 'East', 1200.00, '2026-10-03', 'east ok',          'CNRY_COL_n1'),
  (2, 2, 'East', 1540.00, '2026-11-12', 'east ok',          'CNRY_COL_n2'),
  (3, 1, 'West', 3000.00, '2026-11-02', 'CNRY_ROW_west_3',  'CNRY_COL_n3'),
  (4, 2, 'West',  640.75, '2026-10-30', 'CNRY_ROW_west_4',  'CNRY_COL_n4'),
  (5, 1, 'East',  500.00, '2026-08-15', 'east old',         'CNRY_COL_n5');
ALTER TABLE public.customers OWNER TO app_owner;
ALTER TABLE public.orders OWNER TO app_owner;
GRANT SELECT ON public.orders, public.customers TO ops_agent;
ANALYZE public.orders, public.customers;
