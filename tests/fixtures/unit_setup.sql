-- SPDX-License-Identifier: Apache-2.0
-- Small database for library tests: column grants and RLS on the user role bound what a view can return.
\set ON_ERROR_STOP 1
DROP DATABASE IF EXISTS pgts_unit WITH (FORCE);
CREATE DATABASE pgts_unit;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_owner') THEN CREATE ROLE app_owner NOLOGIN; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tse_broker') THEN
    CREATE ROLE tse_broker LOGIN CREATEROLE PASSWORD 'broker-test-only'; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'analyst_u') THEN CREATE ROLE analyst_u NOLOGIN; END IF;
END $$;
GRANT pg_signal_backend TO tse_broker;
GRANT analyst_u TO tse_broker WITH INHERIT FALSE, SET TRUE;
\c pgts_unit
REVOKE ALL ON DATABASE pgts_unit FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT, CREATE ON DATABASE pgts_unit TO tse_broker WITH GRANT OPTION;
GRANT USAGE ON SCHEMA public TO analyst_u;
CREATE TABLE public.sales (id int PRIMARY KEY, region text, amount numeric(10,2), sold_on date, note text, margin numeric);
INSERT INTO public.sales VALUES
  (1,'East',100,'2026-10-01','ok',10),(2,'West',200,'2026-10-02','ok',20),(3,'North',300,'2026-11-03','ok',30),
  (4,'East',400,'2026-09-04','old',40),(5,'O''Hara',50,'2026-10-05','quote',5);
ALTER TABLE public.sales OWNER TO app_owner;
ALTER TABLE public.sales ENABLE ROW LEVEL SECURITY;
-- the user role's entitlement E(u): columns id, region, amount, sold_on, note (not margin); rows other than North
GRANT SELECT (id, region, amount, sold_on, note) ON public.sales TO analyst_u;
CREATE POLICY e_analyst ON public.sales FOR SELECT TO analyst_u USING (region <> 'North');
