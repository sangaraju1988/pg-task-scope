# SPDX-License-Identifier: Apache-2.0
import os
import subprocess
import pathlib

import psycopg
import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PORT = int(os.environ.get("PGTS_PORT", "55432"))
SUPER = f"host=127.0.0.1 port={PORT} user=postgres dbname=postgres"
BROKER_PW = "broker-test-only"


def admin_dsn(db: str) -> str:
    return f"host=127.0.0.1 port={PORT} dbname={db} user=tse_broker password={BROKER_PW}"


def load(sql_file: str) -> None:
    subprocess.run(["psql", "-q", "-X", "-h", "127.0.0.1", "-p", str(PORT), "-U", "postgres", "-d", "postgres",
                    "-v", "ON_ERROR_STOP=1", "-f", str(ROOT / "tests" / "fixtures" / sql_file)],
                   check=True, capture_output=True)


@pytest.fixture(scope="session", autouse=True)
def cluster():
    subprocess.run([str(ROOT / "scripts" / "pg-local.sh"), "start"], check=True, capture_output=True)
    for f in ("muse_setup.sql", "unit_setup.sql"):
        load(f)
    yield


def leftovers() -> tuple[int, int]:
    with psycopg.connect(SUPER, autocommit=True) as c:
        roles = c.execute("select count(*) from pg_roles where rolname ~ '^tse_[rl]_[0-9a-f]{12}$'").fetchone()[0]
        dbs = [r[0] for r in c.execute("select datname from pg_database where datname in ('probe_db','pgts_unit','justified_db')")]
    ns = 0
    for d in dbs:
        with psycopg.connect(SUPER.replace("dbname=postgres", f"dbname={d}"), autocommit=True) as c:
            ns += c.execute("select count(*) from pg_namespace where nspname ~ '^tse_[0-9a-f]{12}$'").fetchone()[0]
    return ns, roles


@pytest.fixture(scope="session", autouse=True)
def justified_fixture(cluster):
    load("justified_setup.sql")
