#!/bin/sh
# Throwaway PostgreSQL 16 cluster for tests: ./.pgdata, port 55432, log_statement=all.
# Usage: scripts/pg-local.sh start|stop|status|reset      (macOS / BSD sh compatible)
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
PGDATA="$HERE/.pgdata"
PORT=${PGTS_PORT:-55432}
SOCK=${PGTS_SOCKDIR:-/tmp/pgts-$PORT}
LOG="$PGDATA/server.log"
case "${1:-start}" in
  start)
    if [ ! -f "$PGDATA/PG_VERSION" ]; then
      initdb -D "$PGDATA" -U postgres --auth-local=trust --auth-host=scram-sha-256 -E UTF8 --locale=C >/dev/null
      # passwordless mode: task logins over the Unix socket, peer-authenticated as the broker's OS user
      # (regex role names in pg_hba/pg_ident need PostgreSQL 16+)
      printf 'tse %s /^tse_l_[0-9a-f]{12}$\n' "$(id -un)" >> "$PGDATA/pg_ident.conf"
      cat > "$PGDATA/pg_hba.conf" <<HBA
local all /^tse_l_[0-9a-f]{12}\$ peer map=tse
local all postgres trust
host  all postgres 127.0.0.1/32 trust
host  all all      127.0.0.1/32 scram-sha-256
host  all all      ::1/128      scram-sha-256
HBA
      cat >> "$PGDATA/postgresql.conf" <<CONF
port = $PORT
listen_addresses = '127.0.0.1'
unix_socket_directories = '$SOCK'
log_statement = 'all'
log_line_prefix = '%m [%p] %u@%d '
log_connections = on
password_encryption = 'scram-sha-256'
max_connections = 200
CONF
    fi
    mkdir -p "$SOCK"
    pg_ctl -D "$PGDATA" -l "$LOG" -w status >/dev/null 2>&1 || pg_ctl -D "$PGDATA" -l "$LOG" -w start >/dev/null
    echo "postgres $(postgres --version | awk '{print $3}') on 127.0.0.1:$PORT, log $LOG" ;;
  stop)   pg_ctl -D "$PGDATA" -w stop -m fast >/dev/null 2>&1 || true ;;
  status) pg_ctl -D "$PGDATA" status ;;
  reset)  "$0" stop; rm -rf "$PGDATA"; "$0" start ;;
esac
