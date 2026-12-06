#!/bin/bash
# mk.sh VERSION BIN: write a small archive with BIN, the limdm-server binary
# built from tag vVERSION, into ./vVERSION.archive (see README.md).
# Needs a PostgreSQL server; PSQL, PGHOST, PGPORT and PGUSER as for psql.
set -euo pipefail
v=$1 bin=$2
PSQL=${PSQL:-psql}
host=${PGHOST:-127.0.0.1} port=${PGPORT:-5432} user=${PGUSER:-postgres}
db=limdm_tag_${v//./}
P="$PSQL -h $host -p $port -U $user -v ON_ERROR_STOP=1 -q"
$P -d postgres -c "DROP DATABASE IF EXISTS $db WITH (FORCE)" -c "CREATE DATABASE $db LOCALE 'C' TEMPLATE template0"
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
mkdir -p "$w/out" "$w/rel"
export LIMDM_DATABASE_URL="postgres://$user@$host:$port/$db?sslmode=disable"
export LIMDM_CA_DIR=$w/ca LIMDM_RELEASE_DIR=$w/rel LIMDM_PUBLIC_URL=https://mdm.test LIMDM_AGENT_URL=https://mdm.test:8443 LIMDM_LOCAL_LOGIN=true
export LIMDM_SESSION_KEY=$(printf '07%.0s' $(seq 32))
# first run: creates the keys and the schema, finds no configuration
"$bin" backup create -if-configured
# recipient: the public key of identity.txt
$P -d "$db" <<SQL
INSERT INTO settings(key, value) VALUES ('backup', '{"recipients":["age18xss4ev354ntgth6anq8uny3d5kvcstv5yzakky4t9zdxlpm8c4sdlm0ph"],"targets":[{"name":"l","kind":"local","dir":"$w/out"}]}')
  ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;
INSERT INTO devices(id, cert_serial, cert_not_after, hostname) VALUES ('d1','old',now(),'d1'), ('d2','old',now(),'d2');
SQL
"$bin" backup create -reason test
cp "$w"/out/*.lbk "v$v.archive"
$P -d postgres -c "DROP DATABASE $db WITH (FORCE)"
