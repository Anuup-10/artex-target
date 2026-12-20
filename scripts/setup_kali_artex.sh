#!/usr/bin/env bash
# Prepare the Kali VM (192.168.80.128) for the ARTeX lab demonstration.
# Run as the 'kali' user:   ARTEX_DB_PASSWORD='<choose-a-lab-password>' bash scripts/setup_kali_artex.sh
#
# Installs: Node.js/npm (for ARTEX's embedded UI), PostgreSQL 16+ and clones the maintained
# ARTEX fork BaaRai/ARTEX into ~/ARTEX. Docker is NOT installed: ARTEX is built/run from source
# (the VM needs Go >= 1.22; Kali 2026.1 ships Go 1.27). Nothing here contacts any host other
# than the package mirrors and GitHub.
#
# Lab-only: the DB password and the LLM key are read from the environment and never written
# into the repository. The LLM key is configured later through ARTEX's own profile API/UI
# (see scripts/configure_artex_agentrouter.sh).
set -euo pipefail

ARTEX_REPO="${ARTEX_REPO:-https://github.com/BaaRai/ARTEX.git}"
ARTEX_DIR="${ARTEX_DIR:-$HOME/ARTEX}"
ARTEX_DB_PASSWORD="${ARTEX_DB_PASSWORD:?set ARTEX_DB_PASSWORD to a lab-only database password}"
ARTEX_DB_USER="${ARTEX_DB_USER:-artex}"
ARTEX_DB_NAME="${ARTEX_DB_NAME:-artex}"

echo "[*] apt update + prerequisites (IPv4 mirrors: the VM has no global IPv6 route)"
sudo -n apt-get -o Acquire::ForceIPv4=true update -y
sudo -n apt-get -o Acquire::ForceIPv4=true install -y --no-install-recommends \
    ca-certificates curl git build-essential postgresql postgresql-contrib nodejs npm openssl jq

echo "[*] versions"
go version || true
node --version || true
npm --version || true
psql --version || true

echo "[*] PostgreSQL: start cluster, listen on IPv4 loopback too, create role/db"
sudo -n systemctl enable --now postgresql || true
# Debian's default listen_addresses='localhost' can resolve to ::1 only on this VM; make sure
# 127.0.0.1 is included so ARTEX can reach the database.
PG_CONF="$(sudo -n -u postgres psql -tAc 'SHOW config_file')"
if ! sudo -n grep -q "listen_addresses = '127.0.0.1,::1'" "$PG_CONF" 2>/dev/null; then
  sudo -n cp "$PG_CONF" "$PG_CONF.bak-artex"
  sudo -n sed -i "s/^#\?listen_addresses *=.*/listen_addresses = '127.0.0.1,::1'/" "$PG_CONF"
  sudo -n systemctl restart postgresql || sudo -n pg_ctlcluster 18 main restart
fi
sudo -n -u postgres psql -v ON_ERROR_STOP=0 <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '${ARTEX_DB_USER}') THEN
    CREATE ROLE ${ARTEX_DB_USER} LOGIN PASSWORD '${ARTEX_DB_PASSWORD}';
  ELSE
    ALTER ROLE ${ARTEX_DB_USER} WITH PASSWORD '${ARTEX_DB_PASSWORD}';
  END IF;
END \$\$;
SQL
sudo -n -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname = '${ARTEX_DB_NAME}'" | grep -q 1 || \
  sudo -n -u postgres createdb -O "${ARTEX_DB_USER}" "${ARTEX_DB_NAME}"

echo "[*] clone ARTEX fork -> $ARTEX_DIR"
if [ ! -d "$ARTEX_DIR/.git" ]; then
  git clone --depth 1 "$ARTEX_REPO" "$ARTEX_DIR"
else
  git -C "$ARTEX_DIR" pull --ff-only || true
fi

echo "[*] build ARTEX from source (frontend then Go with embedded UI)"
cd "$ARTEX_DIR"
# config.json: copy the example and point it at the local PostgreSQL (port 5432, the password above)
if [ -f config.example.json ] && [ ! -f config.json ]; then
  cp config.example.json config.json
fi
python3 - "$ARTEX_DIR/config.json" "$ARTEX_DB_USER" "$ARTEX_DB_PASSWORD" "$ARTEX_DB_NAME" <<'PY'
import json, sys
path, user, pw, db = sys.argv[1:5]
try:
    cfg = json.load(open(path))
except Exception:
    cfg = {}
cfg["database"] = {"host": "127.0.0.1", "port": 5432, "user": user, "password": pw, "dbname": db, "sslmode": "disable"}
json.dump(cfg, open(path, "w"), indent=2)
PY
chmod 600 config.json
if [ -f .env.example ] && [ ! -f .env ]; then cp .env.example .env; fi

# Frontend static export -> server/webui/dist (npm ci --ignore-scripts avoids the husky prepare hook)
if [ -d web ]; then
  (cd web && npm ci --ignore-scripts --no-audit --no-fund && NEXT_TELEMETRY_DISABLED=1 npm run build:static)
  mkdir -p server/webui/dist
  cp -r web/out/. server/webui/dist/
fi
# Go build with the UI embedded. GOFLAGS=-p=2 keeps memory use low on a small VM.
GOFLAGS=-p=2 CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex

echo "[*] done. Next steps:"
echo "    1) start ARTEX in the lab:  ~/artex_target/scripts/start_artex_lab.sh   (console http://127.0.0.1:8787)"
echo "    2) first-run setup: read the setup token printed in the startup log, then run"
echo "       ADMIN_PASSWORD='<choose>' ARTEX_ROUTER_KEY='<llm-key>' sh ~/artex_target/scripts/configure_artex_agentrouter.sh"
echo "    3) add the target http://127.0.0.1 in the ARTEX console."
