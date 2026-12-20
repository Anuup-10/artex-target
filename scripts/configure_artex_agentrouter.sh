#!/bin/sh
# Lab-only one-off: configure ARTEX on the Kali VM for an LLM gateway (default: Agent Router,
# Anthropic-compatible) and complete the first-run admin password. Runs on the VM; the API key
# is read from the environment and never written to the repository or printed.
#
#   ADMIN_PASSWORD='<choose>' ARTEX_ROUTER_KEY='<llm-key>' sh configure_artex_agentrouter.sh
#
# Optional env: ARTEX_LLM_BASE_URL (default https://agentrouter.org), ARTEX_MODEL
# (default deepseek-v4.1-flash), ARTEX_CLIENT_UA (default claude-cli/2.1.353 (external, cli)).
# Agent Router only answers clients whose User-Agent looks like Claude Code, and it speaks the
# Anthropic Messages API (no /v1 in the base URL).
set -eu

BASE="http://127.0.0.1:8787"
KEY="${ARTEX_ROUTER_KEY:?ARTEX_ROUTER_KEY not set}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:?ADMIN_PASSWORD not set}"
LLM_BASE="${ARTEX_LLM_BASE_URL:-https://agentrouter.org}"
MODEL="${ARTEX_MODEL:-deepseek-v4.1-flash}"
UA="${ARTEX_CLIENT_UA:-claude-cli/2.1.353 (external, cli)}"
SETUP_TOKEN="$(grep -o 'Setup token for the /setup page: [0-9a-f]*' /tmp/artex_boot.log 2>/dev/null | tail -1 | awk '{print $NF}' || true)"
if [ -z "$SETUP_TOKEN" ]; then echo "no setup token in /tmp/artex_boot.log (maybe already set up)"; fi

echo "[1] auth status"
curl -s "$BASE/api/auth/status"; echo

echo "[2] set admin password (if not set)"
curl -s -o /tmp/init.json -w "init=%{http_code}\n" -X POST "$BASE/api/auth/init" -H "Content-Type: application/json" \
  -d "{\"password\":\"$ADMIN_PASSWORD\",\"setup_token\":\"$SETUP_TOKEN\"}"; head -c 200 /tmp/init.json; echo

echo "[3] login (ARTEX username is the fixed server user name)"
TOKEN="$(curl -s -X POST "$BASE/api/auth/login" -H "Content-Type: application/json" -d "{\"username\":\"ARTEX\",\"password\":\"$ADMIN_PASSWORD\"}" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))')"
if [ -z "$TOKEN" ]; then echo "login failed"; exit 1; fi
echo "login ok (token length ${#TOKEN})"

echo "[4] save LLM profile ($LLM_BASE / $MODEL)"
BODY="$(python3 - "$KEY" "$MODEL" "$UA" "$LLM_BASE" <<'PY'
import json, sys
key, model, ua, base = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
print(json.dumps({
    "name": "Agent Router (DeepSeek)" if "agentrouter" in base else "Lab LLM gateway",
    "format": "anthropic",
    "base_url": base,
    "model": model,
    "api_key": key,
    "user_agent": ua,
    "streaming": True,
    "context_window_k": 128,
}))
PY
)"
curl -s -o /tmp/prof.json -w "save=%{http_code}\n" -X POST "$BASE/api/llm/profiles" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "$BODY"
python3 - <<'PY'
import json
d = json.load(open("/tmp/prof.json"))
p = d.get("profile") or d
print("saved profile id:", p.get("id"), "name:", p.get("name"), "format:", p.get("format"), "base_url:", p.get("base_url"), "model:", p.get("model"), "user_agent:", p.get("user_agent"))
PY
PID="$(python3 -c 'import json; d=json.load(open("/tmp/prof.json")); p=d.get("profile") or d; print(p.get("id",""))')"

echo "[5] activate profile $PID"
curl -s -o /tmp/act.json -w "activate=%{http_code}\n" -X POST "$BASE/api/llm/profiles/active" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "{\"id\": $PID}"; head -c 200 /tmp/act.json; echo

echo "[6] active LLM config (GET /api/llm)"
curl -s "$BASE/api/llm" -H "Authorization: Bearer $TOKEN" | python3 -c 'import json,sys; d=json.load(sys.stdin); print({k: d.get(k) for k in d if k != "api_key"})' | head -c 600; echo

echo "[7] LLM test call (POST /api/llm/test with profile_id)"
curl -s -o /tmp/test.json -w "test=%{http_code}\n" --max-time 60 -X POST "$BASE/api/llm/test" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "{\"profile_id\": $PID}"; head -c 400 /tmp/test.json; echo

rm -f /tmp/init.json /tmp/prof.json /tmp/act.json /tmp/test.json
