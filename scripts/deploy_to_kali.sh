#!/usr/bin/env bash
# Sync the local artex_target project to the Kali VM and restart the site.
# Usage (from Git Bash on the Windows host):  bash scripts/deploy_to_kali.sh
# Optional: ARTEX_ADMIN_TOKEN=... to write an admin token into config.local.json on the VM.
set -euo pipefail

VM_USER="${VM_USER:-kali}"
VM_HOST="${VM_HOST:-192.168.80.128}"
KEY="${KEY:-D:/FYP/context/artex-fyp/keys/kali_lab}"
KNOWN="${KNOWN:-D:/FYP/context/artex-fyp/keys/known_hosts}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
DST="~/artex_target"

SSH=(ssh -i "$KEY" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no -o "UserKnownHostsFile=$KNOWN" "$VM_USER@$VM_HOST")

echo "[*] packing $SRC"
tar -C "$SRC" -czf - \
    --exclude='__pycache__' --exclude='*.pyc' --exclude='uploads' --exclude='outbox' \
    --exclude='reports' --exclude='logs' --exclude='honeypot' --exclude='evidence' \
    --exclude='config.local.json' --exclude='*.local.json' \
    . | "${SSH[@]}" "mkdir -p $DST && tar -xzf - -C $DST && echo unpacked"

echo "[*] tests on VM"
"${SSH[@]}" "cd $DST && python3 -m unittest discover -s tests 2>&1 | tail -3"

echo "[*] stopping old site (sudo -n)"
# The kill and the start must be SEPARATE ssh invocations: if the start command is on the same
# remote command line, the remote shell's own argv contains "site_app.run" and pkill kills it.
"${SSH[@]}" "sudo -n pkill -f '[s]ite_app.run' || true; sleep 1; true"
echo "[*] starting site on port 80 (sudo -n)"
"${SSH[@]}" "cd $DST && (sudo -n setsid nohup python3 -u -m site_app.run --config config.local.json --port 80 > site.log 2>&1 < /dev/null &) ; sleep 3; curl -s -o /dev/null -w 'site=%{http_code}\n' http://127.0.0.1/"

echo "[*] done"
