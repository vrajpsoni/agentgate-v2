#!/bin/sh
# Puts AgentGate online for ChatGPT behind a temporary secret link. Press Ctrl+C to take it offline.
cd "$(dirname "$0")" || exit 1
LOG=$(mktemp)
cloudflared tunnel --url http://127.0.0.1:8000 >"$LOG" 2>&1 &
TUNNEL=$!
trap 'kill $TUNNEL 2>/dev/null; rm -f "$LOG"' EXIT
trap 'exit 0' INT TERM HUP
for i in $(seq 60); do
  HOST=$(grep -oE '[a-z0-9-]+\.trycloudflare\.com' "$LOG" | grep -v '^api\.' | head -1)
  [ -n "$HOST" ] && break
  sleep 1
done
[ -n "$HOST" ] || { echo "Tunnel did not start:"; cat "$LOG"; exit 1; }
.venv/bin/python mcp_server.py --http --port 8000 --public-host "$HOST"
