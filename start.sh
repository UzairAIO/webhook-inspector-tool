#!/usr/bin/env bash
# One command: start the inspector, open it in the browser, and keep a tunnl.gg tunnel pointed at it.
# Configure with env vars (or a start.env file next to this script):
#   BACKEND      local backend to forward to        (default http://127.0.0.1:3001)
#   PUBLIC_URL   your stable tunnl.gg URL; empty = random URL each run
#   ENV_FILE     .env with ADYEN_*_HMAC_KEY values  (optional)
#   LOGS         comma-separated backend log files  (optional)
#   HISTORY      file that keeps requests across restarts
#   TUNNEL       set to 0 to run the inspector without a tunnel
#   OPEN         set to 0 to not open the browser
#   HOLD         set to 1 to start holding: webhooks get 200 [accepted] and wait until you deliver them
#   ROUTES       comma-separated "METHOD /path" the tunnel may reach (default: the 3 Adyen webhook routes;
#                a trailing * matches a prefix, ROUTES='*' opens every path)
#   MAX_FLOWS    requests kept in the inspector (default 2000; held webhooks are always kept)
#   HELD_MAX     most webhooks to hold before answering 503 (default 20000)
#   DASH_PORT / PROXY_PORT / WEB_PORT  (defaults 4040 / 4041 / 4042)
umask 077
DIR=$(cd "$(dirname "$0")" && pwd)
INLINE=$(export -p)
[ -f "$DIR/start.env" ] && . "$DIR/start.env"
eval "$INLINE"
BACKEND=${BACKEND:-http://127.0.0.1:3001}
DASH_PORT=${DASH_PORT:-4040}; PROXY_PORT=${PROXY_PORT:-4041}; WEB_PORT=${WEB_PORT:-4042}
HISTORY=${HISTORY:-$HOME/.mitmproxy/webhook-inspector-history.flows}
TUNNEL=${TUNNEL:-1}; OPEN=${OPEN:-1}; HOLD=${HOLD:-0}
EXTRA=()
[ -n "$ROUTES" ] && EXTRA+=(--set "dash_routes=$ROUTES")
[ "$HOLD" = 1 ] && EXTRA+=(--set dash_hold=true)
[ -n "$MAX_FLOWS" ] && EXTRA+=(--set "dash_max_flows=$MAX_FLOWS")
[ -n "$HELD_MAX" ] && EXTRA+=(--set "dash_held_max=$HELD_MAX")

command -v mitmweb >/dev/null || { echo "mitmweb not found. Install it with: uv tool install mitmproxy (or pipx install mitmproxy)"; exit 1; }
for p in $DASH_PORT $PROXY_PORT $WEB_PORT; do
  (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null && { echo "Port $p is already in use (inspector already running?)"; exit 1; }
done

T=$(head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n')
mkdir -p "$(dirname "$HISTORY")"
PYTHONUNBUFFERED=1 mitmweb -s "$DIR/webhook_inspector.py" \
  --mode "reverse:$BACKEND" --listen-host 127.0.0.1 --listen-port "$PROXY_PORT" --web-port "$WEB_PORT" \
  --set web_password="$T" --set web_open_browser=false --set keep_host_header=true --set connection_strategy=lazy \
  --set termlog_verbosity=warn --set dash_port="$DASH_PORT" --set dash_public_url="$PUBLIC_URL" \
  --set dash_env_file="$ENV_FILE" --set dash_logs="$LOGS" --set dash_history="$HISTORY" "${EXTRA[@]}" &
M=$!
# Stops everything when the terminal closes: bash runs a trap only between commands, so long ones use `& wait`.
cleanup() {
  trap - INT TERM HUP EXIT
  kill $(jobs -p) 2>/dev/null
  for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 $M 2>/dev/null || break; sleep 0.3; done
  exit 0
}
trap cleanup INT TERM HUP EXIT

until (exec 3<>/dev/tcp/127.0.0.1/$PROXY_PORT) 2>/dev/null && (exec 3<>/dev/tcp/127.0.0.1/$DASH_PORT) 2>/dev/null; do
  kill -0 $M 2>/dev/null || { echo "Inspector failed to start"; exit 1; }
  sleep 0.3
done
U="http://127.0.0.1:$DASH_PORT/?token=$T"
echo "Inspector: $U"
if [ "$HOLD" = 1 ]; then echo "Mode: HOLD. Webhooks get 200 [accepted] and wait in the dashboard until you deliver them to $BACKEND"
else echo "Forwarding to: $BACKEND"; fi
echo "Tunnel can reach: ${ROUTES:-the 3 Adyen webhook routes (everything else gets 404)}"
if [ "$OPEN" = 0 ]; then :
elif command -v xdg-open >/dev/null; then
  setsid env -u CHROME_DESKTOP -u GIO_LAUNCHED_DESKTOP_FILE -u GIO_LAUNCHED_DESKTOP_FILE_PID -u GTK_MODULES xdg-open "$U" >/dev/null 2>&1 &
elif command -v open >/dev/null; then open "$U"; fi

if [ "$TUNNEL" = 0 ]; then echo "No tunnel (TUNNEL=0). Proxy listening on 127.0.0.1:$PROXY_PORT"; wait $M; exit; fi
USER_AT=${PUBLIC_URL:+stable@}
[ -n "$PUBLIC_URL" ] && echo "Public URL: $PUBLIC_URL" || echo "No PUBLIC_URL set: tunnl.gg assigns a random URL (shown below)."
report_url() {
  local seen="" line u
  while IFS= read -r line; do
    printf '%s\n' "$line"
    u=$(printf '%s' "$line" | grep -oE 'https://[A-Za-z0-9-]+\.tunnl\.gg' | head -n1)
    [ -z "$u" ] || [ "$u" = "$seen" ] && continue
    seen=$u
    curl -s -o /dev/null -X POST -H 'X-Dash: 1' -H "Cookie: wi_token=$T" -H 'Content-Type: application/json' \
      --data "{\"url\":\"$u\"}" "http://127.0.0.1:$DASH_PORT/api/public-url" && echo "Public URL now: $u"
  done
}
while true; do
  ssh -n -T -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes \
    -R "80:127.0.0.1:$PROXY_PORT" "${USER_AT}proxy.tunnl.gg" output=json > >(report_url) 2>&1 &
  wait $!
  kill -0 $M 2>/dev/null || { echo "The inspector stopped, so the tunnel is closing too."; exit 1; }
  echo "Tunnel closed, reconnecting in 10s..."; sleep 10 & wait $!
done
