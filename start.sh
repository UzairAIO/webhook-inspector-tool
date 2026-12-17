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
#   DASH_PORT / PROXY_PORT / WEB_PORT  (defaults 4040 / 4041 / 4042)
DIR=$(cd "$(dirname "$0")" && pwd)
[ -f "$DIR/start.env" ] && . "$DIR/start.env"
BACKEND=${BACKEND:-http://127.0.0.1:3001}
DASH_PORT=${DASH_PORT:-4040}; PROXY_PORT=${PROXY_PORT:-4041}; WEB_PORT=${WEB_PORT:-4042}
HISTORY=${HISTORY:-$HOME/.mitmproxy/webhook-inspector-history.flows}
TUNNEL=${TUNNEL:-1}; OPEN=${OPEN:-1}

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
  --set dash_env_file="$ENV_FILE" --set dash_logs="$LOGS" --set dash_history="$HISTORY" &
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
echo "Forwarding to: $BACKEND"
if [ "$OPEN" = 0 ]; then :
elif command -v xdg-open >/dev/null; then
  setsid env -u CHROME_DESKTOP -u GIO_LAUNCHED_DESKTOP_FILE -u GIO_LAUNCHED_DESKTOP_FILE_PID -u GTK_MODULES xdg-open "$U" >/dev/null 2>&1 &
elif command -v open >/dev/null; then open "$U"; fi

if [ "$TUNNEL" = 0 ]; then echo "No tunnel (TUNNEL=0). Proxy listening on 127.0.0.1:$PROXY_PORT"; wait $M; exit; fi
USER_AT=${PUBLIC_URL:+stable@}
[ -n "$PUBLIC_URL" ] && echo "Public URL: $PUBLIC_URL" || echo "No PUBLIC_URL set: tunnl.gg assigns a random URL (shown below)."
while true; do
  ssh -n -T -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o ExitOnForwardFailure=yes \
    -R "80:127.0.0.1:$PROXY_PORT" "${USER_AT}proxy.tunnl.gg" output=json &
  wait $!
  kill -0 $M 2>/dev/null || { echo "The inspector stopped, so the tunnel is closing too."; exit 1; }
  echo "Tunnel closed, reconnecting in 10s..."; sleep 10 & wait $!
done
