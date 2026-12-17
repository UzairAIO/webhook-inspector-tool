# Webhook Inspector

An ngrok-style request inspector for webhooks, built as a [mitmproxy](https://mitmproxy.org) addon. It sits between a public tunnel and your local backend and shows every request in a dashboard.

```
tunnel (e.g. tunnl.gg) -> mitmweb reverse proxy + this addon -> your backend
```

## Features

- Live request list with search across bodies, headers and fields (`event:CAPTURE`, `status:4xx`, `psp:…`, `hmac:invalid`, `is:pinned`, `-negation`, …)
- Adyen-aware: summarises notifications and checks the HMAC signature against keys in your `.env`
- Replay, edit & resend, compose new webhooks (optionally HMAC-signed), compare two requests
- Failure testing: answer 500/503/429, add delay, or hold requests and release/drop them
- Payment journeys, backend log lookup around each request, pins and notes
- History across restarts, import/export (JSON, NDJSON, CSV, HAR), copy as cURL/fetch/Markdown
- Light and dark theme, desktop alerts for failures

## Run

Requires mitmproxy 12+ (`uv tool install mitmproxy`).

```bash
T=$(head -c16 /dev/urandom | od -An -tx1 | tr -d ' \n')
mitmweb -s webhook_inspector.py \
  --mode reverse:http://127.0.0.1:3001 --listen-host 127.0.0.1 --listen-port 4041 --web-port 4042 \
  --set web_password=$T --set web_open_browser=false --set keep_host_header=true --set connection_strategy=lazy \
  --set dash_port=4040 \
  --set dash_public_url=https://your-subdomain.tunnl.gg \
  --set dash_env_file=/path/to/backend/.env \
  --set dash_logs=/path/to/backend.log \
  --set dash_history=$HOME/.mitmproxy/webhook-inspector-history.flows
# open http://127.0.0.1:4040/?token=$T
```

Then point your tunnel at port 4041, e.g. `ssh -R 80:127.0.0.1:4041 proxy.tunnl.gg`.

| Option | Purpose |
|---|---|
| `dash_port` | Dashboard port (default 4040) |
| `dash_public_url` | Public tunnel URL shown in the header |
| `dash_env_file` | `.env` holding `ADYEN_*_HMAC_KEY` values (read locally, never sent to the browser) |
| `dash_logs` | Comma-separated log files to search per request |
| `dash_log_tz` | Timezone of log timestamps (default `UTC`) |
| `dash_history` | File that keeps requests across restarts |

The dashboard binds to 127.0.0.1 and requires the `web_password` token. The history file contains real payloads; keep it out of version control.
