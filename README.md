# AIO Inspector

An ngrok-style request inspector for webhooks, built as a [mitmproxy](https://mitmproxy.org) addon. It sits between a public tunnel and your local backend and shows every request in a dashboard.

```
tunnel (e.g. tunnl.gg) -> mitmweb reverse proxy + this addon -> your backend
```

## Features

- Live request list with search across bodies, headers and fields (`psp:…`, `amount:>100`, `field:paymentMethod=visa`, `-negation`, …)
- Filter dropdowns for event, status, environment and business, and grouping by any of them. Environment and business come from the merchant reference (`1234-uatv2` is business 1234 on uatv2)
- Adyen-aware: summarises notifications and links the webhooks of one payment into a journey (Authorised → Captured → Refunded, …)
- Replay, edit & resend, compose new webhooks (optionally HMAC-signed with a key from your `.env`)
- Failure testing: answer 500/503/429, add delay, or hold requests and release/drop them
- Backend log lookup around each request, notes, and pins
- Keeps the newest 500 requests; a pinned request, or the one you have open, is never dropped
- History across restarts, import/export (JSON, NDJSON, CSV, HAR), copy as cURL/fetch/Markdown
- Light (default) and dark theme, desktop alerts for failures

## Setup

1. Install mitmproxy 12+: `uv tool install mitmproxy` (or `pipx install mitmproxy`).
2. Optional, for a URL that never changes: register your SSH key with tunnl.gg via `ssh -t link@proxy.tunnl.gg`.
3. Configure: `cp start.env.example start.env` and set `PUBLIC_URL`, plus `ENV_FILE`/`LOGS` if you want signed test webhooks and backend logs.
4. Run `./start.sh`. It starts the inspector, opens the dashboard in your browser and keeps the tunnel connected (reconnects after tunnl.gg's idle/24h limits).

Send webhooks to your public URL; they show up in the dashboard and are forwarded to `BACKEND`.

Settings can also be passed inline, e.g. `BACKEND=http://127.0.0.1:8080 TUNNEL=0 ./start.sh`. See the top of `start.sh` for all of them.

### VS Code task

```json
{
  "label": "AIO Inspector",
  "type": "shell",
  "command": "PUBLIC_URL=https://your-subdomain.tunnl.gg ENV_FILE=\"$PWD/.env\" LOGS=\"$PWD/backend.log\" ~/webhook-inspector-tool/start.sh",
  "problemMatcher": []
}
```

### Addon options

`start.sh` sets these for you; use them directly if you run `mitmweb -s webhook_inspector.py` yourself.

| Option | Purpose |
|---|---|
| `dash_port` | Dashboard port (default 4040) |
| `dash_public_url` | Public tunnel URL shown in the header |
| `dash_env_file` | `.env` holding `ADYEN_*_HMAC_KEY` values (read locally, never sent to the browser) |
| `dash_logs` | Comma-separated log files to search per request |
| `dash_log_tz` | Timezone of log timestamps (default `UTC`) |
| `dash_history` | File that keeps requests across restarts |

The dashboard binds to 127.0.0.1 and requires the `web_password` token. The history file contains real payloads; keep it out of version control.
