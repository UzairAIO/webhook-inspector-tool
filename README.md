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
- Only webhook routes get through: everything else gets a 404 from the inspector and is shown as blocked, so the tunnel never exposes the rest of your backend
- Hold & accept: webhooks get `200 [accepted]` right away and wait in the dashboard; deliver them later, oldest first, or drop them (good for a backlog after downtime)
- Spots the backend's `200 {"success":false}` answer (failed HMAC check or handler error) and marks it as refused
- Failure testing: answer 500/503/429 or add delay
- Backend log lookup around each request, notes, and pins
- Keeps the newest 2000 requests (`MAX_FLOWS`); held webhooks, pinned requests and the one you have open are never dropped
- History across restarts, import/export (JSON, NDJSON, CSV, HAR), copy as cURL/fetch/Markdown
- Light (default) and dark theme, desktop alerts for failures

## Setup

1. Install mitmproxy 12+: `uv tool install mitmproxy` (or `pipx install mitmproxy`).
2. Optional, for a URL that never changes: register your SSH key with tunnl.gg via `ssh -t link@proxy.tunnl.gg`.
3. Configure: `cp start.env.example start.env` and set `PUBLIC_URL`, plus `ENV_FILE`/`LOGS` if you want signed test webhooks and backend logs.
4. Run `./start.sh`. It starts the inspector, opens the dashboard in your browser and keeps the tunnel connected (reconnects after tunnl.gg's idle/24h limits).

Send webhooks to your public URL; they show up in the dashboard and are forwarded to `BACKEND`.

Settings can also be passed inline, e.g. `BACKEND=http://127.0.0.1:8080 TUNNEL=0 ./start.sh`. See the top of `start.sh` for all of them.

Without `PUBLIC_URL`, the random URL tunnl.gg assigns is picked up from the tunnel output and shown in the dashboard header.

### Allowed routes

By default the tunnel can only reach the three Adyen webhook routes:

```
POST /api/webhook/payment-webhook/adyen
POST /api/webhook/platform
POST /api/webhook/onboarding-adyen
```

Anything else gets a 404 from the inspector, never reaches your backend, and shows up as **blocked**. To allow more, set `ROUTES` (comma-separated, a trailing `*` matches a prefix), e.g. `ROUTES="POST /api/webhook/payment-webhook/adyen,POST /api/webhook/check-hq/*"`. `ROUTES='*'` opens every path; the header then warns "All paths open". Requests you send yourself from the dashboard (replay, compose) are not limited.

### Catching up after downtime (hold & deliver)

If the webhook URL was down for a while, the sender's retry queue arrives all at once when you reconnect. Start holding so none of it hits your backend unchecked:

1. `HOLD=1 ./start.sh` (or pick **Hold & accept** in the mode menu). Each webhook gets `200 [accepted]`, so the sender stops retrying it, and waits in the dashboard.
2. Look through them with **Status: Held**. The **Environment**, **Event** and **Business** dropdowns narrow them down, and so does the search box (`account:…` for one merchant account).
3. **Drop N filtered** removes what the list shows (e.g. another environment's webhooks). **Deliver N filtered** / **Deliver all** sends them to the backend one at a time, oldest first, with progress and a Stop button.
4. **Deliver all, then forward** delivers everything, including webhooks that arrive meanwhile, then switches to forwarding.

Held webhooks survive restarts and are never evicted. A webhook stays held until the backend answers 2xx without `{"success":false}`, so a failed delivery can simply be retried. If the backend doesn't answer at all, the run stops. When `HELD_MAX` (default 20000) is reached, new webhooks get 503 so the sender retries them later.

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
| `dash_routes` | Comma-separated `METHOD /path` the tunnel may reach (`ROUTES`) |
| `dash_hold` | Start in hold mode (`HOLD=1`) |
| `dash_max_flows` | Requests kept, default 2000; held webhooks are always kept (`MAX_FLOWS`) |
| `dash_held_max` | Most webhooks to hold before answering 503, default 20000 (`HELD_MAX`) |

The dashboard binds to 127.0.0.1 and requires the `web_password` token. The history file contains real payloads; `start.sh` creates it owner-only (mode 600). Keep it out of version control.
