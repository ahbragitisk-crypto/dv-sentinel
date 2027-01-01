# dv-sentinel

A tiny, dependency-free HTTP / TLS health watcher with an anonymous status page.

Nothing personal lives in this repository: **all targets, tokens, chat ids and
webhook URLs are supplied at runtime through environment variables.**

## What it does

- Every `CHECK_INTERVAL_SEC` seconds it requests each configured target with
  `User-Agent: MutualSentinel/1.0`, records the HTTP status, latency (ms) and
  optionally the days left on the TLS certificate.
- A target is reported **DOWN** only after `FAIL_THRESHOLD` consecutive failures
  and **RECOVERED** when it comes back. Certificates expiring within
  `TLS_WARN_DAYS` raise one warning per target per 24 h.
- Alerts are pushed to Telegram (Bot API `sendMessage`) and/or an ntfy topic,
  whichever are configured.
- A small built-in web server exposes:
  - `GET /health` → `200 ok` (platform health check)
  - `GET /api/status` → anonymized JSON snapshot (labels, status, latency,
    TLS days, uptime — no URLs, no IPs, no secrets)
  - `GET /` → responsive status page that refreshes itself every 60 s

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8080` | HTTP listen port (binds `0.0.0.0`) |
| `TARGETS_JSON` | *(empty)* | JSON array of target objects, see below |
| `CHECK_INTERVAL_SEC` | `180` | Seconds between check rounds (min 10) |
| `FAIL_THRESHOLD` | `2` | Consecutive failures before a DOWN alert |
| `TLS_WARN_DAYS` | `14` | Warn when a certificate has this many days left |
| `NOTIFY_ON_START` | `0` | `1` sends one summary message after the first round |
| `TITLE` | `Sentinel · Mutual Watch` | Heading shown on the page and in messages |
| `TG_BOT_TOKEN` | *(optional)* | Telegram bot token |
| `TG_CHAT_ID` | *(optional)* | Telegram chat id that receives alerts |
| `NTFY_URL` | *(optional)* | Full ntfy topic URL that receives alerts |

### `TARGETS_JSON` item

```json
{
  "name": "Example site",
  "url": "https://example.org/",
  "expect_status": [200, 301, 302],
  "check_tls": true,
  "timeout": 12,
  "expect_substr": "optional text that must appear in the body",
  "forbid_substr": "optional text (e.g. a JS-challenge marker) that fails the check"
}
```

`name` is the only target field ever exposed by the JSON API and the web page.

## Run locally

```bash
docker build -t dv-sentinel .
docker run --rm -p 8080:8080 \
  -e TARGETS_JSON='[{"name":"Example","url":"https://example.org/","check_tls":true}]' \
  dv-sentinel
```

or without Docker: `PORT=8080 TARGETS_JSON='[...]' python3 app.py`.

## Privacy notes

- Outbound checks use the fixed `MutualSentinel/1.0` user agent and never send
  query parameters or credentials beyond what the configured URL itself needs.
- Stdout logs contain only the display name, up/down state, status code,
  latency, TLS days and failure count — never URLs, IP addresses, tokens or
  webhook URLs. Notification results are logged as boolean flags only.

## License

MIT
