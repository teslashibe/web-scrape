# AGENTS.md — web-scrape

Guidance for autonomous agents using this package.

## Prefer CLI

```bash
web-scrape fetch <url> --json
web-scrape scrape <url> --json
web-scrape serve --port 8091
```

- Use **`fetch`** when you need rendered DOM text (JS sites, soft challenges).
- Use **`scrape`** when HTTP HTML extract is enough (faster, no Chromium).
- Use **`serve`** only when an MCP client must discover tools over HTTP.

Exit codes: `0` ok, `2` structured failure (`status` ≠ `ok`), `1` hard error.

## Library

```js
import { scrape, browserFetchURL } from "web-scrape";
```

Do not import `server.js` unless you intend to bind a port.

## Status contract

Never treat non-`ok` bodies as page content. Important statuses:

| status | meaning |
| --- | --- |
| `ok` | trustworthy extract |
| `cloudflare_blocked` / `turnstile_required` | CF/Turnstile gate (solve only if CapSolver env is set) |
| `captcha_required` | reCAPTCHA/hCaptcha (optional same-origin provider; off by default) |
| `robots_disallowed` | robots.txt denied |
| `blocked` / `login_required` / `rate_limited` | hard gates |
| `challenge_provider_unavailable` | CapSolver/provider failed |
| `timeout` / `error` | transport |

Warnings may include `turnstile:<code>` — codes are secret-free. Never echo env secrets.

## CapSolver rules

- Opt-in: `WEB_FETCH_TURNSTILE_PROVIDER=capsolver` + `WEB_FETCH_TURNSTILE_API_KEY`.
- Sticky proxy required for Cloudflare clearance (`WEBSHARE_USERNAME_TEMPLATE={user}-{country}-1`).
- CapSolver proxy encoding is socks5; do not “fix” that to HTTP.
- Do not send challenge-page `html` on `AntiCloudflareTask` — CapSolver returns `invalid html`.
- Budget: hard CF clears often need 30–90s; set `BROWSER_FETCH_TIMEOUT_MS` ≥ 120000 when enabled.

## Safety

- Only public `http(s)` URLs (SSRF guard).
- No social-login / cookie jar reuse — every browser context is ephemeral.
- Do not disable robots checks.
- Do not log API keys, proxy URLs, or solved tokens.

## MCP tools (when serving)

1. `initialize` → `tools/list`
2. `tools/call` `browser_fetch_url` or `scrape_website_context`
3. Branch on `status`; only use `content` / fields when `status === "ok"`.
