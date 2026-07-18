// Central runtime configuration for the web-scraper MCP sidecar (#998,
// epic #993).
//
// Scrape limits, timeouts, and cache sizing are env-overridable so an operator
// can tune the sidecar per environment without editing source (AC 3). Every
// value is parsed ONCE here, clamped to a safe absolute envelope, and exported
// as one resolved, frozen config object so every module (fetch.js, schema.js,
// cache.js, server.js) reads the same numbers and the advertised JSON Schema
// can never drift from what the server actually enforces.
//
// The absolute envelopes below are hard safety bounds: env can move a value
// WITHIN [min, max], but never outside it. A malformed or out-of-range env var
// falls back to the default (a warning is collected in `config.warnings`) so a
// typo degrades safely rather than disabling a guardrail.

import { MAX_URL_LENGTH } from "./safety.js";

const warnings = [];

// resolveInt reads an integer env var, clamping into [min, max] and falling
// back to `def` when unset, non-numeric, or out of range. Soft adjustments are
// recorded in `warnings` so startup can surface a misconfiguration.
function resolveInt(name, def, min, max) {
  const raw = process.env[name];
  if (raw === undefined || raw === null || String(raw).trim() === "") return def;
  const n = Number(raw);
  if (!Number.isFinite(n)) {
    warnings.push(`${name}="${raw}" is not a number; using default ${def}`);
    return def;
  }
  const v = Math.trunc(n);
  if (v < min || v > max) {
    const clamped = Math.min(max, Math.max(min, v));
    warnings.push(`${name}=${v} out of range [${min}, ${max}]; clamped to ${clamped}`);
    return clamped;
  }
  return v;
}

// resolveBool reads a boolean-ish env var (1/0, true/false, yes/no, on/off).
function resolveBool(name, def) {
  const raw = process.env[name];
  if (raw === undefined || raw === null || String(raw).trim() === "") return def;
  const v = String(raw).trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(v)) return true;
  if (["0", "false", "no", "off"].includes(v)) return false;
  warnings.push(`${name}="${raw}" is not a boolean; using default ${def}`);
  return def;
}

// resolveEnum reads a string env var restricted to a fixed allow-list, falling
// back to `def` when unset or unrecognized (an unknown value degrades safely to
// the default rather than enabling an unimplemented code path).
function resolveEnum(name, def, allowed) {
  const raw = process.env[name];
  if (raw === undefined || raw === null || String(raw).trim() === "") return def;
  const v = String(raw).trim().toLowerCase();
  if (allowed.includes(v)) return v;
  warnings.push(`${name}="${raw}" is not one of [${allowed.join(", ")}]; using default "${def}"`);
  return def;
}

// resolveSecret reads a secret env var (e.g. a provider API key). It is only
// trimmed — never clamped, logged, or echoed in warnings/limitsSummary.
function resolveSecret(name) {
  const raw = process.env[name];
  return raw === undefined || raw === null ? "" : String(raw).trim();
}

// resolveHostList reads a comma-separated host allowlist env var into a
// deduped, lowercased array. Unset/empty => an empty list (no host restriction).
// Hostnames only — never secrets — so it is safe to surface the COUNT in
// limitsSummary().
function resolveHostList(name) {
  const raw = process.env[name];
  if (raw === undefined || raw === null || String(raw).trim() === "") return [];
  const seen = new Set();
  for (const part of String(raw).split(",")) {
    const host = part.trim().toLowerCase();
    if (host) seen.add(host);
  }
  return [...seen];
}

// Absolute safety envelopes. Env can tune within these; it can never exceed
// them. These mirror the values the JSON Schema advertises.
const TIMEOUT_BOUNDS = { min: 1_000, max: 60_000, default: 10_000 };
// Browser-fetch needs a larger envelope than Growth scrape when CapSolver
// AntiCloudflareTask is enabled (~15–60s solve + cookie re-nav).
const BROWSER_FETCH_TIMEOUT_BOUNDS = { min: 1_000, max: 180_000, default: 10_000 };
const MAX_BYTES_BOUNDS = { min: 1024, max: 5_000_000, default: 1_000_000 };
const MAX_PAGES_BOUNDS = { min: 1, max: 20, default: 5 };
const MAX_REDIRECTS_BOUNDS = { min: 0, max: 10, default: 5 };
const CACHE_TTL_BOUNDS = { min: 0, max: 24 * 60 * 60_000, default: 5 * 60_000 };
const CACHE_NEG_TTL_BOUNDS = { min: 0, max: 24 * 60 * 60_000, default: 60_000 };
const CACHE_MAX_ENTRIES_BOUNDS = { min: 1, max: 100_000, default: 256 };
const BROWSER_FETCH_MAX_CHARS_BOUNDS = { min: 1_000, max: 12_000, default: 12_000 };
// Turnstile / Cloudflare challenge handling for chat browser_fetch (#1137).
// All bounds are hard safety envelopes. The auto-wait is how long a real browser
// session is given to clear a managed challenge before we give up and report a
// structured status; the provider bounds cap an optional, explicitly-configured
// commercial solve so it can never hang a fetch or run unboundedly.
const TURNSTILE_AUTO_WAIT_BOUNDS = { min: 0, max: 30_000, default: 8_000 };
const TURNSTILE_POLL_BOUNDS = { min: 100, max: 5_000, default: 500 };
const TURNSTILE_MAX_ATTEMPTS_BOUNDS = { min: 1, max: 10, default: 2 };
const TURNSTILE_PROVIDER_TIMEOUT_BOUNDS = { min: 5_000, max: 180_000, default: 60_000 };
// Post-navigation "did a challenge appear yet?" poll (#1158, AC 1). A JS-injected
// Turnstile/CF widget can show up a beat AFTER load, so we poll (bounded) for
// markers to appear before trusting an empty shell. Kept short by default so a
// normal page pays little/no extra latency; 0 disables the appear-poll.
const TURNSTILE_APPEAR_TIMEOUT_BOUNDS = { min: 0, max: 15_000, default: 1_500 };
const TURNSTILE_APPEAR_POLL_BOUNDS = { min: 100, max: 5_000, default: 500 };
// Longer bounded wait for a managed Cloudflare interstitial WITHOUT Turnstile
// markup (#1158, AC 4) — a "Just a moment…" page can take longer to self-clear
// than a widget, so this is a separate, larger envelope than autoWaitMs. 0 falls
// back to autoWaitMs. Keep it under the backend web_fetch client deadline.
const TURNSTILE_INTERSTITIAL_WAIT_BOUNDS = { min: 0, max: 60_000, default: 12_000 };
const TURNSTILE_PROVIDERS = ["", "capsolver"];
// Same-origin reCAPTCHA challenge provider (#1138). Bounded so an opt-in solve
// can never run unboundedly: a per-attempt execution deadline and a small,
// hard attempt ceiling.
const CHALLENGE_TIMEOUT_BOUNDS = { min: 1_000, max: 30_000, default: 15_000 };
const CHALLENGE_MAX_ATTEMPTS_BOUNDS = { min: 1, max: 3, default: 1 };

const timeoutMs = resolveInt("SCRAPE_TIMEOUT_MS", TIMEOUT_BOUNDS.default, TIMEOUT_BOUNDS.min, TIMEOUT_BOUNDS.max);
const maxBytesDefault = resolveInt("SCRAPE_MAX_BYTES", MAX_BYTES_BOUNDS.default, MAX_BYTES_BOUNDS.min, MAX_BYTES_BOUNDS.max);
const maxPagesDefault = resolveInt("SCRAPE_MAX_PAGES_DEFAULT", MAX_PAGES_BOUNDS.default, MAX_PAGES_BOUNDS.min, MAX_PAGES_BOUNDS.max);
const maxRedirects = resolveInt("SCRAPE_MAX_REDIRECTS", MAX_REDIRECTS_BOUNDS.default, MAX_REDIRECTS_BOUNDS.min, MAX_REDIRECTS_BOUNDS.max);
let browserFetchTimeoutMs = resolveInt(
  "BROWSER_FETCH_TIMEOUT_MS",
  timeoutMs,
  BROWSER_FETCH_TIMEOUT_BOUNDS.min,
  BROWSER_FETCH_TIMEOUT_BOUNDS.max,
);
const browserFetchMaxBytesDefault = resolveInt(
  "BROWSER_FETCH_MAX_BYTES",
  maxBytesDefault,
  MAX_BYTES_BOUNDS.min,
  MAX_BYTES_BOUNDS.max,
);
const browserFetchMaxCharsDefault = resolveInt(
  "BROWSER_FETCH_MAX_CHARS",
  BROWSER_FETCH_MAX_CHARS_BOUNDS.default,
  BROWSER_FETCH_MAX_CHARS_BOUNDS.min,
  BROWSER_FETCH_MAX_CHARS_BOUNDS.max,
);

const turnstileAutoWaitMs = resolveInt(
  "WEB_FETCH_TURNSTILE_AUTO_WAIT_MS",
  TURNSTILE_AUTO_WAIT_BOUNDS.default,
  TURNSTILE_AUTO_WAIT_BOUNDS.min,
  TURNSTILE_AUTO_WAIT_BOUNDS.max,
);
const turnstilePollMs = resolveInt(
  "WEB_FETCH_TURNSTILE_POLL_MS",
  TURNSTILE_POLL_BOUNDS.default,
  TURNSTILE_POLL_BOUNDS.min,
  TURNSTILE_POLL_BOUNDS.max,
);
const turnstileProvider = resolveEnum("WEB_FETCH_TURNSTILE_PROVIDER", "", TURNSTILE_PROVIDERS);
const turnstileApiKey = resolveSecret("WEB_FETCH_TURNSTILE_API_KEY");
const turnstileMaxAttempts = resolveInt(
  "WEB_FETCH_TURNSTILE_MAX_ATTEMPTS",
  TURNSTILE_MAX_ATTEMPTS_BOUNDS.default,
  TURNSTILE_MAX_ATTEMPTS_BOUNDS.min,
  TURNSTILE_MAX_ATTEMPTS_BOUNDS.max,
);
const turnstileProviderTimeoutMs = resolveInt(
  "WEB_FETCH_TURNSTILE_PROVIDER_TIMEOUT_MS",
  TURNSTILE_PROVIDER_TIMEOUT_BOUNDS.default,
  TURNSTILE_PROVIDER_TIMEOUT_BOUNDS.min,
  TURNSTILE_PROVIDER_TIMEOUT_BOUNDS.max,
);
const turnstileAppearTimeoutMs = resolveInt(
  "WEB_FETCH_TURNSTILE_APPEAR_TIMEOUT_MS",
  TURNSTILE_APPEAR_TIMEOUT_BOUNDS.default,
  TURNSTILE_APPEAR_TIMEOUT_BOUNDS.min,
  TURNSTILE_APPEAR_TIMEOUT_BOUNDS.max,
);
const turnstileAppearPollMs = resolveInt(
  "WEB_FETCH_TURNSTILE_APPEAR_POLL_MS",
  TURNSTILE_APPEAR_POLL_BOUNDS.default,
  TURNSTILE_APPEAR_POLL_BOUNDS.min,
  TURNSTILE_APPEAR_POLL_BOUNDS.max,
);
const turnstileInterstitialWaitMs = resolveInt(
  "WEB_FETCH_TURNSTILE_INTERSTITIAL_WAIT_MS",
  TURNSTILE_INTERSTITIAL_WAIT_BOUNDS.default,
  TURNSTILE_INTERSTITIAL_WAIT_BOUNDS.min,
  TURNSTILE_INTERSTITIAL_WAIT_BOUNDS.max,
);
// Proxy for CapSolver AntiCloudflareTask + Playwright egress (#1158, AC 3/AC 6).
// Resolution order:
//   1. explicit WEB_FETCH_TURNSTILE_PROXY_URL / WEB_SCRAPER_PROXY_URL, else
//   2. Webshare residential creds built into `http://{user}:{pass}@{gateway}`.
//
// Sticky by default: CapSolver mints `cf_clearance` on its egress IP and
// Playwright must re-hit Cloudflare on the SAME IP. `{user}-rotate` breaks that
// affinity. Prefer WEBSHARE_USERNAME_TEMPLATE; otherwise synthesize the
// Webshare sticky form `{user}-{country}-1` (same pattern as backend social
// login when a template is unset).
// The resolved URL is a SECRET — never surfaced by limitsSummary()/logs.
function resolveTurnstileProxyUrl() {
  const explicit =
    resolveSecret("WEB_FETCH_TURNSTILE_PROXY_URL") ||
    resolveSecret("WEB_SCRAPER_PROXY_URL");
  if (explicit) return explicit;
  const user = resolveSecret("WEBSHARE_RESIDENTIAL_USER");
  const pass = resolveSecret("WEBSHARE_RESIDENTIAL_PASS");
  if (!user || !pass) return "";
  const gateway = resolveSecret("WEBSHARE_GATEWAY") || "p.webshare.io:80";
  const country = resolveSecret("WEBSHARE_COUNTRY") || "US";
  const template = resolveSecret("WEBSHARE_USERNAME_TEMPLATE");
  const username = template
    ? template
        .replace(/\{user\}/g, user)
        .replace(/\{country\}/g, country)
        .replace(/\{session\}/g, "1")
    : `${user}-${country}-1`;
  return `http://${encodeURIComponent(username)}:${encodeURIComponent(pass)}@${gateway}`;
}
function resolveScraperProxyUrl() {
  const turnstileOnly = resolveSecret("WEB_FETCH_TURNSTILE_PROXY_URL");
  const scraper = resolveSecret("WEB_SCRAPER_PROXY_URL");
  if (scraper) return scraper;
  if (turnstileOnly) return "";
  return resolveTurnstileProxyUrl();
}
const turnstileProxyUrl = resolveTurnstileProxyUrl();
const turnstileProxyConfigured = turnstileProxyUrl !== "";
const scraperProxyUrl = resolveScraperProxyUrl();
// A provider is only "configured" when both a supported provider AND its API key
// are set. Any other combination stays unconfigured, so Turnstile that can't be
// auto-cleared reports turnstile_required rather than pretending success.
const turnstileProviderConfigured = turnstileProvider === "capsolver" && turnstileApiKey !== "";
if (turnstileProvider === "capsolver" && turnstileApiKey === "") {
  warnings.push(
    "WEB_FETCH_TURNSTILE_PROVIDER=capsolver but WEB_FETCH_TURNSTILE_API_KEY is empty; provider solve disabled",
  );
}
// CapSolver AntiCloudflareTask (~15–60s) + cookie re-nav needs a larger Playwright
// deadline than the Growth scrape default (10s). Only auto-raise when the
// operator has not set BROWSER_FETCH_TIMEOUT_MS explicitly.
if (
  turnstileProviderConfigured &&
  turnstileProxyConfigured &&
  (process.env.BROWSER_FETCH_TIMEOUT_MS === undefined ||
    process.env.BROWSER_FETCH_TIMEOUT_MS === null ||
    String(process.env.BROWSER_FETCH_TIMEOUT_MS).trim() === "")
) {
  const needed = Math.min(
    BROWSER_FETCH_TIMEOUT_BOUNDS.max,
    turnstileInterstitialWaitMs + turnstileProviderTimeoutMs + 20_000,
  );
  if (needed > browserFetchTimeoutMs) browserFetchTimeoutMs = needed;
}
// Same-origin reCAPTCHA challenge provider config (#1138). DISABLED by default:
// the capability only runs when an operator explicitly opts in, and even then is
// bounded by a per-attempt timeout and a small max-attempt count. The optional
// host allowlist narrows where a solve may be attempted (empty => any public
// host, subject to the same SSRF/robots guards as every fetch).
const challengeEnabled = resolveBool("BROWSER_FETCH_CHALLENGE_ENABLED", false);
const challengeTimeoutMs = resolveInt(
  "BROWSER_FETCH_CHALLENGE_TIMEOUT_MS",
  CHALLENGE_TIMEOUT_BOUNDS.default,
  CHALLENGE_TIMEOUT_BOUNDS.min,
  CHALLENGE_TIMEOUT_BOUNDS.max,
);
const challengeMaxAttempts = resolveInt(
  "BROWSER_FETCH_CHALLENGE_MAX_ATTEMPTS",
  CHALLENGE_MAX_ATTEMPTS_BOUNDS.default,
  CHALLENGE_MAX_ATTEMPTS_BOUNDS.min,
  CHALLENGE_MAX_ATTEMPTS_BOUNDS.max,
);
const challengeHostAllowlist = resolveHostList("BROWSER_FETCH_CHALLENGE_HOST_ALLOWLIST");

const cacheEnabled = resolveBool("SCRAPE_CACHE_ENABLED", true);
const cacheTtlMs = resolveInt("SCRAPE_CACHE_TTL_MS", CACHE_TTL_BOUNDS.default, CACHE_TTL_BOUNDS.min, CACHE_TTL_BOUNDS.max);
const cacheNegativeTtlMs = resolveInt("SCRAPE_CACHE_NEGATIVE_TTL_MS", CACHE_NEG_TTL_BOUNDS.default, CACHE_NEG_TTL_BOUNDS.min, CACHE_NEG_TTL_BOUNDS.max);
const cacheMaxEntries = resolveInt("SCRAPE_CACHE_MAX_ENTRIES", CACHE_MAX_ENTRIES_BOUNDS.default, CACHE_MAX_ENTRIES_BOUNDS.min, CACHE_MAX_ENTRIES_BOUNDS.max);

// config is the single resolved, validated, frozen configuration object. The
// JSON Schema bounds keep their fixed min/max envelope; only the `default` is
// env-tunable, so an agent reading tools/list sees defaults that match runtime.
export const config = Object.freeze({
  timeoutMs,
  maxRedirects,
  // Shared US residential egress for both deterministic Growth scraping and
  // browser-backed fetches. The URL embeds credentials and is never surfaced.
  proxy: Object.freeze({
    url: scraperProxyUrl,
    configured: scraperProxyUrl !== "",
  }),
  bounds: Object.freeze({
    maxPages: Object.freeze({ min: MAX_PAGES_BOUNDS.min, max: MAX_PAGES_BOUNDS.max, default: maxPagesDefault }),
    maxBytes: Object.freeze({ min: MAX_BYTES_BOUNDS.min, max: MAX_BYTES_BOUNDS.max, default: maxBytesDefault }),
    maxUrlLength: MAX_URL_LENGTH,
  }),
  cache: Object.freeze({
    // A disabled cache is modeled as TTL=0 (the cache treats <=0 as "do not
    // store"), so callers don't need a separate code path.
    enabled: cacheEnabled,
    ttlMs: cacheEnabled ? cacheTtlMs : 0,
    negativeTtlMs: cacheEnabled ? cacheNegativeTtlMs : 0,
    maxEntries: cacheMaxEntries,
  }),
  browserFetch: Object.freeze({
    timeoutMs: browserFetchTimeoutMs,
    maxBytes: Object.freeze({
      min: MAX_BYTES_BOUNDS.min,
      max: MAX_BYTES_BOUNDS.max,
      default: browserFetchMaxBytesDefault,
    }),
    maxChars: Object.freeze({
      min: BROWSER_FETCH_MAX_CHARS_BOUNDS.min,
      max: BROWSER_FETCH_MAX_CHARS_BOUNDS.max,
      default: browserFetchMaxCharsDefault,
    }),
    // Opt-in, bounded same-origin reCAPTCHA challenge provider (#1138). OFF
    // unless BROWSER_FETCH_CHALLENGE_ENABLED is set.
    challenge: Object.freeze({
      enabled: challengeEnabled,
      timeoutMs: challengeTimeoutMs,
      maxAttempts: challengeMaxAttempts,
      hostAllowlist: Object.freeze([...challengeHostAllowlist]),
    }),
  }),
  // turnstile holds the explicit, opt-in Cloudflare/Turnstile challenge policy
  // for chat browser_fetch (#1137). autoWaitMs=0 disables the bounded browser
  // auto-clear wait; provider* is unset unless an operator opts in. apiKey is a
  // secret carried here for the provider path but never surfaced by
  // limitsSummary() or logs.
  turnstile: Object.freeze({
    autoWaitMs: turnstileAutoWaitMs,
    pollMs: turnstilePollMs,
    // Post-navigation appear-poll (AC 1) and the longer managed-interstitial
    // wait (AC 4) — both bounded/clamped above.
    appearTimeoutMs: turnstileAppearTimeoutMs,
    appearPollMs: turnstileAppearPollMs,
    interstitialWaitMs: turnstileInterstitialWaitMs,
    provider: turnstileProvider,
    providerConfigured: turnstileProviderConfigured,
    apiKey: turnstileApiKey,
    maxAttempts: turnstileMaxAttempts,
    providerTimeoutMs: turnstileProviderTimeoutMs,
    // Proxy for the proxied CapSolver fallback (AC 3/AC 6). `proxy` is a SECRET
    // (embeds credentials) — never surfaced by limitsSummary()/logs; only
    // `proxyConfigured` is exposed.
    proxy: turnstileProxyUrl,
    proxyConfigured: turnstileProxyConfigured,
  }),
  // warnings captures any env values that were rejected/clamped at startup, so
  // server.js can log them once and operators can confirm effective config.
  warnings: Object.freeze([...warnings]),
});

// limitsSummary is the operator-facing view of the effective limits, surfaced
// on the health/readiness JSON so an operator can confirm config without shell
// access to the container. Counts and bounds only — never any scraped content.
export function limitsSummary() {
  return {
    timeout_ms: config.timeoutMs,
    max_redirects: config.maxRedirects,
    max_bytes_default: config.bounds.maxBytes.default,
    max_bytes_max: config.bounds.maxBytes.max,
    max_pages_default: config.bounds.maxPages.default,
    max_pages_max: config.bounds.maxPages.max,
    max_url_length: config.bounds.maxUrlLength,
    browser_fetch_timeout_ms: config.browserFetch.timeoutMs,
    browser_fetch_max_bytes_default: config.browserFetch.maxBytes.default,
    browser_fetch_max_chars_default: config.browserFetch.maxChars.default,
    browser_fetch_max_chars_max: config.browserFetch.maxChars.max,
    // Turnstile flags/counts only — never the provider API key.
    turnstile_auto_wait_ms: config.turnstile.autoWaitMs,
    turnstile_poll_ms: config.turnstile.pollMs,
    turnstile_appear_timeout_ms: config.turnstile.appearTimeoutMs,
    turnstile_appear_poll_ms: config.turnstile.appearPollMs,
    turnstile_interstitial_wait_ms: config.turnstile.interstitialWaitMs,
    turnstile_provider: config.turnstile.provider,
    turnstile_provider_configured: config.turnstile.providerConfigured,
    // Proxy is a secret — only the boolean is surfaced, never the URL/creds.
    turnstile_proxy_configured: config.turnstile.proxyConfigured,
    scraper_proxy_configured: config.proxy.configured,
    turnstile_max_attempts: config.turnstile.maxAttempts,
    // Challenge provider: booleans/counts only — never a site key, action, or
    // token (AC 5). The allowlist is surfaced as a count, not its entries.
    browser_fetch_challenge_enabled: config.browserFetch.challenge.enabled,
    browser_fetch_challenge_timeout_ms: config.browserFetch.challenge.timeoutMs,
    browser_fetch_challenge_max_attempts: config.browserFetch.challenge.maxAttempts,
    browser_fetch_challenge_host_allowlist_count: config.browserFetch.challenge.hostAllowlist.length,
    cache_enabled: config.cache.enabled,
    cache_ttl_ms: config.cache.ttlMs,
    cache_negative_ttl_ms: config.cache.negativeTtlMs,
    cache_max_entries: config.cache.maxEntries,
  };
}
