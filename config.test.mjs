// Config parsing/clamping + readiness/metrics shape tests (#998).
//
// config.js reads env once at module load, so each case re-imports it with a
// unique query string (ESM caches per resolved URL) after setting env, then
// restores env — giving a fresh, deterministic parse per case without
// subprocesses. The readiness/metrics assertions import server.js, which is
// guarded so importing it never binds a port.

import test from "node:test";
import assert from "node:assert/strict";

let caseId = 0;

// Env knobs config.js reads. Cleared for every case so ambient shell/.env
// values cannot pollute "defaults" assertions in CI or a sourced worktree.
const CONFIG_ENV_KEYS = [
  "SCRAPE_TIMEOUT_MS",
  "SCRAPE_MAX_BYTES",
  "SCRAPE_MAX_PAGES_DEFAULT",
  "SCRAPE_MAX_REDIRECTS",
  "SCRAPE_CACHE_ENABLED",
  "SCRAPE_CACHE_TTL_MS",
  "SCRAPE_CACHE_NEGATIVE_TTL_MS",
  "SCRAPE_CACHE_MAX_ENTRIES",
  "BROWSER_FETCH_TIMEOUT_MS",
  "BROWSER_FETCH_MAX_BYTES",
  "BROWSER_FETCH_MAX_CHARS",
  "BROWSER_FETCH_CHALLENGE_ENABLED",
  "BROWSER_FETCH_CHALLENGE_TIMEOUT_MS",
  "BROWSER_FETCH_CHALLENGE_MAX_ATTEMPTS",
  "BROWSER_FETCH_CHALLENGE_HOST_ALLOWLIST",
  "WEB_FETCH_TURNSTILE_AUTO_WAIT_MS",
  "WEB_FETCH_TURNSTILE_POLL_MS",
  "WEB_FETCH_TURNSTILE_PROVIDER",
  "WEB_FETCH_TURNSTILE_API_KEY",
  "WEB_FETCH_TURNSTILE_MAX_ATTEMPTS",
  "WEB_FETCH_TURNSTILE_PROVIDER_TIMEOUT_MS",
  "WEB_FETCH_TURNSTILE_APPEAR_TIMEOUT_MS",
  "WEB_FETCH_TURNSTILE_APPEAR_POLL_MS",
  "WEB_FETCH_TURNSTILE_INTERSTITIAL_WAIT_MS",
  "WEB_FETCH_TURNSTILE_PROXY_URL",
  "WEB_SCRAPER_PROXY_URL",
  "WEBSHARE_RESIDENTIAL_USER",
  "WEBSHARE_RESIDENTIAL_PASS",
  "WEBSHARE_GATEWAY",
  "WEBSHARE_USERNAME_TEMPLATE",
  "WEBSHARE_COUNTRY",
];

// loadConfig sets the given env vars, imports a fresh config.js instance that
// re-reads them, then restores the prior env. Returns the module exports.
async function loadConfig(env = {}) {
  const saved = {};
  for (const k of CONFIG_ENV_KEYS) {
    saved[k] = process.env[k];
    delete process.env[k];
  }
  for (const [k, v] of Object.entries(env)) {
    if (!(k in saved)) saved[k] = process.env[k];
    process.env[k] = String(v);
  }
  try {
    caseId += 1;
    return await import(`./config.js?case=${caseId}`);
  } finally {
    for (const k of Object.keys(saved)) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  }
}

test("defaults apply when no env is set", async () => {
  const { config } = await loadConfig({});
  assert.equal(config.timeoutMs, 10_000);
  assert.equal(config.maxRedirects, 5);
  assert.equal(config.bounds.maxBytes.default, 1_000_000);
  assert.equal(config.bounds.maxPages.default, 5);
  assert.equal(config.browserFetch.timeoutMs, 10_000);
  assert.equal(config.browserFetch.maxBytes.default, 1_000_000);
  assert.equal(config.browserFetch.maxChars.default, 12_000);
  assert.equal(config.cache.enabled, true);
  assert.equal(config.cache.ttlMs, 5 * 60_000);
  assert.equal(config.cache.negativeTtlMs, 60_000);
  assert.equal(config.cache.maxEntries, 256);
  assert.deepEqual(config.warnings, []);
});

test("the same-origin challenge provider is disabled by default", async () => {
  const { config } = await loadConfig({});
  assert.equal(config.browserFetch.challenge.enabled, false);
  assert.equal(config.browserFetch.challenge.timeoutMs, 15_000);
  assert.equal(config.browserFetch.challenge.maxAttempts, 1);
  assert.deepEqual(config.browserFetch.challenge.hostAllowlist, []);
  assert.deepEqual(config.warnings, []);
});

test("challenge provider env opts in and clamps to its bounded envelope", async () => {
  const { config } = await loadConfig({
    BROWSER_FETCH_CHALLENGE_ENABLED: "true",
    BROWSER_FETCH_CHALLENGE_TIMEOUT_MS: 999_999, // above 30s ceiling → clamped
    BROWSER_FETCH_CHALLENGE_MAX_ATTEMPTS: 99, // above 3 ceiling → clamped
    BROWSER_FETCH_CHALLENGE_HOST_ALLOWLIST: "Example.com, foo.test , example.com",
  });
  assert.equal(config.browserFetch.challenge.enabled, true);
  assert.equal(config.browserFetch.challenge.timeoutMs, 30_000);
  assert.equal(config.browserFetch.challenge.maxAttempts, 3);
  // Deduped + lowercased.
  assert.deepEqual(config.browserFetch.challenge.hostAllowlist, ["example.com", "foo.test"]);
  assert.ok(config.warnings.some((w) => w.includes("BROWSER_FETCH_CHALLENGE_TIMEOUT_MS")));
});

test("limitsSummary surfaces challenge config as booleans/counts only", async () => {
  const { limitsSummary } = await loadConfig({
    BROWSER_FETCH_CHALLENGE_ENABLED: "true",
    BROWSER_FETCH_CHALLENGE_HOST_ALLOWLIST: "a.example,b.example",
  });
  const limits = limitsSummary();
  assert.equal(limits.browser_fetch_challenge_enabled, true);
  assert.equal(limits.browser_fetch_challenge_timeout_ms, 15_000);
  assert.equal(limits.browser_fetch_challenge_max_attempts, 1);
  // Count only — never the host entries themselves.
  assert.equal(limits.browser_fetch_challenge_host_allowlist_count, 2);
  assert.ok(!("browser_fetch_challenge_host_allowlist" in limits));
});

test("valid env values override defaults", async () => {
  const { config } = await loadConfig({
    SCRAPE_TIMEOUT_MS: 5_000,
    SCRAPE_MAX_BYTES: 250_000,
    SCRAPE_MAX_PAGES_DEFAULT: 3,
    SCRAPE_MAX_REDIRECTS: 2,
    BROWSER_FETCH_TIMEOUT_MS: 7_000,
    BROWSER_FETCH_MAX_BYTES: 300_000,
    BROWSER_FETCH_MAX_CHARS: 4_000,
    SCRAPE_CACHE_TTL_MS: 120_000,
    SCRAPE_CACHE_NEGATIVE_TTL_MS: 30_000,
    SCRAPE_CACHE_MAX_ENTRIES: 64,
  });
  assert.equal(config.timeoutMs, 5_000);
  assert.equal(config.bounds.maxBytes.default, 250_000);
  assert.equal(config.bounds.maxPages.default, 3);
  assert.equal(config.maxRedirects, 2);
  assert.equal(config.browserFetch.timeoutMs, 7_000);
  assert.equal(config.browserFetch.maxBytes.default, 300_000);
  assert.equal(config.browserFetch.maxChars.default, 4_000);
  assert.equal(config.cache.ttlMs, 120_000);
  assert.equal(config.cache.negativeTtlMs, 30_000);
  assert.equal(config.cache.maxEntries, 64);
  assert.deepEqual(config.warnings, []);
});

test("out-of-range values are clamped to the safety envelope with a warning", async () => {
  const { config } = await loadConfig({
    SCRAPE_TIMEOUT_MS: 10_000_000, // above 60s ceiling
    SCRAPE_MAX_BYTES: 1, // below 1024 floor
  });
  assert.equal(config.timeoutMs, 60_000);
  assert.equal(config.bounds.maxBytes.default, 1024);
  assert.ok(config.warnings.length >= 2, "expected clamp warnings");
  assert.ok(config.warnings.some((w) => w.includes("SCRAPE_TIMEOUT_MS")));
});

test("the max-bytes envelope is fixed even when the default is tuned", async () => {
  const { config } = await loadConfig({ SCRAPE_MAX_BYTES: 4_000_000 });
  assert.equal(config.bounds.maxBytes.default, 4_000_000);
  assert.equal(config.bounds.maxBytes.min, 1024);
  assert.equal(config.bounds.maxBytes.max, 5_000_000); // unchanged ceiling
});

test("non-numeric values fall back to the default with a warning", async () => {
  const { config } = await loadConfig({ SCRAPE_TIMEOUT_MS: "abc" });
  assert.equal(config.timeoutMs, 10_000);
  assert.ok(config.warnings.some((w) => w.includes("not a number")));
});

test("SCRAPE_CACHE_ENABLED=false disables caching via zero TTLs", async () => {
  const { config } = await loadConfig({ SCRAPE_CACHE_ENABLED: "false" });
  assert.equal(config.cache.enabled, false);
  assert.equal(config.cache.ttlMs, 0);
  assert.equal(config.cache.negativeTtlMs, 0);
});

test("limitsSummary reports the effective limits as counts only", async () => {
  const { config, limitsSummary } = await loadConfig({});
  const limits = limitsSummary();
  assert.equal(limits.timeout_ms, config.timeoutMs);
  assert.equal(limits.max_bytes_default, config.bounds.maxBytes.default);
  assert.equal(limits.browser_fetch_timeout_ms, config.browserFetch.timeoutMs);
  assert.equal(limits.browser_fetch_max_chars_max, config.browserFetch.maxChars.max);
  assert.equal(limits.cache_enabled, true);
  assert.equal(typeof limits.max_url_length, "number");
});

test("turnstile defaults are unconfigured (no provider, auto-wait on)", async () => {
  const { config } = await loadConfig({});
  assert.equal(config.turnstile.autoWaitMs, 8_000);
  assert.equal(config.turnstile.pollMs, 500);
  assert.equal(config.turnstile.provider, "");
  assert.equal(config.turnstile.providerConfigured, false);
  assert.equal(config.turnstile.apiKey, "");
  assert.equal(config.turnstile.maxAttempts, 2);
  assert.equal(config.turnstile.providerTimeoutMs, 60_000);
  assert.deepEqual(config.warnings, []);
});

test("WEB_FETCH_TURNSTILE_* parse/clamp and providerConfigured derivation", async () => {
  const { config } = await loadConfig({
    WEB_FETCH_TURNSTILE_AUTO_WAIT_MS: 999_999, // above 30000 ceiling → clamped
    WEB_FETCH_TURNSTILE_POLL_MS: 750,
    WEB_FETCH_TURNSTILE_PROVIDER: "capsolver",
    WEB_FETCH_TURNSTILE_API_KEY: "CAP-secret",
    WEB_FETCH_TURNSTILE_MAX_ATTEMPTS: 3,
    WEB_FETCH_TURNSTILE_PROVIDER_TIMEOUT_MS: 90_000,
  });
  assert.equal(config.turnstile.autoWaitMs, 30_000); // clamped to envelope max
  assert.equal(config.turnstile.pollMs, 750);
  assert.equal(config.turnstile.provider, "capsolver");
  assert.equal(config.turnstile.apiKey, "CAP-secret");
  assert.equal(config.turnstile.providerConfigured, true);
  assert.equal(config.turnstile.maxAttempts, 3);
  assert.equal(config.turnstile.providerTimeoutMs, 90_000);
  assert.ok(config.warnings.some((w) => w.includes("WEB_FETCH_TURNSTILE_AUTO_WAIT_MS")));
});

test("a provider without an API key stays unconfigured with a warning", async () => {
  const { config } = await loadConfig({ WEB_FETCH_TURNSTILE_PROVIDER: "capsolver" });
  assert.equal(config.turnstile.provider, "capsolver");
  assert.equal(config.turnstile.providerConfigured, false);
  assert.ok(config.warnings.some((w) => w.includes("provider solve disabled")));
});

test("an unknown provider falls back to unconfigured", async () => {
  const { config } = await loadConfig({
    WEB_FETCH_TURNSTILE_PROVIDER: "acmesolver",
    WEB_FETCH_TURNSTILE_API_KEY: "x",
  });
  assert.equal(config.turnstile.provider, "");
  assert.equal(config.turnstile.providerConfigured, false);
  assert.ok(config.warnings.some((w) => w.includes("WEB_FETCH_TURNSTILE_PROVIDER")));
});

test("appear-poll + interstitial-wait knobs parse and clamp (#1158)", async () => {
  const { config } = await loadConfig({
    WEB_FETCH_TURNSTILE_APPEAR_TIMEOUT_MS: 3_000,
    WEB_FETCH_TURNSTILE_APPEAR_POLL_MS: 250,
    WEB_FETCH_TURNSTILE_INTERSTITIAL_WAIT_MS: 999_999, // above 60000 ceiling → clamped
  });
  assert.equal(config.turnstile.appearTimeoutMs, 3_000);
  assert.equal(config.turnstile.appearPollMs, 250);
  assert.equal(config.turnstile.interstitialWaitMs, 60_000); // clamped to envelope max
  assert.ok(config.warnings.some((w) => w.includes("WEB_FETCH_TURNSTILE_INTERSTITIAL_WAIT_MS")));
});

test("explicit WEB_FETCH_TURNSTILE_PROXY_URL sets proxyConfigured without leaking creds (#1158)", async () => {
  const { config, limitsSummary } = await loadConfig({
    WEB_FETCH_TURNSTILE_PROXY_URL: "http://user:sekret@proxy.example:8080",
  });
  assert.equal(config.turnstile.proxy, "http://user:sekret@proxy.example:8080");
  assert.equal(config.turnstile.proxyConfigured, true);
  const limits = limitsSummary();
  assert.equal(limits.turnstile_proxy_configured, true);
  // The proxy URL/creds must never appear in the operator-facing summary.
  assert.ok(!JSON.stringify(limits).includes("sekret"), "proxy creds leaked into limitsSummary");
  assert.equal(limits.turnstile_proxy_url, undefined);
});

test("WEBSHARE_* residential creds derive a sticky proxy URL (#1158)", async () => {
  const { config } = await loadConfig({
    WEBSHARE_RESIDENTIAL_USER: "acme",
    WEBSHARE_RESIDENTIAL_PASS: "pw",
    WEBSHARE_GATEWAY: "gw.webshare.io:9999",
  });
  // Sticky `{user}-{country}-1` (not `-rotate`) so CapSolver cf_clearance and
  // Playwright share one egress IP when WEBSHARE_USERNAME_TEMPLATE is unset.
  assert.equal(config.turnstile.proxy, "http://acme-US-1:pw@gw.webshare.io:9999");
  assert.equal(config.turnstile.proxyConfigured, true);
});

test("limitsSummary exposes turnstile flags/counts but never the API key", async () => {
  const { limitsSummary } = await loadConfig({
    WEB_FETCH_TURNSTILE_PROVIDER: "capsolver",
    WEB_FETCH_TURNSTILE_API_KEY: "CAP-super-secret",
  });
  const limits = limitsSummary();
  assert.equal(limits.turnstile_provider, "capsolver");
  assert.equal(limits.turnstile_provider_configured, true);
  assert.equal(limits.turnstile_auto_wait_ms, 8_000);
  assert.equal(limits.turnstile_max_attempts, 2);
  // The secret must never appear in the operator-facing summary.
  const serialized = JSON.stringify(limits);
  assert.ok(!serialized.includes("CAP-super-secret"), "api key leaked into limitsSummary");
  assert.equal(limits.turnstile_api_key, undefined);
});

test("readiness reports the runtime dependency self-check", async () => {
  const { readiness } = await import("./server.js");
  const { ready, deps } = readiness();
  // The test runtime is Node 18+, so global fetch/AbortController/DNS exist.
  assert.equal(ready, true);
  assert.equal(deps.fetch, true);
  assert.equal(deps.abort_controller, true);
  assert.equal(deps.dns_resolver, true);
});

test("metrics snapshot has the expected counter shape", async () => {
  const { metricsSnapshot, recordScrape } = await import("./server.js");
  const before = metricsSnapshot();
  for (const k of ["attempts", "ok", "rejects", "timeouts", "cache_hits", "cache_misses"]) {
    assert.equal(typeof before[k], "number");
  }
  assert.equal(typeof before.by_status, "object");

  recordScrape("ok", false);
  recordScrape("timeout", false);
  recordScrape("ok", true);
  const after = metricsSnapshot();
  assert.equal(after.attempts, before.attempts + 3);
  assert.equal(after.ok, before.ok + 2);
  assert.equal(after.rejects, before.rejects + 1);
  assert.equal(after.timeouts, before.timeouts + 1);
  assert.equal(after.cache_hits, before.cache_hits + 1);
  assert.equal(after.cache_misses, before.cache_misses + 2);
});

test("extractionQuality derives counts/lengths only, never content", async () => {
  const { extractionQuality } = await import("./server.js");
  const q = extractionQuality({
    status: "ok",
    title: "Acme",
    meta_description: "",
    summary: "hello world",
    product_description: "widgets",
    pricing_or_cta: "",
    audience_signals: ["smb"],
    positioning_claims: [],
  });
  assert.equal(q.extracted, true);
  assert.equal(q.fields, 4); // title, summary, product_description, audience_signals
  assert.equal(q.summaryLen, "hello world".length);
  // The shape carries only primitives — no field text is echoed back.
  assert.deepEqual(Object.keys(q).sort(), ["extracted", "fields", "summaryLen"]);
});
