// Tool contract + extraction orchestration for the web-scraper MCP sidecar
// (#994, #995).
//
// This module is the stable wire contract for the `scrape_website_context`
// tool. `scrape()` performs a real, single-page, SSRF-safe fetch + HTML→text
// extraction (safety.js / fetch.js / extract.js); the input/output schemas
// defined here are meant to stay fixed so downstream consumers (the growth
// intake flow) don't have to renegotiate the schema. Multi-page crawl honoring
// `max_pages` is still deferred (see README).

import { assertUrlAllowed } from "./safety.js";
import { fetchHtml } from "./fetch.js";
import { extractContext } from "./extract.js";
import {
  STATUSES,
  STATUS_DESCRIPTIONS,
  classifyResponse,
} from "./protection.js";
import { checkRobots } from "./robots.js";
import { createCache } from "./cache.js";
import { config } from "./config.js";

// Re-export the protection taxonomy so the wire contract and its consumers have
// a single import surface (#1021).
export { STATUSES } from "./protection.js";

export const STATUS_VALUES = Object.freeze([
  STATUSES.ok,
  STATUSES.blocked,
  STATUSES.captcha_required,
  STATUSES.login_required,
  STATUSES.rate_limited,
  STATUSES.robots_disallowed,
  STATUSES.timeout,
  STATUSES.unsupported_content,
  STATUSES.error,
]);

// Bounds enforced server-side, resolved once from env via config.js (#998). The
// min/max envelope is fixed; only the defaults and timeout are env-tunable.
// Exported so `scrape()`, the fetch path, and the advertised JSON Schema all
// clamp to the same limits — the schema can never promise a bound the server
// won't honor.
export const BOUNDS = {
  maxPages: config.bounds.maxPages,
  maxBytes: config.bounds.maxBytes,
  maxUrlLength: config.bounds.maxUrlLength,
  timeoutMs: config.timeoutMs,
};

// Purposes the tool understands. `growth_intake` is the first consumer.
export const PURPOSES = ["growth_intake"];
export const DEFAULT_PURPOSE = "growth_intake";

// JSON Schema advertised via tools/list. Bounded so callers (and the agent)
// know the limits up front; the handler re-validates and clamps regardless.
export const INPUT_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["url"],
  properties: {
    url: {
      type: "string",
      format: "uri",
      description: "Absolute http(s) URL of the site to scrape.",
    },
    max_pages: {
      type: "integer",
      minimum: BOUNDS.maxPages.min,
      maximum: BOUNDS.maxPages.max,
      default: BOUNDS.maxPages.default,
      description: "Maximum number of pages to crawl (bounded).",
    },
    max_bytes: {
      type: "integer",
      minimum: BOUNDS.maxBytes.min,
      maximum: BOUNDS.maxBytes.max,
      default: BOUNDS.maxBytes.default,
      description: "Maximum total bytes to download across pages (bounded).",
    },
    purpose: {
      type: "string",
      enum: PURPOSES,
      default: DEFAULT_PURPOSE,
      description: "Why the context is being gathered; shapes extraction.",
    },
  },
};

// Output schema. Every field is always present so consumers can rely on the
// shape; text fields may be empty strings (or empty arrays) until the real
// extractor lands — `warnings` flags when that is the case.
export const OUTPUT_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: [
    "status",
    "canonical_url",
    "title",
    "meta_description",
    "summary",
    "product_description",
    "audience_signals",
    "positioning_claims",
    "pricing_or_cta",
    "source_pages",
    "warnings",
  ],
  properties: {
    status: {
      type: "string",
      enum: STATUS_VALUES,
      description:
        "Scrape outcome: `ok` carries trustworthy extracted content; any other " +
        "value (blocked, captcha_required, login_required, rate_limited, " +
        "robots_disallowed, timeout, unsupported_content, error) is a " +
        "non-content outcome explained in `warnings` — the page was NOT extracted.",
    },
    canonical_url: { type: "string", description: "Resolved canonical URL." },
    title: { type: "string" },
    meta_description: { type: "string" },
    summary: { type: "string" },
    product_description: { type: "string" },
    audience_signals: { type: "array", items: { type: "string" } },
    positioning_claims: { type: "array", items: { type: "string" } },
    pricing_or_cta: { type: "string" },
    source_pages: {
      type: "array",
      items: { type: "string" },
      description: "URLs actually visited to produce this context.",
    },
    warnings: {
      type: "array",
      items: { type: "string" },
      description: "Non-fatal notes (e.g. extraction stubbed, bounds clamped).",
    },
  },
};

// clampInt coerces v into [min, max], falling back to def when v is missing or
// not a finite number.
function clampInt(v, { min, max, default: def }) {
  const n = Number(v);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}

// validateInput normalizes raw tool arguments into a typed, bounded input
// object. Throws an Error (caller maps to a JSON-RPC invalid-params error) when
// the contract is violated. Collects soft adjustments into `warnings`.
export function validateInput(raw) {
  const args = raw && typeof raw === "object" ? raw : {};
  const warnings = [];

  const url = typeof args.url === "string" ? args.url.trim() : "";
  if (!url) throw new Error("`url` is required and must be a non-empty string");
  if (url.length > BOUNDS.maxUrlLength) {
    throw new Error(`\`url\` exceeds maximum length of ${BOUNDS.maxUrlLength} characters`);
  }
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("`url` must be a valid absolute URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("`url` must use http or https");
  }

  const maxPages = clampInt(args.max_pages, BOUNDS.maxPages);
  if (args.max_pages != null && maxPages !== Number(args.max_pages)) {
    warnings.push(
      `max_pages clamped to [${BOUNDS.maxPages.min}, ${BOUNDS.maxPages.max}]`,
    );
  }
  const maxBytes = clampInt(args.max_bytes, BOUNDS.maxBytes);
  if (args.max_bytes != null && maxBytes !== Number(args.max_bytes)) {
    warnings.push(
      `max_bytes clamped to [${BOUNDS.maxBytes.min}, ${BOUNDS.maxBytes.max}]`,
    );
  }

  let purpose = typeof args.purpose === "string" ? args.purpose : DEFAULT_PURPOSE;
  if (!PURPOSES.includes(purpose)) {
    warnings.push(`unknown purpose "${purpose}", defaulting to ${DEFAULT_PURPOSE}`);
    purpose = DEFAULT_PURPOSE;
  }

  return { url: parsed.toString(), maxPages, maxBytes, purpose, warnings };
}

// emptyOutput returns a schema-valid OUTPUT_SCHEMA object with the given
// status, canonical_url, source_pages, and warnings. Used as the no-content
// shape so the contract is preserved even when fetch/extraction can't run, or
// when a protection state (block/CAPTCHA/login/robots) means the page must NOT
// be extracted (AC 7, #1021). Defaults to `ok` only for the genuinely-empty
// success case; callers pass the real status for protection/error outcomes.
function emptyOutput(url, warnings, sourcePages, status = STATUSES.ok) {
  return {
    status,
    canonical_url: url,
    title: "",
    meta_description: "",
    summary: "",
    product_description: "",
    audience_signals: [],
    positioning_claims: [],
    pricing_or_cta: "",
    source_pages: sourcePages ?? [url],
    warnings,
  };
}

// Module-level result cache (#1021). Repeat scrapes of the same normalized URL
// (retries, a site referenced twice) return the cached structured result —
// including its status — instead of re-hitting the target. Non-`ok` results are
// held for a shorter TTL by the cache itself. TTLs, size, and enabled state are
// env-configurable via config.js (#998); the cache is per-process and NOT
// shared across replicas (see README "Caching & observability").
const resultCache = createCache({
  enabled: config.cache.enabled,
  ttlMs: config.cache.ttlMs,
  negativeTtlMs: config.cache.negativeTtlMs,
  maxEntries: config.cache.maxEntries,
});

// statusWarning renders the human-readable, end-user-safe explanation for a
// non-`ok` status (used when short-circuiting a protected/error response).
function statusWarning(status) {
  return `website not scraped (${status}): ${STATUS_DESCRIPTIONS[status] || "the site could not be scraped"}`;
}

function growthStatus(status) {
  switch (status) {
    case STATUSES.challenge_cleared:
      return STATUSES.ok;
    case STATUSES.cloudflare_blocked:
    case STATUSES.challenge_failed:
    case STATUSES.challenge_provider_unavailable:
    case STATUSES.turnstile_required:
      return STATUSES.blocked;
    default:
      return status;
  }
}

// scrape is the single extraction seam. It performs a single-page, SSRF-safe
// fetch, protection classification, and bounded HTML extraction:
//   validate (done in validateInput) → cache lookup → assertUrlAllowed (SSRF) →
//   robots check → fetchHtml → classifyResponse → (extract only when `ok`).
// Every path returns the full OUTPUT_SCHEMA shape with a `status` and a
// structured warning rather than throwing, so a downstream consumer can always
// rely on the contract (AC 7). When the response is a protection state
// (blocked/CAPTCHA/login/rate-limited/robots/timeout/unsupported) the page is
// NEVER extracted, so block/CAPTCHA copy can never pollute a brief (#1021).
// The result (including non-`ok` statuses) is cached by normalized URL.
export async function scrape(input) {
  const { url, maxBytes, warnings: inputWarnings } = input;
  const warnings = [...(inputWarnings || [])];

  const cached = resultCache.get(url);
  if (cached) {
    // Merge this call's input warnings onto the cached result so per-call
    // clamping notes are not lost, but keep the cached status/content.
    const merged = { ...cached, warnings: dedupeWarnings([...warnings, ...cached.warnings]) };
    // Mark the served-from-cache outcome for observability. Non-enumerable so it
    // is never serialized into the wire output (which is additionalProperties:
    // false) — only logScrape/metrics read it (#998).
    return withCacheFlag(merged, true);
  }

  // Re-run the full safety check here (validateInput only did the cheap
  // structural checks; this resolves DNS and rejects private/internal targets).
  try {
    await assertUrlAllowed(url);
  } catch (e) {
    warnings.push(`rejected unsafe target: ${String(e?.message || e)}`);
    // SSRF rejection is an `error` outcome (not a site protection state).
    return finalize(url, emptyOutput(url, warnings, undefined, STATUSES.error));
  }

  // robots/allowlist enforcement: never fetch a path the site disallows for our
  // user-agent. Missing/unreachable robots.txt fails open with a warning.
  let robots;
  try {
    robots = await checkRobots(url);
  } catch (e) {
    robots = { allowed: true, warning: `robots: check failed (${String(e?.message || e)}); proceeding` };
  }
  if (robots.warning) warnings.push(robots.warning);
  if (!robots.allowed) {
    warnings.push(statusWarning(STATUSES.robots_disallowed));
    // Do NOT fetch the page (AC 3): respect the policy.
    return finalize(url, emptyOutput(url, warnings, undefined, STATUSES.robots_disallowed));
  }

  let fetched;
  try {
    fetched = await fetchHtml(url, { maxBytes, timeoutMs: BOUNDS.timeoutMs });
  } catch (e) {
    warnings.push(`fetch failed: ${String(e?.message || e)}`);
    return finalize(url, emptyOutput(url, warnings, undefined, STATUSES.error));
  }
  warnings.push(...fetched.warnings);

  // Determine the response status: a transport-level hint (timeout/redirect
  // loop/unsupported) wins outright; otherwise classify from status+headers+body.
  const rawStatus = fetched.statusHint
    ? fetched.statusHint
    : classifyResponse({ status: fetched.httpStatus, headers: fetched.headers, html: fetched.html });
  const status = growthStatus(rawStatus);

  if (status !== STATUSES.ok) {
    // Protected/blocked/empty response: surface the status, skip extraction so
    // no block/CAPTCHA/WAF copy is ever extracted into a brief.
    warnings.push(statusWarning(status));
    return finalize(url, emptyOutput(fetched.finalUrl, warnings, fetched.sourcePages, status));
  }

  let extracted;
  try {
    extracted = extractContext(fetched.html, fetched.finalUrl);
  } catch (e) {
    warnings.push(`extraction failed: ${String(e?.message || e)}`);
    return finalize(url, emptyOutput(fetched.finalUrl, warnings, fetched.sourcePages, STATUSES.error));
  }

  return finalize(url, {
    status: STATUSES.ok,
    canonical_url: extracted.canonical_url || fetched.finalUrl,
    title: extracted.title,
    meta_description: extracted.meta_description,
    summary: extracted.summary,
    product_description: extracted.product_description,
    audience_signals: extracted.audience_signals,
    positioning_claims: extracted.positioning_claims,
    pricing_or_cta: extracted.pricing_or_cta,
    source_pages: fetched.sourcePages,
    warnings,
  });
}

// finalize stores the result in the URL-keyed cache (with a status-aware TTL)
// and returns it, so retries and repeat references reuse it without re-fetching.
// A freshly-produced result is flagged as a cache miss for observability.
function finalize(cacheKey, output) {
  resultCache.set(cacheKey, output);
  return withCacheFlag(output, false);
}

// CACHE_FLAG is a non-enumerable marker so the served-from-cache signal can be
// read by logging/metrics without ever leaking into the JSON wire output (the
// output schema is additionalProperties:false). Symbol-keyed to avoid any
// collision with a real field.
const CACHE_FLAG = Symbol("fromCache");

function withCacheFlag(output, fromCache) {
  Object.defineProperty(output, CACHE_FLAG, {
    value: fromCache,
    enumerable: false,
    configurable: true,
  });
  return output;
}

// wasCacheHit reports whether `scrape()` served the given output from cache.
// Returns false for any object that did not pass through scrape().
export function wasCacheHit(output) {
  return Boolean(output && output[CACHE_FLAG]);
}

// dedupeWarnings removes duplicate warning strings while preserving order, so a
// cache merge does not double up identical notes.
function dedupeWarnings(warnings) {
  const seen = new Set();
  const out = [];
  for (const w of warnings) {
    if (seen.has(w)) continue;
    seen.add(w);
    out.push(w);
  }
  return out;
}

// resetCache clears the module-level result cache. Exposed for tests.
export function resetCache() {
  resultCache.clear();
}
