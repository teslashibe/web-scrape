// Chat browser-fetch contract for the web-scraper sidecar (#1115).
//
// This is intentionally separate from scrape_website_context's Growth intake
// schema so chat web_fetch can evolve without changing the Growth contract.

import { MAX_URL_LENGTH } from "./safety.js";
import { STATUSES } from "./protection.js";
import { config } from "./config.js";

export const BROWSER_FETCH_TOOL_NAME = "browser_fetch_url";

export const BROWSER_FETCH_STATUSES = Object.freeze({
  ...STATUSES,
  sidecar_unavailable: "sidecar_unavailable",
  invalid_url: "invalid_url",
  // Explicit Cloudflare/Turnstile challenge outcomes (#1137). These live ONLY on
  // the browser_fetch_url output enum — Growth's scrape_website_context STATUSES
  // are intentionally untouched. They report a challenge state honestly instead
  // of ever returning interstitial/WAF copy as content.
  turnstile_required: "turnstile_required",
  cloudflare_blocked: "cloudflare_blocked",
  challenge_provider_unavailable: "challenge_provider_unavailable",
  // Same-origin reCAPTCHA challenge outcomes (#1138). Deliberately NOT added to
  // the shared `STATUSES` in protection.js: these are specific to the chat
  // browser_fetch path, so scrape_website_context's Growth contract is untouched.
  // `challenge_provider_unavailable` (shared with the Turnstile path above) = the
  // opt-in provider is disabled, or the genuine page lacked an explicit site
  // key/action/same-origin context to act on. `challenge_failed` = the bounded
  // same-origin execution did not clear the challenge. Both return NO page
  // content (see browserFetchOutput).
  challenge_failed: "challenge_failed",
});

export const BROWSER_FETCH_STATUS_VALUES = Object.freeze(Object.values(BROWSER_FETCH_STATUSES));

export const BROWSER_FETCH_INPUT_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["url"],
  properties: {
    url: {
      type: "string",
      format: "uri",
      description: "Absolute public http(s) URL to fetch through the browser.",
    },
    max_bytes: {
      type: "integer",
      minimum: config.browserFetch.maxBytes.min,
      maximum: config.browserFetch.maxBytes.max,
      default: config.browserFetch.maxBytes.default,
      description: "Maximum rendered HTML bytes to inspect.",
    },
    max_chars: {
      type: "integer",
      minimum: config.browserFetch.maxChars.min,
      maximum: config.browserFetch.maxChars.max,
      default: config.browserFetch.maxChars.default,
      description: "Maximum readable text characters to return.",
    },
  },
};

export const BROWSER_FETCH_OUTPUT_SCHEMA = {
  type: "object",
  additionalProperties: false,
  required: ["status", "url", "final_url", "content", "truncated", "status_notice"],
  properties: {
    status: {
      type: "string",
      enum: BROWSER_FETCH_STATUS_VALUES,
      description: "Fetch outcome; only ok carries readable page content.",
    },
    url: { type: "string", description: "Original requested URL." },
    final_url: { type: "string", description: "Final browser URL after redirects." },
    content: { type: "string", description: "Bounded readable text, empty for non-ok statuses." },
    truncated: { type: "boolean", description: "Whether readable text or inspected HTML was capped." },
    status_notice: { type: "string", description: "Concise safe explanation for the outcome." },
    warnings: {
      type: "array",
      items: { type: "string" },
      description: "Operator/debug notes; never page content.",
    },
  },
};

function clampInt(v, { min, max, default: def }) {
  const n = Number(v);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}

export function validateBrowserFetchInput(raw) {
  const args = raw && typeof raw === "object" ? raw : {};
  const warnings = [];
  const url = typeof args.url === "string" ? args.url.trim() : "";
  if (!url) throw new Error("`url` is required and must be a non-empty string");
  if (url.length > MAX_URL_LENGTH) {
    throw new Error(`\`url\` exceeds maximum length of ${MAX_URL_LENGTH} characters`);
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

  const maxBytes = clampInt(args.max_bytes, config.browserFetch.maxBytes);
  if (args.max_bytes != null && maxBytes !== Number(args.max_bytes)) {
    warnings.push(
      `max_bytes clamped to [${config.browserFetch.maxBytes.min}, ${config.browserFetch.maxBytes.max}]`,
    );
  }
  const maxChars = clampInt(args.max_chars, config.browserFetch.maxChars);
  if (args.max_chars != null && maxChars !== Number(args.max_chars)) {
    warnings.push(
      `max_chars clamped to [${config.browserFetch.maxChars.min}, ${config.browserFetch.maxChars.max}]`,
    );
  }

  return { url: parsed.toString(), maxBytes, maxChars, warnings };
}

export function browserFetchNotice(status) {
  switch (status) {
    case BROWSER_FETCH_STATUSES.ok:
      return "";
    case BROWSER_FETCH_STATUSES.sidecar_unavailable:
      return "The browser fetch sidecar is unavailable.";
    case BROWSER_FETCH_STATUSES.timeout:
      return "The page did not finish loading before the timeout.";
    case BROWSER_FETCH_STATUSES.captcha_required:
      return "The page requires a CAPTCHA, so no page content was returned.";
    case BROWSER_FETCH_STATUSES.blocked:
      return "The site blocked automated public fetching, so no page content was returned.";
    case BROWSER_FETCH_STATUSES.login_required:
      return "The page requires signing in, so no page content was returned.";
    case BROWSER_FETCH_STATUSES.rate_limited:
      return "The site rate-limited the request, so no page content was returned.";
    case BROWSER_FETCH_STATUSES.robots_disallowed:
      return "The site disallows automated access for this URL per robots.txt.";
    case BROWSER_FETCH_STATUSES.unsupported_content:
      return "The URL did not return extractable public page content.";
    case BROWSER_FETCH_STATUSES.invalid_url:
      return "The URL is invalid or points to a private/internal network target.";
    case BROWSER_FETCH_STATUSES.turnstile_required:
      return "The page requires a Cloudflare Turnstile challenge that could not be cleared, so no page content was returned.";
    case BROWSER_FETCH_STATUSES.cloudflare_blocked:
      return "The page stayed on a Cloudflare challenge and did not clear in time, so no page content was returned.";
    case BROWSER_FETCH_STATUSES.challenge_provider_unavailable:
      return "The page requires a challenge that could not be attempted because the configured challenge provider was unavailable, so no page content was returned.";
    case BROWSER_FETCH_STATUSES.challenge_failed:
      return "The page's challenge could not be completed, so no page content was returned.";
    case BROWSER_FETCH_STATUSES.error:
      return "The page could not be fetched through the browser sidecar.";
    default:
      return "The page could not be fetched through the browser sidecar.";
  }
}

export function browserFetchOutput(input, fields = {}) {
  const status = fields.status || BROWSER_FETCH_STATUSES.error;
  return {
    status,
    url: fields.url || input?.url || "",
    final_url: fields.final_url || fields.url || input?.url || "",
    content: status === BROWSER_FETCH_STATUSES.ok ? (fields.content || "") : "",
    truncated: Boolean(fields.truncated),
    status_notice: fields.status_notice || browserFetchNotice(status),
    warnings: Array.isArray(fields.warnings) ? fields.warnings : [],
  };
}
