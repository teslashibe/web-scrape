// Bounded, SSRF-safe HTTP fetch for the web-scraper sidecar (#995, #1021,
// epic #993).
//
// fetchHtml fetches an http(s) URL with: an explicit timeout (AbortController),
// manual redirect handling (every hop re-validated against the safety policy,
// loops + excessive hops rejected), Content-Type gating to HTML, and a hard
// byte cap on the response body. Pure Node; uses the global fetch (Node 18+).
//
// Rather than throwing on every non-2xx, fetchHtml now RETURNS a result that
// carries the HTTP status, headers, and (bounded) body so the protection
// classifier can decide what the response really is (block page, CAPTCHA gate,
// rate-limit, etc.) without the sidecar extracting that copy. Transport-level
// outcomes that have no body to classify (timeout, redirect loop/too-many,
// unsupported content type) are surfaced via a `status` hint on the result.
// The SSRF guard (assertUrlAllowed) still THROWS — an unsafe target is never a
// classifiable response.

import { assertUrlAllowed } from "./safety.js";
import { STATUSES } from "./protection.js";
import { config } from "./config.js";
import { ProxyAgent } from "undici";

const proxyDispatcher = config.proxy.configured
  ? new ProxyAgent(config.proxy.url)
  : undefined;

// Hard caps, resolved from env at startup (config.js). Redirect depth is small
// — legitimate sites rarely chain more than a couple hops, and each extra hop
// is an SSRF re-validation surface. Re-exported (not redefined) so existing
// importers keep working while the single source of truth is the config object.
export const MAX_REDIRECTS = config.maxRedirects;
export const DEFAULT_TIMEOUT_MS = config.timeoutMs;

// HTML content types we are willing to parse. Anything else (images, PDFs,
// archives, JSON, octet-stream) is rejected before reading the body.
const HTML_CONTENT_TYPES = ["text/html", "application/xhtml+xml"];

// makeResult builds the uniform fetch result shape so every return path carries
// the same fields. `statusHint` is a transport-level protection status (timeout,
// blocked, unsupported_content) or null when the HTTP response itself should be
// classified from httpStatus/headers/html.
function makeResult(over) {
  return {
    statusHint: null,
    httpStatus: 0,
    finalUrl: "",
    html: "",
    headers: {},
    sourcePages: [],
    warnings: [],
    contentOk: false,
    truncated: false,
    bytes: 0,
    ...over,
  };
}

// fetchHtml fetches `url` and returns a result describing the response:
//   { statusHint, httpStatus, finalUrl, html, headers, sourcePages, warnings,
//     contentOk, truncated, bytes }
// `contentOk` is true only when a 2xx HTML body was read and is safe to extract.
// Throws only on an SSRF policy violation (unsafe target/redirect hop) or a
// hard network failure; HTTP errors and protection states are returned, not
// thrown, so the orchestrator can classify and report them.
export async function fetchHtml(url, { maxBytes, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const warnings = [];
  const visited = new Set();
  const sourcePages = [];

  let currentUrl = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    // Re-validate EVERY hop (initial + each redirect) so a public URL cannot
    // redirect to an internal address (SSRF bypass).
    await assertUrlAllowed(currentUrl);

    if (visited.has(currentUrl)) {
      warnings.push("redirect loop detected");
      return makeResult({ statusHint: STATUSES.blocked, finalUrl: currentUrl, sourcePages, warnings });
    }
    visited.add(currentUrl);
    sourcePages.push(currentUrl);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response;
    try {
      response = await fetch(currentUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        dispatcher: proxyDispatcher,
        headers: {
          "User-Agent": "smore-web-scraper/0.1 (+https://smore)",
          Accept: "text/html,application/xhtml+xml",
        },
      });
    } catch (e) {
      clearTimeout(timer);
      if (e?.name === "AbortError") {
        warnings.push(`fetch timed out after ${timeoutMs}ms`);
        return makeResult({ statusHint: STATUSES.timeout, finalUrl: currentUrl, sourcePages, warnings });
      }
      throw new Error(`fetch failed: ${e?.message || e}`);
    }

    // Manual redirect handling: resolve Location against the current URL and
    // loop so the next iteration re-validates the new target.
    if (isRedirect(response.status)) {
      clearTimeout(timer);
      const location = response.headers.get("location");
      if (!location) {
        warnings.push(`redirect (${response.status}) without Location header`);
        return makeResult({ statusHint: STATUSES.blocked, finalUrl: currentUrl, sourcePages, warnings });
      }
      let next;
      try {
        next = new URL(location, currentUrl).toString();
      } catch {
        warnings.push("redirect Location is not a valid URL");
        return makeResult({ statusHint: STATUSES.blocked, finalUrl: currentUrl, sourcePages, warnings });
      }
      // Drain/cancel the redirect body so the socket can be reused/closed.
      try { await response.body?.cancel(); } catch { /* best effort */ }
      currentUrl = next;
      continue;
    }

    const headers = headersToObject(response.headers);

    if (!response.ok) {
      // Read the bounded body so the classifier can distinguish a 403 WAF
      // interstitial / CAPTCHA gate from a plain error, but mark it non-content
      // so it is NEVER extracted into a brief.
      try {
        const { text, truncated, bytes } = await readBounded(response, maxBytes);
        return makeResult({
          httpStatus: response.status,
          finalUrl: currentUrl,
          html: text,
          headers,
          sourcePages,
          warnings,
          contentOk: false,
          truncated,
          bytes,
        });
      } finally {
        clearTimeout(timer);
      }
    }

    const contentType = (response.headers.get("content-type") || "").toLowerCase();
    if (!isHtmlContentType(contentType)) {
      clearTimeout(timer);
      try { await response.body?.cancel(); } catch { /* best effort */ }
      warnings.push(`unsupported content type "${contentType || "unknown"}"; only HTML is scraped`);
      return makeResult({
        statusHint: STATUSES.unsupported_content,
        httpStatus: response.status,
        finalUrl: currentUrl,
        headers,
        sourcePages,
        warnings,
      });
    }

    try {
      const { text, truncated, bytes } = await readBounded(response, maxBytes);
      if (truncated) {
        warnings.push(`response truncated to max_bytes (${maxBytes} bytes)`);
      }
      return makeResult({
        httpStatus: response.status,
        finalUrl: currentUrl,
        html: text,
        headers,
        sourcePages,
        warnings,
        contentOk: true,
        truncated,
        bytes,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  warnings.push(`too many redirects (>${MAX_REDIRECTS})`);
  return makeResult({ statusHint: STATUSES.blocked, finalUrl: currentUrl, sourcePages, warnings });
}

// headersToObject flattens a fetch Headers instance into a plain object with
// lowercased keys, for the classifier and structured logging.
function headersToObject(headers) {
  const out = {};
  if (headers && typeof headers.forEach === "function") {
    headers.forEach((v, k) => {
      out[String(k).toLowerCase()] = v;
    });
  }
  return out;
}

function isRedirect(status) {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

function isHtmlContentType(contentType) {
  return HTML_CONTENT_TYPES.some((t) => contentType.includes(t));
}

// readBounded reads the response body chunk-by-chunk, stopping once maxBytes is
// reached (and aborting the rest). Returns decoded UTF-8 text, a truncated
// flag, and the byte count actually read.
async function readBounded(response, maxBytes) {
  const cap = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : Infinity;
  const reader = response.body?.getReader?.();

  // Fallback for environments without a streaming body: arrayBuffer + slice.
  if (!reader) {
    const buf = Buffer.from(await response.arrayBuffer());
    const truncated = buf.length > cap;
    const sliced = truncated ? buf.subarray(0, cap) : buf;
    return { text: sliced.toString("utf8"), truncated, bytes: sliced.length };
  }

  const chunks = [];
  let total = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    let chunk = Buffer.from(value);
    if (total + chunk.length > cap) {
      chunk = chunk.subarray(0, cap - total);
      truncated = true;
    }
    chunks.push(chunk);
    total += chunk.length;
    if (truncated) {
      try { await reader.cancel(); } catch { /* best effort */ }
      break;
    }
  }
  return { text: Buffer.concat(chunks, total).toString("utf8"), truncated, bytes: total };
}
