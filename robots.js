// robots.txt fetch + allow/deny enforcement for the web-scraper sidecar
// (#1021, epic #993).
//
// Before the main page fetch, the orchestrator asks checkRobots() whether the
// sidecar's user-agent is permitted to fetch the target path. A disallow
// short-circuits the scrape with status `robots_disallowed` and the page is
// NEVER fetched — the sidecar respects site policy and does not ignore it.
//
// Pure-Node, dependency-free, SSRF-safe: assertUrlAllowed runs on the initial
// robots.txt origin AND on every redirect hop (redirects are followed manually,
// never via the native `redirect: "follow"`, so a hostile /robots.txt cannot
// 30x to an internal address). robots.txt is text/plain, so it is fetched with a
// dedicated streaming, byte-capped reader rather than the HTML-only fetch path.
// A missing/unreachable/oversized robots.txt fails OPEN (allowed) with a
// recorded warning — absence of a policy is not a denial — matching the broad
// crawler convention.

import { assertUrlAllowed } from "./safety.js";

// The product token the sidecar identifies as. robots.txt User-agent groups are
// matched against this (case-insensitively) and against the `*` group.
export const ROBOTS_USER_AGENT = "smore-web-scraper";

// Bounds for the robots.txt fetch — small and short; robots files are tiny and
// we never want this pre-check to dominate the scrape budget.
const ROBOTS_MAX_BYTES = 512 * 1024;
const ROBOTS_TIMEOUT_MS = 5_000;

// Redirect depth for the robots.txt pre-fetch. Kept small (robots.txt rarely
// redirects); each hop is an SSRF re-validation surface.
const ROBOTS_MAX_REDIRECTS = 5;

// Seam for a future host allowlist. When non-empty, only hosts present here are
// permitted (defense-in-depth on top of robots). Empty = allow all hosts that
// pass robots + SSRF policy. Kept here so the policy lives next to robots.
export const HOST_ALLOWLIST = [];

// isHostAllowed checks the (currently empty) host allowlist seam. Returns true
// for every host until an operator populates HOST_ALLOWLIST.
export function isHostAllowed(hostname) {
  if (!HOST_ALLOWLIST.length) return true;
  const host = String(hostname || "").toLowerCase();
  return HOST_ALLOWLIST.some((h) => host === h || host.endsWith(`.${h}`));
}

// parseRobots parses a robots.txt body into the ordered allow/disallow rules
// that apply to `userAgent`. Group selection follows the common convention: if
// any group names our specific UA, only those groups apply; otherwise the `*`
// groups apply. Returns an array of { allow: boolean, pattern: string }.
export function parseRobots(txt, userAgent = ROBOTS_USER_AGENT) {
  const body = typeof txt === "string" ? txt : "";
  const ua = String(userAgent).toLowerCase();

  // First pass: collect rules grouped by the user-agent(s) they follow.
  const groups = []; // { agents: string[], rules: [{allow, pattern}] }
  let current = null;
  let sawRuleSinceAgent = false;

  for (const rawLine of body.split(/\r?\n/)) {
    const line = stripComment(rawLine).trim();
    if (!line) continue;
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    const field = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();

    if (field === "user-agent") {
      // Consecutive User-agent lines (before any rule) share one group.
      if (!current || sawRuleSinceAgent) {
        current = { agents: [], rules: [] };
        groups.push(current);
        sawRuleSinceAgent = false;
      }
      current.agents.push(value.toLowerCase());
    } else if (field === "disallow" || field === "allow") {
      if (!current) continue; // rule before any User-agent — ignore
      sawRuleSinceAgent = true;
      current.rules.push({ allow: field === "allow", pattern: value });
    }
    // Other fields (Crawl-delay, Sitemap, Host) are ignored.
  }

  const matches = (agent) => agent === "*" || ua.includes(agent) || agent.includes(ua);
  const specific = groups.filter((g) => g.agents.some((a) => a !== "*" && matches(a)));
  const chosen = specific.length
    ? specific
    : groups.filter((g) => g.agents.includes("*"));

  const rules = [];
  for (const g of chosen) rules.push(...g.rules);
  return rules;
}

// isAllowed decides whether `path` may be fetched under the given robots rules.
// Longest matching pattern wins; on an equal-length tie, Allow beats Disallow
// (per the de-facto Google spec). An empty Disallow value matches nothing
// (allows everything). No matching rule = allowed.
export function isAllowed(rulesOrTxt, path, userAgent = ROBOTS_USER_AGENT) {
  const rules = Array.isArray(rulesOrTxt) ? rulesOrTxt : parseRobots(rulesOrTxt, userAgent);
  const target = normalizePath(path);

  let best = null; // { allow, length }
  for (const rule of rules) {
    if (rule.pattern === "" ) {
      // `Disallow:` (empty) explicitly allows everything; `Allow:` empty is a
      // no-op. Neither overrides a longer specific match.
      continue;
    }
    if (!patternMatches(rule.pattern, target)) continue;
    const length = effectiveLength(rule.pattern);
    if (!best || length > best.length || (length === best.length && rule.allow && !best.allow)) {
      best = { allow: rule.allow, length };
    }
  }
  return best ? best.allow : true;
}

// checkRobots fetches the origin's robots.txt and returns
// { allowed, warning } for the given page URL. Fails open (allowed:true) with a
// warning when robots.txt is missing, unreachable, or oversized.
export async function checkRobots(
  pageUrl,
  { timeoutMs = ROBOTS_TIMEOUT_MS, fetchImpl, dispatcher } = {},
) {
  let parsed;
  try {
    parsed = new URL(pageUrl);
  } catch {
    return { allowed: true, warning: "robots: target URL unparseable; proceeding" };
  }

  if (!isHostAllowed(parsed.hostname)) {
    return { allowed: false, warning: `robots: host ${parsed.hostname} is not in the allowlist` };
  }

  const robotsUrl = `${parsed.protocol}//${parsed.host}/robots.txt`;
  let txt;
  try {
    txt = await fetchRobotsTxt(robotsUrl, { timeoutMs, fetchImpl, dispatcher });
  } catch (e) {
    // Unreachable robots.txt: fail open (absence of policy is not a denial).
    return { allowed: true, warning: `robots: ${String(e?.message || e)}; proceeding` };
  }
  if (txt == null) {
    return { allowed: true, warning: "robots: no robots.txt found; proceeding" };
  }

  const path = parsed.pathname + parsed.search;
  if (!isAllowed(txt, path)) {
    return {
      allowed: false,
      warning: `robots: ${path} is disallowed by robots.txt for ${ROBOTS_USER_AGENT}`,
    };
  }
  return { allowed: true, warning: "" };
}

// fetchRobotsTxt performs a bounded, SSRF-safe GET of a robots.txt URL. Returns
// the text body, or null when the file is absent (404). Throws on network
// failure/timeout so the caller can fail open with a warning.
//
// Redirects are followed MANUALLY (`redirect: "manual"`) so every hop is
// re-validated with assertUrlAllowed — exactly like fetch.js — because the
// native `redirect: "follow"` would let a hostile /robots.txt 30x to an
// internal/link-local address without re-validation (SSRF bypass). The body is
// read with a streaming, byte-capped reader so a hostile endpoint cannot
// exhaust memory by streaming a huge response before the cap is applied.
async function fetchRobotsTxt(robotsUrl, { timeoutMs, fetchImpl, dispatcher }) {
  const doFetch = fetchImpl || fetch;

  let currentUrl = robotsUrl;
  const visited = new Set();
  for (let hop = 0; hop <= ROBOTS_MAX_REDIRECTS; hop++) {
    // Re-validate EVERY hop (initial + each redirect) so a public robots.txt URL
    // cannot redirect to an internal address.
    await assertUrlAllowed(currentUrl);
    if (visited.has(currentUrl)) {
      // A redirect loop is not a usable policy; treat as absent (fail open).
      return null;
    }
    visited.add(currentUrl);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response;
    try {
      response = await doFetch(currentUrl, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        ...(dispatcher ? { dispatcher } : {}),
        headers: {
          "User-Agent": `${ROBOTS_USER_AGENT}/0.1 (+https://smore)`,
          Accept: "text/plain,*/*",
        },
      });
    } catch (e) {
      clearTimeout(timer);
      if (e?.name === "AbortError") throw new Error(`robots.txt fetch timed out after ${timeoutMs}ms`);
      throw new Error(`robots.txt fetch failed: ${e?.message || e}`);
    }

    // Manual redirect handling: resolve Location against the current URL and
    // loop so the next iteration re-validates the new target.
    if (isRedirect(response.status)) {
      clearTimeout(timer);
      const location = response.headers.get("location");
      try { await response.body?.cancel(); } catch { /* best effort */ }
      if (!location) return null; // redirect without a target → treat as absent
      try {
        currentUrl = new URL(location, currentUrl).toString();
      } catch {
        return null; // unparseable Location → treat as absent
      }
      continue;
    }

    try {
      if (response.status === 404 || response.status === 410) {
        try { await response.body?.cancel(); } catch { /* best effort */ }
        return null; // no robots.txt → allowed
      }
      if (!response.ok) {
        try { await response.body?.cancel(); } catch { /* best effort */ }
        // 5xx / unexpected: treat as absent (fail open).
        return null;
      }
      return await readBoundedText(response, ROBOTS_MAX_BYTES);
    } finally {
      clearTimeout(timer);
    }
  }

  // Too many redirects — no usable policy; treat as absent (fail open).
  return null;
}

// isRedirect reports whether an HTTP status is a redirect handled manually.
function isRedirect(status) {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

// readBoundedText reads a response body chunk-by-chunk, stopping (and aborting
// the rest) once `maxBytes` is reached, so a hostile endpoint cannot exhaust
// memory by streaming a huge body. Mirrors fetch.js's readBounded. Falls back to
// a buffered+sliced read only when the body is not a stream.
async function readBoundedText(response, maxBytes) {
  const cap = Number.isFinite(maxBytes) && maxBytes > 0 ? maxBytes : Infinity;
  const reader = response.body?.getReader?.();

  if (!reader) {
    const buf = Buffer.from(await response.arrayBuffer());
    const sliced = buf.length > cap ? buf.subarray(0, cap) : buf;
    return sliced.toString("utf8");
  }

  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    let chunk = Buffer.from(value);
    if (total + chunk.length > cap) {
      chunk = chunk.subarray(0, cap - total);
      chunks.push(chunk);
      total += chunk.length;
      try { await reader.cancel(); } catch { /* best effort */ }
      break;
    }
    chunks.push(chunk);
    total += chunk.length;
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

// --- pattern helpers --------------------------------------------------------

function stripComment(line) {
  const i = line.indexOf("#");
  return i === -1 ? line : line.slice(0, i);
}

function normalizePath(path) {
  let p = typeof path === "string" ? path : "/";
  if (!p.startsWith("/")) p = `/${p}`;
  return p;
}

// effectiveLength is the pattern length used for longest-match tie-breaking,
// excluding the `$` anchor character.
function effectiveLength(pattern) {
  return pattern.endsWith("$") ? pattern.length - 1 : pattern.length;
}

// patternMatches implements robots path matching with `*` wildcard and `$`
// end-anchor support (de-facto standard).
function patternMatches(pattern, path) {
  const anchored = pattern.endsWith("$");
  const pat = anchored ? pattern.slice(0, -1) : pattern;

  // Fast path: no wildcard → prefix match.
  if (!pat.includes("*")) {
    if (anchored) return path === pat;
    return path.startsWith(pat);
  }

  // Build a regex from the pattern, escaping regex metacharacters and turning
  // `*` into `.*`.
  const escaped = pat.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  const re = new RegExp(`^${escaped}${anchored ? "$" : ""}`);
  return re.test(path);
}
