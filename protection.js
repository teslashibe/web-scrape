// Bot-block / CAPTCHA / protection-state classification for the web-scraper
// sidecar (#1021, epic #993).
//
// These are PURE, dependency-free heuristics that never throw. They look at an
// already-fetched response (HTTP status, headers, bounded body) and decide
// whether it represents trustworthy content or a protected/blocked state, so
// the orchestrator can return a structured status to Growth instead of
// extracting CAPTCHA copy or WAF interstitial text into a brief.
//
// IMPORTANT: detection only. Nothing here bypasses, solves, or evades a
// protection — a detected gate short-circuits to a status and the page is NOT
// extracted (see schema.js). Markers are intentionally conservative so a
// legitimate page (e.g. a normal site merely fronted by Cloudflare) is not
// misclassified as blocked; protection markers win over a 200 only when the
// body/headers actively signal a gate.

// STATUSES is the protection/status taxonomy shared by the sidecar contract,
// the classifier, and the Go client. `ok` is trustworthy content; everything
// else is a non-content outcome with an explanation. `error` is the fallback
// for transport/SSRF rejection.
export const STATUSES = Object.freeze({
  ok: "ok",
  challenge_cleared: "challenge_cleared",
  blocked: "blocked",
  cloudflare_blocked: "cloudflare_blocked",
  captcha_required: "captcha_required",
  turnstile_required: "turnstile_required",
  login_required: "login_required",
  rate_limited: "rate_limited",
  robots_disallowed: "robots_disallowed",
  timeout: "timeout",
  unsupported_content: "unsupported_content",
  challenge_provider_unavailable: "challenge_provider_unavailable",
  challenge_failed: "challenge_failed",
  error: "error",
});

// All status string values, e.g. for JSON Schema enums.
export const STATUS_VALUES = Object.freeze(Object.values(STATUSES));

// Human-readable, end-user-safe explanation per status. Used for warnings and
// observability; the Go client carries its own user-facing phrasing.
export const STATUS_DESCRIPTIONS = Object.freeze({
  [STATUSES.ok]: "content extracted",
  [STATUSES.challenge_cleared]: "browser challenge cleared and content extracted",
  [STATUSES.blocked]: "the site blocked automated access (bot protection / WAF)",
  [STATUSES.cloudflare_blocked]: "Cloudflare blocked automated access",
  [STATUSES.captcha_required]: "the site presented a CAPTCHA challenge",
  [STATUSES.turnstile_required]: "the site presented a Turnstile challenge",
  [STATUSES.login_required]: "the site requires sign-in to view this content",
  [STATUSES.rate_limited]: "the site rate-limited the request",
  [STATUSES.robots_disallowed]: "the site disallows automated access per robots.txt",
  [STATUSES.timeout]: "the site did not respond in time",
  [STATUSES.unsupported_content]: "the page returned no extractable HTML content",
  [STATUSES.challenge_provider_unavailable]: "a challenge provider was required but unavailable",
  [STATUSES.challenge_failed]: "the browser challenge could not be cleared",
  [STATUSES.error]: "the site could not be reached",
});

// Priority ranking: when several signals fire, the most specific protection
// state wins (and any protection beats `ok`). captcha/login/rate_limited are
// more actionable than a generic block; unsupported_content is the weakest and
// only surfaces when nothing else (and the status) is OK.
const PRIORITY = {
  [STATUSES.captcha_required]: 6,
  [STATUSES.turnstile_required]: 6,
  [STATUSES.login_required]: 5,
  [STATUSES.rate_limited]: 4,
  [STATUSES.cloudflare_blocked]: 4,
  [STATUSES.challenge_failed]: 4,
  [STATUSES.challenge_provider_unavailable]: 4,
  [STATUSES.blocked]: 3,
  [STATUSES.unsupported_content]: 1,
  [STATUSES.ok]: 0,
};

// classifyHttpStatus maps an HTTP status code to a protection status, or `ok`
// for 2xx. 401 → login_required, 403 → blocked, 429 → rate_limited; any other
// 4xx/5xx → blocked. 3xx is treated as ok here (redirects are resolved by the
// fetch layer before classification).
export function classifyHttpStatus(status) {
  const code = Number(status);
  if (!Number.isFinite(code) || code === 0) return STATUSES.ok;
  if (code >= 200 && code < 400) return STATUSES.ok;
  if (code === 401 || code === 407) return STATUSES.login_required;
  if (code === 403 || code === 451) return STATUSES.blocked;
  if (code === 429) return STATUSES.rate_limited;
  if (code >= 400) return STATUSES.blocked; // other 4xx/5xx (incl. 503 WAF)
  return STATUSES.ok;
}

// classifyHeaders inspects response headers for active bot-mitigation markers.
// Mere presence of Cloudflare/Akamai fronting is NOT a block (those CDNs front
// countless legitimate sites); only an explicit challenge/mitigation marker
// counts. Accepts a Headers instance or a plain object.
export function classifyHeaders(headers) {
  const h = normalizeHeaders(headers);
  // Cloudflare sets cf-mitigated: challenge (and similar) when it interdicts a
  // request. This is an explicit "we blocked/challenged you" signal.
  const cfMitigated = h["cf-mitigated"] || "";
  if (cfMitigated) return STATUSES.cloudflare_blocked;
  // Generic WAF challenge markers some edges add on interstitials.
  if (h["x-datadome"] && /challenge|blocked/i.test(h["x-datadome"])) return STATUSES.blocked;
  if (/^(akamaighost)$/i.test((h["server"] || "").trim()) && h["x-akamai-session-info"]) {
    return STATUSES.blocked;
  }
  return STATUSES.ok;
}

// Visible-text length below this (after stripping markup) on a body that is
// dominated by scripts / an SPA mount point is treated as JS-only / empty.
const MIN_VISIBLE_TEXT = 64;

// classifyHtml inspects a (bounded) HTML body for CAPTCHA gates, WAF/Cloudflare
// interstitials, login walls, and empty/JS-only shells. Returns `ok` when no
// marker fires.
export function classifyHtml(html) {
  const body = typeof html === "string" ? html : "";
  if (!body) return STATUSES.unsupported_content;
  const lower = body.toLowerCase();

  // CAPTCHA gates — strongest, most specific protection signal. Require a
  // challenge-shell signal (interstitial copy or sparse visible text) so a
  // content-rich page that merely embeds a login Turnstile widget is not
  // misclassified as turnstile_required (e.g. taostats.io marketing pages).
  if (
    (
      lower.includes("cf-turnstile") ||
      lower.includes("challenges.cloudflare.com/turnstile") ||
      (lower.includes("data-sitekey") && lower.includes("turnstile")) ||
      (lower.includes("verify you are human") && lower.includes("turnstile"))
    ) &&
    isChallengeGatePage(body, lower)
  ) {
    return STATUSES.turnstile_required;
  }

  if (
    (
      lower.includes("g-recaptcha") ||
      lower.includes("grecaptcha") ||
      /\brecaptcha\b/.test(lower) ||
      lower.includes("hcaptcha") ||
      lower.includes("h-captcha") ||
      lower.includes("data-sitekey") ||
      lower.includes("are you a robot") ||
      lower.includes("verify you are human") ||
      lower.includes("verify you are a human") ||
      lower.includes("i am not a robot") ||
      lower.includes("i'm not a robot") ||
      lower.includes("please complete the security check") ||
      lower.includes("complete the captcha")
    ) &&
    // Same gate heuristic as Turnstile: ignore incidental widgets/forms on
    // already-readable marketing pages.
    isChallengeGatePage(body, lower)
  ) {
    return STATUSES.captcha_required;
  }

  // Cloudflare / WAF interstitial ("Checking your browser…", "Just a moment…",
  // "Attention Required! | Cloudflare", DDoS-Guard, Incapsula, Sucuri).
  // `challenge-platform` alone is a weak signal — content-rich pages often embed
  // Cloudflare scripts without being gated — so it requires the challenge-shell
  // heuristic. Strong interstitial copy always counts.
  const cfStrongGate =
    lower.includes("checking your browser before accessing") ||
    lower.includes("attention required! | cloudflare") ||
    lower.includes("cf-browser-verification") ||
    lower.includes("cf_chl_opt") ||
    lower.includes("just a moment...") ||
    lower.includes("enable javascript and cookies to continue") ||
    lower.includes("ddos protection by") ||
    lower.includes("_incapsula_resource") ||
    lower.includes("incapsula incident id") ||
    lower.includes("sucuri website firewall") ||
    (lower.includes("access denied") && lower.includes("waf"));
  const cfWeakPlatform =
    lower.includes("challenge-platform") && lower.includes("cloudflare") && isChallengeGatePage(body, lower);
  if (cfStrongGate || cfWeakPlatform) {
    return lower.includes("cloudflare") || lower.includes("cf_chl") || lower.includes("challenge-platform")
      ? STATUSES.cloudflare_blocked
      : STATUSES.blocked;
  }

  // Login walls — require an explicit "you must sign in to continue"-style
  // phrase (a mere "Log in" nav link is not a wall). A password field paired
  // with such a phrase strengthens but is not required.
  if (
    lower.includes("sign in to continue") ||
    lower.includes("log in to continue") ||
    lower.includes("please log in to continue") ||
    lower.includes("please sign in to continue") ||
    lower.includes("you must be logged in") ||
    lower.includes("you must be signed in") ||
    lower.includes("login required to view") ||
    lower.includes("members only") && hasPasswordField(lower)
  ) {
    return STATUSES.login_required;
  }

  // Empty / JS-only (SPA shell): little visible text and the body is dominated
  // by scripts or a bare app-mount root.
  if (isEmptyOrJsOnly(body, lower)) {
    return STATUSES.unsupported_content;
  }

  return STATUSES.ok;
}

// classifyResponse is the single entry point: it combines the HTTP status,
// headers, and body and returns the highest-priority status. Protection markers
// in the headers/body win over a 200 OK, and the most specific protection state
// wins overall.
export function classifyResponse({ status, headers, html } = {}) {
  const candidates = [
    classifyHttpStatus(status),
    classifyHeaders(headers),
    classifyHtml(html),
  ];
  let best = STATUSES.ok;
  let bestRank = -1;
  for (const c of candidates) {
    const rank = PRIORITY[c] ?? 0;
    if (rank > bestRank) {
      best = c;
      bestRank = rank;
    }
  }
  return best;
}

// WARNING_CODES is the structured, parseable taxonomy for Cloudflare/Turnstile
// solve-path warnings (#1158, AC 5). Every warning emitted on the challenge path
// is one of these stable codes so an on-call engineer can grep/triage failures
// from logs without parsing free text. The codes intentionally encode the
// FAILURE CLASS only — they NEVER carry an API key, proxy credential, or solved
// token (that hygiene is enforced by formatChallengeWarning below).
//
//   sitekey_missing         — a Turnstile widget was present but no site key
//                             could be extracted, so no provider solve was made.
//   capsolver_400           — the CapSolver API returned HTTP 400 for the task.
//   capsolver_task_rejected — CapSolver rejected the task shape
//                             (ERROR_INVALID_TASK_DATA), e.g. a proxyless task
//                             on a site that requires a proxied solve.
//   interstitial_timeout    — a managed Cloudflare interstitial did not clear
//                             within the bounded interstitial wait.
//   provider_not_configured — a Turnstile solve was needed but no provider
//                             (or API key) is configured.
//   capsolver_error         — any other CapSolver API/transport failure.
//   solve_failed            — the provider ran but did not clear the page
//                             (empty token, token rejected, generic failure).
export const WARNING_CODES = Object.freeze({
  sitekey_missing: "sitekey_missing",
  capsolver_400: "capsolver_400",
  capsolver_task_rejected: "capsolver_task_rejected",
  interstitial_timeout: "interstitial_timeout",
  provider_not_configured: "provider_not_configured",
  capsolver_error: "capsolver_error",
  solve_failed: "solve_failed",
});

// redactChallengeDetail strips anything that could be a credential from a
// free-text warning detail before it is surfaced: embedded URL credentials
// (`scheme://user:pass@host`), CapSolver socks5 tuples
// (`socks5:host:port:user:pass`), and `host:port:user:pass` proxy tuples.
// Defense-in-depth — callers already pass only safe reasons, but this
// guarantees AC 5 even if a provider error message ever echoes a proxy string.
function redactChallengeDetail(detail) {
  return String(detail || "")
    // scheme://user:pass@host  ->  scheme://***@host
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/\s:@]+:[^/\s@]+@/gi, "$1***@")
    // bare user:pass@host  ->  ***@host
    .replace(/(^|\s)[^/\s:@]+:[^/\s@]+@(\S+)/g, "$1***@$2")
    // CapSolver typed concat socks5|http|https:host:port:user:pass…
    .replace(/\b((?:socks5|https?):)([^:\s]+):(\d+):([^:\s]+):\S+/gi, "$1$2:$3:***:***")
    // bare host:port:user:pass… (Webshare / CapSolver)
    .replace(/\b([a-z0-9.-]+\.[a-z]{2,}):(\d{2,5}):([^:\s]+):\S+/gi, "$1:$2:***:***")
    .trim();
}

// formatChallengeWarning renders a stable, parseable warning line for the
// challenge path: `turnstile:<code>` optionally followed by ` — <safe detail>`.
// The code is always one of WARNING_CODES (unknown codes degrade to
// `solve_failed`), and the detail is redacted so no secret can ever appear in a
// warning (AC 5). It NEVER interpolates an API key, proxy credential, or token.
export function formatChallengeWarning(code, detail = "") {
  const safeCode = WARNING_CODES[code] || WARNING_CODES.solve_failed;
  const safeDetail = redactChallengeDetail(detail);
  return safeDetail ? `turnstile:${safeCode} — ${safeDetail}` : `turnstile:${safeCode}`;
}

// CHALLENGE_KINDS names the browser-clearable challenge families that the chat
// browser_fetch path handles explicitly (#1137). This is deliberately NARROWER
// than STATUSES: it is only the set of Cloudflare/Turnstile interstitials a real
// browser session can wait out (or a configured provider can solve). reCAPTCHA /
// hCaptcha / generic WAF blocks are NOT here — they stay owned by classifyHtml so
// the existing recaptcha/social-login flows are untouched.
export const CHALLENGE_KINDS = Object.freeze({
  none: "none",
  cloudflare_interstitial: "cloudflare_interstitial",
  turnstile: "turnstile",
});

// Explicit Cloudflare Turnstile *widget* markers (solvable via
// AntiTurnstileTaskProxyLess). Deliberately excludes bare
// `challenges.cloudflare.com/turnstile` frame URLs — managed "Just a moment…"
// pages embed those too, and CapSolver treats their sitekeys as
// AntiCloudflareTask keys ("sitekey is challenge, not turnstile").
const TURNSTILE_WIDGET_MARKERS = [
  "cf-turnstile",
  "turnstile.render",
  "window.turnstile",
];

// Broader Turnstile script/frame markers used only when the page is NOT a
// managed interstitial (e.g. a site that loads api.js without interstitial copy).
const TURNSTILE_SCRIPT_MARKERS = [
  "challenges.cloudflare.com/turnstile",
];

// Cloudflare JS-interstitial ("Just a moment…" / managed browser check) markers.
// These are auto-clearable: a real browser session running the challenge JS
// often clears them within a few seconds. Kept as a subset of classifyHtml's
// Cloudflare markers so detection and the `blocked` classifier stay consistent.
const CF_INTERSTITIAL_MARKERS = [
  "just a moment...",
  "checking your browser before accessing",
  "cf-browser-verification",
  "cf_chl_opt",
  "cf-chl-",
];

// detectChallenge is a PURE, dependency-free pre-extraction probe: given an
// already-fetched (rendered) HTML body and optional response headers it reports
// whether the page is a Cloudflare/Turnstile challenge the browser_fetch path
// should try to clear before extracting, and — for Turnstile — the widget site
// key a configured provider would solve. It never bypasses anything; it only
// classifies "is this a clearable challenge, and of what kind".
//
// Returns { kind, autoClearable, sitekey }:
//   kind          — one of CHALLENGE_KINDS (none | cloudflare_interstitial | turnstile)
//   autoClearable — whether a bounded browser wait is worth attempting
//   sitekey       — Turnstile widget site key when kind === turnstile, else ""
export function detectChallenge({ html, headers } = {}) {
  const body = typeof html === "string" ? html : "";
  const lower = body.toLowerCase();
  const h = normalizeHeaders(headers);

  const hasWidget = TURNSTILE_WIDGET_MARKERS.some((m) => lower.includes(m));
  const cfMitigated = String(h["cf-mitigated"] || "").trim();
  const hasInterstitial =
    cfMitigated !== "" || CF_INTERSTITIAL_MARKERS.some((m) => lower.includes(m));
  const gated = isChallengeGatePage(body, lower) || cfMitigated !== "";

  // Explicit widget markup on a challenge shell wins even when the page title
  // is "Just a moment…" (common Cloudflare copy around an embedded widget).
  // Incidental widgets on content-rich pages are ignored.
  if (hasWidget && gated) {
    return Object.freeze({
      kind: CHALLENGE_KINDS.turnstile,
      autoClearable: true,
      sitekey: extractTurnstileSitekey(body),
    });
  }

  // Managed CF challenge pages often embed challenge-platform/turnstile iframes
  // without a cf-turnstile widget — CapSolver needs AntiCloudflareTask here.
  if (hasInterstitial) {
    return Object.freeze({
      kind: CHALLENGE_KINDS.cloudflare_interstitial,
      autoClearable: true,
      sitekey: "",
    });
  }

  // Non-interstitial challenge shell that still loads Turnstile (api.js / frames).
  if (TURNSTILE_SCRIPT_MARKERS.some((m) => lower.includes(m)) && gated) {
    return Object.freeze({
      kind: CHALLENGE_KINDS.turnstile,
      autoClearable: true,
      sitekey: extractTurnstileSitekey(body),
    });
  }

  return Object.freeze({ kind: CHALLENGE_KINDS.none, autoClearable: false, sitekey: "" });
}

// --- helpers ----------------------------------------------------------------

// extractTurnstileSitekey pulls the Turnstile widget site key out of the page so
// a configured provider can be handed the exact key. It handles both the static
// `data-sitekey` attribute form AND the JS-rendered form where the key only
// appears inside a `turnstile.render(el, { sitekey: "..." })` call (#1158, AC 2):
// many sites inject the widget from script after load, so the key never shows up
// as a DOM attribute in the initial markup. Resolution order (most specific
// first): a `data-sitekey` on a `cf-turnstile` container, any `data-sitekey`,
// then a `sitekey`/`websiteKey` value in a `turnstile.render`/config object. Safe
// because detectChallenge only calls this once a Turnstile marker is present.
// Returns "" when none is found.
export function extractTurnstileSitekey(html) {
  const body = typeof html === "string" ? html : "";
  const m =
    body.match(/cf-turnstile[^>]*\bdata-sitekey\s*=\s*["']([^"']+)["']/i) ||
    body.match(/\bdata-sitekey\s*=\s*["']([^"']+)["'][^>]*cf-turnstile/i) ||
    body.match(/\bdata-sitekey\s*=\s*["']([^"']+)["']/i) ||
    // JS-rendered widget: turnstile.render("#el", { sitekey: "0x..." }) or a
    // config literal using `sitekey:`/`websiteKey:` (CapSolver's field name).
    body.match(/\b(?:sitekey|site_key|websiteKey)\s*[:=]\s*["']([^"']+)["']/i) ||
    // Challenge-platform / turnstile iframe paths embed the key as a path
    // segment (`.../turnstile/f/av0/rch/<id>/0x4AAAAA.../...`). Prefer an
    // explicit 0x-keyed token over earlier short path segments like "rch".
    body.match(/\/(0x[0-9A-Za-z_-]{10,})\b/);
  return m ? m[1].trim() : "";
}

// sitekeyFromChallengeURL pulls a Turnstile/challenge site key out of a
// Cloudflare challenge-platform frame URL. Path shapes vary
// (`/turnstile/f/av0/rch/<nonce>/0x4AAAAA.../light`); matching the 0x token is
// stable across those revisions.
export function sitekeyFromChallengeURL(raw) {
  try {
    const url = new URL(String(raw || ""), "https://challenges.cloudflare.com");
    const fromQuery = url.searchParams.get("k") || url.searchParams.get("sitekey");
    if (fromQuery) return fromQuery.trim();
    const fromPath = url.pathname.match(/\/(0x[0-9A-Za-z_-]{10,})\b/);
    return fromPath ? fromPath[1] : "";
  } catch {
    return "";
  }
}

function normalizeHeaders(headers) {
  if (!headers) return {};
  // Headers (fetch) instance: iterable of [key, value] with lowercased keys.
  if (typeof headers.forEach === "function" && typeof headers.get === "function") {
    const out = {};
    headers.forEach((v, k) => {
      out[String(k).toLowerCase()] = v;
    });
    return out;
  }
  if (typeof headers === "object") {
    const out = {};
    for (const [k, v] of Object.entries(headers)) {
      out[String(k).toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
    }
    return out;
  }
  return {};
}

function hasPasswordField(lower) {
  return /type\s*=\s*["']?password["']?/.test(lower);
}

// Visible-text length above this means the page already rendered real content;
// an embedded Turnstile widget is treated as incidental (login/newsletter), not
// a hard fetch gate.
const CHALLENGE_GATE_VISIBLE_CEILING = MIN_VISIBLE_TEXT * 4; // 256

function visibleText(body) {
  return String(body || "")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&[a-z#0-9]+;/gi, " ")
    .replace(/\s+/g, " ")
    .trim();
}

// isChallengeGatePage is true when Turnstile/Cloudflare markup is acting as a
// page gate (interstitial copy or sparse body), not when a normal page merely
// embeds a widget. Challenge-shell phrases win even when the interstitial has
// lengthy boilerplate (> CHALLENGE_GATE_VISIBLE_CEILING).
function isChallengeGatePage(body, lower) {
  if (CF_INTERSTITIAL_MARKERS.some((m) => lower.includes(m))) return true;
  if (lower.includes("verifying you are human")) return true;
  if (lower.includes("review the security of your connection")) return true;
  if (lower.includes("needs to review the security of your connection")) return true;
  if (lower.includes("performance & security by cloudflare")) return true;
  if (lower.includes("ray id") && lower.includes("cloudflare")) return true;
  // Managed challenge frames without classic "Just a moment…" copy.
  if (
    lower.includes("challenge-platform") &&
    (lower.includes("turnstile") || lower.includes("cf-chl") || lower.includes("cdn-cgi/challenge"))
  ) {
    return true;
  }
  return visibleText(body).length < CHALLENGE_GATE_VISIBLE_CEILING;
}

function isEmptyOrJsOnly(body, lower) {
  const visible = visibleText(body);
  if (visible.length >= MIN_VISIBLE_TEXT) return false;

  // Below the visible-text floor. Treat as JS-only when the body clearly hosts
  // a client-rendered app: a known mount root or several script tags.
  const hasAppRoot = /<div[^>]+id\s*=\s*["']?(root|app|__next|__nuxt|svelte)["']?/i.test(body);
  const scriptCount = (body.match(/<script\b/gi) || []).length;
  const requiresJs = lower.includes("you need to enable javascript") ||
    lower.includes("please enable javascript");
  return hasAppRoot || scriptCount >= 2 || requiresJs || visible.length === 0;
}
