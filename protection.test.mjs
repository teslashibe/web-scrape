// Protection-state classification tests (#1021).
//
// Drives the PURE classifier functions with deterministic fixtures and
// synthetic status/header inputs, so CI validates block/CAPTCHA/WAF/login/empty
// detection without any live third-party scraping (AC 5). Covers every AC-2
// status the classifier can produce (timeout/robots_disallowed are produced by
// the fetch/robots layers and covered there).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  STATUSES,
  CHALLENGE_KINDS,
  WARNING_CODES,
  classifyHttpStatus,
  classifyHeaders,
  classifyHtml,
  classifyResponse,
  detectChallenge,
  extractTurnstileSitekey,
  formatChallengeWarning,
} from "./protection.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name) => fs.readFileSync(path.join(here, "fixtures", name), "utf8");

test("classifyHttpStatus maps status codes to protection states", () => {
  assert.equal(classifyHttpStatus(200), STATUSES.ok);
  assert.equal(classifyHttpStatus(204), STATUSES.ok);
  assert.equal(classifyHttpStatus(301), STATUSES.ok); // redirects resolved upstream
  assert.equal(classifyHttpStatus(401), STATUSES.login_required);
  assert.equal(classifyHttpStatus(403), STATUSES.blocked);
  assert.equal(classifyHttpStatus(429), STATUSES.rate_limited);
  assert.equal(classifyHttpStatus(451), STATUSES.blocked);
  assert.equal(classifyHttpStatus(404), STATUSES.blocked);
  assert.equal(classifyHttpStatus(500), STATUSES.blocked);
  assert.equal(classifyHttpStatus(503), STATUSES.blocked);
  assert.equal(classifyHttpStatus(0), STATUSES.ok);
});

test("classifyHeaders flags explicit WAF mitigation but not plain CDN fronting", () => {
  // A normal Cloudflare-fronted 200 must NOT be classified as blocked.
  assert.equal(classifyHeaders({ server: "cloudflare", "cf-ray": "abc123" }), STATUSES.ok);
  // An explicit mitigation marker is a block.
  assert.equal(classifyHeaders({ "cf-mitigated": "challenge" }), STATUSES.cloudflare_blocked);
  // Headers instance is accepted too.
  const h = new Headers();
  h.set("cf-mitigated", "challenge");
  assert.equal(classifyHeaders(h), STATUSES.cloudflare_blocked);
  assert.equal(classifyHeaders(undefined), STATUSES.ok);
});

test("classifyHtml detects CAPTCHA gates (reCAPTCHA + hCaptcha)", () => {
  assert.equal(classifyHtml(fixture("recaptcha_gate.html")), STATUSES.captcha_required);
  assert.equal(classifyHtml(fixture("hcaptcha_gate.html")), STATUSES.captcha_required);
});

test("classifyHtml detects Turnstile gates distinctly", () => {
  assert.equal(classifyHtml(fixture("turnstile_gate.html")), STATUSES.turnstile_required);
});

test("classifyHtml ignores incidental Turnstile widgets on content-rich pages", () => {
  const html = `<!DOCTYPE html><html><head><title>Acme</title></head><body>
    <h1>Acme product</h1>
    <p>${"Customers love Acme for analytics, reporting, and ops. ".repeat(20)}</p>
    <div class="cf-turnstile" data-sitekey="0x4AAAAAAADnPIDROzbs0Auk"></div>
    <script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
  </body></html>`;
  assert.equal(classifyHtml(html), STATUSES.ok);
  assert.equal(detectChallenge({ html }).kind, CHALLENGE_KINDS.none);
});

test("classifyHtml detects Cloudflare/WAF interstitials as blocked", () => {
  assert.equal(classifyHtml(fixture("cloudflare_interstitial.html")), STATUSES.cloudflare_blocked);
});

test("classifyHtml detects login walls", () => {
  assert.equal(classifyHtml(fixture("login_wall.html")), STATUSES.login_required);
});

test("classifyHtml treats empty and JS-only pages as unsupported_content", () => {
  assert.equal(classifyHtml(fixture("empty.html")), STATUSES.unsupported_content);
  assert.equal(classifyHtml(fixture("js_only_spa.html")), STATUSES.unsupported_content);
  assert.equal(classifyHtml(""), STATUSES.unsupported_content);
});

test("classifyHtml passes a normal content page as ok", () => {
  assert.equal(classifyHtml(fixture("normal_page.html")), STATUSES.ok);
});

test("classifyResponse: protection markers win over a 200 OK", () => {
  // A 200 that is actually a CAPTCHA gate must classify as captcha_required.
  assert.equal(
    classifyResponse({ status: 200, headers: {}, html: fixture("recaptcha_gate.html") }),
    STATUSES.captcha_required,
  );
  // A 200 cloudflare interstitial → blocked.
  assert.equal(
    classifyResponse({ status: 200, headers: {}, html: fixture("cloudflare_interstitial.html") }),
    STATUSES.cloudflare_blocked,
  );
});

test("classifyResponse: most specific protection state wins", () => {
  // 403 (blocked) + reCAPTCHA body → captcha_required (more specific).
  assert.equal(
    classifyResponse({ status: 403, headers: {}, html: fixture("recaptcha_gate.html") }),
    STATUSES.captcha_required,
  );
  // 429 with empty body → rate_limited (http status wins over unsupported).
  assert.equal(
    classifyResponse({ status: 429, headers: {}, html: "" }),
    STATUSES.rate_limited,
  );
  // 401 with a login wall body → login_required.
  assert.equal(
    classifyResponse({ status: 401, headers: {}, html: fixture("login_wall.html") }),
    STATUSES.login_required,
  );
});

test("classifyResponse: a clean 200 content page is ok", () => {
  assert.equal(
    classifyResponse({ status: 200, headers: { server: "cloudflare" }, html: fixture("normal_page.html") }),
    STATUSES.ok,
  );
});

// --- detectChallenge (#1137): the pre-extraction Cloudflare/Turnstile probe ---

test("detectChallenge flags a Turnstile widget and captures its sitekey", () => {
  const det = detectChallenge({ html: fixture("turnstile_challenge.html") });
  assert.equal(det.kind, CHALLENGE_KINDS.turnstile);
  assert.equal(det.autoClearable, true);
  assert.equal(det.sitekey, "0x4AAAAAAADnPIDROzbs0Auk");
});

test("detectChallenge flags a Cloudflare interstitial from body markers or cf-mitigated header", () => {
  assert.equal(
    detectChallenge({ html: fixture("cloudflare_interstitial.html") }).kind,
    CHALLENGE_KINDS.cloudflare_interstitial,
  );
  // Header-only signal (no body markers) still detects an interstitial.
  assert.equal(
    detectChallenge({ html: "<html><body>ok</body></html>", headers: { "cf-mitigated": "challenge" } }).kind,
    CHALLENGE_KINDS.cloudflare_interstitial,
  );
});

test("detectChallenge prefers interstitial over challenge-platform turnstile iframes", () => {
  // Managed CF pages embed challenges.cloudflare.com/turnstile frames, but CapSolver
  // treats those sitekeys as AntiCloudflareTask — not widget Turnstile.
  const html = `<!DOCTYPE html><html><head><title>Just a moment...</title></head>
    <body><iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/f/av0/rch/x/0x4AAAAAAADnPIDROrmt1Wwj/light"></iframe>
    <div id="cf-browser-verification"></div></body></html>`;
  assert.equal(detectChallenge({ html }).kind, CHALLENGE_KINDS.cloudflare_interstitial);
});

// --- extractTurnstileSitekey (#1158): JS-rendered widget site keys -----------

test("extractTurnstileSitekey reads the static data-sitekey attribute", () => {
  assert.equal(
    extractTurnstileSitekey(fixture("turnstile_challenge.html")),
    "0x4AAAAAAADnPIDROzbs0Auk",
  );
});

test("extractTurnstileSitekey reads a JS-rendered turnstile.render sitekey (#1158)", () => {
  // A widget injected from script — no data-sitekey attribute in the markup.
  const jsRendered = `<!DOCTYPE html><html><body><div id="cf"></div>
    <script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
    <script>turnstile.render('#cf', { sitekey: "0xJSRENDEREDKEY123", theme: "light" });</script>
    </body></html>`;
  assert.equal(extractTurnstileSitekey(jsRendered), "0xJSRENDEREDKEY123");
  // And it is routed through the Turnstile challenge kind with the key captured.
  const det = detectChallenge({ html: jsRendered });
  assert.equal(det.kind, CHALLENGE_KINDS.turnstile);
  assert.equal(det.sitekey, "0xJSRENDEREDKEY123");
});

test("extractTurnstileSitekey returns empty when no key is present", () => {
  assert.equal(extractTurnstileSitekey("<html><body>no widget</body></html>"), "");
});

test("extractTurnstileSitekey reads 0x keys from challenge-platform iframe paths", () => {
  const html = `<iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/h/b/turnstile/f/av0/rch/mkbzc/0x4AAAAAAADnPIDROrmt1Wwj/light"></iframe>`;
  assert.equal(extractTurnstileSitekey(html), "0x4AAAAAAADnPIDROrmt1Wwj");
});

// --- formatChallengeWarning (#1158): structured, secret-free taxonomy --------

test("formatChallengeWarning renders a stable, parseable turnstile:<code> prefix", () => {
  assert.equal(formatChallengeWarning(WARNING_CODES.provider_not_configured), "turnstile:provider_not_configured");
  assert.equal(
    formatChallengeWarning(WARNING_CODES.sitekey_missing, "no key found"),
    "turnstile:sitekey_missing — no key found",
  );
  // An unknown code degrades to solve_failed rather than emitting free text.
  assert.equal(formatChallengeWarning("bogus_code"), "turnstile:solve_failed");
});

test("formatChallengeWarning redacts embedded proxy credentials (AC 5)", () => {
  const warning = formatChallengeWarning(
    WARNING_CODES.capsolver_task_rejected,
    "solve via http://user-rotate:supersecret@p.webshare.io:80 failed",
  );
  assert.ok(!warning.includes("supersecret"), warning);
  assert.ok(!warning.includes("user-rotate:supersecret"), warning);
  assert.ok(warning.startsWith("turnstile:capsolver_task_rejected"), warning);

  const socks = formatChallengeWarning(
    WARNING_CODES.capsolver_error,
    "proxy socks5:p.webshare.io:80:user-US-1:supersecret refused",
  );
  assert.ok(!socks.includes("supersecret"), socks);
  assert.ok(!socks.includes("user-US-1:supersecret"), socks);

  const bare = formatChallengeWarning(
    WARNING_CODES.capsolver_error,
    "bad proxy p.webshare.io:80:alice:topsecret",
  );
  assert.ok(!bare.includes("topsecret"), bare);
});

test("detectChallenge returns none for normal pages and plain reCAPTCHA/hCaptcha gates", () => {
  // A normal page is not a challenge.
  assert.equal(detectChallenge({ html: fixture("normal_page.html") }).kind, CHALLENGE_KINDS.none);
  assert.equal(detectChallenge({ html: "", headers: {} }).kind, CHALLENGE_KINDS.none);
  // reCAPTCHA / hCaptcha are NOT Cloudflare/Turnstile challenges — they stay
  // owned by classifyHtml (captcha_required), so the existing recaptcha flow and
  // Growth path are untouched.
  assert.equal(detectChallenge({ html: fixture("recaptcha_gate.html") }).kind, CHALLENGE_KINDS.none);
  assert.equal(detectChallenge({ html: fixture("hcaptcha_gate.html") }).kind, CHALLENGE_KINDS.none);
  assert.equal(classifyHtml(fixture("recaptcha_gate.html")), STATUSES.captcha_required);
});
