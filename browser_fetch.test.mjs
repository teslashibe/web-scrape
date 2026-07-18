// browser_fetch challenge-orchestration tests (#1137).
//
// Drives the pure resolveChallenge seam with a fake page (canned content
// sequences) and stubbed wait/solve/inject, using the REAL detectChallenge so
// detection + resolution are exercised together without launching Playwright.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { resolveChallenge } from "./browser_fetch.js";
import { detectChallenge } from "./protection.js";
import { BROWSER_FETCH_STATUSES } from "./browser_fetch_schema.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name) => fs.readFileSync(path.join(here, "fixtures", name), "utf8");
const TURNSTILE = fixture("turnstile_challenge.html");
const INTERSTITIAL = fixture("cloudflare_interstitial.html");
const CLEARED = fixture("normal_page.html");

const baseCfg = {
  autoWaitMs: 5_000,
  pollMs: 250,
  providerConfigured: false,
  maxAttempts: 2,
  providerTimeoutMs: 60_000,
};

// waitStub returns queued results in order (repeating the last), recording the
// options each call received so tests can assert on the bounded deadlines.
function waitStub(seq) {
  let i = 0;
  const fn = async (_readContent, opts) => {
    fn.calls.push(opts);
    const r = seq[Math.min(i, seq.length - 1)];
    i += 1;
    return r;
  };
  fn.calls = [];
  return fn;
}

test("resolveChallenge passes a non-challenge page straight through", async () => {
  const html = CLEARED;
  const wait = waitStub([{ cleared: true, html: CLEARED }]);
  const res = await resolveChallenge({
    initialHtml: html,
    headers: {},
    detection: detectChallenge({ html }),
    readContent: async () => html,
    cfg: baseCfg,
    url: "https://example.com/",
    wait,
  });
  assert.equal(res.outcome, "clear");
  assert.equal(res.html, CLEARED);
  assert.equal(wait.calls.length, 0, "no wait for a non-challenge page");
});

test("resolveChallenge auto-clears a Cloudflare interstitial within the bounded wait", async () => {
  const wait = waitStub([{ cleared: true, html: CLEARED, kind: "none" }]);
  const res = await resolveChallenge({
    initialHtml: INTERSTITIAL,
    headers: {},
    detection: detectChallenge({ html: INTERSTITIAL }),
    readContent: async () => INTERSTITIAL,
    cfg: baseCfg,
    url: "https://example.com/",
    wait,
  });
  assert.equal(res.outcome, "clear");
  assert.equal(res.html, CLEARED);
  assert.equal(wait.calls[0].deadlineMs, baseCfg.autoWaitMs);
});

test("resolveChallenge returns cloudflare_blocked when an interstitial never clears", async () => {
  const wait = waitStub([{ cleared: false, kind: "cloudflare_interstitial", html: INTERSTITIAL }]);
  const res = await resolveChallenge({
    initialHtml: INTERSTITIAL,
    headers: {},
    detection: detectChallenge({ html: INTERSTITIAL }),
    readContent: async () => INTERSTITIAL,
    cfg: baseCfg,
    url: "https://example.com/",
    wait,
  });
  assert.equal(res.outcome, "status");
  assert.equal(res.status, BROWSER_FETCH_STATUSES.cloudflare_blocked);
});

test("resolveChallenge returns turnstile_required when Turnstile is unconfigured and never clears", async () => {
  const wait = waitStub([{ cleared: false, kind: "turnstile", html: TURNSTILE }]);
  const res = await resolveChallenge({
    initialHtml: TURNSTILE,
    headers: {},
    detection: detectChallenge({ html: TURNSTILE }),
    readContent: async () => TURNSTILE,
    cfg: baseCfg, // providerConfigured: false
    url: "https://example.com/protected",
    wait,
  });
  assert.equal(res.outcome, "status");
  assert.equal(res.status, BROWSER_FETCH_STATUSES.turnstile_required);
});

test("resolveChallenge solves Turnstile via a configured provider then clears", async () => {
  // Auto-wait fails first; after solve+inject the post-inject wait clears.
  const wait = waitStub([
    { cleared: false, kind: "turnstile", html: TURNSTILE },
    { cleared: true, html: CLEARED, kind: "none" },
  ]);
  let solvedWith;
  let injected;
  const res = await resolveChallenge({
    initialHtml: TURNSTILE,
    headers: {},
    detection: detectChallenge({ html: TURNSTILE }),
    readContent: async () => TURNSTILE,
    cfg: { ...baseCfg, providerConfigured: true },
    url: "https://example.com/protected",
    solve: async (args) => {
      solvedWith = args;
      return { token: "TS-TOKEN" };
    },
    inject: async (token) => {
      injected = token;
    },
    wait,
  });
  assert.equal(res.outcome, "clear");
  assert.equal(res.html, CLEARED);
  assert.equal(solvedWith.sitekey, "0x4AAAAAAADnPIDROzbs0Auk");
  assert.equal(solvedWith.url, "https://example.com/protected");
  assert.equal(injected, "TS-TOKEN");
});

test("resolveChallenge emits sitekey_missing when a Turnstile widget has no key (#1158)", async () => {
  // A cf-turnstile marker with NO data-sitekey and no JS-rendered key.
  const noKey = `<!DOCTYPE html><html><body>
    <div class="cf-turnstile"></div>
    <script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>
    </body></html>`;
  const wait = waitStub([{ cleared: false, kind: "turnstile", html: noKey }]);
  let solveCalled = false;
  const res = await resolveChallenge({
    initialHtml: noKey,
    headers: {},
    detection: detectChallenge({ html: noKey }),
    readContent: async () => noKey,
    cfg: { ...baseCfg, providerConfigured: true },
    url: "https://example.com/protected",
    solve: async () => {
      solveCalled = true;
      return { token: "should-not-run" };
    },
    inject: async () => {},
    wait,
  });
  assert.equal(res.outcome, "status");
  assert.equal(res.status, BROWSER_FETCH_STATUSES.turnstile_required);
  assert.match(res.warning, /^turnstile:sitekey_missing/);
  assert.equal(solveCalled, false, "provider must not be called with an empty key");
});

test("resolveChallenge emits provider_not_configured when Turnstile has no provider (#1158)", async () => {
  const wait = waitStub([{ cleared: false, kind: "turnstile", html: TURNSTILE }]);
  const res = await resolveChallenge({
    initialHtml: TURNSTILE,
    headers: {},
    detection: detectChallenge({ html: TURNSTILE }),
    readContent: async () => TURNSTILE,
    cfg: baseCfg, // providerConfigured: false
    url: "https://example.com/protected",
    wait,
  });
  assert.equal(res.status, BROWSER_FETCH_STATUSES.turnstile_required);
  assert.equal(res.warning, "turnstile:provider_not_configured");
});

test("resolveChallenge uses the longer interstitial wait and emits interstitial_timeout (#1158)", async () => {
  const wait = waitStub([{ cleared: false, kind: "cloudflare_interstitial", html: INTERSTITIAL }]);
  const res = await resolveChallenge({
    initialHtml: INTERSTITIAL,
    headers: {},
    detection: detectChallenge({ html: INTERSTITIAL }),
    readContent: async () => INTERSTITIAL,
    cfg: { ...baseCfg, interstitialWaitMs: 20_000 },
    url: "https://example.com/",
    wait,
  });
  assert.equal(res.status, BROWSER_FETCH_STATUSES.cloudflare_blocked);
  assert.match(res.warning, /^turnstile:interstitial_timeout/);
  // AC 4: the interstitial branch used the longer bounded wait, not autoWaitMs.
  assert.equal(wait.calls[0].deadlineMs, 20_000);
});

test("resolveChallenge shortens interstitial wait when CapSolver AntiCloudflareTask is wired", async () => {
  const wait = waitStub([
    { cleared: false, kind: "cloudflare_interstitial", html: INTERSTITIAL },
    { cleared: true, kind: "none", html: CLEARED },
  ]);
  const res = await resolveChallenge({
    initialHtml: INTERSTITIAL,
    headers: {},
    detection: detectChallenge({ html: INTERSTITIAL }),
    readContent: async () => INTERSTITIAL,
    cfg: { ...baseCfg, providerConfigured: true, interstitialWaitMs: 20_000, autoWaitMs: 5_000 },
    url: "https://example.com/",
    solveInterstitial: async () => ({ cookies: { cf_clearance: "x" }, token: "x" }),
    applyCookies: async () => {},
    wait,
  });
  assert.equal(res.outcome, "clear");
  // Brief auto-clear poll only — CapSolver owns the hard CF path.
  assert.equal(wait.calls[0].deadlineMs, 3_000);
  // Post-cookie clearance wait uses a longer floor than autoWaitMs alone.
  assert.equal(wait.calls[1].deadlineMs, 20_000);
});

test("resolveChallenge transitions interstitial→turnstile when a widget appears mid-wait (#1158)", async () => {
  // The bounded interstitial wait returns still-not-cleared, but the HTML now
  // carries a Turnstile widget; unconfigured provider → turnstile_required.
  const wait = waitStub([{ cleared: false, kind: "turnstile", html: TURNSTILE }]);
  const res = await resolveChallenge({
    initialHtml: INTERSTITIAL,
    headers: {},
    detection: detectChallenge({ html: INTERSTITIAL }),
    readContent: async () => TURNSTILE,
    cfg: { ...baseCfg, interstitialWaitMs: 20_000 },
    url: "https://example.com/",
    wait,
  });
  assert.equal(res.status, BROWSER_FETCH_STATUSES.turnstile_required);
  assert.equal(res.warning, "turnstile:provider_not_configured");
});

test("resolveChallenge maps a provider failure to challenge_provider_unavailable", async () => {
  const wait = waitStub([{ cleared: false, kind: "turnstile", html: TURNSTILE }]);
  const res = await resolveChallenge({
    initialHtml: TURNSTILE,
    headers: {},
    detection: detectChallenge({ html: TURNSTILE }),
    readContent: async () => TURNSTILE,
    cfg: { ...baseCfg, providerConfigured: true },
    url: "https://example.com/protected",
    solve: async () => {
      throw new Error("provider unreachable");
    },
    inject: async () => {},
    wait,
  });
  assert.equal(res.outcome, "status");
  assert.equal(res.status, BROWSER_FETCH_STATUSES.challenge_provider_unavailable);
  assert.match(res.warning, /provider/i);
});

test("resolveChallenge treats an empty provider token as challenge_provider_unavailable", async () => {
  const wait = waitStub([{ cleared: false, kind: "turnstile", html: TURNSTILE }]);
  const res = await resolveChallenge({
    initialHtml: TURNSTILE,
    headers: {},
    detection: detectChallenge({ html: TURNSTILE }),
    readContent: async () => TURNSTILE,
    cfg: { ...baseCfg, providerConfigured: true },
    url: "https://example.com/protected",
    solve: async () => ({ token: "" }),
    inject: async () => {},
    wait,
  });
  assert.equal(res.outcome, "status");
  assert.equal(res.status, BROWSER_FETCH_STATUSES.challenge_provider_unavailable);
});
