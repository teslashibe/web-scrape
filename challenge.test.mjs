// Same-origin reCAPTCHA challenge provider tests (#1138).
//
// Fully mocked: the executor is injected and the browser flow is driven by a
// fake page/browser, so CI never launches Chromium or reaches Google. Covers
// the acceptance criteria — configured success, disabled/missing config, missing
// site key/action, timeout, provider failure, same-origin enforcement, the host
// allowlist, and the secret-hygiene guarantee that a token never reaches
// warnings or the returned output.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createChallengeProvider, discoverChallenge } from "./challenge.js";
import { browserFetchURL } from "./browser_fetch.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name) => fs.readFileSync(path.join(here, "fixtures", name), "utf8");

const ENTERPRISE_GATE = fixture("recaptcha_enterprise_gate.html"); // site key + action
const V2_GATE = fixture("recaptcha_gate.html"); // site key only, no action
const NORMAL_PAGE = fixture("normal_page.html"); // classifies ok (post-solve)

const ORIGIN = "https://gate.example";
const FINAL_URL = `${ORIGIN}/challenge`;
const SECRET_TOKEN = "03AGdBq_super_secret_token_value_do_not_log";

// A minimal Playwright-like page exposing only what the provider reads: url().
function fakePage(url = FINAL_URL) {
  return { url: () => url };
}

const baseConfig = { enabled: true, timeoutMs: 1_000, maxAttempts: 1, hostAllowlist: [] };

// --- discovery -------------------------------------------------------------

test("discoverChallenge extracts site key AND action from a genuine enterprise gate", () => {
  const { siteKey, action } = discoverChallenge(ENTERPRISE_GATE);
  assert.equal(siteKey, "6LdEnterprise0AAAAAAAAAAAAAAAAAAAAAAAAAA");
  assert.equal(action, "submit");
});

test("discoverChallenge yields no action for a v2 checkbox gate (site key only)", () => {
  const { siteKey, action } = discoverChallenge(V2_GATE);
  assert.ok(siteKey.length > 0, "v2 gate still exposes a site key");
  assert.equal(action, "", "v2 gate has no action — must not be invented");
});

// --- provider: configured success ------------------------------------------

test("configured provider clears the challenge and never leaks the token", async () => {
  const warnings = [];
  const provider = createChallengeProvider(baseConfig, { execute: async () => SECRET_TOKEN });
  const res = await provider.attempt({ page: fakePage(), html: ENTERPRISE_GATE, finalURL: FINAL_URL, warnings });
  assert.deepEqual(res, { handled: true });
  // AC 5: the token appears nowhere in warnings or the returned outcome.
  assert.ok(!warnings.join(" ").includes(SECRET_TOKEN));
  assert.ok(!JSON.stringify(res).includes(SECRET_TOKEN));
});

// --- provider: disabled / missing config -----------------------------------

test("disabled provider does not act and keeps captcha_required upstream", async () => {
  const provider = createChallengeProvider({ ...baseConfig, enabled: false }, { execute: async () => SECRET_TOKEN });
  const res = await provider.attempt({ page: fakePage(), html: ENTERPRISE_GATE, finalURL: FINAL_URL, warnings: [] });
  assert.deepEqual(res, { handled: false });
});

test("missing genuine page context is challenge_provider_unavailable", async () => {
  const provider = createChallengeProvider(baseConfig, { execute: async () => SECRET_TOKEN });
  const res = await provider.attempt({ page: null, html: ENTERPRISE_GATE, finalURL: FINAL_URL, warnings: [] });
  assert.equal(res.status, "challenge_provider_unavailable");
});

// --- provider: missing site key / action -----------------------------------

test("missing action (v2 gate) is challenge_provider_unavailable — action is never faked", async () => {
  let executed = false;
  const provider = createChallengeProvider(baseConfig, {
    execute: async () => {
      executed = true;
      return SECRET_TOKEN;
    },
  });
  const res = await provider.attempt({ page: fakePage(), html: V2_GATE, finalURL: FINAL_URL, warnings: [] });
  assert.equal(res.status, "challenge_provider_unavailable");
  assert.equal(executed, false, "must not execute without an explicit action");
});

// --- provider: same-origin enforcement -------------------------------------

test("cross-origin page drift is refused as challenge_provider_unavailable", async () => {
  let executed = false;
  const provider = createChallengeProvider(baseConfig, {
    execute: async () => {
      executed = true;
      return SECRET_TOKEN;
    },
  });
  // The page navigated to a different origin than the fetched final URL.
  const res = await provider.attempt({
    page: fakePage("https://accounts.google.com/o/oauth"),
    html: ENTERPRISE_GATE,
    finalURL: FINAL_URL,
    warnings: [],
  });
  assert.equal(res.status, "challenge_provider_unavailable");
  assert.equal(executed, false, "must not execute against a different origin");
});

// --- provider: timeout ------------------------------------------------------

test("execution that never resolves is bounded and returns challenge_failed", async () => {
  const warnings = [];
  const provider = createChallengeProvider(
    { ...baseConfig, timeoutMs: 20 },
    { execute: () => new Promise(() => {}) }, // never settles
  );
  const res = await provider.attempt({ page: fakePage(), html: ENTERPRISE_GATE, finalURL: FINAL_URL, warnings });
  assert.equal(res.status, "challenge_failed");
});

// --- provider: provider failure + secret hygiene ---------------------------

test("executor failure returns challenge_failed without leaking the error/token", async () => {
  const warnings = [];
  const provider = createChallengeProvider(baseConfig, {
    execute: async () => {
      throw new Error(`boom leaked ${SECRET_TOKEN}`);
    },
  });
  const res = await provider.attempt({ page: fakePage(), html: ENTERPRISE_GATE, finalURL: FINAL_URL, warnings });
  assert.equal(res.status, "challenge_failed");
  // AC 5: neither the thrown message nor the embedded token reaches warnings.
  assert.ok(!warnings.join(" ").includes(SECRET_TOKEN));
  assert.ok(warnings.every((w) => !w.includes("boom")));
});

test("empty token retries up to maxAttempts then fails", async () => {
  let calls = 0;
  const provider = createChallengeProvider(
    { ...baseConfig, maxAttempts: 3 },
    {
      execute: async () => {
        calls += 1;
        return ""; // empty token is not a solve
      },
    },
  );
  const res = await provider.attempt({ page: fakePage(), html: ENTERPRISE_GATE, finalURL: FINAL_URL, warnings: [] });
  assert.equal(res.status, "challenge_failed");
  assert.equal(calls, 3, "bounded by maxAttempts");
});

// --- provider: host allowlist ----------------------------------------------

test("host allowlist gates where a solve may be attempted", async () => {
  const execute = async () => SECRET_TOKEN;
  // Non-allowed host → provider not applicable (keeps captcha_required).
  const denied = createChallengeProvider({ ...baseConfig, hostAllowlist: ["allowed.example"] }, { execute });
  const deniedRes = await denied.attempt({ page: fakePage(), html: ENTERPRISE_GATE, finalURL: FINAL_URL, warnings: [] });
  assert.deepEqual(deniedRes, { handled: false });

  // Allowed host (incl. subdomain) → solves.
  const allowed = createChallengeProvider({ ...baseConfig, hostAllowlist: ["gate.example"] }, { execute });
  const allowedRes = await allowed.attempt({
    page: fakePage("https://www.gate.example/challenge"),
    html: ENTERPRISE_GATE,
    finalURL: "https://www.gate.example/challenge",
    warnings: [],
  });
  assert.deepEqual(allowedRes, { handled: true });
});

// --- browser_fetch integration: re-classify after a solve ------------------

// A fake browser whose single page returns a scripted sequence of page.content()
// values (the gate first, then the post-solve HTML) and canned readable text.
function fakeBrowser({ finalURL, contentSequence, readable }) {
  let contentCall = 0;
  const page = {
    setDefaultTimeout() {},
    setDefaultNavigationTimeout() {},
    async goto() {
      return { status: () => 200, allHeaders: async () => ({}) };
    },
    async waitForLoadState() {},
    url: () => finalURL,
    async content() {
      const i = Math.min(contentCall, contentSequence.length - 1);
      contentCall += 1;
      return contentSequence[i];
    },
    async evaluate() {
      return readable;
    },
  };
  const context = {
    async newPage() {
      return page;
    },
    async close() {},
  };
  return { async newContext() { return context; } };
}

const noNetworkDeps = {
  assertUrlAllowed: async () => {},
  checkRobots: async () => ({ allowed: true }),
};

test("browser_fetch: configured solve flips captcha_required to ok content", async () => {
  const provider = createChallengeProvider(baseConfig, { execute: async () => SECRET_TOKEN });
  const out = await browserFetchURL(
    { url: FINAL_URL, maxBytes: 1_000_000, maxChars: 12_000, warnings: [] },
    {
      ...noNetworkDeps,
      browser: fakeBrowser({
        finalURL: FINAL_URL,
        contentSequence: [ENTERPRISE_GATE, NORMAL_PAGE], // gate, then solved page
        readable: "Solved page readable content for the brief.",
      }),
      challengeProvider: provider,
    },
  );
  assert.equal(out.status, "ok");
  assert.match(out.content, /Solved page readable content/);
  // AC 5 end-to-end: the token is absent from the entire emitted output.
  assert.ok(!JSON.stringify(out).includes(SECRET_TOKEN));
});

test("browser_fetch: challenge_failed is surfaced with no content", async () => {
  const provider = createChallengeProvider(
    { ...baseConfig, timeoutMs: 20 },
    { execute: () => new Promise(() => {}) },
  );
  const out = await browserFetchURL(
    { url: FINAL_URL, maxBytes: 1_000_000, maxChars: 12_000, warnings: [] },
    {
      ...noNetworkDeps,
      browser: fakeBrowser({ finalURL: FINAL_URL, contentSequence: [ENTERPRISE_GATE], readable: "" }),
      challengeProvider: provider,
    },
  );
  assert.equal(out.status, "challenge_failed");
  assert.equal(out.content, "");
  assert.ok(out.status_notice.length > 0);
});

test("browser_fetch: disabled provider preserves captcha_required", async () => {
  const provider = createChallengeProvider({ ...baseConfig, enabled: false }, { execute: async () => SECRET_TOKEN });
  const out = await browserFetchURL(
    { url: FINAL_URL, maxBytes: 1_000_000, maxChars: 12_000, warnings: [] },
    {
      ...noNetworkDeps,
      browser: fakeBrowser({ finalURL: FINAL_URL, contentSequence: [ENTERPRISE_GATE], readable: "" }),
      challengeProvider: provider,
    },
  );
  assert.equal(out.status, "captcha_required");
  assert.equal(out.content, "");
});

test("browser_fetch: missing action returns challenge_provider_unavailable", async () => {
  const provider = createChallengeProvider(baseConfig, { execute: async () => SECRET_TOKEN });
  const out = await browserFetchURL(
    { url: FINAL_URL, maxBytes: 1_000_000, maxChars: 12_000, warnings: [] },
    {
      ...noNetworkDeps,
      browser: fakeBrowser({ finalURL: FINAL_URL, contentSequence: [V2_GATE], readable: "" }),
      challengeProvider: provider,
    },
  );
  assert.equal(out.status, "challenge_provider_unavailable");
  assert.equal(out.content, "");
});
