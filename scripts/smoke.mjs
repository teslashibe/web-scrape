// Hardened web_fetch smoke — CI-safe evidence for #1139 (epic #1134).
//
// Proves the browser_fetch_url status matrix in BOTH the challenge-provider
// DISABLED mode (the default deployment) and the opt-in ENABLED mode, plus the
// Growth scrape_website_context schema stability — WITHOUT launching Chromium,
// reaching any third-party network, or touching a social-login / reCAPTCHA
// profile directory. It drives the SAME pure seams the unit suite already uses:
//
//   * browserFetchURL with an injected fake browser + no-network deps (the
//     challenge.test.mjs seam) for the classify→extract matrix and the enabled
//     same-origin reCAPTCHA solve;
//   * resolveChallenge with a stubbed wait/solve/inject (the browser_fetch.test.mjs
//     seam) for the Cloudflare/Turnstile challenge statuses, so no real bounded
//     wait ever runs;
//   * a booted server.js (the validate.mjs seam) for the Growth schema check.
//
// AC 16 (no social-login profile contamination): this script imports ONLY the
// web-scraper sidecar's own pure modules — never sidecars/social-login or
// sidecars/recaptcha — and every browser_fetch is handed an injected fake
// browser, so getBrowser()'s lazy `import("playwright")` is never reached. The
// `no real browser launched` check below asserts every fetch used the fake
// context. No profiles, cookies, Reddit/X sessions, or the reCAPTCHA token
// sidecar are opened.
//
// Exits non-zero with a clear message on any failed check so it can gate CI.

import http from "node:http";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { browserFetchURL, resolveChallenge } from "../browser_fetch.js";
import { detectChallenge } from "../protection.js";
import { createChallengeProvider } from "../challenge.js";
import { BROWSER_FETCH_STATUSES, browserFetchOutput } from "../browser_fetch_schema.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixturesDir = path.join(here, "..", "fixtures");
const serverEntry = path.join(here, "..", "server.js");
const fixture = (name) => fs.readFileSync(path.join(fixturesDir, name), "utf8");

// Deterministic fixtures — the same bodies protection.test.mjs / challenge.test.mjs
// classify, so the smoke and the unit suite can never drift.
const NORMAL = fixture("normal_page.html"); // ok + readable content
const JS_ONLY = fixture("js_only_spa.html"); // JS-only SPA shell → unsupported_content
const LOGIN_WALL = fixture("login_wall.html"); // explicit sign-in wall → login_required
const RECAPTCHA_V2 = fixture("recaptcha_gate.html"); // captcha gate, site key only (no action)
const RECAPTCHA_ENTERPRISE = fixture("recaptcha_enterprise_gate.html"); // captcha gate, site key + action
const HCAPTCHA = fixture("hcaptcha_gate.html"); // captcha gate (hCaptcha)
const TURNSTILE = fixture("turnstile_challenge.html"); // Cloudflare Turnstile widget
const CLOUDFLARE = fixture("cloudflare_interstitial.html"); // Cloudflare "Just a moment…" interstitial

// A public https origin used for the fake fetches. It is never contacted — the
// injected browser/deps short-circuit all network + SSRF I/O.
const FETCH_URL = "https://smoke.example/page";
// A token that must NEVER surface in any emitted output/warnings (secret hygiene).
const SECRET_TOKEN = "03AGdBq_smoke_secret_token_value_do_not_log";

let failures = 0;
function check(name, cond, detail) {
  if (cond) {
    console.log(`  ok   ${name}`);
  } else {
    failures += 1;
    console.error(`  FAIL ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

function section(title) {
  console.log(`\n${title}`);
}

// --- pure seams: fake browser + no-network deps (mirrors challenge.test.mjs) ---

// fakeContextsOpened counts how many browser contexts the injected fake handed
// out; browserFetchCalls counts browser_fetch invocations. They must stay equal,
// which proves every fetch ran on the fake context and getBrowser() (the real
// Playwright launch) was never reached (AC 16).
let fakeContextsOpened = 0;
let browserFetchCalls = 0;

// A fake browser whose single page returns a scripted sequence of page.content()
// values (a gate first, then the post-solve HTML) and canned readable text — no
// Chromium, no navigation, no profile/cookie state.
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
  return {
    async newContext() {
      fakeContextsOpened += 1;
      return context;
    },
  };
}

// noNetworkDeps stubs the SSRF guard + robots check so the smoke never resolves
// DNS or fetches robots.txt — deterministic and offline.
const noNetworkDeps = {
  assertUrlAllowed: async () => {},
  checkRobots: async () => ({ allowed: true }),
};

// runFetch drives the REAL browserFetchURL orchestration (detect → classify →
// challenge → extract) over one fixture with an injected fake browser + provider.
async function runFetch(contentSequence, { provider, readable = "", finalURL = FETCH_URL } = {}) {
  browserFetchCalls += 1;
  return browserFetchURL(
    { url: finalURL, maxBytes: 1_000_000, maxChars: 12_000, warnings: [] },
    {
      ...noNetworkDeps,
      browser: fakeBrowser({ finalURL, contentSequence, readable }),
      challengeProvider: provider,
    },
  );
}

// waitStub returns queued challenge-wait results in order (repeating the last),
// so resolveChallenge exercises its real branch logic with zero real delay
// (mirrors browser_fetch.test.mjs).
function waitStub(seq) {
  let i = 0;
  return async () => {
    const r = seq[Math.min(i, seq.length - 1)];
    i += 1;
    return r;
  };
}

// The bounded challenge policy resolveChallenge reads. Matches config.turnstile's
// shape; the stubbed wait means the numbers only gate branch selection here.
const challengeCfg = {
  autoWaitMs: 5_000,
  pollMs: 250,
  providerConfigured: false,
  maxAttempts: 2,
  providerTimeoutMs: 60_000,
};

// resolveChallengeStatus runs the pure challenge orchestration for a fixture that
// never clears and returns the terminal browser_fetch output (status + stripped
// content) exactly as browserFetchURL would build it on a non-cleared challenge.
async function resolveChallengeStatus(html, { providerConfigured = false, solve, wait } = {}) {
  const resolved = await resolveChallenge({
    initialHtml: html,
    headers: {},
    detection: detectChallenge({ html }),
    readContent: async () => html,
    cfg: { ...challengeCfg, providerConfigured },
    url: `${FETCH_URL}`,
    solve,
    inject: async () => {},
    wait,
  });
  const output = resolved.outcome === "clear"
    ? { status: BROWSER_FETCH_STATUSES.ok, html: resolved.html }
    : browserFetchOutput({ url: FETCH_URL }, { status: resolved.status });
  return { resolved, output };
}

// --- disabled mode: the default deployment (providers OFF) ------------------

async function smokeDisabledMode() {
  section("Disabled mode (BROWSER_FETCH_CHALLENGE_ENABLED=false, WEB_FETCH_TURNSTILE_PROVIDER unset)");
  const off = createChallengeProvider(
    { enabled: false, timeoutMs: 15_000, maxAttempts: 1, hostAllowlist: [] },
    { execute: async () => SECRET_TOKEN }, // must never run while disabled
  );

  // AC 3 — normal public HTML page → ok with readable content.
  const normal = await runFetch([NORMAL], {
    provider: off,
    readable: "The fastest analytics for product teams. Acme Analytics turns events into funnels.",
  });
  check("AC3 disabled: normal public page → ok", normal.status === BROWSER_FETCH_STATUSES.ok, normal.status);
  check("AC3 disabled: normal page returns readable content", normal.content.length > 0);

  // AC 4 — JS-only SPA shell → unsupported_content (the deterministic fixture
  // path; a live JS-rendered page that DOES render text returns ok — see doc).
  const jsOnly = await runFetch([JS_ONLY], { provider: off, readable: "" });
  check("AC4 disabled: JS-only SPA shell → unsupported_content", jsOnly.status === BROWSER_FETCH_STATUSES.unsupported_content, jsOnly.status);
  check("AC4 disabled: unsupported_content carries no content", jsOnly.content === "");

  // AC 6 — login wall → login_required, no content.
  const login = await runFetch([LOGIN_WALL], { provider: off, readable: "" });
  check("AC6 disabled: login wall → login_required", login.status === BROWSER_FETCH_STATUSES.login_required, login.status);
  check("AC6 disabled: login_required carries no content", login.content === "");

  // AC 5 — CAPTCHA / protected pages with the provider DISABLED all short-circuit
  // to a safe non-content status; challenge/gate copy is never returned.
  const recaptcha = await runFetch([RECAPTCHA_V2], { provider: off, readable: "" });
  check("AC5 disabled: reCAPTCHA gate → captcha_required", recaptcha.status === BROWSER_FETCH_STATUSES.captcha_required, recaptcha.status);
  check("AC5 disabled: captcha_required carries no content", recaptcha.content === "");

  const enterprise = await runFetch([RECAPTCHA_ENTERPRISE], { provider: off, readable: "" });
  check("AC5 disabled: reCAPTCHA enterprise gate → captcha_required (not solved)", enterprise.status === BROWSER_FETCH_STATUSES.captcha_required, enterprise.status);
  check("AC5 disabled: enterprise gate carries no content", enterprise.content === "");

  const hcaptcha = await runFetch([HCAPTCHA], { provider: off, readable: "" });
  check("AC5 disabled: hCaptcha gate → captcha_required", hcaptcha.status === BROWSER_FETCH_STATUSES.captcha_required, hcaptcha.status);

  // AC 5 — Cloudflare Turnstile / interstitial that never clears → structured
  // challenge status with no content (provider unconfigured in disabled mode).
  const turnstile = await resolveChallengeStatus(TURNSTILE, {
    wait: waitStub([{ cleared: false, kind: "turnstile", html: TURNSTILE }]),
  });
  check("AC5 disabled: Turnstile never clears → turnstile_required", turnstile.output.status === BROWSER_FETCH_STATUSES.turnstile_required, turnstile.output.status);
  check("AC5 disabled: turnstile_required carries no content", turnstile.output.content === "");

  const cloudflare = await resolveChallengeStatus(CLOUDFLARE, {
    wait: waitStub([{ cleared: false, kind: "cloudflare_interstitial", html: CLOUDFLARE }]),
  });
  check("AC5 disabled: Cloudflare interstitial never clears → cloudflare_blocked", cloudflare.output.status === BROWSER_FETCH_STATUSES.cloudflare_blocked, cloudflare.output.status);
  check("AC5 disabled: cloudflare_blocked carries no content", cloudflare.output.content === "");

  // The disabled provider must never have executed (no token minted).
  const disabledOutputs = [normal, jsOnly, login, recaptcha, enterprise, hcaptcha];
  check("AC5 disabled: challenge provider never leaked a token", disabledOutputs.every((o) => !JSON.stringify(o).includes(SECRET_TOKEN)));
}

// --- enabled mode: opt-in same-origin reCAPTCHA + Turnstile solve -----------

async function smokeEnabledMode() {
  section("Enabled mode (challenge provider opted in; solve seams injected)");

  // AC 2 — enabled same-origin reCAPTCHA solve: a genuine gate with an explicit
  // site key + action is executed on the SAME page; on a faked solve the cleared
  // DOM re-classifies to ok content. The token never reaches the output (AC 5).
  const solveProvider = createChallengeProvider(
    { enabled: true, timeoutMs: 1_000, maxAttempts: 1, hostAllowlist: [] },
    { execute: async () => SECRET_TOKEN },
  );
  const solved = await runFetch([RECAPTCHA_ENTERPRISE, NORMAL], {
    provider: solveProvider,
    readable: "Solved page readable content for the brief.",
  });
  check("AC2 enabled: reCAPTCHA same-origin solve → ok content", solved.status === BROWSER_FETCH_STATUSES.ok, solved.status);
  check("AC2 enabled: solved page returns readable content", /Solved page readable content/.test(solved.content));
  check("AC2 enabled: solved output never leaks the token", !JSON.stringify(solved).includes(SECRET_TOKEN));

  // AC 2 — a bounded execution that never resolves is capped → challenge_failed,
  // no content (never the gate copy).
  const failingProvider = createChallengeProvider(
    { enabled: true, timeoutMs: 20, maxAttempts: 1, hostAllowlist: [] },
    { execute: () => new Promise(() => {}) },
  );
  const failed = await runFetch([RECAPTCHA_ENTERPRISE], { provider: failingProvider, readable: "" });
  check("AC2 enabled: bounded solve that never resolves → challenge_failed", failed.status === BROWSER_FETCH_STATUSES.challenge_failed, failed.status);
  check("AC2 enabled: challenge_failed carries no content", failed.content === "");

  // AC 2 — a v2 gate exposes a site key but NO action; the provider refuses to
  // invent one and returns challenge_provider_unavailable (never a fake solve).
  const v2 = await runFetch([RECAPTCHA_V2], { provider: solveProvider, readable: "" });
  check("AC2 enabled: reCAPTCHA v2 gate (no action) → challenge_provider_unavailable", v2.status === BROWSER_FETCH_STATUSES.challenge_provider_unavailable, v2.status);

  // AC 2 — enabled Turnstile provider solve: solve → inject → the post-inject
  // bounded wait clears, and extraction proceeds against the cleared page.
  const turnstileSolved = await resolveChallengeStatus(TURNSTILE, {
    providerConfigured: true,
    solve: async () => ({ token: "TS-SMOKE-TOKEN" }),
    wait: waitStub([
      { cleared: false, kind: "turnstile", html: TURNSTILE },
      { cleared: true, kind: "none", html: NORMAL },
    ]),
  });
  check("AC2 enabled: Turnstile provider solve clears the challenge", turnstileSolved.resolved.outcome === "clear" && turnstileSolved.resolved.html === NORMAL);
  check("AC2 enabled: Turnstile solve never leaks the token", !JSON.stringify(turnstileSolved.resolved).includes("TS-SMOKE-TOKEN"));

  // AC 2 — an enabled Turnstile provider that throws maps to a structured
  // provider-unavailable status, never content.
  const turnstileFailed = await resolveChallengeStatus(TURNSTILE, {
    providerConfigured: true,
    solve: async () => {
      throw new Error("provider unreachable");
    },
    wait: waitStub([{ cleared: false, kind: "turnstile", html: TURNSTILE }]),
  });
  check("AC2 enabled: Turnstile provider failure → challenge_provider_unavailable", turnstileFailed.output.status === BROWSER_FETCH_STATUSES.challenge_provider_unavailable, turnstileFailed.output.status);
  check("AC2 enabled: provider-unavailable carries no content", turnstileFailed.output.content === "");
}

// --- Growth scrape_website_context schema stability (AC 7) ------------------

// httpJSON / waitForHealth mirror scripts/validate.mjs so the smoke boots the
// REAL server entrypoint and asserts the advertised contract, not a hand-rolled
// copy of the schema.
function httpJSON(method, url, body) {
  return new Promise((resolve, reject) => {
    const data = body ? Buffer.from(JSON.stringify(body)) : null;
    const req = http.request(
      url,
      {
        method,
        headers: {
          Accept: "application/json",
          ...(data ? { "Content-Type": "application/json", "Content-Length": data.length } : {}),
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try { json = text ? JSON.parse(text) : null; } catch { /* leave null */ }
          resolve({ status: res.statusCode, json, text });
        });
      },
    );
    req.on("error", reject);
    if (data) req.write(data);
    req.end();
  });
}

async function waitForHealth(base, timeoutMs = 5_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const { status } = await httpJSON("GET", `${base}/mcp/v1/health`);
      if (status === 200) return true;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
}

// Golden contract subsets. We assert the advertised schema is a SUPERSET of these
// (additive changes don't false-fail; a removed/renamed key does). The output
// fields mirror schema.js's OUTPUT_SCHEMA required list.
const GROWTH_REQUIRED_INPUT_KEYS = ["url"];
const GROWTH_INPUT_KEYS = ["url", "max_pages", "max_bytes", "purpose"];
const GROWTH_OUTPUT_CONTRACT = [
  "status", "canonical_url", "title", "meta_description", "summary", "product_description",
  "audience_signals", "positioning_claims", "pricing_or_cta", "source_pages", "warnings",
];

async function smokeGrowthSchemaStable() {
  section("Growth scrape_website_context schema stability (AC 7) + web_fetch surface");
  const PORT = Number(process.env.SMOKE_PORT || 0) || 8198;
  const base = `http://127.0.0.1:${PORT}`;

  // Boot the real sidecar entrypoint exactly as `npm start` would.
  const child = spawn(process.execPath, [serverEntry], {
    env: { ...process.env, PORT: String(PORT) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => process.stdout.write(`  [sidecar] ${d}`));
  child.stderr.on("data", (d) => process.stderr.write(`  [sidecar] ${d}`));

  try {
    const up = await waitForHealth(base);
    check("AC7: sidecar boots and answers /mcp/v1/health", up);
    if (!up) return;

    const list = await httpJSON("POST", `${base}/mcp/v1`, { jsonrpc: "2.0", id: 1, method: "tools/list" });
    const tools = list.json?.result?.tools || [];
    const scrape = tools.find((t) => t.name === "scrape_website_context");
    const fetchTool = tools.find((t) => t.name === "browser_fetch_url");

    check("AC7: tools/list advertises scrape_website_context", Boolean(scrape));
    check("AC8: tools/list advertises browser_fetch_url (web_fetch surface stable)", Boolean(fetchTool));

    const required = Array.isArray(scrape?.inputSchema?.required) ? scrape.inputSchema.required : [];
    check(
      "AC7: scrape input schema keeps its golden required keys",
      GROWTH_REQUIRED_INPUT_KEYS.every((k) => required.includes(k)),
      `required=${JSON.stringify(required)}`,
    );
    const inputProps = scrape?.inputSchema?.properties || {};
    check(
      "AC7: scrape input schema keeps its golden input properties",
      GROWTH_INPUT_KEYS.every((k) => k in inputProps),
      `properties=${JSON.stringify(Object.keys(inputProps))}`,
    );
    check(
      "AC7: scrape input schema still bounds max_bytes",
      typeof inputProps?.max_bytes?.maximum === "number",
    );
    check(
      "AC7: browser_fetch_url schema still bounds max_chars",
      typeof fetchTool?.inputSchema?.properties?.max_chars?.maximum === "number",
    );

    // Round-trip a tools/call against an SSRF-rejected loopback target so the
    // FULL output contract is asserted deterministically, without any live fetch
    // (the guard rejects it before the network; status is non-ok with warnings).
    const call = await httpJSON("POST", `${base}/mcp/v1`, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "scrape_website_context", arguments: { url: "http://127.0.0.1:9/", purpose: "growth_intake" } },
    });
    const structured = call.json?.result?.structuredContent;
    check("AC7: scrape_website_context returns a structured result", Boolean(structured), JSON.stringify(call.json));
    check(
      "AC7: scrape output keeps every golden contract field",
      structured && GROWTH_OUTPUT_CONTRACT.every((k) => k in structured),
      structured ? `keys=${JSON.stringify(Object.keys(structured))}` : "no structuredContent",
    );
    check(
      "AC7: scrape enum unchanged — loopback target is a non-ok status with warnings",
      structured?.status && structured.status !== "ok" && Array.isArray(structured.warnings) && structured.warnings.length > 0,
      `status=${structured?.status}`,
    );
  } finally {
    child.kill("SIGTERM");
  }
}

async function main() {
  console.log("web_fetch hardening smoke (#1139) — CI-safe, no Chromium, no profiles, no third-party network");

  await smokeDisabledMode();
  await smokeEnabledMode();
  await smokeGrowthSchemaStable();

  // AC 16: every browser_fetch ran on the injected fake context — the real
  // Playwright launch (getBrowser) was never reached, so no profile dir / cookie
  // jar / social-login state was ever opened by this smoke.
  section("Isolation (AC 16)");
  check(
    "no real browser launched (all fetches used the injected fake context)",
    fakeContextsOpened === browserFetchCalls && browserFetchCalls > 0,
    `contexts=${fakeContextsOpened} fetches=${browserFetchCalls}`,
  );

  if (failures > 0) {
    console.error(`\nsmoke: ${failures} check(s) failed`);
    process.exit(1);
  }
  console.log("\nsmoke: all checks passed");
}

main().catch((e) => {
  console.error(`smoke: unexpected error: ${e?.stack || e}`);
  process.exit(1);
});
