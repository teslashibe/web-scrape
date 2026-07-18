// Browser-backed public page fetch for chat web_fetch (#1115, #1137).
//
// Uses an anonymous, ephemeral Playwright browser context for every request.
// It never touches social-login profiles/cookies. It detects Cloudflare/Turnstile
// challenges BEFORE extraction and either waits (bounded) for a real browser
// session to clear them, solves them via an explicitly-configured provider, or
// returns a structured challenge status — it never returns challenge-page copy
// as content, and it never solves reCAPTCHA/hCaptcha.
// Browser-backed public page fetch for chat web_fetch (#1115, #1138).
//
// Uses an anonymous, ephemeral Playwright browser context for every request. It
// never touches social-login profiles/cookies (AC 8) and only ever attempts a
// reCAPTCHA challenge through the opt-in, bounded same-origin provider in
// challenge.js — which runs on this SAME anonymous context and shares no state
// with the Reddit token sidecar (AC 7). With the provider disabled (the
// default), a CAPTCHA gate still short-circuits to captcha_required.

import { assertUrlAllowed } from "./safety.js";
import { ProxyAgent } from "undici";
import { checkRobots } from "./robots.js";
import {
  classifyResponse,
  classifyHtml,
  detectChallenge,
  sitekeyFromChallengeURL,
  CHALLENGE_KINDS,
  STATUSES,
  WARNING_CODES,
  formatChallengeWarning,
} from "./protection.js";
import { config } from "./config.js";

const proxyDispatcher = config.proxy.configured
  ? new ProxyAgent(config.proxy.url)
  : undefined;
import { createChallengeProvider } from "./challenge.js";
import {
  waitForChallengeClear,
  waitForChallengeAppear,
  solveTurnstileWithProvider,
  solveCloudflareChallengeWithProvider,
  injectTurnstileToken,
  applyClearanceCookies,
  CAPSOLVER_CHROME_UA,
} from "./turnstile.js";
import {
  BROWSER_FETCH_STATUSES,
  browserFetchNotice,
  browserFetchOutput,
} from "./browser_fetch_schema.js";

let browserPromise;

async function getBrowser() {
  if (!browserPromise) {
    const { chromium } = await import("playwright");
    browserPromise = chromium.launch({
      headless: true,
      args: ["--no-sandbox", "--disable-dev-shm-usage"],
    });
  }
  return browserPromise;
}

// The default challenge provider is resolved once from the frozen config. It is
// disabled unless BROWSER_FETCH_CHALLENGE_ENABLED is set, so this is a no-op
// provider in the default deployment.
let defaultChallengeProvider;
function getChallengeProvider() {
  if (!defaultChallengeProvider) {
    defaultChallengeProvider = createChallengeProvider(config.browserFetch.challenge);
  }
  return defaultChallengeProvider;
}

// browserFetchURL fetches a public URL in an anonymous browser context and
// returns the browser-fetch output contract. `deps` is an injectable seam for
// tests (fake browser / safety / robots / challenge provider) so the full flow —
// including the same-origin challenge path — can be exercised without real
// Chromium or network access; every dep defaults to the real implementation.
export async function browserFetchURL(input, deps = {}) {
  const assertAllowed = deps.assertUrlAllowed || assertUrlAllowed;
  const robotsCheck = deps.checkRobots || checkRobots;
  const acquireBrowser = deps.browser ? async () => deps.browser : getBrowser;
  const challengeProvider = deps.challengeProvider || getChallengeProvider();

  const warnings = [...(input.warnings || [])];
  const url = input.url;

  try {
    await assertAllowed(url);
  } catch (e) {
    warnings.push(`rejected unsafe target: ${String(e?.message || e)}`);
    return browserFetchOutput(input, {
      status: BROWSER_FETCH_STATUSES.invalid_url,
      warnings,
    });
  }

  let robots;
  try {
    robots = await robotsCheck(url, { dispatcher: proxyDispatcher });
  } catch (e) {
    robots = { allowed: true, warning: `robots: check failed (${String(e?.message || e)}); proceeding` };
  }
  if (robots.warning) warnings.push(robots.warning);
  if (!robots.allowed) {
    return browserFetchOutput(input, {
      status: BROWSER_FETCH_STATUSES.robots_disallowed,
      warnings,
    });
  }

  let context;
  try {
    const browser = await acquireBrowser();
    // Anonymous, ephemeral context: no storageState, so no social-login / Reddit
    // / X cookies or profiles are ever attached (AC 8). Any challenge attempt
    // below runs inside THIS same context.
    // CapSolver AntiCloudflareTask requires a Chrome UA that matches the browser
    // context later installing cf_clearance. Use the documented Chrome UA for
    // all browser fetches so challenge cookies bind correctly.
    // Prefer scraper egress; fall back to turnstile-only proxy so CapSolver
    // cf_clearance and Playwright share one IP when WEB_SCRAPER_PROXY_URL is unset.
    const browserProxyUrl = config.proxy.url || config.turnstile.proxy;
    context = await browser.newContext({
      javaScriptEnabled: true,
      userAgent: CAPSOLVER_CHROME_UA,
      viewport: { width: 1365, height: 900 },
      ...(browserProxyUrl ? { proxy: playwrightProxy(browserProxyUrl) } : {}),
    });
    const page = await context.newPage();
    page.setDefaultTimeout(config.browserFetch.timeoutMs);
    page.setDefaultNavigationTimeout(config.browserFetch.timeoutMs);
    const response = await page.goto(url, {
      waitUntil: "domcontentloaded",
      timeout: config.browserFetch.timeoutMs,
    });
    await page.waitForLoadState("networkidle", { timeout: Math.min(2500, config.browserFetch.timeoutMs) }).catch(() => {});

    let finalURL = page.url() || url;
    try {
      await assertAllowed(finalURL);
    } catch (e) {
      warnings.push(`rejected unsafe final URL: ${String(e?.message || e)}`);
      return browserFetchOutput(input, {
        status: BROWSER_FETCH_STATUSES.invalid_url,
        final_url: finalURL,
        warnings,
      });
    }

    const headers = response ? await response.allHeaders().catch(() => ({})) : {};
    const httpStatus = response?.status() || 0;
    let html = await page.content();
    let truncated = false;
    const capHtmlBytes = () => {
      if (Buffer.byteLength(html, "utf8") > input.maxBytes) {
        html = Buffer.from(html, "utf8").subarray(0, input.maxBytes).toString("utf8");
        if (!truncated) warnings.push(`rendered HTML capped at ${input.maxBytes} bytes`);
        truncated = true;
      }
    };
    capHtmlBytes();

    // Detect Cloudflare/Turnstile challenges BEFORE extraction (#1137). A normal
    // page returns kind "none" and takes the unchanged classify→extract path; a
    // challenge is waited out (bounded) or solved via a configured provider, and
    // only re-classified/extracted once the page has actually cleared.
    let challengeCleared = false;
    const cfg = config.turnstile;
    let detection = detectChallenge({ html, headers });
    // Post-navigation appear-poll (#1158, AC 1): a JS-injected Turnstile/CF widget
    // can appear a beat AFTER load. Only poll when the page hasn't rendered real
    // content yet (an empty/JS-only shell) so a normal `ok` page pays no extra
    // latency; a widget that shows up during the bounded poll is then handled by
    // the same challenge path below.
    if (
      detection.kind === CHALLENGE_KINDS.none &&
      cfg.appearTimeoutMs > 0 &&
      classifyHtml(html) === STATUSES.unsupported_content
    ) {
      const appeared = await waitForChallengeAppear(() => page.content(), {
        deadlineMs: cfg.appearTimeoutMs,
        pollMs: cfg.appearPollMs,
      });
      if (appeared.appeared) {
        html = appeared.html;
        capHtmlBytes();
        detection = appeared.detection;
      }
    }
    if (detection.kind !== CHALLENGE_KINDS.none) {
      const resolved = await resolveChallenge({
        initialHtml: html,
        headers,
        detection,
        url: finalURL,
        cfg,
        readContent: () => page.content(),
        readSitekey: () => readTurnstileSitekey(page),
        solve: cfg.providerConfigured
          ? ({ sitekey, url: challengeURL, html: challengeHtml }) =>
              solveTurnstileWithProvider({
                provider: cfg.provider,
                apiKey: cfg.apiKey,
                sitekey,
                url: challengeURL,
                html: challengeHtml || "",
                // Sticky proxy for AntiCloudflareTask fallback when CapSolver
                // reports the key is a challenge sitekey, not widget Turnstile.
                proxy: cfg.proxy,
                userAgent: CAPSOLVER_CHROME_UA,
                maxAttempts: cfg.maxAttempts,
                timeoutMs: cfg.providerTimeoutMs,
              })
          : null,
        solveInterstitial:
          cfg.providerConfigured && cfg.proxyConfigured
            ? ({ url: challengeURL, html: challengeHtml }) =>
                solveCloudflareChallengeWithProvider({
                  provider: cfg.provider,
                  apiKey: cfg.apiKey,
                  url: challengeURL,
                  html: challengeHtml || "",
                  proxy: cfg.proxy,
                  userAgent: CAPSOLVER_CHROME_UA,
                  maxAttempts: cfg.maxAttempts,
                  timeoutMs: cfg.providerTimeoutMs,
                })
            : null,
        inject: (token) => injectTurnstileToken(page, token),
        applyCookies: (cookies, cookieURL) => applyClearanceCookies(page, cookies, cookieURL),
      });
      if (resolved.warning) warnings.push(resolved.warning);
      if (resolved.outcome !== "clear") {
        return browserFetchOutput(input, {
          status: resolved.status,
          final_url: finalURL,
          truncated,
          warnings,
        });
      }
      // Cleared: re-assert SSRF (the URL may have changed) before trusting the
      // now-rendered page, then refresh html/finalURL for extraction.
      const clearedURL = page.url() || finalURL;
      try {
        await assertUrlAllowed(clearedURL);
      } catch (e) {
        warnings.push(`rejected unsafe final URL after challenge clear: ${String(e?.message || e)}`);
        return browserFetchOutput(input, {
          status: BROWSER_FETCH_STATUSES.invalid_url,
          final_url: clearedURL,
          warnings,
        });
      }
      finalURL = clearedURL;
      html = resolved.html || (await page.content());
      capHtmlBytes();
      challengeCleared = true;
    }

    // After a challenge clears, the original HTTP status/headers describe the
    // challenge response (often 403/503 + cf-mitigated), not the cleared page.
    // Also: do not re-run classifyHtml's Cloudflare string matchers on the
    // cleared DOM — real sites (Capterra, Product Hunt, etc.) embed
    // "cloudflare" / challenge-platform assets in normal pages and would be
    // false-positive blocked right after a successful CapSolver clear.
    // Trust detectChallenge: if the clearable challenge is gone, proceed to
    // extract; only re-classify when a challenge shell is still present.
    let status;
    if (challengeCleared) {
      const stillChallenged = detectChallenge({ html }).kind !== CHALLENGE_KINDS.none;
      status = stillChallenged
        ? classifyResponse({ html })
        : BROWSER_FETCH_STATUSES.ok;
    } else {
      status = classifyResponse({ status: httpStatus, headers, html });
    }
    if (status !== BROWSER_FETCH_STATUSES.ok) {
      // Only a CAPTCHA gate is a candidate for the opt-in same-origin solve;
      // blocked/login/rate/etc. are never "solved" and are returned as-is.
      if (status === BROWSER_FETCH_STATUSES.captcha_required && challengeProvider.enabled) {
        const solved = await attemptChallenge({
          challengeProvider,
          page,
          html,
          finalURL,
          httpStatus,
          headers,
          input,
          warnings,
          truncated,
        });
        if (solved) return solved;
      }
      return browserFetchOutput(input, {
        status,
        final_url: finalURL,
        truncated,
        warnings,
      });
    }

    let content = cleanReadableText(await pageReadableText(page));
    if (!content) {
      return browserFetchOutput(input, {
        status: BROWSER_FETCH_STATUSES.unsupported_content,
        final_url: finalURL,
        truncated,
        warnings,
      });
    }
    if (content.length > input.maxChars) {
      content = content.slice(0, Math.max(0, input.maxChars - 1)) + "…";
      truncated = true;
    }
    return browserFetchOutput(input, {
      status: BROWSER_FETCH_STATUSES.ok,
      final_url: finalURL,
      content,
      truncated,
      status_notice: truncated ? "Fetched content was truncated to fit the web_fetch text budget." : "",
      warnings,
    });
  } catch (e) {
    const msg = String(e?.message || e);
    const timeout = /timeout|timed out|deadline/i.test(msg);
    warnings.push(`browser fetch failed: ${msg}`);
    return browserFetchOutput(input, {
      status: timeout ? BROWSER_FETCH_STATUSES.timeout : BROWSER_FETCH_STATUSES.error,
      status_notice: timeout ? browserFetchNotice(BROWSER_FETCH_STATUSES.timeout) : browserFetchNotice(BROWSER_FETCH_STATUSES.error),
      warnings,
    });
  } finally {
    if (context) await context.close().catch(() => {});
  }
}

function playwrightProxy(raw) {
  const proxy = new URL(raw);
  return {
    server: `${proxy.protocol}//${proxy.host}`,
    ...(proxy.username ? { username: decodeURIComponent(proxy.username) } : {}),
    ...(proxy.password ? { password: decodeURIComponent(proxy.password) } : {}),
  };
}

// Dynamic widgets often keep their key in iframe URLs or Turnstile's runtime
// state rather than serialized page HTML. Inspect only the already-loaded,
// same-origin page and its frame URLs; never fetch or execute foreign content.
async function readTurnstileSitekey(page) {
  const fromDOM = await page.evaluate(() => {
    const direct = document.querySelector("[data-sitekey]")?.getAttribute("data-sitekey");
    if (direct) return direct;
    for (const iframe of document.querySelectorAll("iframe[src]")) {
      try {
        const src = new URL(iframe.getAttribute("src"), location.href);
        const key = src.searchParams.get("k") || src.searchParams.get("sitekey");
        if (key) return key;
        // Prefer an explicit 0x-keyed token; older path heuristics captured
        // short segments like "rch" from challenge-platform URLs.
        const match = src.pathname.match(/\/(0x[0-9A-Za-z_-]{10,})\b/);
        if (match?.[1]) return match[1];
      } catch {
        // Ignore malformed iframe URLs.
      }
    }
    return "";
  }).catch(() => "");
  if (fromDOM) return fromDOM;
  for (const frame of page.frames()) {
    const key = sitekeyFromChallengeURL(frame.url());
    if (key) return key;
  }
  return "";
}

// After CapSolver cookie inject, Playwright may still need tens of seconds for
// Cloudflare to accept cf_clearance and finish navigation. autoWaitMs alone
// (default 8s) is too short once applyClearanceCookies has already spent up to
// 45s on goto — use a dedicated floor.
function postClearanceWaitMs(cfg = {}) {
  const auto = Number(cfg.autoWaitMs) || 0;
  const interstitial = Number(cfg.interstitialWaitMs) || 0;
  return Math.max(auto, Math.min(interstitial || 20_000, 20_000), 15_000);
}

// resolveChallenge is the pure orchestration seam for a detected
// Cloudflare/Turnstile challenge (#1137, hardened in #1158). It is deliberately
// Playwright-free — all page I/O is injected (readContent/solve/inject) — so the
// wait/solve/status logic is unit-testable with a fake page and the real
// browserFetchURL is a thin wrapper over it. Order of resolution:
//   1. bounded browser auto-clear wait (a real session often clears a managed
//      challenge on its own); a Cloudflare interstitial gets the LONGER bounded
//      interstitial wait (AC 4), and if that wait surfaces a Turnstile widget it
//      transitions into the Turnstile branch (AC 4);
//   2. for Turnstile: the site key is RE-EXTRACTED from the freshest page right
//      before the solve (AC 2). With an explicitly-configured provider: solve →
//      inject → bounded wait to clear; otherwise a structured status;
//   3. otherwise a structured status — never challenge-page content.
// Every non-clear outcome carries a structured, secret-free warning code (AC 5).
//
// Returns { outcome: "clear", html } on success, or
// { outcome: "status", status, warning? } for a terminal challenge outcome.
export async function resolveChallenge(opts = {}) {
  const {
    initialHtml,
    headers,
    detection,
    readContent,
    readSitekey,
    solve,
    solveInterstitial,
    inject,
    applyCookies,
    cfg,
    url,
    detect = detectChallenge,
    wait = waitForChallengeClear,
  } = opts;

  let det = detection || detect({ html: initialHtml, headers });
  if (det.kind === CHALLENGE_KINDS.none) {
    return { outcome: "clear", html: initialHtml };
  }

  // 1) Bounded browser auto-clear wait.
  if (det.kind === CHALLENGE_KINDS.cloudflare_interstitial) {
    // AC 4: a managed interstitial without Turnstile markup gets the longer
    // bounded interstitial wait (falling back to autoWaitMs when unset).
    // When CapSolver AntiCloudflareTask is wired, keep the auto-clear poll short
    // — hard CF pages rarely self-clear, and CapSolver needs the remaining budget.
    const deadlineMs = cfg.interstitialWaitMs > 0 ? cfg.interstitialWaitMs : cfg.autoWaitMs;
    const waitMs =
      cfg.providerConfigured && typeof solveInterstitial === "function"
        ? Math.min(deadlineMs > 0 ? deadlineMs : 3_000, 3_000)
        : deadlineMs;
    if (waitMs > 0) {
      const res = await wait(readContent, { deadlineMs: waitMs, pollMs: cfg.pollMs });
      if (res.cleared) return { outcome: "clear", html: res.html };
      // The interstitial did not clear to a normal page. It may have swapped in a
      // Turnstile widget mid-wait — re-detect and, if so, fall through to the
      // Turnstile branch (re-extracting the site key first, AC 4). Otherwise try
      // CapSolver AntiCloudflareTask when a sticky proxy is configured, then
      // report a bounded interstitial timeout.
      const afterDet = detect({ html: res.html });
      if (afterDet.kind === CHALLENGE_KINDS.turnstile) {
        det = afterDet;
      } else if (cfg.providerConfigured && typeof solveInterstitial === "function") {
        try {
          const solved = await solveInterstitial({ url, html: res.html || initialHtml });
          const cookies = solved && typeof solved === "object" ? solved.cookies : null;
          const cookieEntries =
            cookies && typeof cookies === "object" ? Object.keys(cookies).length : 0;
          if (cookieEntries > 0 && typeof applyCookies === "function") {
            await Promise.resolve(applyCookies(cookies, url)).catch(() => {});
          } else if (solved?.token && typeof inject === "function") {
            await Promise.resolve(inject(solved.token)).catch(() => {});
          }
          const postDeadline = postClearanceWaitMs(cfg);
          const cleared = await wait(readContent, { deadlineMs: postDeadline, pollMs: cfg.pollMs });
          if (cleared.cleared) return { outcome: "clear", html: cleared.html };
          return {
            outcome: "status",
            status: BROWSER_FETCH_STATUSES.cloudflare_blocked,
            warning: formatChallengeWarning(
              WARNING_CODES.solve_failed,
              "cloudflare challenge solution did not clear the page",
            ),
          };
        } catch (e) {
          const code = WARNING_CODES[e?.code] || WARNING_CODES.solve_failed;
          return {
            outcome: "status",
            status: BROWSER_FETCH_STATUSES.challenge_provider_unavailable,
            warning: formatChallengeWarning(
              code,
              `cloudflare challenge provider failed: ${String(e?.message || e)}`,
            ),
          };
        }
      } else {
        return {
          outcome: "status",
          status: BROWSER_FETCH_STATUSES.cloudflare_blocked,
          warning: formatChallengeWarning(
            WARNING_CODES.interstitial_timeout,
            `interstitial did not clear within ${waitMs}ms`,
          ),
        };
      }
    } else if (cfg.providerConfigured && typeof solveInterstitial === "function") {
      // No auto-wait budget — go straight to CapSolver for managed CF pages.
      try {
        const htmlNow = await readContent();
        const solved = await solveInterstitial({ url, html: htmlNow || initialHtml });
        const cookies = solved && typeof solved === "object" ? solved.cookies : null;
        const cookieEntries =
          cookies && typeof cookies === "object" ? Object.keys(cookies).length : 0;
        if (cookieEntries > 0 && typeof applyCookies === "function") {
          await Promise.resolve(applyCookies(cookies, url)).catch(() => {});
        } else if (solved?.token && typeof inject === "function") {
          await Promise.resolve(inject(solved.token)).catch(() => {});
        }
        const postDeadline = postClearanceWaitMs(cfg);
        const cleared = await wait(readContent, { deadlineMs: postDeadline, pollMs: cfg.pollMs });
        if (cleared.cleared) return { outcome: "clear", html: cleared.html };
        return {
          outcome: "status",
          status: BROWSER_FETCH_STATUSES.cloudflare_blocked,
          warning: formatChallengeWarning(
            WARNING_CODES.solve_failed,
            "cloudflare challenge solution did not clear the page",
          ),
        };
      } catch (e) {
        const code = WARNING_CODES[e?.code] || WARNING_CODES.solve_failed;
        return {
          outcome: "status",
          status: BROWSER_FETCH_STATUSES.challenge_provider_unavailable,
          warning: formatChallengeWarning(
            code,
            `cloudflare challenge provider failed: ${String(e?.message || e)}`,
          ),
        };
      }
    }
  } else if (cfg.autoWaitMs > 0) {
    const res = await wait(readContent, { deadlineMs: cfg.autoWaitMs, pollMs: cfg.pollMs });
    if (res.cleared) return { outcome: "clear", html: res.html };
  }

  // 2) Turnstile: re-extract the site key from the freshest page immediately
  // before the solve (AC 2) — a JS-rendered widget's key is often absent from the
  // initial markup and only present after the wait above.
  if (det.kind === CHALLENGE_KINDS.turnstile) {
    const curHtml = await readContent();
    const curDet = detect({ html: curHtml });
    if (curDet.kind === CHALLENGE_KINDS.none) return { outcome: "clear", html: curHtml };
    const runtimeSitekey =
      typeof readSitekey === "function"
        ? await Promise.resolve(readSitekey()).catch(() => "")
        : "";
    const sitekey = runtimeSitekey || curDet.sitekey || det.sitekey;

    // No solvable key found on the live page — distinguish "widget never gave us
    // a key" from "provider rejected the task" (AC 5). Never call the provider
    // with an empty key.
    if (!sitekey) {
      return {
        outcome: "status",
        status: BROWSER_FETCH_STATUSES.turnstile_required,
        warning: formatChallengeWarning(
          WARNING_CODES.sitekey_missing,
          "Turnstile widget present but no site key found on the live page",
        ),
      };
    }

    // No provider configured (the default) — honest turnstile_required.
    if (!cfg.providerConfigured || typeof solve !== "function") {
      return {
        outcome: "status",
        status: BROWSER_FETCH_STATUSES.turnstile_required,
        warning: formatChallengeWarning(WARNING_CODES.provider_not_configured),
      };
    }

    let solved;
    try {
      solved = await solve({ sitekey, url, html: curHtml });
    } catch (e) {
      // Map the provider's typed rejection (ProviderError.code) to a structured,
      // secret-free warning (AC 3/AC 5). `e.message` is already secret-free and
      // is additionally redacted by formatChallengeWarning.
      const code = WARNING_CODES[e?.code] || WARNING_CODES.solve_failed;
      return {
        outcome: "status",
        status: BROWSER_FETCH_STATUSES.challenge_provider_unavailable,
        warning: formatChallengeWarning(code, `turnstile provider failed: ${String(e?.message || e)}`),
      };
    }
    const token = solved && typeof solved === "object" ? solved.token : solved;
    const cookies = solved && typeof solved === "object" ? solved.cookies : null;
    const cookieEntries =
      cookies && typeof cookies === "object" ? Object.keys(cookies).length : 0;
    if (!token && !cookieEntries) {
      return {
        outcome: "status",
        status: BROWSER_FETCH_STATUSES.challenge_provider_unavailable,
        warning: formatChallengeWarning(WARNING_CODES.solve_failed, "turnstile provider returned no token"),
      };
    }
    // Prefer real cookie entries; an empty `{}` from CapSolver must fall through
    // to token inject instead of a no-op applyClearanceCookies.
    if (cookieEntries > 0 && typeof applyCookies === "function") {
      await Promise.resolve(applyCookies(cookies, url)).catch(() => {});
      // Cookie path needs the longer post-clearance floor (cf_clearance re-nav).
      const postInjectDeadline = postClearanceWaitMs(cfg);
      const res2 = await wait(readContent, { deadlineMs: postInjectDeadline, pollMs: cfg.pollMs });
      if (res2.cleared) return { outcome: "clear", html: res2.html };
      return {
        outcome: "status",
        status: BROWSER_FETCH_STATUSES.turnstile_required,
        warning: formatChallengeWarning(WARNING_CODES.solve_failed, "solved token did not clear the page"),
      };
    }
    if (token && typeof inject === "function") {
      await Promise.resolve(inject(token)).catch(() => {});
    }
    // Bounded post-inject wait for widget Turnstile (token inject, not cookies).
    const postInjectDeadline = cfg.autoWaitMs > 0 ? cfg.autoWaitMs : Math.max(cfg.pollMs * 6, 2_000);
    const res2 = await wait(readContent, { deadlineMs: postInjectDeadline, pollMs: cfg.pollMs });
    if (res2.cleared) return { outcome: "clear", html: res2.html };
    return {
      outcome: "status",
      status: BROWSER_FETCH_STATUSES.turnstile_required,
      warning: formatChallengeWarning(WARNING_CODES.solve_failed, "solved token did not clear the page"),
    };
  }

  // 3) Unsupported/unconfigured — report honestly, never challenge copy.
  return { outcome: "status", status: BROWSER_FETCH_STATUSES.cloudflare_blocked };
}

// attemptChallenge runs the same-origin challenge provider on a captcha_required
// result and, on success, re-renders and re-classifies the SAME page. It returns
// a finished browserFetchOutput when it has a definitive answer (ok content, or
// a challenge_* status), or null to fall through to the original
// captcha_required (provider not applicable, or a claimed solve that still isn't
// readable content — a challenge/interstitial is never returned as content).
async function attemptChallenge({
  challengeProvider,
  page,
  html,
  finalURL,
  httpStatus,
  headers,
  input,
  warnings,
  truncated,
}) {
  const outcome = await challengeProvider.attempt({ page, html, finalURL, warnings });

  if (outcome && outcome.status) {
    // challenge_provider_unavailable / challenge_failed — content is stripped by
    // browserFetchOutput; the token (if any) never reaches this layer.
    return browserFetchOutput(input, {
      status: outcome.status,
      final_url: finalURL,
      truncated,
      warnings,
    });
  }

  if (!outcome || !outcome.handled) {
    return null; // provider off / not applicable → keep captcha_required
  }

  // The challenge was cleared in-page. Re-render and re-classify the SAME
  // anonymous page; only genuinely-ok content may be returned.
  let solvedHtml = await page.content();
  const solvedBytes = Buffer.byteLength(solvedHtml, "utf8");
  let solvedTruncated = truncated;
  if (solvedBytes > input.maxBytes) {
    solvedHtml = Buffer.from(solvedHtml, "utf8").subarray(0, input.maxBytes).toString("utf8");
    solvedTruncated = true;
  }
  const solvedStatus = classifyResponse({ status: httpStatus, headers, html: solvedHtml });
  if (solvedStatus !== BROWSER_FETCH_STATUSES.ok) {
    return null; // still gated → fall through to captcha_required
  }
  let content = cleanReadableText(await pageReadableText(page));
  if (!content) {
    return null; // no extractable text after solve → fall through
  }
  if (content.length > input.maxChars) {
    content = content.slice(0, Math.max(0, input.maxChars - 1)) + "…";
    solvedTruncated = true;
  }
  return browserFetchOutput(input, {
    status: BROWSER_FETCH_STATUSES.ok,
    final_url: finalURL,
    content,
    truncated: solvedTruncated,
    status_notice: solvedTruncated
      ? "Fetched content was truncated to fit the web_fetch text budget."
      : "",
    warnings,
  });
}

export async function pageReadableText(page) {
  return page.evaluate(() => {
    const clone = document.body ? document.body.cloneNode(true) : null;
    if (!clone) return "";
    for (const el of clone.querySelectorAll(
      "script,style,noscript,template,svg,canvas,iframe,header,footer,nav,aside,form,[hidden],[aria-hidden='true']",
    )) {
      el.remove();
    }
    return clone.innerText || clone.textContent || "";
  });
}

export function cleanReadableText(text) {
  return String(text || "")
    .replace(/\u00a0/g, " ")
    .replace(/[ \t\r\f\v]+/g, " ")
    .replace(/\n[ \t]+/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}
