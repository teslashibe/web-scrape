// Explicit Cloudflare/Turnstile challenge handling for chat browser_fetch
// (#1137, epic #1134).
//
// Two capabilities, both bounded and opt-in:
//
//   1. waitForChallengeClear — poll a page's rendered HTML for a bounded window
//      and resolve once the Cloudflare/Turnstile challenge markers disappear.
//      This is the "a real browser session clears the managed challenge on its
//      own" path; it NEVER bypasses anything, it just waits and re-checks.
//
//   2. solveTurnstileWithProvider — an EXPLICIT, operator-configured commercial
//      solve (CapSolver AntiTurnstileTaskProxyLess), mirroring the reCAPTCHA
//      solver wiring in backend/internal/mcp/platforms/capsolver.go. Strictly
//      gated by config.turnstile.providerConfigured, bounded by a hard deadline
//      and a max-attempts count so a stuck solve can never hang web_fetch, and
//      it never logs or echoes the API key.
//
// Pure Node, dependency-free: uses the global `fetch` only. All time/IO seams
// (now, sleep, fetchImpl, detect) are injectable so the bounded-wait and
// provider paths are unit-testable without a browser or live network.

import { detectChallenge, CHALLENGE_KINDS } from "./protection.js";

const CAPSOLVER_BASE_URL = "https://api.capsolver.com";

// ProviderError marks a failure of the configured challenge provider (bad key,
// unreachable API, solve failure, empty token). The orchestrator maps it to the
// `challenge_provider_unavailable` status; any other/absent provider maps to
// `turnstile_required`. `code` carries a stable failure-class (one of
// protection.js WARNING_CODES, e.g. `capsolver_400`, `capsolver_task_rejected`)
// so the caller can branch on the rejection type (and drive the task-type
// fallback) without string-matching the message. It NEVER contains a secret.
export class ProviderError extends Error {
  constructor(message, code = "") {
    super(message);
    this.name = "ProviderError";
    this.code = code;
  }
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, Math.max(0, ms)));
}

function defaultNow() {
  return Date.now();
}

// waitForChallengeClear polls `readContent` (a `() => Promise<string>` seam that
// re-reads the live page HTML) until detectChallenge no longer reports a
// challenge, or the bounded deadline elapses. It re-checks the HTML only (not
// the original response headers, which describe the challenge response, not the
// cleared page). Never busy-loops past the deadline.
//
// Returns { cleared, kind, html, waitedMs }.
export async function waitForChallengeClear(readContent, opts = {}) {
  const {
    deadlineMs = 8_000,
    pollMs = 500,
    detect = detectChallenge,
    now = defaultNow,
    sleep = defaultSleep,
  } = opts;

  const start = now();
  let html = await readContent();
  let det = detect({ html });
  if (det.kind === CHALLENGE_KINDS.none) {
    return { cleared: true, kind: CHALLENGE_KINDS.none, html, waitedMs: 0 };
  }

  // Poll until the challenge markers disappear or we hit the bounded deadline.
  while (now() - start < deadlineMs) {
    const remaining = deadlineMs - (now() - start);
    await sleep(Math.min(pollMs, Math.max(0, remaining)));
    html = await readContent();
    det = detect({ html });
    if (det.kind === CHALLENGE_KINDS.none) {
      return { cleared: true, kind: CHALLENGE_KINDS.none, html, waitedMs: now() - start };
    }
  }
  return { cleared: false, kind: det.kind, html, waitedMs: now() - start };
}

// waitForChallengeAppear is the mirror of waitForChallengeClear for the
// post-navigation "did a challenge SHOW UP yet?" case (#1158, AC 1). Some sites
// (e.g. taostats.io) serve an empty/near-empty shell and inject the
// Turnstile/Cloudflare widget from script a beat after load, so the very first
// detectChallenge sees `none`. This polls `readContent` for a bounded window and
// resolves as soon as a challenge marker appears — or gives up cleanly at the
// deadline (no busy-loop). Injectable now/sleep/detect seams keep it unit-
// testable and identical in shape to waitForChallengeClear.
//
// Returns { appeared, kind, detection, html, waitedMs }.
export async function waitForChallengeAppear(readContent, opts = {}) {
  const {
    deadlineMs = 1_500,
    pollMs = 500,
    detect = detectChallenge,
    now = defaultNow,
    sleep = defaultSleep,
  } = opts;

  const start = now();
  let html = await readContent();
  let det = detect({ html });
  if (det.kind !== CHALLENGE_KINDS.none) {
    return { appeared: true, kind: det.kind, detection: det, html, waitedMs: 0 };
  }

  while (now() - start < deadlineMs) {
    const remaining = deadlineMs - (now() - start);
    await sleep(Math.min(pollMs, Math.max(0, remaining)));
    html = await readContent();
    det = detect({ html });
    if (det.kind !== CHALLENGE_KINDS.none) {
      return { appeared: true, kind: det.kind, detection: det, html, waitedMs: now() - start };
    }
  }
  return { appeared: false, kind: CHALLENGE_KINDS.none, detection: det, html, waitedMs: now() - start };
}

// CapSolver AntiCloudflareTask sticky proxy encoding.
// Webshare residential sticky works from CapSolver when sent as
// `socks5:host:port:user:pass`. Plain HTTP concat / URL forms
// (`host:port:user:pass`, `http://user:pass@host`) return
// ERROR_PROXY_CONNECT_REFUSED / proxy timeout from CapSolver's egress even
// though the same credentials work from our Playwright process.
//
// Password may contain `:`; CapSolver treats everything after user as the
// password, so we join remaining segments rather than requiring exactly 4.
export function toCapsolverProxy(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";

  // URL form (credentials percent-encoded) — prefer the URL parser.
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      const user = decodeURIComponent(u.username || "");
      const pass = decodeURIComponent(u.password || "");
      const host = u.hostname;
      const port = u.port || (u.protocol === "https:" ? "443" : "80");
      if (!host || !user || !pass) return "";
      return `socks5:${host}:${port}:${user}:${pass}`;
    } catch {
      return "";
    }
  }

  // CapSolver concat: [socks5:|http:|https:]host:port:user:pass…
  let rest = s;
  if (/^socks5:/i.test(rest)) {
    rest = rest.slice("socks5:".length);
  } else if (/^https?:/i.test(rest)) {
    rest = rest.replace(/^https?:/i, "");
  }
  const parts = rest.split(":");
  if (parts.length < 4) return "";
  const [host, port, user, ...passParts] = parts;
  const pass = passParts.join(":");
  if (!host || !port || !user || !pass) return "";
  return `socks5:${host}:${port}:${user}:${pass}`;
}

// Chrome UA CapSolver documents for AntiCloudflareTask. Must match the browser
// context that later installs cf_clearance cookies.
export const CAPSOLVER_CHROME_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";

function isChallengeNotTurnstileError(err) {
  return /sitekey is challenge|challenge, not turnstile/i.test(String(err?.message || err || ""));
}

// solveTurnstileWithProvider runs an explicit commercial Turnstile solve and
// returns the widget token. It is bounded three ways: a hard overall deadline
// (`timeoutMs`), a max number of createTask attempts (`maxAttempts`), and a
// per-poll interval — so it always terminates. Throws ProviderError on any
// failure (unsupported provider, missing key/sitekey, API error, empty token).
//
// CapSolver Turnstile docs only document AntiTurnstileTaskProxyLess (no proxy).
// When CapSolver reports the sitekey is a Cloudflare *challenge* key (not a
// widget Turnstile key) and a sticky proxy is configured, we fall back once to
// AntiCloudflareTask — never an infinite retry.
export async function solveTurnstileWithProvider(opts = {}) {
  const {
    provider = "capsolver",
    apiKey,
    sitekey,
    url,
    action = "",
    proxy = "",
    html = "",
    userAgent = CAPSOLVER_CHROME_UA,
    maxAttempts = 2,
    timeoutMs = 60_000,
    pollMs = 3_000,
    baseURL = CAPSOLVER_BASE_URL,
    fetchImpl = globalThis.fetch,
    now = defaultNow,
    sleep = defaultSleep,
  } = opts;

  if (provider !== "capsolver") {
    throw new ProviderError(`unsupported turnstile provider "${provider}"`);
  }
  if (typeof fetchImpl !== "function") {
    throw new ProviderError("no fetch implementation available for turnstile provider");
  }
  if (!apiKey) throw new ProviderError("turnstile provider api key is not configured");
  if (!sitekey) throw new ProviderError("turnstile sitekey not found on the challenge page");
  if (!url) throw new ProviderError("turnstile solve requires the challenge page url");

  const deadline = now() + Math.max(0, timeoutMs);
  let taskType = "AntiTurnstileTaskProxyLess";
  let usedChallengeFallback = false;
  let lastErr;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    if (now() >= deadline) break;
    try {
      if (taskType === "AntiCloudflareTask") {
        const solution = await solveCloudflareChallengeWithProvider({
          provider,
          apiKey,
          url,
          proxy,
          html,
          userAgent,
          maxAttempts: 1,
          timeoutMs: Math.max(0, deadline - now()),
          pollMs,
          baseURL,
          fetchImpl,
          now,
          sleep,
        });
        return {
          token: solution.token,
          cookies: solution.cookies,
          userAgent: solution.userAgent,
          attempts: attempt,
          taskType,
        };
      }
      const taskId = await capsolverCreateTask({
        apiKey,
        sitekey,
        url,
        action,
        taskType,
        proxy: "",
        baseURL,
        fetchImpl,
      });
      const token = await capsolverPollResult({
        apiKey,
        taskId,
        baseURL,
        fetchImpl,
        pollMs,
        deadline,
        now,
        sleep,
      });
      if (token) return { token, attempts: attempt, taskType };
      lastErr = new ProviderError("turnstile provider returned an empty token", "solve_failed");
    } catch (e) {
      lastErr = e instanceof ProviderError ? e : new ProviderError(String(e?.message || e), "solve_failed");
      const rejected = lastErr.code === "capsolver_task_rejected" || lastErr.code === "capsolver_400";
      if (
        rejected &&
        proxy &&
        !usedChallengeFallback &&
        taskType === "AntiTurnstileTaskProxyLess" &&
        isChallengeNotTurnstileError(lastErr)
      ) {
        taskType = "AntiCloudflareTask";
        usedChallengeFallback = true;
      }
    }
  }
  throw lastErr || new ProviderError(`turnstile solve failed after ${maxAttempts} attempts`, "solve_failed");
}

// solveCloudflareChallengeWithProvider runs CapSolver AntiCloudflareTask for
// managed "Just a moment…" pages. Requires a sticky/static proxy; Webshare is
// coerced to `socks5:host:port:user:pass` via toCapsolverProxy. Returns
// { token, cookies, userAgent }.
export async function solveCloudflareChallengeWithProvider(opts = {}) {
  const {
    provider = "capsolver",
    apiKey,
    url,
    proxy = "",
    html = "",
    userAgent = CAPSOLVER_CHROME_UA,
    maxAttempts = 2,
    timeoutMs = 60_000,
    pollMs = 3_000,
    baseURL = CAPSOLVER_BASE_URL,
    fetchImpl = globalThis.fetch,
    now = defaultNow,
    sleep = defaultSleep,
  } = opts;

  if (provider !== "capsolver") {
    throw new ProviderError(`unsupported turnstile provider "${provider}"`);
  }
  if (typeof fetchImpl !== "function") {
    throw new ProviderError("no fetch implementation available for turnstile provider");
  }
  if (!apiKey) throw new ProviderError("turnstile provider api key is not configured");
  if (!url) throw new ProviderError("cloudflare challenge solve requires the challenge page url");
  const capProxy = toCapsolverProxy(proxy);
  if (!capProxy) {
    throw new ProviderError("cloudflare challenge solve requires a sticky proxy", "capsolver_task_rejected");
  }

  const deadline = now() + Math.max(0, timeoutMs);
  let lastErr;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    if (now() >= deadline) break;
    try {
      const taskId = await capsolverCreateTask({
        apiKey,
        url,
        taskType: "AntiCloudflareTask",
        proxy: capProxy,
        userAgent,
        html,
        baseURL,
        fetchImpl,
      });
      const solution = await capsolverPollSolution({
        apiKey,
        taskId,
        baseURL,
        fetchImpl,
        pollMs,
        deadline,
        now,
        sleep,
      });
      const token = String(solution?.token || solution?.cookies?.cf_clearance || "").trim();
      if (!token && !solution?.cookies?.cf_clearance) {
        lastErr = new ProviderError("capsolver returned an empty cloudflare solution", "solve_failed");
        continue;
      }
      return {
        token,
        cookies: solution?.cookies && typeof solution.cookies === "object" ? solution.cookies : {},
        userAgent: String(solution?.userAgent || userAgent),
        attempts: attempt,
        taskType: "AntiCloudflareTask",
      };
    } catch (e) {
      lastErr = e instanceof ProviderError ? e : new ProviderError(String(e?.message || e), "solve_failed");
    }
  }
  throw lastErr || new ProviderError(`cloudflare challenge solve failed after ${maxAttempts} attempts`, "solve_failed");
}

// classifyCapsolverError maps a CapSolver errorCode to a stable WARNING_CODES
// class. Only the task-data rejection is special-cased (it drives the proxied
// fallback); everything else is a generic capsolver_error. Never carries the
// key or any task field.
function classifyCapsolverError(errorCode) {
  return String(errorCode || "").toUpperCase() === "ERROR_INVALID_TASK_DATA"
    ? "capsolver_task_rejected"
    : "capsolver_error";
}

async function capsolverCreateTask({
  apiKey,
  sitekey = "",
  url,
  action = "",
  taskType = "AntiTurnstileTaskProxyLess",
  proxy = "",
  userAgent = "",
  html = "",
  baseURL,
  fetchImpl,
}) {
  const task = {
    type: taskType,
    websiteURL: url,
  };
  if (taskType === "AntiCloudflareTask") {
    // CapSolver AntiCloudflareTask: sticky proxy required; websiteKey is unused.
    if (proxy) task.proxy = proxy;
    if (userAgent) task.userAgent = userAgent;
    // Do NOT send `html`. CapSolver currently rejects page HTML with
    // ERROR_INVALID_TASK_DATA "invalid html" (empty websiteURL+proxy+UA works).
    // Callers may still pass html for future providers; it is ignored here.
  } else {
    task.websiteKey = sitekey;
    if (action) task.metadata = { action };
    // Legacy proxied Turnstile task (not documented for current Turnstile API,
    // but still accepted by CapSolver for some keys). Proxy is a SECRET — sent
    // only in the request body, never logged.
    if (taskType === "AntiTurnstileTask" && proxy) task.proxy = proxy;
  }
  const res = await capsolverPost(`${baseURL}/createTask`, { clientKey: apiKey, task }, fetchImpl);
  if (res.errorId || !res.taskId) {
    throw new ProviderError(
      `capsolver createTask failed: ${res.errorCode || ""} ${res.errorDescription || ""}`.trim(),
      classifyCapsolverError(res.errorCode),
    );
  }
  return res.taskId;
}

async function capsolverPollSolution({ apiKey, taskId, baseURL, fetchImpl, pollMs, deadline, now, sleep }) {
  const body = { clientKey: apiKey, taskId };
  while (now() < deadline) {
    await sleep(Math.min(pollMs, Math.max(0, deadline - now())));
    const res = await capsolverPost(`${baseURL}/getTaskResult`, body, fetchImpl);
    if (res.errorId) {
      throw new ProviderError(
        `capsolver getTaskResult failed: ${res.errorCode || ""} ${res.errorDescription || ""}`.trim(),
        classifyCapsolverError(res.errorCode),
      );
    }
    if (res.status === "ready") {
      if (!res.solution || typeof res.solution !== "object") {
        throw new ProviderError("capsolver returned an empty solution", "solve_failed");
      }
      return res.solution;
    }
    if (res.status === "failed") {
      throw new ProviderError(
        `capsolver solve failed: ${res.errorCode || ""} ${res.errorDescription || ""}`.trim(),
        classifyCapsolverError(res.errorCode) === "capsolver_task_rejected"
          ? "capsolver_task_rejected"
          : "solve_failed",
      );
    }
    // "processing" — keep polling until the deadline.
  }
  throw new ProviderError("capsolver solve timed out", "solve_failed");
}

async function capsolverPollResult({ apiKey, taskId, baseURL, fetchImpl, pollMs, deadline, now, sleep }) {
  const solution = await capsolverPollSolution({
    apiKey,
    taskId,
    baseURL,
    fetchImpl,
    pollMs,
    deadline,
    now,
    sleep,
  });
  const token = String(solution?.token || solution?.gRecaptchaResponse || "").trim();
  if (!token) throw new ProviderError("capsolver returned an empty token", "solve_failed");
  return token;
}

async function capsolverPost(url, body, fetchImpl) {
  let resp;
  try {
    resp = await fetchImpl(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(body),
    });
  } catch (e) {
    throw new ProviderError(`capsolver request failed: ${String(e?.message || e)}`);
  }
  if (!resp || typeof resp.json !== "function") {
    throw new ProviderError("capsolver returned an invalid response");
  }
  let payload;
  try {
    payload = await resp.json();
  } catch (e) {
    throw new ProviderError(`capsolver returned invalid JSON: ${String(e?.message || e)}`);
  }
  if (resp.ok === false) {
    // Prefer CapSolver's typed error body over a bare HTTP status so operators
    // (and the challenge/task fallback) can see ERROR_* codes without secrets.
    const code = payload?.errorCode || "";
    const desc = payload?.errorDescription || "";
    const detail = `${code} ${desc}`.trim();
    throw new ProviderError(
      detail ? `capsolver returned HTTP ${resp.status}: ${detail}` : `capsolver returned HTTP ${resp.status}`,
      resp.status === 400 ? (classifyCapsolverError(code) === "capsolver_task_rejected" ? "capsolver_task_rejected" : "capsolver_400") : "capsolver_error",
    );
  }
  return payload;
}

// injectTurnstileToken best-effort installs a solved token into the live page so
// the challenge JS can accept it: it fills any `cf-turnstile-response` /
// `g-recaptcha-response` hidden inputs and stashes the token on `window` for a
// re-render callback to pick up. The caller then waits (waitForChallengeClear)
// for the page to clear. Best-effort by design — clearing is confirmed by the
// wait loop, never assumed here.
export async function injectTurnstileToken(page, token) {
  if (!page || typeof page.evaluate !== "function" || !token) return;
  await page.evaluate((tok) => {
    try {
      const names = ["cf-turnstile-response", "g-recaptcha-response"];
      for (const name of names) {
        for (const el of document.querySelectorAll(`[name="${name}"]`)) {
          el.value = tok;
        }
      }
      // Expose for any page-registered turnstile callback to consume on re-render.
      window.__smoreTurnstileToken = tok;
    } catch (_) {
      // best-effort only; the wait loop decides whether the page actually cleared
    }
  }, token);
}

// applyClearanceCookies installs CapSolver AntiCloudflareTask cookies
// (typically `cf_clearance`) into the anonymous Playwright context and
// re-navigates so the managed challenge can accept the clearance. Best-effort:
// the wait loop confirms whether the page actually cleared.
export async function applyClearanceCookies(page, cookies, pageURL) {
  if (!page || !cookies || typeof cookies !== "object") return;
  const context = typeof page.context === "function" ? page.context() : null;
  if (!context || typeof context.addCookies !== "function") return;
  let target = "";
  let host = "";
  try {
    const u = new URL(pageURL || (typeof page.url === "function" ? page.url() : "") || "");
    target = u.toString();
    host = u.hostname.replace(/^www\./i, "");
  } catch {
    return;
  }
  if (!host) return;
  const entries = Object.entries(cookies)
    .filter(([, value]) => value != null && String(value).trim() !== "")
    .map(([name, value]) => ({
      name: String(name),
      value: String(value),
      domain: `.${host}`,
      path: "/",
      httpOnly: true,
      secure: true,
    }));
  if (!entries.length) return;
  await context.addCookies(entries).catch(() => {});
  // Fresh navigation binds cf_clearance more reliably than reload on CF pages.
  // Use an explicit timeout so a low page-default (Growth scrape 10s) cannot
  // abort the post-solve navigation before Cloudflare accepts the cookie.
  const navTimeout = 45_000;
  if (target && typeof page.goto === "function") {
    await page.goto(target, { waitUntil: "domcontentloaded", timeout: navTimeout }).catch(() => {});
  } else if (typeof page.reload === "function") {
    await page.reload({ waitUntil: "domcontentloaded", timeout: navTimeout }).catch(() => {});
  }
}
