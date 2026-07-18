// Same-origin reCAPTCHA challenge provider for public web_fetch (#1138, part of
// epic #1134).
//
// PRINCIPLE (shared with sidecars/recaptcha, but NOT its code): a reCAPTCHA
// token is only trustworthy when the site's OWN grecaptcha runtime executes it
// inside the genuine, already-loaded same-origin page — so the token binds to
// the target origin. This provider therefore:
//
//   * runs ONLY when an operator explicitly enables it (disabled by default);
//   * discovers the site key AND action from the real page's DOM/scripts, and
//     refuses to substitute a default/fake action;
//   * executes on the SAME anonymous, ephemeral page browser_fetch.js already
//     loaded for the request — it never navigates to a Reddit/X/login page;
//   * is bounded by a per-attempt timeout and a small max-attempt count;
//   * returns a structured status (never page content, never a token) on any
//     failure, and never logs the token or any secret.
//
// HARD ISOLATION (AC 7 / AC 8): this module must NOT import sidecars/recaptcha,
// the backend Reddit wiring (recaptcha.go / capsolver.go / reddit.go), or any
// social-login state, and must NOT reuse Reddit/X cookies or profiles. It
// operates purely on the caller-supplied anonymous Playwright page.

// A reCAPTCHA site key is an alphanumeric token (with `_`/`-`); require a
// realistic minimum length so stray attribute noise cannot be mistaken for one.
const SITE_KEY_RE = "[A-Za-z0-9_-]{20,}";
// An action is a short opaque label; keep the charset tight and bounded.
const ACTION_RE = "[A-Za-z0-9_/-]{1,100}";

// discoverChallenge extracts a { siteKey, action } pair from the GENUINE page
// HTML only. It looks for, in priority order:
//   1. grecaptcha[.enterprise].execute('<key>', { action: '<action>' }) — the
//      strongest signal, since it yields BOTH the key and the real action;
//   2. a data-sitekey attribute and/or a `render=<key>` loader param for the key;
//   3. a data-action attribute for the action.
// Both a site key AND an action are required; a page that exposes only a key
// (e.g. a v2 checkbox gate with no action) yields action="" so the caller
// returns challenge_provider_unavailable rather than inventing an action.
export function discoverChallenge(html) {
  const body = typeof html === "string" ? html : "";
  if (!body) return { siteKey: "", action: "" };

  const exec = new RegExp(
    `grecaptcha(?:\\.enterprise)?\\.execute\\s*\\(\\s*["'](${SITE_KEY_RE})["']\\s*,\\s*\\{[^}]*?\\baction\\s*:\\s*["'](${ACTION_RE})["']`,
    "i",
  ).exec(body);

  const siteKeyAttr = new RegExp(`data-sitekey\\s*=\\s*["'](${SITE_KEY_RE})["']`, "i").exec(body);
  const siteKeyRender = new RegExp(
    `recaptcha/(?:enterprise|api)\\.js\\?[^"'<>\\s]*\\brender=(${SITE_KEY_RE})`,
    "i",
  ).exec(body);
  const actionAttr = new RegExp(`data-action\\s*=\\s*["'](${ACTION_RE})["']`, "i").exec(body);

  const siteKey = (exec && exec[1]) || (siteKeyAttr && siteKeyAttr[1]) || (siteKeyRender && siteKeyRender[1]) || "";
  const action = (exec && exec[2]) || (actionAttr && actionAttr[1]) || "";
  return { siteKey, action };
}

// safeOrigin returns the http(s) origin of a URL string, or "" if it is not a
// usable public web origin (wrong scheme / no host / unparseable).
function safeOrigin(url) {
  if (!url || typeof url !== "string") return "";
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    if (!u.host) return "";
    return u.origin;
  } catch {
    return "";
  }
}

// pageURL safely reads page.url() from a Playwright-like page (or a test fake),
// returning "" if the page cannot report a URL.
function pageURL(page) {
  try {
    if (page && typeof page.url === "function") {
      const u = page.url();
      return typeof u === "string" ? u : "";
    }
  } catch {
    /* ignore */
  }
  return "";
}

// hostAllowed matches a hostname against an allowlist, permitting an exact
// match or any subdomain of a listed apex (e.g. `example.com` also allows
// `www.example.com`).
function hostAllowed(hostname, allowlist) {
  const h = String(hostname || "").toLowerCase();
  if (!h) return false;
  return allowlist.some((a) => h === a || h.endsWith("." + a));
}

// withTimeout rejects if `promise` does not settle within `ms`, bounding a
// single execution attempt (AC 4).
function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("challenge execution timed out")), ms);
    Promise.resolve(promise).then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e) => {
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}

// realExecute runs the site's OWN grecaptcha runtime in the already-loaded page
// and returns a token. It mirrors the same-origin PRINCIPLE of
// sidecars/recaptcha's mintToken but shares none of its code and — crucially —
// does NOT navigate anywhere and does NOT inject a loader from another origin.
// If the genuine page has no grecaptcha runtime, it fails (→ challenge_failed)
// rather than importing a foreign loader, because a token minted against an
// injected loader would not be a genuine same-origin solve.
async function realExecute(page, { siteKey, action }, execTimeoutMs) {
  return page.evaluate(
    async ({ siteKey, action, execTimeout }) => {
      const enterprise = () =>
        typeof grecaptcha !== "undefined" &&
        grecaptcha.enterprise &&
        typeof grecaptcha.enterprise.execute === "function";
      const classic = () => typeof grecaptcha !== "undefined" && typeof grecaptcha.execute === "function";
      const ready = () => enterprise() || classic();
      const deadline = Date.now() + execTimeout;
      await new Promise((resolve, reject) => {
        (function wait() {
          if (ready()) return resolve();
          if (Date.now() > deadline) return reject(new Error("grecaptcha runtime not present"));
          setTimeout(wait, 100);
        })();
      });
      const api = enterprise() ? grecaptcha.enterprise : grecaptcha;
      await new Promise((r) => api.ready(r));
      return await api.execute(siteKey, { action });
    },
    { siteKey, action, execTimeout: execTimeoutMs },
  );
}

const STATUS_PROVIDER_UNAVAILABLE = "challenge_provider_unavailable";
const STATUS_FAILED = "challenge_failed";

// createChallengeProvider builds a provider bound to a resolved challenge config
// and an injectable executor (deps.execute). Returns { enabled, attempt }.
//
//   attempt({ page, html, finalURL, warnings }) resolves to exactly one of:
//     { handled: false }               — provider is off / not applicable here;
//                                         caller keeps the original captcha_required
//     { status: "challenge_provider_unavailable" }
//                                       — no genuine same-origin context or no
//                                         explicit site key + action to act on
//     { status: "challenge_failed" }    — bounded same-origin execution did not
//                                         clear the challenge
//     { handled: true }                 — the challenge was cleared in-page; the
//                                         caller should re-render and re-classify
export function createChallengeProvider(challengeConfig = {}, deps = {}) {
  const enabled = Boolean(challengeConfig.enabled);
  const timeoutMs = Number.isFinite(challengeConfig.timeoutMs) ? challengeConfig.timeoutMs : 15_000;
  const maxAttempts =
    Number.isFinite(challengeConfig.maxAttempts) && challengeConfig.maxAttempts >= 1
      ? Math.trunc(challengeConfig.maxAttempts)
      : 1;
  const allowlist = Array.isArray(challengeConfig.hostAllowlist)
    ? challengeConfig.hostAllowlist.map((h) => String(h).toLowerCase())
    : [];
  const execute =
    typeof deps.execute === "function" ? deps.execute : (page, params) => realExecute(page, params, timeoutMs);

  async function attempt({ page, html, finalURL, warnings } = {}) {
    // AC 1: never act unless explicitly enabled.
    if (!enabled) return { handled: false };

    // AC 2: a genuine, navigable page is required to execute a same-origin
    // challenge — there is no context to bind a token to otherwise.
    if (!page) return { status: STATUS_PROVIDER_UNAVAILABLE };

    // Derive the target origin from the fetched final URL (fallback: the page's
    // own reported URL). No usable public origin => nothing to bind to.
    const targetOrigin = safeOrigin(finalURL) || safeOrigin(pageURL(page));
    if (!targetOrigin) return { status: STATUS_PROVIDER_UNAVAILABLE };

    // Optional host allowlist narrows where a solve may be attempted. A host
    // that is not permitted is treated as "provider not applicable here" so the
    // page simply stays captcha_required (no signal that a solver exists).
    if (allowlist.length > 0) {
      let hostname = "";
      try {
        hostname = new URL(targetOrigin).hostname;
      } catch {
        hostname = "";
      }
      if (!hostAllowed(hostname, allowlist)) return { handled: false };
    }

    // AC 2/AC 3: discover the site key AND action from the GENUINE page only;
    // never invent a default/fake action.
    const { siteKey, action } = discoverChallenge(html);
    if (!siteKey || !action) return { status: STATUS_PROVIDER_UNAVAILABLE };

    // Same-origin enforcement (US 3): the page we execute on must be the SAME
    // origin as the fetched final URL. If the page has drifted cross-origin
    // (e.g. an OAuth/login redirect to google.com/reddit.com), refuse — we never
    // mint a token against a different origin than the caller fetched.
    const current = pageURL(page);
    if (current && safeOrigin(current) !== targetOrigin) {
      return { status: STATUS_PROVIDER_UNAVAILABLE };
    }

    // AC 4: bounded execution — each attempt is timeout-bounded, up to
    // maxAttempts. The token is consumed in-page; it is never returned, pushed
    // to warnings, or logged (AC 5).
    for (let i = 0; i < maxAttempts; i += 1) {
      try {
        const token = await withTimeout(execute(page, { siteKey, action }), timeoutMs);
        if (typeof token === "string" && token.length > 0) {
          return { handled: true };
        }
      } catch {
        // Swallow the error object entirely: it could embed the site key or a
        // partial token. We deliberately do NOT record err.message.
      }
    }

    // AC 5: only a generic, secret-free note — never the token or an error
    // string that might contain one.
    if (Array.isArray(warnings)) {
      warnings.push("challenge: same-origin reCAPTCHA execution did not produce a usable token");
    }
    return { status: STATUS_FAILED };
  }

  return { enabled, attempt };
}
