// browser_fetch_url schema/normalization tests (#1115).

import test from "node:test";
import assert from "node:assert/strict";

import {
  BROWSER_FETCH_STATUSES,
  BROWSER_FETCH_STATUS_VALUES,
  browserFetchNotice,
  browserFetchOutput,
  validateBrowserFetchInput,
} from "./browser_fetch_schema.js";

test("validateBrowserFetchInput accepts and normalizes public http(s) URLs", () => {
  const got = validateBrowserFetchInput({
    url: " https://example.com/path ",
    max_bytes: 5000,
    max_chars: 2000,
  });
  assert.equal(got.url, "https://example.com/path");
  assert.equal(got.maxBytes, 5000);
  assert.equal(got.maxChars, 2000);
  assert.deepEqual(got.warnings, []);
});

test("validateBrowserFetchInput rejects non-http URLs structurally", () => {
  assert.throws(
    () => validateBrowserFetchInput({ url: "file:///etc/passwd" }),
    /http or https/,
  );
});

test("validateBrowserFetchInput clamps caller-provided caps", () => {
  const got = validateBrowserFetchInput({
    url: "https://example.com/",
    max_bytes: 999999999,
    max_chars: 999999999,
  });
  assert.equal(got.maxBytes, 5_000_000);
  assert.equal(got.maxChars, 12_000);
  assert.ok(got.warnings.some((w) => w.includes("max_bytes")));
  assert.ok(got.warnings.some((w) => w.includes("max_chars")));
});

test("browser fetch taxonomy includes required chat statuses", () => {
  for (const status of [
    "ok",
    "sidecar_unavailable",
    "timeout",
    "captcha_required",
    "blocked",
    "login_required",
    "rate_limited",
    "robots_disallowed",
    "unsupported_content",
    "invalid_url",
    "turnstile_required",
    "cloudflare_blocked",
    "challenge_provider_unavailable",
    "challenge_failed",
    "error",
  ]) {
    assert.ok(BROWSER_FETCH_STATUS_VALUES.includes(status), status);
    assert.equal(typeof browserFetchNotice(status), "string");
  }
});

test("challenge statuses carry a safe, non-bypassing notice", () => {
  for (const status of ["turnstile_required", "cloudflare_blocked", "challenge_provider_unavailable"]) {
    const notice = browserFetchNotice(status);
    assert.ok(notice.length > 0, status);
    assert.match(notice, /no page content|not solved|not return/i);
  }
});

test("challenge statuses carry a safe notice and never any content", () => {
  for (const status of [
    BROWSER_FETCH_STATUSES.challenge_provider_unavailable,
    BROWSER_FETCH_STATUSES.challenge_failed,
  ]) {
    // Non-empty, content-free notice.
    assert.ok(browserFetchNotice(status).length > 0, status);
    // browserFetchOutput strips content for any non-ok status, incl. a caller
    // that tries to smuggle challenge/interstitial copy through as content.
    const out = browserFetchOutput(
      { url: "https://example.com/gate" },
      { status, content: "challenge interstitial copy", warnings: ["classified"] },
    );
    assert.equal(out.status, status);
    assert.equal(out.content, "");
    assert.ok(out.status_notice.length > 0);
    assert.deepEqual(out.warnings, ["classified"]);
  }
});

test("browserFetchOutput strips content for non-ok outcomes", () => {
  const out = browserFetchOutput(
    { url: "https://example.com/" },
    {
      status: BROWSER_FETCH_STATUSES.captcha_required,
      content: "captcha page text",
      warnings: ["captcha marker"],
    },
  );
  assert.equal(out.content, "");
  assert.equal(out.status, BROWSER_FETCH_STATUSES.captcha_required);
  assert.match(out.status_notice, /CAPTCHA/);
  assert.deepEqual(out.warnings, ["captcha marker"]);
});
