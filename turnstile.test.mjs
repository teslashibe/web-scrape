// Turnstile bounded-wait + provider-solve tests (#1137).
//
// Drives waitForChallengeClear and solveTurnstileWithProvider with injected
// time/IO seams (fake clock, mock fetch) so the bounded-wait and provider paths
// are validated deterministically — no browser, no live network, no real delay.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  waitForChallengeClear,
  waitForChallengeAppear,
  solveTurnstileWithProvider,
  toCapsolverProxy,
  ProviderError,
} from "./turnstile.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = (name) => fs.readFileSync(path.join(here, "fixtures", name), "utf8");
const CHALLENGE = fixture("turnstile_challenge.html");
const CLEARED = fixture("normal_page.html");

test("toCapsolverProxy converts URL proxies to socks5:host:port:user:pass for CapSolver", () => {
  // CapSolver↔Webshare AntiCloudflareTask only succeeds with the socks5: prefix.
  assert.equal(
    toCapsolverProxy("http://user-rotate:p%40ss@p.webshare.io:80"),
    "socks5:p.webshare.io:80:user-rotate:p@ss",
  );
  assert.equal(toCapsolverProxy("p.webshare.io:80:user:pass"), "socks5:p.webshare.io:80:user:pass");
  assert.equal(
    toCapsolverProxy("socks5:p.webshare.io:80:user:pass"),
    "socks5:p.webshare.io:80:user:pass",
  );
  assert.equal(
    toCapsolverProxy("http:p.webshare.io:80:user:pass"),
    "socks5:p.webshare.io:80:user:pass",
  );
  // Password may contain colons — remainder after user is the password.
  assert.equal(
    toCapsolverProxy("p.webshare.io:80:user:p:a:ss"),
    "socks5:p.webshare.io:80:user:p:a:ss",
  );
  assert.equal(
    toCapsolverProxy("socks5:p.webshare.io:80:user:p:a:ss"),
    "socks5:p.webshare.io:80:user:p:a:ss",
  );
});

// fakeClock advances virtual time only when sleep() is awaited, so a bounded
// wait/poll loop runs to completion instantly and deterministically.
function fakeClock() {
  let t = 0;
  return {
    now: () => t,
    sleep: async (ms) => {
      t += Math.max(0, ms);
    },
  };
}

test("waitForChallengeClear resolves once the challenge markers disappear", async () => {
  const clock = fakeClock();
  let calls = 0;
  const readContent = async () => (++calls <= 2 ? CHALLENGE : CLEARED);
  const res = await waitForChallengeClear(readContent, {
    deadlineMs: 5_000,
    pollMs: 250,
    now: clock.now,
    sleep: clock.sleep,
  });
  assert.equal(res.cleared, true);
  assert.equal(res.kind, "none");
  assert.equal(res.html, CLEARED);
  assert.ok(res.waitedMs <= 5_000);
});

test("waitForChallengeClear gives up at the bounded deadline without busy-looping", async () => {
  const clock = fakeClock();
  let calls = 0;
  const readContent = async () => {
    calls += 1;
    return CHALLENGE; // never clears
  };
  const res = await waitForChallengeClear(readContent, {
    deadlineMs: 1_000,
    pollMs: 250,
    now: clock.now,
    sleep: clock.sleep,
  });
  assert.equal(res.cleared, false);
  assert.equal(res.kind, "turnstile");
  assert.ok(res.waitedMs <= 1_000, `waitedMs ${res.waitedMs} exceeded deadline`);
  // Bounded: (1000/250) poll reads + 1 initial read, not an unbounded spin.
  assert.ok(calls <= 6, `too many reads: ${calls}`);
});

test("waitForChallengeAppear resolves as soon as a JS-injected widget appears (#1158)", async () => {
  const clock = fakeClock();
  let calls = 0;
  // Empty shell first, then the widget is injected on the 3rd read.
  const readContent = async () => (++calls < 3 ? CLEARED : CHALLENGE);
  const res = await waitForChallengeAppear(readContent, {
    deadlineMs: 5_000,
    pollMs: 250,
    now: clock.now,
    sleep: clock.sleep,
  });
  assert.equal(res.appeared, true);
  assert.equal(res.kind, "turnstile");
  assert.equal(res.detection.sitekey, "0x4AAAAAAADnPIDROzbs0Auk");
  assert.ok(res.waitedMs <= 5_000);
});

test("waitForChallengeAppear gives up bounded when no challenge ever appears (#1158)", async () => {
  const clock = fakeClock();
  let calls = 0;
  const readContent = async () => {
    calls += 1;
    return CLEARED; // stays a normal page
  };
  const res = await waitForChallengeAppear(readContent, {
    deadlineMs: 1_000,
    pollMs: 250,
    now: clock.now,
    sleep: clock.sleep,
  });
  assert.equal(res.appeared, false);
  assert.equal(res.kind, "none");
  assert.ok(res.waitedMs <= 1_000);
  assert.ok(calls <= 6, `too many reads: ${calls}`);
});

test("solveTurnstileWithProvider returns the solved token after polling", async () => {
  const clock = fakeClock();
  const seen = [];
  let polls = 0;
  const fetchImpl = async (url, init) => {
    seen.push(url);
    const body = JSON.parse(init.body);
    if (url.endsWith("/createTask")) {
      // Never echo the api key back into assertions, but confirm the task shape.
      assert.equal(body.task.type, "AntiTurnstileTaskProxyLess");
      assert.equal(body.task.websiteKey, "0x4AAAAAAADnPIDROzbs0Auk");
      return { ok: true, json: async () => ({ errorId: 0, taskId: "task-1" }) };
    }
    polls += 1;
    if (polls < 2) return { ok: true, json: async () => ({ errorId: 0, status: "processing" }) };
    return {
      ok: true,
      json: async () => ({ errorId: 0, status: "ready", solution: { token: "TS-TOKEN" } }),
    };
  };
  const out = await solveTurnstileWithProvider({
    apiKey: "secret-key",
    sitekey: "0x4AAAAAAADnPIDROzbs0Auk",
    url: "https://example.com/protected",
    maxAttempts: 2,
    timeoutMs: 60_000,
    pollMs: 1_000,
    fetchImpl,
    now: clock.now,
    sleep: clock.sleep,
  });
  assert.equal(out.token, "TS-TOKEN");
  assert.ok(seen.some((u) => u.endsWith("/createTask")));
  assert.ok(seen.some((u) => u.endsWith("/getTaskResult")));
});

test("solveTurnstileWithProvider throws ProviderError when the provider rejects the task", async () => {
  const clock = fakeClock();
  const fetchImpl = async (url) => {
    if (url.endsWith("/createTask")) {
      return {
        ok: true,
        json: async () => ({ errorId: 1, errorCode: "ERROR_KEY_DENIED", errorDescription: "bad key" }),
      };
    }
    return { ok: true, json: async () => ({ errorId: 0, status: "ready", solution: { token: "x" } }) };
  };
  await assert.rejects(
    () =>
      solveTurnstileWithProvider({
        apiKey: "secret-key",
        sitekey: "0xabc",
        url: "https://example.com/protected",
        maxAttempts: 1,
        timeoutMs: 5_000,
        pollMs: 500,
        fetchImpl,
        now: clock.now,
        sleep: clock.sleep,
      }),
    (err) => err instanceof ProviderError && /createTask failed/.test(err.message),
  );
});

test("solveTurnstileWithProvider falls back once to AntiCloudflareTask when CapSolver says sitekey is challenge", async () => {
  const clock = fakeClock();
  const taskTypes = [];
  let createCalls = 0;
  const fetchImpl = async (url, init) => {
    const body = JSON.parse(init.body);
    if (url.endsWith("/createTask")) {
      createCalls += 1;
      taskTypes.push(body.task.type);
      // Widget Turnstile path is rejected because this sitekey is a managed
      // challenge key; CapSolver requires AntiCloudflareTask + sticky proxy.
      if (body.task.type === "AntiTurnstileTaskProxyLess") {
        return {
          ok: true,
          json: async () => ({
            errorId: 1,
            errorCode: "ERROR_INVALID_TASK_DATA",
            errorDescription: "The sitekey is challenge, not turnstile.",
          }),
        };
      }
      assert.equal(body.task.type, "AntiCloudflareTask");
      assert.equal(body.task.proxy, "socks5:p.webshare.io:80:user-rotate:pass");
      assert.equal(body.task.websiteKey, undefined);
      // CapSolver rejects AntiCloudflareTask `html` with "invalid html".
      assert.equal(body.task.html, undefined);
      return { ok: true, json: async () => ({ errorId: 0, taskId: "task-2" }) };
    }
    return {
      ok: true,
      json: async () => ({
        errorId: 0,
        status: "ready",
        solution: { token: "CF-CLEARANCE", cookies: { cf_clearance: "CF-CLEARANCE" } },
      }),
    };
  };
  const out = await solveTurnstileWithProvider({
    apiKey: "secret-key",
    sitekey: "0xabc",
    url: "https://example.com/protected",
    proxy: "http://user-rotate:pass@p.webshare.io:80",
    maxAttempts: 2,
    timeoutMs: 60_000,
    pollMs: 1_000,
    fetchImpl,
    now: clock.now,
    sleep: clock.sleep,
  });
  assert.equal(out.token, "CF-CLEARANCE");
  assert.equal(out.taskType, "AntiCloudflareTask");
  assert.deepEqual(taskTypes, ["AntiTurnstileTaskProxyLess", "AntiCloudflareTask"]);
  assert.equal(createCalls, 2, "exactly one challenge retry (no infinite retry)");
});

test("solveTurnstileWithProvider surfaces the typed task-rejection code when no proxy is configured (#1158)", async () => {
  const clock = fakeClock();
  const fetchImpl = async (url) => {
    if (url.endsWith("/createTask")) {
      return {
        ok: true,
        json: async () => ({ errorId: 1, errorCode: "ERROR_INVALID_TASK_DATA", errorDescription: "bad task" }),
      };
    }
    return { ok: true, json: async () => ({ errorId: 0, status: "ready", solution: { token: "x" } }) };
  };
  await assert.rejects(
    () =>
      solveTurnstileWithProvider({
        apiKey: "secret-key",
        sitekey: "0xabc",
        url: "https://example.com/protected",
        maxAttempts: 1,
        timeoutMs: 5_000,
        pollMs: 500,
        fetchImpl,
        now: clock.now,
        sleep: clock.sleep,
      }),
    (err) => err instanceof ProviderError && err.code === "capsolver_task_rejected",
  );
});

test("solveTurnstileWithProvider tags HTTP 400 as capsolver_400 (#1158)", async () => {
  const clock = fakeClock();
  const fetchImpl = async (url) => {
    if (url.endsWith("/createTask")) return { ok: false, status: 400, json: async () => ({}) };
    return { ok: true, json: async () => ({ errorId: 0, status: "ready", solution: { token: "x" } }) };
  };
  await assert.rejects(
    () =>
      solveTurnstileWithProvider({
        apiKey: "secret-key",
        sitekey: "0xabc",
        url: "https://example.com/protected",
        maxAttempts: 1,
        timeoutMs: 5_000,
        pollMs: 500,
        fetchImpl,
        now: clock.now,
        sleep: clock.sleep,
      }),
    (err) => err instanceof ProviderError && err.code === "capsolver_400",
  );
});

test("solveTurnstileWithProvider rejects unsupported provider / missing inputs without calling fetch", async () => {
  let called = false;
  const fetchImpl = async () => {
    called = true;
    return { ok: true, json: async () => ({}) };
  };
  await assert.rejects(
    () => solveTurnstileWithProvider({ provider: "", apiKey: "k", sitekey: "0x", url: "https://e.com", fetchImpl }),
    (err) => err instanceof ProviderError,
  );
  await assert.rejects(
    () => solveTurnstileWithProvider({ apiKey: "", sitekey: "0x", url: "https://e.com", fetchImpl }),
    (err) => err instanceof ProviderError && /api key/.test(err.message),
  );
  await assert.rejects(
    () => solveTurnstileWithProvider({ apiKey: "k", sitekey: "", url: "https://e.com", fetchImpl }),
    (err) => err instanceof ProviderError && /sitekey/.test(err.message),
  );
  assert.equal(called, false, "fetch must not be called when inputs are invalid");
});
