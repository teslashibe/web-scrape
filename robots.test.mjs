// robots.txt parse + allow/deny tests (#1021).
//
// Drives the pure parser/decision functions and the fetch wrapper with an
// injected fetch stub, so robots enforcement is validated deterministically in
// CI without live network access (AC 3, AC 5).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { parseRobots, isAllowed, checkRobots, ROBOTS_USER_AGENT } from "./robots.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const robotsTxt = fs.readFileSync(path.join(here, "fixtures", "robots_disallow.txt"), "utf8");

test("parseRobots selects the specific UA group over the wildcard group", () => {
  const rules = parseRobots(robotsTxt, ROBOTS_USER_AGENT);
  // Our group has Disallow /private, Disallow /admin/, Allow /private/public-brief.
  assert.equal(rules.length, 3);
  assert.ok(rules.some((r) => !r.allow && r.pattern === "/private"));
  assert.ok(rules.some((r) => r.allow && r.pattern === "/private/public-brief"));
});

test("isAllowed honors disallow prefixes for our user-agent", () => {
  assert.equal(isAllowed(robotsTxt, "/"), true);
  assert.equal(isAllowed(robotsTxt, "/about"), true);
  assert.equal(isAllowed(robotsTxt, "/private"), false);
  assert.equal(isAllowed(robotsTxt, "/private/secret"), false);
  assert.equal(isAllowed(robotsTxt, "/admin/users"), false);
});

test("isAllowed: longer Allow overrides a shorter Disallow", () => {
  // /private is disallowed, but /private/public-brief is explicitly allowed.
  assert.equal(isAllowed(robotsTxt, "/private/public-brief"), true);
});

test("isAllowed: empty rules / empty Disallow allow everything", () => {
  assert.equal(isAllowed("", "/anything"), true);
  assert.equal(isAllowed("User-agent: *\nDisallow:", "/anything"), true);
});

test("isAllowed: a generic-only Disallow: / blocks an unmatched UA path", () => {
  // The wildcard group disallows everything; a different UA falls back to it.
  const onlyStar = "User-agent: *\nDisallow: /";
  assert.equal(isAllowed(onlyStar, "/page", "some-other-bot"), false);
});

test("isAllowed supports $ end-anchor and * wildcard patterns", () => {
  const rules = "User-agent: *\nDisallow: /*.pdf$\nDisallow: /tmp/*/cache";
  assert.equal(isAllowed(rules, "/report.pdf"), false);
  assert.equal(isAllowed(rules, "/report.pdf?x=1"), true); // anchored, query breaks match
  assert.equal(isAllowed(rules, "/tmp/a/cache"), false);
  assert.equal(isAllowed(rules, "/tmp/cache"), true);
});

test("checkRobots: disallowed path is denied (page never fetched)", async () => {
  const fetchImpl = async () => new Response(robotsTxt, { status: 200, headers: { "content-type": "text/plain" } });
  const res = await checkRobots("http://93.184.216.34/private/secret", { fetchImpl });
  assert.equal(res.allowed, false);
  assert.match(res.warning, /disallowed by robots/);
});

test("checkRobots: allowed path passes", async () => {
  const fetchImpl = async () => new Response(robotsTxt, { status: 200, headers: { "content-type": "text/plain" } });
  const res = await checkRobots("http://93.184.216.34/about", { fetchImpl });
  assert.equal(res.allowed, true);
});

test("checkRobots: missing robots.txt (404) fails open with a warning", async () => {
  const fetchImpl = async () => new Response("", { status: 404 });
  const res = await checkRobots("http://93.184.216.34/private/secret", { fetchImpl });
  assert.equal(res.allowed, true);
  assert.match(res.warning, /no robots\.txt|proceeding/);
});

test("checkRobots: unreachable robots.txt fails open with a warning", async () => {
  const fetchImpl = async () => { throw new Error("ECONNREFUSED"); };
  const res = await checkRobots("http://93.184.216.34/private", { fetchImpl });
  assert.equal(res.allowed, true);
  assert.match(res.warning, /proceeding/);
});

test("checkRobots: follows a same-origin redirect manually and applies the policy", async () => {
  // First hop redirects, second hop serves the policy. The manual redirect
  // handler must follow it (re-validating each hop) and then enforce Disallow.
  let calls = 0;
  const fetchImpl = async (url) => {
    calls += 1;
    if (calls === 1) {
      assert.equal(url, "http://93.184.216.34/robots.txt");
      return new Response("", { status: 301, headers: { location: "/policy/robots.txt" } });
    }
    assert.equal(url, "http://93.184.216.34/policy/robots.txt");
    return new Response(robotsTxt, { status: 200, headers: { "content-type": "text/plain" } });
  };
  const res = await checkRobots("http://93.184.216.34/private/secret", { fetchImpl });
  assert.equal(calls, 2);
  assert.equal(res.allowed, false);
  assert.match(res.warning, /disallowed by robots/);
});

test("checkRobots: a robots.txt redirect to an internal address is re-validated and refused (SSRF)", async () => {
  // A hostile /robots.txt that 30x-redirects to a link-local/internal address
  // must NOT be followed by the native fetch. The manual handler re-validates
  // the hop with assertUrlAllowed, which throws, so the check fails open
  // (allowed) with a warning rather than hitting the internal target.
  let calls = 0;
  const fetchImpl = async (url) => {
    calls += 1;
    if (url.includes("169.254.169.254")) {
      throw new Error("internal target should never be fetched");
    }
    return new Response("", { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data/" } });
  };
  const res = await checkRobots("http://93.184.216.34/private/secret", { fetchImpl });
  assert.equal(calls, 1); // only the initial origin robots.txt was fetched
  assert.equal(res.allowed, true); // fail open — the page is not blocked, but the internal hop was refused
  assert.match(res.warning, /proceeding/);
});

test("checkRobots: a redirect loop in robots.txt is treated as absent (fails open)", async () => {
  const fetchImpl = async () =>
    new Response("", { status: 301, headers: { location: "http://93.184.216.34/robots.txt" } });
  const res = await checkRobots("http://93.184.216.34/private/secret", { fetchImpl });
  assert.equal(res.allowed, true);
  assert.match(res.warning, /no robots\.txt|proceeding/);
});
