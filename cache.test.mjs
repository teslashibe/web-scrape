// TTL result-cache tests (#1021).
//
// Uses an injected clock so TTL/LRU behavior is validated deterministically
// without real time. Confirms `ok` results are held longer than negative ones
// and that the cache is bounded (AC 4).

import test from "node:test";
import assert from "node:assert/strict";

import { createCache } from "./cache.js";

// makeClock returns a controllable now() and a tick() to advance it.
function makeClock(start = 0) {
  let t = start;
  return { now: () => t, tick: (ms) => { t += ms; } };
}

test("get returns a stored value before it expires", () => {
  const clock = makeClock();
  const cache = createCache({ ttlMs: 1000, now: clock.now });
  cache.set("a", { status: "ok", title: "x" });
  assert.deepEqual(cache.get("a"), { status: "ok", title: "x" });
});

test("ok results use the long TTL; negative results use the short TTL", () => {
  const clock = makeClock();
  const cache = createCache({ ttlMs: 1000, negativeTtlMs: 100, now: clock.now });
  cache.set("ok", { status: "ok" });
  cache.set("blk", { status: "blocked" });

  clock.tick(150); // past negative TTL, within ok TTL
  assert.deepEqual(cache.get("ok"), { status: "ok" });
  assert.equal(cache.get("blk"), undefined);

  clock.tick(1000); // past ok TTL too
  assert.equal(cache.get("ok"), undefined);
});

test("expired entries are evicted lazily on access", () => {
  const clock = makeClock();
  const cache = createCache({ ttlMs: 100, now: clock.now });
  cache.set("a", { status: "ok" });
  assert.equal(cache.size(), 1);
  clock.tick(101);
  assert.equal(cache.get("a"), undefined);
  assert.equal(cache.size(), 0);
});

test("cache is bounded and evicts the least-recently-used entry", () => {
  const clock = makeClock();
  const cache = createCache({ ttlMs: 10_000, maxEntries: 2, now: clock.now });
  cache.set("a", { status: "ok", v: 1 });
  cache.set("b", { status: "ok", v: 2 });
  // Touch "a" so "b" becomes the LRU.
  assert.ok(cache.get("a"));
  cache.set("c", { status: "ok", v: 3 }); // should evict "b"
  assert.equal(cache.size(), 2);
  assert.ok(cache.get("a"));
  assert.ok(cache.get("c"));
  assert.equal(cache.get("b"), undefined);
});

test("ttl <= 0 disables caching for that class", () => {
  const clock = makeClock();
  const cache = createCache({ ttlMs: 1000, negativeTtlMs: 0, now: clock.now });
  cache.set("blk", { status: "blocked" });
  assert.equal(cache.get("blk"), undefined);
  assert.equal(cache.size(), 0);
});

test("clear empties the cache", () => {
  const cache = createCache();
  cache.set("a", { status: "ok" });
  cache.clear();
  assert.equal(cache.size(), 0);
});
