// Lightweight in-process TTL result cache for the web-scraper sidecar
// (#1021, epic #993).
//
// Repeat scrapes of the same URL (retries, the same site referenced twice in an
// intake) should not re-hit the target. This is a small, bounded, dependency-
// free LRU+TTL cache keyed by normalized URL, storing the full structured
// result (including its `status`). Negative/blocked statuses are cached with a
// SHORTER TTL so a transient block clears quickly, while good content is held
// longer.
//
// The clock is injectable (`now`) so TTL behavior is deterministically testable
// without real time.

const DEFAULT_TTL_MS = 5 * 60_000; // 5 min for `ok` results
const DEFAULT_NEGATIVE_TTL_MS = 60_000; // 1 min for non-`ok` (blocked/etc.)
const DEFAULT_MAX_ENTRIES = 256;

// createCache builds a bounded TTL cache. `now()` returns the current epoch ms
// (defaults to Date.now). Entries past their expiry are treated as absent and
// evicted lazily on access; the cache also evicts least-recently-used entries
// once it exceeds `maxEntries`. `enabled: false` turns the cache into a no-op
// (every set is dropped, every get misses) so an operator can disable caching
// via SCRAPE_CACHE_ENABLED=false without a separate code path.
export function createCache({
  enabled = true,
  ttlMs = DEFAULT_TTL_MS,
  negativeTtlMs = DEFAULT_NEGATIVE_TTL_MS,
  maxEntries = DEFAULT_MAX_ENTRIES,
  now = () => Date.now(),
} = {}) {
  // Map preserves insertion order, which we use for LRU eviction: on read we
  // re-insert the key so the oldest key is always the least-recently used.
  const map = new Map();

  function get(key) {
    const entry = map.get(key);
    if (!entry) return undefined;
    if (now() >= entry.expiresAt) {
      map.delete(key);
      return undefined;
    }
    // Refresh LRU recency.
    map.delete(key);
    map.set(key, entry);
    return entry.value;
  }

  function set(key, value) {
    if (!enabled) return; // caching disabled entirely
    const status = value && typeof value === "object" ? value.status : undefined;
    const ttl = status && status !== "ok" ? negativeTtlMs : ttlMs;
    if (ttl <= 0) return; // caching disabled for this class of result
    map.delete(key);
    map.set(key, { value, expiresAt: now() + ttl });
    while (map.size > maxEntries) {
      const oldest = map.keys().next().value;
      map.delete(oldest);
    }
  }

  function clear() {
    map.clear();
  }

  function size() {
    return map.size;
  }

  return { get, set, clear, size };
}
