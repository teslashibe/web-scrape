// SSRF / abuse guard for the web-scraper sidecar (#995, epic #993).
//
// The sidecar fetches arbitrary caller-supplied URLs, so it is an SSRF
// primitive unless every target is checked against a deny policy. These guards
// run before the initial fetch AND on every redirect hop (see fetch.js) so a
// public URL cannot 30x its way to an internal address.
//
// Pure Node, no dependencies — matches the sidecar convention. DNS resolution
// uses node:dns/promises so literal-hostname targets are checked by their
// actually-resolved addresses, not just by string shape.

import dns from "node:dns/promises";
import net from "node:net";

// Maximum accepted URL length. Over-long URLs are rejected up front: they are a
// cheap abuse/DoS vector and never legitimate for a site to scrape.
export const MAX_URL_LENGTH = 2048;

// assertUrlAllowed validates a URL string against the safety policy: http(s)
// only, bounded length, parseable, and a hostname that does not resolve to a
// loopback/private/link-local/reserved address. Throws an Error (message safe
// to surface) when the URL is not allowed. Returns the parsed URL on success.
export async function assertUrlAllowed(urlString) {
  if (typeof urlString !== "string" || urlString.length === 0) {
    throw new Error("url must be a non-empty string");
  }
  if (urlString.length > MAX_URL_LENGTH) {
    throw new Error(`url exceeds maximum length of ${MAX_URL_LENGTH} characters`);
  }

  let parsed;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new Error("url must be a valid absolute URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("url must use http or https");
  }
  if (!parsed.hostname) {
    throw new Error("url must include a hostname");
  }

  await assertHostAllowed(parsed.hostname);
  return parsed;
}

// assertHostAllowed checks that a hostname does not point at a non-public
// address. If the hostname is a literal IP it is checked directly; otherwise it
// is DNS-resolved and EVERY returned address must be public (an attacker who
// controls DNS could otherwise return one public + one internal address).
export async function assertHostAllowed(hostname) {
  const host = stripBrackets(hostname);

  const literalType = net.isIP(host);
  if (literalType !== 0) {
    if (!isPublicAddress(host)) {
      throw new Error(`url resolves to a non-public address (${host})`);
    }
    return;
  }

  // Block obvious internal names early; they may not resolve in DNS at all but
  // should never be fetched.
  const lower = host.toLowerCase();
  if (lower === "localhost" || lower.endsWith(".localhost") || lower.endsWith(".local")) {
    throw new Error(`url targets a disallowed internal host (${host})`);
  }

  let addresses;
  try {
    addresses = await dns.lookup(host, { all: true });
  } catch {
    throw new Error(`url hostname could not be resolved (${host})`);
  }
  if (!addresses || addresses.length === 0) {
    throw new Error(`url hostname did not resolve to any address (${host})`);
  }
  for (const { address } of addresses) {
    if (!isPublicAddress(address)) {
      throw new Error(`url resolves to a non-public address (${address})`);
    }
  }
}

function stripBrackets(host) {
  // URL hostnames for IPv6 keep the surrounding brackets (e.g. "[::1]").
  if (host.startsWith("[") && host.endsWith("]")) return host.slice(1, -1);
  return host;
}

// isPublicAddress returns true only for routable public IPv4/IPv6 addresses.
// Anything loopback/private/link-local/reserved/unspecified is treated as
// non-public and therefore disallowed.
export function isPublicAddress(ip) {
  const type = net.isIP(ip);
  if (type === 4) return isPublicIPv4(ip);
  if (type === 6) return isPublicIPv6(ip);
  return false;
}

function isPublicIPv4(ip) {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 0) return false; // 0.0.0.0/8 "this network"
  if (a === 10) return false; // 10.0.0.0/8 private
  if (a === 127) return false; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return false; // 169.254.0.0/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return false; // 172.16.0.0/12 private
  if (a === 192 && b === 168) return false; // 192.168.0.0/16 private
  if (a === 100 && b >= 64 && b <= 127) return false; // 100.64.0.0/10 CGNAT
  if (a === 192 && b === 0 && parts[2] === 0) return false; // 192.0.0.0/24 IETF
  if (a === 192 && b === 0 && parts[2] === 2) return false; // 192.0.2.0/24 TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return false; // 198.18.0.0/15 benchmarking
  if (a === 198 && b === 51 && parts[2] === 100) return false; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && parts[2] === 113) return false; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return false; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return true;
}

function isPublicIPv6(ip) {
  const lower = ip.toLowerCase();
  const groups = expandIPv6(lower);
  if (!groups) return false;

  // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d) — including the
  // forms a URL parser normalizes to hex (::ffff:7f00:1). Validate the embedded
  // IPv4 against the IPv4 policy so a mapped private/loopback addr is blocked.
  const firstFiveZero = groups.slice(0, 5).every((g) => g === 0);
  if (firstFiveZero && groups[5] === 0xffff) {
    return isPublicIPv4(groupsToIPv4(groups[6], groups[7]));
  }
  // ::a.b.c.d (deprecated IPv4-compatible) — groups[0..5] zero, low 32 bits the
  // embedded address (but not the all-zero unspecified / ::1 loopback).
  if (groups.slice(0, 6).every((g) => g === 0) && (groups[6] !== 0 || groups[7] > 1)) {
    return isPublicIPv4(groupsToIPv4(groups[6], groups[7]));
  }

  const first = groups[0];
  if (groups.every((g) => g === 0)) return false; // :: unspecified
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return false; // ::1 loopback
  if ((first & 0xfe00) === 0xfc00) return false; // fc00::/7 unique-local
  if ((first & 0xffc0) === 0xfe80) return false; // fe80::/10 link-local
  if ((first & 0xffc0) === 0xfec0) return false; // fec0::/10 deprecated site-local
  if ((first & 0xff00) === 0xff00) return false; // ff00::/8 multicast
  return true;
}

function groupsToIPv4(g6, g7) {
  return `${(g6 >> 8) & 0xff}.${g6 & 0xff}.${(g7 >> 8) & 0xff}.${g7 & 0xff}`;
}

// expandIPv6 returns the 8 16-bit groups of an IPv6 address (handling "::"
// compression), or null if it can't be parsed.
function expandIPv6(ip) {
  let str = ip;
  // Drop a zone id (e.g. fe80::1%eth0) if present.
  const pct = str.indexOf("%");
  if (pct !== -1) str = str.slice(0, pct);

  const halves = str.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side) =>
    side === "" ? [] : side.split(":").map((h) => parseInt(h, 16));

  let groups;
  if (halves.length === 2) {
    const head = parseSide(halves[0]);
    const tail = parseSide(halves[1]);
    const fill = 8 - head.length - tail.length;
    if (fill < 0) return null;
    groups = [...head, ...new Array(fill).fill(0), ...tail];
  } else {
    groups = parseSide(str);
  }
  if (groups.length !== 8 || groups.some((g) => !Number.isInteger(g) || g < 0 || g > 0xffff)) {
    return null;
  }
  return groups;
}
