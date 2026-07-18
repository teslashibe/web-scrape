// End-to-end local validation for the web-scraper MCP sidecar (#998, AC 4).
//
// Proves the full discovery → call round trip against a LOOPBACK target only —
// no live third-party scraping, so it is deterministic and CI-safe:
//
//   1. boots the real sidecar entrypoint (server.js) on a fixed local port,
//   2. checks GET /mcp/v1/health (asserts ready:true + limits + metrics),
//   3. checks GET /mcp/v1/ready (asserts 200 + ready:true),
//   4. calls tools/list and asserts scrape_website_context and browser_fetch_url
//      are advertised with bounded input schemas,
//   5. calls tools/call against a loopback target and asserts the full
//      structured output shape round-trips through discover → call.
//
// The call step targets a loopback address on purpose: the SSRF guard rejects
// it before any network fetch, so the sidecar returns the full output contract
// with a non-`ok` status and populated warnings — a deterministic, CI-safe way
// to prove "smore can discover and call the scraper MCP" (AC 4) without any
// live third-party scraping. Exits non-zero with a clear message on failure so
// it can gate CI.

import http from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));
const serverEntry = path.join(here, "..", "server.js");

let failures = 0;
function check(name, cond, detail) {
  if (cond) {
    console.log(`  ok   ${name}`);
  } else {
    failures += 1;
    console.error(`  FAIL ${name}${detail ? ` — ${detail}` : ""}`);
  }
}

// httpJSON performs a tiny JSON request and returns { status, json }.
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

// waitForHealth polls the health endpoint until it answers or times out.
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

async function main() {
  const PORT = Number(process.env.PORT || 0) || 8199;
  const base = `http://127.0.0.1:${PORT}`;

  // Boot the sidecar as a child process exactly as `npm start` would, so this
  // validates the real server entrypoint and its env-driven config.
  const child = spawn(process.execPath, [serverEntry], {
    env: { ...process.env, PORT: String(PORT) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => process.stdout.write(`  [sidecar] ${d}`));
  child.stderr.on("data", (d) => process.stderr.write(`  [sidecar] ${d}`));

  try {
    const up = await waitForHealth(base);
    check("sidecar boots and answers /mcp/v1/health", up);
    if (!up) return;

    // 1. Health: ready + limits surfaced.
    const health = await httpJSON("GET", `${base}/mcp/v1/health`);
    check("health status is ok", health.json?.status === "ok", JSON.stringify(health.json));
    check("health reports ready:true", health.json?.ready === true);
    check("health exposes effective limits", typeof health.json?.limits?.timeout_ms === "number");
    check("health exposes metrics counters", typeof health.json?.metrics?.attempts === "number");

    // 2. Readiness probe.
    const ready = await httpJSON("GET", `${base}/mcp/v1/ready`);
    check("readiness returns 200", ready.status === 200, `got ${ready.status}`);
    check("readiness reports ready:true", ready.json?.ready === true);

    // 3. Discovery: tools/list advertises the bounded tool contract.
    const list = await httpJSON("POST", `${base}/mcp/v1`, {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
    });
    const tools = list.json?.result?.tools || [];
    const tool = tools.find((t) => t.name === "scrape_website_context");
    const fetchTool = tools.find((t) => t.name === "browser_fetch_url");
    check("tools/list advertises scrape_website_context", Boolean(tool));
    check("tools/list advertises browser_fetch_url", Boolean(fetchTool));
    check(
      "advertised input schema requires url",
      Array.isArray(tool?.inputSchema?.required) && tool.inputSchema.required.includes("url"),
    );
    check(
      "advertised input schema bounds max_bytes",
      typeof tool?.inputSchema?.properties?.max_bytes?.maximum === "number",
    );
    check(
      "browser_fetch_url schema bounds max_chars",
      typeof fetchTool?.inputSchema?.properties?.max_chars?.maximum === "number",
    );

    // 4. Call: tools/call round-trips a structured result. We target an SSRF-
    //    rejected loopback address on purpose — the sidecar must STILL return
    //    the full output shape (status `error`, populated warnings), proving the
    //    discover→call→structured-output contract end to end without any live
    //    third-party fetch (AC 4). A non-`ok` path is the deterministic, CI-safe
    //    way to exercise the call surface.
    const call = await httpJSON("POST", `${base}/mcp/v1`, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "scrape_website_context",
        arguments: { url: "http://127.0.0.1:9/", purpose: "growth_intake" },
      },
    });
    const structured = call.json?.result?.structuredContent;
    check("tools/call returns a structured result", Boolean(structured), JSON.stringify(call.json));
    check("result carries the full schema shape (status present)", typeof structured?.status === "string");
    check(
      "result has every contract field",
      structured &&
        ["status", "canonical_url", "title", "meta_description", "summary", "product_description",
          "audience_signals", "positioning_claims", "pricing_or_cta", "source_pages", "warnings"]
          .every((k) => k in structured),
    );
    check("loopback target is rejected as a non-ok status", structured?.status && structured.status !== "ok",
      `status=${structured?.status}`);
    check("rejection is explained in warnings", Array.isArray(structured?.warnings) && structured.warnings.length > 0);
    check(
      "content array mirrors the structured output",
      Array.isArray(call.json?.result?.content) && call.json.result.content[0]?.type === "text",
    );
  } finally {
    child.kill("SIGTERM");
  }

  if (failures > 0) {
    console.error(`\nvalidate: ${failures} check(s) failed`);
    process.exit(1);
  }
  console.log("\nvalidate: all checks passed");
}

main().catch((e) => {
  console.error(`validate: unexpected error: ${e?.stack || e}`);
  process.exit(1);
});
