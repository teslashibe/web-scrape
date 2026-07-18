#!/usr/bin/env node
// Thin CLI over the library. Prefer this from agents/shells; use `serve` for MCP.

import { scrape, validateInput } from "../schema.js";
import { browserFetchURL } from "../browser_fetch.js";
import { validateBrowserFetchInput } from "../browser_fetch_schema.js";
import { start as startMcp } from "../server.js";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(path.join(here, "..", "package.json"), "utf8"));

function usage(code = 0) {
  const text = `web-scrape ${pkg.version}

CLI-first website scrape + browser fetch (SSRF/robots safe).
Optional CapSolver Cloudflare clears via env (see README).

Usage:
  web-scrape fetch <url> [--json] [--max-chars N] [--max-bytes N]
  web-scrape scrape <url> [--json] [--max-bytes N]
  web-scrape serve [--port N]
  web-scrape version
  web-scrape help

Exit codes:
  0  ok / content returned
  2  structured non-ok status (blocked, captcha, robots, …)
  1  usage / unexpected error
`;
  process.stdout.write(text);
  process.exit(code);
}

function parseArgs(argv) {
  const out = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--json") out.flags.json = true;
    else if (a === "--port" || a === "--max-chars" || a === "--max-bytes") {
      out.flags[a.slice(2)] = argv[++i];
    } else if (a.startsWith("--")) {
      throw new Error(`unknown flag: ${a}`);
    } else out._.push(a);
  }
  return out;
}

function printResult(obj, asJson) {
  if (asJson) {
    process.stdout.write(`${JSON.stringify(obj, null, 2)}\n`);
    return;
  }
  if (obj.status && obj.status !== "ok") {
    process.stderr.write(`status=${obj.status}\n`);
    if (obj.warnings?.length) {
      for (const w of obj.warnings) process.stderr.write(`${w}\n`);
    }
  }
  if (typeof obj.content === "string" && obj.content) {
    process.stdout.write(obj.content.endsWith("\n") ? obj.content : `${obj.content}\n`);
    return;
  }
  // scrape structured fields
  const bits = [obj.title, obj.summary, obj.product_description].filter(Boolean);
  if (bits.length) {
    process.stdout.write(`${bits.join("\n\n")}\n`);
    return;
  }
  process.stdout.write(`${JSON.stringify(obj, null, 2)}\n`);
}

function exitForStatus(status) {
  if (!status || status === "ok" || status === "challenge_cleared") process.exit(0);
  process.exit(2);
}

async function cmdFetch(url, flags) {
  const input = validateBrowserFetchInput({
    url,
    max_chars: flags["max-chars"] ? Number(flags["max-chars"]) : undefined,
    max_bytes: flags["max-bytes"] ? Number(flags["max-bytes"]) : undefined,
  });
  const out = await browserFetchURL(input);
  printResult(out, !!flags.json);
  exitForStatus(out.status);
}

async function cmdScrape(url, flags) {
  const input = validateInput({
    url,
    max_bytes: flags["max-bytes"] ? Number(flags["max-bytes"]) : undefined,
  });
  const out = await scrape(input);
  printResult(out, !!flags.json);
  exitForStatus(out.status);
}

async function main() {
  const raw = process.argv.slice(2);
  if (!raw.length || raw[0] === "help" || raw[0] === "-h" || raw[0] === "--help") usage(0);
  if (raw[0] === "version" || raw[0] === "-V" || raw[0] === "--version") {
    process.stdout.write(`${pkg.version}\n`);
    process.exit(0);
  }

  let args;
  try {
    args = parseArgs(raw);
  } catch (e) {
    process.stderr.write(`${e.message}\n`);
    usage(1);
  }

  const [cmd, url] = args._;
  try {
    if (cmd === "fetch") {
      if (!url) usage(1);
      await cmdFetch(url, args.flags);
      return;
    }
    if (cmd === "scrape") {
      if (!url) usage(1);
      await cmdScrape(url, args.flags);
      return;
    }
    if (cmd === "serve" || cmd === "mcp") {
      if (args.flags.port) process.env.PORT = String(args.flags.port);
      startMcp();
      return;
    }
    usage(1);
  } catch (e) {
    process.stderr.write(`${String(e?.message || e)}\n`);
    process.exit(1);
  }
}

main();
