// Library entry — importable without starting the MCP server.
export { scrape, validateInput, STATUSES, BOUNDS } from "./schema.js";
export { browserFetchURL, resolveChallenge } from "./browser_fetch.js";
export {
  validateBrowserFetchInput,
  BROWSER_FETCH_TOOL_NAME,
  BROWSER_FETCH_STATUSES,
} from "./browser_fetch_schema.js";
export {
  classifyResponse,
  classifyHtml,
  detectChallenge,
  formatChallengeWarning,
  CHALLENGE_KINDS,
  WARNING_CODES,
} from "./protection.js";
export { config, limitsSummary } from "./config.js";
export {
  toCapsolverProxy,
  solveTurnstileWithProvider,
  solveCloudflareChallengeWithProvider,
  CAPSOLVER_CHROME_UA,
} from "./turnstile.js";
