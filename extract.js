// Pure-Node HTML → bounded structured context extraction (#995, epic #993).
//
// No HTML-parser dependency (cheerio etc.) — the sidecar is dependency-free by
// convention, so this uses regex/string heuristics. That is brittle versus a
// real parser, but the output is purely advisory growth-intake signal and is
// strictly bounded (per-field + total caps) so it is safe for prompt/context
// use even on malformed input.

// Per-field and aggregate caps. Output is embedded into LLM prompts downstream,
// so every field is bounded and the array fields are length-capped too.
export const CAPS = {
  title: 200,
  metaDescription: 400,
  summary: 1200,
  productDescription: 600,
  pricingOrCta: 300,
  signal: 160, // per audience/positioning entry
  maxSignals: 8, // per array
};

// extractContext parses HTML and returns the content-bearing fields of the
// OUTPUT_SCHEMA (canonical_url + warnings are assembled by the caller). Never
// throws on malformed input — falls back to empty fields.
export function extractContext(html, finalUrl) {
  const safeHtml = typeof html === "string" ? html : "";

  const title = cap(decodeEntities(firstMatch(safeHtml, /<title[^>]*>([\s\S]*?)<\/title>/i)), CAPS.title);
  const metaDescription = cap(decodeEntities(extractMetaDescription(safeHtml)), CAPS.metaDescription);
  const canonicalUrl = extractCanonical(safeHtml, finalUrl);

  const headings = extractHeadings(safeHtml);
  const visibleText = extractVisibleText(safeHtml);

  const summary = cap(metaDescription || firstSentences(visibleText, 3), CAPS.summary);
  const productDescription = cap(
    deriveProductDescription(headings, metaDescription, visibleText),
    CAPS.productDescription,
  );
  const audienceSignals = deriveAudienceSignals(visibleText, headings);
  const positioningClaims = derivePositioningClaims(headings, visibleText);
  const pricingOrCta = cap(derivePricingOrCta(safeHtml, visibleText), CAPS.pricingOrCta);

  return {
    canonical_url: canonicalUrl,
    title,
    meta_description: metaDescription,
    summary,
    product_description: productDescription,
    audience_signals: audienceSignals,
    positioning_claims: positioningClaims,
    pricing_or_cta: pricingOrCta,
  };
}

// --- field derivation -------------------------------------------------------

function extractMetaDescription(html) {
  // <meta name="description" content="..."> or og:description, attribute order
  // independent.
  const tags = html.match(/<meta\b[^>]*>/gi) || [];
  let ogDescription = "";
  for (const tag of tags) {
    const name = (attr(tag, "name") || attr(tag, "property") || "").toLowerCase();
    const content = attr(tag, "content");
    if (!content) continue;
    if (name === "description") return content;
    if (name === "og:description" && !ogDescription) ogDescription = content;
  }
  return ogDescription;
}

function extractCanonical(html, finalUrl) {
  const links = html.match(/<link\b[^>]*>/gi) || [];
  for (const tag of links) {
    const rel = (attr(tag, "rel") || "").toLowerCase();
    if (rel === "canonical") {
      const href = attr(tag, "href");
      if (href) {
        try {
          return new URL(href, finalUrl).toString();
        } catch {
          /* fall through to finalUrl */
        }
      }
    }
  }
  return finalUrl;
}

function extractHeadings(html) {
  const out = [];
  const re = /<h([1-3])\b[^>]*>([\s\S]*?)<\/h\1>/gi;
  let m;
  while ((m = re.exec(html)) !== null && out.length < 30) {
    const text = decodeEntities(stripTags(m[2])).trim();
    if (text) out.push(text);
  }
  return out;
}

function deriveProductDescription(headings, metaDescription, visibleText) {
  // Prefer the hero/H1 plus a following sentence; fall back to meta or text.
  const hero = headings[0] || "";
  if (hero && metaDescription) return `${hero}. ${metaDescription}`;
  if (hero) {
    const tail = firstSentences(visibleText, 1);
    return tail ? `${hero}. ${tail}` : hero;
  }
  return metaDescription || firstSentences(visibleText, 2);
}

// Keyword heuristics for audience targeting language.
const AUDIENCE_KEYWORDS = [
  "for teams", "for developers", "for businesses", "for marketers", "for startups",
  "for enterprises", "for agencies", "for founders", "for creators", "for sales",
  "built for", "designed for", "made for", "ideal for", "perfect for", "trusted by",
];

function deriveAudienceSignals(visibleText, headings) {
  const haystack = `${headings.join(". ")}. ${visibleText}`;
  const lower = haystack.toLowerCase();
  const found = [];
  for (const kw of AUDIENCE_KEYWORDS) {
    const idx = lower.indexOf(kw);
    if (idx !== -1) {
      const snippet = clauseAround(haystack, idx, CAPS.signal);
      if (snippet) found.push(snippet);
    }
  }
  return dedupeCapped(found);
}

// Keyword heuristics for positioning/value-proposition language.
const POSITIONING_KEYWORDS = [
  "the only", "the first", "the best", "the leading", "#1", "number one",
  "fastest", "easiest", "most powerful", "all-in-one", "unlike", "10x",
  "world's", "industry-leading", "next-generation",
];

function derivePositioningClaims(headings, visibleText) {
  const found = [];
  // Headings are the strongest positioning signal; include short ones verbatim.
  for (const h of headings.slice(0, 5)) {
    if (h.length <= CAPS.signal && /\b(only|first|best|leading|fastest|easiest|powerful)\b/i.test(h)) {
      found.push(h);
    }
  }
  const lower = visibleText.toLowerCase();
  for (const kw of POSITIONING_KEYWORDS) {
    const idx = lower.indexOf(kw);
    if (idx !== -1) {
      const snippet = clauseAround(visibleText, idx, CAPS.signal);
      if (snippet) found.push(snippet);
    }
  }
  return dedupeCapped(found);
}

// Pricing / call-to-action keywords. Buttons + pricing copy are strong CTA
// signals for growth intake.
const CTA_KEYWORDS = [
  "get started", "start free", "free trial", "sign up", "request a demo",
  "book a demo", "contact sales", "buy now", "subscribe", "try it free",
  "per month", "per user", "/mo", "pricing", "$",
];

function derivePricingOrCta(html, visibleText) {
  // Button / link CTA text first — these are the literal conversion points.
  const buttons = [];
  const btnRe = /<(?:button|a)\b[^>]*>([\s\S]*?)<\/(?:button|a)>/gi;
  let m;
  let scanned = 0;
  while ((m = btnRe.exec(html)) !== null && scanned < 400) {
    scanned++;
    const text = decodeEntities(stripTags(m[1])).trim();
    if (!text || text.length > 40) continue;
    if (CTA_KEYWORDS.some((kw) => text.toLowerCase().includes(kw))) {
      buttons.push(text);
      if (buttons.length >= 3) break;
    }
  }

  const parts = [];
  if (buttons.length) parts.push(`CTAs: ${dedupe(buttons).join(" | ")}`);

  const lower = visibleText.toLowerCase();
  for (const kw of ["per month", "per user", "/mo", "free trial", "pricing"]) {
    const idx = lower.indexOf(kw);
    if (idx !== -1) {
      const snippet = clauseAround(visibleText, idx, CAPS.signal);
      if (snippet) { parts.push(snippet); break; }
    }
  }
  return parts.join(" — ");
}

// --- text utilities ---------------------------------------------------------

// extractVisibleText strips non-content elements (script/style/nav/footer/etc.)
// and tags, then collapses whitespace into a single visible-text string.
function extractVisibleText(html) {
  let text = html;
  for (const tag of ["script", "style", "noscript", "template", "svg", "nav", "footer", "header", "head"]) {
    text = text.replace(new RegExp(`<${tag}\\b[^>]*>[\\s\\S]*?<\\/${tag}>`, "gi"), " ");
  }
  text = text.replace(/<!--[\s\S]*?-->/g, " ");
  text = stripTags(text);
  text = decodeEntities(text);
  return collapse(text);
}

function stripTags(s) {
  return String(s).replace(/<[^>]+>/g, " ");
}

function collapse(s) {
  return String(s).replace(/\s+/g, " ").trim();
}

function firstMatch(html, re) {
  const m = html.match(re);
  return m ? collapse(stripTags(m[1])) : "";
}

function attr(tag, name) {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
  const m = tag.match(re);
  if (!m) return "";
  return (m[1] ?? m[2] ?? m[3] ?? "").trim();
}

// firstSentences returns up to n sentence-ish chunks from collapsed text.
function firstSentences(text, n) {
  const collapsed = collapse(text);
  if (!collapsed) return "";
  const sentences = collapsed.split(/(?<=[.!?])\s+/).slice(0, n);
  return sentences.join(" ").trim();
}

// clauseAround returns a bounded clause centered on an index, trimmed to clause
// boundaries so the snippet reads cleanly.
function clauseAround(text, idx, maxLen) {
  const start = Math.max(0, idx - Math.floor(maxLen / 3));
  const slice = text.slice(start, start + maxLen);
  return collapse(slice).replace(/^[^a-zA-Z0-9$#]+/, "").trim();
}

function dedupe(arr) {
  const seen = new Set();
  const out = [];
  for (const v of arr) {
    const key = v.toLowerCase();
    if (!seen.has(key)) { seen.add(key); out.push(v); }
  }
  return out;
}

function dedupeCapped(arr) {
  return dedupe(arr).slice(0, CAPS.maxSignals).map((s) => cap(s, CAPS.signal));
}

function cap(s, n) {
  const str = collapse(String(s || ""));
  if (str.length <= n) return str;
  return `${str.slice(0, n - 1).trimEnd()}…`;
}

// decodeEntities resolves the handful of HTML entities common in extracted
// copy. Not exhaustive — just enough to keep snippets readable.
function decodeEntities(s) {
  return String(s)
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&nbsp;/g, " ")
    .replace(/&mdash;/g, "—")
    .replace(/&ndash;/g, "–")
    .replace(/&#(\d+);/g, (_, d) => safeFromCodePoint(Number(d)))
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => safeFromCodePoint(parseInt(h, 16)));
}

function safeFromCodePoint(cp) {
  try {
    return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
  } catch {
    return "";
  }
}
