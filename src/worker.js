// Dialed — Cloudflare Worker (the display name lives in public/index.html and manifest.webmanifest)
// Serves the app from /public and exposes: GET /api/config, POST /api/session,
// POST /api/signout, POST /api/sync, POST /api/bag/scan, POST /api/bag/link,
// POST /api/share, GET /api/shares, POST /api/share/delete, POST /api/advice,
// and public pages at /s/<id>.
//
// Identity: Google Sign-In. The browser gets an ID token from Google, posts it
// once to /api/session, and the worker verifies it and hands back a long-lived
// session cookie. Every later request is just the cookie — no Google round trip,
// no Cloudflare Access, and no domain of your own required.
//
// Sign-up alerts: the first time a new email signs in, the worker emails the
// owner through Resend (secrets RESEND_API_KEY and ALERT_EMAIL). Without those
// secrets it simply skips the alert.
//
// Storage: each user's data is one KV value keyed by their verified email.
// Records merge one at a time (newest updatedAt wins), so two devices adding
// different brews never overwrite each other.

const SCHEMA = 1;
const MAX_CHANGES = 500;
const MAX_RECORD_BYTES = 16 * 1024;
const MAX_BODY_BYTES = 4 * 1024 * 1024;
const TYPES = new Set(["bag", "brew", "settings" , "recipe"]);

const SESSION_COOKIE = "dialed_session";
const SESSION_TTL = 90 * 24 * 3600; // seconds
const SESSION_REFRESH_AFTER = 7 * 24 * 3600 * 1000; // ms; re-stamp a cookie older than this

const GOOGLE_CERTS = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_ISSUERS = new Set(["accounts.google.com", "https://accounts.google.com"]);

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        return await handleApi(request, env, url, ctx);
      } catch (err) {
        return json({ error: err.message || "Server error", ...(err.code ? { code: err.code } : {}) }, err.status || 500);
      }
    }
    // Shared links: public, read-only, no sign-in.
    const sm = url.pathname.match(/^\/s\/([^/]+)\/?$/);
    if (sm && request.method === "GET") {
      try {
        return await renderShare(sm[1], env);
      } catch (err) {
        return new Response("Something went wrong opening this link.", { status: 500 });
      }
    }
    return env.ASSETS.fetch(request);
  },
};

async function handleApi(request, env, url, ctx) {
  // Public: lets the client know which Google client id to sign in with.
  if (url.pathname === "/api/config") {
    return json({ clientId: env.GOOGLE_CLIENT_ID || null });
  }

  // Public: trade a Google ID token for a session cookie.
  if (url.pathname === "/api/session" && request.method === "POST") {
    const body = await readJson(request);
    const credential = String(body.credential || "");
    if (!credential) throw httpError(400, "No credential");
    if (!env.GOOGLE_CLIENT_ID) throw httpError(500, "Sign-in isn't configured yet. See SETUP.md.");

    const payload = await verifyGoogleToken(credential, env);
    const email = String(payload.email || "").toLowerCase();
    if (!email) throw httpError(401, "That account has no email address");
    if (payload.email_verified === false) throw httpError(401, "Google hasn't verified that email");

    // Send the alert in the background so sign-in isn't slowed down.
    const alert = noteSignIn(email, payload, env);
    if (ctx && ctx.waitUntil) ctx.waitUntil(alert);
    else await alert;

    const token = newToken();
    await env.BREWLOG.put(`sess:${token}`, JSON.stringify({ email, at: Date.now() }), {
      expirationTtl: SESSION_TTL,
    });
    return json({ email }, 200, { "set-cookie": sessionCookie(token, SESSION_TTL) });
  }

  if (url.pathname === "/api/signout" && request.method === "POST") {
    const token = cookie(request, SESSION_COOKIE);
    if (token) await env.BREWLOG.delete(`sess:${token}`);
    return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
  }

  const email = await identify(request, env, url);

  if (url.pathname === "/api/sync" && request.method === "POST") {
    const text = await request.text();
    if (text.length > MAX_BODY_BYTES) throw httpError(413, "Upload too large");
    let body;
    try {
      body = JSON.parse(text || "{}");
    } catch {
      throw httpError(400, "Invalid JSON");
    }
    const changes = Array.isArray(body.changes) ? body.changes.slice(0, MAX_CHANGES) : [];

    const key = `user:${email}`;
    const blob = (await env.BREWLOG.get(key, "json")) || { schema: SCHEMA, records: {} };
    const rejected = [];
    let changed = false;

    for (const rec of changes) {
      if (!valid(rec)) {
        if (rec && typeof rec.id === "string") rejected.push(rec.id);
        continue;
      }
      const cur = blob.records[rec.id];
      if (!cur || rec.updatedAt > cur.updatedAt) {
        blob.records[rec.id] = rec;
        changed = true;
      }
    }

    if (changed) {
      blob.schema = SCHEMA;
      blob.savedAt = Date.now();
      await env.BREWLOG.put(key, JSON.stringify(blob));
    }

    return json({ email, schema: SCHEMA, records: Object.values(blob.records), rejected });
  }

  if (url.pathname === "/api/bag/scan" && request.method === "POST") {
    return json(await scanBag(await readJson(request), env));
  }

  if (url.pathname === "/api/bag/link" && request.method === "POST") {
    return json(await fillFromLink(await readJson(request), env));
  }

  if (url.pathname === "/api/advice" && request.method === "POST") {
    return json(await brewAdvice(await readJson(request), env));
  }

  if (url.pathname === "/api/share" && request.method === "POST") {
    return json(await createShare(await readJson(request), email, env, url));
  }

  if (url.pathname === "/api/shares" && request.method === "GET") {
    const list = await shareList(env, email);
    return json({ shares: list.map((x) => ({ ...x, url: `${url.origin}/s/${x.id}` })) });
  }

  if (url.pathname === "/api/share/delete" && request.method === "POST") {
    return json(await deleteShare(await readJson(request), email, env));
  }

  throw httpError(404, "Not found");
}

function valid(rec) {
  if (!rec || typeof rec !== "object") return false;
  if (typeof rec.id !== "string" || !rec.id || rec.id.length > 64) return false;
  if (!TYPES.has(rec.type)) return false;
  if (typeof rec.updatedAt !== "number" || !isFinite(rec.updatedAt)) return false;
  if (JSON.stringify(rec).length > MAX_RECORD_BYTES) return false;
  return true;
}

// ---------- Bag reader: fill a bag from a photo or a product page ----------
//
// POST /api/bag/scan  { images: [dataURL, ...] }            -> { fields, url, domain }
// POST /api/bag/link  { url } | { domain, beans } | { roaster, beans } -> { link, fields, note? }
//
// Runs on Workers AI (the "AI" binding in wrangler.jsonc), inside the free
// 10,000 Neurons a day. One model per scan; the second is only tried when the
// first errors or comes back nearly empty.

const SCAN_MODELS = ["@cf/meta/llama-4-scout-17b-16e-instruct", "@cf/google/gemma-3-12b-it"];
const PAGE_MODELS = ["@cf/google/gemma-3-12b-it", "@cf/meta/llama-3.1-8b-instruct-fp8-fast"]; // reading product pages
const SITE_MODELS = ["@cf/meta/llama-3.1-8b-instruct-fp8-fast", "@cf/google/gemma-3-12b-it"]; // naming a roaster's website
const MAX_SCAN_IMAGES = 2;
const MAX_IMAGE_CHARS = 3 * 1024 * 1024;
const MAX_PAGE_TEXT = 10000;
const ROAST_TYPES = ["Light", "Medium-light", "Medium", "Medium-dark", "Dark"];
const CAP_MESSAGE = "Scanning is used up for today. It resets at 00:00 UTC (8 p.m. in New York). Fill this one in by hand for now.";
const PAGE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";

async function scanBag(body, env) {
  if (!env.AI) throw httpError(500, "Scanning isn't set up yet: add the AI binding to wrangler.jsonc.");
  const images = (Array.isArray(body.images) ? body.images : [])
    .filter((u) => typeof u === "string" && /^data:image\/(jpeg|png|webp);base64,/.test(u) && u.length <= MAX_IMAGE_CHARS)
    .slice(0, MAX_SCAN_IMAGES);
  if (!images.length) throw httpError(400, "No photo came through. Try again.");

  const today = new Date().toISOString().slice(0, 10);
  const prompt = `These are photos of a bag of specialty coffee beans (front and/or back). Report only what is printed on the bag.
Today is ${today}.
Return only a JSON object with these keys:
"beans": the coffee's name as printed (for example "Ethiopia Guji Hambela"), not the roaster's name
"roaster": the roasting company
"roastType": one of ${ROAST_TYPES.join(", ")}, or "" if not shown
"roastDate": the roast date as YYYY-MM-DD, or "". Ignore best-by, packed-on and expiry dates. If no year is printed, use the most recent date that is not in the future.
"roastDateText": the roast date exactly as printed, or ""
"notes": the tasting notes, comma-separated
"origin": the country
"region": the region
"process": the processing method
"variety": the coffee variety or varieties
"producer": the farm, producer, cooperative or washing station
"elevation": the elevation in meters above sea level as a number, or ""
"decaf": true or false
"brewNotes": a brew recipe printed on the bag, in one short line with its numbers, or "". If there are several, use the pour-over one.
"url": a full web address printed on the bag, or ""
"website": the roaster's website domain printed on the bag (for example "example.com"), or ""
Use "" for anything that isn't visible. Do not guess.`;

  const content = [{ type: "text", text: prompt }, ...images.map((u) => ({ type: "image_url", image_url: { url: u } }))];
  let best = null;
  for (const model of SCAN_MODELS) {
    try {
      const raw = await env.AI.run(model, { messages: [{ role: "user", content }], max_tokens: 700, temperature: 0.1 });
      const obj = parseModelJson(raw);
      const fields = cleanFields(obj);
      const link = cleanLink(obj.url, obj.website);
      const result = { fields, url: link.url, domain: link.domain, model };
      if (countFields(fields) >= 2) return result;
      if (!best || countFields(fields) > countFields(best.fields)) best = result;
    } catch (err) {
      if (isCapError(err)) throw capError();
      console.log(`bag scan: ${model} failed: ${err && err.message}`);
    }
  }
  if (best && (countFields(best.fields) || best.url || best.domain)) return best;
  throw httpError(502, "Couldn't read the bag. Try a closer, sharper photo in good light.");
}

async function fillFromLink(body, env) {
  if (!env.AI) throw httpError(500, "Scanning isn't set up yet: add the AI binding to wrangler.jsonc.");
  const beans = String(body.beans || "").slice(0, 160);
  let target = null;
  let domain = "";

  if (body.url) {
    const u = safeUrl(body.url);
    if (!u) throw httpError(400, "That doesn't look like a web address.");
    // A QR code or printed link that only goes to the home page: search the site instead.
    if (u.pathname.replace(/\/+$/, "") === "") domain = u.hostname;
    else target = u.href;
  } else if (body.domain) {
    domain = cleanDomain(body.domain);
    if (!domain) throw httpError(400, "No web address to look up.");
  } else if (body.roaster) {
    // Nothing on the bag points to a website: work it out from the roaster's name.
    const roaster = str(body.roaster, 80);
    domain = roaster ? await findRoasterSite(roaster, env) : "";
    if (!domain) return { link: null, fields: {}, note: `Couldn't find ${roaster || "the roaster"}'s website. Paste the product link to fill the rest.` };
  } else {
    throw httpError(400, "No web address to look up.");
  }

  if (!target) {
    if (!beans) return { link: null, fields: {}, note: `Found ${domain} but not the coffee's name, so paste the product link to fill the rest.` };
    target = await findShopifyProduct(domain, beans);
    if (!target) return { link: null, fields: {}, note: `Couldn't find this coffee on ${domain}. Paste the product link to fill the rest.` };
  }

  const page = await readProductPage(target);
  const fields = await extractFromPage(page, env);
  if (!fields.beans && page.title) fields.beans = page.title.slice(0, 160);
  if (!fields.roaster && page.brand) fields.roaster = page.brand.slice(0, 160);
  return { link: page.url, fields };
}

// ----- finding a roaster's website from its name -----
//
// The text model answers from what it learned in training (it can't browse), so
// every answer is checked: the site has to open and its title or site name has
// to carry the roaster's name. A wrong or made-up domain fails that and is skipped.

const ROASTER_GENERIC = new Set(["coffee", "coffees", "roasters", "roaster", "roasting", "roastery", "co", "company", "the", "cafe", "and", "espresso", "inc", "llc"]);
function roasterTokens(s) {
  const all = String(s || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").split(/[^a-z0-9]+/).filter((w) => w.length > 1);
  const distinct = all.filter((w) => !ROASTER_GENERIC.has(w));
  return distinct.length ? distinct : all;
}

async function findRoasterSite(roaster, env) {
  const tried = new Set();
  for (const model of SITE_MODELS) {
    let answer = "";
    try {
      const raw = await env.AI.run(model, {
        messages: [
          { role: "system", content: 'You know specialty coffee roasters. Reply with only a domain name, like example.com, or the word unknown. No other words.' },
          { role: "user", content: `What is the official website of the coffee roaster "${roaster}"?` },
        ],
        max_tokens: 20,
        temperature: 0,
      });
      answer = String(modelText(raw) || "");
    } catch (err) {
      if (isCapError(err)) throw capError();
      console.log(`roaster site: ${model} failed: ${err && err.message}`);
      continue;
    }
    const m = answer.toLowerCase().match(/[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}/);
    const domain = m ? cleanDomain(m[0]) : "";
    if (!domain || tried.has(domain)) continue;
    tried.add(domain);
    const site = await verifyRoasterSite(domain, roaster);
    if (site) return site;
  }
  return "";
}

async function verifyRoasterSite(domain, roaster) {
  let res;
  try {
    res = await fetchWithTimeout(`https://${domain}/`, "text/html,application/xhtml+xml", 6000);
  } catch {
    return "";
  }
  if (!res.ok) return "";
  const html = (await res.text()).slice(0, 500_000);
  const meta = metaTags(html);
  const title = decodeEntities((html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || "");
  const label = [title, meta["og:site_name"], meta["og:title"], meta["application-name"]].filter(Boolean).join(" ");
  if (!label || /for sale|domain (is )?(parked|available)|buy this domain|parked free|coming soon/i.test(label)) return "";
  const have = new Set(roasterTokens(label));
  const want = roasterTokens(roaster);
  const hits = want.filter((w) => have.has(w)).length;
  if (!hits || hits < Math.ceil(want.length / 2)) return "";
  try {
    return new URL(res.url).hostname || domain;
  } catch {
    return domain;
  }
}

// ----- product pages -----

async function readProductPage(href) {
  const u = safeUrl(href);
  if (!u) throw httpError(400, "That doesn't look like a web address.");

  // Shopify's product data carries only the main description; many themes put
  // origin, elevation, process and brew recipes in page sections outside it.
  // So read both and combine them.
  const [shop, pageRes] = await Promise.all([
    shopifyProduct(u),
    fetchWithTimeout(u.href, "text/html,application/xhtml+xml").catch(() => null),
  ]);

  let html = "";
  let finalUrl = u;
  if (pageRes && pageRes.ok) {
    html = (await pageRes.text()).slice(0, 2_000_000);
    finalUrl = safeUrl(pageRes.url) || u;
  }
  let shop2 = shop;
  // Redirected (a QR short link, say) onto a Shopify product page.
  if (!shop2 && html && finalUrl.href !== u.href && /cdn\.shopify\.com|Shopify\./.test(html)) shop2 = await shopifyProduct(finalUrl);

  if (!html && !shop2) {
    if (!pageRes) throw httpError(422, "That page took too long to open. Fill the rest in by hand.");
    throw httpError(422, `That page wouldn't open for the app (error ${pageRes.status}). Fill the rest in by hand.`);
  }

  const meta = html ? metaTags(html) : {};
  const p = (html && jsonLdProducts(html)[0]) || {};
  const brand = (shop2 && shop2.brand) || (typeof p.brand === "string" ? p.brand : (p.brand && p.brand.name) || meta["og:site_name"] || "");
  const title = String((shop2 && shop2.title) || p.name || meta["og:title"] || "").trim();
  const props = [].concat(p.additionalProperty || []).map((x) => (x && x.name && x.value != null ? `${x.name}: ${x.value}` : "")).filter(Boolean);

  let pageText = "";
  if (html) {
    let mainHtml = html;
    const m = html.match(/<main[\s\S]*?<\/main>/i);
    if (m && m[0].length > 500) mainHtml = m[0];
    mainHtml = mainHtml.replace(/<(header|footer|nav)\b[\s\S]*?<\/\1>/gi, " ");
    pageText = htmlToText(mainHtml);
  }
  const details = detailLines([pageText, props.join("\n"), shop2 ? shop2.description : ""].join("\n"));
  const summary = meta["og:description"] || meta.description || "";

  const text = [
    title && `Title: ${title}`,
    brand && `Roaster: ${brand}`,
    shop2 && shop2.tags && `Tags: ${shop2.tags}`,
    details && `Key details:\n${details}`,
    shop2 && shop2.description ? `Description:\n${shop2.description}` : p.description ? `Description: ${htmlToText(String(p.description))}` : summary && `Summary: ${summary}`,
    pageText && `Page text:\n${pageText}`,
  ].filter(Boolean).join("\n").slice(0, MAX_PAGE_TEXT);

  if (text.replace(/\s/g, "").length < 200) throw httpError(422, "That page didn't have readable details. Fill the rest in by hand.");
  return { url: shop2 ? shop2.url : cleanProductUrl(finalUrl), title, brand, text };
}

// Lines that name a coffee detail, each with the two lines after it (pages often
// put the label and its value on separate lines, like "ELEVATION" then "2100 MASL").
// These go first so they can't be cut off by the text limit.
const DETAIL_WORDS = /\b(origin|country|region|zone|elevation|altitude|masl|m\.a\.s\.l|process(ing)?|variet(y|ies|al)|cultivar|producer|farm|estate|washing station|cooperative|co-op|tasting|notes|flavou?r|cup profile|recipe|brew|reccs?|grind|dose|ratio|v60|chemex|kalita|origami|pour[- ]?over|filter|aeropress|espresso|decaf|roast)\b/i;
function detailLines(text) {
  const lines = String(text || "").split("\n").map((l) => l.trim()).filter(Boolean);
  const keep = new Set();
  lines.forEach((l, i) => {
    if (l.length > 240 || !DETAIL_WORDS.test(l)) return;
    for (let j = i; j <= Math.min(i + 2, lines.length - 1); j++) if (lines[j].length <= 240) keep.add(j);
  });
  const out = [];
  const seen = new Set();
  for (const i of [...keep].sort((a, b) => a - b)) {
    const k = lines[i].toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(lines[i]);
  }
  return out.join("\n").slice(0, 3000);
}

async function shopifyProduct(u) {
  if (!/\/products\/[^/]+/.test(u.pathname)) return null;
  const path = u.pathname.replace(/\/+$/, "").replace(/\.(json|js)$/, "");
  try {
    const res = await fetchWithTimeout(`${u.origin}${path}.json`, "application/json");
    if (!res.ok || !(res.headers.get("content-type") || "").includes("json")) return null;
    const data = await res.json();
    const p = data && data.product;
    if (!p || !p.title) return null;
    const handle = path.split("/products/")[1];
    return {
      url: `${u.origin}/products/${handle}`,
      title: String(p.title),
      brand: String(p.vendor || ""),
      tags: Array.isArray(p.tags) ? p.tags.join(", ") : String(p.tags || ""),
      description: htmlToText(String(p.body_html || "")),
    };
  } catch {
    return null;
  }
}

// Only a domain on the bag: look the coffee up with the roaster site's own search.
async function findShopifyProduct(domain, beans) {
  const origin = `https://${domain}`;
  const found = [];
  try {
    const q = encodeURIComponent(beans);
    const res = await fetchWithTimeout(`${origin}/search/suggest.json?q=${q}&resources[type]=product&resources[limit]=10`, "application/json");
    if (res.ok) {
      const data = await res.json();
      const list = (data && data.resources && data.resources.results && data.resources.results.products) || [];
      for (const p of list) if (p && p.title && p.url) found.push({ title: p.title, url: new URL(p.url, origin) });
    }
  } catch {}
  let pick = bestMatch(found, beans);
  if (pick) return cleanProductUrl(pick.url);

  // Search came up empty (or only matched part of the name): check the whole catalog.
  const all = [];
  for (const page of [1, 2]) {
    try {
      const res = await fetchWithTimeout(`${origin}/products.json?limit=250&page=${page}`, "application/json");
      if (!res.ok) break;
      const data = await res.json();
      const list = (data && data.products) || [];
      for (const p of list) if (p && p.title && p.handle) all.push({ title: p.title, url: new URL(`/products/${p.handle}`, origin) });
      if (list.length < 250) break;
    } catch {
      break;
    }
  }
  pick = bestMatch(all, beans);
  return pick ? cleanProductUrl(pick.url) : null;
}

const MATCH_STOP = new Set(["coffee", "the", "and", "of", "a", "by", "whole", "bean", "beans", "roast", "roasted", "g", "oz", "lb", "kg", "single", "origin", "bag"]);
function matchTokens(s) {
  return String(s || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .split(/[^a-z0-9]+/).filter((w) => w.length > 1 && !MATCH_STOP.has(w) && !/^\d+(g|kg|oz|lbs?|ml)?$/.test(w));
}
const ORIGIN_WORDS = new Set(["ethiopia", "kenya", "colombia", "brazil", "guatemala", "honduras", "peru", "rwanda", "burundi", "uganda", "tanzania", "panama", "costa", "rica", "el", "salvador", "nicaragua", "mexico", "bolivia", "ecuador", "yemen", "indonesia", "sumatra", "java", "papua", "guinea", "china", "india", "congo", "washed", "natural", "honey", "anaerobic", "decaf"]);
function bestMatch(items, want) {
  const w = [...new Set(matchTokens(want))];
  if (!w.length || !items.length) return null;
  // Words that show up across much of the catalog (a country, a process) say little about which coffee it is.
  const freq = {};
  for (const it of items) for (const x of new Set(matchTokens(it.title))) freq[x] = (freq[x] || 0) + 1;
  const weight = (x) => (ORIGIN_WORDS.has(x) ? 0.35 : 1) * (items.length >= 5 && (freq[x] || 0) / items.length > 0.3 ? 0.4 : 1);
  const wantW = w.reduce((a, x) => a + weight(x), 0);
  let best = null;
  for (const it of items) {
    const t = new Set(matchTokens(it.title));
    if (!t.size) continue;
    const hit = w.filter((x) => t.has(x)).reduce((a, x) => a + weight(x), 0);
    if (!hit) continue;
    const titleW = [...t].reduce((a, x) => a + weight(x), 0);
    const extra = [...t].filter((x) => !w.includes(x)).length;
    const rank = hit - 0.4 * extra;
    if (hit / Math.min(wantW, titleW) >= 0.6 && (!best || rank > best.rank)) best = { ...it, rank };
  }
  return best;
}

async function extractFromPage(page, env) {
  const instructions = `Extract the details of the coffee sold on this roaster's product page.
Return only a JSON object with these keys: beans, roaster, roastType, notes, origin, region, process, variety, producer, elevation, decaf, brewNotes.
beans: the coffee's name (the product title without size or weight).
roaster: the roasting company.
roastType: one of ${ROAST_TYPES.join(", ")}, or "".
notes: the tasting notes, comma-separated.
origin: the country. If the page's "origin" is a region or town, put that in region and take the country from the title or elsewhere on the page.
region: the region, zone or town.
process: the processing method, as written.
variety: the coffee variety or varieties.
producer: the farm, producer, cooperative or washing station.
elevation: as written on the page, with its units (for example "2100 MASL" or "6,000 ft").
decaf: true or false.
brewNotes: if the page gives brew recipes, the pour-over one (V60, Chemex, Kalita, Origami, April, Orea, or any pour-over or filter recipe), in one short line with its numbers (for example "V60: 20 g coffee, 300 g water, 205°F, grind 0.475 mm, 3:06"). Use an espresso or immersion recipe only if there's no pour-over one. "" if none.
Use "" for anything the page doesn't say. Do not guess.

Page:
`;
  for (const model of PAGE_MODELS) {
    try {
      const raw = await env.AI.run(model, {
        messages: [{ role: "user", content: instructions + page.text }],
        max_tokens: 600,
        temperature: 0.1,
      });
      const fields = cleanFields(parseModelJson(raw), { page: true, title: page.title });
      if (countFields(fields)) return fields;
    } catch (err) {
      if (isCapError(err)) throw capError();
      console.log(`bag page: ${model} failed: ${err && err.message}`);
    }
  }
  return {};
}

// ----- cleaning model output -----

function modelText(raw) {
  if (raw == null) return "";
  if (typeof raw === "string") return raw;
  if (raw.response && typeof raw.response === "object") return raw.response;
  if (typeof raw.response === "string") return raw.response;
  const c = raw.choices && raw.choices[0] && raw.choices[0].message && raw.choices[0].message.content;
  return c || "";
}

function parseModelJson(raw) {
  const t = modelText(raw);
  if (t && typeof t === "object") return t;
  const s = String(t);
  const a = s.indexOf("{"), b = s.lastIndexOf("}");
  if (a < 0 || b <= a) return {};
  try {
    return JSON.parse(s.slice(a, b + 1));
  } catch {
    return {};
  }
}

const EMPTY_WORDS = /^(unknown|n\/?a|none|null|not (visible|shown|stated|listed|specified|available)|-|—)$/i;
function str(v, max = 160) {
  if (Array.isArray(v)) v = v.filter((x) => typeof x === "string" || typeof x === "number").join(", ");
  if (typeof v !== "string" && typeof v !== "number") return "";
  const s = String(v).replace(/\s+/g, " ").trim();
  return EMPTY_WORDS.test(s) ? "" : s.slice(0, max);
}

const COUNTRIES = ["Ethiopia", "Kenya", "Colombia", "Brazil", "Guatemala", "Honduras", "Peru", "Rwanda", "Burundi", "Uganda", "Tanzania", "Panama", "Costa Rica", "El Salvador", "Nicaragua", "Mexico", "Bolivia", "Ecuador", "Yemen", "Indonesia", "Papua New Guinea", "China", "India", "Vietnam", "Thailand", "Myanmar", "Laos", "Timor-Leste", "East Timor", "Congo", "DR Congo", "Democratic Republic of the Congo", "Malawi", "Zambia", "Zimbabwe", "Cameroon", "Jamaica", "Haiti", "Dominican Republic", "Cuba", "Hawaii", "Taiwan", "Philippines", "Australia", "Venezuela"];
const findCountry = (s) => COUNTRIES.find((c) => new RegExp(`\\b${c.replace(/ /g, "\\s+")}\\b`, "i").test(String(s || ""))) || "";

function cleanFields(o, { page = false, title = "" } = {}) {
  o = o && typeof o === "object" ? o : {};
  const f = {};
  for (const k of ["beans", "roaster", "notes", "origin", "region", "process", "variety", "producer"]) {
    const v = str(o[k], k === "notes" ? 240 : 160);
    if (v) f[k] = v;
  }
  const bn = str(o.brewNotes, 500);
  if (bn) f.brewNotes = bn;
  const rt = roastType(o.roastType);
  if (rt) f.roastType = rt;
  if (!page) {
    const rd = roastDate(o.roastDate, o.roastDateText);
    if (rd) f.roastDate = rd;
  }
  const el = elevation(o.elevation);
  if (el) f.elevation = el;
  // "Origin" given as a region or town: keep it as the region, and take the country from the title.
  if (f.origin && !findCountry(f.origin)) {
    if (!f.region) f.region = f.origin;
    delete f.origin;
  }
  if (!f.origin) {
    const c = findCountry(title) || findCountry(f.beans) || findCountry(f.region);
    if (c) f.origin = c;
  }
  if (o.decaf === true || /^(true|yes)$/i.test(String(o.decaf))) f.decaf = true;
  return f;
}

function countFields(f) {
  return Object.keys(f || {}).length;
}

function roastType(v) {
  const s = str(v).toLowerCase().replace(/\s*roast$/, "").replace(/[\s_]+/g, "-");
  if (!s) return "";
  if (s === "light-medium") return "Medium-light";
  if (s === "dark-medium") return "Medium-dark";
  return ROAST_TYPES.find((r) => r.toLowerCase() === s) || "";
}

function elevation(v) {
  const s = String(v ?? "").toLowerCase().replace(/(\d),(\d{3})/g, "$1$2");
  const nums = s.match(/\d{3,5}/g);
  if (!nums) return null;
  const n = nums.slice(0, 2).map(Number);
  let m = n.reduce((a, b) => a + b, 0) / n.length;
  // Feet, whether labeled or not: no coffee grows above about 3,000 m.
  if (/\b(ft|feet|foot)\b|\d\s*['’]/.test(s) || (m > 3000 && m <= 10000)) m *= 0.3048;
  m = Math.round(m);
  return m >= 200 && m <= 3000 ? m : null;
}

const MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };
function roastDate(iso, text) {
  const now = Date.now();
  const ok = (y, m, d) => {
    if (!(m >= 1 && m <= 12 && d >= 1 && d <= 31)) return "";
    const t = Date.UTC(y, m - 1, d);
    if (new Date(t).getUTCDate() !== d) return "";
    if (t > now + 2 * 86400000 || t < now - 400 * 86400000) return "";
    return `${y}-${String(m).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
  };
  const noYear = (m, d) => {
    const y = new Date().getUTCFullYear();
    return Date.UTC(y, m - 1, d) > now + 2 * 86400000 ? ok(y - 1, m, d) : ok(y, m, d);
  };
  const fullYear = (y) => (y < 100 ? 2000 + y : y);

  let mm = String(iso || "").match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (mm) {
    const r = ok(+mm[1], +mm[2], +mm[3]);
    if (r) return r;
  }
  const s = String(text || "").toLowerCase();
  if (!s) return "";
  if ((mm = s.match(/(\d{4})[./-](\d{1,2})[./-](\d{1,2})/))) return ok(+mm[1], +mm[2], +mm[3]);
  if ((mm = s.match(/(\d{1,2})[./-](\d{1,2})[./-](\d{2,4})/))) {
    const a = +mm[1], b = +mm[2], y = fullYear(+mm[3]);
    return a > 12 ? ok(y, b, a) : ok(y, a, b); // US month/day unless the first number can't be a month
  }
  if ((mm = s.match(/([a-z]{3})[a-z]*\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s*(\d{2,4})?/)) && MONTHS[mm[1]]) {
    return mm[3] ? ok(fullYear(+mm[3]), MONTHS[mm[1]], +mm[2]) : noYear(MONTHS[mm[1]], +mm[2]);
  }
  if ((mm = s.match(/(\d{1,2})(?:st|nd|rd|th)?\s+([a-z]{3})[a-z]*\.?,?\s*(\d{2,4})?/)) && MONTHS[mm[2]]) {
    return mm[3] ? ok(fullYear(+mm[3]), MONTHS[mm[2]], +mm[1]) : noYear(MONTHS[mm[2]], +mm[1]);
  }
  if ((mm = s.match(/(\d{1,2})[./-](\d{1,2})/))) {
    const a = +mm[1], b = +mm[2];
    return a > 12 ? noYear(b, a) : noYear(a, b);
  }
  return "";
}

// ----- URLs and pages -----

function safeUrl(v) {
  let s = String(v || "").trim();
  if (!s) return null;
  if (!/^https?:\/\//i.test(s)) {
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+(\/|$)/i.test(s)) return null;
    s = `https://${s}`;
  }
  try {
    const u = new URL(s);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    if (!/\.[a-z]{2,}$/i.test(u.hostname) || /^(localhost|\d+\.\d+\.\d+\.\d+)$/i.test(u.hostname)) return null;
    u.hash = "";
    return u;
  } catch {
    return null;
  }
}

function cleanDomain(v) {
  const s = String(v || "").trim().toLowerCase().replace(/^https?:\/\//, "").split(/[/?#]/)[0];
  return /^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/.test(s) ? s : "";
}

function cleanLink(url, website) {
  const u = safeUrl(url);
  if (u && u.pathname.replace(/\/+$/, "")) return { url: u.href, domain: u.hostname };
  return { url: "", domain: cleanDomain(website) || (u ? u.hostname : "") };
}

function cleanProductUrl(u) {
  const x = new URL(u.href || u);
  x.search = "";
  x.hash = "";
  return x.href;
}

async function fetchWithTimeout(href, accept, ms = 8000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), ms);
  try {
    return await fetch(href, {
      headers: { "user-agent": PAGE_UA, accept, "accept-language": "en-US,en;q=0.9" },
      redirect: "follow",
      signal: ctl.signal,
      cf: { cacheTtl: 3600 },
    });
  } finally {
    clearTimeout(t);
  }
}

function metaTags(html) {
  const out = {};
  for (const m of html.matchAll(/<meta\b[^>]*>/gi)) {
    const attrs = {};
    for (const a of m[0].matchAll(/([a-z:-]+)\s*=\s*("([^"]*)"|'([^']*)')/gi)) attrs[a[1].toLowerCase()] = a[3] ?? a[4] ?? "";
    const key = (attrs.property || attrs.name || "").toLowerCase();
    if (key && attrs.content && !out[key]) out[key] = decodeEntities(attrs.content).trim();
  }
  return out;
}

function jsonLdProducts(html) {
  const out = [];
  const walk = (o) => {
    if (!o || typeof o !== "object") return;
    if (Array.isArray(o)) return o.forEach(walk);
    const t = [].concat(o["@type"] || []);
    if (t.includes("Product")) out.push(o);
    if (o["@graph"]) walk(o["@graph"]);
  };
  for (const m of html.matchAll(/<script[^>]*application\/ld\+json[^>]*>([\s\S]*?)<\/script>/gi)) {
    try {
      walk(JSON.parse(m[1].trim()));
    } catch {}
  }
  return out;
}

function decodeEntities(s) {
  return String(s)
    .replace(/&nbsp;/g, " ").replace(/&quot;/g, '"').replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&#39;|&apos;|&rsquo;|&lsquo;/g, "'").replace(/&ldquo;|&rdquo;/g, '"').replace(/&deg;/g, "°")
    .replace(/&ndash;/g, "–").replace(/&mdash;/g, "—")
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&amp;/g, "&");
}

function htmlToText(html) {
  return decodeEntities(
    String(html)
      .replace(/<(script|style|noscript|svg|template|iframe)\b[\s\S]*?<\/\1>/gi, " ")
      .replace(/<br\s*\/?>|<\/(p|div|li|h[1-6]|tr|dd|dt|section)>/gi, "\n")
      .replace(/<[^>]+>/g, " ")
  )
    .replace(/[ \t\f\r\v]+/g, " ")
    .replace(/ *\n\s*/g, "\n")
    .trim();
}

function isCapError(err) {
  return /4006|daily free allocation|neurons/i.test(String((err && err.message) || err));
}

function capError() {
  const e = httpError(429, CAP_MESSAGE);
  e.code = "cap";
  return e;
}

// ---------- Second opinion on a brew ----------
//
// POST /api/advice { bean, brew, taste, rating, notes, patterns } -> { text }
// One short text reply from Workers AI. It answers from general brewing knowledge,
// so the app labels it as a suggestion.

const ADVICE_MODELS = ["@cf/meta/llama-3.1-8b-instruct-fp8-fast", "@cf/google/gemma-3-12b-it"];

async function brewAdvice(body, env) {
  if (!env.AI) throw httpError(500, "The second opinion isn't set up yet: add the AI binding to wrangler.jsonc.");
  const bean = body.bean && typeof body.bean === "object" ? body.bean : {};
  const brew = body.brew && typeof body.brew === "object" ? body.brew : {};
  const n = (v) => (typeof v === "number" && isFinite(v) ? v : null);
  const line = (label, v) => (v === "" || v == null ? "" : `${label}: ${v}`);
  const mmssW = (s) => (n(s) == null ? "" : `${Math.floor(s / 60)}:${String(Math.round(s % 60)).padStart(2, "0")}`);
  const facts = [
    line("Coffee", [str(bean.beans), str(bean.roaster)].filter(Boolean).join(", ")),
    line("Roast", str(bean.roastType, 30)),
    line("Process", str(bean.process, 60)),
    line("Origin", [str(bean.origin, 60), str(bean.region, 60)].filter(Boolean).join(", ")),
    line("Variety", str(bean.variety, 80)),
    line("Elevation", n(bean.elevation) != null ? `${Math.round(bean.elevation)} masl` : ""),
    bean.decaf === true ? "Decaf: yes" : "",
    line("Days off roast", n(bean.daysOffRoast)),
    line("Dose", n(brew.dose) != null ? `${brew.dose} g` : ""),
    line("Water", n(brew.waterG) != null ? `${brew.waterG} g` : ""),
    line("Ratio", n(brew.ratio) != null ? `1:${brew.ratio}` : ""),
    line("Water temperature", n(brew.tempF) != null ? `${Math.round(brew.tempF)} F` : ""),
    line("Grind setting", [str(brew.grind, 30), str(brew.grinder, 60) && `on ${str(brew.grinder, 60)}`].filter(Boolean).join(" ")),
    line("Bloom", [n(brew.bloomG) != null && `${brew.bloomG} g`, n(brew.bloomS) != null && `${brew.bloomS} s`].filter(Boolean).join(", ")),
    line("Pours", n(brew.pours)),
    line("Total brew time", mmssW(brew.timeS)),
    line("Brewer", str(brew.brewer, 60)),
    line("Filter", str(brew.filter, 60)),
    line("Water type", str(brew.waterType, 60)),
    line("Method", str(brew.method, 120)),
    line("How it tasted", str(body.taste, 60)),
    line("Rating", n(body.rating) != null ? `${body.rating}/10` : ""),
    line("Their tasting notes", str(body.notes, 300)),
  ].filter(Boolean);
  const patterns = (Array.isArray(body.patterns) ? body.patterns : []).map((p) => str(p, 240)).filter(Boolean).slice(0, 4);
  if (facts.length < 3) throw httpError(400, "There isn't enough about this brew to go on.");

  const system = "You are an experienced pour-over coffee brewer giving a second opinion. From the beans, the recipe and how the cup tasted, say in two or three short sentences what most likely went wrong and the first one or two changes to make next time. Tailor it to this kind of bean: its roast, process and freshness. If the cup was balanced and rated well, say what to keep. Talk about grind only as finer or coarser, never as a number. Plain text only: no lists, no headings, no preamble.";
  const user = `${facts.join("\n")}${patterns.length ? `\n\nPatterns from this person's own brews of similar beans:\n- ${patterns.join("\n- ")}` : ""}`;

  for (const model of ADVICE_MODELS) {
    try {
      const raw = await env.AI.run(model, { messages: [{ role: "system", content: system }, { role: "user", content: user }], max_tokens: 220, temperature: 0.3 });
      const t = modelText(raw);
      const text = String(typeof t === "string" ? t : "").replace(/[*_#`]+/g, "").replace(/\s+/g, " ").trim().slice(0, 700);
      if (text.length >= 20) return { text };
    } catch (err) {
      if (isCapError(err)) throw httpError(429, "The free AI allowance is used up for today. It resets at 00:00 UTC (8 p.m. in New York).");
      console.log(`advice: ${model} failed: ${err && err.message}`);
    }
  }
  throw httpError(502, "Couldn't get a second opinion just now. Try again.");
}

// ---------- Sharing ----------
//
// POST /api/share         { kind: "brew", brewId } | { kind: "bags" }  -> { id, url }
// GET  /api/shares        -> { shares: [{ id, kind, title, sub, createdAt, url }] }
// POST /api/share/delete  { id }                                      -> { ok }
// GET  /s/<id>            public, read-only page (no sign-in)
//
// A brew link is a snapshot taken when it's shared: the bag, rating, taste and recipe,
// never the tasting notes, the advice or the owner's email. The bag list link is live:
// it reads the owner's current active bags each time it's opened.

const MAX_SHARES = 200;
const SHARE_ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function shareId() {
  const b = crypto.getRandomValues(new Uint8Array(12));
  return [...b].map((x) => SHARE_ALPHABET[x % SHARE_ALPHABET.length]).join("");
}

async function shareList(env, email) {
  return (await env.BREWLOG.get(`shares:${email}`, "json")) || [];
}

async function createShare(body, email, env, url) {
  const kind = body.kind === "bags" ? "bags" : body.kind === "brew" ? "brew" : null;
  if (!kind) throw httpError(400, "Nothing to share");
  const list = await shareList(env, email);
  const link = (id) => `${url.origin}/s/${id}`;

  if (kind === "bags") {
    const have = list.find((s) => s.kind === "bags");
    if (have) return { id: have.id, url: link(have.id) };
    const id = shareId();
    await env.BREWLOG.put(`share:${id}`, JSON.stringify({ kind, owner: email, createdAt: Date.now() }));
    list.unshift({ id, kind, title: "My bags", sub: "live · active bags", createdAt: Date.now() });
    await env.BREWLOG.put(`shares:${email}`, JSON.stringify(list.slice(0, MAX_SHARES)));
    return { id, url: link(id) };
  }

  const brewId = String(body.brewId || "");
  const have = list.find((s) => s.kind === "brew" && s.brewId === brewId);
  if (have) return { id: have.id, url: link(have.id) };
  if (list.length >= MAX_SHARES) throw httpError(400, "That's a lot of shared links. Turn some off in Settings first.");

  const blob = (await env.BREWLOG.get(`user:${email}`, "json")) || { records: {} };
  const recs = blob.records || {};
  const b = recs[brewId];
  if (!b || b.type !== "brew" || b.deleted) throw httpError(404, "That brew hasn't synced yet. Try again in a moment.");
  const g = recs[b.bagId] && !recs[b.bagId].deleted ? recs[b.bagId] : null;
  const dd = g ? daysOffRoast(g, b.date) : null;
  const pick = (o, keys) => Object.fromEntries(keys.filter((k) => o && o[k] != null && o[k] !== "").map((k) => [k, o[k]]));
  const snap = {
    kind, createdAt: Date.now(), owner: email, brewId,
    unit: (recs.settings && recs.settings.tempUnit) === "C" ? "C" : "F",
    bag: g ? { ...pick(g, ["beans", "roaster", "roastType", "origin", "region", "process", "variety", "producer", "elevation", "decaf"]), days: dd ? dd.adjusted : null } : null,
    brew: pick(b, ["date", "rating", "taste", "grind", "grinder", "dose", "waterG", "tempF", "waterType", "brewer", "filter", "bloomG", "bloomS", "pours", "timeS", "method"]),
  };
  const id = shareId();
  await env.BREWLOG.put(`share:${id}`, JSON.stringify(snap));
  const title = [g ? g.beans || "Untitled beans" : "A brew", isFinite(b.rating) && b.rating != null ? `${b.rating}/10` : ""].filter(Boolean).join(" · ");
  list.unshift({ id, kind, brewId, title, sub: `brew from ${fmtDay(b.date)}`, createdAt: Date.now() });
  await env.BREWLOG.put(`shares:${email}`, JSON.stringify(list));
  return { id, url: link(id) };
}

async function deleteShare(body, email, env) {
  const id = String(body.id || "");
  const list = await shareList(env, email);
  const i = list.findIndex((s) => s.id === id);
  if (i < 0) return { ok: true };
  const s = await env.BREWLOG.get(`share:${id}`, "json");
  if (s && s.owner === email) await env.BREWLOG.delete(`share:${id}`);
  list.splice(i, 1);
  await env.BREWLOG.put(`shares:${email}`, JSON.stringify(list));
  return { ok: true };
}

// ----- dates (the owner is in New York, so "today" is New York's) -----
function nyToday() {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "America/New_York", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
}
function dayN(s) {
  if (!s || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return NaN;
  const [y, m, d] = s.split("-").map(Number);
  return Date.UTC(y, m - 1, d) / 864e5;
}
function fmtDay(s, withYear) {
  if (!s || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return "";
  const [y, m, d] = s.split("-").map(Number);
  const opts = { month: "short", day: "numeric", timeZone: "UTC" };
  if (withYear || y !== Number(nyToday().slice(0, 4))) opts.year = "numeric";
  return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString("en-US", opts);
}
function daysOffRoast(bag, dateStr) {
  const r = dayN(bag.roastDate), t = dayN(dateStr || nyToday());
  if (isNaN(r) || isNaN(t)) return null;
  let frozen = 0;
  for (const f of bag.freezes || []) {
    const s = Math.max(dayN(f.start), r), e = Math.min(f.end ? dayN(f.end) : t, t);
    if (!isNaN(s) && !isNaN(e) && e > s) frozen += e - s;
  }
  return { total: t - r, frozen, adjusted: Math.max(0, t - r - frozen) };
}
const isFrozenBag = (g) => { const f = (g.freezes || []).at(-1); return !!(f && f.start && !f.end); };

// ----- the public pages -----
const H = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const mmss = (s) => (Number.isFinite(s) ? `${Math.floor(s / 60)}:${String(Math.round(s % 60)).padStart(2, "0")}` : "");
const rnd = (v, d = 0) => Math.round(v * 10 ** d) / 10 ** d;
function originOf(g) {
  if (!g) return "";
  const place = [g.origin, g.region].filter(Boolean).join(", ");
  return [place, g.process, g.variety, g.producer, Number.isFinite(g.elevation) ? `${Math.round(g.elevation).toLocaleString("en-US")} masl` : "", g.decaf ? "Decaf" : ""].filter(Boolean).join(" · ");
}
function tasteWords(t) {
  if (!t) return "";
  const xs = t.x < -0.6 ? "Very sour" : t.x < -0.25 ? "Sour" : t.x > 0.6 ? "Very bitter" : t.x > 0.25 ? "Bitter" : "";
  const ys = t.y < -0.6 ? "very weak" : t.y < -0.25 ? "weak" : t.y > 0.6 ? "very strong" : t.y > 0.25 ? "strong" : "";
  if (!xs && !ys) return "Balanced";
  if (!xs) return ys[0].toUpperCase() + ys.slice(1);
  return ys ? `${xs} and ${ys}` : xs;
}
const RATE = [null, ["#E2E8F0", "#475569"], ["#E5E3D9", "#49515D"], ["#E8DFC3", "#4B4D52"], ["#EADAAC", "#4D4946"], ["#EDD695", "#4F453A"],
  ["#F0D17F", "#52422F"], ["#F3CD68", "#543E23"], ["#F5C851", "#563A17"], ["#F8C43B", "#58360C"], ["#FBBF24", "#5A3200"]];

const PAGE_CSS = `
*{box-sizing:border-box}html,body{margin:0}
body{background:#EDF1F5;color:#14161F;font:400 15px/1.5 "Archivo",system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased;font-variant-numeric:tabular-nums}
main{max-width:560px;margin:0 auto;padding:18px 16px 40px}
.brand{display:flex;align-items:center;gap:8px;font-weight:700;font-size:15px;letter-spacing:-.02em;color:#334155;margin-bottom:14px}
.brand svg{width:22px;height:22px}
h1{margin:0 0 4px;font-size:26px;font-weight:750;font-stretch:125%;letter-spacing:-.035em}
.lede{margin:0 0 14px;font-size:13px;color:#64748B}
.bag{position:relative;overflow:hidden;border-radius:12px;padding:14px 16px 18px;color:#fff;background:linear-gradient(135deg,#1E3A8A,#2563EB);
  clip-path:polygon(0 0,100% 0,100% calc(100% - 22px),calc(100% - 22px) 100%,0 100%)}
.bag::after{content:"";position:absolute;inset:3px;border:1px solid rgba(255,255,255,.32);border-radius:10px;pointer-events:none;
  clip-path:polygon(0 0,100% 0,100% calc(100% - 20px),calc(100% - 20px) 100%,0 100%)}
.nm{font-size:19px;font-weight:750;font-stretch:112%;letter-spacing:-.02em;line-height:1.25}
.rs{font-size:11px;font-weight:750;letter-spacing:.08em;text-transform:uppercase;font-stretch:112%}
.bag .sub,.bag .ln{color:#DCE6FF}
.sub{font-size:12.5px;color:#64748B}
.ln{font-size:13px;color:#64748B;margin-top:5px;line-height:1.45}
.chips{display:flex;flex-wrap:wrap;gap:5px;margin-top:8px}
.ch{font-size:12px;font-weight:600;padding:2px 8px;border-radius:999px;background:#DBEAFE;color:#1D4ED8;white-space:nowrap;max-width:100%;overflow:hidden;text-overflow:ellipsis}
.bag .ch{background:#fff;color:#1E3A8A}
.ch.fz,.bag .ch.fz{background:#6FA8FF;color:#101B3F}
.score{display:flex;align-items:center;gap:12px;margin-top:12px}
.rb{display:grid;place-items:center;min-width:52px;height:52px;padding:0 8px;border-radius:14px;font-size:30px;font-weight:600}
.score span{font-weight:600}
.card{background:#fff;border:1px solid #D5DCE6;border-radius:12px;margin-top:14px;overflow:hidden}
.ch2{display:flex;align-items:center;gap:8px;padding:8px 14px;background:#F6F8FB;border-bottom:1px solid #E2E8F0;font-size:12.5px;font-weight:650;letter-spacing:.03em;color:#334155}
.ch2 i{width:22px;height:22px;border-radius:6px;display:grid;place-items:center;background:#DBEAFE;color:#2563EB;font-style:normal}
dl{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 14px;margin:0;padding:4px 14px 10px}
dl div{display:flex;align-items:baseline;gap:8px;border-bottom:1px solid #EDEFF4;padding:7px 0;min-width:0}
dt{font-size:12.5px;color:#64748B;flex:none;width:64px}dd{margin:0;font-size:14.5px;font-weight:500;min-width:0}
.grp{background:#fff;border:1px solid #D5DCE6;border-radius:12px;overflow:hidden;box-shadow:inset 5px 0 0 0 #1E3A8A}
.row{padding:10px 12px 10px 17px}.row+.row{border-top:1px solid #E7EBF1}
.top{display:flex;gap:8px;align-items:flex-start}.top>div:first-child{flex:1;min-width:0}
.top .chips{margin-top:2px;flex-direction:column;align-items:flex-end;flex:0 1 auto;min-width:0;max-width:45%}
.top>div:first-child .nm,.top>div:first-child .sub{overflow-wrap:anywhere}
.nt{margin-top:6px;padding-left:9px;border-left:3px solid #E8912A;font-size:13px;font-style:italic}
.bag .nt{border-left-color:#F0A94A}
.now{margin-bottom:8px}
.foot{margin-top:22px;text-align:center;font-size:12px;color:#94A3B8}
.empty{padding:40px 10px;text-align:center;color:#64748B}
@media (prefers-color-scheme:dark){
  body{background:#04070D;color:#E8EAF2}.brand{color:#CBD5E1}
  .bag{background:linear-gradient(135deg,#0B1222,#1E3A8A)}.bag .sub,.bag .ln{color:#BFCBF5}.bag::after{border-color:rgba(255,255,255,.5)}
  .card,.grp{background:#070A11;border-color:#26324A}.grp{box-shadow:inset 5px 0 0 0 #2B4BB8}
  .ch2{background:#0B101A;border-color:#1A2333;color:#CBD5E1}.ch2 i{background:#172554;color:#60A5FA}
  dl div{border-color:#1A2333}.row+.row{border-color:#1E293B}
  .ch{background:#172554;color:#93C5FD}
}`;
const LOGO = `<svg viewBox="0 0 512 512" aria-hidden="true"><rect width="512" height="512" rx="116" fill="#14161F"/><rect x="128" y="120" width="256" height="28" rx="14" fill="#fff"/><path d="M148 160 H364 L282 292 H230 Z" fill="#fff"/><path d="M256 332 L281.9 356.2 A38 38 0 1 1 230.1 356.2 Z" fill="#E8A21C"/></svg>`;

function pageShell(title, body, status = 200) {
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>${H(title)} · Dialed</title><meta property="og:title" content="${H(title)}">
<link rel="icon" href="/icon.svg" type="image/svg+xml">
<link href="https://fonts.googleapis.com/css2?family=Archivo:wdth,wght@62..125,100..900&display=swap" rel="stylesheet">
<style>${PAGE_CSS}</style></head><body><main><div class="brand">${LOGO}Dialed</div>${body}
<p class="foot">Shared from Dialed, a pour-over brew log</p></main></body></html>`;
  return new Response(html, { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" } });
}

async function renderShare(id, env) {
  const s = /^[A-Za-z0-9]{6,32}$/.test(id) ? await env.BREWLOG.get(`share:${id}`, "json") : null;
  if (!s) return pageShell("Link turned off", `<div class="empty"><h1>This link isn't available</h1><p>It may have been turned off by the person who shared it.</p></div>`, 404);
  return s.kind === "bags" ? renderBags(s, env) : renderBrew(s);
}

function renderBrew(s) {
  const g = s.bag, b = s.brew || {};
  const temp = Number.isFinite(b.tempF) ? (s.unit === "C" ? `${rnd(((b.tempF - 32) * 5) / 9 * 2) / 2}°C` : `${rnd(b.tempF, 1)}°F`) : "";
  const ratio = b.dose > 0 && b.waterG > 0 ? `1:${rnd(b.waterG / b.dose, 1)}` : "";
  const fact = (k, v) => (v === "" || v == null ? "" : `<div><dt>${H(k)}</dt><dd>${H(v)}</dd></div>`);
  const r = Number.isFinite(b.rating) ? Math.round(b.rating) : null;
  const col = r && RATE[r] ? RATE[r] : ["#E2E8F0", "#94A3B8"];
  const name = g ? g.beans || "Untitled beans" : "A brew";
  const chips = [g && g.days != null ? `${g.days} day${g.days === 1 ? "" : "s"} off roast` : "", g && g.roastType ? `${String(g.roastType).toLowerCase()} roast` : ""].filter(Boolean);
  const body = `
    <h1>How I brewed it</h1><p class="lede">${H(fmtDay(b.date, true))}</p>
    <section class="bag">
      <div class="nm">${H(name)}</div>
      ${g && g.roaster ? `<div class="rs" style="color:#BFCBF5">${H(g.roaster)}</div>` : ""}
      ${chips.length ? `<div class="chips">${chips.map((c) => `<span class="ch">${H(c)}</span>`).join("")}</div>` : ""}
      ${originOf(g) ? `<div class="ln">${H(originOf(g))}</div>` : ""}
      <div class="score"><span class="rb" style="background:${col[0]};color:${col[1]}">${r ?? "–"}</span>${r ? `<small style="color:#BFCBF5;font-weight:500">/10</small>` : ""}<span>${H(tasteWords(b.taste) || "")}</span></div>
    </section>
    <section class="card"><div class="ch2"><i><svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9 3h6M10 3v6l-5 9a2 2 0 0 0 1.8 3h10.4A2 2 0 0 0 19 18l-5-9V3M7.5 14h9"/></svg></i>Recipe</div><dl>
      ${fact("grind", [b.grind, b.grinder && `on ${b.grinder}`].filter(Boolean).join(" "))}
      ${fact("coffee", Number.isFinite(b.dose) ? `${b.dose} g` : "")}
      ${fact("water", Number.isFinite(b.waterG) ? `${b.waterG} g` : "")}
      ${fact("ratio", ratio)}
      ${fact("temp", temp)}
      ${fact("bloom", [Number.isFinite(b.bloomG) && `${b.bloomG} g`, Number.isFinite(b.bloomS) && `${b.bloomS} s`].filter(Boolean).join(", "))}
      ${fact("pours", b.pours)}
      ${fact("brew time", mmss(b.timeS))}
      ${fact("brewer", b.brewer)}
      ${fact("filter", b.filter)}
      ${fact("water type", b.waterType)}
      ${fact("method", b.method)}
    </dl></section>`;
  return pageShell(`${name}${r ? ` · ${r}/10` : ""}`, body);
}

async function renderBags(s, env) {
  const blob = (await env.BREWLOG.get(`user:${s.owner}`, "json")) || { records: {} };
  const recs = Object.values(blob.records || {});
  const brews = recs.filter((r) => r.type === "brew" && !r.deleted)
    .sort((a, b) => String(b.date || "").localeCompare(String(a.date || "")) || (b.createdAt || 0) - (a.createdAt || 0));
  const last = {};
  brews.forEach((x) => { if (!(x.bagId in last)) last[x.bagId] = x; });
  const order = (g) => { const l = last[g.id]; return l ? `${l.date || ""}|${String(l.createdAt || 0).padStart(15, "0")}` : ""; };
  const bags = recs.filter((r) => r.type === "bag" && !r.deleted && !r.finished)
    .sort((x, y) => order(y).localeCompare(order(x)) || String(y.roastDate || "").localeCompare(String(x.roastDate || "")));
  const nowId = brews[0] && bags.some((g) => g.id === brews[0].bagId) ? brews[0].bagId : null;

  const row = (g) => {
    const dd = daysOffRoast(g);
    const chips = [dd ? `<span class="ch">${dd.adjusted} day${dd.adjusted === 1 ? "" : "s"} off roast</span>` : "",
      isFrozenBag(g) ? `<span class="ch fz">Frozen since ${H(fmtDay(g.freezes.at(-1).start))}</span>` : ""].join("");
    const sub = [g.roaster ? `<span class="rs">${H(g.roaster)}</span>` : "", g.roastDate ? `<span style="white-space:nowrap">roasted ${H(fmtDay(g.roastDate))}</span>` : ""].filter(Boolean).join(" · ");
    return `<div class="row"><div class="top"><div><div class="nm" style="font-size:16px">${H(g.beans || "Untitled beans")}</div>${sub ? `<div class="sub">${sub}</div>` : ""}</div>
      ${chips ? `<div class="chips">${chips}</div>` : ""}</div>
      ${originOf(g) ? `<div class="ln">${H(originOf(g))}</div>` : ""}${g.notes ? `<div class="nt">${H(g.notes)}</div>` : ""}</div>`;
  };
  const now = bags.find((g) => g.id === nowId);
  const rest = bags.filter((g) => g !== now);
  const body = `<h1>On the shelf</h1><p class="lede">${bags.length} bag${bags.length === 1 ? "" : "s"} open right now</p>
    ${now ? `<section class="bag now">${row(now).replace('class="row"', 'class="row" style="padding:0"')}</section>` : ""}
    ${rest.length ? `<section class="grp">${rest.map(row).join("")}</section>` : ""}
    ${bags.length ? "" : `<div class="empty">No bags open right now.</div>`}`;
  return pageShell("On the shelf", body);
}

// ---------- Sign-up alerts ----------

async function noteSignIn(email, payload, env) {
  try {
    const seenKey = `seen:${email}`;
    if (await env.BREWLOG.get(seenKey)) return;
    // Someone who already has saved data isn't new; they just predate these alerts.
    const existing = await env.BREWLOG.get(`user:${email}`);
    await env.BREWLOG.put(seenKey, JSON.stringify({ at: Date.now(), name: payload.name || "" }));
    if (existing) return;
    await sendSignupAlert(email, payload.name || "", env);
  } catch (err) {
    console.log(`sign-up alert failed: ${err && err.message}`);
  }
}

async function sendSignupAlert(email, name, env) {
  if (!env.RESEND_API_KEY || !env.ALERT_EMAIL) return;
  const when = new Date().toLocaleString("en-US", {
    timeZone: "America/New_York", month: "short", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit",
  });
  const who = name ? `${name} (${email})` : email;
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { authorization: `Bearer ${env.RESEND_API_KEY}`, "content-type": "application/json" },
    body: JSON.stringify({
      from: "Dialed <onboarding@resend.dev>",
      to: [env.ALERT_EMAIL],
      subject: `New Dialed sign-up: ${email}`,
      text: `${who} signed in to Dialed for the first time on ${when} (New York time).`,
    }),
  });
  if (!res.ok) console.log(`sign-up alert: Resend said ${res.status} ${await res.text()}`);
}

// ---------- Identity (session cookie, issued after Google Sign-In) ----------

async function identify(request, env, url) {
  // Local development only: `wrangler dev` with DEV_EMAIL set in .dev.vars
  if (env.DEV_EMAIL && (url.hostname === "localhost" || url.hostname === "127.0.0.1")) {
    return env.DEV_EMAIL.toLowerCase();
  }

  const token = cookie(request, SESSION_COOKIE);
  if (!token) throw httpError(401, "Sign in required");

  const sess = await env.BREWLOG.get(`sess:${token}`, "json");
  if (!sess || !sess.email) throw httpError(401, "Sign in required");

  // Slide the expiry for active users, but only about once a week so this
  // doesn't cost a KV write on every sync.
  if (Date.now() - (sess.at || 0) > SESSION_REFRESH_AFTER) {
    await env.BREWLOG.put(`sess:${token}`, JSON.stringify({ email: sess.email, at: Date.now() }), {
      expirationTtl: SESSION_TTL,
    });
  }

  return String(sess.email).toLowerCase();
}

function newToken() {
  const b = crypto.getRandomValues(new Uint8Array(32));
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

function sessionCookie(value, maxAge) {
  return `${SESSION_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}

function cookie(request, name) {
  const raw = request.headers.get("cookie") || "";
  const m = raw.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
  return m ? m[1] : null;
}

// ---------- Google ID token verification ----------

let certCache = { at: 0, keys: [] };

async function getCerts(force = false) {
  if (!force && certCache.keys.length && Date.now() - certCache.at < 3600_000) return certCache.keys;
  const res = await fetch(GOOGLE_CERTS);
  if (!res.ok) throw httpError(500, "Couldn't load Google signing keys");
  const data = await res.json();
  certCache = { at: Date.now(), keys: data.keys || [] };
  return certCache.keys;
}

async function verifyGoogleToken(token, env) {
  const parts = token.split(".");
  if (parts.length !== 3) throw httpError(401, "Invalid token");
  const [h, p, s] = parts;

  let header, payload;
  try {
    header = JSON.parse(b64urlText(h));
    payload = JSON.parse(b64urlText(p));
  } catch {
    throw httpError(401, "Invalid token");
  }
  if (header.alg !== "RS256") throw httpError(401, "Unexpected token algorithm");

  let keys = await getCerts();
  let jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) {
    keys = await getCerts(true); // Google rotates keys; refetch once before giving up
    jwk = keys.find((k) => k.kid === header.kid);
  }
  if (!jwk) throw httpError(401, "Unknown signing key");

  const key = await crypto.subtle.importKey(
    "jwk",
    { kty: jwk.kty, n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const ok = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    b64urlBytes(s),
    new TextEncoder().encode(`${h}.${p}`)
  );
  if (!ok) throw httpError(401, "Invalid token signature");

  const now = Math.floor(Date.now() / 1000);
  if (payload.exp && payload.exp < now - 60) throw httpError(401, "Token expired");
  if (!GOOGLE_ISSUERS.has(payload.iss)) throw httpError(401, "Token from an unexpected issuer");
  if (payload.aud !== env.GOOGLE_CLIENT_ID) throw httpError(401, "Token is for a different app");

  return payload;
}

// ---------- Helpers ----------

async function readJson(request) {
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) throw httpError(413, "Upload too large");
  try {
    return JSON.parse(text || "{}");
  } catch {
    throw httpError(400, "Invalid JSON");
  }
}

function b64urlBytes(str) {
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlText(str) {
  return new TextDecoder().decode(b64urlBytes(str));
}

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...extraHeaders },
  });
}

function httpError(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}
