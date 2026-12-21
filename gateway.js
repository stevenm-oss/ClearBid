"use strict";
// ClearBid gateway: runs one ClearBid per company behind a single address, and is the master control for them.
// - /c/<company>/...      the company's own app (also remembered with a cookie so plain /app works afterwards)
// - /join/<code>          invite signup (free tester or paid)
// - /plan                 a company owner's plan, add-ons and billing
// - /master/api/*         your control panel (Bearer PLATFORM_TOKEN)
// - /platform/stripe-webhook   Stripe tells us about payments
// No company shares a database, files or secrets with another: each one is its own server.js process with its own folder.
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");
const { DatabaseSync } = require("node:sqlite");

const PORT = Number(process.env.PORT || 4242);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const BASE_URL = (process.env.BASE_URL || `http://localhost:${PORT}`).replace(/\/$/, "");
const PLATFORM_TOKEN = (process.env.PLATFORM_TOKEN || "").trim();
const PSK = (process.env.PLATFORM_STRIPE_KEY || "").trim();
const PWH = (process.env.PLATFORM_STRIPE_WEBHOOK_SECRET || "").trim();
const STRIPE_API = process.env.STRIPE_API_BASE || "https://api.stripe.com";
const RESEND_API = process.env.RESEND_API_BASE || "https://api.resend.com";
const RESEND_API_KEY = (process.env.RESEND_API_KEY || "").trim();
const EMAIL_FROM = process.env.EMAIL_FROM || "ClearBid <onboarding@resend.dev>";
const MAX_AWAKE = Math.max(1, Number(process.env.MAX_AWAKE) || 8);
const IDLE_MIN = process.env.IDLE_MINUTES === undefined ? 30 : Number(process.env.IDLE_MINUTES);
const CHILD_ENTRY = process.env.CHILD_ENTRY || path.join(__dirname, "server.js");
const CHILD_PORT_BASE = Number(process.env.CHILD_PORT_BASE) || 20000;
fs.mkdirSync(path.join(DATA_DIR, "companies"), { recursive: true });

const nowISO = () => new Date().toISOString();
const sha = (v) => crypto.createHash("sha256").update(String(v)).digest();
const safeEqual = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const rid = (n = 10) => { const al = "abcdefghjkmnpqrstuvwxyz23456789"; let o = ""; const b = crypto.randomBytes(n); for (let i = 0; i < n; i++) o += al[b[i] % al.length]; return o; };

// ---------- secret key for stored company passwords (never leaves this disk) ----------
const KEY_FILE = path.join(DATA_DIR, "gateway.key");
if (!fs.existsSync(KEY_FILE)) fs.writeFileSync(KEY_FILE, crypto.randomBytes(32).toString("hex"), { mode: 0o600 });
const KEY = Buffer.from(fs.readFileSync(KEY_FILE, "utf8").trim(), "hex");
function enc(text) { const iv = crypto.randomBytes(12), c = crypto.createCipheriv("aes-256-gcm", KEY, iv); const e = Buffer.concat([c.update(String(text), "utf8"), c.final()]); return [iv, c.getAuthTag(), e].map((b) => b.toString("base64")).join("."); }
function dec(blob) { const [iv, tag, e] = String(blob).split(".").map((x) => Buffer.from(x, "base64")); const d = crypto.createDecipheriv("aes-256-gcm", KEY, iv); d.setAuthTag(tag); return Buffer.concat([d.update(e), d.final()]).toString("utf8"); }

// ---------- registry ----------
const db = new DatabaseSync(path.join(DATA_DIR, "gateway.db"));
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS companies (
    slug TEXT PRIMARY KEY, name TEXT NOT NULL, owner_name TEXT, owner_email TEXT, token_enc TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active', tier_manual TEXT NOT NULL DEFAULT 'tester', addons_manual TEXT NOT NULL DEFAULT '{}',
    trial_ends TEXT, created_at TEXT NOT NULL, last_seen TEXT, stripe_customer TEXT, past_due INTEGER NOT NULL DEFAULT 0,
    invite_code TEXT, notes TEXT NOT NULL DEFAULT '');
  CREATE TABLE IF NOT EXISTS invites (code TEXT PRIMARY KEY, kind TEXT NOT NULL, tier TEXT NOT NULL, label TEXT, max_uses INTEGER NOT NULL DEFAULT 1, uses INTEGER NOT NULL DEFAULT 0, trial_days INTEGER, expires_at TEXT, revoked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS subs (id TEXT PRIMARY KEY, slug TEXT NOT NULL, tier TEXT, addons TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS payments (id TEXT PRIMARY KEY, slug TEXT, amount_cents INTEGER NOT NULL, currency TEXT, description TEXT, status TEXT, source TEXT, at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, at TEXT NOT NULL);
`);

for (const col of ["remind7", "remind1", "remind0"]) { try { db.exec(`ALTER TABLE companies ADD COLUMN ${col} INTEGER NOT NULL DEFAULT 0`); } catch {} }

const DEFAULT_CONFIG = {
  tiers: [
    { id: "tester", name: "Tester", priceCents: 0, users: 1, trialDays: 30, maps: { on: false, cap: 0 }, texting: { on: false, cap: 0 }, planReading: { on: false, cap: 0 }, blurb: "Free trial: customers, estimates, invoices and scheduling." },
    { id: "starter", name: "Starter", priceCents: 3900, users: 2, maps: { on: false, cap: 0 }, texting: { on: false, cap: 0 }, planReading: { on: false, cap: 0 }, blurb: "Solo operators: estimates, invoices, online payments, scheduling, Books." },
    { id: "basic", name: "Basic", priceCents: 9900, users: 5, maps: { on: false, cap: 0 }, texting: { on: false, cap: 0 }, planReading: { on: false, cap: 0 }, blurb: "Small crews: everything in Starter with 5 logins." },
    { id: "pro", name: "Pro", priceCents: 17900, users: 10, maps: { on: true, cap: 500 }, texting: { on: false, cap: 0 }, planReading: { on: true, cap: 100 }, blurb: "Design-build and commercial: plan reading and satellite maps included." },
  ],
  addons: [
    { id: "maps", name: "Satellite maps", kind: "maps", amount: 500, priceCents: 1500, blurb: "500 map loads a month for satellite measuring and routes." },
    { id: "texting", name: "Texting", kind: "texting", amount: 300, priceCents: 1500, blurb: "300 texts a month." },
    { id: "plans", name: "Plan reading", kind: "planReading", amount: 100, priceCents: 1900, blurb: "100 plan sheets a month read by Claude." },
    { id: "users", name: "Extra login", kind: "users", amount: 1, priceCents: 1000, blurb: "One more team login (buy as many as you need)." },
  ],
  costs: { baseCents: 400, smsCents: 1.3, emailCents: 0.09, mapCents: 0.7, sheetCents: 2 },
};
function getConfig() { try { const r = db.prepare("SELECT v FROM settings WHERE k = 'config'").get(); if (r) return JSON.parse(r.v); } catch {} return JSON.parse(JSON.stringify(DEFAULT_CONFIG)); }
function setConfig(c) { db.prepare("INSERT INTO settings (k, v) VALUES ('config', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v").run(JSON.stringify(c)); }
const tierOf = (id) => getConfig().tiers.find((t) => t.id === id) || getConfig().tiers[0];

// ---------- what a company is entitled to ----------
const jparse = (s, d) => { try { return JSON.parse(s); } catch { return d; } };
function subsOf(slug) { return db.prepare("SELECT * FROM subs WHERE slug = ? ORDER BY created_at DESC").all(slug).map((s) => ({ ...s, addons: jparse(s.addons, {}) })); }
function grants(co) {
  const cfg = getConfig(), subs = subsOf(co.slug).filter((s) => s.status === "active");
  const tierSub = subs.find((s) => s.tier);
  const tierId = tierSub ? tierSub.tier : co.tier_manual;
  const tier = cfg.tiers.find((t) => t.id === tierId) || cfg.tiers[0];
  const addons = { ...jparse(co.addons_manual, {}) };
  for (const s of subs) for (const [k, q] of Object.entries(s.addons || {})) addons[k] = (addons[k] || 0) + Number(q || 0);
  let users = tier.users, maps = { ...tier.maps }, texting = { ...tier.texting }, planReading = { ...tier.planReading };
  for (const [id, q] of Object.entries(addons)) {
    const a = cfg.addons.find((x) => x.id === id); if (!a || !(q > 0)) continue;
    if (a.kind === "users") users += a.amount * q;
    if (a.kind === "maps") maps = { on: true, cap: (maps.cap || 0) + a.amount * q };
    if (a.kind === "texting") texting = { on: true, cap: (texting.cap || 0) + a.amount * q };
    if (a.kind === "planReading") planReading = { on: true, cap: (planReading.cap || 0) + a.amount * q };
  }
  let status;
  if (co.status === "pending" || co.status === "suspended" || co.status === "canceled") status = co.status;
  else if (tierSub || tier.id !== "tester") status = co.past_due ? "past_due" : "active";
  else status = co.trial_ends && co.trial_ends < nowISO() ? "expired" : "trial";
  const priceCents = (tierSub || co.tier_manual !== "tester" ? tier.priceCents : 0) + Object.entries(addons).reduce((n, [id, q]) => { const a = cfg.addons.find((x) => x.id === id); return n + (a ? a.priceCents * q : 0); }, 0);
  return { tier, tierId: tier.id, addons, users, maps, texting, planReading, status, priceCents, paidViaStripe: !!tierSub };
}
const blocked = (st) => ["suspended", "canceled", "expired", "pending"].includes(st);
function companyDir(slug) { return slug === "main" ? DATA_DIR : path.join(DATA_DIR, "companies", slug); }
function writeEnt(co) {
  if (co.slug === "main") return;
  const g = grants(co); const dir = companyDir(co.slug); fs.mkdirSync(dir, { recursive: true });
  const e = { managed: true, tier: g.tierId, tierName: g.tier.name, status: blocked(g.status) ? "suspended" : g.status, maxUsers: g.users, maps: g.maps, texting: g.texting, planReading: g.planReading, trialEnds: co.trial_ends || "", updatedAt: nowISO() };
  const f = path.join(dir, "entitlements.json"), tmp = f + ".tmp"; fs.writeFileSync(tmp, JSON.stringify(e)); fs.renameSync(tmp, f);
}
const getCo = (slug) => db.prepare("SELECT * FROM companies WHERE slug = ?").get(slug);
function allCos() { return db.prepare("SELECT * FROM companies ORDER BY created_at DESC").all(); }

// ---------- running each company's server ----------
const kids = new Map(); // slug -> { proc, port, ready, last }
let nextPort = CHILD_PORT_BASE;
const usedPort = () => new Set([...kids.values()].map((k) => k.port));
function pickPort() { const u = usedPort(); while (u.has(nextPort)) nextPort++; return nextPort++; }
function childEnv(co, port) {
  const env = { ...process.env, PORT: String(port) };
  for (const k of Object.keys(env)) if (k.startsWith("PLATFORM_") || k === "MAX_AWAKE" || k === "IDLE_MINUTES") delete env[k];
  env.CONNECT_REDIRECT_BASE = BASE_URL;
  if (co.slug !== "main") {
    env.DATA_DIR = companyDir(co.slug); env.ADMIN_TOKEN = dec(co.token_enc); env.BASE_URL = `${BASE_URL}/c/${co.slug}`;
    env.PAY_LINK_SECRET = crypto.createHmac("sha256", KEY).update("pay:" + co.slug).digest("hex");
    delete env.MAPS_ADDON; delete env.TWILIO_ACCOUNT_SID_OWN;
  }
  return env;
}
async function waitUp(port, ms = 25000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const ok = await new Promise((r) => { const q = http.get({ host: "127.0.0.1", port, path: "/health", timeout: 800 }, (res) => { res.resume(); r(res.statusCode === 200); }); q.on("error", () => r(false)); q.on("timeout", () => { q.destroy(); r(false); }); });
    if (ok) return true; await new Promise((r) => setTimeout(r, 150));
  }
  return false;
}
function stopKid(slug) { const k = kids.get(slug); if (!k) return; kids.delete(slug); try { k.proc.kill("SIGTERM"); } catch {} }
async function ensureKid(co) {
  let k = kids.get(co.slug);
  if (k) { k.last = Date.now(); return k.ready.then((ok) => (ok ? k : null)); }
  if (kids.size >= MAX_AWAKE) { // sleep the one that has been quiet longest
    const old = [...kids.entries()].sort((a, b) => a[1].last - b[1].last)[0]; if (old) stopKid(old[0]);
  }
  writeEnt(co);
  const port = pickPort();
  const proc = spawn(process.execPath, [CHILD_ENTRY], { env: childEnv(co, port), stdio: ["ignore", "inherit", "inherit"] });
  k = { proc, port, last: Date.now(), ready: null };
  k.ready = waitUp(port);
  kids.set(co.slug, k);
  proc.on("exit", () => { if (kids.get(co.slug) === k) kids.delete(co.slug); });
  const ok = await k.ready; if (!ok) { stopKid(co.slug); return null; }
  return k;
}
if (IDLE_MIN > 0) setInterval(() => { const now = Date.now(); for (const [slug, k] of kids) if (now - k.last > IDLE_MIN * 60000) stopKid(slug); }, 60000).unref();
const stopAll = () => { for (const slug of [...kids.keys()]) stopKid(slug); };
process.on("SIGTERM", () => { stopAll(); process.exit(0); });
process.on("SIGINT", () => { stopAll(); process.exit(0); });
process.on("exit", stopAll);

// make sure the legacy company (this service's own data) exists as "main"
function ensureMain() {
  if (getCo("main")) return;
  db.prepare("INSERT INTO companies (slug, name, owner_name, owner_email, token_enc, status, tier_manual, created_at) VALUES ('main', ?, '', '', ?, 'active', 'pro', ?)").run(process.env.MAIN_NAME || "Main company", enc(process.env.ADMIN_TOKEN || "unset"), nowISO());
}
ensureMain();

// ---------- reading a company's numbers without waking it ----------
const STATS_MS = process.env.STATS_CACHE_MS === undefined ? 45000 : Number(process.env.STATS_CACHE_MS);
const statCache = new Map();
function statsOf(slug) {
  const c = statCache.get(slug); if (c && Date.now() - c.at < STATS_MS) return c.v;
  const out = { staff: 0, staffActive: 0, customers: 0, invoices: 0, estimates: 0, usage: { sms: 0, email: 0, sheets: 0, maps: 0 }, lastStaffLogin: "" };
  const file = path.join(companyDir(slug), "platform.db");
  if (fs.existsSync(file)) {
    let d; try {
      d = new DatabaseSync(file, { readOnly: true });
      const month = nowISO().slice(0, 7);
      try { out.staff = d.prepare("SELECT COUNT(*) c FROM users WHERE active = 1").get().c; } catch {}
      try { const r = d.prepare("SELECT COUNT(DISTINCT user_id) c, MAX(created_at) m FROM sessions WHERE expires_at > ?").get(nowISO()); out.staffActive = r.c; out.lastStaffLogin = r.m || ""; } catch {}
      const ig = (k) => { try { const r = d.prepare("SELECT data FROM integrations WHERE kind = ?").get(k); return r ? JSON.parse(r.data) : {}; } catch { return {}; } };
      const u = ig("usage")[month] || {}; out.usage.sms = u.sms || 0; out.usage.email = u.email || 0; out.usage.sheets = u.sheets || 0; out.usage.maps = ((ig("maps").usage || {})[month]) || 0;
      try { const r = d.prepare("SELECT json FROM app_state WHERE id = 1").get(); if (r) { const s = JSON.parse(r.json); out.customers = (s.customers || []).length; out.invoices = (s.invoices || []).length; out.estimates = (s.estimates || []).length; } } catch {}
    } catch {} finally { try { d && d.close(); } catch {} }
  }
  statCache.set(slug, { at: Date.now(), v: out }); return out;
}

// ---------- tiny http helpers ----------
function send(res, status, body, headers = {}) {
  const isBuf = Buffer.isBuffer(body), isStr = typeof body === "string";
  res.writeHead(status, { "Content-Type": isBuf ? "application/octet-stream" : isStr ? "text/html; charset=utf-8" : "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers });
  res.end(isBuf || isStr ? body : JSON.stringify(body));
}
function readRaw(req, max = 1e6) { return new Promise((ok, bad) => { const ch = []; let n = 0; req.on("data", (d) => { n += d.length; if (n > max) { bad(Object.assign(new Error("too big"), { status: 413 })); req.destroy(); } else ch.push(d); }); req.on("end", () => ok(Buffer.concat(ch))); req.on("error", bad); }); }
async function readJSON(req) { const b = await readRaw(req); if (!b.length) return {}; try { return JSON.parse(b.toString("utf8")); } catch { throw Object.assign(new Error("bad json"), { status: 400 }); } }
const hits = new Map();
function limited(key, max, ms) { const now = Date.now(), a = (hits.get(key) || []).filter((t) => now - t < ms); a.push(now); hits.set(key, a); return a.length > max; }
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (!v.some((t) => now - t < 3600000)) hits.delete(k); }, 600000).unref();
const clientIp = (req) => (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress || "unknown";
const asset = (n) => path.join(__dirname, "public", n);
const page = (n) => { try { return fs.readFileSync(asset(n), "utf8"); } catch { try { return fs.readFileSync(path.join(__dirname, n), "utf8"); } catch { return "Not found"; } } };
const money = (c) => "$" + (c / 100).toFixed(2).replace(/\.00$/, "");
const SLUG_RESERVED = new Set(["main", "www", "api", "join", "plan", "app", "master", "platform", "c", "admin", "health", "static", "public", "estimate", "pay"]);
function slugify(name) { let s = String(name || "").toLowerCase().replace(/&/g, " and ").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 28); if (s.length < 3) s = (s + "-co").replace(/^-/, ""); return s; }
function uniqueSlug(name) { let base = slugify(name), s = base, i = 2; while (SLUG_RESERVED.has(s) || getCo(s)) s = `${base}-${i++}`.slice(0, 32); return s; }

// ---------- Stripe (your platform account) ----------
async function stripe(method, p, form) {
  if (!PSK) throw Object.assign(new Error("Billing isn't set up yet."), { status: 503 });
  const r = await fetch(`${STRIPE_API}${p}`, { method, headers: { Authorization: `Bearer ${PSK}`, "Content-Type": "application/x-www-form-urlencoded" }, body: form ? new URLSearchParams(form).toString() : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error((j && j.error && j.error.message) || "Stripe error"), { status: r.status });
  return j;
}
function lineItems(lines) { const f = {}; lines.forEach((l, i) => { f[`line_items[${i}][quantity]`] = String(l.qty || 1); f[`line_items[${i}][price_data][currency]`] = "usd"; f[`line_items[${i}][price_data][unit_amount]`] = String(l.cents); f[`line_items[${i}][price_data][recurring][interval]`] = "month"; f[`line_items[${i}][price_data][product_data][name]`] = l.name; }); return f; }
async function ensureCustomer(co) {
  if (co.stripe_customer) return co.stripe_customer;
  const c = await stripe("POST", "/v1/customers", { name: co.name, email: co.owner_email || "", "metadata[slug]": co.slug });
  db.prepare("UPDATE companies SET stripe_customer = ? WHERE slug = ?").run(c.id, co.slug); return c.id;
}
async function checkout(co, { tier, addon, qty }, back) {
  const cfg = getConfig(), lines = []; const meta = { "metadata[slug]": co.slug, "subscription_data[metadata][slug]": co.slug };
  if (tier) { const t = cfg.tiers.find((x) => x.id === tier && x.priceCents > 0); if (!t) throw Object.assign(new Error("That plan can't be bought."), { status: 400 }); lines.push({ name: `ClearBid ${t.name}`, cents: t.priceCents }); meta["metadata[tier]"] = t.id; meta["subscription_data[metadata][tier]"] = t.id; }
  else if (addon) { const a = cfg.addons.find((x) => x.id === addon); if (!a) throw Object.assign(new Error("Unknown add-on."), { status: 400 }); const q = Math.max(1, Math.min(a.kind === "users" ? 50 : 1, Number(qty) || 1)); lines.push({ name: `ClearBid ${a.name}`, cents: a.priceCents, qty: q }); meta["metadata[addon]"] = a.id; meta["metadata[qty]"] = String(q); meta["subscription_data[metadata][addon]"] = a.id; meta["subscription_data[metadata][qty]"] = String(q); }
  else throw Object.assign(new Error("Choose a plan or add-on."), { status: 400 });
  const customer = await ensureCustomer(co);
  return stripe("POST", "/v1/checkout/sessions", { mode: "subscription", customer, client_reference_id: co.slug, success_url: `${back}?paid=1`, cancel_url: `${back}?cancelled=1`, ...meta, ...lineItems(lines) });
}
function verifyStripe(raw, header) {
  if (!PWH) return false;
  const parts = Object.fromEntries(String(header || "").split(",").map((p) => p.split("=")).filter((p) => p.length === 2));
  if (!parts.t || !parts.v1 || Math.abs(Date.now() / 1000 - Number(parts.t)) > 300) return false;
  const want = crypto.createHmac("sha256", PWH).update(`${parts.t}.${raw.toString("utf8")}`).digest("hex");
  return parts.v1.length === want.length && crypto.timingSafeEqual(Buffer.from(parts.v1), Buffer.from(want));
}
async function handleStripeEvent(ev) {
  if (db.prepare("SELECT 1 FROM events WHERE id = ?").get(ev.id)) return;
  db.prepare("INSERT INTO events (id, at) VALUES (?, ?)").run(ev.id, nowISO());
  const o = (ev.data && ev.data.object) || {};
  if (ev.type === "checkout.session.completed" && o.mode === "subscription") {
    const slug = (o.metadata && o.metadata.slug) || o.client_reference_id, co = slug && getCo(slug); if (!co || !o.subscription) return;
    const m = o.metadata || {};
    if (m.tier) {
      for (const old of subsOf(slug).filter((s) => s.tier && s.status === "active" && s.id !== o.subscription)) { db.prepare("UPDATE subs SET status = 'replaced' WHERE id = ?").run(old.id); try { await stripe("DELETE", `/v1/subscriptions/${old.id}`); } catch (e) { console.error("couldn't cancel old plan", e.message); } }
      db.prepare("INSERT OR REPLACE INTO subs (id, slug, tier, addons, status, created_at) VALUES (?,?,?,?, 'active', ?)").run(o.subscription, slug, m.tier, "{}", nowISO());
    } else if (m.addon) db.prepare("INSERT OR REPLACE INTO subs (id, slug, tier, addons, status, created_at) VALUES (?,?,NULL,?, 'active', ?)").run(o.subscription, slug, JSON.stringify({ [m.addon]: Number(m.qty) || 1 }), nowISO());
    if (o.customer && !co.stripe_customer) db.prepare("UPDATE companies SET stripe_customer = ? WHERE slug = ?").run(o.customer, slug);
    db.prepare("UPDATE companies SET status = 'active', past_due = 0 WHERE slug = ? AND status IN ('pending','canceled')").run(slug);
    writeEnt(getCo(slug)); welcome(getCo(slug), true).catch(() => {});
  } else if (ev.type === "invoice.paid" || ev.type === "invoice.payment_succeeded") {
    const co = o.customer && db.prepare("SELECT * FROM companies WHERE stripe_customer = ?").get(o.customer);
    const desc = ((o.lines && o.lines.data) || []).map((l) => l.description).filter(Boolean).join("; ").slice(0, 200);
    db.prepare("INSERT OR IGNORE INTO payments (id, slug, amount_cents, currency, description, status, source, at) VALUES (?,?,?,?,?, 'paid', 'stripe', ?)").run(o.id, co ? co.slug : null, Number(o.amount_paid) || 0, o.currency || "usd", desc, nowISO());
    if (co && co.past_due) { db.prepare("UPDATE companies SET past_due = 0 WHERE slug = ?").run(co.slug); writeEnt(getCo(co.slug)); }
  } else if (ev.type === "invoice.payment_failed") {
    const co = o.customer && db.prepare("SELECT * FROM companies WHERE stripe_customer = ?").get(o.customer);
    if (co) { db.prepare("UPDATE companies SET past_due = 1 WHERE slug = ?").run(co.slug); writeEnt(getCo(co.slug)); }
  } else if (ev.type === "customer.subscription.deleted") {
    const s = db.prepare("SELECT * FROM subs WHERE id = ?").get(o.id); if (!s || s.status !== "active") return;
    db.prepare("UPDATE subs SET status = 'ended' WHERE id = ?").run(o.id);
    const co = getCo(s.slug);
    if (co && s.tier && co.tier_manual === "tester" && !subsOf(s.slug).some((x) => x.tier && x.status === "active")) db.prepare("UPDATE companies SET status = 'canceled' WHERE slug = ?").run(s.slug);
    if (co) writeEnt(getCo(s.slug));
  }
}

// ---------- welcome email ----------
async function sendMail({ to, subject, html }) {
  if (!RESEND_API_KEY || !to) return { ok: false };
  try { const r = await fetch(`${RESEND_API}/emails`, { method: "POST", headers: { Authorization: `Bearer ${RESEND_API_KEY}`, "Content-Type": "application/json" }, body: JSON.stringify({ from: EMAIL_FROM, to, subject, html }) }); return { ok: r.ok }; } catch { return { ok: false }; }
}
async function welcome(co, paid) {
  const url = `${BASE_URL}/c/${co.slug}/app`;
  await sendMail({ to: co.owner_email, subject: `Your ClearBid is ready${paid ? " (payment received)" : ""}`, html: `<div style="font-family:Georgia,serif;max-width:480px;color:#112240"><p style="font-size:16px;font-weight:bold">Welcome to ClearBid, ${esc(co.owner_name || co.name)}.</p><p>Your company <b>${esc(co.name)}</b> is set up.</p><p><a href="${url}" style="background:#3B6B2E;color:#fff;padding:10px 16px;border-radius:6px;text-decoration:none">Open ClearBid</a></p><p style="font-size:13px;color:#6B6656">Sign in with the password you chose. Bookmark this address: ${esc(url)}<br/>Plan and billing: ${esc(BASE_URL)}/c/${esc(co.slug)}/plan</p></div>` });
}

async function trialMail(co, kind) {
  const url = `${BASE_URL}/c/${co.slug}/plan`;
  const head = kind === 7 ? "Your ClearBid free trial ends in 7 days." : kind === 1 ? "Your ClearBid free trial ends tomorrow." : "Your ClearBid free trial has ended.";
  const body = kind === 0 ? "Your data is safe. Pick a plan and you can pick up right where you left off." : "Pick a plan now so there is no gap and nothing gets locked.";
  await sendMail({ to: co.owner_email, subject: head, html: `<div style="font-family:Georgia,serif;max-width:480px;color:#112240"><p style="font-size:16px;font-weight:bold">${head}</p><p>Hi ${esc(co.owner_name || co.name)}, ${body}</p><p><a href="${url}" style="background:#3B6B2E;color:#fff;padding:10px 16px;border-radius:6px;text-decoration:none">Choose a plan</a></p><p style="font-size:13px;color:#6B6656">${esc(url)}</p></div>` });
}
async function trialReminders() {
  const now = Date.now();
  for (const c of allCos()) {
    if (c.slug === "main" || !c.trial_ends || !c.owner_email) continue;
    const g = grants(c); if (g.tierId !== "tester" || !["trial", "expired"].includes(g.status)) continue;
    const left = Date.parse(c.trial_ends) - now;
    const kind = left <= 0 ? 0 : left <= 86400000 ? 1 : left <= 7 * 86400000 ? 7 : null;
    if (kind === null) continue;
    // one email per stage; reaching a later stage also marks earlier ones done
    const marks = kind === 0 ? ["remind7", "remind1", "remind0"] : kind === 1 ? ["remind7", "remind1"] : ["remind7"];
    if (c["remind" + kind]) continue;
    db.prepare(`UPDATE companies SET ${marks.map((m) => m + " = 1").join(", ")} WHERE slug = ?`).run(c.slug);
    await trialMail(c, kind);
  }
}

// ---------- creating a company ----------
function createCompany({ name, ownerName, email, password, tier, status, trialDays, inviteCode }) {
  const slug = uniqueSlug(name), dir = companyDir(slug); fs.mkdirSync(dir, { recursive: true });
  const trialEnds = tier === "tester" && trialDays ? new Date(Date.now() + trialDays * 86400000).toISOString() : null;
  db.prepare("INSERT INTO companies (slug, name, owner_name, owner_email, token_enc, status, tier_manual, trial_ends, created_at, invite_code) VALUES (?,?,?,?,?,?,?,?,?,?)").run(slug, name, ownerName, email, enc(password), status, tier === "tester" ? "tester" : "tester", trialEnds, nowISO(), inviteCode || null);
  const co = getCo(slug); writeEnt(co); return co;
}
function validSignup(b) {
  const name = String(b.company || "").trim().slice(0, 80), ownerName = String(b.name || "").trim().slice(0, 80), email = String(b.email || "").trim().slice(0, 120), password = String(b.password || "");
  if (name.length < 2) return { error: "Type your company name." };
  if (!ownerName) return { error: "Type your name." };
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return { error: "That email address doesn't look right." };
  if (password.length < 12) return { error: "Your password needs at least 12 characters. A few words in a row works well." };
  return { name, ownerName, email, password };
}
function inviteState(code) {
  const iv = db.prepare("SELECT * FROM invites WHERE code = ?").get(String(code || ""));
  if (!iv) return { error: "This invite link isn't valid.", status: 404 };
  if (iv.revoked) return { error: "This invite link has been turned off.", status: 410 };
  if (iv.expires_at && iv.expires_at < nowISO()) return { error: "This invite link has expired.", status: 410 };
  if (iv.uses >= iv.max_uses) return { error: "This invite link has already been used.", status: 410 };
  return { iv };
}

// ---------- the public gateway routes ----------
async function owner(req, co) { // owner of a company = the person who knows its password
  const h = req.headers.authorization || ""; if (!h.startsWith("Bearer ")) return false;
  try { return safeEqual(h.slice(7), co.slug === "main" ? (process.env.ADMIN_TOKEN || "").trim() || "\0nope" : dec(co.token_enc)); } catch { return false; }
}
function planView(co) {
  const cfg = getConfig(), g = grants(co), st = statsOf(co.slug);
  return {
    company: { slug: co.slug, name: co.name }, tier: g.tierId, tierName: g.tier.name, status: g.status, trialEnds: co.trial_ends || "", paidViaStripe: g.paidViaStripe, priceCents: g.priceCents,
    limits: { users: g.users, maps: g.maps, texting: g.texting, planReading: g.planReading }, usage: st.usage, staff: st.staff,
    tiers: cfg.tiers.map((t) => ({ id: t.id, name: t.name, priceCents: t.priceCents, users: t.users, blurb: t.blurb, current: t.id === g.tierId })),
    addons: cfg.addons.map((a) => ({ id: a.id, name: a.name, priceCents: a.priceCents, blurb: a.blurb, kind: a.kind, qty: g.addons[a.id] || 0 })),
    billingReady: !!PSK,
  };
}
async function gwRoute(req, res, p, m, co) {
  const ip = clientIp(req);
  let mm;
  if ((mm = p.match(/^\/api\/gw\/invite\/([\w-]+)$/)) && m === "GET") {
    if (limited("inv:" + ip, 60, 600000)) return send(res, 429, { error: "Too many tries. Wait a few minutes." });
    const s = inviteState(mm[1]); if (s.error) return send(res, s.status, { error: s.error });
    const cfg = getConfig(), iv = s.iv;
    const tiers = iv.kind === "tester" ? cfg.tiers.filter((t) => t.id === "tester") : iv.tier === "choose" ? cfg.tiers.filter((t) => t.priceCents > 0) : cfg.tiers.filter((t) => t.id === iv.tier);
    return send(res, 200, { kind: iv.kind, label: iv.label || "", trialDays: iv.trial_days || (cfg.tiers.find((t) => t.id === "tester") || {}).trialDays || 30, tiers: tiers.map((t) => ({ id: t.id, name: t.name, priceCents: t.priceCents, users: t.users, blurb: t.blurb })), billingReady: !!PSK });
  }
  if (p === "/api/gw/signup" && m === "POST") {
    if (limited("su:" + ip, 8, 3600000)) return send(res, 429, { error: "Too many signups from this connection. Try again later." });
    const b = await readJSON(req), v = validSignup(b); if (v.error) return send(res, 400, { error: v.error });
    const s = inviteState(b.code); if (s.error) return send(res, s.status, { error: s.error });
    const iv = s.iv, cfg = getConfig();
    if (iv.kind === "tester") {
      const trial = Number(iv.trial_days) || (cfg.tiers.find((t) => t.id === "tester") || {}).trialDays || 30;
      db.prepare("UPDATE invites SET uses = uses + 1 WHERE code = ?").run(iv.code);
      const c = createCompany({ ...v, tier: "tester", status: "active", trialDays: trial, inviteCode: iv.code });
      welcome(c, false).catch(() => {});
      return send(res, 200, { ok: true, url: `${BASE_URL}/c/${c.slug}/app`, slug: c.slug });
    }
    if (!PSK) return send(res, 503, { error: "Online billing isn't switched on yet. Ask for another link." });
    const tierId = iv.tier === "choose" ? String(b.tier || "") : iv.tier, tier = cfg.tiers.find((t) => t.id === tierId && t.priceCents > 0);
    if (!tier) return send(res, 400, { error: "Choose a plan." });
    const c = createCompany({ ...v, tier: "tester", status: "pending", trialDays: 0, inviteCode: iv.code });
    try {
      const sess = await checkout(c, { tier: tier.id }, `${BASE_URL}/c/${c.slug}/plan`);
      db.prepare("UPDATE invites SET uses = uses + 1 WHERE code = ?").run(iv.code);
      return send(res, 200, { ok: true, url: sess.url, slug: c.slug });
    } catch (e) { fs.rmSync(companyDir(c.slug), { recursive: true, force: true }); db.prepare("DELETE FROM companies WHERE slug = ?").run(c.slug); return send(res, 502, { error: "Couldn't start the payment page: " + e.message }); }
  }
  if (p.startsWith("/api/gw/plan")) {
    if (!co || !(await owner(req, co))) return send(res, 401, { error: "Sign in with your ClearBid password." });
    if (limited("pl:" + co.slug, 60, 600000)) return send(res, 429, { error: "Too many requests. Wait a few minutes." });
    if (p === "/api/gw/plan" && m === "GET") return send(res, 200, planView(co));
    if (p === "/api/gw/plan/checkout" && m === "POST") {
      const b = await readJSON(req);
      try { const sess = await checkout(co, { tier: b.tier, addon: b.addon, qty: b.qty }, `${BASE_URL}/c/${co.slug}/plan`); return send(res, 200, { url: sess.url }); } catch (e) { return send(res, e.status === 503 ? 503 : 502, { error: e.message }); }
    }
    if (p === "/api/gw/plan/portal" && m === "POST") {
      if (!co.stripe_customer) return send(res, 400, { error: "No billing account yet. Buy a plan first." });
      try { const s = await stripe("POST", "/v1/billing_portal/sessions", { customer: co.stripe_customer, return_url: `${BASE_URL}/c/${co.slug}/plan` }); return send(res, 200, { url: s.url }); } catch (e) { return send(res, 502, { error: e.message }); }
    }
  }
  return send(res, 404, { error: "not found" });
}

// ---------- your control panel ----------
function isPlatform(req) { const h = req.headers.authorization || ""; return !!PLATFORM_TOKEN && h.startsWith("Bearer ") && safeEqual(h.slice(7), PLATFORM_TOKEN); }
function companyView(co, cfg) {
  const g = grants(co), st = statsOf(co.slug), c = cfg.costs;
  const cost = c.baseCents + st.usage.sms * c.smsCents + st.usage.email * c.emailCents + st.usage.maps * c.mapCents + st.usage.sheets * c.sheetCents;
  const paid30 = db.prepare("SELECT COALESCE(SUM(amount_cents),0) s FROM payments WHERE slug = ? AND at > ?").get(co.slug, new Date(Date.now() - 30 * 86400000).toISOString()).s;
  return { slug: co.slug, name: co.name, ownerName: co.owner_name, ownerEmail: co.owner_email, tier: g.tierId, tierName: g.tier.name, status: g.status, manualStatus: co.status, addons: g.addons, priceCents: g.priceCents, trialEnds: co.trial_ends || "", createdAt: co.created_at, lastSeen: co.last_seen || "", url: `${BASE_URL}/c/${co.slug}/app`, planUrl: `${BASE_URL}/c/${co.slug}/plan`, limits: { users: g.users, maps: g.maps, texting: g.texting, planReading: g.planReading }, usage: st.usage, staff: st.staff, customers: st.customers || 0, invoices: st.invoices || 0, awake: kids.has(co.slug), costCents: Math.round(cost), paid30Cents: paid30, pastDue: !!co.past_due, notes: co.notes || "", viaStripe: g.paidViaStripe, inviteCode: co.invite_code || "", isMain: co.slug === "main" };
}
async function masterRoute(req, res, p, m) {
  if (!isPlatform(req)) return send(res, 401, { error: "Not allowed." });
  const cfg = getConfig(); let mm;
  if (m === "GET" && p === "/master/api/overview") {
    const cos = allCos().map((c) => companyView(c, cfg));
    const live = cos.filter((c) => !["pending", "canceled", "suspended"].includes(c.status));
    const week = new Date(Date.now() - 7 * 86400000).toISOString();
    const pays = db.prepare("SELECT p.*, c.name AS company FROM payments p LEFT JOIN companies c ON c.slug = p.slug ORDER BY p.at DESC LIMIT 100").all().map((x) => ({ id: x.id, slug: x.slug, company: x.company || "", amountCents: x.amount_cents, description: x.description || "", status: x.status, source: x.source, at: x.at }));
    const invites = db.prepare("SELECT * FROM invites ORDER BY created_at DESC LIMIT 200").all().map((i) => ({ code: i.code, kind: i.kind, tier: i.tier, label: i.label || "", maxUses: i.max_uses, uses: i.uses, trialDays: i.trial_days, expiresAt: i.expires_at || "", revoked: !!i.revoked, createdAt: i.created_at, link: `${BASE_URL}/join/${i.code}` }));
    return send(res, 200, {
      baseUrl: BASE_URL, billingReady: !!PSK, webhookReady: !!PWH, webhookUrl: `${BASE_URL}/platform/stripe-webhook`, config: cfg, companies: cos, invites, payments: pays,
      totals: { companies: cos.length, active7: cos.filter((c) => c.lastSeen > week).length, paying: cos.filter((c) => c.viaStripe && c.status !== "canceled").length, trials: cos.filter((c) => c.status === "trial").length, mrrCents: live.reduce((n, c) => n + (c.isMain ? 0 : c.priceCents), 0), costCents: live.reduce((n, c) => n + c.costCents, 0), collected30Cents: db.prepare("SELECT COALESCE(SUM(amount_cents),0) s FROM payments WHERE at > ?").get(new Date(Date.now() - 30 * 86400000).toISOString()).s },
    });
  }
  if (m === "POST" && p === "/master/api/invites") {
    const b = await readJSON(req), kind = b.kind === "tester" ? "tester" : "sale";
    const tierId = kind === "tester" ? "tester" : String(b.tier || "choose");
    if (kind === "sale" && tierId !== "choose" && !cfg.tiers.find((t) => t.id === tierId && t.priceCents > 0)) return send(res, 400, { error: "Pick a paid plan, or 'choose' to let them pick." });
    const code = rid(10), max = Math.max(1, Math.min(1000, Number(b.maxUses) || 1)), days = Number(b.expiresDays) > 0 ? new Date(Date.now() + Number(b.expiresDays) * 86400000).toISOString() : null;
    db.prepare("INSERT INTO invites (code, kind, tier, label, max_uses, trial_days, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?)").run(code, kind, tierId, String(b.label || "").slice(0, 80), max, kind === "tester" && Number(b.trialDays) > 0 ? Math.min(365, Number(b.trialDays)) : null, days, nowISO());
    return send(res, 200, { code, link: `${BASE_URL}/join/${code}` });
  }
  if ((mm = p.match(/^\/master\/api\/invites\/([\w-]+)\/revoke$/)) && m === "POST") { db.prepare("UPDATE invites SET revoked = 1 WHERE code = ?").run(mm[1]); return send(res, 200, { ok: true }); }
  if (m === "PUT" && p === "/master/api/config") {
    const b = await readJSON(req), t = Array.isArray(b.tiers) ? b.tiers : null, a = Array.isArray(b.addons) ? b.addons : null; if (!t || !a) return send(res, 400, { error: "Send tiers and addons." });
    const n = (v, d = 0) => (Number.isFinite(Number(v)) && Number(v) >= 0 ? Math.round(Number(v)) : d);
    const lim = (x) => ({ on: !!(x && x.on), cap: n(x && x.cap) });
    const tiers = t.slice(0, 8).map((x) => ({ id: String(x.id || "").toLowerCase().replace(/[^a-z0-9-]/g, "").slice(0, 20), name: String(x.name || "").slice(0, 30), priceCents: n(x.priceCents), users: Math.max(1, n(x.users, 1)), trialDays: x.trialDays ? n(x.trialDays) : undefined, maps: lim(x.maps), texting: lim(x.texting), planReading: lim(x.planReading), blurb: String(x.blurb || "").slice(0, 200) }));
    if (tiers.some((x) => !x.id || !x.name) || new Set(tiers.map((x) => x.id)).size !== tiers.length) return send(res, 400, { error: "Every plan needs a name and its own id." });
    if (!tiers.find((x) => x.id === "tester")) return send(res, 400, { error: "Keep the 'tester' plan: it's what free trials use." });
    const KINDS = ["maps", "texting", "planReading", "users"];
    const addons = a.slice(0, 12).map((x) => ({ id: String(x.id || "").toLowerCase().replace(/[^a-z0-9-]/g, "").slice(0, 20), name: String(x.name || "").slice(0, 30), kind: KINDS.includes(x.kind) ? x.kind : "maps", amount: Math.max(1, n(x.amount, 1)), priceCents: n(x.priceCents), blurb: String(x.blurb || "").slice(0, 200) }));
    if (addons.some((x) => !x.id || !x.name) || new Set(addons.map((x) => x.id)).size !== addons.length) return send(res, 400, { error: "Every add-on needs a name and its own id." });
    const costs = { baseCents: n(b.costs && b.costs.baseCents, 400), smsCents: Number(b.costs && b.costs.smsCents) || 1.3, emailCents: Number(b.costs && b.costs.emailCents) || 0.09, mapCents: Number(b.costs && b.costs.mapCents) || 0.7, sheetCents: Number(b.costs && b.costs.sheetCents) || 2 };
    setConfig({ tiers, addons, costs }); for (const c of allCos()) writeEnt(c);
    return send(res, 200, { ok: true });
  }
  if ((mm = p.match(/^\/master\/api\/companies\/([\w-]+)$/)) && m === "POST") {
    const co = getCo(mm[1]); if (!co) return send(res, 404, { error: "No such company." });
    const b = await readJSON(req);
    if (co.slug === "main" && (b.status || b.tier)) return send(res, 400, { error: "This is the original company on this server. Change it in its own settings." });
    if (b.status !== undefined) { if (!["active", "suspended", "canceled"].includes(b.status)) return send(res, 400, { error: "Unknown status." }); db.prepare("UPDATE companies SET status = ? WHERE slug = ?").run(b.status, co.slug); }
    if (b.tier !== undefined) { if (!cfg.tiers.find((t) => t.id === b.tier)) return send(res, 400, { error: "Unknown plan." }); db.prepare("UPDATE companies SET tier_manual = ? WHERE slug = ?").run(b.tier, co.slug); if (b.tier === "tester" && !co.trial_ends) db.prepare("UPDATE companies SET trial_ends = ? WHERE slug = ?").run(new Date(Date.now() + (tierOf("tester").trialDays || 30) * 86400000).toISOString(), co.slug); }
    if (b.addons && typeof b.addons === "object") { const o = {}; for (const [k, v] of Object.entries(b.addons)) if (cfg.addons.find((a) => a.id === k) && Number(v) > 0) o[k] = Math.min(100, Math.round(Number(v))); db.prepare("UPDATE companies SET addons_manual = ? WHERE slug = ?").run(JSON.stringify(o), co.slug); }
    if (b.extendTrialDays) { db.prepare("UPDATE companies SET remind7 = 0, remind1 = 0, remind0 = 0 WHERE slug = ?").run(co.slug); const base = co.trial_ends && co.trial_ends > nowISO() ? new Date(co.trial_ends).getTime() : Date.now(); db.prepare("UPDATE companies SET trial_ends = ? WHERE slug = ?").run(new Date(base + Math.min(365, Number(b.extendTrialDays)) * 86400000).toISOString(), co.slug); }
    if (b.notes !== undefined) db.prepare("UPDATE companies SET notes = ? WHERE slug = ?").run(String(b.notes).slice(0, 500), co.slug);
    writeEnt(getCo(co.slug)); statCache.delete(co.slug);
    return send(res, 200, { ok: true, company: companyView(getCo(co.slug), cfg) });
  }
  if ((mm = p.match(/^\/master\/api\/companies\/([\w-]+)\/password$/)) && m === "POST") {
    const co = getCo(mm[1]); if (!co || co.slug === "main") return send(res, 404, { error: "No such company." });
    const b = await readJSON(req), pw = String(b.password || ""); if (pw.length < 12) return send(res, 400, { error: "At least 12 characters." });
    db.prepare("UPDATE companies SET token_enc = ? WHERE slug = ?").run(enc(pw), co.slug); stopKid(co.slug); return send(res, 200, { ok: true });
  }
  if ((mm = p.match(/^\/master\/api\/companies\/([\w-]+)\/payment$/)) && m === "POST") {
    const co = getCo(mm[1]); if (!co) return send(res, 404, { error: "No such company." });
    const b = await readJSON(req), cents = Math.round(Number(b.amount) * 100); if (!(cents > 0 && cents < 1e8)) return send(res, 400, { error: "Type the amount received." });
    db.prepare("INSERT INTO payments (id, slug, amount_cents, currency, description, status, source, at) VALUES (?,?,?,?,?, 'paid', 'manual', ?)").run("man_" + rid(10), co.slug, cents, "usd", String(b.note || "Recorded by hand").slice(0, 200), nowISO());
    return send(res, 200, { ok: true });
  }
  return send(res, 404, { error: "not found" });
}

// ---------- proxy to a company ----------
function proxy(req, res, k, urlPath, setCookie) {
  const headers = { ...req.headers }; const ip = req.socket.remoteAddress || ""; headers["x-forwarded-for"] = req.headers["x-forwarded-for"] ? `${req.headers["x-forwarded-for"]}, ${ip}` : ip;
  const pr = http.request({ host: "127.0.0.1", port: k.port, method: req.method, path: urlPath, headers }, (r) => {
    const h = { ...r.headers }; if (setCookie) { const ex = h["set-cookie"] ? [].concat(h["set-cookie"]) : []; ex.push(setCookie); h["set-cookie"] = ex; }
    res.writeHead(r.statusCode, h); r.pipe(res);
  });
  pr.on("error", () => { if (!res.headersSent) send(res, 502, { error: "That company's app didn't answer. Try again in a moment." }); else res.end(); });
  req.pipe(pr);
}
const cookieOf = (req, n) => { const m = String(req.headers.cookie || "").match(new RegExp("(?:^|;\\s*)" + n + "=([^;]+)")); return m ? decodeURIComponent(m[1]) : ""; };

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, BASE_URL), m = req.method;
    let p = url.pathname, slug = "", viaPrefix = false;
    const pre = p.match(/^\/c\/([a-z0-9-]{3,32})(\/.*)?$/);
    if (pre) { slug = pre[1]; p = pre[2] || "/"; viaPrefix = true; if (!pre[2]) { res.writeHead(302, { Location: `/c/${slug}/app` }); return res.end(); } }

    if (!viaPrefix) {
      if (p === "/health") return send(res, 200, { ok: true });
      if (m === "GET" && /^\/scene-(dawn|banner|strip)\.svg$/.test(p)) { let b; try { b = fs.readFileSync(asset(p.slice(1))); } catch { try { b = fs.readFileSync(path.join(__dirname, p.slice(1))); } catch { return send(res, 404, { error: "not found" }); } } return send(res, 200, b, { "Content-Type": "image/svg+xml", "Cache-Control": "public, max-age=86400" }); }
      if (m === "GET" && p === "/clearbid-logo.png") { let b; try { b = fs.readFileSync(asset("clearbid-logo.png")); } catch { try { b = fs.readFileSync(path.join(__dirname, "clearbid-logo.png")); } catch { return send(res, 404, { error: "not found" }); } } return send(res, 200, b, { "Content-Type": "image/png", "Cache-Control": "public, max-age=86400" }); }
      if (p === "/platform/stripe-webhook" && m === "POST") {
        const raw = await readRaw(req, 2e6);
        if (!verifyStripe(raw, req.headers["stripe-signature"])) return send(res, 400, { error: "bad signature" });
        let ev; try { ev = JSON.parse(raw.toString("utf8")); } catch { return send(res, 400, { error: "bad json" }); }
        try { await handleStripeEvent(ev); } catch (e) { console.error("stripe event error", e.message); return send(res, 500, { error: "error" }); }
        return send(res, 200, { received: true });
      }
      if (p.startsWith("/master/api/")) return await masterRoute(req, res, p, m);
      if (m === "GET" && p.startsWith("/join/")) return send(res, 200, page("join.html"), { "X-Frame-Options": "DENY" });
      if (p.startsWith("/api/gw/") && p.startsWith("/api/gw/invite") || p === "/api/gw/signup") return await gwRoute(req, res, p, m, null);
    }
    if (viaPrefix && m === "GET" && p === "/plan") { if (!getCo(slug)) return send(res, 404, { error: "not found" }); return send(res, 200, page("plan.html"), { "X-Frame-Options": "DENY", "Set-Cookie": `cb_co=${slug}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000` }); }

    if (!slug) slug = cookieOf(req, "cb_co");
    if (!slug || !getCo(slug)) slug = "main";
    const co = getCo(slug); if (!co) return send(res, 404, { error: "not found" });
    if (!viaPrefix && m === "GET" && p === "/plan") return send(res, 200, page("plan.html"), { "X-Frame-Options": "DENY" });
    if (p.startsWith("/api/gw/")) return await gwRoute(req, res, p, m, co);

    const g = grants(co);
    // a paused, ended or unpaid company can't use the staff side, but its customers' links (pay, estimate) keep working
    if (co.slug !== "main" && blocked(g.status) && req.headers.authorization && p.startsWith("/api/")) {
      const why = g.status === "expired" ? "Your free trial has ended." : g.status === "pending" ? "This account is waiting for its first payment." : "This account is paused.";
      return send(res, 402, { error: `${why} Open ${BASE_URL}/c/${co.slug}/plan to fix it.`, paused: true });
    }
    if (co.slug !== "main" && ["pending", "expired"].includes(g.status) && !p.startsWith("/api/public") && viaPrefix && p === "/app") { res.writeHead(302, { Location: `/c/${co.slug}/plan` }); return res.end(); }
    if (req.headers.authorization && p.startsWith("/api/") && (!co.last_seen || Date.now() - Date.parse(co.last_seen) > 60000)) db.prepare("UPDATE companies SET last_seen = ? WHERE slug = ?").run(nowISO(), co.slug);
    if (co.slug === "main" && !process.env.ADMIN_TOKEN) return send(res, 503, "ADMIN_TOKEN isn't set on this server.");
    const k = await ensureKid(co);
    if (!k) return send(res, 503, { error: "That company's app is starting up. Refresh in a few seconds." });
    k.last = Date.now();
    proxy(req, res, k, p + (url.search || ""), viaPrefix ? `cb_co=${co.slug}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000` : "");
  } catch (e) {
    console.error("gateway error", e && e.message);
    if (!res.headersSent) send(res, (e && e.status) || 500, { error: e && e.status && e.status < 500 ? e.message : "server error" });
  }
});

// hourly: refresh limits (trials expire), remove signups that never paid
function housekeeping() {
  for (const c of allCos()) { try { writeEnt(c); } catch {} }
  trialReminders().catch(() => {});
  const cut = new Date(Date.now() - 2 * 86400000).toISOString();
  for (const c of db.prepare("SELECT slug FROM companies WHERE status = 'pending' AND created_at < ?").all(cut)) { stopKid(c.slug); fs.rmSync(companyDir(c.slug), { recursive: true, force: true }); db.prepare("DELETE FROM companies WHERE slug = ?").run(c.slug); }
}
if (require.main === module) {
  housekeeping(); setInterval(housekeeping, 3600000).unref();
  server.listen(PORT, () => console.log(`ClearBid gateway on port ${PORT}${PLATFORM_TOKEN ? "" : " (PLATFORM_TOKEN not set: master panel is off)"}`));
}
module.exports = { server, trialReminders };
