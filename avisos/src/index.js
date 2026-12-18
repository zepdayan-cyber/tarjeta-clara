// Tarjeta Clara · Avisos
// Guarda, por celular, solo el nombre y la fecha de cada aviso, y cada mañana
// manda una notificación al celular (Web Push). Sin dependencias.
// También guarda la «caja» para usar la app en varios dispositivos: llega ya
// cifrada desde el celular (el código nunca sale de ahí), así que aquí no se
// puede leer.

const MAX_ITEMS = 200;
const MAX_BODY = 40000;
const MAX_VAULT = 200000;
const CONTACT = "https://zepdayan-cyber.github.io/tarjeta-clara/";
const APP_URL = "https://zepdayan-cyber.github.io/tarjeta-clara/";
const ALLOWED_ORIGINS = ["https://zepdayan-cyber.github.io"];

/* ---------- utilidades ---------- */
const te = new TextEncoder();
export function b64u(buf) {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function unb64u(s) {
  s = String(s).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function concat(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
async function hkdf(salt, ikm, info, bytes) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, bytes * 8);
  return new Uint8Array(bits);
}

/* ---------- llaves VAPID (se crean solas la primera vez) ---------- */
export async function getVapid(env) {
  let v = await env.AVISOS.get("vapid", "json");
  if (v && v.publicKey && v.jwk) return v;
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
  v = { publicKey: b64u(pub), jwk };
  await env.AVISOS.put("vapid", JSON.stringify(v));
  return v;
}
async function vapidHeader(vapid, endpoint) {
  const aud = new URL(endpoint).origin;
  const head = b64u(te.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const body = b64u(te.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: CONTACT })));
  const key = await crypto.subtle.importKey("jwk", vapid.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, te.encode(head + "." + body));
  return "vapid t=" + head + "." + body + "." + b64u(sig) + ", k=" + vapid.publicKey;
}

/* ---------- cifrado del mensaje (RFC 8291, aes128gcm) ---------- */
export async function encryptPayload(sub, text) {
  const uaPub = unb64u(sub.keys.p256dh);
  const auth = unb64u(sub.keys.auth);
  const as = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const asPub = new Uint8Array(await crypto.subtle.exportKey("raw", as.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, as.privateKey, 256));
  const ikm = await hkdf(auth, shared, concat(te.encode("WebPush: info\0"), uaPub, asPub), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, te.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const plain = concat(te.encode(text), new Uint8Array([2]));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plain));
  const rs = new Uint8Array([0, 0, 16, 0]); // 4096
  return concat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}

export async function sendPush(env, sub, message) {
  const vapid = await getVapid(env);
  const body = await encryptPayload(sub, JSON.stringify(message));
  const res = await fetch(sub.endpoint, {
    method: "POST",
    headers: {
      Authorization: await vapidHeader(vapid, sub.endpoint),
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      TTL: String(20 * 3600),
      Urgency: "high",
    },
    body,
  });
  return res.status;
}

/* ---------- fechas ---------- */
function fmtIn(tz, now, opts) {
  try { return new Intl.DateTimeFormat("en-CA", { timeZone: tz || "America/Lima", ...opts }).format(now); }
  catch (e) { return new Intl.DateTimeFormat("en-CA", { timeZone: "America/Lima", ...opts }).format(now); }
}
export function todayIn(tz, now = new Date()) {
  return fmtIn(tz, now, { year: "numeric", month: "2-digit", day: "2-digit" });
}
export function hourIn(tz, now = new Date()) {
  return parseInt(fmtIn(tz, now, { hour: "2-digit", hourCycle: "h23" }), 10) % 24;
}
const HOURS = [8, 13, 20];

/* ---------- validación ---------- */
function cleanSub(s) {
  if (!s || typeof s.endpoint !== "string" || !s.keys) return null;
  let u;
  try { u = new URL(s.endpoint); } catch (e) { return null; }
  if (u.protocol !== "https:") return null;
  if (typeof s.keys.p256dh !== "string" || typeof s.keys.auth !== "string") return null;
  if (s.endpoint.length > 1000 || s.keys.p256dh.length > 200 || s.keys.auth.length > 60) return null;
  return { endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth } };
}
function cleanItems(items) {
  if (!Array.isArray(items)) return [];
  const out = [];
  for (const it of items.slice(0, MAX_ITEMS)) {
    if (!it || !/^\d{4}-\d{2}-\d{2}$/.test(it.date) || typeof it.title !== "string") continue;
    out.push({ date: it.date, title: it.title.slice(0, 120), body: String(it.body || "").slice(0, 200) });
  }
  return out;
}
const idOk = (id) => typeof id === "string" && /^[A-Za-z0-9_-]{16,64}$/.test(id);

/* ---------- web ---------- */
function cors(req) {
  const o = req.headers.get("Origin") || "";
  const ok = ALLOWED_ORIGINS.includes(o) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(o);
  return {
    "Access-Control-Allow-Origin": ok ? o : ALLOWED_ORIGINS[0],
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}
function json(req, data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json", ...cors(req) } });
}

async function readBody(req, max = MAX_BODY) {
  const t = await req.text();
  if (t.length > max) throw new Error("muy grande");
  return JSON.parse(t);
}

/* ---------- límite de intentos ----------
   Cada IP tiene un tope por minuto (gratis, en Cloudflare). Así nadie puede
   llamar miles de veces, gastar el plan gratis y apagar los avisos. */
export async function tooMany(env, req, url) {
  if (req.method === "OPTIONS") return false;
  const ip = req.headers.get("CF-Connecting-IP") || "?";
  const write = req.method === "POST";
  const lim = write ? env.LIMITE_ESCRIBIR : env.LIMITE_LEER;
  if (!lim) return false; // sin la regla configurada, no se bloquea a nadie
  try {
    const { success } = await lim.limit({ key: (write ? "w:" : "r:") + ip });
    if (!success) return true;
    if (write && url.pathname === "/test" && env.LIMITE_PRUEBA) {
      const r = await env.LIMITE_PRUEBA.limit({ key: "t:" + ip });
      if (!r.success) return true;
    }
  } catch (e) { /* si la regla falla, mejor dejar pasar */ }
  return false;
}

async function handle(req, env) {
  const url = new URL(req.url);
  if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(req) });
  if (await tooMany(env, req, url)) return json(req, { error: "demasiados intentos, espera un minuto" }, 429);
  if (req.method === "GET" && url.pathname === "/key") {
    const v = await getVapid(env);
    return json(req, { key: v.publicKey });
  }
  if (req.method === "GET" && url.pathname === "/") return json(req, { ok: true, app: "Tarjeta Clara avisos" });
  if (url.pathname === "/v" || url.pathname.startsWith("/v/")) return vault(req, env, url);
  if (req.method !== "POST") return json(req, { error: "no encontrado" }, 404);

  let b;
  try { b = await readBody(req); } catch (e) { return json(req, { error: "datos inválidos" }, 400); }
  if (!b || !idOk(b.id)) return json(req, { error: "id inválido" }, 400);
  const k = "d:" + b.id;

  if (url.pathname === "/sync") {
    const sub = cleanSub(b.sub);
    if (!sub) return json(req, { error: "suscripción inválida" }, 400);
    const hour = HOURS.includes(b.hour) ? b.hour : 8;
    const rec = { sub, tz: typeof b.tz === "string" ? b.tz.slice(0, 60) : "America/Lima", hour, items: cleanItems(b.items), at: Date.now() };
    await env.AVISOS.put(k, JSON.stringify(rec));
    return json(req, { ok: true, count: rec.items.length });
  }
  if (url.pathname === "/off") {
    await env.AVISOS.delete(k);
    return json(req, { ok: true });
  }
  if (url.pathname === "/test") {
    const rec = await env.AVISOS.get(k, "json");
    if (!rec) return json(req, { error: "no activado" }, 404);
    const st = await sendPush(env, rec.sub, { title: "¡Listo! Así te llegarán los avisos", body: "Te aviso aquí antes de cada pago.", tag: "tc-test", url: APP_URL });
    if (st === 404 || st === 410) { await env.AVISOS.delete(k); return json(req, { error: "suscripción vencida" }, 410); }
    return json(req, { ok: st >= 200 && st < 300, status: st });
  }
  return json(req, { error: "no encontrado" }, 404);
}

/* ---------- caja cifrada para varios dispositivos ---------- */
const vaultOk = (id) => typeof id === "string" && /^[a-f0-9]{32}$/.test(id);
const cipherOk = (v) => typeof v === "string" && v.length > 20 && v.length < MAX_VAULT && /^[A-Za-z0-9_-]+$/.test(v);
async function vault(req, env, url) {
  if (req.method === "GET") {
    const id = url.pathname.slice(3);
    if (!vaultOk(id)) return json(req, { error: "id inválido" }, 400);
    const rec = await env.AVISOS.get("v:" + id, "json");
    if (!rec) return json(req, { error: "no existe" }, 404);
    return json(req, { v: rec.v, at: rec.at });
  }
  if (req.method !== "POST") return json(req, { error: "no encontrado" }, 404);
  let b;
  try { b = await readBody(req, MAX_VAULT + 200); } catch (e) { return json(req, { error: "datos inválidos" }, 400); }
  if (!b || !vaultOk(b.id)) return json(req, { error: "id inválido" }, 400);
  const k = "v:" + b.id;
  if (url.pathname === "/v/off") { await env.AVISOS.delete(k); return json(req, { ok: true }); }
  if (url.pathname !== "/v") return json(req, { error: "no encontrado" }, 404);
  if (!cipherOk(b.v) || !Number.isFinite(b.at)) return json(req, { error: "datos inválidos" }, 400);
  const old = await env.AVISOS.get(k, "json");
  if (old && old.at > b.at) return json(req, { stale: true, v: old.v, at: old.at });
  await env.AVISOS.put(k, JSON.stringify({ v: b.v, at: b.at, t: Date.now() }));
  return json(req, { ok: true });
}

/* ---------- cada hora: manda a quien eligió esta hora ---------- */
export async function runDaily(env, now = new Date()) {
  let cursor, sent = 0;
  do {
    const page = await env.AVISOS.list({ prefix: "d:", cursor });
    for (const key of page.keys) {
      const rec = await env.AVISOS.get(key.name, "json");
      if (!rec || !rec.sub) continue;
      if (hourIn(rec.tz, now) !== (rec.hour || 8)) continue;
      const today = todayIn(rec.tz, now);
      const due = rec.items.filter((i) => i.date === today);
      const keep = rec.items.filter((i) => i.date > today);
      let gone = false;
      for (let n = 0; n < due.length; n++) {
        const it = due[n];
        try {
          const st = await sendPush(env, rec.sub, { title: it.title, body: it.body || "Abre Tarjeta Clara para ver el detalle.", tag: "tc-" + today + "-" + n, url: APP_URL });
          if (st === 404 || st === 410) { gone = true; break; }
          if (st >= 200 && st < 300) sent++;
        } catch (e) { /* se intenta mañana con los siguientes */ }
      }
      if (gone) await env.AVISOS.delete(key.name);
      else if (keep.length !== rec.items.length) await env.AVISOS.put(key.name, JSON.stringify({ ...rec, items: keep }));
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return sent;
}

export default {
  fetch: (req, env) => handle(req, env).catch(() => json(req, { error: "error" }, 500)),
  scheduled: (event, env, ctx) => ctx.waitUntil(runDaily(env)),
};
