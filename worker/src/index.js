// Net usage API (Cloudflare Worker + D1). Secrets: SESSION_SECRET, INGEST_KEY, ADMIN_KEY, PIN_SALT, FCM_SA (service account JSON)
const enc = new TextEncoder();
const J = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "access-control-allow-origin": "*", "access-control-allow-headers": "authorization,content-type", "access-control-allow-methods": "GET,POST,OPTIONS" } });
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const hex = (buf) => [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, "0")).join("");
async function sha(s) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(s))); }
async function hmac(secret, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
}
async function mkToken(env, sub, role, pv) {
  const p = b64u(enc.encode(JSON.stringify({ sub, role, pv, exp: Date.now() + 30 * 864e5 })));
  return p + "." + (await hmac(env.SESSION_SECRET, p));
}
async function auth(env, req) {
  const t = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  const [p, sig] = t.split(".");
  if (!p || !sig || sig !== (await hmac(env.SESSION_SECRET, p))) return null;
  try {
    const o = JSON.parse(atob(p.replace(/-/g, "+").replace(/_/g, "/")));
    return o.exp > Date.now() ? o : null;
  } catch { return null; }
}
async function pbk(env, pw, salt) {
  const k = await crypto.subtle.importKey("raw", enc.encode(env.PIN_SALT + "|" + pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 10000 }, k, 256));
}
const rnd = (n, al) => { const a = new Uint32Array(n); crypto.getRandomValues(a); return [...a].map((x) => al[x % al.length]).join(""); };
const AL_PW = "abcdefghjkmnpqrstuvwxyz23456789";
function eqs(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }

async function fcmToken(env) {
  const sa = JSON.parse(env.FCM_SA);
  const now = Math.floor(Date.now() / 1000);
  const h = b64u(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const c = b64u(enc.encode(JSON.stringify({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/firebase.messaging", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 })));
  const pem = sa.private_key.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const der = Uint8Array.from(atob(pem), (ch) => ch.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = b64u(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(h + "." + c)));
  const r = await fetch("https://oauth2.googleapis.com/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=" + h + "." + c + "." + sig });
  const j = await r.json();
  return { access: j.access_token, project: sa.project_id };
}
async function pushTo(env, tokens, title, body) {
  if (!tokens.length || !env.FCM_SA) return 0;
  const { access, project } = await fcmToken(env);
  let ok = 0;
  for (const t of tokens) {
    const r = await fetch(`https://fcm.googleapis.com/v1/projects/${project}/messages:send`, { method: "POST", headers: { authorization: "Bearer " + access, "content-type": "application/json" }, body: JSON.stringify({ message: { token: t, notification: { title, body }, android: { priority: "HIGH", notification: { channel_id: "default" } } } }) });
    if (r.ok) ok++;
    else if (r.status === 404 || r.status === 400) await env.DB.prepare("DELETE FROM tokens WHERE token=?").bind(t).run();
  }
  return ok;
}
async function tokensFor(env, username) {
  const q = username ? env.DB.prepare("SELECT token FROM tokens WHERE username=?").bind(username) : env.DB.prepare("SELECT token FROM tokens");
  return (await q.all()).results.map((r) => r.token);
}
const gbs = (n) => (Math.round(n * 100) / 100) + " جيجا";

export default {
  async fetch(req, env, ctx) {
    if (req.method === "OPTIONS") return J({});
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (path === "/api/login" && req.method === "POST") {
        const { username, pin } = await req.json();
        const u = String(username || "").trim().toLowerCase();
        const ip = req.headers.get("cf-connecting-ip") || "x";
        const k = ip + "|" + u, kip = ip, now = Date.now();
        const at = await env.DB.prepare("SELECT n,t FROM attempts WHERE k=?").bind(k).first();
        if (at && at.n >= 8 && now - at.t < 15 * 60e3) return J({ error: "slow" }, 429);
        const ai = await env.DB.prepare("SELECT n,t FROM attempts WHERE k=?").bind(kip).first();
        if (ai && ai.n >= 40 && now - ai.t < 15 * 60e3) return J({ error: "slow" }, 429);
        let ok = false, role = "user", sub = u, pv = "";
        if (u === "admin" && env.ADMIN_KEY && eqs(String(pin || ""), env.ADMIN_KEY)) { ok = true; role = "admin"; }
        else if (u && u !== "admin") {
          const s = await env.DB.prepare("SELECT username,app_salt,app_hash FROM subs WHERE lower(app_user)=?").bind(u).first();
          const h = await pbk(env, String(pin || "").slice(0, 64), s ? s.app_salt : "x");
          if (s && s.app_hash && eqs(s.app_hash, h)) { ok = true; sub = String(s.username).toLowerCase(); pv = s.app_hash.slice(0, 12); }
        }
        if (!ok) {
          for (const kk of [k, kip]) await env.DB.prepare("INSERT INTO attempts(k,n,t) VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN ?-t>900000 THEN 1 ELSE n+1 END,t=?").bind(kk, now, now, now).run();
          return J({ error: "bad" }, 401);
        }
        await env.DB.prepare("DELETE FROM attempts WHERE k=?").bind(k).run();
        return J({ token: await mkToken(env, sub, role, pv), role });
      }
      if (path === "/ingest" && req.method === "POST") {
        const t = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
        if (!env.INGEST_KEY || !eqs(t, env.INGEST_KEY)) return J({ error: "no" }, 401);
        const { subs } = await req.json();
        const now = new Date().toISOString();
        let pushed = 0;
        for (const s of subs) {
          const u = String(s.username).trim();
          const old = await env.DB.prepare("SELECT used,quota,expiry,alerts FROM subs WHERE username=?").bind(u).first();
          let alerts = old ? JSON.parse(old.alerts || "[]") : [];
          const pct = s.quota > 0 ? s.used / s.quota : 0;
          if (pct < 0.5 || (old && old.expiry && s.expiry && s.expiry !== old.expiry)) alerts = [];
          const msgs = [];
          const add = (key, title, body) => { if (!alerts.includes(key)) { alerts.push(key); msgs.push([title, body]); } };
          if (s.quota > 0) {
            if (pct >= 1) add("100", "خلصت الباقة", "الجيجات بتاعتك خلصت. جدد الباقة عشان تكمل.");
            else if (pct >= 0.95) add("95", "باقة الإنترنت قربت تخلص", "فاضل أقل من 5% من باقتك (" + gbs(Math.max(0, s.quota - s.used)) + ").");
            else if (pct >= 0.8) add("80", "استهلكت 80% من الباقة", "فاضل " + gbs(Math.max(0, s.quota - s.used)) + " من باقتك.");
          }
          if (s.expiry) {
            const days = Math.ceil((new Date(s.expiry + "T23:59:59") - Date.now()) / 864e5);
            if (days >= 0 && days <= 3) add("exp3:" + s.expiry, "الاشتراك قرب ينتهي", days === 0 ? "الاشتراك بينتهي النهاردة." : "الاشتراك بينتهي بعد " + days + " يوم.");
          }
          await env.DB.prepare("INSERT INTO subs(username,name,plan,used,quota,expiry,online,updated,alerts) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(username) DO UPDATE SET name=excluded.name,plan=excluded.plan,used=excluded.used,quota=excluded.quota,expiry=excluded.expiry,online=excluded.online,updated=excluded.updated,alerts=excluded.alerts").bind(u, s.name || "", s.plan || "", s.used || 0, s.quota || 0, s.expiry || "", s.online || "", now, JSON.stringify(alerts)).run();
          if (msgs.length) { const tk = await tokensFor(env, u); for (const [a, b] of msgs) pushed += await pushTo(env, tk, a, b); }
        }
        return J({ ok: true, n: subs.length, pushed });
      }
      const me = await auth(env, req);
      if (!me) return J({ error: "auth" }, 401);
      if (me.role !== "admin") {
        const cur = await env.DB.prepare("SELECT app_hash FROM subs WHERE lower(username)=?").bind(me.sub).first();
        if (!cur || !cur.app_hash || me.pv !== cur.app_hash.slice(0, 12)) return J({ error: "auth" }, 401);
      }
      if (path === "/api/me") {
        const s = await env.DB.prepare("SELECT plan,used,quota,expiry,updated FROM subs WHERE lower(username)=?").bind(me.sub).first();
        return s ? J(s) : J({ error: "none" }, 404);
      }
      if (path === "/api/push-token" && req.method === "POST") {
        const { token } = await req.json();
        if (!token || me.role === "admin") return J({ ok: true });
        await env.DB.prepare("INSERT INTO tokens(token,username,created) VALUES(?,?,?) ON CONFLICT(token) DO UPDATE SET username=excluded.username").bind(token, me.sub, new Date().toISOString()).run();
        return J({ ok: true });
      }
      if (me.role !== "admin") return J({ error: "forbidden" }, 403);
      if (path === "/api/admin/subs") {
        const r = await env.DB.prepare("SELECT username,name,used,quota,expiry,app_user,app_hash IS NOT NULL AS has_pw FROM subs ORDER BY expiry").all();
        return J({ subs: r.results });
      }
      if (path === "/api/admin/cred" && req.method === "POST") {
        const b = await req.json();
        const pu = String(b.username || "").trim().toLowerCase();
        const row = await env.DB.prepare("SELECT username,app_user,app_hash FROM subs WHERE lower(username)=?").bind(pu).first();
        if (!row) return J({ error: "nosub" }, 404);
        let au = b.app_user !== undefined && String(b.app_user).trim() ? String(b.app_user).trim() : row.app_user;
        let pw = b.password ? String(b.password) : "";
        let generated = false;
        if (b.reset || (!pw && !row.app_hash)) { pw = rnd(8, AL_PW); generated = true; }
        if (!au) {
          for (let t = 0; t < 30 && !au; t++) {
            const c = "k" + rnd(4, "0123456789");
            const x = await env.DB.prepare("SELECT 1 FROM subs WHERE lower(app_user)=?").bind(c).first();
            if (!x) au = c;
          }
          if (!au) return J({ error: "gen" }, 500);
        }
        if (!/^[A-Za-z0-9_.-]{3,20}$/.test(au) || au.toLowerCase() === "admin") return J({ error: "badname" }, 400);
        if (pw && (pw.length < 6 || pw.length > 64)) return J({ error: "badpw" }, 400);
        const dup = await env.DB.prepare("SELECT username FROM subs WHERE lower(app_user)=? AND lower(username)<>?").bind(au.toLowerCase(), pu).first();
        if (dup) return J({ error: "dup" }, 409);
        if (pw) {
          const salt = rnd(16, "0123456789abcdef");
          const h = await pbk(env, pw, salt);
          await env.DB.prepare("UPDATE subs SET app_user=?,app_salt=?,app_hash=? WHERE lower(username)=?").bind(au, salt, h, pu).run();
        } else {
          await env.DB.prepare("UPDATE subs SET app_user=? WHERE lower(username)=?").bind(au, pu).run();
        }
        return J({ ok: true, app_user: au, password: generated ? pw : undefined });
      }
      if (path === "/api/admin/send" && req.method === "POST") {
        const { to, title, body } = await req.json();
        if (!body) return J({ error: "empty" }, 400);
        const tk = await tokensFor(env, to ? String(to).trim() : null);
        return J({ sent: await pushTo(env, tk, title || "إشعار", body) });
      }
      return J({ error: "nf" }, 404);
    } catch (e) {
      return J({ error: "server" }, 500);
    }
  },
};
