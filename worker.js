const DEFAULT_PASS = "123456";
const BOT_REGEX = /bot|crawl|spider|slurp|facebookexternalhit|facebot|whatsapp|telegram|twitterbot|discordbot|slackbot|linkedinbot|pinterest|bingpreview|embedly|applebot|google|yandex|baidu|duckduck|semrush|ahrefs|headless|phantom|selenium|puppeteer|playwright|python|curl|wget|okhttp|axios|node-fetch|go-http|postman|scan|preview|validator|prerender|lighthouse|pingdom|uptime/i;

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (!env.DB) return new Response("Database (DB) কানেক্ট করা হয়নি!", { status: 500 });

    // ১. আসল ব্রাউজার ক্লিক কনফার্মেশন API (/_hit)
    if (path === "/_hit" && request.method === "POST") {
      try {
        const body = await request.json();
        const slug = String(body.slug || "");
        const token = String(body.t || "");
        if (!slug || !token) return new Response("bad", { status: 400 });

        const cfg = await getSettings(env.DB);
        const bucket = Math.floor(Date.now() / 60000);
        const valid1 = await signToken(`${slug}:${bucket}`, cfg.admin_pass);
        const valid2 = await signToken(`${slug}:${bucket - 1}`, cfg.admin_pass);
        if (token !== valid1 && token !== valid2) return new Response("expired", { status: 403 });

        const ua = request.headers.get("User-Agent") || "";
        if (!ua.includes("Mozilla/") || BOT_REGEX.test(ua)) return new Response("bot", { status: 200 });

        await ensureClickLog(env.DB);
        const ip = request.headers.get("CF-Connecting-IP") || "0.0.0.0";
        const ipHash = await signToken(ip, cfg.admin_pass);
        const key = `${slug}:${ipHash}`;
        const now = Math.floor(Date.now() / 1000);

        const prev = await env.DB.prepare("SELECT ts FROM click_log WHERE k = ?").bind(key).first();
        if (!prev || (now - prev.ts) >= 3600) {
          const country = (request.cf && request.cf.country) ? request.cf.country : "XX";
          const today = getTodayBD();
          await Promise.all([
            env.DB.prepare("INSERT OR REPLACE INTO click_log (k, ts) VALUES (?, ?)").bind(key, now).run(),
            env.DB.prepare("UPDATE links SET clicks = clicks + 1 WHERE slug = ?").bind(slug).run(),
            env.DB.prepare(
              "INSERT INTO country_stats (slug, country, day, clicks) VALUES (?, ?, ?, 1) ON CONFLICT(slug, country, day) DO UPDATE SET clicks = clicks + 1"
            ).bind(slug, country, today).run()
          ]);
        }
        return new Response("ok", { status: 200 });
      } catch (e) {
        return new Response("err", { status: 400 });
      }
    }

    // ২. শর্ট লিংক হ্যান্ডলার (বট ফিল্টার + আসল ব্রাউজার ভেরিফিকেশন)
    const reserved = ["/", "/favicon.ico", "/robots.txt"];
    if (!reserved.includes(path) && !path.startsWith("/admin") && !path.startsWith("/user")) {
      const slug = path.slice(1);
      const row = await env.DB.prepare("SELECT url FROM links WHERE slug = ?").bind(slug).first();
      if (!row || !row.url) {
        return new Response("লিংকটি খুঁজে পাওয়া যায়নি!", { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8" } });
      }

      const ua = request.headers.get("User-Agent") || "";
      const purpose = (request.headers.get("Purpose") || request.headers.get("Sec-Purpose") || "").toLowerCase();
      const isBotOrPrefetch =
        request.method !== "GET" ||
        !ua.includes("Mozilla/") ||
        BOT_REGEX.test(ua) ||
        purpose.includes("prefetch") ||
        purpose.includes("preview") ||
        purpose.includes("prerender");

      if (isBotOrPrefetch) {
        return new Response(null, {
          status: 302,
          headers: { "Location": row.url, "Cache-Control": "no-store" }
        });
      }

      const cfg = await getSettings(env.DB);
      const bucket = Math.floor(Date.now() / 60000);
      const token = await signToken(`${slug}:${bucket}`, cfg.admin_pass);
      const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow">
<title>Redirecting...</title></head><body><script>
(function(){
  var u=${JSON.stringify(row.url)};
  if(navigator.webdriver||document.visibilityState==='prerender'){location.replace(u);return;}
  var c=typeof AbortController!=='undefined'?new AbortController():null;
  var tm=setTimeout(function(){if(c)c.abort();location.replace(u);},450);
  fetch('/_hit',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({slug:${JSON.stringify(slug)},t:${JSON.stringify(token)}}),keepalive:true,signal:c?c.signal:undefined})
  .then(function(){clearTimeout(tm);location.replace(u);})
  .catch(function(){clearTimeout(tm);location.replace(u);});
})();
</script><noscript><meta http-equiv="refresh" content="0;url=${esc(row.url)}"></noscript></body></html>`;

      return new Response(html, {
        headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store, no-cache, must-revalidate" }
      });
    }

    if (path === "/favicon.ico" || path === "/robots.txt") return new Response("", { status: 404 });

    await initDB(env.DB);
    const cfg = await getSettings(env.DB);
    const baseUrl = (cfg.base_url || url.origin).replace(/\/+$/, "");
    const today = getTodayBD();
    const safeMode = url.searchParams.get("safe") === "1";

    // ৩. এডমিন লগইন ও লগআউট
    if (path === "/admin/login" && request.method === "POST") {
      const form = await request.formData();
      if (form.get("password") === cfg.admin_pass) {
        return new Response(null, {
          status: 302,
          headers: {
            "Location": "/admin",
            "Set-Cookie": `admin_auth=${encodeURIComponent(cfg.admin_pass)}; Path=/; HttpOnly; SameSite=Lax; Secure`
          }
        });
      }
      return htmlResponse(adminLoginPage(cfg, "পাসওয়ার্ড ভুল হয়েছে!"));
    }

    if (path === "/admin/logout") {
      return new Response(null, { status: 302, headers: { "Location": "/admin", "Set-Cookie": "admin_auth=; Path=/; Max-Age=0" } });
    }

    // ৪. ইউজার রেজিস্টার, লগইন ও লগআউট
    if (path === "/user/register" && request.method === "POST") {
      if (cfg.allow_signup !== "1") return htmlResponse(`<script>alert('নতুন রেজিস্ট্রেশন বর্তমানে বন্ধ আছে!');location.href='/';</script>`);
      const form = await request.formData();
      const uname = (form.get("username") || "").trim().toLowerCase().replace(/[^a-z0-9_]/g, "");
      const pass = (form.get("password") || "").trim();
      if (uname.length < 3 || pass.length < 4 || uname === "admin") {
        return htmlResponse(`<script>alert('ইউজারনেম কমপক্ষে ৩ অক্ষর এবং পাসওয়ার্ড ৪ অক্ষরের হতে হবে!');location.href='/';</script>`);
      }
      try {
        await env.DB.prepare("INSERT INTO users (username, password) VALUES (?, ?)").bind(uname, pass).run();
      } catch (e) {
        return htmlResponse(`<script>alert('এই ইউজারনেমটি আগেই নেওয়া হয়েছে!');location.href='/';</script>`);
      }
      const sig = await signToken(`${uname}:${pass}`, cfg.admin_pass);
      return new Response(null, {
        status: 302,
        headers: { "Location": "/", "Set-Cookie": `user_auth=${encodeURIComponent(uname + "|" + sig)}; Path=/; HttpOnly; SameSite=Lax; Secure` }
      });
    }

    if (path === "/user/login" && request.method === "POST") {
      const form = await request.formData();
      const uname = (form.get("username") || "").trim().toLowerCase();
      const pass = (form.get("password") || "").trim();
      const u = await env.DB.prepare("SELECT username, password FROM users WHERE username = ?").bind(uname).first();
      if (!u || u.password !== pass) {
        return htmlResponse(`<script>alert('ইউজারনেম বা পাসওয়ার্ড ভুল!');location.href='/';</script>`);
      }
      const sig = await signToken(`${u.username}:${u.password}`, cfg.admin_pass);
      return new Response(null, {
        status: 302,
        headers: { "Location": "/", "Set-Cookie": `user_auth=${encodeURIComponent(u.username + "|" + sig)}; Path=/; HttpOnly; SameSite=Lax; Secure` }
      });
    }

    if (path === "/user/logout") {
      return new Response(null, { status: 302, headers: { "Location": "/", "Set-Cookie": "user_auth=; Path=/; Max-Age=0" } });
    }

    // ৫. ইউজার প্যানেল (/)
    if (path === "/" || path.startsWith("/user/")) {
      const user = await getLoggedUser(request, env.DB, cfg.admin_pass);
      const patches = await getPatches(env.DB, "user");
      if (!user) return htmlResponse(applyPatches(userAuthPage(cfg), patches, false));

      if (path === "/user/create" && request.method === "POST") {
        const form = await request.formData();
        let dest = (form.get("url") || "").trim();
        let title = (form.get("title") || "").trim();
        let slug = (form.get("slug") || "").trim().replace(/[^a-zA-Z0-9_-]/g, "");
        if (!dest) return Response.redirect(url.origin + "/", 302);
        if (!/^https?:\/\//i.test(dest)) dest = "https://" + dest;
        if (!slug) slug = genSlug();
        if (["admin", "user", "_hit", "favicon.ico", "robots.txt"].includes(slug.toLowerCase())) slug += "1";
        try {
          await env.DB.prepare("INSERT INTO links (slug, url, clicks, title, owner) VALUES (?, ?, 0, ?, ?)")
            .bind(slug, dest, title, user.username).run();
        } catch (e) {
          return htmlResponse(`<script>alert('এই শর্ট কোডটি আগেই ব্যবহৃত হয়েছে!');location.href='/';</script>`);
        }
        return Response.redirect(url.origin + "/", 302);
      }

      if (path === "/user/delete" && request.method === "POST") {
        const slug = (await request.formData()).get("slug");
        await env.DB.prepare("DELETE FROM links WHERE slug = ? AND owner = ?").bind(slug, user.username).run();
        await env.DB.prepare("DELETE FROM country_stats WHERE slug = ? AND NOT EXISTS (SELECT 1 FROM links WHERE slug = ?)").bind(slug, slug).run();
        return Response.redirect(url.origin + "/", 302);
      }

      if (path === "/user/stats") {
        const slug = url.searchParams.get("slug") || "";
        const link = await env.DB.prepare("SELECT * FROM links WHERE slug = ? AND owner = ?").bind(slug, user.username).first();
        if (!link) return Response.redirect(url.origin + "/", 302);
        const cStats = await getLinkCountryStats(env.DB, slug, today);
        return htmlResponse(applyPatches(statsPage(cfg, link, cStats, baseUrl, "/"), patches, false));
      }

      const links = (await env.DB.prepare("SELECT rowid, slug, url, clicks, title FROM links WHERE owner = ? ORDER BY rowid DESC").bind(user.username).all()).results || [];
      const topCountries = await getOwnerCountrySummary(env.DB, user.username, today);
      return htmlResponse(applyPatches(userDashboardPage(cfg, user, links, topCountries, baseUrl), patches, false));
    }

    // ৬. এডমিন প্যানেল (/admin*)
    const cookies = request.headers.get("Cookie") || "";
    const isAdmin = cookies.split(";").some(c => c.trim() === `admin_auth=${encodeURIComponent(cfg.admin_pass)}`);
    if (!isAdmin) return htmlResponse(adminLoginPage(cfg));

    ctx.waitUntil(env.DB.prepare("DELETE FROM click_log WHERE ts < ?").bind(Math.floor(Date.now() / 1000) - 86400).run());
    const patches = await getPatches(env.DB, "admin");

    if (path === "/admin/settings") {
      if (request.method === "POST") {
        const form = await request.formData();
        await saveSetting(env.DB, "site_name", (form.get("site_name") || "").trim() || "CineVibe Link Pro");
        await saveSetting(env.DB, "base_url", (form.get("base_url") || "").trim().replace(/\/+$/, ""));
        await saveSetting(env.DB, "notice_text", (form.get("notice_text") || "").trim());
        await saveSetting(env.DB, "allow_signup", form.get("allow_signup") === "1" ? "1" : "0");
        await saveSetting(env.DB, "theme_color", (form.get("theme_color") || "#2563eb").trim());
        await saveSetting(env.DB, "dark_mode", form.get("dark_mode") === "1" ? "1" : "0");

        const newPass = (form.get("admin_pass") || "").trim();
        const headers = { "Location": "/admin" };
        if (newPass) {
          await saveSetting(env.DB, "admin_pass", newPass);
          headers["Set-Cookie"] = `admin_auth=${encodeURIComponent(newPass)}; Path=/; HttpOnly; SameSite=Lax; Secure`;
        }
        return new Response(null, { status: 302, headers });
      }
      return htmlResponse(applyPatches(settingsPage(cfg, url.origin), patches, safeMode));
    }

    if (path === "/admin/patches") {
      if (request.method === "POST") {
        const form = await request.formData();
        const action = form.get("action") || "add";
        if (action === "add") {
          const name = (form.get("name") || "").trim();
          if (name) {
            await env.DB.prepare("INSERT INTO patches (name, enabled, scope, target, css, html, js) VALUES (?, ?, ?, ?, ?, ?, ?)")
              .bind(name, form.get("enabled") === "1" ? 1 : 0, form.get("scope") || "both", (form.get("target") || "body").trim() || "body", form.get("css") || "", form.get("html") || "", form.get("js") || "").run();
          }
        } else if (action === "toggle") {
          await env.DB.prepare("UPDATE patches SET enabled = CASE WHEN enabled=1 THEN 0 ELSE 1 END WHERE id = ?").bind(form.get("id")).run();
        } else if (action === "delete") {
          await env.DB.prepare("DELETE FROM patches WHERE id = ?").bind(form.get("id")).run();
        }
        return Response.redirect(url.origin + "/admin/patches", 302);
      }
      const allPatches = (await env.DB.prepare("SELECT * FROM patches ORDER BY id DESC").all()).results || [];
      return htmlResponse(applyPatches(patchesPage(cfg, allPatches), patches, safeMode));
    }

    if (path === "/admin/users") {
      if (request.method === "POST") {
        const uname = (await request.formData()).get("username");
        if (uname) {
          await env.DB.prepare("DELETE FROM users WHERE username = ?").bind(uname).run();
          await env.DB.prepare("DELETE FROM links WHERE owner = ?").bind(uname).run();
        }
        return Response.redirect(url.origin + "/admin/users", 302);
      }
      const users = (await env.DB.prepare("SELECT u.username, u.created_at, COUNT(l.slug) as total_links, COALESCE(SUM(l.clicks),0) as total_clicks FROM users u LEFT JOIN links l ON u.username = l.owner GROUP BY u.username ORDER BY u.created_at DESC").all()).results || [];
      return htmlResponse(applyPatches(usersPage(cfg, users), patches, safeMode));
    }

    if (path === "/admin/create" && request.method === "POST") {
      const form = await request.formData();
      let dest = (form.get("url") || "").trim();
      let title = (form.get("title") || "").trim();
      let slug = (form.get("slug") || "").trim().replace(/[^a-zA-Z0-9_-]/g, "");
      if (!dest) return Response.redirect(url.origin + "/admin", 302);
      if (!/^https?:\/\//i.test(dest)) dest = "https://" + dest;
      if (!slug) slug = genSlug();
      if (["admin", "user", "_hit", "favicon.ico", "robots.txt"].includes(slug.toLowerCase())) slug += "1";
      try {
        await env.DB.prepare("INSERT INTO links (slug, url, clicks, title, owner) VALUES (?, ?, 0, ?, 'admin')")
          .bind(slug, dest, title).run();
      } catch (e) {
        return htmlResponse(`<script>alert('এই শর্ট কোডটি আগেই আছে!');location.href='/admin';</script>`);
      }
      return Response.redirect(url.origin + "/admin", 302);
    }

    if (path === "/admin/edit") {
      if (request.method === "POST") {
        const form = await request.formData();
        const oldSlug = form.get("old_slug");
        const newSlug = (form.get("slug") || "").trim().replace(/[^a-zA-Z0-9_-]/g, "");
        let dest = (form.get("url") || "").trim();
        const title = (form.get("title") || "").trim();
        const reset = form.get("reset_clicks") === "1";
        if (!dest || !newSlug) return Response.redirect(url.origin + "/admin", 302);
        if (!/^https?:\/\//i.test(dest)) dest = "https://" + dest;
        try {
          if (reset) {
            await env.DB.prepare("UPDATE links SET slug = ?, url = ?, title = ?, clicks = 0 WHERE slug = ?").bind(newSlug, dest, title, oldSlug).run();
            await env.DB.prepare("DELETE FROM country_stats WHERE slug = ?").bind(oldSlug).run();
          } else {
            await env.DB.prepare("UPDATE links SET slug = ?, url = ?, title = ? WHERE slug = ?").bind(newSlug, dest, title, oldSlug).run();
            if (newSlug !== oldSlug) await env.DB.prepare("UPDATE country_stats SET slug = ? WHERE slug = ?").bind(newSlug, oldSlug).run();
          }
        } catch (e) {
          return htmlResponse(`<script>alert('এই শর্ট কোডটি অন্য লিংকে আছে!');history.back();</script>`);
        }
        return Response.redirect(url.origin + "/admin", 302);
      }
      const link = await env.DB.prepare("SELECT * FROM links WHERE slug = ?").bind(url.searchParams.get("slug") || "").first();
      if (!link) return Response.redirect(url.origin + "/admin", 302);
      return htmlResponse(applyPatches(editPage(cfg, link), patches, safeMode));
    }

    if (path === "/admin/delete" && request.method === "POST") {
      const slug = (await request.formData()).get("slug");
      if (slug) {
        await env.DB.prepare("DELETE FROM links WHERE slug = ?").bind(slug).run();
        await env.DB.prepare("DELETE FROM country_stats WHERE slug = ?").bind(slug).run();
      }
      return Response.redirect(url.origin + "/admin", 302);
    }

    if (path === "/admin/stats") {
      const slug = url.searchParams.get("slug") || "";
      const link = await env.DB.prepare("SELECT * FROM links WHERE slug = ?").bind(slug).first();
      if (!link) return Response.redirect(url.origin + "/admin", 302);
      const cStats = await getLinkCountryStats(env.DB, slug, today);
      return htmlResponse(applyPatches(statsPage(cfg, link, cStats, baseUrl, "/admin"), patches, safeMode));
    }

    const q = (url.searchParams.get("q") || "").trim();
    const sort = url.searchParams.get("sort") === "clicks" ? "clicks DESC, rowid DESC" : "rowid DESC";
    const ownerFilter = url.searchParams.get("owner") || "all";

    let where = [], params = [];
    if (ownerFilter !== "all") { where.push("owner = ?"); params.push(ownerFilter); }
    if (q) { where.push("(slug LIKE ? OR url LIKE ? OR title LIKE ?)"); params.push(`%${q}%`, `%${q}%`, `%${q}%`); }
    const sql = `SELECT rowid, slug, url, clicks, title, owner FROM links ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY ${sort}`;
    const links = (await env.DB.prepare(sql).bind(...params).all()).results || [];

    const topCountries = (await env.DB.prepare(
      `SELECT country, SUM(clicks) as total, SUM(CASE WHEN day = ? THEN clicks ELSE 0 END) as today_clicks FROM country_stats GROUP BY country ORDER BY total DESC LIMIT 12`
    ).bind(today).all()).results || [];

    const todayTotalRow = await env.DB.prepare("SELECT COALESCE(SUM(clicks), 0) as c FROM country_stats WHERE day = ?").bind(today).first();
    const todayTotal = todayTotalRow ? todayTotalRow.c : 0;

    return htmlResponse(applyPatches(adminDashboardPage(cfg, links, topCountries, todayTotal, baseUrl, q, url.searchParams.get("sort") || "new", ownerFilter), patches, safeMode));
  }
};

function getTodayBD() { return new Date(Date.now() + 6 * 3600 * 1000).toISOString().slice(0, 10); }
function genSlug() { const c = "abcdefghjkmnpqrstuvwxyz23456789"; return Array.from({ length: 6 }, () => c[Math.floor(Math.random() * c.length)]).join(""); }
function flag(cc) { return (!cc || cc === "XX" || cc.length !== 2) ? "🌐" : cc.toUpperCase().replace(/./g, c => String.fromCodePoint(127397 + c.charCodeAt(0))); }

async function signToken(text, secret) {
  const data = new TextEncoder().encode(text + ":" + secret);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, "0")).join("").slice(0, 24);
}

async function getLoggedUser(request, db, secret) {
  const raw = (request.headers.get("Cookie") || "").split(";").map(c => c.trim()).find(c => c.startsWith("user_auth="));
  if (!raw) return null;
  const [uname, sig] = decodeURIComponent(raw.slice(10)).split("|");
  if (!uname || !sig) return null;
  const u = await db.prepare("SELECT username, password FROM users WHERE username = ?").bind(uname).first();
  return (u && sig === await signToken(`${u.username}:${u.password}`, secret)) ? u : null;
}

async function ensureClickLog(db) {
  await db.prepare("CREATE TABLE IF NOT EXISTS click_log (k TEXT PRIMARY KEY, ts INTEGER)").run();
}

async function initDB(db) {
  await db.prepare("CREATE TABLE IF NOT EXISTS links (slug TEXT PRIMARY KEY, url TEXT NOT NULL, clicks INTEGER DEFAULT 0, title TEXT DEFAULT '', owner TEXT DEFAULT 'admin')").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS country_stats (slug TEXT, country TEXT, day TEXT, clicks INTEGER DEFAULT 0, PRIMARY KEY (slug, country, day))").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS click_log (k TEXT PRIMARY KEY, ts INTEGER)").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP)").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)").run();
  await db.prepare("CREATE TABLE IF NOT EXISTS patches (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, enabled INTEGER DEFAULT 1, scope TEXT DEFAULT 'both', target TEXT DEFAULT 'body', css TEXT DEFAULT '', html TEXT DEFAULT '', js TEXT DEFAULT '')").run();
  try { await db.prepare("SELECT title FROM links LIMIT 1").first(); } catch (e) { try { await db.prepare("ALTER TABLE links ADD COLUMN title TEXT DEFAULT ''").run(); } catch (_) {} }
  try { await db.prepare("SELECT owner FROM links LIMIT 1").first(); } catch (e) { try { await db.prepare("ALTER TABLE links ADD COLUMN owner TEXT DEFAULT 'admin'").run(); } catch (_) {} }
}

async function getSettings(db) {
  const { results } = await db.prepare("SELECT key, value FROM settings").all();
  const m = {};
  for (const r of (results || [])) m[r.key] = r.value;
  return {
    site_name: m.site_name || "CineVibe Link Pro",
    admin_pass: m.admin_pass || DEFAULT_PASS,
    base_url: m.base_url || "",
    notice_text: m.notice_text || "",
    allow_signup: m.allow_signup ?? "1",
    theme_color: m.theme_color || "#2563eb",
    dark_mode: m.dark_mode ?? "1"
  };
}

async function saveSetting(db, key, val) { await db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)").bind(key, val).run(); }
async function getPatches(db, area) { return (await db.prepare("SELECT * FROM patches WHERE enabled = 1 AND (scope = 'both' OR scope = ?) ORDER BY id ASC").bind(area).all()).results || []; }
async function getLinkCountryStats(db, slug, today) { return (await db.prepare("SELECT country, SUM(clicks) as total, SUM(CASE WHEN day = ? THEN clicks ELSE 0 END) as today_clicks FROM country_stats WHERE slug = ? GROUP BY country ORDER BY total DESC").bind(today, slug).all()).results || []; }
async function getOwnerCountrySummary(db, owner, today) { return (await db.prepare("SELECT c.country, SUM(c.clicks) as total, SUM(CASE WHEN c.day = ? THEN c.clicks ELSE 0 END) as today_clicks FROM country_stats c JOIN links l ON c.slug = l.slug WHERE l.owner = ? GROUP BY c.country ORDER BY total DESC LIMIT 8").bind(today, owner).all()).results || []; }

function applyPatches(html, patches, safeMode) {
  if (safeMode || !patches || !patches.length) return html;
  const css = patches.filter(p => p.css).map(p => p.css).join("\n");
  const scripts = patches.map(p => {
    const htmlInsert = p.html ? `try{var el=document.querySelector(${JSON.stringify(p.target || "body")});if(el)el.insertAdjacentHTML('beforeend',${JSON.stringify(p.html)});}catch(e){console.error(e);}` : "";
    const jsRun = p.js ? `try{${p.js}}catch(e){console.error(e);}` : "";
    return htmlInsert + jsRun;
  }).join("\n");
  return html.replace("</head>", `<style>${css}</style></head>`).replace("</body>", `<script>${scripts}</script></body>`);
}

function esc(s) { return String(s || "").replace(/[&<>"']/g, m => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m])); }
function htmlResponse(html) { return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8" } }); }

function baseCss(cfg) {
  const dark = cfg.dark_mode === "1";
  const bg = dark ? "#0b1120" : "#f3f4f6", card = dark ? "#111827" : "#ffffff", txt = dark ? "#f8fafc" : "#111827", sub = dark ? "#94a3b8" : "#6b7280", brd = dark ? "#1f2937" : "#e5e7eb", inp = dark ? "#0f172a" : "#f9fafb";
  return `*{box-sizing:border-box}body{font-family:system-ui,-apple-system,sans-serif;background:${bg};color:${txt};margin:0;padding:12px}.wrap{max-width:720px;margin:auto}.hdr{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:12px;background:${card};padding:12px;border-radius:12px;border:1px solid ${brd}}.hdr h2{margin:0;font-size:18px}.nav{display:flex;gap:6px;flex-wrap:wrap}.pill{background:${inp};color:${txt};border:1px solid ${brd};padding:6px 10px;border-radius:8px;text-decoration:none;font-size:12px;font-weight:600}.pill.active{background:${cfg.theme_color};color:#fff;border-color:${cfg.theme_color}}.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:12px}.stat{background:${card};border:1px solid ${brd};padding:10px;border-radius:10px;text-align:center}.stat b{font-size:20px;display:block;color:${cfg.theme_color === "#111827" && dark ? "#60a5fa" : cfg.theme_color}}.stat span{font-size:11px;color:${sub}}.box,.card{background:${card};border:1px solid ${brd};padding:14px;border-radius:12px;margin-bottom:12px}input,select,textarea{width:100%;padding:10px;margin-bottom:10px;border:1px solid ${brd};background:${inp};color:${txt};border-radius:8px;font-size:14px;font-family:inherit}textarea{min-height:80px;font-family:monospace}.btn{width:100%;padding:11px;background:${cfg.theme_color};color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:700;cursor:pointer}.c-wrap{display:flex;gap:6px;flex-wrap:wrap;margin-top:6px}.c-tag{background:${inp};border:1px solid ${brd};padding:4px 8px;border-radius:6px;font-size:12px;font-weight:600}.top{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}.title{font-weight:700;font-size:15px;margin-bottom:4px}.short{color:#60a5fa;font-weight:600;text-decoration:none;word-break:break-all;font-size:13px}.badge{background:#065f46;color:#d1fae5;padding:3px 9px;border-radius:20px;font-size:12px;font-weight:700}.dest{color:${sub};font-size:12px;margin:6px 0;word-break:break-all}.actions{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}.act{border:none;padding:6px 10px;border-radius:6px;cursor:pointer;font-size:12px;text-decoration:none;font-weight:600}.copy{background:#334155;color:#f8fafc}.edit{background:#1e3a8a;color:#dbeafe}.statbtn{background:#064e3b;color:#d1fae5}.del{background:#7f1d1d;color:#fee2e2}.notice{background:#1e3a8a;color:#eff6ff;padding:10px 12px;border-radius:10px;margin-bottom:12px;font-size:13px;font-weight:500}label{display:block;font-size:12px;font-weight:600;margin-bottom:4px;color:${sub}}table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:8px;border-bottom:1px solid ${brd};text-align:left}`;
}

function adminNav(cfg, active) {
  return `<div class="hdr"><h2>🎬 ${esc(cfg.site_name)}</h2><div class="nav">
    <a class="pill ${active==="links"?"active":""}" href="/admin">🔗 লিংক</a>
    <a class="pill ${active==="patches"?"active":""}" href="/admin/patches">🧩 Patch</a>
    <a class="pill ${active==="users"?"active":""}" href="/admin/users">👥 ইউজার</a>
    <a class="pill ${active==="settings"?"active":""}" href="/admin/settings">⚙️ সেটিংস</a>
    <a class="pill" href="/" target="_blank">🌐 সাইট</a>
    <a class="pill" href="/admin/logout" style="color:#f87171">লগআউট</a></div></div>`;
}

function adminLoginPage(cfg, err = "") {
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>এডমিন লগইন</title><style>${baseCss(cfg)}body{display:flex;justify-content:center;align-items:center;min-height:100vh}.box{width:100%;max-width:340px}</style></head><body><div class="box"><h2 style="margin:0 0 12px">🔐 এডমিন প্যানেল</h2>${err?`<p style="color:#f87171;font-size:13px">${esc(err)}</p>`:""}<form method="POST" action="/admin/login"><input type="password" name="password" placeholder="এডমিন পাসওয়ার্ড দিন" required><button class="btn" type="submit">লগইন</button></form></div></body></html>`;
}

function adminDashboardPage(cfg, links, countries, todayTotal, baseUrl, q, sort, ownerFilter) {
  const totalClicks = links.reduce((a, b) => a + (b.clicks || 0), 0);
  const cTags = countries.map(c => `<span class="c-tag">${flag(c.country)} ${esc(c.country)}: <b>${c.total}</b> (আজ ${c.today_clicks})</span>`).join("");
  const rows = links.map(l => {
    const shortUrl = `${baseUrl}/${esc(l.slug)}`;
    return `<div class="card">${l.title?`<div class="title">${esc(l.title)} <span style="font-size:11px;opacity:.6">(${esc(l.owner)})</span></div>`:`<div style="font-size:11px;opacity:.6;margin-bottom:3px">ইউজার: ${esc(l.owner)}</div>`}<div class="top"><a class="short" href="${shortUrl}" target="_blank">${shortUrl}</a><span class="badge">👆 ${l.clicks} ক্লিক</span></div><div class="dest">${esc(l.url)}</div><div class="actions"><button class="act copy" onclick="navigator.clipboard.writeText('${shortUrl}');this.innerText='কপি হয়েছে!'">কপি</button><a class="act statbtn" href="/admin/stats?slug=${encodeURIComponent(l.slug)}">📊 দেশ/স্ট্যাটাস</a><a class="act edit" href="/admin/edit?slug=${encodeURIComponent(l.slug)}">এডিট</a><form method="POST" action="/admin/delete" onsubmit="return confirm('ডিলিট করবেন?')" style="margin:0"><input type="hidden" name="slug" value="${esc(l.slug)}"><button class="act del" type="submit">ডিলিট</button></form></div></div>`;
  }).join("");
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(cfg.site_name)}</title><style>${baseCss(cfg)}</style></head><body><div class="wrap">${adminNav(cfg, "links")}<div class="stats"><div class="stat"><b>${links.length}</b><span>মোট লিংক</span></div><div class="stat"><b>${todayTotal}</b><span>আজকের ক্লিক</span></div><div class="stat"><b>${totalClicks}</b><span>মোট ক্লিক</span></div></div>${cTags?`<div class="box"><b style="font-size:13px">🌍 দেশ অনুযায়ী আসল ক্লিক</b><div class="c-wrap">${cTags}</div></div>`:""}<div class="box"><form method="POST" action="/admin/create"><input type="url" name="url" placeholder="আসল লিংক দিন (https://...)" required><input type="text" name="title" placeholder="লিংকের নাম / নোট (ঐচ্ছিক)"><input type="text" name="slug" placeholder="শর্ট কোড (খালি রাখলে অটো হবে)"><button class="btn" type="submit">+ নতুন লিংক বানান</button></form></div><form method="GET" action="/admin" style="display:flex;gap:6px;margin-bottom:12px;flex-wrap:wrap"><input type="text" name="q" value="${esc(q)}" placeholder="🔍 খুঁজুন..." style="flex:1;margin:0;min-width:140px"><select name="owner" onchange="this.form.submit()" style="width:auto;margin:0"><option value="all" ${ownerFilter==="all"?"selected":""}>সব লিংক</option><option value="admin" ${ownerFilter==="admin"?"selected":""}>শুধু এডমিন</option></select><select name="sort" onchange="this.form.submit()" style="width:auto;margin:0"><option value="new" ${sort==="new"?"selected":""}>নতুন আগে</option><option value="clicks" ${sort==="clicks"?"selected":""}>বেশি ক্লিক</option></select></form>${rows||'<p style="text-align:center;opacity:.6">কোনো লিংক নেই।</p>'}</div></body></html>`;
}

function statsPage(cfg, link, cStats, baseUrl, backUrl) {
  const totalToday = cStats.reduce((a, b) => a + (b.today_clicks || 0), 0);
  const trs = cStats.map(c => `<tr><td>${flag(c.country)} ${esc(c.country)}</td><td><b>${c.today_clicks}</b></td><td><b>${c.total}</b></td></tr>`).join("");
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>দেশভিত্তিক স্ট্যাটাস</title><style>${baseCss(cfg)}</style></head><body><div class="wrap"><div class="hdr"><h2>📊 দেশভিত্তিক ক্লিক</h2><a class="pill" href="${backUrl}">← ফিরে যান</a></div><div class="box"><div class="title">${esc(link.title||link.slug)}</div><div class="short">${baseUrl}/${esc(link.slug)}</div><div class="stats" style="margin-top:10px;margin-bottom:0"><div class="stat"><b>${totalToday}</b><span>আজকের ক্লিক</span></div><div class="stat"><b>${link.clicks}</b><span>মোট ক্লিক</span></div><div class="stat"><b>${cStats.length}</b><span>মোট দেশ</span></div></div></div><div class="box"><table><thead><tr><th>দেশ</th><th>আজকের ক্লিক</th><th>মোট ক্লিক</th></tr></thead><tbody>${trs||'<tr><td colspan="3" style="text-align:center;opacity:.6">এখনো কোনো আসল ক্লিক পড়েনি।</td></tr>'}</tbody></table></div></div></body></html>`;
}

function patchesPage(cfg, allPatches) {
  const list = allPatches.map(p => `<div class="card"><div class="top"><div class="title">🧩 ${esc(p.name)} <span style="font-size:11px;opacity:.7">(${esc(p.scope)})</span></div><span class="badge" style="background:${p.enabled?"#065f46":"#7f1d1d"}">${p.enabled?"চালু (ON)":"বন্ধ (OFF)"}</span></div><div class="actions"><form method="POST" action="/admin/patches" style="margin:0"><input type="hidden" name="action" value="toggle"><input type="hidden" name="id" value="${p.id}"><button class="act edit" type="submit">${p.enabled?"বন্ধ করুন":"চালু করুন"}</button></form><form method="POST" action="/admin/patches" onsubmit="return confirm('ডিলিট করবেন?')" style="margin:0"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="${p.id}"><button class="act del" type="submit">ডিলিট</button></form></div></div>`).join("");
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Patch Engine</title><style>${baseCss(cfg)}</style></head><body><div class="wrap">${adminNav(cfg,"patches")}<div class="box"><h3 style="margin:0 0 8px">🧩 অটো কোড / ফিচার যুক্ত করুন</h3><form method="POST" action="/admin/patches"><input type="hidden" name="action" value="add"><label>আপডেটের নাম *</label><input type="text" name="name" placeholder="যেমন: হেডার নাম বাদ" required><label>কোথায় কাজ করবে?</label><select name="scope"><option value="both">সব জায়গায় (এডমিন + ইউজার)</option><option value="user">শুধু ইউজার ড্যাশবোর্ডে</option><option value="admin">শুধু এডমিন প্যানেলে</option></select><label>স্ট্যাটাস ও HTML টার্গেট (ঐচ্ছিক)</label><div style="display:flex;gap:8px"><select name="enabled" style="width:120px"><option value="1">✅ চালু (ON)</option><option value="0">⛔ বন্ধ</option></select><input type="text" name="target" placeholder="Target CSS selector (ফাঁকা রাখলে body)"></div><label>🎨 CSS কোড (ঐচ্ছিক)</label><textarea name="css"></textarea><label>🧱 HTML কোড (ঐচ্ছিক)</label><textarea name="html"></textarea><label>⚡ JavaScript কোড (ঐচ্ছিক)</label><textarea name="js"></textarea><button class="btn" type="submit">সেভ ও অটো আপডেট করুন</button></form></div>${list}</div></body></html>`;
}

function usersPage(cfg, users) {
  const trs = users.map(u => `<tr><td><b>${esc(u.username)}</b></td><td>${u.total_links}</td><td>${u.total_clicks}</td><td><form method="POST" action="/admin/users" onsubmit="return confirm('ইউজার ও তার সব লিংক ডিলিট করবেন?')" style="margin:0"><input type="hidden" name="username" value="${esc(u.username)}"><button class="act del" type="submit">ডিলিট</button></form></td></tr>`).join("");
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ইউজার ম্যানেজমেন্ট</title><style>${baseCss(cfg)}</style></head><body><div class="wrap">${adminNav(cfg,"users")}<div class="box"><h3 style="margin:0 0 10px">👥 রেজিস্টার্ড ইউজার (${users.length})</h3><table><thead><tr><th>ইউজার</th><th>লিংক</th><th>ক্লিক</th><th>অ্যাকশন</th></tr></thead><tbody>${trs||'<tr><td colspan="4" style="text-align:center;opacity:.6">এখনো কোনো ইউজার নেই।</td></tr>'}</tbody></table></div></div></body></html>`;
}

function settingsPage(cfg, origin) {
  const colors = [["#2563eb","নীল (Blue)"],["#111827","কালো (Dark)"],["#059669","সবুজ (Green)"],["#7c3aed","বেগুনি (Purple)"],["#dc2626","লাল (Red)"]];
  const opts = colors.map(([v, n]) => `<option value="${v}" ${cfg.theme_color===v?"selected":""}>${n}</option>`).join("");
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>সেটিংস</title><style>${baseCss(cfg)}</style></head><body><div class="wrap">${adminNav(cfg,"settings")}<div class="box"><form method="POST" action="/admin/settings"><label>ড্যাশবোর্ডের নাম (Title)</label><input type="text" name="site_name" value="${esc(cfg.site_name)}" required><label>শর্ট লিংকের মূল ডোমেইন / Base URL</label><input type="url" name="base_url" value="${esc(cfg.base_url)}" placeholder="${esc(origin)}"><label>ইউজারদের জন্য নোটিশ ব্যানার</label><input type="text" name="notice_text" value="${esc(cfg.notice_text)}"><label>থিমের রং</label><select name="theme_color">${opts}</select><label>নতুন এডমিন পাসওয়ার্ড (না বদলালে খালি রাখুন)</label><input type="text" name="admin_pass" placeholder="নতুন পাসওয়ার্ড..."><label style="display:flex;align-items:center;gap:8px;margin:8px 0"><input type="checkbox" name="allow_signup" value="1" ${cfg.allow_signup==="1"?"checked":""} style="width:auto;margin:0"> নতুন ইউজার রেজিস্ট্রেশন চালু রাখুন</label><label style="display:flex;align-items:center;gap:8px;margin:8px 0 14px"><input type="checkbox" name="dark_mode" value="1" ${cfg.dark_mode==="1"?"checked":""} style="width:auto;margin:0"> ডার্ক মোড (Dark Mode)</label><button class="btn" type="submit">সেটিংস সেভ করুন</button></form></div></div></body></html>`;
}

function editPage(cfg, link) {
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>লিংক এডিট</title><style>${baseCss(cfg)}</style></head><body><div class="wrap"><div class="hdr"><h2>✏️ লিংক এডিট</h2><a class="pill" href="/admin">← ফিরে যান</a></div><div class="box"><form method="POST" action="/admin/edit"><input type="hidden" name="old_slug" value="${esc(link.slug)}"><label>লিংকের নাম</label><input type="text" name="title" value="${esc(link.title)}"><label>শর্ট কোড</label><input type="text" name="slug" value="${esc(link.slug)}" required><label>আসল লিংক</label><input type="url" name="url" value="${esc(link.url)}" required><label style="display:flex;align-items:center;gap:8px;margin:10px 0 14px"><input type="checkbox" name="reset_clicks" value="1" style="width:auto;margin:0"> ক্লিক রিসেট করুন (বর্তমান: ${link.clicks})</label><button class="btn" type="submit">আপডেট করুন</button></form></div></div></body></html>`;
}

function userAuthPage(cfg) {
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(cfg.site_name)}</title><style>${baseCss(cfg)}</style></head><body><div class="wrap" style="max-width:420px;margin-top:30px"><div class="hdr"><h2>🔗 ${esc(cfg.site_name)}</h2><a class="pill" href="/admin">এডমিন</a></div>${cfg.notice_text?`<div class="notice">📢 ${esc(cfg.notice_text)}</div>`:""}<div class="box"><h3 style="margin:0 0 10px">ইউজার লগইন</h3><form method="POST" action="/user/login"><input type="text" name="username" placeholder="ইউজারনেম" required><input type="password" name="password" placeholder="পাসওয়ার্ড" required><button class="btn" type="submit">লগইন করুন</button></form></div>${cfg.allow_signup==="1"?`<div class="box"><h3 style="margin:0 0 10px">নতুন অ্যাকাউন্ট খুলুন</h3><form method="POST" action="/user/register"><input type="text" name="username" placeholder="ইউজারনেম (ইংরেজি অক্ষর/সংখ্যা)" required><input type="password" name="password" placeholder="পাসওয়ার্ড (কমপক্ষে ৪ অক্ষর)" required><button class="btn" type="submit" style="background:#059669">ফ্রি অ্যাকাউন্ট তৈরি করুন</button></form></div>`:""}</div></body></html>`;
}

function userDashboardPage(cfg, user, links, countries, baseUrl) {
  const totalClicks = links.reduce((a, b) => a + (b.clicks || 0), 0);
  const cTags = countries.map(c => `<span class="c-tag">${flag(c.country)} ${esc(c.country)}: <b>${c.total}</b></span>`).join("");
  const rows = links.map(l => {
    const shortUrl = `${baseUrl}/${esc(l.slug)}`;
    return `<div class="card">${l.title?`<div class="title">${esc(l.title)}</div>`:""}<div class="top"><a class="short" href="${shortUrl}" target="_blank">${shortUrl}</a><span class="badge">👆 ${l.clicks} ক্লিক</span></div><div class="dest">${esc(l.url)}</div><div class="actions"><button class="act copy" onclick="navigator.clipboard.writeText('${shortUrl}');this.innerText='কপি হয়েছে!'">কপি</button><a class="act statbtn" href="/user/stats?slug=${encodeURIComponent(l.slug)}">📊 দেশ/স্ট্যাটাস</a><form method="POST" action="/user/delete" onsubmit="return confirm('ডিলিট করবেন?')" style="margin:0"><input type="hidden" name="slug" value="${esc(l.slug)}"><button class="act del" type="submit">ডিলিট</button></form></div></div>`;
  }).join("");
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(cfg.site_name)}</title><style>${baseCss(cfg)}</style></head><body><div class="wrap"><div class="hdr"><h2>🔗 ${esc(cfg.site_name)}</h2><div class="nav"><span class="pill">👤 ${esc(user.username)}</span><a class="pill" href="/user/logout">লগআউট</a></div></div>${cfg.notice_text?`<div class="notice">📢 ${esc(cfg.notice_text)}</div>`:""}<div class="stats" style="grid-template-columns:1fr 1fr"><div class="stat"><b>${links.length}</b><span>আপনার লিংক</span></div><div class="stat"><b>${totalClicks}</b><span>মোট ক্লিক</span></div></div>${cTags?`<div class="box"><b style="font-size:13px">🌍 কোন দেশ থেকে ক্লিক আসছে</b><div class="c-wrap">${cTags}</div></div>`:""}<div class="box"><form method="POST" action="/user/create"><input type="url" name="url" placeholder="আসল লিংক দিন (https://...)" required><input type="text" name="title" placeholder="লিংকের নাম (ঐচ্ছিক)"><input type="text" name="slug" placeholder="শর্ট কোড (ঐচ্ছিক)"><button class="btn" type="submit">+ নতুন লিংক তৈরি করুন</button></form></div>${rows||'<p style="text-align:center;opacity:.6">এখনো কোনো লিংক বানাননি।</p>'}</div></body></html>`;
      }
