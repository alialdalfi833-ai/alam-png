const SESSION_COOKIE = "png_admin";
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    try {
      if (pathname === "/" && request.method === "GET") {
        return new Response(HOME_HTML, {
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
          },
        });
      }

      if (pathname === "/api/health" && request.method === "GET") {
        const dbOk = Boolean(env.DB);
        const hasHash = Boolean(String(env.ADMIN_PASSWORD_HASH || "").trim());
        const hasSecret = Boolean(String(env.AUTH_SECRET || "").trim());
        return jsonResponse({ ok: true, dbOk, hasHash, hasSecret });
      }

      if (pathname === "/api/session" && request.method === "GET") {
        const isAdmin = await verifyAdminCookie(request, env.AUTH_SECRET);
        return jsonResponse({ ok: true, isAdmin });
      }

      if (pathname === "/api/login" && request.method === "POST") {
        const expectedHash = String(env.ADMIN_PASSWORD_HASH || "").trim().toLowerCase();
        const secret = String(env.AUTH_SECRET || "").trim();
        if (!expectedHash || !secret) {
          return jsonResponse({ ok: false, error: "Auth variables are missing" }, 500);
        }

        const body = await request.json().catch(() => ({}));
        const rawPassword = String(body.password || "");
        if (!rawPassword) {
          return jsonResponse({ ok: false, error: "Password is required" }, 400);
        }

        const actualHash = await sha256Hex(rawPassword);
        if (!timingSafeEqualHex(actualHash, expectedHash)) {
          return jsonResponse({ ok: false, error: "كلمة المرور غير صحيحة" }, 401);
        }

        const exp = Date.now() + SESSION_TTL_MS;
        const token = await signToken(`admin:${exp}`, secret);
        return jsonResponse(
          { ok: true },
          200,
          {
            "Set-Cookie": `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
          }
        );
      }

      if (pathname === "/api/logout" && request.method === "POST") {
        return jsonResponse(
          { ok: true },
          200,
          {
            "Set-Cookie": `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`,
          }
        );
      }

      if (pathname === "/api/items" && request.method === "GET") {
        const q = (url.searchParams.get("q") || "").trim().toLowerCase();
        const category = (url.searchParams.get("category") || "").trim();

        await ensureSchema(env.DB);
        let sql = "SELECT id, title, category, image_url, created_at, updated_at FROM png_items";
        const params = [];
        const clauses = [];

        if (category && category !== "ALL") {
          clauses.push("category = ?");
          params.push(category);
        }
        if (q) {
          clauses.push("LOWER(title) LIKE ?");
          params.push(`%${q}%`);
        }
        if (clauses.length) {
          sql += " WHERE " + clauses.join(" AND ");
        }
        sql += " ORDER BY id DESC";

        const res = await env.DB.prepare(sql).bind(...params).all();
        return jsonResponse({ ok: true, items: res.results || [] });
      }

      if (pathname === "/api/items" && request.method === "POST") {
        const isAdmin = await verifyAdminCookie(request, env.AUTH_SECRET);
        if (!isAdmin) return jsonResponse({ ok: false, error: "غير مصرح" }, 401);

        await ensureSchema(env.DB);
        const body = await request.json().catch(() => ({}));
        const title = String(body.title || "").trim();
        const category = String(body.category || "عام").trim();
        const imageUrl = String(body.image_url || "").trim();

        if (!title || !isSafeHttpUrl(imageUrl)) {
          return jsonResponse({ ok: false, error: "العنوان ورابط HTTPS صحيح مطلوبان" }, 400);
        }

        const inserted = await env.DB
          .prepare("INSERT INTO png_items (title, category, image_url) VALUES (?, ?, ?)")
          .bind(title, category, imageUrl)
          .run();

        return jsonResponse({ ok: true, id: inserted.meta?.last_row_id || null }, 201);
      }

      if (pathname.startsWith("/api/items/") && request.method === "PUT") {
        const isAdmin = await verifyAdminCookie(request, env.AUTH_SECRET);
        if (!isAdmin) return jsonResponse({ ok: false, error: "غير مصرح" }, 401);

        const id = Number(pathname.split("/").pop());
        if (!Number.isInteger(id) || id <= 0) return jsonResponse({ ok: false, error: "معرف غير صالح" }, 400);

        await ensureSchema(env.DB);
        const body = await request.json().catch(() => ({}));
        const title = String(body.title || "").trim();
        const category = String(body.category || "عام").trim();
        const imageUrl = String(body.image_url || "").trim();

        if (!title || !isSafeHttpUrl(imageUrl)) {
          return jsonResponse({ ok: false, error: "العنوان ورابط HTTPS صحيح مطلوبان" }, 400);
        }

        await env.DB
          .prepare(
            "UPDATE png_items SET title = ?, category = ?, image_url = ?, updated_at = datetime('now') WHERE id = ?"
          )
          .bind(title, category, imageUrl, id)
          .run();

        return jsonResponse({ ok: true });
      }

      if (pathname.startsWith("/api/items/") && request.method === "DELETE") {
        const isAdmin = await verifyAdminCookie(request, env.AUTH_SECRET);
        if (!isAdmin) return jsonResponse({ ok: false, error: "غير مصرح" }, 401);

        const id = Number(pathname.split("/").pop());
        if (!Number.isInteger(id) || id <= 0) return jsonResponse({ ok: false, error: "معرف غير صالح" }, 400);

        await ensureSchema(env.DB);
        await env.DB.prepare("DELETE FROM png_items WHERE id = ?").bind(id).run();
        return jsonResponse({ ok: true });
      }

      if (pathname.startsWith("/api/download/") && request.method === "GET") {
        const id = Number(pathname.split("/").pop());
        if (!Number.isInteger(id) || id <= 0) return new Response("Invalid id", { status: 400 });

        await ensureSchema(env.DB);
        const row = await env.DB
          .prepare("SELECT title, image_url FROM png_items WHERE id = ?")
          .bind(id)
          .first();

        if (!row || !isSafeHttpUrl(row.image_url)) {
          return new Response("Not found", { status: 404 });
        }

        const upstream = await fetch(row.image_url, { redirect: "follow" });
        if (!upstream.ok) {
          return new Response("Failed to fetch image", { status: 502 });
        }

        const safeName = sanitizeFileName(row.title || `png-${id}`) + ".png";
        const contentType = upstream.headers.get("Content-Type") || "image/png";

        return new Response(upstream.body, {
          status: 200,
          headers: {
            "Content-Type": contentType,
            "Content-Disposition": `attachment; filename="${safeName}"`,
            "Cache-Control": "public, max-age=86400",
          },
        });
      }

      return jsonResponse({ ok: false, error: "Not found" }, 404);
    } catch (err) {
      return jsonResponse({ ok: false, error: err?.message || "Server error" }, 500);
    }
  },
};

async function ensureSchema(db) {
  await db
    .prepare(
      `CREATE TABLE IF NOT EXISTS png_items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT 'عام',
        image_url TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
      )`
    )
    .run();
}

function isSafeHttpUrl(value) {
  try {
    const u = new URL(value);
    return u.protocol === "https:" || u.protocol === "http:";
  } catch {
    return false;
  }
}

function sanitizeFileName(name) {
  return String(name)
    .replace(/[^a-zA-Z0-9\u0600-\u06FF_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60) || "alam-png";
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function signToken(payload, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const sigHex = [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${btoa(payload)}.${sigHex}`;
}

async function verifyAdminCookie(request, secret) {
  if (!secret) return false;
  const cookieHeader = request.headers.get("Cookie") || "";
  const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([^;]+)`));
  if (!match) return false;

  const raw = decodeURIComponent(match[1]);
  const [payloadB64, sigHex] = raw.split(".");
  if (!payloadB64 || !sigHex) return false;

  let payload = "";
  try {
    payload = atob(payloadB64);
  } catch {
    return false;
  }

  const expectedSig = await signToken(payload, secret).then((t) => t.split(".")[1]);
  if (!timingSafeEqualHex(sigHex.toLowerCase(), expectedSig.toLowerCase())) {
    return false;
  }

  const [role, expStr] = payload.split(":");
  const exp = Number(expStr);
  return role === "admin" && Number.isFinite(exp) && Date.now() < exp;
}

const HOME_HTML = `<!doctype html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>عالم PNG — المنصة الرسمية</title>
  <style>
    :root { color-scheme:dark; --bg:#090909; --gold:#d6ad55; --gold2:#f2d58a; --text:#f8f4e9; --muted:#b8ad98; --line:#49391d; }
    * { box-sizing:border-box; }
    body { margin:0; min-height:100vh; padding:18px; font-family:system-ui,-apple-system,"Segoe UI",sans-serif; background:radial-gradient(ellipse at top,#241b0e 0,#090909 48%); color:var(--text); }
    .wrap { width:100%; max-width:1120px; margin:0 auto; display:flex; flex-direction:column; gap:16px; }
    .official-bar { background:linear-gradient(110deg,#21190d,#100e0a); border:1px solid var(--line); border-right:4px solid var(--gold); border-radius:14px; padding:13px 16px; display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px; font-size:13px; color:var(--muted); }
    .official-bar strong { color:var(--gold2); }
    .top { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; }
    .brand { display:flex; align-items:center; gap:11px; flex-wrap:wrap; }
    .brand-mark { width:42px; height:42px; display:grid; place-items:center; border:1px solid var(--gold); border-radius:12px; color:var(--gold2); background:linear-gradient(145deg,#342711,#100e0a); font-size:24px; }
    h1 { margin:0; font-size:clamp(22px,4vw,30px); color:var(--gold2); }
    .tagline { color:var(--muted); font-size:12px; margin-top:3px; }
    .badge { background:#211a10; border:1px solid var(--line); color:var(--gold2); padding:7px 11px; border-radius:999px; font-size:12px; }
    .panel { background:linear-gradient(145deg,#1a160f,#100f0c); border:1px solid var(--line); border-radius:15px; padding:15px; display:flex; flex-direction:column; gap:11px; box-shadow:0 8px 28px #0005; }
    .stack { display:flex; flex-direction:column; gap:10px; }
    input,select,button,a.btn { border-radius:10px; border:1px solid #574522; padding:12px 13px; font-size:14px; text-decoration:none; text-align:center; min-height:44px; }
    input,select { background:#0d0c09; color:var(--text); width:100%; outline:none; }
    input:focus,select:focus { border-color:var(--gold); box-shadow:0 0 0 2px #d6ad5520; }
    #passInput,#urlInput,#editUrl { direction:ltr; text-align:left; unicode-bidi:plaintext; }
    button,a.btn { background:linear-gradient(135deg,#c49a43,#8f6825); color:#171108; border:1px solid #e2c477; cursor:pointer; font-weight:750; display:inline-block; }
    button.secondary,a.btn.secondary { background:#211b11; color:var(--gold2); border:1px solid var(--line); }
    button.danger { background:#a83232; color:#fff; border-color:#c45b5b; }
    .msg { font-size:14px; color:#fca5a5; min-height:20px; } .ok { color:#9ee6a8; }
    .filters { display:grid; grid-template-columns:2fr 1fr; gap:10px; }
    .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(230px,1fr)); gap:14px; }
    .card { min-width:0; background:linear-gradient(160deg,#1b1710,#100f0c); border:1px solid var(--line); border-radius:15px; padding:11px; display:flex; flex-direction:column; gap:9px; overflow:hidden; }
    .image-wrap { width:100%; height:185px; display:grid; place-items:center; background:radial-gradient(circle,#282115,#0b0a08 72%); border:1px solid #302718; border-radius:10px; overflow:hidden; }
    .card img { width:100%; height:100%; object-fit:contain; padding:8px; }
    .card-title { font-weight:750; color:#f4dfad; line-height:1.5; overflow-wrap:anywhere; }
    .card-category { font-size:12px; color:var(--muted); }
    .actions { display:flex; flex-direction:column; gap:7px; margin-top:auto; }
    .row-actions { display:grid; grid-template-columns:1fr 1fr; gap:7px; }
    .footer { text-align:center; font-size:12px; color:#968a73; padding:15px 0 5px; border-top:1px solid #302718; line-height:1.8; }
    .hidden { display:none !important; }
    @media(max-width:620px) { body{padding:11px} .filters{grid-template-columns:1fr} .grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px} .card{padding:8px;gap:7px} .image-wrap{height:145px} .card-title{font-size:13px} .card-category{font-size:11px} .card .btn,.card button{padding:9px 6px;font-size:12px} .top>div:last-child{width:100%} .top>div:last-child button{flex:1} }
    @media(max-width:360px) { .grid{grid-template-columns:1fr} .image-wrap{height:190px} }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="official-bar">
      <div><strong>منصة عالم PNG الرسمية</strong> — مكتبة ملفات PNG المعتمدة والمعلنة للعامة</div>
      <div>الإدارة: <strong>المصمم الصقر</strong> • <span id="countBadge">0 ملف</span></div>
    </div>

    <div class="top">
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
        <div class="brand-mark" aria-hidden="true">✦</div>
        <div><h1>عالم PNG</h1><div class="tagline">مكتبة عالم PNG — عالم من الإبداع والتصاميم</div></div>
        <span id="dbBadge" class="badge">D1: جاري الفحص</span>
        <span id="roleBadge" class="badge">وضع الزائر</span>
      </div>
      <div style="display:flex;gap:8px;">
        <button id="toggleLoginBtn" type="button">دخول المدير</button>
        <button id="logoutBtn" type="button" class="secondary hidden">خروج</button>
      </div>
    </div>

    <div id="loginPanel" class="panel hidden">
      <div class="stack">
        <input id="passInput" type="password" dir="ltr" inputmode="latin" autocapitalize="off" autocorrect="off" spellcheck="false" autocomplete="current-password" placeholder="أدخل كلمة مرور المدير" />
        <button id="submitLogin" type="button">تأكيد الدخول</button>
      </div>
      <div id="loginMsg" class="msg"></div>
    </div>

    <div id="adminPanel" class="panel hidden">
      <div style="font-weight:700;">إضافة ملف PNG رسمي جديد</div>
      <div class="stack">
        <input id="titleInput" type="text" placeholder="عنوان الملف (مثال: شعار ذهبي شفاف)" />
        <input id="catInput" type="text" placeholder="التصنيف (مثال: شعارات، أيقونات، عناصر)" />
        <input id="urlInput" type="url" dir="ltr" placeholder="https://..." />
        <button id="addItemBtn" type="button">إضافة ونشر في قاعدة البيانات</button>
      </div>
      <div id="adminMsg" class="msg"></div>
    </div>

    <div id="editPanel" class="panel hidden">
      <div style="font-weight:700;color:#fde047;">تعديل بيانات الملف المحدد</div>
      <div class="stack">
        <input id="editId" type="hidden" />
        <input id="editTitle" type="text" placeholder="عنوان الملف" />
        <input id="editCat" type="text" placeholder="التصنيف" />
        <input id="editUrl" type="url" dir="ltr" placeholder="https://..." />
        <div class="row-actions">
          <button id="saveEditBtn" type="button">حفظ التعديلات</button>
          <button id="cancelEditBtn" type="button" class="secondary">إلغاء</button>
        </div>
      </div>
      <div id="editMsg" class="msg"></div>
    </div>

    <div class="filters">
      <input id="searchInput" type="search" placeholder="ابحث بالعنوان في المكتبة الرسمية..." />
      <select id="catSelect">
        <option value="ALL">كل التصنيفات</option>
      </select>
    </div>

    <div id="grid" class="grid"></div>
    <div id="emptyMsg" class="msg" style="color:#94a3b8;"></div>

    <div class="footer">
      عالم PNG — عالم من الإبداع والتصاميم • مكتبة مجانية للصور والموارد بصيغة PNG.
    </div>
  </div>

  <script>
    const loginPanel = document.getElementById("loginPanel");
    const adminPanel = document.getElementById("adminPanel");
    const editPanel = document.getElementById("editPanel");
    const toggleLoginBtn = document.getElementById("toggleLoginBtn");
    const logoutBtn = document.getElementById("logoutBtn");
    const roleBadge = document.getElementById("roleBadge");
    const countBadge = document.getElementById("countBadge");
    const passInput = document.getElementById("passInput");
    const loginMsg = document.getElementById("loginMsg");
    const grid = document.getElementById("grid");
    const emptyMsg = document.getElementById("emptyMsg");
    const searchInput = document.getElementById("searchInput");
    const catSelect = document.getElementById("catSelect");
    let isAdmin = false;
    let currentItems = [];

    toggleLoginBtn.onclick = () => {
      loginPanel.classList.toggle("hidden");
      loginMsg.textContent = "";
      if (!loginPanel.classList.contains("hidden")) passInput.focus();
    };

    document.getElementById("submitLogin").onclick = async () => {
      loginMsg.textContent = "";
      const res = await fetch("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: passInput.value }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        loginMsg.textContent = data.error || "كلمة المرور غير صحيحة";
        return;
      }
      passInput.value = "";
      loginPanel.classList.add("hidden");
      await refreshSession();
      await loadItems();
    };

    logoutBtn.onclick = async () => {
      await fetch("/api/logout", { method: "POST" });
      editPanel.classList.add("hidden");
      await refreshSession();
      await loadItems();
    };

    document.getElementById("addItemBtn").onclick = async () => {
      const adminMsg = document.getElementById("adminMsg");
      adminMsg.textContent = "";
      const title = document.getElementById("titleInput").value.trim();
      const category = document.getElementById("catInput").value.trim() || "عام";
      const image_url = document.getElementById("urlInput").value.trim();

      const res = await fetch("/api/items", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title, category, image_url }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        adminMsg.className = "msg";
        adminMsg.textContent = data.error || "تعذر الحفظ";
        return;
      }
      document.getElementById("titleInput").value = "";
      document.getElementById("urlInput").value = "";
      adminMsg.className = "msg ok";
      adminMsg.textContent = "تمت الإضافة والنشر بنجاح";
      await loadItems();
    };

    document.getElementById("cancelEditBtn").onclick = () => {
      editPanel.classList.add("hidden");
      document.getElementById("editMsg").textContent = "";
    };

    document.getElementById("saveEditBtn").onclick = async () => {
      const editMsg = document.getElementById("editMsg");
      editMsg.textContent = "";
      const id = document.getElementById("editId").value;
      const title = document.getElementById("editTitle").value.trim();
      const category = document.getElementById("editCat").value.trim() || "عام";
      const image_url = document.getElementById("editUrl").value.trim();

      const res = await fetch("/api/items/" + id, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title, category, image_url }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        editMsg.className = "msg";
        editMsg.textContent = data.error || "تعذر التعديل";
        return;
      }
      editMsg.className = "msg ok";
      editMsg.textContent = "تم تحديث الملف بنجاح";
      setTimeout(() => editPanel.classList.add("hidden"), 700);
      await loadItems();
    };

    window.startEdit = (id) => {
      const item = currentItems.find((x) => Number(x.id) === Number(id));
      if (!item) return;
      document.getElementById("editId").value = item.id;
      document.getElementById("editTitle").value = item.title;
      document.getElementById("editCat").value = item.category;
      document.getElementById("editUrl").value = item.image_url;
      document.getElementById("editMsg").textContent = "";
      editPanel.classList.remove("hidden");
      editPanel.scrollIntoView({ behavior: "smooth" });
    };

    window.deleteItem = async (id, title) => {
      if (!confirm(\`هل أنت متأكد من حذف الملف: "\${title}"؟\`)) return;
      const res = await fetch("/api/items/" + id, { method: "DELETE" });
      if (res.ok) {
        await loadItems();
      }
    };

    async function refreshSession() {
      const res = await fetch("/api/session");
      const data = await res.json().catch(() => ({}));
      isAdmin = Boolean(data.isAdmin);
      adminPanel.classList.toggle("hidden", !isAdmin);
      logoutBtn.classList.toggle("hidden", !isAdmin);
      toggleLoginBtn.classList.toggle("hidden", isAdmin);
      roleBadge.textContent = isAdmin ? "المدير المعتمد" : "وضع الزائر";
      if (!isAdmin) editPanel.classList.add("hidden");
    }

    async function loadHealth() {
      const res = await fetch("/api/health");
      const data = await res.json().catch(() => ({}));
      const badge = document.getElementById("dbBadge");
      badge.textContent = data.dbOk ? "D1: متصل" : "D1: غير متصل";
    }

    async function loadItems() {
      const params = new URLSearchParams();
      if (searchInput.value.trim()) params.set("q", searchInput.value.trim());
      if (catSelect.value !== "ALL") params.set("category", catSelect.value);

      const res = await fetch("/api/items?" + params.toString());
      const data = await res.json().catch(() => ({}));
      currentItems = data.items || [];
      countBadge.textContent = currentItems.length + " ملف";

      const currentCat = catSelect.value;
      const allRes = await fetch("/api/items");
      const allData = await allRes.json().catch(() => ({}));
      const cats = [...new Set((allData.items || []).map((i) => i.category).filter(Boolean))];
      catSelect.innerHTML = '<option value="ALL">كل التصنيفات</option>' +
        cats.map((c) => \`<option value="\${escapeHtml(c)}">\${escapeHtml(c)}</option>\`).join("");
      if (cats.includes(currentCat)) catSelect.value = currentCat;

      grid.innerHTML = currentItems.map((item) => \`
        <div class="card">
          <div class="image-wrap"><img src="\${escapeHtml(item.image_url)}" alt="\${escapeHtml(item.title)}" loading="lazy" onerror="this.style.opacity='0.25'; this.alt='تعذر تحميل الصورة';" /></div>
          <div class="card-title">\${escapeHtml(item.title)}</div>
          <div class="card-category">التصنيف: \${escapeHtml(item.category)}</div>
          <div class="actions">
            <a class="btn secondary" href="/api/download/\${item.id}">تحميل PNG</a>
            \${isAdmin ? \`
              <div class="row-actions">
                <button type="button" onclick="startEdit(\${item.id})">تعديل</button>
                <button type="button" class="danger" onclick="deleteItem(\${item.id}, '\${escapeJs(item.title)}')">حذف</button>
              </div>
            \` : ""}
          </div>
        </div>
      \`).join("");
      emptyMsg.textContent = currentItems.length ? "" : "لا توجد ملفات مطابقة.";
    }

    function escapeHtml(s) {
      return String(s).replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
    }

    function escapeJs(s) {
      return String(s).replace(/\\\\/g, "\\\\").replace(/'/g, "\\'");
    }

    searchInput.oninput = loadItems;
    catSelect.onchange = loadItems;

    (async () => {
      await loadHealth();
      await refreshSession();
      await loadItems();
    })();
  </script>
</body>
</html>`;
