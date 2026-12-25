const COOKIE_NAME = "__Host-nbt_admin_session";
const SESSION_DURATION = 8 * 60 * 60;
const METHODS = ["Cash", "UPI", "Bank", "Card", "Other"];
const encoder = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store, private" }
  });
}
const fail = (message, status = 400) => json({ success: false, message }, status);

function toBytes(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(base64 + "=".repeat((4 - base64.length % 4) % 4)), c => c.charCodeAt(0));
}

async function isAdmin(request, env) {
  const secret = env.ADMIN_SESSION_SECRET;
  const email = (env.ADMIN_EMAIL || "").trim().toLowerCase();
  if (!email || !secret || encoder.encode(secret).length < 32) throw new Error("Auth configuration missing");

  const cookie = (request.headers.get("Cookie") || "").split(";").map(v => v.trim())
    .find(v => v.startsWith(COOKIE_NAME + "="));
  if (!cookie) return false;
  const parts = cookie.slice(COOKIE_NAME.length + 1).split(".");
  if (parts.length !== 2) return false;

  try {
    const key = await crypto.subtle.importKey("raw", encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
    if (!(await crypto.subtle.verify("HMAC", key, toBytes(parts[1]), encoder.encode(parts[0])))) return false;
    const p = JSON.parse(new TextDecoder().decode(toBytes(parts[0])));
    return p.email === email && p.purpose === "admin" &&
      p.exp > Math.floor(Date.now() / 1000) && p.exp - p.iat === SESSION_DURATION;
  } catch {
    return false;
  }
}

// Safe to run many times. Old amounts and columns are not changed.
async function migrate(db) {
  await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS payments (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
      "enquiry_id INTEGER NOT NULL, amount REAL NOT NULL, paid_on TEXT, method TEXT, note TEXT, " +
      "created_at TEXT DEFAULT CURRENT_TIMESTAMP)"),
    db.prepare("CREATE TABLE IF NOT EXISTS activity_log (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
      "at TEXT DEFAULT CURRENT_TIMESTAMP, action TEXT NOT NULL, enquiry_id INTEGER, details TEXT)"),
    db.prepare("INSERT INTO payments (enquiry_id, amount, note) " +
      "SELECT id, COALESCE(advance_received,0) + COALESCE(balance_received,0), 'Opening balance' " +
      "FROM enquiries e WHERE COALESCE(advance_received,0) + COALESCE(balance_received,0) > 0 " +
      "AND NOT EXISTS (SELECT 1 FROM payments p WHERE p.enquiry_id = e.id)"),
    db.prepare("INSERT INTO activity_log (action, enquiry_id, details) " +
      "SELECT 'update', id, 'status: ' || status || ' -> Confirmed' FROM enquiries " +
      "WHERE status IN ('Advance Paid','Fully Paid')"),
    db.prepare("UPDATE enquiries SET status = 'Confirmed' WHERE status IN ('Advance Paid','Fully Paid')")
  ]);
}

export async function onRequestGet({ request, env }) {
  try {
    if (!(await isAdmin(request, env))) return fail("Admin authentication required.", 401);
    await migrate(env.DB);
    const id = Number(new URL(request.url).searchParams.get("id") || 0);
    const rows = await env.DB.prepare("SELECT * FROM payments WHERE enquiry_id = ? ORDER BY id DESC")
      .bind(id).all();
    return json({ success: true, payments: rows.results });
  } catch (error) {
    console.error("Payments read error:", error);
    return fail("Unable to load payments.", 500);
  }
}

export async function onRequestPost({ request, env }) {
  try {
    if (!(await isAdmin(request, env))) return fail("Admin authentication required.", 401);
    if (request.headers.get("Origin") !== new URL(request.url).origin) return fail("Invalid request origin.", 403);

    let data;
    try { data = await request.json(); } catch { return fail("Invalid request data."); }

    const id = Number(data?.id);
    const amount = Math.round(Number(data?.amount) * 100) / 100;
    const paidOn = String(data?.paid_on || "");
    const note = String(data?.note || "").trim().slice(0, 300);

    if (!Number.isInteger(id) || id < 1) return fail("Invalid enquiry ID.");
    if (!Number.isFinite(amount) || !amount || Math.abs(amount) > 1000000000) return fail("Invalid amount.");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(paidOn)) return fail("Invalid date.");
    if (!METHODS.includes(data.method)) return fail("Invalid payment method.");

    await migrate(env.DB);
    const item = await env.DB.prepare(
      "SELECT selling_price, COALESCE(advance_received,0) + COALESCE(balance_received,0) AS received " +
      "FROM enquiries WHERE id = ? AND deleted_at IS NULL").bind(id).first();
    if (!item) return fail("Enquiry not found.", 404);

    const total = Math.round((item.received + amount) * 100) / 100;
    if (total < 0) return fail("Refund is more than the amount received.");
    if (amount > 0 && item.selling_price > 0 && total > item.selling_price) {
      return fail("Payment is more than the due amount.");
    }

    await env.DB.batch([
      env.DB.prepare("INSERT INTO payments (enquiry_id, amount, paid_on, method, note) VALUES (?,?,?,?,?)")
        .bind(id, amount, paidOn, data.method, note),
      env.DB.prepare("UPDATE enquiries SET balance_received = COALESCE(balance_received,0) + ? WHERE id = ?")
        .bind(amount, id),
      env.DB.prepare("INSERT INTO activity_log (action, enquiry_id, details) VALUES ('update', ?, ?)")
        .bind(id, amount > 0 ? "payment added" : "refund added")
    ]);
    return json({ success: true });
  } catch (error) {
    console.error("Payments write error:", error);
    return fail("Unable to save payment.", 500);
  }
}
