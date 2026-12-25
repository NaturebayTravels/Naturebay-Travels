const COOKIE_NAME = "__Host-nbt_admin_session";
const SESSION_DURATION = 8 * 60 * 60;
const encoder = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, private"
    }
  });
}

function fail(message, status = 400) {
  return json({ success: false, message }, status);
}

function toBytes(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function isAdmin(request, env) {
  const secret = env.ADMIN_SESSION_SECRET;
  const email = (env.ADMIN_EMAIL || "").trim().toLowerCase();

  if (!email || !secret || encoder.encode(secret).length < 32) {
    throw new Error("Authentication configuration missing");
  }

  const cookie = (request.headers.get("Cookie") || "")
    .split(";")
    .map(item => item.trim())
    .find(item => item.startsWith(COOKIE_NAME + "="));

  if (!cookie) return false;

  const token = cookie.slice(COOKIE_NAME.length + 1);
  const parts = token.split(".");

  if (token.length > 4096 || parts.length !== 2) return false;

  try {
    const key = await crypto.subtle.importKey(
      "raw", encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" }, false, ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC", key, toBytes(parts[1]), encoder.encode(parts[0])
    );

    if (!valid) return false;

    const payload = JSON.parse(new TextDecoder().decode(toBytes(parts[0])));
    const now = Math.floor(Date.now() / 1000);

    return payload.email === email &&
      payload.purpose === "admin" &&
      payload.exp > now &&
      payload.exp - payload.iat === SESSION_DURATION;
  } catch {
    return false;
  }
}

async function ensureTables(db) {
  const found = await db.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'expense_categories'"
  ).first();

  await db.prepare(
    "CREATE TABLE IF NOT EXISTS expenses (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
    "spent_on TEXT NOT NULL, category TEXT NOT NULL, amount REAL NOT NULL, note TEXT, " +
    "created_at TEXT DEFAULT CURRENT_TIMESTAMP)"
  ).run();
  await db.prepare("CREATE TABLE IF NOT EXISTS expense_categories (name TEXT PRIMARY KEY)").run();
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS activity_log (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
    "at TEXT DEFAULT CURRENT_TIMESTAMP, action TEXT NOT NULL, enquiry_id INTEGER, details TEXT)"
  ).run();

  if (!found) {
    await db.prepare(
      "INSERT OR IGNORE INTO expense_categories (name) VALUES ('Marketing'), ('Staff'), ('Office')"
    ).run();
  }
}

export async function onRequestGet({ request, env }) {
  try {
    if (!(await isAdmin(request, env))) {
      return fail("Admin authentication required.", 401);
    }

    await ensureTables(env.DB);

    const expenses = await env.DB.prepare(
      "SELECT * FROM expenses ORDER BY spent_on DESC, id DESC"
    ).all();
    const categories = await env.DB.prepare(
      "SELECT name FROM expense_categories ORDER BY name"
    ).all();

    return json({
      success: true,
      expenses: expenses.results,
      categories: categories.results.map(row => row.name)
    });
  } catch (error) {
    console.error("Expenses read error:", error);
    return fail("Unable to load expenses.", 500);
  }
}

export async function onRequestPost({ request, env }) {
  try {
    if (!(await isAdmin(request, env))) {
      return fail("Admin authentication required.", 401);
    }

    if (request.headers.get("Origin") !== new URL(request.url).origin) {
      return fail("Invalid request origin.", 403);
    }

    let data;

    try {
      data = await request.json();
    } catch {
      return fail("Invalid request data.");
    }

    await ensureTables(env.DB);

    if (data?.action === "remove_category") {
      await env.DB.prepare("DELETE FROM expense_categories WHERE name = ?")
        .bind(String(data.name || "")).run();
      return json({ success: true });
    }

    const id = Number(data?.id) || 0;
    let statement;
    let note;

    if (data?.action === "add" || data?.action === "update") {
      const spentOn = String(data.spent_on || "");
      const category = String(data.category || "").trim();
      const amount = Number(data.amount);
      const text = String(data.note || "").trim();

      if (!/^\d{4}-\d{2}-\d{2}$/.test(spentOn)) return fail("Enter the date.");
      if (!category || category.length > 50) return fail("Enter a category name.");
      if (!(amount > 0 && amount <= 1000000000)) return fail("Enter a valid amount.");
      if (text.length > 200) return fail("Note is too long.");

      await env.DB.prepare("INSERT OR IGNORE INTO expense_categories (name) VALUES (?)")
        .bind(category).run();

      statement = data.action === "add"
        ? env.DB.prepare(
          "INSERT INTO expenses (spent_on, category, amount, note) VALUES (?, ?, ?, ?)"
        ).bind(spentOn, category, amount, text)
        : env.DB.prepare(
          "UPDATE expenses SET spent_on = ?, category = ?, amount = ?, note = ? WHERE id = ?"
        ).bind(spentOn, category, amount, text, id);
      note = category + " " + amount;
    } else if (data?.action === "delete") {
      const row = await env.DB.prepare("SELECT category, amount FROM expenses WHERE id = ?")
        .bind(id).first();

      if (!row) return fail("Expense not found.", 404);

      statement = env.DB.prepare("DELETE FROM expenses WHERE id = ?").bind(id);
      note = row.category + " " + row.amount;
    } else {
      return fail("Unknown action.");
    }

    const result = await statement.run();

    if (!result.meta?.changes) return fail("Expense not found.", 404);

    await env.DB.prepare("INSERT INTO activity_log (action, details) VALUES (?, ?)")
      .bind("expense_" + data.action, note).run();

    return json({ success: true });
  } catch (error) {
    console.error("Expenses write error:", error);
    return fail("Unable to save the expense.", 500);
  }
}
