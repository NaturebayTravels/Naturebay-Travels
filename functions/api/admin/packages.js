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

const LIMITS = {
  destination: 100, name: 150, duration: 60, vehicle: 100,
  hotels: 3000, itinerary: 15000, inclusions: 4000, exclusions: 4000, notes: 3000,
  dmc_price: 20, price_basis: 10, price_table: 4000
};
const KEYS = Object.keys(LIMITS);

async function ensureTable(db) {
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS packages (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
    KEYS.map(key => key + " TEXT").join(", ") + ", updated_at TEXT DEFAULT CURRENT_TIMESTAMP)"
  ).run();

  const info = await db.prepare("PRAGMA table_info(packages)").all();
  const names = info.results.map(column => column.name);

  for (const key of KEYS) {
    if (!names.includes(key)) {
      await db.prepare("ALTER TABLE packages ADD COLUMN " + key + " TEXT").run();
    }
  }
}

export async function onRequestGet({ request, env }) {
  try {
    if (!(await isAdmin(request, env))) {
      return fail("Admin authentication required.", 401);
    }

    await ensureTable(env.DB);
    const result = await env.DB.prepare(
      "SELECT * FROM packages ORDER BY destination, name, duration"
    ).all();

    return json({ success: true, packages: result.results });
  } catch (error) {
    console.error("Packages read error:", error);
    return fail("Unable to load itineraries.", 500);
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

    await ensureTable(env.DB);

    const id = Number(data?.id) || 0;
    let statement;

    if (data?.action === "delete") {
      statement = env.DB.prepare("DELETE FROM packages WHERE id = ?").bind(id);
    } else if (data?.action === "save") {
      const values = KEYS.map(key => String(data[key] || "").trim());
      const long = KEYS.find((key, i) => values[i].length > LIMITS[key]);

      if (long) return fail("Text is too long: " + long);
      if (!values[0] || !values[1]) return fail("Destination and package name are required.");

      statement = id
        ? env.DB.prepare(
          "UPDATE packages SET " + KEYS.map(key => key + " = ?").join(", ") +
          ", updated_at = CURRENT_TIMESTAMP WHERE id = ?"
        ).bind(...values, id)
        : env.DB.prepare(
          "INSERT INTO packages (" + KEYS.join(", ") + ") VALUES (" +
          KEYS.map(() => "?").join(", ") + ")"
        ).bind(...values);
    } else {
      return fail("Unknown action.");
    }

    const result = await statement.run();

    if (!result.meta?.changes) return fail("Itinerary not found.", 404);

    return json({ success: true });
  } catch (error) {
    console.error("Packages write error:", error);
    return fail("Unable to save the itinerary.", 500);
  }
}
