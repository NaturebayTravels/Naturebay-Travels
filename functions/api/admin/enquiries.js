const COOKIE_NAME = "__Host-nbt_admin_session";
const SESSION_DURATION = 8 * 60 * 60;
const encoder = new TextEncoder();

const STATUSES = [
  "New", "Contacted", "Follow-up", "Negotiating", "Confirmed",
  "Advance Paid", "Fully Paid", "Trip Completed", "Not Interested", "Cancelled"
];

const TEXT_LIMITS = {
  customer_name: 100, mobile: 30, email: 150, destination: 200,
  departure_date: 10, return_date: 10, booking_date: 10, followup_date: 10, requirements: 5000, admin_notes: 5000
};

const MONEY = ["selling_price", "cost_price", "advance_received", "balance_received"];
const BOOKED = "'Confirmed','Advance Paid','Fully Paid','Trip Completed'";

const NUMBER_LIMITS = { adults: [1, 50], children: [0, 50], infants: [0, 20] };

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

async function ensureColumns(db) {
  const info = await db.prepare("PRAGMA table_info(enquiries)").all();
  const names = info.results.map(column => column.name);

  const wanted = [
    ["admin_notes", "TEXT"], ["followup_date", "TEXT"], ["contact_history", "TEXT"], ["deleted_at", "TEXT"], ["booking_date", "TEXT"],
    ...MONEY.map(name => [name, "REAL"])
  ];

  for (const [name, type] of wanted) {
    if (!names.includes(name)) {
      await db.prepare(`ALTER TABLE enquiries ADD COLUMN ${name} ${type}`).run();
    }
  }
}

async function ensureActivityTable(db) {
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS activity_log " +
    "(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT DEFAULT CURRENT_TIMESTAMP, " +
    "action TEXT NOT NULL, enquiry_id INTEGER, details TEXT)"
  ).run();
}

// The log keeps only IDs, field names and status, not customer details.
async function logActivity(db, action, id, details) {
  try {
    await ensureActivityTable(db);
    await db.prepare(
      "INSERT INTO activity_log (action, enquiry_id, details) VALUES (?, ?, ?)"
    ).bind(action, id, details).run();
  } catch (error) {
    console.error("Activity log error:", error);
  }
}

export async function onRequestGet({ request, env }) {
  try {
    if (!(await isAdmin(request, env))) {
      return fail("Admin authentication required.", 401);
    }

    await ensureColumns(env.DB);

    const params = new URL(request.url).searchParams;
    const trash = params.get("trash") === "1";

    if (params.get("activity") === "1" || params.get("backup") === "1") {
      await ensureActivityTable(env.DB);
      const backup = params.get("backup") === "1";
      const log = await env.DB.prepare(
        "SELECT * FROM activity_log ORDER BY id DESC" + (backup ? "" : " LIMIT 100")
      ).all();

      if (!backup) return json({ success: true, activity: log.results });

      const all = await env.DB.prepare("SELECT * FROM enquiries ORDER BY id").all();

      return json({
        success: true,
        created_at: new Date().toISOString(),
        enquiries: all.results.map(({ submission_token, ...item }) => item),
        activity: log.results
      });
    }

    const result = await env.DB.prepare(
      "SELECT * FROM enquiries WHERE deleted_at IS " +
      (trash ? "NOT NULL" : "NULL") +
      " ORDER BY id DESC"
    ).all();

    const enquiries = result.results.map(
      ({ submission_token, ...item }) => item
    );

    return json({ success: true, count: enquiries.length, enquiries });
  } catch (error) {
    console.error("Admin enquiries read error:", error);
    return fail("Unable to load enquiries.", 500);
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

    const id = Number(data?.id);

    if (!Number.isInteger(id) || id < 1) return fail("Invalid enquiry ID.");

    await ensureColumns(env.DB);

    let statement;
    let details = "";
    let before = null;

    if (data.action === "trash") {
      statement = env.DB.prepare(
        "UPDATE enquiries SET deleted_at = CURRENT_TIMESTAMP " +
        "WHERE id = ? AND deleted_at IS NULL"
      ).bind(id);
    } else if (data.action === "restore") {
      statement = env.DB.prepare(
        "UPDATE enquiries SET deleted_at = NULL WHERE id = ?"
      ).bind(id);
    } else if (data.action === "delete") {
      statement = env.DB.prepare(
        "DELETE FROM enquiries WHERE id = ? AND deleted_at IS NOT NULL"
      ).bind(id);
    } else if (data.action === "update") {
      const fields = data.fields || {};
      const columns = [];
      const values = [];

      for (const [name, max] of Object.entries(TEXT_LIMITS)) {
        if (fields[name] === undefined) continue;

        const value = String(fields[name]).trim();

        if (value.length > max) return fail("Text is too long: " + name);

        if (["customer_name", "mobile", "destination"].includes(name) && !value) {
          return fail("Name, mobile and destination are required.");
        }

        if (name.endsWith("_date") && value && !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
          return fail("Invalid date.");
        }

        columns.push(name);
        values.push(value);
      }

      for (const [name, [min, max]] of Object.entries(NUMBER_LIMITS)) {
        if (fields[name] === undefined) continue;

        const value = Number(fields[name]);

        if (!Number.isInteger(value) || value < min || value > max) {
          return fail("Invalid number: " + name);
        }

        columns.push(name);
        values.push(value);
      }

      for (const name of MONEY) {
        if (fields[name] === undefined) continue;

        const text = String(fields[name]).trim();
        const value = text === "" ? null : Number(text);

        if (value !== null && !(value >= 0 && value <= 1000000000)) {
          return fail("Invalid amount: " + name);
        }

        columns.push(name);
        values.push(value);
      }

      if (fields.status !== undefined) {
        if (!STATUSES.includes(fields.status)) return fail("Invalid status.");
        columns.push("status");
        values.push(fields.status);
      }

      const contact = String(fields.contact_note || "").trim();

      if (contact.length > 1000) return fail("Contact note is too long.");

      if (contact) {
        // Newest first, with India date and time.
        columns.push("contact_history");
        const stamp = new Date(Date.now() + 330 * 60000)
          .toISOString().slice(0, 16).replace("T", " ");
        const row = await env.DB.prepare(
          "SELECT contact_history FROM enquiries WHERE id = ?"
        ).bind(id).first();
        values.push(
          (stamp + " - " + contact + "\n" + (row?.contact_history || "")).slice(0, 10000)
        );
      }

      if (!columns.length) return fail("Nothing to update.");

      before = await env.DB.prepare("SELECT * FROM enquiries WHERE id = ?")
        .bind(id).first();
      const changed = columns.map((name, i) => [name, values[i]])
        .filter(([name, value]) => String(before?.[name] ?? "") !== String(value ?? ""));

      details = changed.map(([name, value]) =>
        name === "status" ? "status: " + value : name
      ).join(", ");

      statement = env.DB.prepare(
        "UPDATE enquiries SET " +
        columns.map(name => name + " = ?").join(", ") +
        " WHERE id = ? AND deleted_at IS NULL"
      ).bind(...values, id);
    } else {
      return fail("Unknown action.");
    }

    const result = await statement.run();

    if (!result.meta?.changes) return fail("Enquiry not found.", 404);

    if (data.action === "update") {
      // Booking date (India time) is filled once, when a booking is confirmed.
      await env.DB.prepare(
        "UPDATE enquiries SET booking_date = date('now', '+330 minutes') " +
        "WHERE id = ? AND status IN (" + BOOKED + ") " +
        "AND (booking_date IS NULL OR booking_date = '')"
      ).bind(id).run();
    }

    if (data.action !== "update" || details) {
      await logActivity(env.DB, data.action, id, details);
    }

    return json({ success: true });
  } catch (error) {
    console.error("Admin enquiries write error:", error);
    return fail("Unable to save changes.", 500);
  }
}
