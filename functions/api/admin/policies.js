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

const SEED = [
 [
  "all",
  "Booking and Confirmation",
  "বুকিং ও নিশ্চিতকরণ",
  "A booking starts after the advance is received. It is confirmed only when hotels, transport and other suppliers are verified and we send a written confirmation.",
  "অগ্রিম পাওয়ার পর বুকিং প্রক্রিয়া শুরু হয়। হোটেল, গাড়ি ও অন্যান্য ব্যবস্থা যাচাই করে লিখিত কনফার্মেশন পাঠানোর পরই বুকিং নিশ্চিত হয়।"
 ],
 [
  "domestic",
  "Payment (Domestic)",
  "পেমেন্ট (দেশীয়)",
  "Advance: 25% of the booking amount. Balance: at least 10 days before departure. If booking within 10 days of departure, full payment is due at booking. Methods: UPI, bank transfer or cash.",
  "অগ্রিম: বুকিং মূল্যের ২৫%। বাকি টাকা: যাত্রার অন্তত ১০ দিন আগে। যাত্রার ১০ দিনের মধ্যে বুকিং করলে পুরো টাকা একসাথে দিতে হবে। মাধ্যম: UPI, ব্যাংক ট্রান্সফার বা নগদ।"
 ],
 [
  "international",
  "Payment (International)",
  "পেমেন্ট (আন্তর্জাতিক)",
  "Advance: 40% of the booking amount. Balance: at least 15 days before departure. If booking within 15 days of departure, full payment is due at booking. Methods: UPI, bank transfer or cash.",
  "অগ্রিম: বুকিং মূল্যের ৪০%। বাকি টাকা: যাত্রার অন্তত ১৫ দিন আগে। যাত্রার ১৫ দিনের মধ্যে বুকিং করলে পুরো টাকা একসাথে দিতে হবে। মাধ্যম: UPI, ব্যাংক ট্রান্সফার বা নগদ।"
 ],
 [
  "all",
  "Cancellation",
  "বাতিলকরণ",
  "Send cancellation requests by our official WhatsApp or email. Charges before departure: 30 days or more: 10%; 15-29 days: 25%; 7-14 days: 50%; 0-6 days: 100%. The final deduction also depends on actual supplier charges disclosed to you and on applicable law.",
  "বাতিলের অনুরোধ আমাদের অফিসিয়াল WhatsApp বা ইমেইলে পাঠান। যাত্রার আগে চার্জ: ৩০ দিন বা বেশি: ১০%; ১৫-২৯ দিন: ২৫%; ৭-১৪ দিন: ৫০%; ০-৬ দিন: ১০০%। চূড়ান্ত কর্তন আপনাকে জানানো প্রকৃত সরবরাহকারী চার্জ ও প্রযোজ্য আইনের উপরও নির্ভর করবে।"
 ],
 [
  "all",
  "Refund",
  "রিফান্ড",
  "Eligible refunds are processed in 7-15 working days after the cancellation is acknowledged. If a supplier or bank causes delay, we will inform you.",
  "যোগ্য রিফান্ড বাতিলের প্রাপ্তিস্বীকারের পর ৭-১৫ কর্মদিবসের মধ্যে প্রক্রিয়া করা হয়। সরবরাহকারী বা ব্যাংকের কারণে দেরি হলে জানানো হবে।"
 ],
 [
  "all",
  "Date Change",
  "তারিখ পরিবর্তন",
  "Date changes depend on availability and supplier approval. Any extra cost is told to you and needs your approval.",
  "তারিখ পরিবর্তন availability ও সরবরাহকারীর অনুমোদনের উপর নির্ভরশীল। অতিরিক্ত খরচ আগে জানানো হবে এবং আপনার সম্মতি লাগবে।"
 ],
 [
  "all",
  "Hotel and Transport",
  "হোটেল ও গাড়ি",
  "A comparable hotel or suitable vehicle may be offered if the booked one is unavailable. Vehicles run point to point as per the itinerary. Sightseeing can change due to weather, roads or government restrictions.",
  "বুক করা হোটেল বা গাড়ি না পাওয়া গেলে সমমানের বিকল্প দেওয়া হতে পারে। গাড়ি ভ্রমণসূচি অনুযায়ী point to point চলে। আবহাওয়া, রাস্তা বা সরকারি বিধিনিষেধে দর্শনীয় স্থান বদলাতে পারে।"
 ],
 [
  "all",
  "Documents and Safety",
  "কাগজপত্র ও নিরাপত্তা",
  "Travellers must carry valid ID, and passport, visa or permits where required. Travel insurance is recommended. Carry your own medicines and follow local safety instructions.",
  "যাত্রীদের বৈধ পরিচয়পত্র এবং প্রয়োজনে পাসপোর্ট, ভিসা বা পারমিট রাখতে হবে। ট্রাভেল ইন্স্যুরেন্স নেওয়া ভালো। নিজের ওষুধ সঙ্গে রাখুন ও স্থানীয় নিরাপত্তা নির্দেশ মানুন।"
 ],
 [
  "all",
  "Quotation Validity",
  "কোটেশনের মেয়াদ",
  "Quotations are valid for 3 days, and for 24 hours in peak season or on special dates. Prices are rechecked after expiry.",
  "কোটেশন ৩ দিন বৈধ, পিক সিজন বা বিশেষ তারিখে ২৪ ঘণ্টা। মেয়াদ শেষে দাম আবার যাচাই করা হবে।"
 ]
];
const SCOPES = ["all", "domestic", "international"];

async function ensureTables(db) {
  const found = await db.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'company_policies'"
  ).first();

  await db.prepare(
    "CREATE TABLE IF NOT EXISTS company_policies (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
    "scope TEXT, title_en TEXT, title_bn TEXT, body_en TEXT, body_bn TEXT, " +
    "live TEXT, version INTEGER DEFAULT 0, updated_at TEXT DEFAULT CURRENT_TIMESTAMP)"
  ).run();
  await db.prepare(
    "CREATE TABLE IF NOT EXISTS company_policy_versions (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
    "policy_id INTEGER, version INTEGER, content TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)"
  ).run();

  if (!found) {
    await db.batch(SEED.map(row => db.prepare(
      "INSERT INTO company_policies (scope, title_en, title_bn, body_en, body_bn) VALUES (?, ?, ?, ?, ?)"
    ).bind(...row)));
  }
}

export async function onRequestGet({ request, env }) {
  try {
    if (!(await isAdmin(request, env))) return fail("Admin authentication required.", 401);
    await ensureTables(env.DB);

    const policies = await env.DB.prepare("SELECT * FROM company_policies ORDER BY id").all();
    const versions = await env.DB.prepare(
      "SELECT * FROM company_policy_versions ORDER BY version DESC"
    ).all();

    return json({ success: true, policies: policies.results, versions: versions.results });
  } catch (error) {
    console.error("Policy read error:", error);
    return fail("Unable to load policies.", 500);
  }
}

// "live" holds the published copy, so saving a draft never removes it.
export async function onRequestPost({ request, env }) {
  try {
    if (!(await isAdmin(request, env))) return fail("Admin authentication required.", 401);
    if (request.headers.get("Origin") !== new URL(request.url).origin) {
      return fail("Invalid request origin.", 403);
    }

    const data = await request.json();
    await ensureTables(env.DB);
    let id = Number(data.id) || 0;

    if (data.action === "unpublish" || data.action === "delete") {
      const result = await env.DB.prepare(
        data.action === "delete"
          ? "DELETE FROM company_policies WHERE id = ?"
          : "UPDATE company_policies SET live = NULL WHERE id = ?"
      ).bind(id).run();
      return result.meta?.changes ? json({ success: true }) : fail("Policy not found.", 404);
    }

    if (data.action !== "save" && data.action !== "publish") return fail("Unknown action.");

    const values = ["title_en", "title_bn", "body_en", "body_bn"]
      .map(key => String(data[key] || "").trim());
    const scope = SCOPES.includes(data.scope) ? data.scope : "all";

    if (!values[0] || !values[2]) return fail("English title and text are required.");
    if (values.some(value => value.length > 10000)) return fail("Text is too long.");
    if (data.action === "publish" && (!values[1] || !values[3])) {
      return fail("Add the Bengali title and text before publishing.");
    }

    if (id) {
      const result = await env.DB.prepare(
        "UPDATE company_policies SET scope = ?, title_en = ?, title_bn = ?, body_en = ?, " +
        "body_bn = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?"
      ).bind(scope, ...values, id).run();
      if (!result.meta?.changes) return fail("Policy not found.", 404);
    } else {
      const result = await env.DB.prepare(
        "INSERT INTO company_policies (scope, title_en, title_bn, body_en, body_bn) VALUES (?, ?, ?, ?, ?)"
      ).bind(scope, ...values).run();
      id = result.meta.last_row_id;
    }

    if (data.action === "publish") {
      const row = await env.DB.prepare("SELECT version FROM company_policies WHERE id = ?")
        .bind(id).first();
      const version = (row.version || 0) + 1;
      const content = JSON.stringify({
        scope, title_en: values[0], title_bn: values[1], body_en: values[2], body_bn: values[3], version
      });
      await env.DB.batch([
        env.DB.prepare("UPDATE company_policies SET live = ?, version = ? WHERE id = ?")
          .bind(content, version, id),
        env.DB.prepare(
          "INSERT INTO company_policy_versions (policy_id, version, content) VALUES (?, ?, ?)"
        ).bind(id, version, content)
      ]);
    }

    return json({ success: true, id });
  } catch (error) {
    console.error("Policy write error:", error);
    return fail("Unable to save the policy.", 500);
  }
}
