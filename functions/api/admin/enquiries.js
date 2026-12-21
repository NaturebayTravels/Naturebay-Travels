
const COOKIE_NAME = "__Host-nbt_admin_session";
const SESSION_DURATION = 8 * 60 * 60;
const encoder = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate, private",
      "Pragma": "no-cache"
    }
  });
}

function base64UrlToBytes(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid token encoding");
  }

  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = base64 + "=".repeat(
    (4 - base64.length % 4) % 4
  );

  const binary = atob(padded);

  return Uint8Array.from(
    binary,
    char => char.charCodeAt(0)
  );
}

function getCookie(request) {
  const cookieHeader = request.headers.get("Cookie") || "";

  for (const item of cookieHeader.split(";")) {
    const separator = item.indexOf("=");

    if (separator === -1) continue;

    const name = item.slice(0, separator).trim();

    if (name === COOKIE_NAME) {
      return item.slice(separator + 1).trim();
    }
  }

  return null;
}

async function verifyAdminSession(token, env) {
  if (
    typeof env.ADMIN_EMAIL !== "string" ||
    typeof env.ADMIN_SESSION_SECRET !== "string"
  ) {
    throw new Error("Authentication configuration missing");
  }

  const secret = env.ADMIN_SESSION_SECRET;
  const expectedEmail = env.ADMIN_EMAIL.trim().toLowerCase();

  if (
    encoder.encode(secret).length < 32 ||
    !expectedEmail ||
    !expectedEmail.includes("@")
  ) {
    throw new Error("Invalid authentication configuration");
  }

  if (
    typeof token !== "string" ||
    token.length > 4096
  ) {
    return false;
  }

  const parts = token.split(".");

  if (parts.length !== 2) return false;

  const [data, signature] = parts;

  if (!data || !signature) return false;

  let payload;

  try {
    const bytes = base64UrlToBytes(data);

    const text = new TextDecoder("utf-8", {
      fatal: true
    }).decode(bytes);

    payload = JSON.parse(text);
  } catch {
    return false;
  }

  if (
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    return false;
  }

  const now = Math.floor(Date.now() / 1000);

  if (
    typeof payload.email !== "string" ||
    payload.email.trim().toLowerCase() !== expectedEmail ||
    payload.purpose !== "admin" ||
    !Number.isSafeInteger(payload.iat) ||
    !Number.isSafeInteger(payload.exp) ||
    payload.iat > now + 60 ||
    payload.exp <= now ||
    payload.exp <= payload.iat ||
    payload.exp - payload.iat !== SESSION_DURATION
  ) {
    return false;
  }

  let signatureBytes;

  try {
    signatureBytes = base64UrlToBytes(signature);
  } catch {
    return false;
  }

  if (signatureBytes.length !== 32) {
    return false;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    {
      name: "HMAC",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  return crypto.subtle.verify(
    "HMAC",
    key,
    signatureBytes,
    encoder.encode(data)
  );
}

export async function onRequestGet({ request, env }) {
  try {
    // Verify Admin Session
    const token = getCookie(request);

    if (!token) {
      return json({
        success: false,
        message: "Admin authentication required."
      }, 401);
    }

    const authenticated = await verifyAdminSession(
      token,
      env
    );

    if (!authenticated) {
      return json({
        success: false,
        message: "Invalid or expired admin session."
      }, 401);
    }

    // Verify database connection
    if (!env.DB) {
      throw new Error("Database unavailable");
    }

    // Fetch enquiries from D1
    const result = await env.DB.prepare(`
      SELECT
        id,
        customer_name,
        mobile,
        email,
        tour_type,
        destination,
        places,
        adults,
        children,
        infants,
        child_details,
        rooms,
        room_category,
        duration,
        departure_date,
        return_date,
        stay_plan,
        requirements,
        status,
        created_at
      FROM enquiries
      ORDER BY id DESC
      LIMIT 200
    `).all();

    return json({
      success: true,
      count: result.results.length,
      enquiries: result.results
    });

  } catch (error) {
    console.error("Admin Enquiries API Error:", error);

    return json({
      success: false,
      message: "Unable to load enquiries."
    }, 500);
  }
}
