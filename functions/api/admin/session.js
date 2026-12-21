
const COOKIE_NAME = "__Host-nbt_admin_session";
const SESSION_DURATION = 8 * 60 * 60;
const encoder = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate, private",
      "Pragma": "no-cache",
      "Vary": "Cookie"
    }
  });
}

function base64UrlToBytes(value) {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error("Invalid base64url");
  }

  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
  const binary = atob(padded);

  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";

  for (const item of cookieHeader.split(";")) {
    const separator = item.indexOf("=");

    if (separator === -1) continue;

    const cookieName = item.slice(0, separator).trim();

    if (cookieName === name) {
      return item.slice(separator + 1).trim();
    }
  }

  return null;
}

async function verifySession(token, env) {
  if (
    typeof env.ADMIN_EMAIL !== "string" ||
    typeof env.ADMIN_SESSION_SECRET !== "string"
  ) {
    throw new Error("Admin authentication configuration missing");
  }

  const secret = env.ADMIN_SESSION_SECRET;
  const expectedEmail = env.ADMIN_EMAIL.trim().toLowerCase();

  if (
    encoder.encode(secret).length < 32 ||
    !expectedEmail ||
    !expectedEmail.includes("@")
  ) {
    throw new Error("Invalid admin authentication configuration");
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
    const payloadBytes = base64UrlToBytes(data);
    const payloadText = new TextDecoder("utf-8", {
      fatal: true
    }).decode(payloadBytes);

    payload = JSON.parse(payloadText);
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

  return await crypto.subtle.verify(
    "HMAC",
    key,
    signatureBytes,
    encoder.encode(data)
  );
}

export async function onRequestGet({ request, env }) {
  try {
    const token = getCookie(request, COOKIE_NAME);

    if (!token) {
      return json({
        authenticated: false
      }, 401);
    }

    const valid = await verifySession(token, env);

    if (!valid) {
      return json({
        authenticated: false
      }, 401);
    }

    return json({
      authenticated: true
    });

  } catch (error) {
    console.error("Admin session verification failed:", error);

    return json({
      authenticated: false,
      error: "Session verification unavailable"
    }, 500);
  }
}

export async function onRequest({ request }) {
  if (request.method !== "GET") {
    return json({
      error: "Method not allowed"
    }, 405);
  }
}
