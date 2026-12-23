const COOKIE_NAME = "__Host-nbt_admin_session";
const SESSION_DURATION = 8 * 60 * 60;
const encoder = new TextEncoder();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

function fail(message, status) {
  return json({ success: false, message }, status);
}

function base64url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function hmac(message, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(message)
  );

  return new Uint8Array(signature);
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) {
    return false;
  }

  let difference = 0;

  for (let i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }

  return difference === 0;
}

async function signSession(payload, secret) {
  const data = base64url(encoder.encode(JSON.stringify(payload)));
  const signature = await hmac(data, secret);

  return data + "." + base64url(signature);
}

export async function onRequestPost({ request, env }) {
  try {
    const origin = request.headers.get("Origin");

    if (!origin || origin !== new URL(request.url).origin) {
      return fail("Invalid request origin.", 403);
    }

    const contentType = request.headers.get("Content-Type") || "";

    if (!contentType.toLowerCase().startsWith("application/json")) {
      return fail("Invalid request format.", 415);
    }

    if (Number(request.headers.get("Content-Length") || 0) > 4096) {
      return fail("Request too large.", 413);
    }

    const body = await request.text();

    if (encoder.encode(body).length > 4096) {
      return fail("Request too large.", 413);
    }

    let data;

    try {
      data = JSON.parse(body);
    } catch {
      return fail("Invalid request data.", 400);
    }

    if (
      !data ||
      typeof data.email !== "string" ||
      typeof data.password !== "string"
    ) {
      return fail("Invalid login details.", 400);
    }

    const adminEmail = env.ADMIN_EMAIL;
    const adminPassword = env.ADMIN_PASSWORD;
    const sessionSecret = env.ADMIN_SESSION_SECRET;

    if (
      typeof adminEmail !== "string" ||
      typeof adminPassword !== "string" ||
      typeof sessionSecret !== "string" ||
      !adminEmail.trim() ||
      !adminPassword ||
      encoder.encode(sessionSecret).length < 32
    ) {
      console.error("Admin authentication secrets are missing or invalid.");
      return fail("Login service is not configured.", 500);
    }

    const email = data.email.trim().toLowerCase();

    if (email.length > 150 || data.password.length > 1024) {
      return fail("Invalid login details.", 400);
    }

    const expectedEmail = adminEmail.trim().toLowerCase();

    const suppliedHash = await hmac("password:" + data.password, sessionSecret);
    const expectedHash = await hmac("password:" + adminPassword, sessionSecret);

    const validPassword = constantTimeEqual(suppliedHash, expectedHash);

    if (email !== expectedEmail || !validPassword) {
      return fail("Incorrect email or password.", 401);
    }

    const now = Math.floor(Date.now() / 1000);

    const session = await signSession(
      {
        email: expectedEmail,
        iat: now,
        exp: now + SESSION_DURATION,
        purpose: "admin"
      },
      sessionSecret
    );

    const cookie = [
      `${COOKIE_NAME}=${session}`,
      "HttpOnly",
      "Secure",
      "SameSite=Strict",
      "Path=/",
      `Max-Age=${SESSION_DURATION}`
    ].join("; ");

    return json(
      { success: true, message: "Login successful." },
      200,
      { "Set-Cookie": cookie }
    );
  } catch (error) {
    console.error("Admin login error:", error);
    return fail("Unable to process login.", 500);
  }
}
