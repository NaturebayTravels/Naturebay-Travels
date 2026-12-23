
const json = (data, status = 200) =>
  Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store"
    }
  });

const COOKIE_NAME = "__Host-nbt_admin_session";
const SESSION_DURATION = 8 * 60 * 60;
const encoder = new TextEncoder();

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

async function passwordHash(password, secret) {
  const salt = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode("NATUREBAY_ADMIN_V1:" + secret)
  );

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const result = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 210000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return new Uint8Array(result);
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
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    {
      name: "HMAC",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const data = base64url(
    encoder.encode(JSON.stringify(payload))
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(data)
  );

  return (
    data +
    "." +
    base64url(new Uint8Array(signature))
  );
}

export async function onRequestPost(context) {
  try {
    const request = context.request;
    const env = context.env;

    const origin = request.headers.get("Origin");

    if (
      !origin ||
      origin !== new URL(request.url).origin
    ) {
      return json({
        success: false,
        message: "Invalid request origin."
      }, 403);
    }

    const contentType =
      request.headers.get("Content-Type") || "";

    if (
      !contentType
        .toLowerCase()
        .startsWith("application/json")
    ) {
      return json({
        success: false,
        message: "Invalid request format."
      }, 415);
    }

    const contentLength = Number(
      request.headers.get("Content-Length") || 0
    );

    if (contentLength > 4096) {
      return json({
        success: false,
        message: "Request too large."
      }, 413);
    }

    const body = await request.text();

    if (encoder.encode(body).length > 4096) {
      return json({
        success: false,
        message: "Request too large."
      }, 413);
    }

    let data;

    try {
      data = JSON.parse(body);
    } catch {
      return json({
        success: false,
        message: "Invalid request data."
      }, 400);
    }

    if (
      !data ||
      typeof data !== "object" ||
      Array.isArray(data) ||
      typeof data.email !== "string" ||
      typeof data.password !== "string"
    ) {
      return json({
        success: false,
        message: "Invalid login details."
      }, 400);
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
      console.error(
        "Admin authentication secrets are missing or invalid."
      );

      return json({
        success: false,
        message: "Login service is not configured."
      }, 500);
    }

    const email = data.email.trim().toLowerCase();

    if (
      email.length > 150 ||
      data.password.length > 1024
    ) {
      return json({
        success: false,
        message: "Invalid login details."
      }, 400);
    }

    const expectedEmail =
      adminEmail.trim().toLowerCase();

    const suppliedHash = await passwordHash(
      data.password,
      sessionSecret
    );

    const expectedHash = await passwordHash(
      adminPassword,
      sessionSecret
    );

    const validEmail = email === expectedEmail;

    const validPassword = constantTimeEqual(
      suppliedHash,
      expectedHash
    );

    if (!validEmail || !validPassword) {
      return json({
        success: false,
        message: "Incorrect email or password."
      }, 401);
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

    return new Response(
      JSON.stringify({
        success: true,
        message: "Login successful."
      }),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "Set-Cookie": cookie
        }
      }
    );

  } catch (error) {
    console.error("Admin login error:", error);

    return json({
      success: false,
      message: "Unable to process login."
    }, 500);
  }
}
