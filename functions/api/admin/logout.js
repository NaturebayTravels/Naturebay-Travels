
const COOKIE_NAME = "__Host-nbt_admin_session";

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, no-cache, must-revalidate, private",
      "Pragma": "no-cache",
      ...extraHeaders
    }
  });
}

export async function onRequest({ request }) {
  if (request.method !== "POST") {
    return json(
      {
        success: false,
        message: "Method not allowed."
      },
      405,
      { "Allow": "POST" }
    );
  }

  const origin = request.headers.get("Origin");

  let expectedOrigin;

  try {
    expectedOrigin = new URL(request.url).origin;
  } catch {
    return json({
      success: false,
      message: "Invalid request."
    }, 400);
  }

  if (!origin || origin !== expectedOrigin) {
    return json({
      success: false,
      message: "Invalid request origin."
    }, 403);
  }

  const fetchSite = request.headers.get("Sec-Fetch-Site");

  if (fetchSite && fetchSite !== "same-origin") {
    return json({
      success: false,
      message: "Cross-site request blocked."
    }, 403);
  }

  const expiredCookie = [
    `${COOKIE_NAME}=`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Strict",
    "Max-Age=0",
    "Expires=Thu, 01 Jan 1970 00:00:00 GMT"
  ].join("; ");

  return json(
    {
      success: true,
      message: "Logged out successfully."
    },
    200,
    {
      "Set-Cookie": expiredCookie
    }
  );
}
