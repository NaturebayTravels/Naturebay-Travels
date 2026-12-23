const json = (data, status = 200) =>
  Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });

const getText = (value, maxLength, required = false) => {
  if (value === undefined || value === null) value = "";
  if (typeof value !== "string") throw new Error("INVALID_FIELD");

  const result = value.trim();

  if (required && !result) throw new Error("MISSING_FIELD");
  if (result.length > maxLength) throw new Error("FIELD_TOO_LONG");

  return result;
};

const getNumber = (value, fallback, min, max) => {
  if (value === undefined || value === null || value === "") {
    return fallback;
  }

  const number = Number(value);

  if (!Number.isInteger(number) || number < min || number > max) {
    throw new Error("INVALID_NUMBER");
  }

  return number;
};

const validDate = (value) => {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;

  const date = new Date(`${value}T00:00:00.000Z`);

  return !Number.isNaN(date.getTime()) &&
    date.toISOString().slice(0, 10) === value;
};

const verifyTurnstile = async (token, request, secret) => {
  if (!secret) throw new Error("TURNSTILE_SECRET_MISSING");

  if (typeof token !== "string" || !token || token.length > 2048) {
    return false;
  }

  const form = new FormData();
  form.append("secret", secret);
  form.append("response", token);

  const ip = request.headers.get("CF-Connecting-IP");
  if (ip) form.append("remoteip", ip);

  const response = await fetch(
    "https://challenges.cloudflare.com/turnstile/v0/siteverify",
    { method: "POST", body: form }
  );

  const outcome = await response.json();

  if (!outcome.success) {
    console.warn("Turnstile rejected:", outcome["error-codes"]);
  }

  return outcome.success === true;
};

export async function onRequestPost(context) {
  try {
    const request = context.request;

    const contentLength = Number(
      request.headers.get("Content-Length") || 0
    );

    if (contentLength > 16384) {
      return json({ success: false, message: "Request too large." }, 413);
    }

    const body = await request.text();

    if (new TextEncoder().encode(body).length > 16384) {
      return json({ success: false, message: "Request too large." }, 413);
    }

    let data;

    try {
      data = JSON.parse(body);
    } catch {
      return json({ success: false, message: "Invalid request data." }, 400);
    }

    if (!data || typeof data !== "object" || Array.isArray(data)) {
      return json({ success: false, message: "Invalid request data." }, 400);
    }

    const name = getText(data.name ?? data.customer_name, 100, true);
    const mobileInput = getText(data.mobile ?? data.phone, 30, true);
    const email = getText(data.email, 150);
    const tourType = getText(data.tour_type, 100);
    const destination = getText(data.destination, 200, true);
    const places = getText(data.places, 1000);
    const childDetails = getText(
      data.child_details ?? data.child_ages,
      500
    );
    const roomCategory = getText(data.room_category, 100);
    const duration = getText(data.duration, 100);
    const departureDate = getText(
      data.departure_date ?? data.departure,
      10,
      true
    );
    const returnDate = getText(
      data.return_date ?? data.return,
      10
    );
    const stayPlan = getText(data.stay_plan, 1000);
    const requirements = getText(data.requirements, 5000);

    if (!/^[+\d\s()-]+$/.test(mobileInput)) {
      return json({ success: false, message: "Invalid mobile number." }, 400);
    }

    const mobile = mobileInput.replace(/\D/g, "");

    if (mobile.length < 10 || mobile.length > 15) {
      return json({ success: false, message: "Invalid mobile number." }, 400);
    }

    if (
      email &&
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
    ) {
      return json({ success: false, message: "Invalid email address." }, 400);
    }

    if (!validDate(departureDate)) {
      return json({ success: false, message: "Invalid departure date." }, 400);
    }

    if (returnDate && !validDate(returnDate)) {
      return json({ success: false, message: "Invalid return date." }, 400);
    }

    if (returnDate && returnDate < departureDate) {
      return json({
        success: false,
        message: "Return date cannot be before departure date."
      }, 400);
    }

    const adults = getNumber(data.adults, 1, 1, 50);
    const children = getNumber(data.children, 0, 0, 50);
    const infants = getNumber(data.infants, 0, 0, 20);
    const rooms = getNumber(data.rooms, 1, 1, 50);

    const token = getText(data.submission_token, 100, true);

    if (
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(token)
    ) {
      return json({
        success: false,
        message: "Invalid submission token. Please refresh and try again."
      }, 400);
    }

    const human = await verifyTurnstile(
      data.turnstile_token,
      request,
      context.env.TURNSTILE_SECRET_KEY
    );

    if (!human) {
      return json({
        success: false,
        message: "Security check failed. Please refresh and try again."
      }, 403);
    }

    const DB = context.env.DB;

    if (!DB) {
      throw new Error("DATABASE_UNAVAILABLE");
    }

    const result = await DB.prepare(`
      INSERT INTO enquiries (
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
        submission_token
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New', ?)
      ON CONFLICT(submission_token) DO NOTHING
    `).bind(
      name,
      mobile,
      email,
      tourType,
      destination,
      places,
      adults,
      children,
      infants,
      childDetails,
      rooms,
      roomCategory,
      duration,
      departureDate,
      returnDate,
      stayPlan,
      requirements,
      token
    ).run();

    const saved = await DB.prepare(`
      SELECT id
      FROM enquiries
      WHERE submission_token = ?
      LIMIT 1
    `).bind(token).first();

    if (!saved) {
      throw new Error("ENQUIRY_SAVE_FAILED");
    }

    return json({
      success: true,
      message: "Enquiry saved successfully.",
      id: saved.id,
      duplicate: !(result.meta?.changes > 0)
    });

  } catch (error) {
    if (error.message === "MISSING_FIELD") {
      return json({ success: false, message: "Please fill in all required fields." }, 400);
    }

    if (error.message === "INVALID_NUMBER") {
      return json({ success: false, message: "Invalid passenger or room count." }, 400);
    }

    if (error.message === "INVALID_FIELD" || error.message === "FIELD_TOO_LONG") {
      return json({ success: false, message: "Invalid or excessively long field." }, 400);
    }

    console.error("Enquiry API Error:", error);

    return json({
      success: false,
      message: "Unable to save your enquiry. Please try again later."
    }, 500);
  }
}
