
export async function onRequestPost(context) {
  try {
    const data = await context.request.json();

    const result = await context.env.DB.prepare(`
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
        status
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New')
    `).bind(
      data.name || data.customer_name || "",
      data.mobile || "",
      data.email || "",
      data.tour_type || "",
      data.destination || "",
      data.places || "",
      Number(data.adults || 0),
      Number(data.children || 0),
      Number(data.infants || 0),
      data.child_details || data.child_ages || "",
      Number(data.rooms || 1),
      data.room_category || "",
      data.duration || "",
      data.departure_date || data.departure || "",
      data.return_date || data.return || "",
      data.stay_plan || "",
      data.requirements || ""
    ).run();

    return Response.json({
      success: true,
      message: "Enquiry saved successfully",
      id: result.meta.last_row_id
    });

  } catch (error) {
    return Response.json({
      success: false,
      message: "Unable to save your enquiry. Please try again later."
    }, { status: 500 });
  }
}
