// Public: only published policy text.
export async function onRequestGet({ env }) {
  let policies = [];

  try {
    const result = await env.DB.prepare(
      "SELECT live FROM company_policies WHERE live IS NOT NULL ORDER BY id"
    ).all();
    policies = result.results.map(row => JSON.parse(row.live));
  } catch (error) {
    console.error("Public policy error:", error);
  }

  return Response.json({ policies }, { headers: { "Cache-Control": "no-store" } });
}
