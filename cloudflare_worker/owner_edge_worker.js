// ============================================================================
// RAJ OWNER OS — CLOUDFLARE EDGE GATEWAY + 10-MIN RENDER KEEP-ALIVE CRON
// Set Env Var in Cloudflare Worker Settings:
//   OWNER_BACKEND_ORIGIN = https://your-raj-owner-os-backend.onrender.com
// ============================================================================
function corsHeaders(extra = {}) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Raj-Admin-Key, X-Owner-Key, X-RWA-Enc, X-RWA-Ts, X-RWA-Sign, X-RWA-Device",
    "Access-Control-Expose-Headers": "X-RWA-Encrypted, X-Edge-Node",
    "Cache-Control": "no-store",
    ...extra,
  };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }
    const url = new URL(request.url);
    const origin = ((env && env.OWNER_BACKEND_ORIGIN) || "").trim().replace(/\/+$/, "");

    if (url.pathname === "/edge-health") {
      return new Response(
        JSON.stringify({ ok: true, node: "owner-edge-worker", origin_set: Boolean(origin) }),
        { status: 200, headers: corsHeaders({ "Content-Type": "application/json" }) }
      );
    }
    if (!origin) {
      return new Response(
        JSON.stringify({ ok: false, message: "Set OWNER_BACKEND_ORIGIN in Worker Variables" }),
        { status: 500, headers: corsHeaders({ "Content-Type": "application/json" }) }
      );
    }

    try {
      const hdrs = new Headers(request.headers);
      hdrs.delete("host");
      const upstream = await fetch(`${origin}${url.pathname}${url.search}`, {
        method: request.method,
        headers: hdrs,
        body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
        redirect: "manual",
      });
      const outHdrs = new Headers(upstream.headers);
      for (const [k, v] of Object.entries(corsHeaders({ "X-Edge-Node": "cf-owner-os" }))) {
        outHdrs.set(k, v);
      }
      return new Response(upstream.body, { status: upstream.status, headers: outHdrs });
    } catch (e) {
      return new Response(
        JSON.stringify({ ok: false, message: "Backend waking up / unreachable", detail: String(e) }),
        { status: 502, headers: corsHeaders({ "Content-Type": "application/json" }) }
      );
    }
  },

  // 10-Min Zero-Sleep Keep-Alive Cron (<1 MB/month)
  async scheduled(_event, env, ctx) {
    const origin = ((env && env.OWNER_BACKEND_ORIGIN) || "").trim().replace(/\/+$/, "");
    if (origin) {
      ctx.waitUntil(fetch(`${origin}/ping`).catch(() => null));
    }
  },
};
