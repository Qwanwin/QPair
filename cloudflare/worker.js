//
// Created by Qwanwin
//

const ORIGIN = "https://YOUR_PROJECT_REF.supabase.co";
const ROUTES = new Set([
  "/rest/v1/rpc/qpair_get_key_v3",
  "/functions/v1/activate-license",
  "/functions/v1/register-build",
]);


const MAX_BODY = 64 * 1024;
const MAX_REGISTER_BODY = 3 * 1024 * 1024;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== "POST" || !ROUTES.has(url.pathname)) {
      return new Response(JSON.stringify({ code: "not_found" }), {
        status: 404,
        headers: { "content-type": "application/json" },
      });
    }
    const body = await request.arrayBuffer();
    const limit = url.pathname.endsWith("register-build") ? MAX_REGISTER_BODY : MAX_BODY;
    if (body.byteLength > limit) {
      return new Response(JSON.stringify({ code: "too_large" }), {
        status: 413,
        headers: { "content-type": "application/json" },
      });
    }
    const headers = new Headers();
    for (const name of ["content-type", "accept", "apikey", "authorization", "x-client-info", "idempotency-key"]) {
      const value = request.headers.get(name);
      if (value) headers.set(name, value);
    }
    let upstream;
    try {
      upstream = await fetch(ORIGIN + url.pathname, {
        method: "POST",
        headers,
        body,
        redirect: "manual",
      });
    } catch (e) {
      return new Response(JSON.stringify({ code: "origin_unavailable" }), {
        status: 502,
        headers: { "content-type": "application/json" },
      });
    }
    const text = await upstream.text();
    return new Response(text, {
      status: upstream.status,
      headers: {
        "content-type": upstream.headers.get("content-type") || "application/json",
        "cache-control": "no-store",
      },
    });
  },
};
