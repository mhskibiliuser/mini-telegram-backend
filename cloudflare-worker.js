const BACKEND_URL = "https://mini-telegram-backend.enzonic.dev";

async function wakeBackend(env) {
  if (!env.BACKEND_ACCESS_KEY) {
    return { ok: false, status: 503, error: "BACKEND_ACCESS_KEY secret is not configured." };
  }
  const response = await fetch(BACKEND_URL + "/api/cloud-worker/tick", {
    method: "POST",
    headers: {
      "Authorization": "Bearer " + env.BACKEND_ACCESS_KEY,
      "Content-Type": "application/json"
    },
    body: "{}",
    signal: AbortSignal.timeout(25000)
  });
  const text = await response.text();
  return {
    ok: response.ok,
    status: response.status,
    body: text.slice(0, 1200)
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/health" && request.method === "GET") {
      return Response.json({ service: "mini-telegram-cloud-waker", configured: Boolean(env.BACKEND_ACCESS_KEY) });
    }
    if (url.pathname === "/tick" && request.method === "POST") {
      const supplied = (request.headers.get("Authorization") || "").replace(/^Bearer\\s+/i, "");
      if (!env.WORKER_CONTROL_TOKEN || supplied !== env.WORKER_CONTROL_TOKEN) {
        return new Response("Unauthorized", { status: 401 });
      }
      const result = await wakeBackend(env);
      return Response.json(result, { status: result.ok ? 200 : 502 });
    }
    return new Response("Not found", { status: 404 });
  },
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(wakeBackend(env).then(result => {
      if (!result.ok) console.error("Backend wake failed:", result.status, result.body || result.error);
    }).catch(error => console.error("Backend wake error:", String(error && error.message || error))));
  }
};
