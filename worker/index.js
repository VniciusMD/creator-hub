const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };

function cors(request, env) {
  const origin = request.headers.get("Origin");
  const allowed = origin === env.APP_ORIGIN;
  return {
    ...(allowed ? { "access-control-allow-origin": origin, "access-control-allow-credentials": "false", "vary": "Origin" } : {}),
    "access-control-allow-methods": "GET,POST,OPTIONS",
    "access-control-allow-headers": "content-type"
  };
}
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { ...JSON_HEADERS, ...headers } });
}
function cookieValue(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const match = cookies.split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return match ? decodeURIComponent(match.slice(name.length + 1)) : "";
}
function randomHex(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return [...data].map(x => x.toString(16).padStart(2, "0")).join("");
}
function fromBase64(value) {
  const raw = atob(value);
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
async function encryptionKey(env) {
  const raw = fromBase64(env.TOKEN_ENCRYPTION_KEY);
  if (raw.length !== 32) throw new Error("TOKEN_ENCRYPTION_KEY precisa ter 32 bytes em Base64.");
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function seal(value, env) {
  const key = await encryptionKey(env);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(value)));
  const bytes = new Uint8Array(iv.length + encrypted.byteLength);
  bytes.set(iv); bytes.set(new Uint8Array(encrypted), iv.length);
  return btoa(String.fromCharCode(...bytes));
}
async function unseal(value, env) {
  const key = await encryptionKey(env);
  const bytes = fromBase64(value);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12) }, key, bytes.slice(12));
  return JSON.parse(new TextDecoder().decode(plain));
}
function redirectUri(request) {
  return new URL("/oauth/callback", request.url).toString();
}
function safeRedirect(env, status) {
  const url = new URL(env.APP_ORIGIN);
  url.searchParams.set("youtube", status);
  return Response.redirect(url.toString(), 302);
}
async function getTokens(env) {
  const stored = await env.TOKENS.get("youtube:tokens");
  return stored ? unseal(stored, env) : null;
}
async function saveTokens(tokens, env) {
  await env.TOKENS.put("youtube:tokens", await seal(tokens, env));
}
async function refreshIfNeeded(tokens, env) {
  if (tokens.expires_at > Date.now() + 60000) return tokens;
  if (!tokens.refresh_token) throw new Error("A autorização expirou. Conecte o YouTube novamente.");
  const body = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    client_secret: env.GOOGLE_CLIENT_SECRET,
    refresh_token: tokens.refresh_token,
    grant_type: "refresh_token"
  });
  const response = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body
  });
  const data = await response.json();
  if (!response.ok || !data.access_token) throw new Error("Não foi possível renovar a autorização do YouTube.");
  const updated = { ...tokens, access_token: data.access_token, expires_at: Date.now() + (data.expires_in || 3600) * 1000 };
  await saveTokens(updated, env);
  return updated;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const headers = cors(request, env);

    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
    if (!env.APP_ORIGIN || !env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.TOKEN_ENCRYPTION_KEY || !env.TOKENS) {
      return json({ error: "Configuração do servidor incompleta." }, 503, headers);
    }

    if (url.pathname === "/health") return json({ ok: true, service: "creator-hub-youtube" }, 200, headers);

    if (url.pathname === "/auth/youtube" && request.method === "GET") {
      const state = randomHex(24);
      const auth = new URL("https://accounts.google.com/o/oauth2/v2/auth");
      auth.search = new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        redirect_uri: redirectUri(request),
        response_type: "code",
        scope: "https://www.googleapis.com/auth/youtube.readonly",
        access_type: "offline",
        prompt: "consent",
        state
      }).toString();
      return new Response(null, {
        status: 302,
        headers: {
          Location: auth.toString(),
          "Set-Cookie": "creator_hub_oauth_state=" + state + "; Path=/oauth/callback; Max-Age=600; HttpOnly; Secure; SameSite=Lax"
        }
      });
    }

    if (url.pathname === "/oauth/callback" && request.method === "GET") {
      const state = url.searchParams.get("state") || "";
      const savedState = cookieValue(request, "creator_hub_oauth_state");
      const clearCookie = "creator_hub_oauth_state=; Path=/oauth/callback; Max-Age=0; HttpOnly; Secure; SameSite=Lax";
      if (!state || !savedState || state !== savedState) return safeRedirect(env, "error_state");
      if (url.searchParams.has("error") || !url.searchParams.get("code")) return safeRedirect(env, "cancelled");
      try {
        const body = new URLSearchParams({
          code: url.searchParams.get("code"),
          client_id: env.GOOGLE_CLIENT_ID,
          client_secret: env.GOOGLE_CLIENT_SECRET,
          redirect_uri: redirectUri(request),
          grant_type: "authorization_code"
        });
        const response = await fetch("https://oauth2.googleapis.com/token", {
          method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body
        });
        const data = await response.json();
        if (!response.ok || !data.access_token) return new Response("Falha ao concluir autorização. Volte ao painel e tente novamente.", { status: 400, headers: { "Set-Cookie": clearCookie } });
        await saveTokens({
          access_token: data.access_token,
          refresh_token: data.refresh_token || "",
          expires_at: Date.now() + (data.expires_in || 3600) * 1000
        }, env);
        return new Response(null, { status: 302, headers: { Location: new URL("?youtube=connected", env.APP_ORIGIN).toString(), "Set-Cookie": clearCookie } });
      } catch {
        return new Response("Erro ao salvar a autorização. Verifique a configuração do servidor.", { status: 500, headers: { "Set-Cookie": clearCookie } });
      }
    }

    if (url.pathname === "/api/status" && request.method === "GET") {
      const tokens = await getTokens(env);
      return json({ youtube: tokens ? "connected" : "disconnected" }, 200, headers);
    }

    if (url.pathname === "/api/youtube/channel" && request.method === "GET") {
      try {
        let tokens = await getTokens(env);
        if (!tokens) return json({ error: "YouTube não conectado." }, 401, headers);
        tokens = await refreshIfNeeded(tokens, env);
        const response = await fetch("https://www.googleapis.com/youtube/v3/channels?part=snippet,statistics&mine=true", {
          headers: { Authorization: "Bearer " + tokens.access_token }
        });
        const data = await response.json();
        if (!response.ok) return json({ error: "A API do YouTube não conseguiu carregar o canal." }, response.status, headers);
        const channel = data.items && data.items[0];
        if (!channel) return json({ error: "Nenhum canal foi encontrado nessa conta." }, 404, headers);
        return json({
          id: channel.id,
          title: channel.snippet?.title || "Canal",
          thumbnail: channel.snippet?.thumbnails?.default?.url || "",
          subscribers: channel.statistics?.hiddenSubscriberCount ? null : Number(channel.statistics?.subscriberCount || 0),
          views: Number(channel.statistics?.viewCount || 0),
          videos: Number(channel.statistics?.videoCount || 0),
          subscribersHidden: Boolean(channel.statistics?.hiddenSubscriberCount)
        }, 200, headers);
      } catch (error) {
        return json({ error: error.message || "Erro ao consultar o canal." }, 500, headers);
      }
    }

    if (url.pathname === "/api/disconnect" && request.method === "POST") {
      await env.TOKENS.delete("youtube:tokens");
      return json({ ok: true }, 200, headers);
    }

    return json({ error: "Rota não encontrada." }, 404, headers);
  }
};
