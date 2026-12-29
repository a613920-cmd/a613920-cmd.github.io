import { getStore } from "@netlify/blobs";

const AUTH = "https://auth.tesla.cn/oauth2/v3/token";
const API = "https://fleet-api.prd.cn.vn.cloud.tesla.cn";
const REDIRECT = "https://weicarassistant.netlify.app/oauth/callback";

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });

async function tokenRequest(params) {
  const res = await fetch(AUTH, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: process.env.TESLA_CLIENT_ID,
      client_secret: process.env.TESLA_CLIENT_SECRET,
      audience: API,
      ...params,
    }),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`token ${res.status}: ${JSON.stringify(data)}`);
  return data;
}

async function saveTokens(store, data) {
  const prev = (await store.get("tokens", { type: "json" })) || {};
  const tokens = {
    access_token: data.access_token,
    refresh_token: data.refresh_token || prev.refresh_token,
    expires_at: Date.now() + (data.expires_in || 28800) * 1000,
  };
  await store.setJSON("tokens", tokens);
  return tokens;
}

async function getAccessToken(store) {
  let tokens = await store.get("tokens", { type: "json" });
  if (!tokens?.refresh_token) throw new Error("not authorized yet");
  if (!tokens.access_token || Date.now() > tokens.expires_at - 120000) {
    const data = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh_token });
    tokens = await saveTokens(store, data);
  }
  return tokens.access_token;
}

export default async (req) => {
  const url = new URL(req.url);
  const store = getStore("tesla");

  if (url.pathname === "/oauth/callback") {
    const code = url.searchParams.get("code");
    if (!code) return json({ error: "no code", params: Object.fromEntries(url.searchParams) }, 400);
    try {
      const data = await tokenRequest({ grant_type: "authorization_code", code, redirect_uri: REDIRECT });
      await saveTokens(store, data);
      return new Response("<h1>授权成功</h1><p>可以关掉这个页面，回去告诉 Kavi。</p>", {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    } catch (e) {
      return json({ error: String(e) }, 500);
    }
  }

  if (req.headers.get("x-api-key") !== process.env.API_KEY) return json({ error: "unauthorized" }, 401);

  if (url.pathname === "/api/token") {
    try {
      return json({ access_token: await getAccessToken(store) });
    } catch (e) {
      return json({ error: String(e) }, 500);
    }
  }

  if (url.pathname === "/api/register-partner") {
    try {
      const data = await tokenRequest({ grant_type: "client_credentials", scope: "openid vehicle_device_data vehicle_cmds vehicle_charging_cmds" });
      const res = await fetch(`${API}/api/1/partner_accounts`, {
        method: "POST",
        headers: { authorization: `Bearer ${data.access_token}`, "content-type": "application/json" },
        body: JSON.stringify({ domain: "weicarassistant.netlify.app" }),
      });
      return json({ status: res.status, body: await res.json().catch(() => null) });
    } catch (e) {
      return json({ error: String(e) }, 500);
    }
  }

  try {
    const token = await getAccessToken(store);
    const target = API + url.pathname + url.search;
    const res = await fetch(target, {
      method: req.method,
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: req.method === "GET" ? undefined : await req.text(),
    });
    const text = await res.text();
    return new Response(text, { status: res.status, headers: { "content-type": "application/json" } });
  } catch (e) {
    return json({ error: String(e) }, 500);
  }
};

export const config = { path: ["/oauth/callback", "/api/*"] };
