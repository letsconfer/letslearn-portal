export default {
  async fetch(request, env, ctx) {
    const origin = request.headers.get("Origin") || "";
    const allowedOrigins = (env.ALLOWED_ORIGINS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const corsHeaders = buildCorsHeaders(origin, allowedOrigins);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return jsonResponse(
        {
          ok: true,
          worker: "llh-auth-gate",
          vaultRepo: env.VAULT_REPO || null,
          vaultBranch: env.VAULT_BRANCH || "letslearn",
        },
        200,
        corsHeaders
      );
    }

    if (url.pathname !== "/content") {
      return jsonResponse({ error: "Not found" }, 404, corsHeaders);
    }

    const authHeader = request.headers.get("Authorization") || "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!token) {
      return jsonResponse({ error: "Missing Bearer token" }, 401, corsHeaders);
    }

    const claims = decodeAndCheckBasicJwt(token, env.FIREBASE_PROJECT_ID);
    if (!claims) {
      return jsonResponse({ error: "Invalid or expired token" }, 401, corsHeaders);
    }

    const requestedPath = (url.searchParams.get("path") || "").replace(/^\/+/, "");
    if (!isSafeVaultPath(requestedPath)) {
      return jsonResponse({ error: "Invalid content path" }, 400, corsHeaders);
    }

    if (!env.GITHUB_VAULT_TOKEN || !env.VAULT_REPO || !env.SIGNING_SECRET) {
      return jsonResponse({ error: "Worker not configured" }, 500, corsHeaders);
    }

    const branch = env.VAULT_BRANCH || "letslearn";
    const ghUrl = `https://api.github.com/repos/${env.VAULT_REPO}/contents/${encodePath(requestedPath)}?ref=${encodeURIComponent(branch)}`;

    const ghRes = await fetch(ghUrl, {
      headers: {
        Authorization: `Bearer ${env.GITHUB_VAULT_TOKEN}`,
        Accept: "application/vnd.github.v3+json",
        "User-Agent": "llh-auth-gate",
      },
    });

    if (!ghRes.ok) {
      return jsonResponse(
        { error: "Vault fetch failed", status: ghRes.status },
        ghRes.status === 404 ? 404 : 502,
        corsHeaders
      );
    }

    const meta = await ghRes.json();
    if (Array.isArray(meta) || !meta.content) {
      return jsonResponse({ error: "Requested path is not a file" }, 400, corsHeaders);
    }

    const decodedBytes = base64ToBytes(meta.content.replace(/\n/g, ""));
    const signature = await signHmacSha256(env.SIGNING_SECRET, `${claims.sub}:${requestedPath}:${branch}`);

    return new Response(decodedBytes, {
      status: 200,
      headers: {
        ...corsHeaders,
        "Content-Type": guessContentType(requestedPath),
        "Cache-Control": "private, no-store",
        "X-Content-Digest": signature.slice(0, 16),
      },
    });
  },
};

function buildCorsHeaders(origin, allowedOrigins) {
  const headers = {
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    Vary: "Origin",
  };
  if (origin && allowedOrigins.includes(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function jsonResponse(body, status, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function isSafeVaultPath(p) {
  if (!p || p.includes("..") || p.includes("\\")) return false;
  return /^(ielts|french|tcf-tef)\/[a-zA-Z0-9._/-]+$/.test(p);
}

function encodePath(p) {
  return p.split("/").map(encodeURIComponent).join("/");
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function decodeAndCheckBasicJwt(token, expectedProjectId) {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const payloadJson = atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"));
    const payload = JSON.parse(payloadJson);
    const now = Math.floor(Date.now() / 1000);
    if (!payload.sub || typeof payload.exp !== "number" || payload.exp <= now) return null;
    if (expectedProjectId && payload.aud !== expectedProjectId) return null;
    return payload;
  } catch {
    return null;
  }
}

async function signHmacSha256(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function guessContentType(path) {
  const lower = path.toLowerCase();
  if (lower.endsWith(".html")) return "text/html; charset=utf-8";
  if (lower.endsWith(".json")) return "application/json; charset=utf-8";
  if (lower.endsWith(".md")) return "text/markdown; charset=utf-8";
  if (lower.endsWith(".pdf")) return "application/pdf";
  if (lower.endsWith(".mp3")) return "audio/mpeg";
  return "application/octet-stream";
}
