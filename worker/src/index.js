const GOOGLE_JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

const ALLOWED_VAULT_FOLDERS = new Set([
  "main",
  "global",
  "ielts",
  "french",
  "images",
  "github"
]);

let jwksCache = { keys: null, expiresAt: 0 };

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") || "";
    const allowedOrigins = (env.ALLOWED_ORIGINS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: buildCorsHeaders(origin, allowedOrigins)
      });
    }

    if (url.pathname === "/health") {
      return new Response("ok", {
        status: 200,
        headers: buildCorsHeaders(origin, allowedOrigins)
      });
    }

    if (url.pathname === "/api/session" && request.method === "POST") {
      return handleSessionLogin(request, env, origin, allowedOrigins);
    }

    if (url.pathname === "/api/session/logout" && request.method === "POST") {
      const cookieName = env.SESSION_COOKIE_NAME || "llh_session";
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Set-Cookie": `${cookieName}=; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=0`,
          ...buildCorsHeaders(origin, allowedOrigins)
        }
      });
    }

    if (url.pathname === "/api/app/home") {
      const verified = await requireAuthenticatedRequest(request, env);
      if (!verified) {
        return new Response("Unauthorized", {
          status: 401,
          headers: buildCorsHeaders(origin, allowedOrigins)
        });
      }

      const htmlBytes = await fetchVaultFile(env, "content-source/main/home.html");
      if (!htmlBytes) {
        return new Response("Not Found", {
          status: 404,
          headers: buildCorsHeaders(origin, allowedOrigins)
        });
      }

      return new Response(htmlBytes, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          ...buildCorsHeaders(origin, allowedOrigins)
        }
      });
    }

    if (url.pathname.startsWith("/api/app/")) {
      return resolveVaultAsset(request, url, env, origin, allowedOrigins);
    }

    if (url.pathname === "/content") {
      const verified = await requireAuthenticatedRequest(request, env);
      if (!verified) {
        return new Response(JSON.stringify({ error: "Unauthorized" }), {
          status: 401,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            ...buildCorsHeaders(origin, allowedOrigins)
          }
        });
      }

      const contentPath = url.searchParams.get("path") || "";
      if (!isSafeVaultPath(contentPath)) {
        return new Response(JSON.stringify({ error: "Invalid path" }), {
          status: 400,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            ...buildCorsHeaders(origin, allowedOrigins)
          }
        });
      }

      const content = await fetchVaultFile(env, contentPath);
      if (!content) {
        return new Response(JSON.stringify({ error: "Not found" }), {
          status: 404,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            ...buildCorsHeaders(origin, allowedOrigins)
          }
        });
      }

      return new Response(content, {
        status: 200,
        headers: {
          "Content-Type": guessContentType(contentPath),
          "Cache-Control": "private, no-store",
          ...buildCorsHeaders(origin, allowedOrigins)
        }
      });
    }

    return new Response("Not Found", {
      status: 404,
      headers: buildCorsHeaders(origin, allowedOrigins)
    });
  }
};

async function requireAuthenticatedRequest(request, env) {
  const cookieName = env.SESSION_COOKIE_NAME || "llh_session";
  const token = extractBearerOrCookieToken(request, cookieName);
  return verifyFirebaseIdToken(token, env.FIREBASE_PROJECT_ID);
}

function isSafeRelativeAsset(assetPath) {
  if (!assetPath || typeof assetPath !== "string") return false;
  if (assetPath.startsWith("/") || assetPath.includes("\\")) return false;
  const parts = assetPath.split("/");
  return parts.every((p) => p && p !== "." && p !== "..");
}

function deriveCurrentFolder(request, url) {
  const appMatch = url.pathname.match(/^\/api\/app\/([^/]+)(?:\/.*)?$/);
  if (appMatch) {
    const seg = appMatch[1].toLowerCase();
    if (seg === "home") return "content-source/main";
    if (ALLOWED_VAULT_FOLDERS.has(seg)) return `content-source/${seg}`;
  }

  const referer = request.headers.get("Referer");
  if (referer) {
    try {
      const refUrl = new URL(referer);
      const refMatch = refUrl.pathname.match(/^\/api\/app\/([^/]+)(?:\/.*)?$/);
      if (refMatch) {
        const seg = refMatch[1].toLowerCase();
        if (seg === "home") return "content-source/main";
        if (ALLOWED_VAULT_FOLDERS.has(seg)) return `content-source/${seg}`;
      }
    } catch (_err) {
      // Ignore malformed Referer
    }
  }

  return "content-source/main";
}

async function resolveVaultAsset(request, url, env, origin, allowedOrigins) {
  const verified = await requireAuthenticatedRequest(request, env);
  if (!verified) {
    return new Response("Unauthorized", {
      status: 401,
      headers: buildCorsHeaders(origin, allowedOrigins)
    });
  }

  const rawAsset = url.pathname.replace(/^\/api\/app\//, "");
  if (!isSafeRelativeAsset(rawAsset)) {
    return new Response("Invalid asset path", {
      status: 400,
      headers: buildCorsHeaders(origin, allowedOrigins)
    });
  }

  const currentFolder = deriveCurrentFolder(request, url);
  const candidates = [
    `${currentFolder}/${rawAsset}`,
    `content-source/global/${rawAsset}`,
    `content-source/images/${rawAsset}`,
    `content-source/main/${rawAsset}`
  ];
  const uniqueCandidates = [...new Set(candidates)];

  for (const vaultPath of uniqueCandidates) {
    if (!isSafeVaultPath(vaultPath)) continue;
    const bytes = await fetchVaultFile(env, vaultPath);
    if (!bytes) continue;

    return new Response(bytes, {
      status: 200,
      headers: {
        "Content-Type": guessContentType(vaultPath),
        "Cache-Control": "private, max-age=300",
        "X-Content-Type-Options": "nosniff",
        ...buildCorsHeaders(origin, allowedOrigins)
      }
    });
  }

  return new Response("Not Found", {
    status: 404,
    headers: buildCorsHeaders(origin, allowedOrigins)
  });
}

async function handleSessionLogin(request, env, origin, allowedOrigins) {
  let body = null;
  try {
    body = await request.json();
  } catch (_err) {
    return new Response(JSON.stringify({ error: "Invalid JSON body" }), {
      status: 400,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        ...buildCorsHeaders(origin, allowedOrigins)
      }
    });
  }

  const idToken = body && typeof body.idToken === "string" ? body.idToken.trim() : "";
  const verified = await verifyFirebaseIdToken(idToken, env.FIREBASE_PROJECT_ID);
  if (!verified) {
    return new Response(JSON.stringify({ error: "Unauthorized" }), {
      status: 401,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        ...buildCorsHeaders(origin, allowedOrigins)
      }
    });
  }

  const cookieName = env.SESSION_COOKIE_NAME || "llh_session";
  const maxAge = Math.max(60, Math.min(3600, Number(verified.exp) - Math.floor(Date.now() / 1000)));
  const cookie = `${cookieName}=${encodeURIComponent(idToken)}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=${maxAge}`;

  return new Response(
    JSON.stringify({
      ok: true,
      uid: verified.sub,
      email: verified.email || null
    }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Set-Cookie": cookie,
        ...buildCorsHeaders(origin, allowedOrigins)
      }
    }
  );
}

function buildCorsHeaders(origin, allowedOrigins) {
  const headers = {
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Allow-Credentials": "true"
  };
  if (origin && allowedOrigins.includes(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function extractBearerOrCookieToken(request, cookieName) {
  const authHeader = request.headers.get("Authorization") || "";
  if (authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7).trim();
  }
  const cookieHeader = request.headers.get("Cookie") || "";
  const parts = cookieHeader.split(";").map((p) => p.trim());
  for (const part of parts) {
    if (part.startsWith(cookieName + "=")) {
      return decodeURIComponent(part.slice(cookieName.length + 1));
    }
  }
  return "";
}

function isSafeVaultPath(path) {
  return (
    typeof path === "string" &&
    path.length > 0 &&
    !path.startsWith("/") &&
    !path.includes("..") &&
    /^[a-zA-Z0-9._/-]+$/.test(path)
  );
}

function guessContentType(path) {
  const lower = path.toLowerCase();
  if (lower.endsWith(".html")) return "text/html; charset=utf-8";
  if (lower.endsWith(".css")) return "text/css; charset=utf-8";
  if (lower.endsWith(".js") || lower.endsWith(".mjs")) return "application/javascript; charset=utf-8";
  if (lower.endsWith(".json")) return "application/json; charset=utf-8";
  if (lower.endsWith(".png")) return "image/png";
  if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
  if (lower.endsWith(".webp")) return "image/webp";
  if (lower.endsWith(".gif")) return "image/gif";
  if (lower.endsWith(".svg")) return "image/svg+xml";
  if (lower.endsWith(".ico")) return "image/x-icon";
  if (lower.endsWith(".woff2")) return "font/woff2";
  if (lower.endsWith(".woff")) return "font/woff";
  if (lower.endsWith(".mp3")) return "audio/mpeg";
  if (lower.endsWith(".pdf")) return "application/pdf";
  return "application/octet-stream";
}

async function fetchVaultFile(env, filePath) {
  const repo = env.VAULT_REPO;
  const branch = env.VAULT_BRANCH || "main";
  const token = env.GITHUB_VAULT_TOKEN;
  if (!repo || !token) return null;

  const encodedPath = encodeURIComponent(filePath).replace(/%2F/g, "/");
  const apiUrl = `https://api.github.com/repos/${repo}/contents/${encodedPath}?ref=${encodeURIComponent(branch)}`;
  const res = await fetch(apiUrl, {
    headers: {
      "Authorization": `Bearer ${token}`,
      "Accept": "application/vnd.github.raw",
      "User-Agent": "llh-auth-gate"
    }
  });
  if (!res.ok) return null;
  return res.arrayBuffer();
}

async function getGoogleJwks() {
  const now = Date.now();
  if (jwksCache.keys && jwksCache.expiresAt > now) {
    return jwksCache.keys;
  }

  const res = await fetch(GOOGLE_JWKS_URL, {
    headers: { "Accept": "application/json" }
  });
  if (!res.ok) {
    throw new Error(`JWKS fetch failed: ${res.status}`);
  }

  const cacheControl = res.headers.get("Cache-Control") || "";
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const ttlSec = maxAgeMatch ? Math.max(60, Math.min(21600, Number(maxAgeMatch[1]))) : 900;

  const data = await res.json();
  const keys = Array.isArray(data.keys) ? data.keys : [];
  jwksCache = { keys, expiresAt: now + ttlSec * 1000 };
  return keys;
}

async function verifyFirebaseIdToken(token, projectId) {
  if (!token || !projectId) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [encodedHeader, encodedPayload, encodedSignature] = parts;

  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecodeToString(encodedHeader));
    payload = JSON.parse(base64UrlDecodeToString(encodedPayload));
  } catch (_err) {
    return null;
  }

  if (header.alg !== "RS256" || !header.kid) return null;

  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.aud !== projectId) return null;
  if (payload.iss !== `https://securetoken.google.com/${projectId}`) return null;
  if (typeof payload.sub !== "string" || !payload.sub.trim()) return null;
  if (typeof payload.exp !== "number" || payload.exp <= nowSec) return null;
  if (typeof payload.iat !== "number" || payload.iat > nowSec + 300) return null;
  if (payload.auth_time && typeof payload.auth_time === "number" && payload.auth_time > nowSec + 300) {
    return null;
  }

  try {
    const keys = await getGoogleJwks();
    const jwk = keys.find((k) => k.kid === header.kid && k.kty === "RSA");
    if (!jwk) return null;

    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const signingInput = new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`);
    const signatureBytes = base64UrlDecodeToBytes(encodedSignature);

    const valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      cryptoKey,
      signatureBytes,
      signingInput
    );
    if (!valid) return null;

    return payload;
  } catch (_err) {
    return null;
  }
}

function base64UrlToBase64(input) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  return normalized + "=".repeat(padLen);
}

function base64UrlDecodeToString(input) {
  return atob(base64UrlToBase64(input));
}

function base64UrlDecodeToBytes(input) {
  const binary = atob(base64UrlToBase64(input));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}
