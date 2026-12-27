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

    if (url.pathname === "/api/app/home") {
      const token = extractBearerOrCookieToken(request, env.SESSION_COOKIE_NAME || "llh_session");
      const verified = await verifyFirebaseIdToken(token, env.FIREBASE_PROJECT_ID);
      if (!verified) {
        return new Response("Unauthorized", { status: 401 });
      }

      const html = await fetchVaultFile(env, "portal/home.html");
      if (!html) {
        return new Response("Not Found", { status: 404 });
      }

      return new Response(html, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          ...buildCorsHeaders(origin, allowedOrigins)
        }
      });
    }

    if (url.pathname === "/content") {
      const authHeader = request.headers.get("Authorization") || "";
      const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
      const verified = await verifyFirebaseIdToken(token, env.FIREBASE_PROJECT_ID);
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

    return new Response("Not Found", { status: 404 });
  }
};

function buildCorsHeaders(origin, allowedOrigins) {
  const headers = {
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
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
  if (path.endsWith(".html")) return "text/html; charset=utf-8";
  if (path.endsWith(".css")) return "text/css; charset=utf-8";
  if (path.endsWith(".js")) return "application/javascript; charset=utf-8";
  if (path.endsWith(".json")) return "application/json; charset=utf-8";
  if (path.endsWith(".mp3")) return "audio/mpeg";
  if (path.endsWith(".pdf")) return "application/pdf";
  return "text/plain; charset=utf-8";
}

async function fetchVaultFile(env, filePath) {
  const repo = env.VAULT_REPO;
  const branch = env.VAULT_BRANCH || "main";
  const token = env.GITHUB_VAULT_TOKEN;
  if (!repo || !token) return null;

  const apiUrl = `https://api.github.com/repos/${repo}/contents/${encodeURIComponent(filePath).replace(/%2F/g, "/")}?ref=${encodeURIComponent(branch)}`;
  const res = await fetch(apiUrl, {
    headers: {
      "Authorization": `Bearer ${token}`,
      "Accept": "application/vnd.github.raw",
      "User-Agent": "llh-auth-gate"
    }
  });
  if (!res.ok) return null;
  return res.text();
}

// Structural JWT claim check; wire Google JWKS signature verification before production launch.
async function verifyFirebaseIdToken(token, projectId) {
  if (!token || !projectId) return null;
  const segments = token.split(".");
  if (segments.length !== 3) return null;

  try {
    const payload = JSON.parse(base64UrlDecode(segments[1]));
    const nowSec = Math.floor(Date.now() / 1000);
    if (payload.aud !== projectId) return null;
    if (payload.iss !== `https://securetoken.google.com/${projectId}`) return null;
    if (typeof payload.exp !== "number" || payload.exp <= nowSec) return null;
    if (!payload.sub) return null;
    return payload;
  } catch (_err) {
    return null;
  }
}

function base64UrlDecode(input) {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(input.length / 4) * 4, "=");
  return atob(padded);
}
