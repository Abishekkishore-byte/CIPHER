// Token-gated release controls for the landing site.
// Required Vercel environment variables:
//   CIPHER_ADMIN_TOKEN — a long random token entered by an administrator at /admin
//   GITHUB_TOKEN       — a fine-grained token with Actions: write and Contents: read
// The browser never receives either secret.
const REPO = "Abishekkishore-byte/CIPHER";
const WORKFLOW = "windows-release.yml";

function sameToken(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function authorized(req) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  return sameToken(token, process.env.CIPHER_ADMIN_TOKEN || "");
}

function reply(res, status, body) {
  res.status(status).setHeader("Cache-Control", "no-store").json(body);
}

async function github(path, options = {}) {
  const token = process.env.GITHUB_TOKEN;
  if (!token) throw new Error("GITHUB_TOKEN is not configured on the landing project");
  const response = await fetch("https://api.github.com/repos/" + REPO + path, {
    ...options,
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: "Bearer " + token,
      "X-GitHub-Api-Version": "2022-11-28",
      ...(options.headers || {}),
    },
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.message || ("GitHub returned HTTP " + response.status));
  return body;
}

module.exports = async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const allowedOrigin = process.env.CIPHER_ADMIN_ORIGIN || "https://cipher-agent-drab.vercel.app";
  if (req.headers.origin && req.headers.origin !== allowedOrigin) {
    return reply(res, 403, { error: "origin not allowed" });
  }
  if (!authorized(req)) return reply(res, 401, { error: "admin authorization required" });
  try {
    if (req.method === "GET") {
      const release = await github("/releases/latest");
      return reply(res, 200, {
        tag: release.tag_name,
        name: release.name,
        publishedAt: release.published_at,
        url: release.html_url,
        assets: (release.assets || []).map((asset) => ({ name: asset.name, size: asset.size, downloads: asset.download_count })),
      });
    }
    if (req.method === "POST") {
      const action = req.body && req.body.action;
      if (action !== "build") return reply(res, 400, { error: "unknown admin action" });
      await github("/actions/workflows/" + WORKFLOW + "/dispatches", {
        method: "POST",
        body: JSON.stringify({ ref: "main" }),
        headers: { "Content-Type": "application/json" },
      });
      return reply(res, 202, { ok: true, message: "Windows release workflow dispatched for main." });
    }
    res.setHeader("Allow", "GET, POST");
    return reply(res, 405, { error: "method not allowed" });
  } catch (error) {
    return reply(res, 502, { error: error instanceof Error ? error.message : "admin request failed" });
  }
}
