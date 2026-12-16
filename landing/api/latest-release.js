// What the latest release is, for the download page. Read only, and it hands out no download
// links: the repository is private, so a GitHub asset URL would ask every visitor to sign in.
// The files themselves are served from this site's own /downloads, and the page offers a version
// only if its files are there. GitHub is asked with the server-side token the admin page uses.
module.exports = async function handler(_req, res) {
  res.setHeader("Cache-Control", "public, s-maxage=300, stale-while-revalidate=900");
  const token = process.env.GITHUB_TOKEN;
  if (!token) {
    res.status(503).json({ error: "release lookup is not configured" });
    return;
  }
  try {
    const github = (url, accept) => fetch(url, {
      headers: { Authorization: "Bearer " + token, Accept: accept || "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" },
    });
    const response = await github("https://api.github.com/repos/Abishekkishore-byte/CIPHER/releases/latest");
    if (!response.ok) throw new Error("GitHub release lookup failed (" + response.status + ")");
    const release = await response.json();
    const assets = {};
    for (const asset of release.assets || []) {
      if (!asset.name.endsWith(".sha256")) assets[asset.name] = { size: asset.size };
    }
    // Checksums are tiny text assets; read them through the API (private assets need the token).
    for (const asset of release.assets || []) {
      const name = asset.name.replace(/\.sha256$/, "");
      if (asset.name.endsWith(".sha256") && assets[name]) {
        const sum = await github(asset.url, "application/octet-stream");
        if (sum.ok) assets[name].sha256 = (await sum.text()).trim().split(/\s+/)[0];
      }
    }
    res.status(200).json({ tag: release.tag_name, name: release.name, publishedAt: release.published_at, assets });
  } catch (error) {
    res.status(502).json({ error: error instanceof Error ? error.message : "release lookup failed" });
  }
};
