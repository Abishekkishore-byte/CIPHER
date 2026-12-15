const $ = (id) => document.getElementById(id);
let token = "";

function message(text, bad = false) {
  $("admin-status").textContent = text || "";
  $("admin-status").className = "admin-status" + (bad ? " bad" : "");
}

async function request(path = "", options = {}) {
  const response = await fetch("/api/admin-release" + path, {
    ...options,
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json", ...(options.headers || {}) },
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || ("Request failed (" + response.status + ")"));
  return body;
}

function renderRelease(release) {
  const strong = document.createElement("strong");
  strong.textContent = release.name || release.tag || "No release";
  $("release").replaceChildren(strong, document.createTextNode(" · " + (release.tag || "unknown tag") + " · " + (release.publishedAt ? new Date(release.publishedAt).toLocaleString() : "not published")));
}

async function refresh() {
  message("Loading release status…");
  try {
    renderRelease(await request());
    $("admin-panel").hidden = false;
    message("Authenticated.");
  } catch (error) { message(error.message, true); }
}

$("admin-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  token = $("admin-token").value;
  $("admin-token").value = "";
  await refresh();
});
$("refresh").addEventListener("click", refresh);
$("build").addEventListener("click", async () => {
  if (!confirm("Dispatch the Windows release workflow for the main branch?")) return;
  try { message((await request("", { method: "POST", body: JSON.stringify({ action: "build" }) })).message); }
  catch (error) { message(error.message, true); }
});
