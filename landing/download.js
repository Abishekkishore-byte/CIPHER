// The download page: start the file the visitor chose, then show the steps for that file.
// Files are always served from this site's /downloads. The latest-release endpoint may name a
// newer version, but it is offered only once its files are here — a private GitHub link would
// ask every visitor to sign in.
const $ = (id) => document.getElementById(id);
const BUILT = "0.6.5";
const latest = await fetch("/api/latest-release").then((r) => r.ok ? r.json() : null).catch(() => null);
const here = async (file) => fetch(`/downloads/${file}.sha256`, { method: "HEAD" }).then((r) => r.ok).catch(() => false);
const candidate = latest?.tag?.replace(/^v/, "");
const version = candidate && candidate !== BUILT && await here(`CIPHER_${candidate}_x64-setup.exe`) ? candidate : BUILT;
const installerName = `CIPHER_${version}_x64-setup.exe`;
const zipName = `cipher-${version}-windows-x86_64.zip`;
const facts = version === candidate ? latest.assets || {} : {};

const FILES = {
  installer: { file: installerName, label: "the installer", size: size(facts[installerName]?.size, "7.7 MB"), other: "zip", otherLabel: "Get the portable zip instead" },
  zip: { file: zipName, label: "the portable zip", size: size(facts[zipName]?.size, "11.8 MB"), other: "installer", otherLabel: "Get the installer instead" },
};

function size(bytes, fallback) {
  return Number.isFinite(bytes) ? `${(bytes / 1024 / 1024).toFixed(1)} MB` : fallback;
}

function fileUrl(choice) {
  return `/downloads/${choice.file}`;
}

if (version === candidate) {
  const subtitle = document.querySelector(".dl-head .sub");
  if (subtitle) subtitle.textContent = `Version ${version} · latest release · free`;
}

const ua = navigator.userAgent;
const os = /iPhone|iPad|iPod/.test(ua) ? "an iPhone or iPad"
  : /Android/.test(ua) ? "an Android device"
  : /Mac OS X|Macintosh/.test(ua) ? "a Mac"
  : /CrOS/.test(ua) ? "a Chromebook"
  : /Linux/.test(ua) ? "Linux" : null;

const asked = new URLSearchParams(location.search).get("get");
const pkg = Object.hasOwn(FILES, asked) ? asked : null;

function start(choice) {
  const a = document.createElement("a");
  a.href = fileUrl(choice);
  a.download = choice.file;
  document.body.append(a);
  a.click();
  a.remove();
  $("get-card").classList.add("started");
  $("get-title").textContent = "Your download has started";
  $("get-detail").textContent = `${choice.file} · ${choice.size}. When it finishes, follow the steps below.`;
  $("get-retry").hidden = false;
}

if (pkg) {
  const choice = FILES[pkg];
  $("get-choose").hidden = true;
  $("get-again").href = fileUrl(choice);
  $("get-again").download = choice.file;
  $("get-other").href = `/download?get=${choice.other}`;
  $("get-other").textContent = choice.otherLabel;
  $("ss-app").textContent = choice.file;
  $("ps-cmd").textContent = `Get-FileHash "$env:USERPROFILE\\Downloads\\${choice.file}"`;
  document.querySelectorAll("[data-pkg]").forEach((li) => { li.hidden = li.dataset.pkg !== pkg; });

  if (os) {
    // A Windows file on another system is usually a mistake; let the visitor decide.
    $("get-title").textContent = `Download ${choice.label}`;
    $("get-detail").textContent = `${choice.file} · ${choice.size}`;
    const note = $("os-note");
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-primary";
    button.textContent = "Download anyway";
    button.addEventListener("click", () => { note.hidden = true; start(choice); });
    note.replaceChildren(`You're on ${os}, and this file is for Windows 10 and 11. Download it to move to a Windows PC? `, button);
    note.hidden = false;
  } else {
    $("get-title").textContent = "Starting your download…";
    $("get-detail").textContent = `${choice.file} · ${choice.size}`;
    setTimeout(() => start(choice), 350);
  }
} else if (os) {
  const note = $("os-note");
  note.textContent = `You're on ${os}. CIPHER runs on Windows 10 and 11 for now.`;
  note.hidden = false;
}

for (const [id, choice] of [["sha-installer", FILES.installer], ["sha-zip", FILES.zip]]) {
  const checksum = facts[choice.file]?.sha256;
  const local = fetch(`/downloads/${choice.file}.sha256`).then((r) => (r.ok ? r.text() : null));
  Promise.resolve(checksum || local).then((t) => {
    const hash = typeof t === "string" ? t.trim().split(/\s+/)[0] : t;
    $(id).textContent = hash && /^[0-9a-f]{64}$/.test(hash) ? hash : "see the .sha256 file below";
  }).catch(() => { $(id).textContent = "see the .sha256 file below"; });
}

document.querySelectorAll("button.copy").forEach((b) => b.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($(b.dataset.copy).textContent);
    b.textContent = "Copied";
  } catch {
    b.textContent = "Select and copy";
  }
  setTimeout(() => { b.textContent = "Copy"; }, 1600);
}));
