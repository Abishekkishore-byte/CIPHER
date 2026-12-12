// The download page: start the file the visitor chose, then show the steps for that file.
// No request leaves this site; the checksums come from the published .sha256 files.
const $ = (id) => document.getElementById(id);

const FILES = {
  installer: { file: "CIPHER_0.6.0_x64-setup.exe", label: "the installer", size: "7.6 MB", other: "zip", otherLabel: "Get the portable zip instead" },
  zip: { file: "cipher-0.6.0-windows-x86_64.zip", label: "the portable zip", size: "11.2 MB", other: "installer", otherLabel: "Get the installer instead" },
};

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
  a.href = `/downloads/${choice.file}`;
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
  $("get-again").href = `/downloads/${choice.file}`;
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

for (const [id, file] of [["sha-installer", FILES.installer.file], ["sha-zip", FILES.zip.file]]) {
  fetch(`/downloads/${file}.sha256`).then((r) => (r.ok ? r.text() : null)).then((t) => {
    const hash = t && t.trim().split(/\s+/)[0];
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
