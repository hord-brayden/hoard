// Hoard (web): one encrypted file, unlocked on this device with a YubiKey or passkey. No server, no accounts.
// The page's CSP has connect-src 'none': it cannot send anything over the network.
//
// File format (.hoard, JSON text; nothing secret in the clear) — see docs/SECURITY.md:
//   { hoard: "lite-1", rev, keys: [{ label, cred, wrapped }], recovery?: { wrapped, created }, data }
//   - V: the vault's own post-quantum age identity (ML-KEM-768 + X25519), generated on this device.
//   - data      = age(JSON vault) → V's recipient. Saving needs no key touch.
//   - keys[i]   = age(V) → WebAuthn PRF of one key (typage WebAuthnRecipient); cred is the key's public handle.
//   - recovery  = age(V) → scrypt(Emergency Kit code). Optional "break glass" entry.
//   - rev       = save counter, also sealed inside the vault; used to spot older copies (rollback).
// Removing a key replaces V and re-wraps it for the kept keys (and the Emergency Kit), so the removed key can't open
// anything saved afterwards. All cryptography is typage (age-encryption). UI is built with textContent only.
import * as age from "age-encryption";
import { newIdentity, wrapIdentity, unwrapIdentity, toB64, fromB64, newRecoveryCode, normalizeRecoveryCode, wrapWithCode, unwrapWithCode } from "./crypto.js";
import { generatePassword, strengthBits, csvToLogins, itemsToCSV, hostOf } from "./util.js";
import { parseTotp, totpAt } from "./totp.js";
import { FORMAT, MAX_FILE, KINDS, ITEM_FIELDS, parseFile, validateVault } from "./format.js";

const STORE_KEY = "hoard:file", SEEN_KEY = "hoard:seen", SETTINGS_KEY = "hoard:settings", BACKUPS_KEY = "hoard:backups";
const IS_IOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const CAN_LINK_FILE = typeof window.showSaveFilePicker === "function";
const INSTALLED = window.matchMedia?.("(display-mode: standalone)").matches || navigator.standalone === true;
let installPrompt = null; // Chrome/Edge: the browser's own "Install app" prompt, offered from Settings
// iPhone/iPad notes (wording checked against WebKit's published storage policy; see help.html "Where your vault lives").
const iosStorageNote = () => IS_IOS && !INSTALLED && h("p", { class: "fine" }, "iPhone/iPad: Safari can clear a website's saved data when you haven't used the site for a while. Your .hoard file is the copy that counts, so keep it in iCloud Drive (Files app). Installing Hoard on your Home Screen (Settings) also helps.");
const iosInstallNote = () => IS_IOS && h("p", { class: "fine" }, "On iPhone/iPad, the Home Screen app keeps its own storage, separate from Safari: open your .hoard file in it once.");
const SITE = location.origin;

// ---------- settings (not secret; kept per browser) ----------
const settings = Object.assign({ lockMinutes: 5, clipSeconds: 30, genLength: 20, genSymbols: true }, (() => { try { return JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}"); } catch { return {}; } })());
function saveSettings() { try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings)); } catch {} }

// ---------- state (secrets live only in memory) ----------
let file = null, fileName = "vault.hoard";
let fileHandle = null, fileWritable = false;   // linked file (Chrome/Edge desktop): saves go straight into it
let identity = null, recipient = null;
let vault = null;                              // decrypted { name, id, revision, items }
let olderCopyWarning = null, openedWithKit = false, fileSource = "browser"; // fileSource: browser | picked | linked
let flow = null;                               // create / add-key / remove-key / kit ceremonies in progress
let ui = { cat: "all", sel: null, mode: "list", query: "", editing: null };
let lastActive = Date.now(), saveStatus = "", writingStore = false;

// ---------- tiny DOM helpers (no innerHTML with data) ----------
const $app = document.getElementById("app");
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === "class") el.className = v;
    else if (k === "value") el.value = v;
    else if (k === "checked") el.checked = !!v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
function log(msg) { document.getElementById("logList")?.append(h("li", {}, `${new Date().toLocaleTimeString()}  ${msg}`)); }
function errText(e) {
  const name = (e && e.name) || "Error";
  const msg = ((e && e.message) || String(e)).slice(0, 300);
  if (name === "NotAllowedError") return `The key request was cancelled, timed out, or the key wasn't recognized. Make sure only the right key is plugged in and try again. [${name}]`;
  if (name === "InvalidStateError") return `This key is already set up for this vault. Use a different key. [${name}]`;
  if (/prf/i.test(msg)) return `This browser or key can't do the encryption step (WebAuthn PRF). Update the browser, or try Chrome. [${name}: ${msg}]`;
  if (/no identity matched|incorrect|unwrap|decrypt/i.test(msg)) return `That doesn't open this vault. Try another key. [${name}: ${msg}]`;
  return `${msg}${name !== "Error" ? ` [${name}]` : ""}`;
}
let toastTimer;
function toast(text, bad = false) {
  document.querySelector(".toast")?.remove();
  const t = h("div", { class: "toast" + (bad ? " bad" : ""), role: "status" }, text);
  document.body.append(t);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.remove(), 4500);
}
function busy(text, sub) {
  const o = h("div", { class: "overlay" }, h("div", { class: "sheet" },
    h("div", { class: "keypulse", "aria-hidden": "true" }, sub ? "⏳" : "🔑"),
    h("p", {}, h("b", {}, text)),
    h("p", { class: "muted" }, sub || "Touch your key's gold disk (or use Face ID / Touch ID). If the browser asks for the key's PIN, enter it there."),
    !sub && IS_IOS && h("p", { class: "fine" }, "iPhone/iPad: if nothing happens, choose \"Other options\" → Security key, then hold the key to the top of the phone (NFC) or plug it in.")));
  document.body.append(o);
  return () => o.remove();
}
function avatar(name, size = "") {
  const s = (name || "?").trim();
  let hash = 0; for (const c of s) hash = (hash * 31 + c.codePointAt(0)) >>> 0;
  return h("span", { class: `avatar c${hash % 6} ${size}`, "aria-hidden": "true" }, [...s][0]?.toUpperCase() || "?");
}
function errorBox() { return h("p", { class: "error", hidden: true, role: "alert" }); }
function showErr(el, e) { log("✗ " + errText(e)); el.textContent = errText(e); el.hidden = false; }

async function sealData() {
  const e = new age.Encrypter();
  e.addRecipient(recipient);
  return toB64(await e.encrypt(JSON.stringify(vault)));
}
async function openData(f, id) {
  const d = new age.Decrypter();
  d.addIdentity(id);
  return validateVault(JSON.parse(await d.decrypt(fromB64(f.data), "text")));
}
const keyRecipient = (cred) => new age.webauthn.WebAuthnRecipient({ identity: cred });
const keyIdentity = (cred) => new age.webauthn.WebAuthnIdentity({ identity: cred });
const fileText = () => JSON.stringify(file, null, 1);

// ---------- backup records: when this vault was last saved somewhere other than this browser ----------
function backups() { try { return JSON.parse(localStorage.getItem(BACKUPS_KEY) || "{}"); } catch { return {}; } }
function noteBackup(how) {
  const b = backups(); b[vault.id] = { rev: vault.revision, at: Date.now(), how };
  try { localStorage.setItem(BACKUPS_KEY, JSON.stringify(b)); } catch {}
}
const lastBackup = () => (vault ? backups()[vault.id] || null : null);
const backupBehind = () => { const b = lastBackup(); return !b || b.rev < vault.revision; };
const daysAgo = (t) => Math.floor((Date.now() - t) / 86400000);
const whenText = (t) => { const d = daysAgo(t); return d <= 0 ? "today" : d === 1 ? "yesterday" : `${d} days ago`; };

// ---------- rollback memory ----------
function seen() { try { return JSON.parse(localStorage.getItem(SEEN_KEY) || "{}"); } catch { return {}; } }
function markSeen(v) { const s = seen(); if (!(s[v.id] >= v.revision)) { s[v.id] = v.revision; try { localStorage.setItem(SEEN_KEY, JSON.stringify(s)); } catch {} } }

// ---------- linked file handle (IndexedDB; Chrome/Edge desktop) ----------
function idb(fn) {
  return new Promise((res, rej) => {
    const r = indexedDB.open("hoard", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("kv");
    r.onerror = () => rej(r.error);
    r.onsuccess = () => { const tx = r.result.transaction("kv", "readwrite"); const q = fn(tx.objectStore("kv")); tx.oncomplete = () => res(q?.result); tx.onerror = () => rej(tx.error); };
  });
}
const saveHandle = (hd) => idb((s) => s.put(hd, "handle")).catch(() => {});
const loadHandle = () => idb((s) => s.get("handle")).catch(() => null);
const forgetHandle = () => idb((s) => s.delete("handle")).catch(() => {});
async function readLinked() {
  if (!fileHandle) return null;
  try { if ((await fileHandle.queryPermission({ mode: "read" })) !== "granted") return null; return await (await fileHandle.getFile()).text(); } catch { return null; }
}

// ---------- saving ----------
async function persist() {
  file = { ...file, rev: vault.revision, data: await sealData() };
  const text = fileText();
  writingStore = true;
  try { localStorage.setItem(STORE_KEY, text); } catch (e) { log("Browser storage failed: " + errText(e)); toast("This browser couldn't store the vault (storage full or private mode). Download a backup now.", true); }
  writingStore = false;
  markSeen(vault);
  if (fileHandle && fileWritable) {
    try { const w = await fileHandle.createWritable(); await w.write(text); await w.close(); noteBackup("linked file"); saveStatus = `Saved to ${fileName}`; return; }
    catch (e) { fileWritable = false; log("Writing the linked file failed: " + errText(e)); }
  }
  saveStatus = "Saved on this device";
}
let saving = Promise.resolve();
function commit(change) {
  change();
  vault.revision += 1;
  saveStatus = "Saving…"; draw();
  saving = saving.then(persist).catch((e) => { saveStatus = "Not saved!"; toast("Couldn't save: " + errText(e), true); }).then(draw);
  return saving;
}
function downloadBlob(text, name, type = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
async function download() {
  await saving; // never download a copy that's missing the save in progress
  downloadBlob(fileText(), fileName); noteBackup("download"); log("Downloaded " + fileName);
  toast(`Downloaded ${fileName}. Move it to iCloud Drive, Google Drive or a USB stick, and delete older copies.`); draw();
}
async function linkFile() {
  try {
    const hd = await window.showSaveFilePicker({ suggestedName: fileName, types: [{ description: "Hoard vault", accept: { "application/octet-stream": [".hoard"] } }] });
    fileHandle = hd; fileName = hd.name; fileWritable = true; await saveHandle(hd);
    await persist(); toast(`Linked: changes now save straight into ${fileName}`); draw();
  } catch (e) { if (e.name !== "AbortError") toast(errText(e), true); }
}
async function reconnectFile() {
  try { if ((await fileHandle.requestPermission({ mode: "readwrite" })) === "granted") { fileWritable = true; await persist(); toast(`Reconnected ${fileName}`); } }
  catch (e) { toast(errText(e), true); }
  draw();
}
function remembered() { try { return localStorage.getItem(STORE_KEY); } catch { return null; } }
async function openSaved() {
  // Prefer whichever copy is newer: this browser's, or the linked file (it may have changed on another device).
  const local = remembered(), linked = await readLinked();
  let pickText = local, name = fileName;
  let source = "browser";
  if (linked) { try { const a = parseFile(linked), b = local ? parseFile(local) : null; if (!b || a.rev >= b.rev) { pickText = linked; name = fileHandle.name; source = "linked"; } } catch (e) { log("Linked file unreadable: " + errText(e)); } }
  if (pickText) loadText(pickText, name, source);
}
async function pickFile() {
  if (window.showOpenFilePicker) {
    try {
      const [hd] = await window.showOpenFilePicker({ types: [{ description: "Hoard vault", accept: { "application/octet-stream": [".hoard"] } }] });
      const f = await hd.getFile();
      fileHandle = hd; fileWritable = false; await saveHandle(hd);
      return loadText(await f.text(), f.name, "picked");
    } catch (e) { if (e.name === "AbortError") return; log("File picker: " + errText(e)); }
  }
  // No "accept" filter: iPhone/iPad grey out files whose extension (.hoard) they don't know. The input must be in the page.
  document.getElementById("filepick")?.remove();
  const input = h("input", { type: "file", id: "filepick", class: "visually-hidden", "aria-hidden": "true", tabindex: "-1" });
  input.addEventListener("change", async () => {
    const f = input.files[0];
    log(f ? `Picked "${f.name}" (${f.size} bytes)` : "No file picked");
    if (f) { fileHandle = null; try { loadText(await f.text(), f.name, "picked"); } catch (e) { toast(errText(e), true); } }
    input.remove();
  });
  document.body.append(input);
  input.click();
}
function loadText(text, name, source = "browser") {
  try { file = parseFile(text); } catch (e) { return toast(errText(e), true); }
  fileName = name || "vault.hoard"; fileSource = source;
  log(`Opened ${fileName} (${plural(file.keys.length, "key")}, save #${file.rev}${file.recovery ? ", Emergency Kit" : ""})`);
  draw();
}

// ---------- key ceremonies: every browser key prompt starts directly from a button tap ----------
async function registerKey(kind, label) {
  const done = busy("Set up your key (1 of 2)");
  log(`Creating ${kind} credential…`);
  try { const cred = await age.webauthn.createCredential({ keyName: "Hoard", type: kind }); log("Key created (1 of 2)"); return { label, cred }; }
  finally { done(); }
}
async function wrapFor(id, k, text = `Confirm with ${k.label}`) {
  const done = busy(text);
  log(`Locking the vault key to "${k.label}"…`);
  try { const wrapped = await wrapIdentity(id, keyRecipient(k.cred)); log(`"${k.label}" confirmed`); return { label: k.label, cred: k.cred, wrapped }; }
  finally { done(); }
}
async function finishOpen(id, how) {
  const v = await openData(file, id);
  if (file.rev && v.revision !== file.rev) log(`Note: file says save #${file.rev}, vault says #${v.revision}`);
  const prev = seen()[v.id];
  olderCopyWarning = prev > v.revision ? `This is an older copy (save #${v.revision}) than one this browser opened before (save #${prev}). If you didn't mean to restore an old backup, lock and open your newest file instead.` : null;
  identity = id; recipient = await age.identityToRecipient(id); vault = v;
  if (!olderCopyWarning) markSeen(v);
  ui = { cat: "all", sel: null, mode: openedWithKit ? "keys" : "list", query: "", editing: null };
  lastActive = Date.now(); saveStatus = "";
  // A file opened from disk is itself a backup of exactly this save.
  if (fileSource !== "browser" && v.revision === file.rev && (lastBackup()?.rev ?? -1) < v.revision) noteBackup(fileSource === "linked" ? "linked file" : "opened file");
  askPersistentStorage();
  if (fileHandle) { try { fileWritable = (await fileHandle.queryPermission({ mode: "readwrite" })) === "granted"; } catch { fileWritable = false; } }
  log(`Unlocked with ${how} (${plural(v.items.length, "item")})`);
}
async function unlockWith(k) {
  const done = busy(`Unlock with ${k.label}`);
  log(`Unlocking with "${k.label}"…`);
  try { openedWithKit = false; await finishOpen(await unwrapIdentity(k.wrapped, keyIdentity(k.cred)), `"${k.label}"`); }
  finally { done(); }
}
async function unlockWithKit(code) {
  const canonical = await normalizeRecoveryCode(code); // instant typo check
  const done = busy("Opening with your Emergency Kit…", "This takes a few seconds on purpose: it makes guessing codes far slower.");
  try {
    let id;
    try { id = await unwrapWithCode(file.recovery.wrapped, canonical); } catch { throw new Error("That code doesn't open this vault. Is this the Emergency Kit for this vault (check the name and date on it)?"); }
    openedWithKit = true;
    await finishOpen(id, "the Emergency Kit");
  } finally { done(); }
}
function lock(reason) {
  identity = null; recipient = null; vault = null; flow = null; olderCopyWarning = null; openedWithKit = false;
  ui = { cat: "all", sel: null, mode: "list", query: "", editing: null };
  log("Locked" + (reason ? ` (${reason})` : "")); draw();
}

// ---------- shared pieces ----------
function brand() { return h("a", { class: "brand", href: "./", "aria-label": "Hoard home" }, h("img", { src: "icon.svg", alt: "", class: "logo" }), h("span", {}, "Hoard")); }
function helpLinks() { return h("p", { class: "fine links" }, h("a", { href: "help.html" }, "How Hoard works"), " · ", h("a", { href: "keys.html" }, "Your keys, everywhere"), " · ", h("a", { href: "security.html" }, "Security details")); }

function kindPicker(onPick, cta = "Step 1: set up the key") {
  let kind = "security-key";
  const name = h("input", { placeholder: "e.g. Blue key", maxlength: "60" });
  const b1 = h("button", { class: "choice on", type: "button", "aria-pressed": "true" }, h("b", {}, "🔑 Security key"), h("span", { class: "muted" }, "A YubiKey you plug in or tap."));
  const b2 = h("button", { class: "choice", type: "button", "aria-pressed": "false" }, h("b", {}, "📱 This device"), h("span", { class: "muted" }, "Face ID, Touch ID or Windows Hello."));
  const sel = (a, b, k) => { kind = k; a.classList.add("on"); b.classList.remove("on"); a.setAttribute("aria-pressed", "true"); b.setAttribute("aria-pressed", "false"); };
  b1.onclick = () => sel(b1, b2, "security-key");
  b2.onclick = () => sel(b2, b1, "passkey");
  const err = errorBox();
  const go = h("button", { class: "primary wide" }, cta);
  go.onclick = async () => {
    err.hidden = true;
    try { await onPick(await registerKey(kind, (name.value || (kind === "passkey" ? "This device" : "Security key")).trim().slice(0, 60))); }
    catch (e) { showErr(err, e); }
  };
  return [h("div", { class: "choices" }, b1, b2), h("label", {}, "Name for this key (shown on the unlock button)", name), err, go];
}

// ---------- Emergency Kit ----------
function printKit(code) {
  document.getElementById("printkit")?.remove();
  const when = new Date().toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
  const kit = h("section", { id: "printkit", "aria-hidden": "true" },
    h("h1", {}, "Hoard Emergency Kit"),
    h("p", { class: "kit-sub" }, `Vault: ${vault?.name || "My vault"}  ·  Created ${when}`),
    h("p", {}, "This sheet opens your Hoard vault if you ever lose all of your keys. Keep it somewhere safe and private: a fireproof safe, a safe-deposit box, or with one person you trust completely."),
    h("div", { class: "kit-code" }, code),
    h("h2", {}, "If you lose your keys"),
    h("ol", {},
      h("li", {}, `Go to ${SITE}`),
      h("li", {}, "Open your vault file (or the vault saved in your browser)."),
      h("li", {}, "Choose “Lost your keys? Use your Emergency Kit” and type the code above."),
      h("li", {}, "Add a new key right away, then make a new Emergency Kit and destroy this one.")),
    h("h2", {}, "Where is my vault file?"),
    h("div", { class: "kit-line" }), h("div", { class: "kit-line" }),
    h("h2", {}, "Important"),
    h("ul", {},
      h("li", {}, "Anyone with this code and your vault file can open your vault. Never photograph it, email it, or store it on a computer or phone."),
      h("li", {}, "Do not write your key's PIN on this sheet."),
      h("li", {}, "If you make a new Emergency Kit, this one stops working for copies saved afterwards. Shred it."),
      h("li", {}, "Even if the Hoard website ever disappears, this code and your vault file open with the free, open-source “age” tool. Instructions: “Plan Z” in the Hoard Family Guide, and github.com/hord-brayden/hoard.")),
    h("p", { class: "kit-foot" }, "Hoard: post-quantum encrypted, unlocked by your key. help: " + SITE + "/help.html"));
  document.body.append(kit);
  window.print();
}
function kitSetupView(onDone, { replacing = false } = {}) {
  // Step 1: show the code. Step 2: confirm the last group was written down. Then wrap V with it.
  if (!flow.code) return [h("p", {}, "Making your code…")];
  const err = errorBox();
  const confirm = h("input", { placeholder: "last 5 characters", maxlength: "5", autocomplete: "off", spellcheck: "false", class: "mono short" });
  return [
    h("h1", {}, replacing ? "New Emergency Kit" : "Your Emergency Kit"),
    h("p", {}, "This code opens your vault if every key is lost or broken. Print it (or write it down carefully) and store it somewhere safe. It's shown only now."),
    h("div", { class: "kit-code screen" }, flow.code),
    h("div", { class: "row" }, h("button", { onClick: () => printKit(flow.code) }, "🖨 Print Emergency Kit")),
    h("ul", { class: "tight muted" },
      h("li", {}, "Never photograph it, email it, or save it on a computer or phone."),
      h("li", {}, "Anyone with this code and your vault file can open the vault: treat it like cash."),
      replacing && h("li", {}, "Your previous Emergency Kit stops working for copies saved from now on. Shred it.")),
    h("label", {}, "To confirm you've saved it, type the last group of the code", confirm),
    err,
    h("div", { class: "row spaced" },
      h("button", { class: "primary", onClick: async () => {
        err.hidden = true;
        if (confirm.value.trim().toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1") !== flow.code.slice(-5)) { err.textContent = "That doesn't match the last group. Check what you wrote down."; err.hidden = false; return; }
        try {
          const done = busy("Sealing your Emergency Kit…", "A few seconds.");
          let wrapped; try { wrapped = await wrapWithCode(flow.kitIdentity || identity, flow.code); } finally { done(); }
          await onDone({ wrapped, created: Date.now() });
        } catch (e) { showErr(err, e); }
      } }, "I've saved it"),
      h("button", { class: "link", onClick: () => { flow = null; draw(); } }, "Cancel"))];
}
async function startKit(extra = {}) { flow = { step: "kit", ...extra }; draw(); flow.code = await newRecoveryCode(); draw(); }

// ---------- screens: start / create / unlock ----------
function screenStart() {
  const saved = remembered();
  return h("div", { class: "card narrow" }, brand(),
    h("h1", {}, "Your passwords, locked to your key"),
    h("p", { class: "muted" }, "Everything is encrypted on this device with post-quantum encryption, and opens only with your YubiKey (or Face ID / Touch ID). This page can't send anything over the internet."),
    h("div", { class: "stack" },
      (saved || fileHandle) && h("button", { class: "primary wide", onClick: openSaved }, "Unlock my vault"),
      h("button", { class: saved ? "wide" : "primary wide", onClick: pickFile }, "Open a .hoard file"),
      h("button", { class: "wide", onClick: () => { flow = { step: "new", idPromise: newIdentity() }; draw(); } }, "Create a new vault")),
    h("p", { class: "fine" }, "New here? Read ", h("a", { href: "help.html" }, "how Hoard works"), " first: about 15 minutes, and it covers everything."));
}

function screenCreate() {
  if (flow.step === "new") {
    return h("div", { class: "card narrow" }, brand(), h("h1", {}, "New vault"),
      h("p", { class: "muted" }, "Choose the key that will unlock it. You'll add a backup key and an Emergency Kit right after."),
      ...kindPicker(async (k) => { const id = await flow.idPromise; flow = { step: "confirm", key: k, id }; draw(); }),
      h("button", { class: "link", onClick: () => { flow = null; draw(); } }, "Cancel"));
  }
  const err = errorBox();
  return h("div", { class: "card narrow" }, brand(), h("h1", {}, "Almost done"),
    h("p", {}, "Key created. Now touch ", h("b", {}, "the same key"), " once more to lock the vault to it."), err,
    h("button", { class: "primary wide", onClick: async () => {
      err.hidden = true;
      try {
        const k = await wrapFor(flow.id.identity, flow.key, "Confirm with the same key (2 of 2)");
        identity = flow.id.identity; recipient = flow.id.recipient;
        vault = { name: "My vault", id: crypto.randomUUID(), revision: 0, items: [] };
        file = { hoard: FORMAT, rev: 0, keys: [k], data: "" };
        fileName = "vault.hoard"; fileHandle = null; fileWritable = false; flow = null; openedWithKit = false; fileSource = "browser";
        askPersistentStorage();
        ui = { cat: "all", sel: null, mode: "keys", query: "", editing: null };
        await commit(() => {});
        toast("Vault created. Next: add a backup key and make your Emergency Kit.");
      } catch (e) { showErr(err, e); }
    } }, "Step 2: confirm with the key"));
}

function screenUnlock() {
  const err = errorBox();
  if (flow?.step === "kit-unlock") {
    const code = h("input", { class: "mono", placeholder: "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX", autocomplete: "off", spellcheck: "false", autocapitalize: "characters" });
    const go = async () => { err.hidden = true; try { await unlockWithKit(code.value); flow = null; draw(); } catch (e) { showErr(err, e); } };
    code.addEventListener("keydown", (ev) => { if (ev.key === "Enter") go(); });
    return h("div", { class: "card narrow" }, brand(), h("h1", {}, "Use your Emergency Kit"),
      h("p", {}, "Type the 30-character code from your printed Emergency Kit. Dashes and capitals don't matter."),
      h("label", {}, "Recovery code", code), err,
      h("button", { class: "primary wide", onClick: go }, "Open vault"),
      h("p", { class: "fine" }, "After it opens, add a new key right away and make a new Emergency Kit."),
      h("button", { class: "link", onClick: () => { flow = null; draw(); } }, "← Back to keys"));
  }
  return h("div", { class: "card narrow" }, brand(), h("h1", {}, "Unlock"),
    h("p", { class: "muted" }, fileName),
    h("p", {}, "Have only the key you'll use ready, tap its name, then touch the key:"),
    h("div", { class: "stack" }, file.keys.map((k) => h("button", { class: "primary wide keybtn", onClick: async () => {
      err.hidden = true;
      try { await unlockWith(k); draw(); } catch (e) { showErr(err, e); }
    } }, "🔑 " + k.label))),
    err,
    file.recovery && h("button", { class: "link", onClick: () => { flow = { step: "kit-unlock" }; draw(); } }, "Lost your keys? Use your Emergency Kit"),
    h("button", { class: "link", onClick: () => { file = null; draw(); } }, "Open a different file"),
    helpLinks());
}

// ---------- the vault: top bar · sidebar · list · detail ----------
function copy(value, what) {
  navigator.clipboard.writeText(value).then(() => {
    toast(`${what} copied. Clears in ${settings.clipSeconds} s.`);
    setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), settings.clipSeconds * 1000);
  }, (e) => toast("Couldn't copy: " + errText(e), true));
}
const subtitle = (i) => i.kind === "login" ? (i.username || hostOf(i.url) || "") : i.kind === "secret" ? "API key / secret" : (i.notes || "").split("\n")[0].slice(0, 60);
function filtered() {
  const q = ui.query.trim().toLowerCase();
  return vault.items
    .filter((i) => ui.cat === "all" || i.kind === ui.cat)
    .filter((i) => !q || [i.title, i.username, i.url, i.kind === "note" ? i.notes : ""].some((s) => (s || "").toLowerCase().includes(q)))
    .sort((a, b) => (a.title || "").localeCompare(b.title || "", undefined, { sensitivity: "base" }));
}
function health() {
  const logins = vault.items.filter((i) => i.kind === "login" && i.password);
  const counts = new Map(); for (const i of logins) counts.set(i.password, (counts.get(i.password) || 0) + 1);
  const weak = logins.filter((i) => strengthBits(i.password) < 60);
  const reused = logins.filter((i) => counts.get(i.password) > 1);
  return { weak, reused, issues: new Set([...weak, ...reused].map((i) => i.id)).size };
}

function topbar() {
  const search = h("input", { class: "search", type: "search", placeholder: "Search  ( / )", value: ui.query, "aria-label": "Search", autocomplete: "off" });
  search.addEventListener("input", () => { ui.query = search.value; ui.mode = "list"; const pos = search.selectionStart; draw(); const s = document.querySelector(".search"); s.focus(); s.setSelectionRange(pos, pos); });
  return h("header", { class: "topbar" }, brand(), search,
    h("div", { class: "row" },
      saveStatus && h("span", { class: "status" + (saveStatus.startsWith("Not") ? " bad" : ""), role: "status" }, saveStatus === "Saving…" ? saveStatus : "✓ " + saveStatus),
      h("a", { class: "ghost btnlink helpbtn", href: "help.html", target: "_blank", rel: "noopener", title: "How Hoard works" }, "?"),
      h("button", { onClick: () => lock(), title: `Lock (also locks after ${settings.lockMinutes} minutes idle)` }, "🔒 Lock")));
}

function sidebar() {
  const count = (k) => vault.items.filter((i) => k === "all" || i.kind === k).length;
  const onList = !["keys", "backup", "import", "settings", "health"].includes(ui.mode);
  const nav = (k, label, icon) => h("button", { class: "nav" + (ui.cat === k && onList ? " on" : ""), onClick: () => { ui.cat = k; ui.mode = "list"; ui.sel = null; flow = null; draw(); } },
    h("span", { class: "ic" }, icon), h("span", { class: "grow" }, label), h("span", { class: "count" }, count(k)));
  const tool = (mode, label, icon, extra) => h("button", { class: "nav" + (ui.mode === mode ? " on" : ""), onClick: () => { ui.mode = mode; ui.sel = null; flow = null; draw(); } }, h("span", { class: "ic" }, icon), h("span", { class: "grow" }, label), extra);
  const hl = health();
  return h("aside", { class: "side" },
    h("nav", { "aria-label": "Categories" }, nav("all", "All items", "▦"), ...Object.entries(KINDS).map(([k, v]) => nav(k, v.plural, v.icon))),
    h("div", { class: "side-bottom" },
      tool("health", "Password check", "🩺", hl.issues ? h("span", { class: "count warnc" }, hl.issues) : null),
      tool("keys", "Keys & Emergency Kit", "🗝", (file.keys.length < 2 || !file.recovery) ? h("span", { class: "dot", title: "Add a backup key / Emergency Kit" }) : h("span", { class: "count" }, file.keys.length)),
      tool("backup", "Backup & file", "💾", backupBehind() ? h("span", { class: "dot", title: "Your backup file is missing recent changes" }) : null),
      tool("import", "Import & export", "⇅"),
      tool("settings", "Settings", "⚙︎")));
}

// "Finish protecting your vault": the three things that stop a lost key or a cleared browser from losing everything.
function protectCard() {
  const b = lastBackup(), linkedOk = fileHandle && fileWritable;
  const steps = [
    [file.keys.length >= 2, "Add a backup key", "keys"],
    [!!file.recovery, "Make your Emergency Kit", "keys"],
    [!!b || linkedOk, "Save a backup file", "backup"]];
  const done = steps.filter((x) => x[0]).length;
  if (done < steps.length) {
    return h("div", { class: "protect" }, h("b", {}, `Finish protecting your vault: ${done} of ${steps.length} done`),
      h("ul", {}, steps.map(([ok, label, mode]) => h("li", { class: ok ? "ok" : "" }, ok ? "✓ " + label
        : h("button", { class: "link", onClick: () => { ui.mode = mode; ui.sel = null; flow = null; draw(); } }, "○ " + label)))));
  }
  if (!linkedOk && backupBehind() && daysAgo(b.at) >= 7) {
    return h("div", { class: "protect" }, h("b", {}, `Your backup file is from ${whenText(b.at)}`), " and is missing your recent changes. ",
      h("button", { class: "link", onClick: download }, "Download a fresh copy"));
  }
  return null;
}

function listPane() {
  const items = filtered();
  const add = h("select", { class: "addsel", "aria-label": "New item" },
    h("option", { value: "" }, "+ New"), ...Object.entries(KINDS).map(([k, v]) => h("option", { value: k }, `${v.icon} ${v.label}`)));
  add.addEventListener("change", () => { const k = add.value; if (k) newItem(k); });
  return h("section", { class: "listpane", "aria-label": "Items" },
    h("div", { class: "listhead" }, h("b", {}, ui.cat === "all" ? "All items" : KINDS[ui.cat].plural), add),
    protectCard(),
    items.length ? h("ul", { class: "list" }, items.map((i) => h("li", {}, h("button", { class: "item" + (ui.sel === i.id ? " on" : ""), onClick: () => { ui.sel = i.id; ui.mode = "view"; draw(); } },
      avatar(i.title), h("span", { class: "grow" }, h("b", {}, i.title || "(untitled)"), h("span", { class: "muted" }, subtitle(i)))))))
      : h("div", { class: "empty" }, h("p", { class: "muted" }, vault.items.length ? "Nothing matches." : "Your vault is empty."),
        !vault.items.length && h("p", { class: "fine" }, "Use + New to add a login, an API key or a secure note, or Import from 1Password, Bitwarden, Chrome or Apple Passwords.")));
}
function newItem(kind) { ui.editing = { id: crypto.randomUUID(), kind, title: "", username: "", password: "", url: "", totp: "", notes: "" }; ui.mode = "edit"; ui.sel = null; draw(); }

function fieldRow(label, value, { secret = false, mono = false, link = false, multi = false } = {}) {
  if (!value) return null;
  let shown = !secret, hideTimer;
  const val = h("div", { class: "value" + (mono || secret ? " mono" : "") + (multi ? " multi" : "") }, shown ? value : "••••••••••••");
  const row = h("div", { class: "value-row" }, val);
  if (secret) {
    const b = h("button", { class: "ghost" }, "Show");
    const set = (s) => { shown = s; val.textContent = s ? value : "••••••••••••"; b.textContent = s ? "Hide" : "Show"; clearTimeout(hideTimer); if (s) hideTimer = setTimeout(() => val.isConnected && set(false), 30000); };
    b.onclick = () => set(!shown);
    row.append(b);
  }
  if (link) { const u = value.includes("://") ? value : "https://" + value; if (/^https?:\/\//i.test(u)) row.append(h("a", { class: "ghost btnlink", href: u, target: "_blank", rel: "noopener noreferrer" }, "Open")); }
  row.append(h("button", { class: "ghost", onClick: () => copy(value, label) }, "Copy"));
  return h("div", { class: "field" }, h("div", { class: "label" }, label), row);
}
function totpRow(uri) {
  const spec = parseTotp(uri);
  if (!spec) return uri ? h("div", { class: "field" }, h("div", { class: "label" }, "One-time code"), h("p", { class: "error" }, "The 2FA setup key isn't valid.")) : null;
  const code = h("div", { class: "value mono totp" }, "··· ···");
  const secs = h("span", { class: "secs" });
  const tick = async () => {
    if (!code.isConnected) return clearInterval(timer);
    const now = Date.now() / 1000, c = await totpAt(spec, now), half = Math.ceil(c.length / 2);
    code.textContent = c.slice(0, half) + " " + c.slice(half); code.dataset.code = c;
    const left = spec.period - Math.floor(now % spec.period);
    secs.textContent = `${left}s`; secs.classList.toggle("low", left <= 5);
  };
  const timer = setInterval(tick, 1000); setTimeout(tick, 0);
  return h("div", { class: "field" }, h("div", { class: "label" }, "One-time code (2FA)"),
    h("div", { class: "value-row" }, code, secs, h("button", { class: "ghost", onClick: () => copy(code.dataset.code || "", "Code") }, "Copy")));
}
function strengthMeter(pw) {
  const bits = strengthBits(pw);
  const [label, cls] = bits >= 80 ? ["Strong", "ok"] : bits >= 60 ? ["Good", "ok"] : bits >= 40 ? ["Weak", "warnc"] : ["Very weak", "bad"];
  return h("span", { class: `meter ${cls}` }, label);
}

function detailPane() {
  const back = () => h("button", { class: "link back", onClick: () => { flow = null; ui.mode = "list"; ui.editing = null; draw(); } }, "← Back");
  const views = { edit: editor, keys: keysView, backup: backupView, import: importView, settings: settingsView, health: healthView };
  if (views[ui.mode]) return h("section", { class: "detail" }, back(), views[ui.mode]());
  const it = vault.items.find((i) => i.id === ui.sel);
  if (!it) return h("section", { class: "detail placeholder" }, h("p", { class: "muted" }, vault.items.length ? "Select an item" : "Add your first item with + New"));
  return h("section", { class: "detail" },
    h("button", { class: "link back", onClick: () => { ui.sel = null; ui.mode = "list"; draw(); } }, "← All items"),
    h("div", { class: "dhead" }, avatar(it.title, "lg"), h("div", {}, h("h1", {}, it.title || "(untitled)"), h("span", { class: "chip" }, KINDS[it.kind].icon + " " + KINDS[it.kind].label))),
    h("div", { class: "fields" },
      it.kind === "login" && [fieldRow("Username", it.username, { mono: true }), fieldRow("Password", it.password, { secret: true }), totpRow(it.totp), fieldRow("Website", it.url, { link: true })],
      it.kind === "secret" && [fieldRow("Secret", it.password, { secret: true })],
      fieldRow(it.kind === "note" ? "Note" : "Notes", it.notes, { multi: true, secret: it.kind !== "note" })),
    it.kind === "login" && it.password && h("p", { class: "fine" }, "Password strength: ", strengthMeter(it.password)),
    h("p", { class: "fine" }, "Last edited " + new Date(it.updated || Date.now()).toLocaleString()),
    h("div", { class: "row spaced" },
      h("button", { onClick: () => { ui.editing = { ...it }; ui.mode = "edit"; draw(); } }, "Edit"),
      h("button", { class: "danger", onClick: () => { if (window.confirm(`Delete "${it.title || "this item"}"? This can't be undone.`)) commit(() => { vault.items = vault.items.filter((i) => i.id !== it.id); ui.sel = null; ui.mode = "list"; }); } }, "Delete")));
}

function editor() {
  const e = ui.editing;
  const isNew = !vault.items.some((i) => i.id === e.id);
  const input = (key, label, opts = {}) => {
    const el = h(opts.multi ? "textarea" : "input", { value: e[key] || "", rows: opts.multi ? "6" : null, autocomplete: "off", spellcheck: "false", placeholder: opts.ph || null, maxlength: opts.max || null });
    el.addEventListener("input", () => { e[key] = el.value; opts.onInput?.(el.value); });
    return h("label", {}, label, el, opts.extra);
  };
  const meter = h("span", {});
  const pw = input("password", e.kind === "secret" ? "Secret (API key, token…)" : "Password", { ph: e.kind === "login" ? "Type one or generate below" : null, onInput: (v) => meter.replaceChildren(v ? strengthMeter(v) : "") });
  if (e.password && e.kind === "login") meter.append(strengthMeter(e.password));
  const len = h("input", { type: "range", min: "12", max: "40", value: String(settings.genLength), "aria-label": "Password length" });
  const lenLabel = h("span", { class: "muted" }, `${settings.genLength} characters`);
  const sym = h("input", { type: "checkbox", checked: settings.genSymbols, "aria-label": "Include symbols" });
  len.addEventListener("input", () => { settings.genLength = +len.value; lenLabel.textContent = `${len.value} characters`; saveSettings(); });
  sym.addEventListener("change", () => { settings.genSymbols = sym.checked; saveSettings(); });
  const gen = () => { e.password = generatePassword(settings.genLength, settings.genSymbols); pw.querySelector("input").value = e.password; meter.replaceChildren(strengthMeter(e.password)); };
  const err = errorBox();
  return [
    h("h1", {}, (isNew ? "New " : "Edit ") + KINDS[e.kind].label.toLowerCase()),
    input("title", "Name", { max: "200", ph: e.kind === "login" ? "e.g. Chase bank" : e.kind === "secret" ? "e.g. Stripe live key" : "e.g. Wi-Fi at home" }),
    e.kind === "login" && [input("username", "Username / email"), pw, h("div", { class: "gen" },
      h("button", { type: "button", class: "ghost", onClick: gen }, "⚄ Generate strong password"), meter,
      h("div", { class: "genopts" }, len, lenLabel, h("label", { class: "inline" }, sym, " symbols"))),
      input("url", "Website", { ph: "example.com" }), input("totp", "2FA setup key (optional)", { ph: "otpauth://… or the key shown under the QR code" })],
    e.kind === "secret" && pw,
    input("notes", e.kind === "note" ? "Note" : "Notes (SSH keys, recovery codes…)", { multi: true }),
    err,
    h("div", { class: "row spaced" },
      h("button", { class: "primary", onClick: () => {
        if (e.totp && !parseTotp(e.totp)) { err.textContent = "The 2FA setup key isn't valid. Paste the otpauth:// link or the key shown under the QR code."; err.hidden = false; return; }
        const item = Object.fromEntries(ITEM_FIELDS.filter((f) => f in e).map((f) => [f, typeof e[f] === "string" ? e[f].slice(0, 100000) : e[f]]));
        item.title = (item.title || "").trim().slice(0, 200) || (hostOf(item.url) || "Untitled"); item.updated = Date.now();
        commit(() => { vault.items = [...vault.items.filter((i) => i.id !== item.id), item]; ui.sel = item.id; ui.mode = "view"; ui.editing = null; });
      } }, "Save"),
      h("button", { onClick: () => { ui.mode = isNew ? "list" : "view"; ui.editing = null; draw(); } }, "Cancel"))];
}

// ---------- keys & Emergency Kit ----------
function keysView() {
  if (flow?.step === "addkey") {
    const err = errorBox();
    return [h("h1", {}, "Confirm the new key"), h("p", {}, "Touch ", h("b", {}, flow.key.label), " once more."), err,
      h("button", { class: "primary", onClick: async () => {
        err.hidden = true;
        try { const k = await wrapFor(identity, flow.key); flow = null; await commit(() => { file = { ...file, keys: [...file.keys, k] }; }); toast(`${k.label} added. Any of your ${file.keys.length} keys opens this vault.`); }
        catch (e) { showErr(err, e); }
      } }, "Step 2: confirm with the new key"),
      h("button", { class: "link", onClick: () => { flow = null; draw(); } }, "Cancel")];
  }
  if (flow?.step === "kit") {
    return kitSetupView(async (rec) => {
      // First kit only. Replacing a kit goes through rotateAll(), so the old kit can't open copies saved afterwards.
      flow = null; await commit(() => { file = { ...file, recovery: rec }; });
      toast("Emergency Kit saved. Keep the printout somewhere safe.");
    }, { replacing: !!file.recovery });
  }
  if (flow?.step === "remove") return removeView();
  const hasKit = !!file.recovery;
  return [h("h1", {}, "Keys & Emergency Kit"),
    openedWithKit && h("div", { class: "card notice" }, h("b", {}, "You opened this vault with your Emergency Kit. "), "Add a new key now, then make a new Emergency Kit (the one you used has been typed into a device, so replace it)."),
    h("p", { class: "muted" }, "Any one of these keys opens this vault."),
    h("ul", { class: "list" }, file.keys.map((k, idx) => h("li", {}, h("div", { class: "item static" }, h("span", { class: "ic" }, "🔑"), h("span", { class: "grow" }, h("b", {}, k.label)),
      h("button", { class: "danger ghost", onClick: () => startRemoval(idx) }, "Remove"))))),
    file.keys.length < 2 && h("p", { class: "warn" }, "Only one key opens this vault. Add a backup key so losing it doesn't lock you out."),
    h("h2", {}, "Add a key"),
    ...kindPicker((k) => { flow = { step: "addkey", key: k }; draw(); }),
    h("h2", {}, "Emergency Kit (break glass)"),
    hasKit
      ? h("div", { class: "explain" }, h("p", {}, `✓ You have an Emergency Kit (made ${file.recovery.created ? new Date(file.recovery.created).toLocaleDateString() : "earlier"}). If every key is lost, its code opens this vault.`),
        h("div", { class: "row" },
          h("button", { onClick: () => rotateAll({ newKit: true }) }, "Make a new Emergency Kit"),
          h("button", { class: "danger ghost", onClick: () => { if (window.confirm("Remove the Emergency Kit? If you then lose every key, nobody can open this vault.")) rotateAll({ newKit: false }); } }, "Remove it")))
      : h("div", { class: "explain" }, h("p", {}, h("b", {}, "No Emergency Kit yet. "), "If every key is lost or broken (fire, flood, theft), a printed recovery code is the only way back in. Recommended for everyone."),
        h("button", { class: "primary", onClick: () => startKit() }, "Make my Emergency Kit")),
    h("div", { class: "explain" },
      h("p", {}, h("b", {}, "Adding a key"), " updates the vault file. Older copies don't know the new key, so use the newest file on other devices."),
      h("p", {}, h("b", {}, "Removing a key"), " (or replacing the Emergency Kit) gives the vault a new master key: the removed key can't open anything saved afterwards. Copies saved before still open with it, so change important passwords if a key was lost or stolen."))];
}

// Rotation: new vault identity V2, re-wrapped for every kept key (one touch each) and optionally a new Emergency Kit.
async function startRemoval(idx) {
  const k = file.keys[idx];
  const left = file.keys.filter((_, i) => i !== idx);
  if (!left.length && !file.recovery) return toast("This is the only way into the vault. Add another key first.", true);
  if (!left.length) return toast("This is your only key. Add another key first (the Emergency Kit is for emergencies only).", true);
  if (!window.confirm(`Remove "${k.label}"? You'll touch each key you keep once so the vault can be re-locked without it.`)) return;
  flow = { step: "remove", title: `Remove "${k.label}"`, remaining: left, done: [], skipped: [], id: await newIdentity(), kit: file.recovery ? "ask" : "none" };
  draw();
}
async function rotateAll({ newKit }) {
  flow = { step: "remove", title: newKit ? "New Emergency Kit" : "Remove the Emergency Kit", remaining: [...file.keys], done: [], skipped: [], id: await newIdentity(), kit: newKit ? "new" : "none" };
  draw();
}
function removeView() {
  const err = errorBox();
  const left = flow.remaining.filter((k) => !flow.done.some((d) => d.cred === k.cred) && !flow.skipped.includes(k.cred));
  if (left.length) {
    const k = left[0];
    return [h("h1", {}, flow.title),
      h("p", {}, "The vault gets a new master key so what you're removing can't open anything saved from now on. Touch each key you're keeping, one at a time."),
      h("ol", { class: "steps" }, flow.remaining.map((r) => h("li", { class: flow.done.some((d) => d.cred === r.cred) ? "ok" : flow.skipped.includes(r.cred) ? "skip" : r === k ? "now" : "" }, r.label))),
      err,
      h("button", { class: "primary", onClick: async () => { err.hidden = true; try { flow.done.push(await wrapFor(flow.id.identity, k, `Touch ${k.label}`)); draw(); } catch (e) { showErr(err, e); } } }, `Touch ${k.label}`),
      (flow.done.length || left.length > 1) && h("button", { class: "link", onClick: () => { flow.skipped.push(k.cred); draw(); } }, `I don't have ${k.label}: remove it too`),
      h("button", { class: "link", onClick: () => { flow = null; draw(); } }, "Cancel")];
  }
  if (!flow.done.length) return [h("h1", {}, "Can't continue"), h("p", {}, "At least one key must stay."), h("button", { onClick: () => { flow = null; draw(); } }, "Back")];
  if (flow.kit === "ask") {
    const code = h("input", { class: "mono", placeholder: "XXXXX-XXXXX-…", autocomplete: "off", spellcheck: "false" });
    return [h("h1", {}, "Your Emergency Kit"),
      h("p", {}, "The vault's master key is changing, so your Emergency Kit needs updating too. Either type your current code to keep using the same printout, or make a new one."),
      h("label", {}, "Current Emergency Kit code", code), err,
      h("div", { class: "row" },
        h("button", { class: "primary", onClick: async () => {
          err.hidden = true;
          try {
            const c = await normalizeRecoveryCode(code.value);
            const done = busy("Checking your code…", "A few seconds.");
            try { await unwrapWithCode(file.recovery.wrapped, c); } catch { throw new Error("That isn't the current Emergency Kit code for this vault."); } finally { done(); }
            const d2 = busy("Re-sealing your Emergency Kit…", "A few seconds.");
            let wrapped; try { wrapped = await wrapWithCode(flow.id.identity, c); } finally { d2(); }
            await finishRemoval({ wrapped, created: file.recovery.created || Date.now() });
          } catch (e) { showErr(err, e); }
        } }, "Keep my current kit"),
        h("button", { onClick: () => { flow.kit = "new"; draw(); } }, "Make a new kit instead")),
      h("button", { class: "link", onClick: () => { if (window.confirm("Continue without an Emergency Kit? If you lose every key, nobody can open this vault.")) { flow.kit = "none"; draw(); } } }, "Continue without a kit")];
  }
  if (flow.kit === "new") {
    flow.kitIdentity = flow.id.identity;
    if (!flow.code) { if (!flow.codePending) { flow.codePending = true; const f = flow; newRecoveryCode().then((c) => { f.code = c; if (flow === f) draw(); }); } return [h("p", {}, "Making your code…")]; }
    return kitSetupView((rec) => finishRemoval(rec), { replacing: !!file.recovery });
  }
  return [h("h1", {}, "Finish"),
    h("p", {}, `The vault will be re-locked with ${plural(flow.done.length, "key")}: ${flow.done.map((d) => d.label).join(", ")}${file.recovery ? ", and no Emergency Kit" : ""}.`), err,
    h("button", { class: "primary", onClick: () => finishRemoval(null).catch((e) => showErr(err, e)) }, "Finish")];
}
async function finishRemoval(recovery) {
  const removedKeys = file.keys.length - flow.done.length;
  identity = flow.id.identity; recipient = flow.id.recipient;
  const keys = flow.done; flow = null;
  await commit(() => { const { recovery: _old, ...rest } = file; file = { ...rest, keys, ...(recovery ? { recovery } : {}) }; ui.mode = "keys"; });
  toast(`Done. The vault has a new master key${removedKeys ? ` and ${plural(removedKeys, "key")} removed` : ""}.`);
}

function backupView() {
  const b = lastBackup(), linkedOk = fileHandle && fileWritable;
  return [h("h1", {}, "Backup & file"),
    h("p", {}, "Your vault saves automatically, encrypted, in this browser. The ", h("b", {}, ".hoard file"), " is the same encrypted vault as a file: your backup, and how you open it on another device. It's useless without one of your keys (or your Emergency Kit), so iCloud Drive, Google Drive, email or a USB stick are all fine."),
    linkedOk ? h("p", { class: "ok" }, `✓ Every change saves straight into ${fileName}.`)
      : !b ? h("p", { class: "warn" }, h("b", {}, "No backup yet. "), "Right now this vault lives only in this browser. If the browser's data is cleared or this device is lost, it's gone. Save a backup file now.")
      : backupBehind() ? h("p", { class: "warn" }, `Your newest backup is from ${whenText(b.at)} (save #${b.rev}); this vault is at save #${vault.revision}. Save a fresh copy.`)
      : h("p", { class: "ok" }, `✓ Backed up ${whenText(b.at)}, including every change.`),
    iosStorageNote(),
    CAN_LINK_FILE && fileHandle && !fileWritable && h("button", { class: "primary", onClick: reconnectFile }, `Keep ${fileName} up to date`),
    CAN_LINK_FILE && h("div", { class: "explain" }, h("p", {}, h("b", {}, "Best: link a file. "), "Pick a place once (for example iCloud Drive or Google Drive) and every change saves into that file automatically."),
      h("button", { onClick: linkFile }, fileHandle ? "Link a different file…" : "Link a file…")),
    h("div", { class: "explain" }, h("p", {}, h("b", {}, CAN_LINK_FILE ? "Or download a copy " : "Download a copy "), "whenever you've made changes, then move it somewhere safe. Keep the newest one and delete older copies."),
      h("button", { class: CAN_LINK_FILE ? "" : "primary", onClick: download }, "Download " + fileName)),
    h("div", { class: "explain" }, h("p", {}, h("b", {}, "Where to keep copies. "), "At least two places that won't fail together: for example iCloud Drive (or Google Drive) ", h("i", {}, "and"), " a USB stick in the drawer where your backup key lives. A copy saved before you removed a key can still be opened by that key, so delete old copies.")),
    fileHandle && h("button", { class: "link", onClick: async () => { await forgetHandle(); fileHandle = null; fileWritable = false; draw(); } }, "Stop using the linked file"),
    h("p", { class: "fine" }, `This vault: save #${vault.revision}, ${plural(vault.items.length, "item")}, ${plural(file.keys.length, "key")}, ${file.recovery ? "Emergency Kit set" : "no Emergency Kit"}.`)];
}

function importView() {
  const err = errorBox();
  const input = h("input", { type: "file", accept: ".csv,text/csv" });
  input.addEventListener("change", async () => {
    err.hidden = true;
    const f = input.files[0]; if (!f) return;
    try {
      if (f.size > MAX_FILE) throw new Error("That file is too large");
      const { items, skipped } = csvToLogins(await f.text());
      const have = new Set(vault.items.map((i) => `${i.title}|${i.username || ""}`));
      const fresh = items.map((i) => ({ id: crypto.randomUUID(), kind: "login", ...i, totp: parseTotp(i.totp) ? i.totp : "", updated: Date.now() })).filter((i) => !have.has(`${i.title}|${i.username}`));
      await commit(() => { vault.items = [...vault.items, ...fresh]; ui.mode = "list"; ui.cat = "all"; });
      toast(`Imported ${plural(fresh.length, "login")}${skipped ? `, skipped ${skipped}` : ""}. Now delete the CSV file and empty the trash.`);
    } catch (e) { showErr(err, e); }
  });
  return [h("h1", {}, "Import & export"),
    h("h2", {}, "Import"),
    h("p", {}, "Export a CSV from 1Password, Bitwarden, Chrome or Apple Passwords, choose it here, then ", h("b", {}, "delete the CSV and empty the trash"), ": it isn't encrypted."),
    h("label", { class: "filebtn" }, "Choose CSV file", input), err,
    h("p", { class: "fine" }, "Duplicates (same name and username) are skipped. The file is read on this device only."),
    h("h2", {}, "Export (leaving Hoard)"),
    h("p", {}, "Saves every item as a plain, ", h("b", {}, "unencrypted"), " CSV file that other password managers can import. Anyone who sees that file sees your passwords. Don't open it in a spreadsheet, import it right away, then delete it and empty the trash."),
    h("button", { class: "danger", onClick: () => { if (window.confirm("Export everything UNENCRYPTED? Only do this to move to another password manager.")) { downloadBlob(itemsToCSV(vault.items), "hoard-export-UNENCRYPTED.csv", "text/csv"); log("Exported CSV"); } } }, "Export unencrypted CSV…")];
}

function settingsView() {
  const name = h("input", { value: vault.name, maxlength: "100" });
  const selectOf = (vals, cur, fmt, on) => { const s = h("select", {}, vals.map((v) => h("option", { value: String(v), selected: v === cur ? true : null }, fmt(v)))); s.value = String(cur); s.addEventListener("change", () => on(+s.value)); return s; };
  return [h("h1", {}, "Settings"),
    h("label", {}, "Vault name (also printed on your Emergency Kit)", name),
    h("button", { onClick: () => { const n = name.value.trim().slice(0, 100) || "My vault"; commit(() => { vault.name = n; }); toast("Renamed"); } }, "Save name"),
    h("h2", {}, "On this device"),
    h("label", {}, "Lock automatically after", selectOf([1, 5, 15, 60], settings.lockMinutes, (v) => plural(v, "minute") + " idle", (v) => { settings.lockMinutes = v; saveSettings(); })),
    h("label", {}, "Clear copied passwords after", selectOf([15, 30, 60, 120], settings.clipSeconds, (v) => `${v} seconds`, (v) => { settings.clipSeconds = v; saveSettings(); })),
    h("h2", {}, "Install Hoard as an app"),
    INSTALLED ? h("p", { class: "ok" }, "✓ You're using Hoard as an installed app. It also opens without internet.")
      : [h("p", { class: "muted" }, "Gives Hoard its own icon and lets it open without internet. It's the same Hoard with the same security."),
        installPrompt && h("button", { onClick: async () => { const p = installPrompt; installPrompt = null; p.prompt(); await p.userChoice.catch(() => {}); draw(); } }, "Install Hoard"),
        h("ul", { class: "tight muted" },
          h("li", {}, "iPhone / iPad (Safari): Share button → Add to Home Screen."),
          h("li", {}, "Mac (Safari): File → Add to Dock."),
          h("li", {}, "Chrome or Edge: the install icon at the right end of the address bar.")),
        iosInstallNote()],
    h("h2", {}, "Keyboard shortcuts"),
    h("ul", { class: "tight muted" }, h("li", {}, "/ — search"), h("li", {}, "N — new login"), h("li", {}, "Esc — back"), h("li", {}, "Ctrl/⌘ + Shift + L — lock")),
    h("h2", {}, "Forget this device"),
    h("p", { class: "muted" }, "Removes the vault from this browser (your .hoard file and other devices aren't touched). Do this on a computer you're giving away."),
    h("button", { class: "danger", onClick: () => {
      if (!window.confirm("Remove the vault from this browser? Make sure you have your .hoard file first.")) return;
      try { localStorage.removeItem(STORE_KEY); } catch {}
      forgetHandle(); fileHandle = null; file = null; lock("forgot this device"); toast("Removed from this browser.");
    } }, "Forget vault on this device"),
    helpLinks()];
}

function healthView() {
  const { weak, reused } = health();
  const row = (i, why) => h("li", {}, h("button", { class: "item", onClick: () => { ui.sel = i.id; ui.mode = "view"; draw(); } }, avatar(i.title), h("span", { class: "grow" }, h("b", {}, i.title), h("span", { class: "muted" }, why))));
  return [h("h1", {}, "Password check"),
    h("p", { class: "muted" }, "Checked on this device only. Nothing is sent anywhere."),
    !weak.length && !reused.length && h("p", { class: "ok" }, "✓ No weak or reused passwords found."),
    reused.length > 0 && [h("h2", {}, `Reused (${reused.length})`), h("p", { class: "muted" }, "If one of these sites is breached, attackers try the same password everywhere else. Give each one its own generated password."), h("ul", { class: "list" }, reused.map((i) => row(i, "Same password as another item")))],
    weak.length > 0 && [h("h2", {}, `Weak (${weak.length})`), h("p", { class: "muted" }, "Short or simple passwords can be guessed. Use Generate when you change them."), h("ul", { class: "list" }, weak.map((i) => row(i, "Weak password")))]];
}

function screenVault() {
  return h("div", { class: "vault" + (ui.mode !== "list" ? " show-detail" : "") }, topbar(),
    olderCopyWarning && h("div", { class: "card notice" }, olderCopyWarning, " ", h("button", { class: "link", onClick: () => { olderCopyWarning = null; markSeen(vault); draw(); } }, "It's fine, use this copy")),
    h("div", { class: "panes" }, sidebar(), listPane(), detailPane()));
}

function draw() {
  let view;
  if (vault) view = screenVault();
  else if (flow && (flow.step === "new" || flow.step === "confirm")) view = h("div", { class: "centered" }, screenCreate());
  else if (file) view = h("div", { class: "centered" }, screenUnlock());
  else view = h("div", { class: "centered" }, screenStart());
  $app.replaceChildren(view);
}

// ---------- housekeeping ----------
["pointerdown", "keydown"].forEach((ev) => addEventListener(ev, () => { lastActive = Date.now(); }, { passive: true }));
setInterval(() => { if (vault && Date.now() - lastActive > settings.lockMinutes * 60000) { lock("idle"); toast(`Locked after ${plural(settings.lockMinutes, "minute")} idle`); } }, 5000);
// Another tab changed the vault: lock this one so it can't overwrite newer data.
addEventListener("storage", (e) => { if (e.key === STORE_KEY && vault && !writingStore) { const t = remembered(); if (t) loadText(t, fileName); lock("changed in another tab"); toast("The vault was changed in another tab. Unlock again to see the latest.", true); } });
addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === "l") { e.preventDefault(); if (vault) lock(); return; }
  if (!vault || /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName)) { if (e.key === "Escape") document.activeElement?.blur?.(); return; }
  if (e.key === "/") { e.preventDefault(); document.querySelector(".search")?.focus(); }
  else if (e.key.toLowerCase() === "n" && !e.metaKey && !e.ctrlKey) { e.preventDefault(); newItem("login"); }
  else if (e.key === "Escape") { flow = null; ui.mode = "list"; ui.editing = null; draw(); }
});
addEventListener("afterprint", () => document.getElementById("printkit")?.remove());
addEventListener("beforeinstallprompt", (e) => { installPrompt = e; if (vault && ui.mode === "settings") draw(); });
function askPersistentStorage() { navigator.storage?.persist?.().then((p) => log(`Persistent storage: ${p ? "granted" : "not granted"}`), () => {}); }
// Offline copy of Hoard's own files (never the vault). It does nothing while online; see sw.js.
if ("serviceWorker" in navigator && window.isSecureContext && window.top === window.self) {
  navigator.serviceWorker.register("sw.js").then(() => log("Offline copy: ready"), (e) => log("Offline copy unavailable: " + errText(e)));
}
if (window.top !== window.self) document.body.textContent = "Hoard can't run inside another page.";
log(`Ready. ${navigator.userAgent.replace(/\s*\(KHTML[^)]*\)/, "").slice(0, 160)}`);
log(`WebAuthn: ${!!window.PublicKeyCredential}, secure context: ${window.isSecureContext}, file linking: ${CAN_LINK_FILE}`);
loadHandle().then((hd) => { if (hd && !file) { fileHandle = hd; draw(); } });
draw();
