// Hoard end-to-end test: real Chrome + virtual FIDO2 authenticators with PRF, served with the production CSP.
// Run: npm run e2e   (optional screenshot dir: node test/e2e.mjs /tmp/shots)
import { chromium } from "playwright-core";
import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import assert from "node:assert/strict";

const SHOTS = process.argv[2];
const TYPES = { ".woff2": "font/woff2", ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".webmanifest": "application/manifest+json" };
const headers = readFileSync("dist/_headers", "utf8");
const csp = headers.match(/Content-Security-Policy: (.*)/)[1];
const swCsp = headers.match(/\/sw\.js[\s\S]*?\n  Content-Security-Policy: (.*)/)[1];
const server = createServer((req, res) => {
  const path = "dist" + (req.url === "/" ? "/index.html" : req.url.split("?")[0]);
  if (!existsSync(path) || path.includes("..")) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { "content-type": TYPES[path.slice(path.lastIndexOf("."))] || "application/octet-stream", "content-security-policy": path.endsWith("/sw.js") ? swCsp : csp });
  res.end(readFileSync(path));
}).listen(0);
const URL_ = `http://localhost:${server.address().port}/`;

const browser = await chromium.launch({ channel: "chrome", headless: true });
const ctx = await browser.newContext({ acceptDownloads: true, permissions: ["clipboard-read", "clipboard-write"], viewport: { width: 1280, height: 800 } });
const page = await ctx.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
page.on("dialog", (d) => d.accept());
const cdp = await ctx.newCDPSession(page);
await cdp.send("WebAuthn.enable");
const opts = { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true };
const { authenticatorId: keyA } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: opts });
const step = (s) => console.log("•", s);
const stored = () => page.evaluate(() => localStorage.getItem("hoard:file"));
const shot = async (name) => { if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: false }); };
const PLAIN = ["hunter2-secret", "alice@example.com", "Test bank", "JBSWY3DPEHPK3PXP", "door code"];
const noPlain = (t, where) => { for (const p of PLAIN) assert.ok(!t.includes(p), `${where} must not contain "${p}"`); };
const saved = () => page.waitForFunction(() => document.querySelector(".status")?.textContent.startsWith("✓"));
const nav = (name) => page.locator(".nav", { hasText: name }).first().click();
const lockBtn = () => page.getByRole("button", { name: /Lock/ }).click();

await page.goto(URL_);
await shot("1-start");
await page.getByText("Create a new vault").click();
await page.getByLabel(/Name for this key/).fill("Blue key");
await page.getByText("Step 1: set up the key").click();
await page.getByText("Step 2: confirm with the key").click();
await page.getByRole("heading", { name: "Keys & Emergency Kit" }).waitFor();
step("vault created; lands on Keys & Emergency Kit");

// Items of every kind
await page.selectOption(".addsel", "login");
await page.getByLabel("Name", { exact: true }).fill("Test bank <img src=x onerror=alert(1)>");
await page.getByLabel("Username / email").fill("alice@example.com");
await page.getByLabel("Password", { exact: true }).fill("hunter2-secret");
await page.getByLabel("2FA setup key (optional)").fill("JBSWY3DPEHPK3PXP");
await page.getByRole("button", { name: "Save", exact: true }).click();
await page.locator(".value.totp").filter({ hasText: /^\d{3} \d{3}$/ }).waitFor();
await saved();
assert.equal(await page.locator("img[src=x]").count(), 0, "no HTML injection");
noPlain(await stored(), "browser copy");
await page.selectOption(".addsel", "secret");
await page.getByLabel("Name", { exact: true }).fill("Stripe key");
await page.getByLabel("Secret (API key, token…)").fill("sk_live_123");
await page.getByRole("button", { name: "Save", exact: true }).click();
await page.selectOption(".addsel", "note");
await page.getByLabel("Name", { exact: true }).fill("Wifi");
await page.getByLabel("Note", { exact: true }).fill("door code 1234");
await page.getByRole("button", { name: "Save", exact: true }).click();
await saved();
await nav("Secure notes"); assert.equal(await page.locator(".listpane .item").count(), 1);
await nav("All items"); assert.equal(await page.locator(".listpane .item").count(), 3);
await page.locator(".search").fill("stripe"); assert.equal(await page.locator(".listpane .item").count(), 1);
await page.locator(".search").fill("");
await page.locator(".listpane .item", { hasText: "Test bank" }).click();
await shot("2-vault-desktop");
noPlain(await stored(), "browser copy");
step("login (live 2FA) + API key + note; auto-saved encrypted; filter + search; injected HTML inert");
await page.locator(".protect", { hasText: "0 of 3 done" }).waitFor();

// Emergency Kit: create
await nav("Keys & Emergency Kit");
await page.getByRole("button", { name: "Make my Emergency Kit" }).click();
const code = (await page.locator(".kit-code.screen").textContent()).trim();
assert.match(code, /^[0-9A-Z]{5}(-[0-9A-Z]{5}){5}$/);
await shot("3-kit");
await page.getByLabel(/type the last group/).fill("ZZZZZ");
await page.getByRole("button", { name: "I've saved it" }).click();
await page.locator("body > :not(#log)").getByText(/doesn't match the last group/).first().waitFor();
await page.getByLabel(/type the last group/).fill(code.slice(-5).toLowerCase());
await page.getByRole("button", { name: "I've saved it" }).click();
await page.locator("body > :not(#log)").getByText(/Emergency Kit saved/).first().waitFor();
await saved();
let f = JSON.parse(await stored());
assert.ok(f.recovery?.wrapped, "file has a kit entry");
assert.ok(!(await stored()).includes(code), "code never stored");
step("Emergency Kit made; retype check enforced; code not stored anywhere");
await nav("All items"); await page.locator(".protect", { hasText: "1 of 3 done" }).waitFor();

// Emergency Kit: unlock (typo, wrong code, right code)
await lockBtn();
await page.getByText("Lost your keys? Use your Emergency Kit").click();
const typo = code.slice(0, 3) + (code[3] === "A" ? "B" : "A") + code.slice(4);
await page.getByLabel("Recovery code").fill(typo);
await page.getByRole("button", { name: "Open vault" }).click();
await page.locator("body > :not(#log)").getByText(/has a typo/).first().waitFor();
await page.getByLabel("Recovery code").fill(code.toLowerCase().replace(/-/g, " "));
await page.getByRole("button", { name: "Open vault" }).click();
await page.locator("body > :not(#log)").getByText(/You opened this vault with your Emergency Kit/).first().waitFor();
step("kit unlock: typo caught instantly; correct code (any case/spacing) opens; prompts to add a key");

// Backup download; rollback warning
await nav("Backup & file");
const [dl] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: /^Download / }).click()]);
const older = readFileSync(await dl.path(), "utf8");
noPlain(older, "downloaded file");
await nav("All items");
await page.locator(".listpane .item", { hasText: "Wifi" }).click();
await page.getByRole("button", { name: "Edit" }).click();
await page.getByLabel("Note", { exact: true }).fill("door code 9999");
await page.getByRole("button", { name: "Save", exact: true }).click();
await page.locator(".value.multi", { hasText: "door code 9999" }).waitFor();
await saved();
await page.evaluate((t) => localStorage.setItem("hoard:file", t), older);
await page.reload();
await page.getByText("Unlock my vault").click();
await page.getByText("🔑 Blue key").click();
await page.locator("body > :not(#log)").getByText(/This is an older copy/).first().waitFor();
await page.getByText("It's fine, use this copy").click();
await page.locator(".protect", { hasText: "2 of 3 done" }).waitFor();
await nav("Backup & file");
await page.locator(".ok", { hasText: /Backed up today/ }).waitFor(); // restored copy == the backup
step("backup downloads without plaintext; older copy detected");

// Add a backup key
await nav("Keys & Emergency Kit");
await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: keyA });
await cdp.send("WebAuthn.addVirtualAuthenticator", { options: opts });
await page.getByLabel(/Name for this key/).fill("Black 5C");
await page.getByText("Step 1: set up the key").click();
await page.getByText("Step 2: confirm with the new key").click();
await page.locator("body > :not(#log)").getByText(/Black 5C added/).first().waitFor();
await saved();
f = JSON.parse(await stored());
assert.equal(f.keys.length, 2);
const wrappedBefore = f.keys[1].wrapped, kitBefore = f.recovery.wrapped;
await lockBtn();
await page.getByText("🔑 Black 5C").click();
await page.locator(".listpane .item", { hasText: "Stripe key" }).waitFor();
await page.locator(".protect").waitFor({ state: "detached" });
step("backup key added; unlocks alone; protection checklist tracks keys, kit and backups across reloads");

// Remove the first key, keeping the same Emergency Kit (rotation)
await nav("Keys & Emergency Kit");
await page.locator(".item.static", { hasText: "Blue key" }).getByRole("button", { name: "Remove" }).click();
await page.getByRole("button", { name: "Touch Black 5C" }).click();
await page.getByLabel("Current Emergency Kit code").fill("AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA");
await page.getByRole("button", { name: "Keep my current kit" }).click();
await page.locator(".error:not([hidden])").waitFor();
await page.getByLabel("Current Emergency Kit code").fill(code);
await page.getByRole("button", { name: "Keep my current kit" }).click();
await page.locator("body > :not(#log)").getByText(/new master key/).first().waitFor();
await saved();
f = JSON.parse(await stored());
assert.deepEqual(f.keys.map((k) => k.label), ["Black 5C"]);
assert.notEqual(f.keys[0].wrapped, wrappedBefore, "kept key wraps a NEW master key");
assert.notEqual(f.recovery.wrapped, kitBefore, "kit re-sealed to the new master key");
await lockBtn();
await page.getByText("Lost your keys? Use your Emergency Kit").click();
await page.getByLabel("Recovery code").fill(code);
await page.getByRole("button", { name: "Open vault" }).click();
await page.locator(".listpane .item", { hasText: "Stripe key" }).first().waitFor({ state: "attached" });
step("key removal rotates the master key; same kit code still works after rotation");

// Replace the kit: the old code stops opening new copies
await page.getByRole("button", { name: "Make a new Emergency Kit" }).click();
await page.getByRole("button", { name: "Touch Black 5C" }).click();
const code2 = (await page.locator(".kit-code.screen").textContent()).trim();
assert.notEqual(code2, code);
await page.getByLabel(/type the last group/).fill(code2.slice(-5));
await page.getByRole("button", { name: "I've saved it" }).click();
await page.locator("body > :not(#log)").getByText(/new master key/).first().waitFor();
await saved();
await lockBtn();
await page.getByText("Lost your keys? Use your Emergency Kit").click();
await page.getByLabel("Recovery code").fill(code);
await page.getByRole("button", { name: "Open vault" }).click();
await page.locator("body > :not(#log)").getByText(/doesn't open this vault/).first().waitFor();
await page.getByLabel("Recovery code").fill(code2);
await page.getByRole("button", { name: "Open vault" }).click();
await page.locator("body > :not(#log)").getByText(/You opened this vault with your Emergency Kit/).first().waitFor();
step("replacing the kit: old code refused, new code opens");

// Settings, password check, export
await nav("Settings");
await page.getByLabel(/Vault name/).fill("Family vault");
await page.getByRole("button", { name: "Save name" }).click();
await saved();
await page.selectOption(".addsel", "login");
await page.getByLabel("Name", { exact: true }).fill("Old forum");
await page.getByLabel("Password", { exact: true }).fill("password1");
await page.getByRole("button", { name: "Save", exact: true }).click();
await saved();
await nav("Password check");
await page.locator("body > :not(#log)").getByText(/Weak \(/).first().waitFor();
await nav("Import & export");
const [csv] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: /Export unencrypted CSV/ }).click()]);
assert.match(readFileSync(await csv.path(), "utf8"), /hunter2-secret/);
step("rename, password check (flags weak), CSV export (with confirm)");

// Phone layout
await nav("All items");
await page.setViewportSize({ width: 390, height: 844 });
await shot("4-phone-list");
await page.locator(".listpane .item", { hasText: "Stripe key" }).click();
await page.getByText("← All items").waitFor();
await shot("5-phone-detail");
await page.getByText("← All items").click();
await page.locator(".listpane .item").first().waitFor();
step("phone layout: list → detail → back");

// Help pages load under the same CSP
for (const p of ["help.html", "security.html", "keys.html"]) { const r = await page.goto(URL_ + p); assert.equal(r.status(), 200); await page.locator("h1").first().waitFor(); }
await page.setViewportSize({ width: 1280, height: 800 });
await page.goto(URL_ + "help.html"); await shot("6-help");
step("help and security guides load");

// Offline: the service worker's copy opens Hoard with no network; online it stays out of the way.
await page.goto(URL_);
await page.evaluate(() => navigator.serviceWorker.ready);
await page.waitForFunction(async () => { for (const k of await caches.keys()) { const c = await caches.open(k); if (await c.match(location.origin + "/app.js")) return true; } return false; });
await ctx.setOffline(true);
const off = await ctx.newPage();
await off.goto(URL_);
await off.getByText("Unlock my vault").waitFor();
await off.close();
await ctx.setOffline(false);
step("offline: Hoard opens from its own cached files with the network off");

const unexpected = errors.filter((e) => !/NotAllowedError|credential|favicon/i.test(e));
assert.deepEqual(unexpected, [], "no unexpected page errors");
console.log("Hoard e2e passed");
await browser.close(); server.close();
