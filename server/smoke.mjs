#!/usr/bin/env node
// Checks a deployed Hoard Backup server end to end with a throwaway member and a fake (empty) vault.
//   node server/admin.mjs invite "smoke test" 1
//   node server/smoke.mjs <server url> <invite code>
//   node server/admin.mjs remove <slot it prints>
// The fake vault it uploads stays in the bucket for 30 days (the lock); it holds no data.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";

const [base, invite] = process.argv.slice(2);
if (!base || !invite) { console.log("Usage: node server/smoke.mjs <url> <invite code>"); process.exit(2); }
const url = (p) => new URL(p, base).href;
const call = async (method, path, { token, body, origin } = {}) => {
  const headers = {};
  if (token) headers.authorization = `Bearer ${token}`;
  if (body !== undefined) headers["content-type"] = "application/json";
  if (origin) headers.origin = origin;
  const r = await fetch(url(path), { method, headers, body });
  return { status: r.status, headers: r.headers, text: await r.text() };
};
const fake = (rev) => JSON.stringify({ hoard: "lite-1", rev, keys: [], data: "c21va2UgdGVzdA==" });
const step = (s) => console.log("✓ " + s);

assert.equal((await call("GET", "/")).status, 200); step("server answers");
const j = await call("POST", "/join", { body: JSON.stringify({ invite }) });
assert.equal(j.status, 201, j.text);
const { slot, secret } = JSON.parse(j.text); step("invite redeemed");
assert.equal((await call("POST", "/join", { body: JSON.stringify({ invite }) })).status, 403); step("invite can't be reused");
assert.equal((await call("PUT", `/v/${slot}`, { token: secret, body: fake(1) })).status, 200);
assert.equal((await call("PUT", `/v/${slot}`, { token: secret, body: fake(2) })).status, 200); step("two saves stored");
assert.equal((await call("PUT", `/v/${slot}`, { token: secret, body: fake(1) })).status, 409); step("older save refused");
const got = await call("GET", `/v/${slot}`, { token: secret });
assert.equal(JSON.parse(got.text).rev, 2); step("newest copy downloads");
const versions = JSON.parse((await call("GET", `/v/${slot}/versions`, { token: secret })).text).versions;
assert.ok(versions.length >= 2); step(`${versions.length} versions listed`);
assert.equal((await call("GET", `/v/${slot}`, { token: randomBytes(32).toString("base64url") })).status, 401); step("wrong secret refused");
assert.equal((await call("GET", `/v/${slot}`)).status, 401); step("no secret refused");
const rec = { id: randomBytes(16).toString("base64url"), token: randomBytes(32).toString("base64url") };
assert.equal((await call("PUT", `/v/${slot}/recovery`, { token: secret, body: JSON.stringify(rec) })).status, 200);
assert.equal(JSON.parse((await call("GET", `/r/${rec.id}`, { token: rec.token })).text).rev, 2); step("kit recovery download works");
const good = await call("GET", "/", { origin: "https://hoard-vault.pages.dev" });
assert.equal(good.headers.get("access-control-allow-origin"), "https://hoard-vault.pages.dev");
const evil = await call("GET", "/", { origin: "https://example.com" });
assert.notEqual(evil.headers.get("access-control-allow-origin"), "https://example.com"); step("only the Hoard page may call it from a browser");
console.log(`\nAll good. Remove the test member:  node server/admin.mjs remove ${slot}`);
