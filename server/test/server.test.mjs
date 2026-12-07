// Hoard Backup server tests: the real handler against in-memory storage that behaves like DynamoDB and S3.
import { test } from "node:test";
import assert from "node:assert/strict";
import { makeHandler, normalizeInvite, inviteHash, sha256, newToken, newId, LIMITS } from "../src/handler.mjs";

function fakes() {
  const items = new Map(), objects = new Map();
  let clock = Date.UTC(2026, 11, 7, 12), vid = 0;
  const db = {
    async get(pk) { const i = items.get(pk); return i ? { ...i } : null; },
    async redeem(invitePk, slot, nowSec) {
      const inv = items.get(invitePk);
      if (!inv || !(inv.expires > nowSec) || items.has(slot.pk)) return null;
      items.delete(invitePk); items.set(slot.pk, { ...slot, label: inv.label || "" }); return inv;
    },
    async putRecovery(slot, rec) {
      items.set(rec.pk, rec);
      if (slot.recId && slot.recId !== rec.pk) items.delete(slot.recId);
      items.get(slot.pk).recId = rec.pk;
    },
    async setRev(pk, rev, nowSec) { const s = items.get(pk); if (!s || s.rev > rev) return false; s.rev = rev; s.lastPut = nowSec; return true; },
    async bump(pk, limit) { const i = items.get(pk) || { pk, n: 0 }; if (i.n >= limit) return false; i.n++; items.set(pk, i); return true; },
  };
  const blob = {
    async put(key, text) { const id = `v${++vid}`; (objects.get(key) || objects.set(key, []).get(key)).push({ id, text, at: clock }); return id; },
    async get(key, versionId) {
      const list = objects.get(key) || [];
      const o = versionId ? list.find((x) => x.id === versionId) : list.at(-1);
      return o ? { text: o.text, versionId: o.id } : null;
    },
    async versions(key, max) { return (objects.get(key) || []).slice(-max).reverse().map((o, i) => ({ id: o.id, at: new Date(o.at).toISOString(), size: o.text.length, latest: i === 0 })); },
  };
  const logs = [];
  const handler = makeHandler({ db, blob, now: () => clock, log: (o) => logs.push(JSON.stringify(o)) });
  return { items, objects, handler, logs, tick: (ms) => { clock += ms; }, nowSec: () => Math.floor(clock / 1000) };
}

const ev = (method, path, { body, token, ip = "203.0.113.7", query } = {}) => ({
  rawPath: path, queryStringParameters: query, body, isBase64Encoded: false,
  headers: token ? { authorization: `Bearer ${token}` } : {},
  requestContext: { http: { method, sourceIp: ip } },
});
const vault = (rev, extra = {}) => JSON.stringify({ hoard: "lite-1", rev, keys: [], data: "YWdlLWVuY3J5cHRpb24ub3JnL3Yx", ...extra });

function addInvite(f, code = "ABCD-EFGH-JKMN-PQRS-TVWX", label = "Test", hours = 72) {
  f.items.set(`invite#${inviteHash(normalizeInvite(code))}`, { label, expires: f.nowSec() + hours * 3600 });
  return code;
}
async function join(f, code) {
  const r = await f.handler(ev("POST", "/join", { body: JSON.stringify({ invite: code }) }));
  assert.equal(r.statusCode, 201, r.body);
  return JSON.parse(r.body);
}

test("invite codes: forgiving input, strict alphabet", () => {
  assert.equal(normalizeInvite("abcd efgh-jkmn pqrs tvwx"), "ABCDEFGHJKMNPQRSTVWX");
  assert.equal(normalizeInvite("O0IL-0000-0000-0000-0000"), "00110000000000000000");
  assert.equal(normalizeInvite("ABCD-EFGH-JKMN-PQRS-TVWU"), null); // U is not Crockford
  assert.equal(normalizeInvite("short"), null);
  assert.equal(normalizeInvite({}), null);
});

test("an invite works once, and only before it expires", async () => {
  const f = fakes();
  const code = addInvite(f);
  const { slot, secret, label } = await join(f, code.toLowerCase());
  assert.match(slot, /^[A-Za-z0-9_-]{22}$/); assert.match(secret, /^[A-Za-z0-9_-]{43}$/); assert.equal(label, "Test");
  assert.equal(f.items.get(`slot#${slot}`).tokenHash, sha256(secret), "only the hash is stored");
  assert.ok(![...f.items.values()].some((i) => JSON.stringify(i).includes(secret)), "the secret itself is never stored");
  assert.equal((await f.handler(ev("POST", "/join", { body: JSON.stringify({ invite: code }) }))).statusCode, 403, "second use");

  const late = addInvite(f, "1111-2222-3333-4444-5555", "Late", 72);
  f.tick(73 * 3600_000);
  assert.equal((await f.handler(ev("POST", "/join", { body: JSON.stringify({ invite: late }), ip: "198.51.100.1" }))).statusCode, 403, "expired");
});

test("backups: save, newest wins, list and fetch older versions", async () => {
  const f = fakes();
  const { slot, secret } = await join(f, addInvite(f));
  const put = (rev) => f.handler(ev("PUT", `/v/${slot}`, { token: secret, body: vault(rev) }));
  assert.equal((await f.handler(ev("GET", `/v/${slot}`, { token: secret }))).statusCode, 404, "nothing yet");
  assert.equal((await put(3)).statusCode, 200);
  const r4 = await put(4); assert.equal(r4.statusCode, 200);
  assert.equal((await put(4)).statusCode, 200, "the same save again is fine");
  const stale = await put(2); assert.equal(stale.statusCode, 409); assert.equal(JSON.parse(stale.body).rev, 4);

  const latest = await f.handler(ev("GET", `/v/${slot}`, { token: secret }));
  assert.equal(JSON.parse(latest.body).rev, 4); assert.equal(latest.headers["content-disposition"], "attachment");
  const list = JSON.parse((await f.handler(ev("GET", `/v/${slot}/versions`, { token: secret }))).body).versions;
  assert.equal(list.length, 3); assert.ok(list[0].latest);
  const old = await f.handler(ev("GET", `/v/${slot}`, { token: secret, query: { version: list.at(-1).id } }));
  assert.equal(JSON.parse(old.body).rev, 3);
});

test("no access without the right secret, and guessing gets cut off", async () => {
  const f = fakes();
  const { slot, secret } = await join(f, addInvite(f));
  await f.handler(ev("PUT", `/v/${slot}`, { token: secret, body: vault(1) }));
  const other = await join(f, addInvite(f, "2222-3333-4444-5555-6666", "Other"));

  for (const r of [
    await f.handler(ev("GET", `/v/${slot}`)),                                   // no secret
    await f.handler(ev("GET", `/v/${slot}`, { token: newToken() })),             // wrong secret
    await f.handler(ev("GET", `/v/${slot}`, { token: other.secret })),           // someone else's secret
    await f.handler(ev("GET", `/v/${newId()}`, { token: secret })),              // made-up slot
    await f.handler(ev("PUT", `/v/${slot}`, { token: other.secret, body: vault(9) })),
  ]) { assert.equal(r.statusCode, 401); assert.ok(!r.body.includes("lite-1")); }

  const ip = "192.0.2.50";
  for (let i = 0; i < LIMITS.failuresPerHour; i++) await f.handler(ev("GET", `/v/${slot}`, { token: newToken(), ip }));
  assert.equal((await f.handler(ev("GET", `/v/${slot}`, { token: secret, ip }))).statusCode, 429, "blocked even with the right secret");
  assert.equal((await f.handler(ev("GET", `/v/${slot}`, { token: secret }))).statusCode, 200, "other addresses unaffected");
  f.tick(3600_000);
  assert.equal((await f.handler(ev("GET", `/v/${slot}`, { token: secret, ip }))).statusCode, 200, "unblocked next hour");
});

test("join attempts are rate limited per address", async () => {
  const f = fakes();
  const ip = "192.0.2.99";
  for (let i = 0; i < LIMITS.joinsPerHour; i++)
    assert.equal((await f.handler(ev("POST", "/join", { body: JSON.stringify({ invite: "ZZZZ-ZZZZ-ZZZZ-ZZZZ-ZZZZ" }), ip }))).statusCode, 403);
  const code = addInvite(f);
  assert.equal((await f.handler(ev("POST", "/join", { body: JSON.stringify({ invite: code }), ip }))).statusCode, 429);
});

test("only real vault files are accepted, within the size limit", async () => {
  const f = fakes();
  const { slot, secret } = await join(f, addInvite(f));
  const put = (body) => f.handler(ev("PUT", `/v/${slot}`, { token: secret, body }));
  for (const bad of ["", "not json", "[]", "null", '{"hoard":"lite-1"}', JSON.stringify({ hoard: "x", rev: 1, keys: [], data: "" }),
    JSON.stringify({ hoard: "lite-1", rev: -1, keys: [], data: "" }), JSON.stringify({ hoard: "lite-1", rev: 1.5, keys: [], data: "" }),
    '{"__proto__":{"rev":1},"hoard":"lite-1","keys":[],"data":""}'])
    assert.equal((await put(bad)).statusCode, 400, bad);
  assert.equal((await put(vault(1, { pad: "x".repeat(LIMITS.bodyBytes) }))).statusCode, 413);
  assert.equal(f.objects.size, 0, "nothing stored");
});

test("saves per hour are limited", async () => {
  const f = fakes();
  const { slot, secret } = await join(f, addInvite(f));
  for (let i = 0; i < LIMITS.putsPerHour; i++) await f.handler(ev("PUT", `/v/${slot}`, { token: secret, body: vault(i) }));
  assert.equal((await f.handler(ev("PUT", `/v/${slot}`, { token: secret, body: vault(999) }))).statusCode, 429);
});

test("Emergency Kit recovery ID: download-only, replaced when the kit changes", async () => {
  const f = fakes();
  const { slot, secret } = await join(f, addInvite(f));
  await f.handler(ev("PUT", `/v/${slot}`, { token: secret, body: vault(7) }));
  const kit1 = { id: newId(), token: newToken() }, kit2 = { id: newId(), token: newToken() };
  assert.equal((await f.handler(ev("PUT", `/v/${slot}/recovery`, { token: secret, body: JSON.stringify(kit1) }))).statusCode, 200);
  const got = await f.handler(ev("GET", `/r/${kit1.id}`, { token: kit1.token }));
  assert.equal(got.statusCode, 200); assert.equal(JSON.parse(got.body).rev, 7);
  assert.equal((await f.handler(ev("PUT", `/v/${slot}`, { token: kit1.token, body: vault(8) }))).statusCode, 401, "kit token can't upload");
  assert.equal((await f.handler(ev("GET", `/r/${kit1.id}`, { token: newToken() }))).statusCode, 401);

  await f.handler(ev("PUT", `/v/${slot}/recovery`, { token: secret, body: JSON.stringify(kit2) }));
  assert.equal((await f.handler(ev("GET", `/r/${kit1.id}`, { token: kit1.token }))).statusCode, 401, "old kit no longer works");
  assert.equal((await f.handler(ev("GET", `/r/${kit2.id}`, { token: kit2.token }))).statusCode, 200);
  assert.equal((await f.handler(ev("PUT", `/v/${slot}/recovery`, { token: secret, body: '{"id":"x","token":"y"}' }))).statusCode, 400);
});

test("logs never contain secrets, IDs, addresses or file contents", async () => {
  const f = fakes();
  const { slot, secret } = await join(f, addInvite(f));
  await f.handler(ev("PUT", `/v/${slot}`, { token: secret, body: vault(1) }));
  await f.handler(ev("GET", `/v/${slot}`, { token: newToken() }));
  const all = f.logs.join("\n");
  for (const s of [slot, secret, "203.0.113.7", "lite-1", "ABCD"]) assert.ok(!all.includes(s), `log leaked ${s}`);
  assert.match(all, /"r":"\/v\/:id"/);
});

test("unknown routes and methods", async () => {
  const f = fakes();
  assert.equal((await f.handler(ev("GET", "/"))).statusCode, 200);
  assert.equal((await f.handler(ev("GET", "/admin"))).statusCode, 404);
  assert.equal((await f.handler(ev("DELETE", "/join"))).statusCode, 404);
  const { slot, secret } = await join(f, addInvite(f));
  assert.equal((await f.handler(ev("DELETE", `/v/${slot}`, { token: secret }))).statusCode, 405);
});
