import { test } from "node:test";
import assert from "node:assert/strict";
import { newIdentity, newRecoveryCode, normalizeRecoveryCode, wrapWithCode, unwrapWithCode, toB64, fromB64 } from "../src/crypto.js";
import { parseFile, validateVault } from "../src/format.js";
import { generatePassword, strengthBits, csvToLogins, itemsToCSV } from "../src/util.js";

const CODE_RE = /^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){5}$/;

test("Emergency Kit codes: format, uniqueness, normalization, typo detection", async () => {
  const a = await newRecoveryCode(), b = await newRecoveryCode();
  assert.match(a, CODE_RE); assert.notEqual(a, b);
  assert.equal(await normalizeRecoveryCode(a.toLowerCase().replace(/-/g, " ")), a);
  const withLookalikes = a.replace(/0/g, "O").replace(/1/g, "l");
  assert.equal(await normalizeRecoveryCode(withLookalikes), a);
  const i = 3, c = a[i] === "A" ? "B" : "A";
  await assert.rejects(normalizeRecoveryCode(a.slice(0, i) + c + a.slice(i + 1)), /typo/);
  await assert.rejects(normalizeRecoveryCode(a.slice(0, -1)), /30 letters/);
  await assert.rejects(normalizeRecoveryCode("hello"), /30 letters/);
});

test("Emergency Kit seals and opens the vault identity; another valid code can't", async () => {
  const { identity } = await newIdentity();
  const code = await newRecoveryCode();
  const wrapped = await wrapWithCode(identity, code);
  assert.ok(!atob(wrapped).includes(identity));
  assert.equal(await unwrapWithCode(wrapped, code.toLowerCase()), identity);
  await assert.rejects(unwrapWithCode(wrapped, await newRecoveryCode()));
});

const goodCred = "AGE-PLUGIN-FIDO2PRF-1QQQQQQQQQQQQQ";
const goodFile = () => ({ hoard: "lite-1", rev: 3, keys: [{ label: "Blue", cred: goodCred, wrapped: toB64(new Uint8Array([1, 2, 3])) }], data: toB64(new Uint8Array([4, 5])) });

test("parseFile accepts a valid file and drops unknown properties", () => {
  const f = goodFile(); f.extra = "x"; f.keys[0].evil = "y"; f.recovery = { wrapped: toB64(new Uint8Array([9])), created: 5, junk: 1 };
  const p = parseFile(JSON.stringify(f));
  assert.deepEqual(Object.keys(p).sort(), ["data", "hoard", "keys", "recovery", "rev"]);
  assert.deepEqual(Object.keys(p.keys[0]).sort(), ["cred", "label", "wrapped"]);
  assert.deepEqual(p.recovery, { wrapped: f.recovery.wrapped, created: 5 });
});

test("parseFile rejects hostile or broken files", () => {
  const bad = [
    "not json", "null", "[]", JSON.stringify({ ...goodFile(), hoard: "lite-2" }),
    JSON.stringify({ ...goodFile(), keys: [] }),
    JSON.stringify({ ...goodFile(), keys: Array(21).fill(goodFile().keys[0]) }),
    JSON.stringify({ ...goodFile(), keys: [{ ...goodFile().keys[0], cred: "AGE-SECRET-KEY-1XYZ" }] }),
    JSON.stringify({ ...goodFile(), keys: [{ ...goodFile().keys[0], label: "x".repeat(61) }] }),
    JSON.stringify({ ...goodFile(), keys: [{ ...goodFile().keys[0], wrapped: "<script>" }] }),
    JSON.stringify({ ...goodFile(), data: 42 }),
    JSON.stringify({ ...goodFile(), recovery: "yes" }),
    "x".repeat(5 * 1024 * 1024 + 1),
  ];
  for (const t of bad) assert.throws(() => parseFile(t), undefined, t.slice(0, 60));
  assert.equal(parseFile(JSON.stringify({ ...goodFile(), rev: -1 })).rev, 0);
});

test("validateVault rejects unknown fields, wrong types and prototype tricks; fills defaults", () => {
  const ok = validateVault({ name: "V", items: [{ title: "a", password: "p" }] });
  assert.match(ok.id, /^[0-9a-f-]{36}$/); assert.equal(ok.revision, 0); assert.equal(ok.items[0].kind, "login");
  const bad = [
    null, { name: 1, items: [] }, { name: "V" }, { name: "V", items: [null] }, { name: "V", items: [[]] },
    { name: "V", items: [{ title: 5 }] }, { name: "V", items: [{ onload: "x" }] },
    { name: "V", items: [{ kind: "constructor" }] }, { name: "V", items: [{ kind: "__proto__" }] }, { name: "V", items: [{ kind: "" }] },
    JSON.parse('{"name":"V","items":[{"__proto__":{"polluted":1}}]}'),
    { name: "x".repeat(101), items: [] },
  ];
  for (const v of bad) assert.throws(() => validateVault(v), undefined, JSON.stringify(v)?.slice(0, 60));
  assert.equal({}.polluted, undefined);
});

test("CSV export → import round-trips exact values (quotes, commas, newlines, leading = + - @)", () => {
  const items = [
    { kind: "login", title: 'Bank, "main"', url: "https://bank.example", username: "me@x.com", password: "=SUM(A1)\"x,y\n2", totp: "", notes: "line1\nline2" },
    { kind: "login", title: "Shop", url: "shop.example", username: "u", password: "-starts-with-dash", totp: "", notes: "" },
    { kind: "login", title: "At", url: "", username: "", password: "@at+plus", totp: "", notes: "" },
  ];
  const back = csvToLogins(itemsToCSV(items)).items;
  assert.equal(back.length, 3);
  back.forEach((b, i) => { for (const k of ["title", "url", "username", "password", "notes"]) assert.equal(b[k], items[i][k], k); });
});

test("generated passwords: length bounds, character classes, strength", () => {
  for (let n = 0; n < 50; n++) {
    const p = generatePassword(20, true);
    assert.equal(p.length, 20);
    assert.match(p, /[a-z]/); assert.match(p, /[A-Z]/); assert.match(p, /[2-9]/); assert.match(p, /[^a-zA-Z0-9]/);
  }
  assert.equal(generatePassword(3).length, 8);
  assert.equal(generatePassword(999).length, 64);
  assert.doesNotMatch(generatePassword(30, false), /[^a-zA-Z0-9]/);
  assert.ok(strengthBits(generatePassword(20)) >= 80);
  assert.ok(strengthBits("password") < 40);
  assert.ok(strengthBits("aaaaaaaaaaaaaaaaaaaa") < 40);
});

test("base64 helpers round-trip and refuse junk", () => {
  const b = crypto.getRandomValues(new Uint8Array(40000));
  assert.deepEqual(fromB64(toB64(b)), b);
  assert.throws(() => fromB64("not*base64"));
});
