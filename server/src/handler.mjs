// Hoard Backup: a small invite-only server that keeps copies of encrypted .hoard files.
//
// What it can see: encrypted vault files (the same bytes you would put in iCloud or on a USB stick), when they were
// saved, and a nickname you gave each invite. It never sees a password, a key, or anything decrypted.
//
// Who can write: only someone who redeemed an invite. An invite is a one-time code you create with admin.mjs using
// your own AWS login; there is no admin endpoint. Redeeming it creates a slot and a random secret. The secret lives
// inside the user's encrypted vault; the server stores only its SHA-256 hash.
//
// Recovery from nothing: the app can register a download-only ID and token derived from the Emergency Kit code, so
// someone holding only the printed kit can fetch the newest copy (and could already open it with that same code).
//
// This file has no AWS imports: storage is passed in (aws.mjs in Lambda, an in-memory fake in the tests).
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const LIMITS = {
  bodyBytes: 1_000_000,       // a 50-item vault is about 50 KB
  putsPerHour: 120,           // per slot
  joinsPerHour: 10,           // per network address, counting every attempt
  failuresPerHour: 30,        // wrong secrets per network address
  versionsListed: 50,
};
const ID = /^[A-Za-z0-9_-]{22}$/;      // 16 random bytes, base64url
const TOKEN = /^[A-Za-z0-9_-]{43}$/;   // 32 random bytes, base64url
const CROCKFORD = /^[0-9A-HJKMNP-TV-Z]{20}$/; // invite codes: 100 bits

export const sha256 = (s) => createHash("sha256").update(s).digest("hex");
export const newId = () => randomBytes(16).toString("base64url");
export const newToken = () => randomBytes(32).toString("base64url");

/** "abcd-efgh ..." → canonical 20 characters, or null. Same alphabet and forgiving rules as the Emergency Kit. */
export function normalizeInvite(text) {
  if (typeof text !== "string" || text.length > 64) return null;
  const c = text.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  return CROCKFORD.test(c) ? c : null;
}
export const inviteHash = (canonical) => sha256("hoard-invite:" + canonical);

function sameHash(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

/** Minimal shape check of a .hoard file. Parsed only to read three fields; the original bytes are what gets stored. */
export function checkVault(text) {
  let v;
  try { v = JSON.parse(text); } catch { return null; }
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  if (typeof v.hoard !== "string" || !/^lite-\d{1,4}$/.test(v.hoard)) return null;
  if (!Number.isSafeInteger(v.rev) || v.rev < 0) return null;
  if (!Array.isArray(v.keys) || typeof v.data !== "string") return null;
  return { rev: v.rev };
}

const json = (status, body, extra = {}) => ({
  statusCode: status,
  headers: { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff", ...extra },
  body: JSON.stringify(body),
});
const NOT_ALLOWED = () => json(401, { error: "Not allowed." });
const SLOW_DOWN = () => json(429, { error: "Too many requests. Try again in an hour." });

/**
 * @param {object} deps
 *   db.get(pk) → item | null
 *   db.redeem(inviteKey, slotItem, nowSec) → invite item | null   (atomic: delete live invite, create slot)
 *   db.putRecovery(slotItem, recItem) → void                      (replaces the slot's previous recovery ID)
 *   db.setRev(slotPk, rev, nowSec) → boolean                      (false if a newer rev is already stored)
 *   db.bump(pk, limit, ttlSec) → boolean                          (false once the counter reaches limit)
 *   blob.put(key, text) → versionId
 *   blob.get(key, versionId?) → { text, versionId } | null
 *   blob.versions(key, max) → [{ id, at, size, latest }]
 *   now() → milliseconds
 */
export function makeHandler({ db, blob, now = Date.now, log = () => {} }) {
  const hourKey = () => Math.floor(now() / 3_600_000);
  const ttl = () => Math.floor(now() / 1000) + 2 * 3600;
  const ipKey = (ip) => sha256("hoard-ip:" + (ip || "?")).slice(0, 32);

  async function limited(kind, key, limit) {
    return !(await db.bump(`rate#${kind}#${key}#${hourKey()}`, limit, ttl()));
  }
  async function failed(ip) { await db.bump(`rate#fail#${ipKey(ip)}#${hourKey()}`, Number.MAX_SAFE_INTEGER, ttl()); }
  async function tooManyFailures(ip) {
    const item = await db.get(`rate#fail#${ipKey(ip)}#${hourKey()}`);
    return (item?.n || 0) >= LIMITS.failuresPerHour;
  }

  function bearer(headers) {
    const m = /^Bearer ([A-Za-z0-9_-]{43})$/.exec(headers?.authorization || "");
    return m ? m[1] : null;
  }
  function bodyText(event) {
    const raw = event.body ?? "";
    if (raw.length > LIMITS.bodyBytes * 1.4 + 16) return null; // checked before decoding
    const text = event.isBase64Encoded ? Buffer.from(raw, "base64").toString("utf8") : raw;
    return Buffer.byteLength(text) > LIMITS.bodyBytes ? null : text;
  }

  /** Looks up an owner slot or a recovery ID and checks its token. Returns the slot item or null. */
  async function authorize(kind, id, event, ip) {
    if (await tooManyFailures(ip)) return { slow: true };
    const token = bearer(event.headers);
    const item = ID.test(id) && token ? await db.get(`${kind}#${id}`) : null;
    if (!item || !sameHash(item.tokenHash, sha256(token))) { await failed(ip); return null; }
    if (kind === "rec") return { slot: await db.get(`slot#${item.slot}`) };
    return { slot: item };
  }

  async function route(event) {
    const method = event.requestContext?.http?.method || "GET";
    const path = event.rawPath || "/";
    const ip = event.requestContext?.http?.sourceIp;
    const q = event.queryStringParameters || {};
    let m;

    if (method === "GET" && path === "/") return json(200, { service: "hoard-backup", version: 1 });

    if (method === "POST" && path === "/join") {
      if (await limited("join", ipKey(ip), LIMITS.joinsPerHour)) return SLOW_DOWN();
      let body;
      try { body = JSON.parse(bodyText(event) ?? ""); } catch { return json(400, { error: "Bad request." }); }
      const code = normalizeInvite(body?.invite);
      if (!code) return json(400, { error: "That doesn't look like an invite code." });
      const slot = newId(), secret = newToken(), t = Math.floor(now() / 1000);
      const invite = await db.redeem(`invite#${inviteHash(code)}`, { pk: `slot#${slot}`, tokenHash: sha256(secret), created: t, rev: -1 }, t);
      if (!invite) return json(403, { error: "That invite code isn't valid. It may have been used or expired." });
      return json(201, { slot, secret, label: invite.label || "" });
    }

    if ((m = /^\/v\/([^/]+)(\/versions|\/recovery)?$/.exec(path))) {
      const [, id, sub] = m;
      const auth = await authorize("slot", id, event, ip);
      if (auth?.slow) return SLOW_DOWN();
      if (!auth?.slot) return NOT_ALLOWED();
      const key = `v/${id}`;

      if (method === "PUT" && !sub) {
        if (await limited("put", id, LIMITS.putsPerHour)) return SLOW_DOWN();
        const text = bodyText(event);
        if (text === null) return json(413, { error: "That file is too large." });
        const vault = checkVault(text);
        if (!vault) return json(400, { error: "That isn't a Hoard vault file." });
        if (vault.rev < auth.slot.rev) return json(409, { error: "The server already has a newer save of this vault.", rev: auth.slot.rev });
        if (!(await db.setRev(`slot#${id}`, vault.rev, Math.floor(now() / 1000)))) return json(409, { error: "The server already has a newer save of this vault." });
        const version = await blob.put(key, text);
        return json(200, { version, rev: vault.rev });
      }
      if (method === "GET" && !sub) return download(key, q.version);
      if (method === "GET" && sub === "/versions") return json(200, { versions: await blob.versions(key, LIMITS.versionsListed) });
      if (method === "PUT" && sub === "/recovery") {
        let body;
        try { body = JSON.parse(bodyText(event) ?? ""); } catch { return json(400, { error: "Bad request." }); }
        if (!ID.test(body?.id || "") || !TOKEN.test(body?.token || "")) return json(400, { error: "Bad request." });
        await db.putRecovery(auth.slot, { pk: `rec#${body.id}`, slot: id, tokenHash: sha256(body.token) });
        return json(200, { ok: true });
      }
      return json(405, { error: "Not supported." });
    }

    if (method === "GET" && (m = /^\/r\/([^/]+)$/.exec(path))) {
      const auth = await authorize("rec", m[1], event, ip);
      if (auth?.slow) return SLOW_DOWN();
      if (!auth?.slot) return NOT_ALLOWED();
      return download(`v/${auth.slot.pk.slice(5)}`);
    }

    return json(404, { error: "Not found." });
  }

  async function download(key, version) {
    if (version !== undefined && !/^[A-Za-z0-9._-]{1,1024}$/.test(version)) return json(400, { error: "Bad request." });
    const got = await blob.get(key, version);
    if (!got) return json(404, { error: "No backup yet." });
    return {
      statusCode: 200,
      headers: { "content-type": "application/json", "cache-control": "no-store", "x-content-type-options": "nosniff",
        "content-disposition": "attachment", "x-hoard-version": got.versionId },
      body: got.text,
    };
  }

  return async function handler(event) {
    const started = now();
    let res;
    try { res = await route(event); }
    catch (e) { log({ error: e?.name || "Error" }); res = json(500, { error: "Something went wrong on the server." }); }
    // One line per request: method, route shape, status and time. Never bodies, tokens, IDs or addresses.
    log({ m: event.requestContext?.http?.method, r: (event.rawPath || "").replace(/\/[A-Za-z0-9_-]{16,}/g, "/:id"), s: res.statusCode, ms: now() - started });
    return res;
  };
}
