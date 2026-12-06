// Hoard crypto layer. Every encryption/decryption is an age operation performed by typage (the age-encryption package).
// This file only composes them; it implements no cryptographic primitive. See docs/SECURITY.md.
import * as age from "age-encryption";

export const PQ_IDENTITY_PREFIX = "AGE-SECRET-KEY-PQ-1";

// ---------- encoding ----------
export function toB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export function fromB64(b64) {
  if (typeof b64 !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) throw new Error("Invalid data encoding");
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

// ---------- the vault's own identity ----------
/** A new post-quantum (ML-KEM-768 + X25519) age identity, generated on this device. */
export async function newIdentity() {
  const identity = await age.generateHybridIdentity();
  return { identity, recipient: await age.identityToRecipient(identity) };
}
function checkIdentity(identity) {
  if (typeof identity !== "string" || !identity.startsWith(PQ_IDENTITY_PREFIX) || /\s/.test(identity)) throw new Error("Unexpected vault key format");
  return identity;
}

/** Seal the vault identity to one key (a WebAuthn PRF recipient). Returns base64 age ciphertext. */
export async function wrapIdentity(identity, keyRecipient) {
  checkIdentity(identity);
  const e = new age.Encrypter();
  e.addRecipient(keyRecipient);
  return toB64(await e.encrypt(identity));
}
/** Open a wrapped vault identity with a key (WebAuthn PRF identity). */
export async function unwrapIdentity(wrappedB64, keyIdentity) {
  const d = new age.Decrypter();
  d.addIdentity(keyIdentity);
  return checkIdentity((await d.decrypt(fromB64(wrappedB64), "text")).trim());
}

// ---------- Emergency Kit recovery code ----------
// 25 random Crockford base32 characters (125 bits) + 5 checksum characters (25 bits of SHA-256 over the body),
// shown as six groups of five. The checksum catches typos instantly, before the slow scrypt step.
// The code seals the vault identity with age's scrypt passphrase recipient (symmetric: quantum-safe).
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const BODY = 25, CHECK = 5;
export const RECOVERY_SCRYPT_LOG_N = 17;

async function checksum(body) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("hoard-recovery-v1:" + body)));
  let bits = 0, acc = 0, out = "";
  for (const b of d) { acc = (acc << 8) | b; bits += 8; while (bits >= 5 && out.length < CHECK) { out += ALPHABET[(acc >> (bits - 5)) & 31]; bits -= 5; } if (out.length === CHECK) break; }
  return out;
}
const group = (s) => s.match(/.{5}/g).join("-");

export async function newRecoveryCode() {
  const r = crypto.getRandomValues(new Uint8Array(BODY));
  const body = [...r].map((b) => ALPHABET[b & 31]).join(""); // 256 is a multiple of 32: no bias
  return group(body + (await checksum(body)));
}
/** Accepts what a person types (any case, spaces/dashes, O→0, I/L→1). Returns the canonical code or throws. */
export async function normalizeRecoveryCode(input) {
  const s = String(input || "").toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (s.length !== BODY + CHECK || [...s].some((c) => !ALPHABET.includes(c))) throw new Error("A recovery code has 30 letters and numbers (six groups of five). Check what you typed.");
  if ((await checksum(s.slice(0, BODY))) !== s.slice(BODY)) throw new Error("That code has a typo somewhere. Check each group against your Emergency Kit.");
  return group(s);
}
export async function wrapWithCode(identity, code) {
  checkIdentity(identity);
  const e = new age.Encrypter();
  e.setPassphrase(await normalizeRecoveryCode(code));
  e.setScryptWorkFactor(RECOVERY_SCRYPT_LOG_N);
  return toB64(await e.encrypt(identity));
}
export async function unwrapWithCode(wrappedB64, code) {
  const d = new age.Decrypter();
  d.addPassphrase(await normalizeRecoveryCode(code));
  return checkIdentity((await d.decrypt(fromB64(wrappedB64), "text")).trim());
}
