// RFC 6238 TOTP using WebCrypto HMAC. Accepts a base32 secret or an otpauth:// URI.
import { base32 } from "@scure/base";

export function parseTotp(input) {
  const raw = (input || "").trim();
  if (!raw) return null;
  let secret = raw, algorithm = "SHA-1", digits = 6, period = 30;
  if (raw.toLowerCase().startsWith("otpauth://")) {
    let u;
    try { u = new URL(raw); } catch { return null; }
    if (u.host.toLowerCase() !== "totp") return null;
    secret = u.searchParams.get("secret") || "";
    const alg = (u.searchParams.get("algorithm") || "SHA1").toUpperCase().replace("SHA", "SHA-");
    if (!["SHA-1", "SHA-256", "SHA-512"].includes(alg)) return null;
    algorithm = alg;
    digits = Number(u.searchParams.get("digits") || 6);
    period = Number(u.searchParams.get("period") || 30);
    if (![6, 7, 8].includes(digits) || !Number.isInteger(period) || period < 1 || period > 300) return null;
  }
  const clean = secret.replace(/[\s-]/g, "").toUpperCase().replace(/=+$/, "");
  if (!/^[A-Z2-7]+$/.test(clean)) return null;
  let key;
  try {
    const padded = clean + "=".repeat((8 - (clean.length % 8)) % 8);
    key = base32.decode(padded);
  } catch { return null; }
  if (key.length < 10) return null;
  return { key, algorithm, digits, period };
}

export async function totpAt(spec, unixSeconds) {
  const counter = Math.floor(unixSeconds / spec.period);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, BigInt(counter));
  const k = await crypto.subtle.importKey("raw", spec.key, { name: "HMAC", hash: spec.algorithm }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
  const off = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 10 ** spec.digits).padStart(spec.digits, "0");
}
