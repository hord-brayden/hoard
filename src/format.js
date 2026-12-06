// Hoard file format "lite-1": strict parsing and validation of untrusted .hoard files and decrypted vault JSON.
import { fromB64 } from "./crypto.js";

export const FORMAT = "lite-1";
export const MAX_FILE = 5 * 1024 * 1024;
export const KINDS = {
  login: { label: "Login", plural: "Logins", icon: "🔑" },
  secret: { label: "API key / secret", plural: "API keys & secrets", icon: "🧩" },
  note: { label: "Secure note", plural: "Secure notes", icon: "📝" },
};
export function parseFile(text) {
  if (typeof text !== "string" || text.length > MAX_FILE) throw new Error("File is too large");
  let f;
  try { f = JSON.parse(text); } catch { throw new Error("This isn't a Hoard vault file"); }
  if (!f || f.hoard !== FORMAT || !Array.isArray(f.keys) || typeof f.data !== "string") throw new Error("This isn't a Hoard vault file");
  if (!f.keys.length || f.keys.length > 20) throw new Error("This file has no usable keys");
  for (const k of f.keys) {
    if (typeof k.label !== "string" || k.label.length > 60) throw new Error("Bad key name in file");
    if (typeof k.cred !== "string" || !/^AGE-PLUGIN-FIDO2PRF-1[0-9A-Z]+$/.test(k.cred) || k.cred.length > 2000) throw new Error("Bad key in file");
    if (typeof k.wrapped !== "string" || k.wrapped.length > 10000) throw new Error("Bad key in file");
    fromB64(k.wrapped);
  }
  let recovery;
  if (f.recovery != null) {
    if (typeof f.recovery !== "object" || typeof f.recovery.wrapped !== "string" || f.recovery.wrapped.length > 10000) throw new Error("Bad Emergency Kit entry in file");
    fromB64(f.recovery.wrapped);
    recovery = { wrapped: f.recovery.wrapped, created: Number.isFinite(f.recovery.created) ? f.recovery.created : 0 };
  }
  fromB64(f.data);
  const rev = Number.isInteger(f.rev) && f.rev >= 0 && f.rev < 2 ** 31 ? f.rev : 0;
  return { hoard: FORMAT, rev, keys: f.keys.map(({ label, cred, wrapped }) => ({ label, cred, wrapped })), ...(recovery ? { recovery } : {}), data: f.data };
}
export const ITEM_FIELDS = ["id", "kind", "title", "username", "password", "url", "totp", "notes", "updated"];
export function validateVault(v) {
  if (!v || typeof v !== "object" || typeof v.name !== "string" || v.name.length > 100 || !Array.isArray(v.items) || v.items.length > 20000) throw new Error("Vault contents are damaged");
  for (const it of v.items) {
    if (!it || typeof it !== "object" || Array.isArray(it)) throw new Error("Vault contents are damaged");
    for (const [k, val] of Object.entries(it)) {
      if (!ITEM_FIELDS.includes(k)) throw new Error("Vault contents are damaged");
      if (k === "updated" ? typeof val !== "number" : typeof val !== "string" || val.length > 100000) throw new Error("Vault contents are damaged");
    }
    if (it.kind !== undefined && !Object.hasOwn(KINDS, it.kind)) throw new Error("Vault contents are damaged");
  }
  v.id = typeof v.id === "string" && /^[0-9a-f-]{8,64}$/.test(v.id) ? v.id : crypto.randomUUID();
  v.revision = Number.isInteger(v.revision) && v.revision >= 0 ? v.revision : 0;
  for (const it of v.items) { it.kind = it.kind || "login"; it.id = it.id || crypto.randomUUID(); }
  return v;
}
