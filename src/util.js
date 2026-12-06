// Small, dependency-free helpers: password generation, password health, CSV import/export.

const SETS = { lower: "abcdefghijkmnopqrstuvwxyz", upper: "ABCDEFGHJKLMNPQRSTUVWXYZ", digits: "23456789", symbols: "!@#$%^&*-_=+?" };
function pick(alphabet) {
  const limit = 256 - (256 % alphabet.length);
  for (;;) { const b = crypto.getRandomValues(new Uint8Array(1))[0]; if (b < limit) return alphabet[b % alphabet.length]; }
}
/** Uniform random characters (rejection sampling, no modulo bias), with at least one from each chosen set. */
export function generatePassword(length = 20, symbols = true) {
  length = Math.max(8, Math.min(64, length | 0));
  const sets = [SETS.lower, SETS.upper, SETS.digits, symbols ? SETS.symbols : ""].filter(Boolean);
  const all = sets.join("");
  for (;;) {
    const out = Array.from({ length }, () => pick(all)).join("");
    if (sets.every((s) => [...out].some((c) => s.includes(c)))) return out;
  }
}

/** Rough strength in bits for a password a person chose (conservative: character classes × length). */
export function strengthBits(pw) {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 30;
  const unique = new Set(pw).size;
  return Math.round(Math.min(pw.length, unique * 1.5) * Math.log2(Math.max(pool, 2)));
}

/** RFC 4180 CSV → array of rows. */
export function parseCSV(text) {
  const rows = []; let row = [], field = "", q = false;
  const s = text.replace(/^﻿/, "");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === '"') { if (s[i + 1] === '"') { field += '"'; i++; } else q = false; }
      else field += c;
    } else if (c === '"') q = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && s[i + 1] === "\n") i++;
      row.push(field); rows.push(row); row = []; field = "";
    } else field += c;
  }
  if (field !== "" || row.length) { row.push(field); rows.push(row); }
  return rows.filter((r) => r.some((f) => f.trim() !== ""));
}

/** Maps 1Password / Bitwarden / Chrome / Apple Passwords / generic CSV exports to login items. */
export function csvToLogins(text) {
  const rows = parseCSV(text);
  if (rows.length < 2) return { items: [], skipped: 0 };
  const head = rows[0].map((h) => h.trim().toLowerCase());
  const col = (...names) => head.findIndex((h) => names.includes(h));
  const idx = {
    title: col("title", "name"), url: col("url", "website", "login_uri"), username: col("username", "login_username", "email"),
    password: col("password", "login_password"), notes: col("notes", "note", "comments"), totp: col("otpauth", "totp", "login_totp", "one-time password", "otp"),
    type: col("type"),
  };
  if (idx.password < 0) throw new Error("Couldn't find a password column. Export as CSV from your password manager.");
  const items = []; let skipped = 0;
  for (const r of rows.slice(1)) {
    const get = (k) => (idx[k] >= 0 ? (r[idx[k]] || "").trim() : "");
    if (idx.type >= 0 && get("type") && !["login", ""].includes(get("type").toLowerCase())) { skipped++; continue; }
    const password = r[idx.password] || "";
    const title = get("title") || hostOf(get("url")) || get("username");
    if (!title && !password) { skipped++; continue; }
    items.push({ title: title.slice(0, 200) || "Untitled", url: get("url").slice(0, 2000), username: get("username").slice(0, 500), password: password.slice(0, 100000), totp: get("totp").slice(0, 2000), notes: get("notes").slice(0, 100000) });
  }
  return { items, skipped };
}

/** Items → CSV (title,url,username,password,otpauth,notes,type). Values are exported exactly (no formula escaping, which
 * would corrupt passwords starting with = + - @); the app warns not to open the file in a spreadsheet. */
export function itemsToCSV(items) {
  const cell = (v) => { const s = String(v ?? ""); return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  const head = ["title", "url", "username", "password", "otpauth", "notes", "type"];
  return [head.join(","), ...items.map((i) => [i.title, i.url, i.username, i.password, i.totp, i.notes, i.kind].map(cell).join(","))].join("\r\n") + "\r\n";
}

export function hostOf(url) { try { return new URL(url.includes("://") ? url : "https://" + url).hostname.replace(/^www\./, ""); } catch { return ""; } }
