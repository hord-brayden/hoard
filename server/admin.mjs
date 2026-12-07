#!/usr/bin/env node
// Hoard Backup admin, run on your own computer with your AWS login (there is no admin endpoint on the server).
//
//   node server/admin.mjs invite "Mom"        one-time invite code, valid 72 hours (shown once, stored as a hash)
//   node server/admin.mjs invite "Sam" 24     ...valid 24 hours
//   node server/admin.mjs list                members and open invites (nicknames, dates, save numbers)
//   node server/admin.mjs remove <slot>       stop a member's access (their saved copies stay until the locks pass)
//
// Uses the `aws` CLI with AWS_PROFILE (default caeruli-obscuri). Every value is passed as a separate argument;
// nothing is pasted into a shell or an expression string.
import { execFileSync } from "node:child_process";
import { randomInt } from "node:crypto";
import { inviteHash } from "./src/handler.mjs";

const TABLE = process.env.HOARD_TABLE || "hoard-backup";
const env = { ...process.env, AWS_PROFILE: process.env.AWS_PROFILE || "caeruli-obscuri", AWS_PAGER: "" };
const aws = (...args) => JSON.parse(execFileSync("aws", [...args, "--output", "json"], { env, encoding: "utf8" }) || "null");
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // Crockford base32, as on the Emergency Kit
const day = (sec) => (sec ? new Date(sec * 1000).toISOString().slice(0, 16).replace("T", " ") : "never");

const [cmd, ...rest] = process.argv.slice(2);

if (cmd === "invite") {
  const label = (rest[0] || "").trim();
  const hours = Number(rest[1] || 72);
  if (!label || label.length > 40) throw new Error('Give a short nickname, e.g. invite "Mom"');
  if (!(hours > 0 && hours <= 24 * 14)) throw new Error("Hours must be between 1 and 336.");
  const code = Array.from({ length: 20 }, () => ALPHABET[randomInt(32)]).join("");
  const expires = Math.floor(Date.now() / 1000) + Math.round(hours * 3600);
  aws("dynamodb", "put-item", "--table-name", TABLE, "--condition-expression", "attribute_not_exists(pk)",
    "--item", JSON.stringify({ pk: { S: `invite#${inviteHash(code)}` }, label: { S: label }, expires: { N: String(expires) }, ttl: { N: String(expires) } }));
  console.log(`Invite for ${label} (valid until ${day(expires)} UTC, works once):\n\n    ${code.match(/.{4}/g).join("-")}\n`);
  console.log("Send it by a different route than the server address (e.g. text the code, say the address in person).");
} else if (cmd === "list") {
  const items = [];
  let start;
  do {
    const r = aws("dynamodb", "scan", "--table-name", TABLE, "--projection-expression", "pk, label, created, rev, lastPut, expires",
      ...(start ? ["--starting-token", start] : []));
    items.push(...r.Items); start = r.NextToken;
  } while (start);
  const v = (i, k) => i[k]?.S ?? (i[k]?.N !== undefined ? Number(i[k].N) : undefined);
  const members = items.filter((i) => v(i, "pk").startsWith("slot#"));
  const invites = items.filter((i) => v(i, "pk").startsWith("invite#"));
  console.log(`Members (${members.length}):`);
  for (const i of members) console.log(`  ${v(i, "label") || "(no name)"}  slot ${v(i, "pk").slice(5)}  joined ${day(v(i, "created"))}  last save #${v(i, "rev")} at ${day(v(i, "lastPut"))}`);
  console.log(`Open invites (${invites.length}):`);
  for (const i of invites) console.log(`  ${v(i, "label")}  expires ${day(v(i, "expires"))}`);
} else if (cmd === "remove") {
  const slot = rest[0] || "";
  if (!/^[A-Za-z0-9_-]{22}$/.test(slot)) throw new Error("Give the slot ID shown by `list`.");
  const r = aws("dynamodb", "delete-item", "--table-name", TABLE, "--key", JSON.stringify({ pk: { S: `slot#${slot}` } }), "--return-values", "ALL_OLD");
  const rec = r?.Attributes?.recId?.S;
  if (rec) aws("dynamodb", "delete-item", "--table-name", TABLE, "--key", JSON.stringify({ pk: { S: rec } }));
  console.log(r?.Attributes ? `Removed ${r.Attributes.label?.S || slot}. Their saved copies stay in the bucket until the 30-day locks pass.` : "No such member.");
} else {
  console.log("Usage: node server/admin.mjs invite <nickname> [hours] | list | remove <slot>");
}
