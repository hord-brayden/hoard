// Builds the static site into dist/ and writes dist/SHA256SUMS so anyone can compare a deployment with a build.
import { build } from "esbuild";
import { cpSync, mkdirSync, rmSync, readFileSync, writeFileSync, readdirSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
rmSync("dist", { recursive: true, force: true });
mkdirSync("dist", { recursive: true });
cpSync("public", "dist", { recursive: true });
await build({ entryPoints: ["src/app.js"], bundle: true, minify: true, format: "iife", target: ["safari16", "chrome115", "firefox115"], outfile: "dist/app.js", legalComments: "eof" });
// Third-party licenses travel with the bundle (BSD-3-Clause and MIT require the notices; fonts are OFL-1.1).
const THIRD = [["age-encryption (typage)", "age-encryption"], ["@scure/base", "@scure/base"], ["@noble/hashes", "@noble/hashes"], ["@noble/ciphers", "@noble/ciphers"], ["@noble/curves", "@noble/curves"], ["@noble/post-quantum", "@noble/post-quantum"]];
const notices = "Hoard includes the following third-party components, each under its own license.\n\n" +
  THIRD.map(([name, dir]) => `==== ${name} ${JSON.parse(readFileSync(`node_modules/${dir}/package.json`, "utf8")).version} ====\n\n${readFileSync(`node_modules/${dir}/LICENSE`, "utf8").trim()}\n`).join("\n") +
  `\n==== Fira Sans and Fira Sans Condensed (fonts/) ====\n\n${readFileSync("public/fonts/OFL.txt", "utf8").trim()}\n`;
writeFileSync("dist/THIRD_PARTY_NOTICES.txt", notices);
writeFileSync("THIRD_PARTY_NOTICES", notices);
// Offline copy: the service worker gets this build's file list and a version that changes whenever any file does.
const listed = readdirSync("dist", { recursive: true }).filter((f) => statSync("dist/" + f).isFile()).sort();
const offline = listed.filter((f) => !/(^|\/)(_headers|sw\.js|SHA256SUMS|THIRD_PARTY_NOTICES\.txt|OFL\.txt)$|\.(pdf|html)$/.test(f));
const version = createHash("sha256").update(listed.filter((f) => f !== "sw.js").map((f) => f + createHash("sha256").update(readFileSync("dist/" + f)).digest("hex")).join("\n")).digest("hex").slice(0, 16);
const sw = readFileSync("dist/sw.js", "utf8").replace('"__VERSION__"', JSON.stringify(version)).replace("__FILES__", JSON.stringify(offline));
if (sw.includes("__")) throw new Error("sw.js placeholders not filled");
writeFileSync("dist/sw.js", sw);
const files = readdirSync("dist", { recursive: true }).filter((f) => f !== "SHA256SUMS" && statSync("dist/" + f).isFile()).sort();
const sums = files.map((f) => `${createHash("sha256").update(readFileSync("dist/" + f)).digest("hex")}  ${f}`).join("\n") + "\n";
writeFileSync("dist/SHA256SUMS", sums);
console.log(sums);
