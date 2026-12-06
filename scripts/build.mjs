// Builds the static site into dist/ and writes dist/SHA256SUMS so anyone can compare a deployment with a build.
import { build } from "esbuild";
import { cpSync, mkdirSync, rmSync, readFileSync, writeFileSync, readdirSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
rmSync("dist", { recursive: true, force: true });
mkdirSync("dist", { recursive: true });
cpSync("public", "dist", { recursive: true });
await build({ entryPoints: ["src/app.js"], bundle: true, minify: true, format: "iife", target: ["safari16", "chrome115", "firefox115"], outfile: "dist/app.js", legalComments: "eof" });
const files = readdirSync("dist", { recursive: true }).filter((f) => f !== "SHA256SUMS" && statSync("dist/" + f).isFile()).sort();
const sums = files.map((f) => `${createHash("sha256").update(readFileSync("dist/" + f)).digest("hex")}  ${f}`).join("\n") + "\n";
writeFileSync("dist/SHA256SUMS", sums);
console.log(sums);
