// Renders the two guides (public/help.html, public/security.html) to PDF with Chrome, served under the production CSP.
// Run: npm run guides   → public/hoard-family-guide.pdf, public/hoard-security-design.pdf
import { chromium } from "playwright-core";
import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
const TYPES = { ".html": "text/html", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2" };
const csp = readFileSync("public/_headers", "utf8").match(/Content-Security-Policy: (.*)/)[1];
const server = createServer((req, res) => {
  const path = "public" + req.url.split("?")[0];
  if (!existsSync(path) || path.includes("..")) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { "content-type": TYPES[path.slice(path.lastIndexOf("."))] || "application/octet-stream", "content-security-policy": csp });
  res.end(readFileSync(path));
}).listen(0);
const base = `http://localhost:${server.address().port}/`;
const browser = await chromium.launch({ channel: "chrome", headless: true });
const page = await browser.newPage();
const problems = [];
page.on("console", (m) => { if (m.type() === "error") problems.push(m.text()); });
for (const [src, out] of [["help.html", "hoard-family-guide.pdf"], ["security.html", "hoard-security-design.pdf"], ["keys.html", "hoard-keys-everywhere.pdf"]]) {
  await page.goto(base + src, { waitUntil: "networkidle" });
  await page.evaluate(() => document.fonts.ready);
  await page.pdf({ path: "public/" + out, preferCSSPageSize: true, printBackground: true, tagged: true, outline: true });
  console.log("wrote public/" + out);
}
await browser.close(); server.close();
if (problems.length) { console.error("Console errors:\n" + problems.join("\n")); process.exit(1); }
