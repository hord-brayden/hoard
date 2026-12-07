// Hoard service worker: lets Hoard open with no internet connection (and be installed as an app).
//
// Deliberately minimal:
//  - While the device is online it does nothing at all: the browser loads every file normally, so a bug here can
//    never break the online site, and a fix to the site is never hidden behind a stale cache.
//  - It keeps a copy of Hoard's own static files (never your vault: that lives in the page's storage and in files
//    you pick) and serves them only when the device reports it is offline.
//  - Every deployment gets a new VERSION (a hash of the build), so the browser installs a fresh copy and drops the old.
// build.mjs fills in VERSION and FILES.
const VERSION = "__VERSION__";
const FILES = __FILES__;
const PAGES = ["./", "help", "security"]; // the host serves pages without ".html"
const CACHE = "hoard-" + VERSION;

// One cache key per page however it was asked for: "/index.html", "/help.html?x" and "/help" all map cleanly.
function key(url) {
  const u = new URL(url);
  u.search = ""; u.hash = "";
  u.pathname = u.pathname.replace(/index\.html$/, "").replace(/\.html$/, "");
  return u.href;
}

self.addEventListener("install", (e) => {
  e.waitUntil((async () => {
    const c = await caches.open(CACHE);
    await Promise.allSettled([...PAGES, ...FILES].map(async (path) => {
      const url = new URL(path, self.registration.scope).href;
      const res = await fetch(url, { cache: "no-cache" });
      if (res.ok && !res.redirected) await c.put(key(url), res);
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", (e) => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) if (k !== CACHE) await caches.delete(k);
    await self.clients.claim();
  })());
});

self.addEventListener("fetch", (e) => {
  if (self.navigator.onLine !== false) return; // online: stay out of the way
  const req = e.request;
  if (req.method !== "GET" || new URL(req.url).origin !== self.location.origin) return;
  e.respondWith(caches.open(CACHE).then((c) => c.match(key(req.url))).then((hit) => hit || Response.error()));
});
