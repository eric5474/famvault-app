// Service worker: caches the app shell so FamVault opens offline and installs as an app.
// Google and Microsoft API calls are never cached.
const CACHE = "famvault-shell-v20";
const SHELL = ["./", "index.html", "app.js", "core.js", "chat.js", "bio.js", "clouddrive.js", "crypto.js", "drive.js", "onedrive.js", "auth.js", "auth-callback.html", "auth-callback.js", "privacy.html", "importers.js", "csv.js", "native.js", "localdrive.js", "store-idb.js", "config.js", "styles.css",
  "manifest.webmanifest", "icon.svg", "icon-192.png", "icon-512.png", "vendor/qrcode.js", "vendor/jsQR.js"];
self.addEventListener("install", (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== location.origin || e.request.method !== "GET") return;
  e.respondWith(fetch(e.request).then((res) => {
    const copy = res.clone();
    if (res.ok) caches.open(CACHE).then((c) => c.put(e.request, copy));
    return res;
  }).catch(() => caches.match(e.request).then((r) => r || caches.match("index.html"))));
});
