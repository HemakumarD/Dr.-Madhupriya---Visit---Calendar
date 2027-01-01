// Offline support: network first, fall back to the cached copy when offline.
const CACHE = "acc-visits-v7";
const SHELL = ["./", "index.html", "manifest.webmanifest", "cloud.js", "firebase-config.js", "icon-192.png", "icon-512.png", "echarts.min.js", "gsap.min.js", "south-india-map.js"];
self.addEventListener("install", e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL))); self.skipWaiting(); });
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))));
  self.clients.claim();
});
self.addEventListener("fetch", e => {
  if (e.request.method !== "GET" || new URL(e.request.url).origin !== location.origin) return;
  e.respondWith(fetch(e.request).then(r => {
    if (r.ok) { const copy = r.clone(); caches.open(CACHE).then(c => c.put(e.request, copy)); }
    return r;
  }).catch(() => caches.match(e.request).then(hit => hit || caches.match("index.html"))));
});
