const SHELL = "page nicndfjeljhl", FILES = ["./", "onedrive.js", "manifest.webmanifest", "icon-180.png", "icon-192.png", "icon-512.png", "icon-mask.png"], base = new URL("./", location).pathname;
addEventListener("install", ev => ev.waitUntil(caches.open(SHELL).then(c => c.addAll(FILES.map(f => new Request(f, { cache: "no-cache" })))).then(() => skipWaiting())));
addEventListener("activate", ev => ev.waitUntil(caches.keys().then(all => Promise.all(all.filter(k => k.startsWith("page ") && k !== SHELL).map(k => caches.delete(k)))).then(() => clients.claim())));
addEventListener("fetch", ev => {
  const u = new URL(ev.request.url), what = u.origin === location.origin && u.pathname.startsWith(base) && !u.search ? u.pathname.slice(base.length) || "./" : "";
  if (ev.request.method !== "GET" || !FILES.includes(what)) return;
  ev.respondWith(caches.open(SHELL).then(c => c.match(what)).then(hit => hit || fetch(ev.request)));
});
let held = null, end = () => { };
addEventListener("message", ev => {
  const x = ev.data?.lock; if (!x || !new URL(ev.source?.url || "about:blank").pathname.startsWith(base)) return;
  if (x === "?") ev.ports[0]?.postMessage(held);
  end(); if (x === "?") return;
  held = x; ev.waitUntil(new Promise(done => { const late = setTimeout(() => end(), 12e4); end = () => { held = null; clearTimeout(late); done(); }; }));
});
