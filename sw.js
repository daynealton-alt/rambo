const SHELL = "page plcicfadahgg", FILES = ["./", "onedrive.js", "manifest.webmanifest", "icon-180.png", "icon-192.png", "icon-512.png", "icon-mask.png"], base = new URL("./", location).pathname;
addEventListener("install", ev => ev.waitUntil(caches.open(SHELL).then(c => c.addAll(FILES.map(f => new Request(f, { cache: "no-cache" })))).then(() => skipWaiting())));
addEventListener("activate", ev => ev.waitUntil(caches.keys().then(all => Promise.all(all.filter(k => k.startsWith("page ") && k !== SHELL).map(k => caches.delete(k)))).then(() => clients.claim())));
addEventListener("fetch", ev => {
  const u = new URL(ev.request.url), what = u.origin === location.origin && u.pathname.startsWith(base) && !u.search ? u.pathname.slice(base.length) || "./" : "";
  if (ev.request.method !== "GET" || !FILES.includes(what)) return;
  ev.respondWith(caches.open(SHELL).then(c => c.match(what)).then(hit => hit || fetch(ev.request)));
});
let held = null, end = () => { };
const page_ = c => { try { const u = new URL(c.url); return c.type === "window" && c.frameType === "top-level" && u.origin === location.origin && (u.pathname === base || u.pathname === `${base}index.html`); } catch { return false; } };
async function beside_(who, cred, port, ms) {
  const all = (await clients.matchAll({ type: "window" })).filter(page_); let got = null;
  if (all.some(c => c.id === who.id) && typeof cred === "string") got = await new Promise(yes => { const its = all.filter(c => c.id !== who.id); let n = its.length; if (!n) return yes(null); setTimeout(() => yes(null), Math.min(3000, Math.max(400, +ms || 0))); for (const c of its) { const m = new MessageChannel(); m.port1.onmessage = e => { if (e.data) yes(e.data); else if (!--n) yes(null); }; c.postMessage({ beside: cred }, [m.port2]); } });
  port?.postMessage(got);
}
addEventListener("message", ev => {
  const x = ev.data?.lock; if (!x || !page_(ev.source)) return;
  if (x === "beside") return ev.waitUntil(beside_(ev.source, ev.data.cred, ev.ports[0], ev.data.ms));
  if (x === "?") ev.ports[0]?.postMessage(held);
  end(); if (x === "?") return;
  held = x; ev.waitUntil(new Promise(done => { const late = setTimeout(() => end(), 12e4); end = () => { held = null; clearTimeout(late); done(); }; }));
});
