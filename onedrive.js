globalThis.LOCK = (() => {
  const OFFERS = "yes" === "yes", APP = "Rambo", READABLE = new Set(["lock", "asked", "phone", "pkce", "look", "letters", "view", "checkkey", "app"]), SHELL = /^(?:broker )?page /;
  const phone = matchMedia("(pointer: coarse)").matches, AWAY = phone ? 6e5 : 18e5, SLEPT = 15e4;
  const disk = (() => { try { return localStorage; } catch { return null; } })(), shelves = globalThis.caches, bytes = t => new TextEncoder().encode(t), text = b => new TextDecoder().decode(b), some = n => crypto.getRandomValues(new Uint8Array(n));
  const b64 = b => { let s = ""; for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode(...b.subarray(i, i + 8192)); return btoa(s); }, un64 = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  function stream(key, nonce, from, n) {
    const out = new Uint32Array(Math.ceil(n / 64) * 16), s = new Uint32Array(16), x = new Uint32Array(16); s.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]); s.set(new Uint32Array(key.slice().buffer), 4); s[12] = from; s.set(new Uint32Array(nonce.slice().buffer), 13);
    const q = (a, b, c, d) => { let y; x[a] += x[b]; y = x[d] ^ x[a]; x[d] = y << 16 | y >>> 16; x[c] += x[d]; y = x[b] ^ x[c]; x[b] = y << 12 | y >>> 20; x[a] += x[b]; y = x[d] ^ x[a]; x[d] = y << 8 | y >>> 24; x[c] += x[d]; y = x[b] ^ x[c]; x[b] = y << 7 | y >>> 25; };
    for (let b = 0; b < out.length; b += 16, s[12]++) { x.set(s); for (let r = 0; r < 10; r++) { q(0, 4, 8, 12); q(1, 5, 9, 13); q(2, 6, 10, 14); q(3, 7, 11, 15); q(0, 5, 10, 15); q(1, 6, 11, 12); q(2, 7, 8, 13); q(3, 4, 9, 14); } for (let i = 0; i < 16; i++) out[b + i] = x[i] + s[i]; }
    return new Uint8Array(out.buffer);
  }
  const mask = (key, nonce, b) => { const s = stream(key, nonce, 1, b.length); return b.map((x, i) => x ^ s[i]); };
  function mark(key, nonce, name, b) {
    const k = new DataView(stream(key, nonce, 0, 32).buffer), P = (1n << 130n) - 5n, up = n => n + 15 & ~15, m = new Uint8Array(up(name.length) + up(b.length) + 16), v = new DataView(m.buffer), two = (d, i) => d.getBigUint64(i, true) | d.getBigUint64(i + 8, true) << 64n;
    m.set(name); m.set(b, up(name.length)); v.setUint32(m.length - 16, name.length, true); v.setUint32(m.length - 8, b.length, true);
    const r = two(k, 0) & 0x0ffffffc0ffffffc0ffffffc0fffffffn; let h = 0n; for (let i = 0; i < m.length; i += 16) h = (h + two(v, i) + (1n << 128n)) * r % P; return h + two(k, 16) & (1n << 128n) - 1n;
  }
  function seal(key, name, words) { const n = some(12), b = mask(key, n, bytes(words)), t = mark(key, n, bytes(name), b), out = new Uint8Array(28 + b.length), v = new DataView(out.buffer); out.set(n); v.setBigUint64(12, BigInt.asUintN(64, t), true); v.setBigUint64(20, t >> 64n, true); out.set(b, 28); return b64(out); }
  function unseal(key, name, sealed) {
    try { const all = un64(sealed), n = all.slice(0, 12), b = all.slice(28), v = new DataView(all.buffer); return mark(key, n, bytes(name), b) === (v.getBigUint64(12, true) | v.getBigUint64(20, true) << 64n) ? text(mask(key, n, b)) : null; } catch { return null; }
  }
  const made = async (from, salt, what) => new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: bytes(`lock 1 ${what}`) }, from instanceof CryptoKey ? from : await crypto.subtle.importKey("raw", from, "HKDF", false, ["deriveBits"]), 256));
  const large = (way, name, iv, b) => crypto.subtle[way]({ name: "AES-GCM", iv, additionalData: bytes(name) }, key.files, b);
  let key = null, rec = null; const opened = new Map(); const HERE_ = new URL("./", location).href; try { const t = disk?.getItem("lock"); if (t) { rec = {}; rec = JSON.parse(t); if (rec.here !== HERE_) rec = null; } } catch { }
  const words = {
    getItem(n) { const s = READABLE.has(n) ? null : disk.getItem(`lock:${n}`); if (s === null) return disk.getItem(n); if (opened.get(n)?.[0] !== s) opened.set(n, [s, unseal(key.words, n, s)]); return opened.get(n)[1]; },
    setItem(n, x) { if (READABLE.has(n)) return disk.setItem(n, x); const s = seal(key.words, n, String(x)); disk.setItem(`lock:${n}`, s); opened.set(n, [s, String(x)]); disk.removeItem(n); },
    removeItem(n) { disk.removeItem(n); if (!READABLE.has(n)) { disk.removeItem(`lock:${n}`); opened.delete(n); } },
  };
  const whole = k => new Request(k).url, shelf = name => ({
    async put(k, r) { const iv = some(12), b = await large("encrypt", `${name} ${whole(k)}`, iv, await r.arrayBuffer()); await (await shelves.open(`lock ${name}`)).put(k, new Response(new Blob([iv, b]), { headers: r.headers })); },
    async match(k) { const r = await shelves.has(`lock ${name}`) && await (await shelves.open(`lock ${name}`)).match(k); if (!r) return await shelves.has(name) ? (await shelves.open(name)).match(k) : undefined; const b = await r.arrayBuffer(); try { return new Response(await large("decrypt", `${name} ${whole(k)}`, new Uint8Array(b, 0, 12), new Uint8Array(b, 12)), { headers: r.headers }); } catch { return undefined; } },
    async delete(k) { let was = false; for (const n of [name, `lock ${name}`]) if (await shelves.has(n)) was = await (await shelves.open(n)).delete(k) || was; return was; },
  });
  const stores = { open: async name => shelf(name), has: async name => await shelves.has(`lock ${name}`) || shelves.has(name), delete: async name => (await Promise.all([name, `lock ${name}`].map(n => shelves.delete(n)))).some(Boolean) };
  const lay = on => { for (const [n, x] of [["localStorage", on ? words : disk], ["caches", on && shelves ? stores : shelves]]) Object.defineProperty(globalThis, n, { configurable: true, enumerable: true, value: x }); };
  const which = o => o?.tap?.tap || o?.uid || o?.id || JSON.stringify(o), join = (a, b) => { try { const x = JSON.parse(a), y = JSON.parse(b); if (Array.isArray(x) && Array.isArray(y)) return JSON.stringify([...x.filter(p => !y.some(o => which(o) === which(p))), ...y]); if (x && y && typeof x === "object" && typeof y === "object") return JSON.stringify({ ...x, ...y }); } catch { } return b; };
  function wordsIn() { for (const n of Object.keys(disk)) if (!READABLE.has(n) && !n.startsWith("lock:")) { const x = disk.getItem(n), was = words.getItem(n); words.setItem(n, was === null || disk.getItem(`lock:${n}`) === null ? x : n === "ms" ? was : join(was, x)); } }
  function wordsOut() { for (const s of Object.keys(disk)) if (s.startsWith("lock:")) { const n = s.slice(5), x = unseal(key.words, n, disk.getItem(s)), y = disk.getItem(n); if (x !== null) disk.setItem(n, y === null ? x : join(x, y)); disk.removeItem(s); } opened.clear(); }
  async function shelvesTo(sealed) {
    for (const n of await shelves?.keys() ?? []) { const was = n.startsWith("lock "), name = was ? n.slice(5) : n; if (was === sealed || SHELL.test(n)) continue; const a = await shelves.open(n), to = sealed ? shelf(name) : await shelves.open(name); for (const q of await a.keys()) { const r = await (was ? shelf(name) : a).match(q); if (r) await to.put(q, r); await a.delete(q); } if (!(await a.keys()).length) await shelves.delete(n); }
  }
  const asked = salt => ({ prf: { eval: { first: un64(salt) } } }), given = k => { const x = k.getClientExtensionResults().prf?.results?.first; return x ? new Uint8Array(x) : null; }, unknown = cred => { try { PublicKeyCredential.signalUnknownCredential({ rpId: location.hostname, credentialId: cred }).catch(() => { }); } catch { } };
  let stop = null, since = 0; const touch = r => { stop = new AbortController(); since = Date.now(); return navigator.credentials.get({ signal: stop.signal, publicKey: { challenge: some(32), rpId: location.hostname, allowCredentials: [{ type: "public-key", id: un64(r.cred), transports: ["internal"] }], userVerification: "required", timeout: 3e5, extensions: asked(r.salt) } }); };
  const own = put => new Promise((yes, no) => { const o = indexedDB.open("lock", 1); o.onupgradeneeded = () => o.result.createObjectStore("key"); o.onerror = () => no(o.error); o.onsuccess = () => { const t = o.result.transaction("key", put ? "readwrite" : "readonly"), s = t.objectStore("key"), r = put ? s.put(put, "door") : s.get("door"); t.oncomplete = () => { o.result.close(); yes(r.result); }; t.onerror = t.onabort = () => { o.result.close(); no(t.error); }; }; });
  const number = async g => !rec.own ? given(g) : new Uint8Array(g.response.authenticatorData)[32] & 4 ? own() : null;
  const print = async raw => b64(new Uint8Array(await crypto.subtle.digest("SHA-256", raw))), opens = async (from, what) => { const x = from && unseal(await made(from, un64(rec.salt), what), what, rec[what] || ""); return x && un64(x); };
  async function take(raw) { if (!raw || await print(raw) !== rec.is) throw new Error("not this key"); key ??= { raw, words: await made(raw, new Uint8Array(32), "words"), files: await crypto.subtle.importKey("raw", await made(raw, new Uint8Array(32), "files"), "AES-GCM", false, ["encrypt", "decrypt"]) }; }
  const ends = r => { if (r.own) indexedDB.deleteDatabase("lock"); if (r.cred) unknown(r.cred); };
  const spare_ = async (raw, me, salt) => seal(await made(bytes(me), un64(salt), "spare"), "spare", b64(raw));
  let account = async () => "", busy = "", told = "", able = null, n_ = 0; const redraw = () => { n_++; try { TOOLS.settings.show(); } catch { } }; globalThis.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable?.().then(x => { able = x; redraw(); }).catch(() => { });
  async function on() {
    if (busy || rec) return; busy = phone ? "One moment\u2026" : "If Chrome asks, press Allow. If it names Google, press \u201cSave another way\u201d, then Windows Hello."; told = ""; redraw(); let cred = "";
    try {
      if (!phone && globalThis.IdleDetector) await Promise.race([IdleDetector.requestPermission().catch(() => { }), new Promise(r => setTimeout(r, 2e4))]);
      const me = await account().catch(() => ""); if (!me) throw new Error("It needs a connection once. Please try again.");
      const salt = b64(some(32)), raw = some(32), k = await navigator.credentials.create({ publicKey: { rp: { id: location.hostname, name: APP }, user: { id: some(16), name: `Opens ${APP}`, displayName: `Opens ${APP}` }, challenge: some(32), pubKeyCredParams: [-7, -257].map(alg => ({ type: "public-key", alg })), authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "required", userVerification: "required" }, attestation: "none", timeout: 3e5, extensions: asked(salt) } });
      cred = k.id; const r = { cred, salt, is: await print(raw), here: HERE_ }; let from = given(k) || given(await touch(r)); if (!from) { r.own = 1; await own(from = await crypto.subtle.importKey("raw", some(32), "HKDF", false, ["deriveBits"])); }
      r.finger = seal(await made(from, un64(salt), "finger"), "finger", b64(raw)); r.spare = await spare_(raw, me, salt); rec = r; await take(raw); disk.setItem("lock", JSON.stringify(r)); lay(true); wordsIn(); watch(); await shelvesTo(true);
    } catch (ev) { if (!disk.getItem("lock")) { rec = key = null; if (cred) unknown(cred); } told = ev?.name === "Error" ? ev.message : ["NotAllowedError", "AbortError"].includes(ev?.name) ? "" : `This ${phone ? "phone" : "computer"} can\u2019t do that.`; } finally { busy = ""; redraw(); }
  }
  async function free() { const r = rec; await shelvesTo(false); wordsOut(); lay(false); rec = null; await shelvesTo(false); disk.removeItem("lock"); key = null; ends(r); }
  async function off() { if (busy || !rec || !key) return; busy = "One moment\u2026"; told = ""; redraw(); try { if (await opens(await number(await touch(rec)), "finger")) await free(); } catch { } finally { busy = ""; redraw(); } }
  const ARCS = ["M20 33a28 28 0 0 1 48 0", "M16 52a28 28 0 0 1 3-13M69 39a28 28 0 0 1 3 13c0 7-1 12-3 17", "M27 63c1-4 1-7 1-11a16 16 0 0 1 32 0c0 9-1 16-4 23", "M36 73c3-7 4-13 4-21a4 4 0 0 1 8 0c0 9-1 17-4 24"], OPENS = `Your finger${phone ? " or your face" : ", your face or your PIN"} opens it.`, AGAIN = "That didn\u2019t open it. Try once more.", MOMENT = "One moment\u2026", TOUCH = ["Touch to open", () => knock(true)], INSTEAD = ["Sign in with Microsoft instead", () => microsoft()];
  let box = null; const root_ = document.documentElement, node = (tag, cls, ...its) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...its); return e; };
  function cover() {
    if (box) return; const svg = t => document.createElementNS("http://www.w3.org/2000/svg", t), s = svg("svg"); s.setAttribute("viewBox", "0 0 88 88"); s.setAttribute("aria-hidden", "true"); for (const d of ARCS) { const p = svg("path"); p.setAttribute("d", d); s.append(p); }
    box = node("dialog", "", node("i", "lk-ring", s), node("div", "lk-say")); box.id = "lock"; box.autofocus = true; box.tabIndex = -1; box.setAttribute("aria-label", "Locked"); if (waits) box.setAttribute("closedby", "none"); box.addEventListener("cancel", ev => ev.preventDefault()); box.addEventListener("close", () => { if (box?.isConnected) box.showModal(); }); box.addEventListener("keydown", ev => { ev.stopPropagation(); if (ev.key === "Enter" && ev.target === box) box.querySelector("button")?.click(); }); root_.append(box); root_.classList.add("lk-shut"); box.showModal();
  }
  function uncover() { if (!box) return; const b = box; box = null; b.close(); b.remove(); root_.classList.remove("lk-shut"); }
  const says = (t, ...ways) => { const same = [t, ...ways.map(w => w[0])].join("|"); if (box && box.said !== same) { box.said = same;
    box.lastChild.replaceChildren(node("h1", "", ...t.split(/(?<=\.) /).flatMap((s, i) => i ? [" ", node("span", "", s)] : [node("span", "", s)])), ...ways.map(([w, does], i) => { const b = node("button", i ? "lk-way" : "lk-open", w); b.type = "button"; b.onclick = does; return b; })); box.focus(); } };
  const sight = Object.getOwnPropertyDescriptor(Document.prototype, "visibilityState").get, seen = () => sight.call(document) === "visible", TITLE = "Where we stand";
  let shut = false, left = Date.now(), beat = 0, late = 0, soon = 0, touched = 0, watched = false, title = "", place = "", pin = null;
  const strip = () => { if (location.hash) history.replaceState(history.state, "", location.pathname + location.search); }, bare = () => { place = location.hash; strip(); }, back = () => { if (place) history.replaceState(history.state, "", place); place = ""; };
  function lockUp() {
    if (shut || !key) return; shut = true; tired = 0; cover(); says(OPENS, TOUCH, INSTEAD); for (const [n, x] of [["hidden", true], ["visibilityState", "hidden"]]) Object.defineProperty(document, n, { configurable: true, value: x });
    bare(); title = document.title; const still = () => { strip(); if (document.title !== TITLE) { title = document.title; document.title = TITLE; } }; still(); pin = new MutationObserver(still); pin.observe(document.querySelector("title"), { childList: true, characterData: true, subtree: true });
  }
  function unlock() { if (shut) { shut = false; pin.disconnect(); document.title = title; back(); delete document.hidden; delete document.visibilityState; } uncover(); dispatchEvent(new Event("visibilitychange")); }
  function watch() {
    if (watched) return; watched = true; beat = Date.now(); talk();
    if (phone) {
      addEventListener("pointerup", () => { touched = Date.now(); }, true); addEventListener("blur", () => { if (!key || shut || Date.now() - touched < 1500) return; cover(); clearTimeout(soon); soon = setTimeout(() => { if (key && !shut && seen()) uncover(); }, 1500); }); addEventListener("focus", () => { if (key && !shut && seen()) uncover(); }); return;
    }
    setInterval(() => { const t = Date.now(), slept = t - beat > SLEPT; beat = t; if (slept) { lockUp(); knock(); } }, 15e3); document.addEventListener("freeze", () => { beat = Infinity; }); document.addEventListener("resume", () => { beat = Date.now(); });
    const quiet = e => { for (const f of e.querySelectorAll?.("form,input,textarea") ?? []) f.autocomplete = "off"; if ("autocomplete" in e) e.autocomplete = "off"; }; quiet(document); new MutationObserver(all => { if (key) for (const m of all) m.addedNodes.forEach(quiet); }).observe(document.body, { childList: true, subtree: true });
    if (globalThis.IdleDetector) navigator.permissions.query({ name: "idle-detection" }).then(async p => { if (p.state !== "granted") return; const d = new IdleDetector(); d.onchange = () => { d.screenState === "locked" ? lockUp() : knock(); }; await d.start({ threshold: 6e4 }); }).catch(() => { });
  }
  addEventListener("visibilitychange", ev => {
    if (!ev.isTrusted || !rec) return; if (!seen()) { left = Date.now(); if (key && !shut) { if (phone) cover(); late = setTimeout(lockUp, AWAY); } return; }
    clearTimeout(late); if (key && !shut && (Math.abs(Date.now() - left) >= AWAY || !phone && Date.now() - beat > SLEPT)) lockUp(); if (key && !shut) return uncover(); ev.stopImmediatePropagation(); if (Date.now() - tired > 1e4) tired = 0; knock();
  }, true);
  for (const n of ["popstate", "hashchange"]) addEventListener(n, ev => { if (shut || waits) { ev.stopImmediatePropagation(); strip(); } }, true);
  addEventListener("focus", () => knock()); addEventListener("pageshow", ev => { if (ev.persisted && box && (shut || waits)) { tired = 0; says(OPENS, TOUCH, INSTEAD); knock(); } });
  let line = false;
  const OURS = `${HERE_}sw.js`, helper = () => { const h = navigator.serviceWorker?.controller; return h?.scriptURL === OURS ? h : null; };
  function talk() { if (line || !navigator.serviceWorker) return; line = true; navigator.serviceWorker.addEventListener("message", ({ data: d, source: s, ports }) => { if (d?.beside && s?.scriptURL === OURS && helper()) ports[0]?.postMessage(d.beside === rec?.cred && key && !shut ? key.raw : null); }); navigator.serviceWorker.startMessages?.(); }
  const beside = ms => new Promise(yes => { talk(); const h = helper(); if (!h) return yes(null); const c = new MessageChannel(), t = setTimeout(() => yes(null), ms + 800); c.port1.onmessage = ev => { clearTimeout(t); yes(ev.data || null); }; h.postMessage({ lock: "beside", cred: rec.cred, ms }, [c.port2]); });
  function carry() { if (!key || !rec || !helper()) return; helper().postMessage({ lock: key.raw }); try { sessionStorage.setItem("lock", Date.now()); } catch { } }
  async function carried() { let t = 0; try { t = +sessionStorage.getItem("lock"); sessionStorage.removeItem("lock"); } catch { } if (!t || Date.now() - t > 12e4 || !helper()) return null; return new Promise(yes => { const c = new MessageChannel(); c.port1.onmessage = ev => yes(ev.data); setTimeout(() => yes(null), 1500); helper().postMessage({ lock: "?" }, [c.port2]); }); }
  let make_ = null, waits = false, asking = false, tired = 0, newer = false, at = 0, note = ""; const parsed = new Promise(yes => { document.readyState === "loading" ? addEventListener("DOMContentLoaded", yes, { once: true }) : yes(); });
  async function knock(his = false) {
    if (asking && his && Date.now() - since > 1500) { stop?.abort(); await new Promise(r => setTimeout(r, 60)); }
    if (asking || !box?.querySelector(".lk-open") || !shut && !waits || !his && (tired || !seen() || !document.hasFocus())) return; asking = true;
    try { await take(await beside(120) || await opens(await number(await touch(rec)), "finger")); says(MOMENT); await enter(); }
    catch (ev) { tired = Date.now(); if (ev?.name !== "AbortError") says(!his && Date.now() - since < 400 ? OPENS : AGAIN, TOUCH, INSTEAD); } finally { asking = false; }
  }
  async function enter() { if (!waits) return unlock(); if (newer) { back(); carry(); return location.reload(); } lay(true); wordsIn(); await begin(); watch(); await shelvesTo(true); }
  async function begin() { await parsed; waits = false; at = performance.now(); const held = document.getElementById("lock-held"); back(); globalThis.SOURCE = make_(); held.remove(); document.body.append(held.content); uncover(); }
  async function microsoft() {
    if (navigator.onLine === false) return says("There\u2019s no connection. Your finger works without one.", TOUCH, INSTEAD); says(MOMENT); try { await (waits ? make_(true) : SOURCE).signIn(false, true); } catch { says(AGAIN, TOUCH, INSTEAD); }
  }
  async function home() {
    let p = null; try { p = JSON.parse(disk.getItem("pkce"))?.[new URLSearchParams(location.search).get("state")]; } catch { } if (!p?.lock) return false;
    const door = make_(true); if (!await door.home().catch(() => false)) { says(door.why() || AGAIN, TOUCH, INSTEAD); return true; }
    const raw = await opens(bytes(door.sub()), "spare").catch(() => null), in_ = disk.getItem("ms"); if (raw) { await take(raw); await free(); note = "Microsoft let you in. The finger is off now."; await begin(); return true; }
    disk.removeItem("ms"); const other = () => says("This sign-in doesn\u2019t open what was still on this device.", ["Take another account", microsoft], ["Start without it", () => says("Answers that hadn\u2019t gone out yet are lost then. Sure?", ["No, go back", other], ["Yes, start without it", async () => { says(MOMENT); for (const n of Object.keys(disk)) if (n.startsWith("lock:")) disk.removeItem(n); for (const n of await shelves?.keys() ?? []) if (n.startsWith("lock ")) await shelves.delete(n); disk.removeItem("lock"); disk.setItem("ms", in_); ends(rec); rec = null; await begin(); }])]); other(); return true;
  }
  async function start() { bare(); cover(); if (await home()) return; asking = true; const by = await carried() || await beside(120), done = by && await take(by).then(enter).then(() => true, () => false); asking = false; if (!done) { says(OPENS, TOUCH, INSTEAD); knock(); } }
  addEventListener("storage", async ev => {
    if (!ev.isTrusted || ev.storageArea !== disk || !ev.key) return; if (ev.key.startsWith("lock:")) { ev.stopImmediatePropagation(); if (key) dispatchEvent(new StorageEvent("storage", { key: ev.key.slice(5) })); return; }
    if (ev.key !== "lock") return void (rec && !key && ev.stopImmediatePropagation()); ev.stopImmediatePropagation(); let now = null; try { now = JSON.parse(ev.newValue); } catch { }
    if (now && now.cred === rec?.cred) rec = now;
    else if (waits) { back(); location.reload(); }
    else if (now && !rec) { try { rec = now; await take(await beside(1500)); lay(true); wordsIn(); watch(); redraw(); } catch { location.reload(); } }
    else if (!now && key) { wordsOut(); lay(false); unlock(); rec = key = null; redraw(); }
  }, true);
  const had = !!helper(); navigator.serviceWorker?.addEventListener("controllerchange", () => { if (!had || !waits) return; if (asking) newer = true; else { back(); location.reload(); } });
  return {
    first(make) { if (!rec || globalThis.top !== globalThis.self) return make(); make_ = make; waits = true; },
    hold() { if (waits) { document.write('<template id="lock-held">'); start(); } },
    who(f) { account = f; }, carry, on, off, get at() { return at; }, get shut() { return shut; }, get note() { const t = note; note = ""; return t; },
    async spare(me) { if (rec && key && me) { rec.spare = await spare_(key.raw, me, rec.salt); disk.setItem("lock", JSON.stringify(rec)); } },
    get offers() { return OFFERS && !rec && !busy && able !== false && !disk?.getItem("asked"); },
    offer() {
      if (!this.offers || !able || box) return false; const it = phone ? "phone" : "computer", over = () => { try { disk.setItem("asked", "1"); } catch { } }, small = t => box.lastChild.querySelector("h1").after(node("p", "lk-small", t)), end = () => uncover();
      cover(); says(`Lock this app with your finger${phone ? " or your face" : ", your face or your PIN"}?`, ["Yes, lock it", async () => {
        if (busy) return; over(); const going = on(); says(busy || MOMENT); await going; if (!box) return;
        if (rec) { says(rec.own ? "It\u2019s on." : "It\u2019s locked now.", ["Good", end]); small(rec.own ? `On this ${it} it only covers the screen.` : "Finger doesn\u2019t work? Sign in with Microsoft. That always lets you in."); }
        else { says("It isn\u2019t on.", ["Go on without it", end]); small(told || "Nothing has changed. You can switch it on later, in Settings."); }
      }], ["Not now", () => { over(); end(); }]); small(`Then nobody else gets in on this ${it}, also when it\u2019s lost. Finger doesn\u2019t work? You sign in with Microsoft. You can\u2019t lock yourself out.`); return true;
    },
    get state() { return [rec ? rec.own ? "door" : "on" : "off", !!busy, told, able, n_].join("|"); },
    setting(flip, row) {
      const when = `Asked when it opens, and after ${AWAY / 6e4} minutes away${phone ? "" : " or sleep"}.`, small = busy || told || (able === false && !rec ? phone ? "Set a screen lock on your phone first." : "Set up Windows Hello first." : rec?.own ? "On this device it only covers the screen." : rec ? when : `Nobody else gets in on this ${phone ? "phone" : "computer"}. ${when}`);
      if (able === false && !rec) return row("Finger or face when it opens", small); const it = flip("Finger or face when it opens", small, !!(rec || busy), x => x ? on() : off()); if (rec || busy) return it;
      const no = row("The finger doesn\u2019t stop", "-"), both = new DocumentFragment(); no.querySelector("small").replaceChildren(...["A thief at your open laptop.", "A program on your computer.", "Somebody with your Microsoft sign-in."].map(t => node("span", "lk-no", t))); both.append(no, it); return both;
    },
    async forget() { if (!rec || !key) return; for (const n of await shelves?.keys() ?? []) if (n.startsWith("lock ")) await shelves.delete(n); await free(); },
  };
})();
globalThis.SOURCE = LOCK.first(only => {
  const SEAL = (() => {
    const KIND = { name: "ECDSA", namedCurve: "P-256" }, WAY = { name: "ECDSA", hash: "SHA-256" }, WHAT = "desk tap 1\n", SIGNS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const bytes = text => new TextEncoder().encode(text), hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join(""), b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const un64 = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
    const box = (how, work) => new Promise((yes, no) => {
      const open = indexedDB.open("seal", 1); open.onupgradeneeded = () => open.result.createObjectStore("device"); open.onerror = () => no(open.error);
      open.onsuccess = () => { const db = open.result, go = db.transaction("device", how), asked = work(go.objectStore("device")); go.oncomplete = () => { db.close(); yes(asked.result); }; go.onerror = go.onabort = () => { db.close(); no(go.error); }; };
    });
    let one = null;
    const mine = was => one ??= (async () => {
      const there = await box("readonly", s => s.get("me")); if (there) return there;
      const pair = await crypto.subtle.generateKey(KIND, false, ["sign", "verify"]);
      const me = { id: was || hex(crypto.getRandomValues(new Uint8Array(4))), pub: b64(await crypto.subtle.exportKey("raw", pair.publicKey)), key: pair.privateKey, made: new Date().toISOString() };
      await box("readwrite", s => { const look = s.get("me"); look.onsuccess = () => { if (!look.result) s.put(me, "me"); }; return look; });
      return box("readonly", s => s.get("me"));
    })().catch(e => { one = null; throw e; });
    async function sign(tap) {
      const me = await mine(), line = JSON.stringify({ ...tap, key: me.pub });
      return `${line.slice(0, -1)},"sig":"${b64(await crypto.subtle.sign(WAY, me.key, bytes(WHAT + line)))}"}`;
    }
    async function number() {
      const me = await mine(), h = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes(`desk device 1\n${me.id}\n${me.pub}`)));
      let x = 0n; for (const b of h.slice(0, 8)) x = x << 8n | BigInt(b); x >>= 4n;
      const s = Array.from({ length: 12 }, (_, k) => SIGNS[Number(x >> BigInt(5 * (11 - k)) & 31n)]).join(""); return `${s.slice(0, 4)}-${s.slice(4, 8)}-${s.slice(8)}`;
    }
    let gcm = null;
    const atKey = () => gcm ??= (async () => {
      const there = await box("readonly", s => s.get("atrest")); if (there) return there;
      const k = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      await box("readwrite", s => { const look = s.get("atrest"); look.onsuccess = () => { if (!look.result) s.put(k, "atrest"); }; return look; });
      return box("readonly", s => s.get("atrest"));
    })().catch(e => { gcm = null; throw e; });
    async function wrap(obj) {
      const k = await atKey(), iv = crypto.getRandomValues(new Uint8Array(12)), b = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, bytes(JSON.stringify(obj))));
      const out = new Uint8Array(12 + b.length); out.set(iv); out.set(b, 12); return b64(out);
    }
    async function unwrap(s) {
      const k = await atKey(), all = Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
      return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: all.slice(0, 12) }, k, all.slice(12))));
    }
    async function fits(pub, text, sig) { try { return await crypto.subtle.verify(WAY, await crypto.subtle.importKey("raw", un64(pub), KIND, false, ["verify"]), un64(sig), text); } catch { return false; } }
    return { mine, sign, number, wrap, unwrap, fits };
  })();
  const CLIENT = "121d92d6-16e4-41c1-a178-e0998a2a33e7", TENANT = "9c1c6d8e-eaa3-4612-82eb-af0b0503d7a7", LOGIN = "https://login.microsoftonline.com", GRAPH = "https://graph.microsoft.com";
  const OAUTH = `${LOGIN}/${TENANT}/oauth2/v2.0`, FOLDER = `${GRAPH}/v1.0/me/drive/special/approot`, SCOPE = `openid profile offline_access ${GRAPH}/Files.ReadWrite.AppFolder`;
  if (globalThis.top !== globalThis.self) { const e = document.createElement("body"); e.textContent = "Open this page by itself, not inside another one."; document.documentElement.append(e); globalThis.stop?.(); throw new Error("inside another page"); }
  const HERE = new URL("./", location).href;
  const read = (n, box = localStorage) => { try { return JSON.parse(box.getItem(n)); } catch { return null; } };
  const write = (n, x, box = localStorage) => { try { x == null ? box.removeItem(n) : box.setItem(n, JSON.stringify(x)); } catch { } };
  const code64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), sha = text => crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  const random = () => code64(crypto.getRandomValues(new Uint8Array(32))), hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
  let trouble = "", asking = null, life = 0, account_ = "";
  const out = () => ({ signIn: true, trouble });
  const begun = () => Object.fromEntries(Object.entries(read("pkce") || {}).filter(([, p]) => Date.now() - p.t < 36e5));
  async function signIn(quiet = false, lock = false) {
    const state = random(), p = { verifier: random(), nonce: random(), hash: location.hash, quiet, lock, t: Date.now() }, was = read("ms");
    write("pkce", { ...begun(), [state]: p }); if (quiet) write("asleep", Date.now(), sessionStorage);
    if (!lock) LOCK.carry();
    location.assign(`${OAUTH}/authorize?` + new URLSearchParams({ client_id: CLIENT, response_type: "code", response_mode: "query", redirect_uri: HERE, scope: SCOPE, state, nonce: p.nonce, code_challenge: code64(await sha(p.verifier)), code_challenge_method: "S256", ...(was?.who ? { login_hint: was.who } : {}), ...(quiet ? { prompt: "none" } : lock || read("phone")?.out ? { prompt: "login" } : {}) }));
    return new Promise(() => { });
  }
  async function tokens(form) {
    const r = await fetch(`${OAUTH}/token`, { method: "POST", body: new URLSearchParams({ client_id: CLIENT, scope: SCOPE, ...form }) }), x = await r.json().catch(() => ({}));
    if (r.status >= 500 || r.status === 429) throw r.status;
    return x;
  }
  const SECRET = ["access", "refresh"];
  async function sealMs(rec) { try { const box = await SEAL.wrap(Object.fromEntries(SECRET.map(k => [k, rec[k]]))), out = { ...rec, box }; for (const k of SECRET) delete out[k]; return out; } catch { return rec; } }
  async function sealOld() { const t = read("ms"); if (!t || t.box || !t.refresh) return; const s = await sealMs(t), is = read("ms"); if (s.box && is && !is.box && is.refresh === t.refresh) write("ms", s); }
  async function openMs(rec) { if (!rec || !rec.box) return rec; try { return { ...rec, ...await SEAL.unwrap(rec.box) }; } catch { return { ...rec, access: undefined, refresh: undefined }; } }
  async function keep(x, born) {
    const id = x.id_token ? JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(x.id_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0)))) : null, was = read("ms"), had = was ? await openMs(was) : null;
    const rec = await sealMs({ access: x.access_token, until: Date.now() + x.expires_in * 1000, refresh: x.refresh_token || had?.refresh, born, who: id?.preferred_username || was?.who || "", own: id ? id.tid === "9188040d-6c67-4c5b-b112-36a304b66dad" : !!was?.own }); if (was && !read("ms")) throw out(); write("ms", rec); if (id?.sub) account_ = id.sub; const p = read("phone"); if (p?.out) { delete p.out; write("phone", p); }
    return id;
  }
  async function home() {
    const q = new URLSearchParams(location.search), state = q.get("state") || "", all = begun(), p = Object.hasOwn(all, state) ? all[state] : null;
    if (!q.get("code") && !q.get("error")) return;
    history.replaceState(null, "", location.pathname + (p?.hash || ""));
    if (!p) return;
    delete all[state]; write("pkce", all);
    if (q.get("error")) { if (p.quiet) write("asleep", Date.now(), sessionStorage); else trouble = said(q.get("error"), q.get("error_description")); return; }
    const x = await tokens({ grant_type: "authorization_code", code: q.get("code"), redirect_uri: HERE, code_verifier: p.verifier });
    if (!x.access_token) { trouble = said(x.error, x.error_description); return; }
    const id = await keep(x, Date.now()), late = p.lock && id?.iat - id?.auth_time > 600;
    if (id?.nonce !== p.nonce || late) { write("ms", null); trouble = late ? "Microsoft didn\u2019t ask for your password. Try once more." : "That sign-in doesn't belong to this page. Please try again."; return; }
    return true;
  }
  async function back() {
    if (!await home()) return; await LOCK.spare(account_);
    dropLast(); navigator.storage?.persist?.(); if (!me().said) { write("phone", { ...me(), said: true }); add({ do: "hello", tap: `hello-${me().id}` }); }
  }
  const said = (code, text) => `Microsoft said no: ${(/AADSTS\d+/.exec(text || "") || [code])[0]}.${code === "access_denied" ? " Tap Sign in, then Accept." : " Tell the CEO chat this number."}`;
  async function token(fresh) {
    const t = read("ms");
    if (!t) throw out();
    const open = await openMs(t);
    if (!fresh && Date.now() < t.until - 120000) return open.access;
    const x = await (asking ??= tokens({ grant_type: "refresh_token", refresh_token: open.refresh }).finally(() => { asking = null; }));
    const is = read("ms"); if (!is) throw out();
    const now_ = await openMs(is);
    if (now_.refresh !== open.refresh) return now_.access;
    if (x.access_token) { await keep(x, t.born); return x.access_token; }
    if (document.visibilityState === "visible" && Date.now() - (read("asleep", sessionStorage) || 0) > 6e5) return signIn(true);
    dropLast(); globalThis.caches?.has("cards").then(there => there && caches.open("cards").then(c => { c.delete("day.json"); c.delete("plans.json"); })).catch(() => { }); throw out();
  }
  LOCK.who(async () => { if (!account_) await token(true); return account_; });
  if (only) return { signIn, home, why: () => trouble, sub: () => account_ };
  const DESK = "BMlGJL6Es6IQCV_W1l4_pjnjqaoLn3SVcbd4zqnM9eG96Nd9rbDnfvM4ZxrO89zXfvAm8qdmY5G4-DW-D8cPlgA".split(" ").filter(k => /^[\w-]{87}$/.test(k)), SAYS_NO = "I can\u2019t be sure this is from your computer.", odd = new Map(), calm = new Map(), LATE = 6e5, SCARE = 3e4; let owed = null, listN = 0, bad_ = 0, good_ = 0, wrong_ = 0;
  const doubt = (name, kind, more) => Object.assign(new Error("not sure"), { unsure: name, kind, ...more }), UTF = new TextEncoder(), join_ = (a, b) => { const x = new Uint8Array(a.length + b.length); x.set(a); x.set(b, a.length); return x; };
  const right = async (what, sig) => { for (const k of DESK) if (await SEAL.fits(k, what, sig)) return true; return false; };
  async function ours(name, text) {
    if (!DESK.length) return JSON.parse(text);
    const m = /,"sig":"([\w-]{86})"\}$/.exec(text), body = m ? `${text.slice(0, m.index)}}` : ""; let x = null; try { JSON.parse(text); } catch { throw doubt(name, "half"); } if (m && await right(UTF.encode(`desk file 1\n${name}\n${body}`), m[1])) try { x = JSON.parse(body); } catch { }
    const by = x?.sure; if (!by || by.f !== name || !Number.isSafeInteger(by.n)) throw doubt(name, "wrong");
    if (!name.includes("/")) { const seen = read("sure") || {}; if (by.n < (seen[name] || 0)) { delete x.sure; throw doubt(name, "old", { x, n: by.n }); } if (by.n !== seen[name]) write("sure", { ...seen, [name]: by.n }); }
    if (name === "now.json") listN = by.n; if (by.now && by.now > listN) owed = owed && listN < owed.n ? owed : { n: by.now, t: Date.now() }; delete x.sure; return x;
  }
  const sureBin = async (name, b) => { if (!DESK.length) return b; const n = b.length - 68; return n > 0 && String.fromCharCode(...b.subarray(n, n + 4)) === "SURE" && await right(join_(UTF.encode(`desk file 1\n${name}\n`), b.subarray(0, n)), code64(b.subarray(n + 4))) ? b.slice(0, n) : null; };
  const late_ = () => !!owed && listN < owed.n && Date.now() - owed.t > LATE, seenN = () => (read("sure") || {})["now.json"] || 0;
  const since_ = () => !now || odd.has("now.json") ? 0 : DESK.length && listN < seenN() || late_() ? Date.parse(now.made) || 0 : bad_ && Date.now() - bad_ > LATE ? good_ || Date.parse(now.made) || 0 : 0;
  const NAMES = { "cards.json": "the lender cards", "rates.json": "the rates", "day.json": "your day", "plans.json": "the plans", "desk.json": "part of this page", "money.json": "your books", "rules.json": "your rules", "calendar.json": "your calendar" };
  const doubts = () => { const say = (f, its) => its.length ? f(its.length > 1 ? `${its.slice(0, -1).join(", ")} and ${its.at(-1)}` : its[0]) : "", of = its => its.filter(n => NAMES[n]).map(n => NAMES[n]); return say(w => `${SAYS_NO.slice(0, -1)}, so I leave it out: ${w}. ${WHOM}`, of([...odd.keys()])) || say(w => `Not updated for a while: ${w}.`, of([...calm].filter(([, t]) => Date.now() - t > LATE).map(([n]) => n))); }, WHOM = "Tell the CEO chat.";
  const file_ = async (name, d) => { try { const x = await ours(name, await d.text()); odd.delete(name); return x; } catch (e) { if (name === "now.json" || e?.kind !== "wrong") throw e; odd.set(name, 1); throw e; } }, little_ = (name, d) => file_(name, d).catch(e => { if (e?.unsure) return null; throw e; });
  if (read("ms") && read("near")) { const l = document.createElement("link"); l.rel = "preconnect"; l.crossOrigin = "anonymous"; l.href = read("near"); document.head.append(l); }
  async function graph(path, how = {}, again = false) {
    const r = await fetch(FOLDER + path, { ...how, cache: "no-store", headers: { ...how.headers, Authorization: `Bearer ${await token(again)}` } });
    if (r.status === 401 && !again) return graph(path, how, true);
    if (r.status === 401) throw out();
    if (r.status === 429 || r.status === 423 || r.status >= 500) throw r.status;
    return r;
  }
  let told_ = 0; const WEEK = 6048e5, dropLast = () => { told_ = 0; write("last", null); globalThis.caches?.delete("last").catch(() => { }); };
  function keepLast() { const n = now, mine = life, mark_ = mark; if (!n || shut() || !globalThis.caches) return; caches.open("last").then(c => mine === life && c.put("now.json", new Response(JSON.stringify(n), { headers: { ETag: mark_, "X-Sure": DESK.length ? String(listN) : "" } }))).then(() => { if (mine === life && now === n) write("last", told_ = Date.now()); }).catch(() => { }); }
  const allGood = () => { bad_ = wrong_ = 0; good_ = Date.now(); };
  async function keptNow() {
    const at = read("last"), mine = life; if (now || !at || !read("ms") || !globalThis.caches || Date.now() - at > WEEK) return null;
    const r = await (await caches.open("last")).match("now.json"), x = r && (!DESK.length || r.headers.get("X-Sure")) ? await r.json() : null; if (!x || mine !== life || now) return null; now = x; mark = r.headers.get("ETag") || ""; listN = Math.max(listN, +r.headers.get("X-Sure") || 0); good_ ||= at; return at;
  }
  async function notGood(e, tag, again) {
    const mine = life; if (!again) { await nap(1200); if (mine !== life) throw out(); return fetchNow(true); } const gone = odd.has("now.json");
    bad_ ||= Date.now(); if (!now && !gone) await keptNow(); if (mine !== life) throw out();
    if (e.kind === "wrong") { if (gone) return; wrong_ ||= Date.now(); if (now && Date.now() - wrong_ < SCARE) return; now = null; mark = ""; none = false; odd.set("now.json", 1); return; }
    wrong_ = 0; if (now) return; if (e.kind === "old") { odd.delete("now.json"); now = e.x; listN = e.n; mark = tag; none = false; return; }
    if (!gone) throw e.kind ? 503 : e;
  }
  const shut = () => !!now?.list?.closed;
  let now = null, mark = "", none = false;
  async function fetchNow(again) {
    const mine = life, r = await graph(":/now.json");
    if (r.status === 404) { now = null; mark = ""; none = true; return; }
    if (!r.ok) throw r.status;
    const it = await r.json();
    if (it.cTag === mark && now) { if (!DESK.length || listN >= seenN()) { allGood(); odd.delete("now.json"); } if (Date.now() - told_ > 6e4 && !shut()) write("last", told_ = Date.now()); return; }
    const from = it["@microsoft.graph.downloadUrl"], d = await fetch(from, { cache: "no-store" }); if (!d.ok) throw d.status; if (mine === life) write("near", new URL(from).origin);
    let got; try { got = await file_("now.json", d); } catch (e) { if (!e?.unsure && !(e instanceof SyntaxError)) throw e; if (mine !== life) throw out(); return notGood(e, it.cTag, again); }
    if (mine !== life) throw out(); allGood();
    now = got; mark = it.cTag; none = false; if (Date.parse(got.made) > looked_ - FRESH) proved(looked_); settle(); keepLast(); if (shut()) { dropLast(); globalThis.caches?.delete("cards"); for (const k in small) delete small[k]; has = asked_ = null; }
  }
  const me = () => { let p = read("phone"); if (!p) write("phone", p = { id: hex(crypto.getRandomValues(new Uint8Array(4))), n: 0 }); return p; };
  let taps = read("taps") || [];
  const store = () => write("taps", taps);
  addEventListener("storage", ev => { if (ev.key === "taps") taps = read("taps") || []; if (ev.key === "says") says = read("says") || []; });
  const onScreen = {}, card = w => onScreen[w.id] || Object.values(onScreen).findLast(q => q.ask === w.ask && (w.files || []).some(n => q.files.includes(n))) || kept_(w);
  const kept_ = w => { const q = taps.flatMap(t => [t.q].flat()).filter(q => q && (q.id === w.id || q.ask === w.ask)).at(-1); return q && (q.saw_ || q); };
  const rawOf = new WeakMap(); let drawn_ = null;
  const sheet_ = its => { const from = drawn_ || now, out = {}; for (const n of its.flat(2)) if (typeof n === "string" && n && (Object.hasOwn(from?.files || {}, n) || Object.hasOwn(from?.list?.deals || {}, n))) out[n] = { deal: from.list?.deals?.[n] ?? null, page: from.files?.[n] ?? null }; return Object.keys(out).length ? out : undefined; };
  const SAW = new Set(["ok", "no", "key", "undo", "quick", "unquick", "hello"]), about_ = t => SAW.has(t.do) || t.do === "answer" && t.id !== "tell" ? undefined : sheet_([t.file, t.files, t.of, t.about?.files, t.do === "step" || t.id === "tell" ? `${t.id} ${t.words || ""}`.match(/\d+/g) || [] : []]);
  function add(what, q) { what.sheet ??= about_(what);
    const p = me(); p.n += 1; write("phone", p);
    taps.push({ tap: { v: 1, on: globalThis.View?.computer() ? "computer" : "phone", knows: 32, ...(DESK.length ? { sure: 1 } : {}), uid: "", id: "", words: "", files: null, ask: "", at: new Date().toISOString(), ...what, phone: p.id, n: p.n }, q }); store();
  }
  const empty = tap => ({ ...tap, do: "hello", id: "", words: "", files: null, ask: "", items: undefined, saw: undefined, use: undefined, mark: undefined, what: undefined, to: undefined, rows: undefined, day: undefined, act: undefined, who: undefined, pages: undefined, about: undefined, chat: undefined, said: undefined, new: undefined, check: undefined, pick: undefined, signed: undefined, cred: undefined, spki: undefined, seal: undefined, did: undefined, answers: undefined, sheet: undefined });
  const box = async name => globalThis.caches ? caches.open(name) : { m: new Map(), async put(k, r) { this.m.set(k, r); }, async match(k) { return this.m.get(k); }, async delete(k) { this.m.delete(k); } };
  let says = read("says") || [], saying = null; const small = {};
  const loose = new Map();
  const keepSays = () => write("says", says), nameOf = (at, id) => `${at}-${id}`.replace(/[^0-9A-Za-z-]/g, "");
  for (const s of says) delete s.no;
  const saysOut = () => saying ??= (async () => {
    for (let s; !shut() && (s = says.find(s => !s.no));) {
      if (s.audio && !s.up) {
        const wav = loose.get(s.audio) || await (await (await box("talk")).match(s.audio))?.blob(); if (!wav) { s.no = "The recording is gone from this phone. Please say it once more."; keepSays(); continue; }
        s.goes = true; keepSays(); const r = await graph(`:/in/${s.audio}:/content?@microsoft.graph.conflictBehavior=fail`, { method: "PUT", headers: { "Content-Type": "audio/wav" }, body: wav });
        if (r.status === 409) { const x = await r.json().catch(() => null); if (x?.error?.code !== "nameAlreadyExists") throw 409; }
        else if (!r.ok) { s.no = `Your OneDrive didn't take it (${r.status}). Tell the CEO chat.`; keepSays(); continue; }
        s.up = true; s.sha = hex(await crypto.subtle.digest("SHA-256", await wav.arrayBuffer()));
      }
      if (!says.includes(s)) continue;
      add({ do: "say", tap: s.uid, words: s.words, audio: s.audio, sha: s.sha, secs: s.secs, file: s.file, use: s.use, about: s.about, chat: s.chat, back: s.back, said: s.of, new: s.new, talk: s.talk, to: s.to, call: s.call, mail: s.mail, email: s.email, newfile: s.newfile, sheet: s.sheet, at: s.at }, s.said); says = says.filter(x => x !== s); keepSays(); if (s.audio) { loose.delete(s.audio); (await box("talk")).delete(s.audio); }
    }
  })().finally(() => { saying = null; });
  let said__ = null;
  function said_() {
    let all = structuredClone(now?.list.says || []);
    for (const { tap: t, sent, q } of taps) { if (t.do === "clear") all = all.filter(s => s.about && !s.chat && !["reading", "here", "you"].includes(small[s.id]?.state || s.state)); const gone = t.do === "drop" ? t.uid : t.said; if (gone) all = all.filter(s => s.id !== gone); if (t.do === "say" && !all.some(s => s.id === t.tap)) all.unshift({ id: t.tap, at: t.at, file: t.file, q: t.words || t.use && q || (t.mail?.to === "next" ? `Write the next email for ${t.file}.` : ""), about: t.about, chat: t.chat, talk: t.talk, to: t.to, secs: t.secs, state: sent ? "sent" : "waits", a: "", bdm: "", link: "" }); }
    all.unshift(...says.map(s => ({ id: s.uid, at: s.at, file: s.file, q: s.words || s.said || (s.mail?.to === "next" ? `Write the next email for ${s.file}.` : ""), about: s.about, chat: s.chat, talk: s.talk, to: s.to, secs: s.secs, new: s.new, state: "waits", no: s.no || "", a: "", bdm: "", link: "" })).reverse());
    all = all.map(s => small[s.id] && !["here", "you"].includes(s.state) ? { ...s, ...small[s.id], q: small[s.id].q || s.q } : s); const ended = new Set(now?.list.talks?.map(x => x.id));
    for (const { tap: t } of taps) if (t.do === "talk" && !now?.taken?.[t.tap]) all = t.act === "done" || t.act === "gone" ? all.filter(s => s.talk !== t.talk) : all.map(s => s.talk !== t.talk || t.of && s.id !== t.of ? s : t.act === "fix" ? { ...s, q: t.words } : t.act !== "file" ? s : { ...s, file: t.file, ...(s.filed ? { filed: t.file } : {}), ...(s.state === "which" ? { state: "reading", which: undefined, next: "Got it. Working on it." } : {}) });
    return all;
  }
  let new_ = false;
  async function sayGot() {
    const got = async name => { const r = await graph(`:/go/${name}.json`); if (!r.ok) return null; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); return d.ok ? little_(`go/${name}.json`, d) : null; };
    if (now?.list.photos) for (const p of photos_().filter(p => p.state === "waits" && p.up == null).slice(0, 3)) { const a = await got(`${p.id}-a`); if (a) small[p.id] = { state: a.state, a: a.a || "", done: a.done || "" }; }
    const its_ = new Map((now?.list.says || []).map(s => [s.id, s.state]));
    for (const s of said_().filter(s => ["sent", "hears", "reading"].includes(its_.get(s.id) ?? s.state)).slice(0, 4)) {
      const a = await got(`${s.id}-a`), g = a ? null : await got(s.id); const was = JSON.stringify(small[s.id]); if (a) small[s.id] = a; else if (g) small[s.id] = g.state ? g : g.got ? { state: "hears", q: g.q || "", next: g.next || "", ...(g.file ? { file: g.file } : {}), ...(g.filed ? { filed: g.filed } : {}) } : { state: "reading", q: g.q || "", ...(g.a ? { a: g.a } : {}) }; new_ ||= JSON.stringify(small[s.id]) !== was;
    }
  }
  let asked_ = null, sign = "", proof = 0, heard_ = 0, looked_ = 0, tried_ = 0;
  const newer = at => { if (at && at > sign) sign = at; }, nap = ms => new Promise(r => setTimeout(r, ms)), proved = t => { if (!t) return; if (t > proof) proof = t; heard_ = Date.now(); };
  const lies = async f => { const r = await graph(`:/${f}.json`); if (!r.ok) return null; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); return d.ok ? little_(`${f}.json`, d) : null; };
  async function reply(a) { const x = await lies(`go/there-${a.name}`); if (!x || asked_ !== a || a.got) return; Object.assign(a, { got: x.got || new Date(a.t).toISOString(), mic: x.mic !== false, wait: x.wait || "" }); newer(a.got); proved(a.t); a.at = heard_; }
  const BORN = Date.now(), HALF = 3e4;
  const mine_ = () => { const since = Math.max(heard_, BORN); return [...taps.filter(t => t.tap.do !== "hello").map(t => t.up || +new Date(t.tap.at)), ...says.filter(s => !s.no).map(s => +new Date(s.at))].filter(t => t > since); };
  const onWay = () => { const its = mine_(); return its.length > 0 && Date.now() - Math.min(...its) < HALF; };
  async function askPc(tell, calm) {
    const was = asked_, mute = calm && was?.over && was.t > heard_ ? was.mute : 0; if (shut() || (now?.list.knows || 0) < 21 || Date.now() - Math.max(was?.t || 0, tried_) < 6e4 * Math.min(5, mute || 1) || says.some(s => !s.no) || taps.some(t => !t.sent) || onWay()) return;
    const at = new Date().toISOString(), p = me().id, mine = life, a = asked_ = { t: Date.now(), name: nameOf(at, p), mute, over: mute > 0 }, gone = () => mine !== life || asked_ !== a; tried_ = a.t; tell?.();
    const r = await graph(`:/ask/${a.name}.json:/content?@microsoft.graph.conflictBehavior=fail`, { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ v: 1, at, phone: p }) }); if (!r.ok) throw r.status;
    for (let k = 0, t = Date.now(), none_ = false; k < 12 && !a.got; k++) {
      await nap(k < 5 ? 2000 : 4000); if (gone()) return; if (Date.now() - t > 6e4) { asked_ = null; return tell?.(); }
      t = Date.now(); await reply(a).catch(e => { if (e?.signIn) throw e; }); if (gone()) return;
      if (!a.got && !none_ && Date.now() - a.t > HALF) { none_ = true; newer((await lies("alive").catch(() => null))?.at); if (gone()) return; a.over = true; a.mute = mute + 1; } tell?.();
    }
  }
  const FRESH = 18e4;
  let last_ = null; const COMES = 3e5;
  const word_ = () => last_ && +new Date(last_.at) >= +new Date(sign || 0) ? last_ : null;
  function sick_() {
    newer(now?.made); if (!sign || !readAt || Date.now() - readAt > 24e4 || shut() || (now?.list.knows || 0) < 21) return null; const x = word_(), quiet = Date.now() - new Date(sign);
    if (x?.stuck) return { why: "stuck", since: x.stuck }; if (proof && Date.now() - proof < FRESH) return null; return quiet <= (last_?.every ? COMES : QUIET) ? null : { why: x?.ended ? "ended" : "gone", since: sign };
  }
  function pc_() {
    const way = onWay(), sick = sick_(); if (!asked_ && !proof && !way && !sick) return null; newer(now?.made); const age = proof ? Date.now() - proof : -1, open = !!asked_ && !asked_.got && asked_.t > heard_, last = !!asked_?.got && asked_.at >= heard_;
    return { ...(sick || { why: word_()?.ended ? "ended" : "gone" }), jobs: word_()?.jobs || [], state: sick || open && asked_.over && !way ? "silent" : age >= 0 && age < FRESH ? "there" : open || way ? "looking" : quiet_() ? "silent" : "was", mic: asked_?.mic, wait: (last ? asked_.wait : now?.wait) || "", seen: sign, proof, waits: mine_().length > 0 };
  }
  const QUIET = 24e5; let readAt = 0;
  async function signOfLife(first) {
    const from = Date.now(); if (first ? readAt : shut() || (now?.list.knows || 0) < 21) return; newer(now?.made); const quiet = sign ? from - new Date(sign) : 0; if (!first && from - readAt < (last_?.every ? quiet > 18e4 ? 3e4 : 12e4 : quiet > QUIET ? 18e4 : 6e5)) return;
    const r = await graph(":/alive.json"); if (r.ok) { const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); if (!d.ok) return; const x = await little_("alive.json", d) || {}, { at } = x; if (!at) return; if (at > sign && !x.ended && !x.stuck) proved(x.every && from - new Date(at) < COMES ? Math.min(from, +new Date(at)) : first ? 0 : readAt); newer(at); last_ = x; } else if (r.status !== 404) return; readAt = Date.now();
  }
  const quiet_ = () => { newer(now?.made); return readAt && !shut() && (now?.list.knows || 0) >= 21 && sign && Date.now() - new Date(sign) > QUIET ? sign : ""; };
  let shots = read("shots") || [], showing = null; const keepShots = () => write("shots", shots), ofPage = (s, k) => `${nameOf(s.at, s.uid)}-p${k + 1}.jpg`;
  shots = shots.filter(s => !(s.gone && Date.now() - new Date(s.at) > 1728e5)); for (const s of shots) delete s.no;
  const shotsOut = () => showing ??= (async () => {
    for (let s; !shut() && (s = shots.find(s => !s.no));) {
      while (s.up < s.pages.length && !s.no) {
        const name = ofPage(s, s.up), b = loose.get(name) || await (await (await box("photos")).match(name))?.blob(); if (!b) { s.no = "The photo is gone from this phone. Please add this paper once more."; s.gone = true; break; }
        const r = await graph(`:/in/${name}:/content?@microsoft.graph.conflictBehavior=fail`, { method: "PUT", headers: { "Content-Type": "image/jpeg" }, body: b });
        if (r.status === 409) { const x = await r.json().catch(() => null); if (x?.error?.code !== "nameAlreadyExists") throw 409; } else if (!r.ok) { s.no = `Your OneDrive didn't take it (${r.status}). Tell the CEO chat.`; break; }
        if (!shots.includes(s)) break; s.up += 1; keepShots();
      }
      if (!shots.includes(s)) continue;
      if (s.no) { keepShots(); continue; }
      add({ do: "photo", tap: s.uid, file: s.file, what: s.what, who: s.who, words: s.words, pages: s.pages, sheet: s.sheet, at: s.at }); shots = shots.filter(x => x !== s); keepShots(); const b = await box("photos"); for (let k = 0; k < s.pages.length; k++) { loose.delete(ofPage(s, k)); b.delete(ofPage(s, k)); }
    }
  })().finally(() => { showing = null; });
  function photos_() {
    const all = structuredClone(now?.list.photos || []), at = t => { const d = new Date(t), p = x => String(x).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`; };
    for (const p of all) if (small[p.id] && p.state === "waits") Object.assign(p, small[p.id]);
    const mine = [...taps.filter(({ tap: t }) => t.do === "photo" && !all.some(p => p.id === t.tap)).map(({ tap: t }) => ({ id: t.tap, file: t.file, what: t.what, who: t.who, pages: t.pages.length, at: at(t.at), state: "waits", a: "", ...small[t.tap] })), ...shots.map(s => ({ id: s.uid, file: s.file, what: s.what, who: s.who, pages: s.pages.length, up: s.up, at: at(s.at), state: s.no ? "again" : "waits", a: s.no || "" }))];
    return [...mine.sort((a, b) => b.at.localeCompare(a.at)), ...all];
  }
  let going = null;
  const flush = () => going ??= (async () => {
    for (const t of [...taps]) {
      if (shut()) break; if (t.sent) continue; if (!seal) await sealed(); const how = now?.list?.seal && now.list.seal.devices[me().id]; if (!seal && how !== "before" && (now?.list?.seal || me().desk)) throw how === "in" || me().desk ? 423 : { no: "This browser can't keep a key, so it can't tap. Not a private window, please, and Chrome, Edge or Safari." };
      const body = seal ? await SEAL.sign({ ...t.tap, phone: seal.id, desk: now?.list?.seal?.desk || me().desk || "" }) : JSON.stringify(t.tap), name = `${t.tap.at}-${t.tap.tap}`.replace(/[^0-9A-Za-z-]/g, "");
      t.tried = true; store();
      const r = await graph(`:/in/${name}.json:/content?@microsoft.graph.conflictBehavior=fail`, { method: "PUT", headers: { "Content-Type": "text/plain" }, body: `${hex(await sha(body))}\n${body}` });
      if (r.status === 409) { const x = await r.json().catch(() => null); if (x?.error?.code !== "nameAlreadyExists") throw 409; }
      else if (!r.ok) {
        const no = `Your OneDrive didn't take it (${r.status}). Tell the CEO chat.`;
        if (t.tap.do === "say") { says.push({ uid: t.tap.tap, at: t.tap.at, words: t.tap.words, file: t.tap.file, audio: t.tap.audio, secs: t.tap.secs, sheet: t.tap.sheet, up: true, no }); keepSays(); }
        if (t.tap.uid) write("refused", Object.fromEntries([...Object.entries(read("refused") || {}).slice(-20), [t.tap.uid, no]]));
        t.tap = empty(t.tap); store(); throw { no };
      }
      t.sent = true; t.up = Date.now(); store();
    }
  })().finally(() => { going = null; });
  let has = null;
  async function goGot() {
    const mine = taps.filter(t => t.tap.do === "go").at(-1), g = mine ? mine.sent && mine.tap.tap : ["sent", "gathers"].includes(now?.list.go?.state) && now.list.go.tap; if (!g || has?.tap === g) return;
    const r = await graph(`:/go/${g}.json`); if (r.ok && (!DESK.length || await lies(`go/${g}`))) { has = { tap: g, at: (await r.json()).createdDateTime || new Date().toISOString() }; newer(has.at); proved(looked_); }
  }
  let plans = null, moved = [];
  let nos = [];
  function settle() { for (const { tap: t, sent, off } of taps) { const a = sent && now.taken?.[t.tap]; if (a?.ok && t.do === "step" && t.act !== "done") moved.push({ ...t, uid: t.tap }); if (a?.say && !off && (t.do === "step" || t.do === "light" && !(a.ok && /^(?:From now on|Noted\. It comes back)\b/.test(a.say)) || (["rule", "later", "first", "unline", "folder", "request", "down", "paid", "unpaid", "ok", "no", "key"].includes(t.do) ? !a.ok : t.do === "talk" || t.do === "start" && !a.ok || t.do === "go" && a.ok))) nos = [...nos.slice(-5), { uid: t.tap, files: [], ask: "", words: "", say: a.say, undo: true, phone: t.phone }]; } const left = taps.filter(t => !t.sent || !now.taken?.[t.tap.tap]); if (left.length !== taps.length) { taps = left; store(); } for (const s of now.list.says || []) if (["here", "you", "heard"].includes(s.state)) delete small[s.id]; for (const p of now.list.photos || []) if (p.state !== "waits") delete small[p.id]; }
  const singly = ({ tap: t, q }) => t.items ? t.items.map((i, k) => ({ tap: { ...t, ...i, do: t.do === "quick" ? "answer" : "undo" }, q: q?.[k] })) : [{ tap: t, q }];
  function laid() { const x = laid__(); if (now) rawOf.set(x, now); return x; }
  function laid__() {
    const texts = now?.list.texts || { start: "", go: "", word: "Go", button: "Go", brand: "", old: "", lost: "No connection." };
    const x = now ? structuredClone(now.list) : odd.has("now.json") ? { stamp: "odd", texts, head: SAYS_NO, problem: `So I don\u2019t show it. Please don\u2019t tap anything here. ${WHOM}` } : { stamp: "none", texts, problem: "You\u2019re in. Your list comes as soon as your computer is on." };
    if (x.problem) return x;
    for (const q of [...(now.list.questions || []), ...(now.list.company || []), ...asleep(now.list).map(a => a[0]), ...(Array.isArray(now.list.waiting) ? now.list.waiting : []).filter(w => w?.id)]) onScreen[q.id] = q;
    if (x.plans && plans) { for (const p of x.plans) p.steps ??= structuredClone(plans.plans.find(q => q.id === p.id)?.steps); x.plans_here = plans.id; for (const t of moved) globalThis.stepIn?.({ line: [], answers: [], plans: x.plans }, t); }
    if (x.day) for (const { tap: t } of taps) if (t.do === "start" && new Date(t.at).toDateString() === new Date().toDateString() && !now.taken?.[t.tap]) x.day = { ...x.day, started: x.day.started || t.at };
    for (const { tap: t, q } of taps.filter(t => !t.off).flatMap(singly)) {
      if (t.do === "answer" && !x.answers.some(e => e.uid === t.uid)) {
        const n = t.id === "tell" ? /\d{5}/.exec(t.words)?.[0] : "";
        const at_ = place(x, t); if (t.id !== "tell" && at_ !== "later") { for (const o of x.questions) if (t.files && (o.id === t.id || o.ask === t.ask)) o.files = o.files.filter(n => !t.files.includes(n)); x.questions = x.questions.filter(o => o.files.length); if (!t.files) x.company = x.company.filter(o => o.id !== t.id && o.ask !== t.ask); } if (at_ !== "today") wakes(x, t, at_ === "later");
        x.answers.push({ id: `tap:${t.uid}`, uid: t.uid, files: n ? [n] : t.files || [], ask: t.ask, words: n ? t.words.replace(/^\W*\d{5}[\s:,.-]*/, "") : t.words, saved: true, ...(q?.rows?.length ? { rows: q.rows } : {}), ...(q?.step ? { step: q.step } : {}) }); x.others = x.others.filter(o => !(t.ask && t.files?.includes(o.file)));
      }
      if (t.do === "undo" && t.check) { for (const q of x.questions) if (q.check?.id === t.check) q.check = { ...q.check, state: "back", at: t.at, tap: "" }; x.checked = { ...x.checked, [t.check]: "way" }; }
      if (t.do === "undo") {
        for (const [n, r] of Object.entries(x.requests || {})) if (r.uids?.includes(t.uid)) x.requests[n] = { state: "" };
        for (const n of t.files || []) { const d = now.files?.[n]?.down, its = x.down?.[n] || []; if (its.some(y => y.tap === t.uid) || [d?.client, d?.lender].some(y => y?.uids?.includes(t.uid))) x.down = { ...x.down, [n]: [...its.filter(y => y.tap !== t.uid), { act: "back", tap: t.uid }] }; }
        const e = x.answers.find(e => e.uid === t.uid && t.uid || e.id === t.id && t.id); if (!e) continue;
        x.answers = x.answers.filter(o => o !== e); if (q?.later_ && x.later) sleeps(x, q); else if (q) (q.files.length ? x.questions : x.company).unshift(structuredClone(q));
      }
      if (t.do === "request") { const had = x.requests?.[t.file]?.uids ? x.requests[t.file] : null; x.requests = { ...x.requests, [t.file]: { uid: t.tap, uids: [...(had?.uids || []), t.tap], at: t.at, items: [...(had?.items || []), ...t.items], state: "way" } }; }
      if (t.do === "down") x.down = { ...x.down, [t.file]: [...(x.down?.[t.file] || []), t] };
      if (t.do === "paid" || t.do === "unpaid") { const on = t.do === "paid"; if (t.what) x.ticks = { ...x.ticks, [`${t.file}|${t.what}`]: on }; else { x.closing = { ...x.closing, [t.file]: { state: on ? "way" : "", at: t.at } }; if (!on && x.gone) x.gone = x.gone.filter(g => g.file !== t.file); } }
      if (t.do === "go") x.go = { state: "sent", at: t.at, tap: t.tap };
      if (t.do === "ok" || t.do === "no") for (const q of x.questions) if (q.check?.id === t.check) q.check = { ...q.check, state: t.do === "ok" ? "ok" : t.what, at: t.at, tap: t.tap, pick: t.pick || "" };
      if (t.do === "key" && x.keys && !x.keys[t.cred]) x.keys = { ...x.keys, [t.cred]: "way" };
      if ((t.do === "shelve" || t.do === "unshelve") && x.shelved) {
        x.shelved = x.shelved.filter(s => s.file !== t.file); if (t.do === "unshelve") x.answers = x.answers.filter(e => e.ask || e.words !== "Done, clear it" || !e.files.includes(t.file));
        else if (x.live.includes(t.file)) { x.shelved.unshift({ file: t.file, d: x.today }); if (!x.answers.some(e => e.uid === t.tap)) x.answers.push({ id: `tap:${t.tap}`, uid: t.tap, files: [t.file], ask: "", words: "Done, clear it", saved: true }); }
      }
      if (t.do === "later" && x.later) {
        const is = r => String(r.rows) === String(t.rows) || !!r.whole && !!r.off?.length && String(r.off) === String(t.rows), old = x.later.find(is), had = [...x.questions, ...x.company].find(is) || (q ? structuredClone(q) : null); x.later = x.later.filter(r => !is(r));
        if (t.day === "now") { const card = had || old?.id && theDay(old, x.today); if (old?.whole) x.questions.unshift(...(old.cards || []).map(c => theDay(c, x.today))); else if (card && ![...x.questions, ...x.company].some(is)) (card.files.length ? x.questions : x.company).unshift(card); }
        else { x.questions = x.questions.filter(r => !is(r)); x.company = x.company.filter(r => !is(r)); x.later = [...x.later, { ...old, at: undefined, why: undefined, rows: old?.whole ? old.rows : t.rows, d: t.day, text: old?.text || had?.what || had?.ask || "", files: old?.files || had?.files || [] }].sort((a, b) => a.d.localeCompare(b.d)); }
      }
      if (t.do === "later" && globalThis.dayIn) dayIn(x, r => String(r.rows) === String(t.rows), t.day);
      if (t.do === "light" && x.light?.id === t.id) delete x.light;
      if (t.do === "rule" && t.to === "off" && q?.touch) x.light = structuredClone(q);
      if (t.do === "step" && globalThis.stepIn) stepIn(x, { ...t, uid: t.tap }, q);
      if (t.do === "set" && x.settings) x.settings = { ...x.settings, [t.what]: t.to };
      if (t.do === "bdm") for (const q of x.bdm || []) if (q.id === t.uid) q.mark = t.mark === "open" ? "" : t.mark;
    }
    for (const q of x.questions.filter(q => q.check?.state)) { if (x.checked?.[q.check.id] === "back") q.check.state = "back"; x.questions = x.questions.filter(o => o !== q); x.work = [{ id: `check:${q.check.id}`, files: q.files, what: q.check.head || q.ask, said: { ok: "OK", no: "No", back: "Taken back" }[q.check.state] || "Your own words", state: "sent", at: q.check.at }, ...(x.work || [])]; (x.checks ??= {})[q.check.id] = q; }
    if (["sent", "gathers"].includes(x.go?.state) && has?.tap === x.go.tap) x.go = { state: "here", ...has };
    if (now.list.photos) x.photos = photos_();
    if (now.wait) x.wait = now.wait; const doubt_ = doubts(), since = since_(); if (doubt_) x.wait = x.doubt = doubt_; if (since) x.since = since;
    if (now.list.seal?.devices[me().id] === "asks") x.wait = `This device is new. It shows the number ${shows.replaceAll("-", "\u2011")}. ${x.devices?.length ? "Your other device asks whether that\u2019s yours: say yes there." : "I ask you in the CEO chat whether that's yours."}`;
    for (const [n, d] of Object.entries(x.deals || {})) for (const k of ["fresh", "left"]) if (now.files?.[n]?.[k] !== undefined) d[k] = now.files[n][k];
    for (const [n, d] of Object.entries(x.deals || {})) for (const [name, first] of now.files?.[n]?.deal || []) if ((name === "Lender" || name === "Purpose") && first && first !== "See its chat.") d[name === "Lender" ? "lender" : "kind"] ??= first.split(/[,(]/)[0].trim().slice(0, 28);
    x.back = [...(x.back || []), ...nos].filter(b => b.phone === me().id);
    return x;
  }
  const seen = {};
  const asleep = l => (l.later || []).flatMap(e => e.whole ? (e.cards || []).map(c => [c, e]) : [[e, e]]).filter(([q]) => q.id && q.ask);
  const theDay = ({ d, text, at, why, ...q }, today) => ({ ...q, files: q.files || [], date: today, late: false }), byDay = its => its.sort((a, b) => a.d.localeCompare(b.d));
  const place = (x, t) => [...(x.questions || []), ...(x.company || [])].some(q => q.id === t.id) ? "today" : asleep(x).some(([q]) => q.id === t.id) ? "later" : "";
  const fits_ = (q, t, sure) => !!q.id && (q.id === t.id || !sure && q.ask === t.ask && (q.files || []).length === (t.files || []).length && (q.files || []).every(n => t.files.includes(n)));
  function wakes(x, t, sure) {
    if (!x.later || t.id === "tell") return; const last = new Set();
    for (const e of x.later) if (e.whole && e.cards?.some(c => fits_(c, t, sure))) { e.cards = e.cards.filter(c => !fits_(c, t, sure)); if (!e.cards.length) last.add(e); } else if (!e.whole && fits_(e, t, sure)) { const rest = (e.files || []).filter(n => !(t.files || []).includes(n)); if (rest.length) Object.assign(e, { files: rest, rows: [] }); else last.add(e); }
    x.later = x.later.filter(e => !last.has(e));
  }
  function sleeps(x, { later_: e, saw_: card }) {
    const at = x.later.find(o => e.whole ? o.whole && String(o.files) === String(e.files) : !o.whole && o.id === e.id); if (!at) x.later = byDay([...x.later, structuredClone(e.whole ? { ...e, cards: [card] } : e)]);
    else if (!e.whole) Object.assign(at, structuredClone(e)); else if (!at.cards.some(c => c.id === card.id)) at.cards = structuredClone(e.cards.filter(c => c.id === card.id || at.cards.some(o => o.id === c.id)));
  }
  const asked = w => { const l = now?.list, one = q => q.id === w.id || q.ask === w.ask && (w.files || []).some(n => q.files.includes(n)); const ahead = l && !l.problem && place(l, w) === "later", q = l && !l.problem && !ahead && [...l.questions, ...l.company].find(one), a = l && !l.problem && !q && asleep(l).find(([c]) => fits_(c, w, ahead)); return a ? { ...structuredClone(a[0]), files: w.files || [], saw_: structuredClone(a[0]), later_: structuredClone(a[1]) } : q && { ...structuredClone(q), files: w.files || [], saw_: structuredClone(q) }; };
  const lying = (name, stays = true) => async (tag, again) => {
    await ready; if (shut() || !read("ms")) return null; const mine = life, kept = stays ? await box("cards") : null; let hit = stays && !tag && await kept.match(`${name}.json`); if (hit && DESK.length && !hit.headers.get("X-Sure")) hit = null; if (mine !== life) { globalThis.caches?.delete("cards"); throw out(); } if (hit) return { tag: hit.headers.get("ETag") || "x", [name]: await hit.json() };
    const r = await graph(`:/${name}.json`); if (r.status === 404) return null; if (!r.ok) throw r.status;
    const it = await r.json(); if (it.cTag === tag) return null;
    const d = await fetch(it["@microsoft.graph.downloadUrl"], { cache: "no-store" }); if (!d.ok) throw d.status;
    const text = await d.text(), f = `${name}.json`; let all; try { all = await ours(f, text); } catch (e) {
      if (!e?.unsure) throw e; if (mine !== life) throw out(); if (!again) { await nap(1200); return source_[name](tag, true); }
      if (e.kind !== "wrong") { if (!calm.has(f)) calm.set(f, Date.now()); } else if (!odd.has(f)) { const t = wrongs.get(f) || Date.now(); wrongs.set(f, t); if (Date.now() - t >= SCARE) odd.set(f, 1); } return null;
    }
    for (const m of [odd, calm, wrongs]) m.delete(f); if (mine !== life) throw out();
    if (stays) await kept.put(`${name}.json`, new Response(text, { headers: { ETag: it.cTag, "X-Sure": DESK.length ? "1" : "" } })).catch(() => { }); return { tag: it.cTag, [name]: all };
  };
  const wrongs = new Map(); let parts_ = 0; const partsAgain = async () => { const its = [...new Set([...odd.keys(), ...calm.keys(), ...wrongs.keys()])].filter(n => NAMES[n]); if (!its.length || Date.now() - parts_ < SCARE) return; parts_ = Date.now(); for (const n of its) await source_[n.slice(0, -5)]("again", true).catch(() => { }); };
  const is_ = () => `${none ? "none" : mark}|${taps.map(t => `${t.tap.tap}${t.sent ? "" : "-"}`).join()}|${has?.tap || ""}|${plans?.id || ""}|${said_().map(s => s.id + s.state + (s.q ? 1 : 0) + (s.no || "")).join()}|${now?.list.photos ? photos_().map(p => p.id + p.state + (p.up ?? "")).join() : ""}|${[...odd.keys()].join()}|${doubts()}|${since_()}`;
  let seal = null, shows = "", mute = 0; const its_ = async s => { const p = read("phone"); shows = await SEAL.number(); if (p?.id !== s.id) write("phone", { n: 0, ...p, id: s.id }); seal = s; mute = 0; };
  const sealed = async () => { if (seal || Date.now() - mute < 6e4) return; try { await Promise.race([SEAL.mine(read("phone")?.id).then(its_), new Promise((_, no) => setTimeout(no, 4000))]); } catch { mute = Date.now(); } };
  const showKey = () => { const d = now?.list?.seal?.desk, p = me(); if (seal && d && p.desk !== d) { write("phone", { ...p, desk: d }); add({ do: "hello", tap: `hello-${hex(crypto.getRandomValues(new Uint8Array(8)))}` }); } };
  const ready = sealed().then(sealOld).then(back).catch(e => { trouble ||= e?.signIn ? "" : "Microsoft couldn\u2019t be reached. Please try again."; });
  const source_ = { cards: lying("cards"), rates: lying("rates"), day: lying("day"), plans: lying("plans"), desk: lying("desk", false), rules: lying("rules", false), money: lying("money", false), calendar: lying("calendar", false) };
  let inside = { graph, token, add, flush, shut, sheet: sheet_, folder: FOLDER, get now() { return now; }, get taps() { return taps; } };
  return {
    takeInside() { const door = inside; inside = null; return door; },
    get shots() { return shots.length; },
    async photo({ uid, at, file, what, who, words, pages }) {
      await ready; if (shots.some(s => s.uid === uid) || taps.some(t => t.tap.tap === uid)) return { ok: true, list: laid() }; const s = { uid, at, file, what, who, words, sheet: sheet_([file]), up: 0, pages: [] }, mine = life, b = await box("photos");
      for (const [k, p] of pages.entries()) { const bytes = await p.arrayBuffer(); s.pages.push({ size: bytes.byteLength, sha: hex(await crypto.subtle.digest("SHA-256", bytes)) }); await b.put(ofPage(s, k), new Response(p, { headers: { "Content-Type": "image/jpeg" } })).catch(() => loose.set(ofPage(s, k), p)); }
      if (mine !== life) { for (let k = 0; k < s.pages.length; k++) { loose.delete(ofPage(s, k)); b.delete(ofPage(s, k)); } return { ok: true, list: null }; }
      shots.push(s); keepShots(); shotsOut().then(flush).catch(() => { }); return { ok: true, list: laid() };
    },
    ask: (tell, calm) => askPc(tell, calm).catch(() => { asked_ = null; tell?.(); }), get pc() { return pc_(); }, get number() { return seal ? shows.replaceAll("-", "\u2011") : ""; }, get device() { const s = now?.list?.seal; return s ? s.devices[me().id] || "" : null; },
    signIn, get who() { return read("ms")?.who || ""; }, get own() { return !!read("ms")?.own; }, get open() { return taps.filter(t => !t.sent).length; }, get says() { if (!said__) { said__ = said_(); queueMicrotask(() => { said__ = null; }); } return said__; },
     cards: source_.cards, rates: source_.rates, day: source_.day, desk: source_.desk, rules: source_.rules, money: source_.money, calendar: source_.calendar,
    async plans(tag) { const r = await source_.plans(tag); if (r) { plans = r.plans; if (plans.id === now?.list.plans_id) moved = []; } return r; },
    async last() {
      await ready; if (Date.now() - (read("last") || Date.now()) > WEEK) { dropLast(); return null; } const at = await keptNow(); return at && { list: laid(), at, tag: is_() };
    },
    signOut() { life += 1; dropLast(); write("phone", { ...me(), out: 1 }); for (const n of ["ms", "taps", "pkce", "refused", "says", "near", "shots"]) write(n, null); shots = []; for (const n of ["cards", "talk", "photos"]) globalThis.caches?.delete(n); for (const k in small) delete small[k]; taps = []; says = []; asked_ = null; sign = ""; drawn_ = null; for (const m of [odd, calm, wrongs]) m.clear(); owed = null; listN = bad_ = good_ = wrong_ = 0; last_ = null; readAt = proof = heard_ = looked_ = tried_ = 0; now = has = plans = null; nos = moved = []; mark = ""; none = false; trouble = ""; },
    async list(tag) {
      const from = Date.now(); const life_ = readAt ? null : ready.then(() => signOfLife(true)).catch(() => { }); await ready; await fetchNow(); await life_; showKey();
      if (says.some(s => !s.no) && !saying) saysOut().then(flush).catch(() => { });
      if (shots.some(s => !s.no) && !showing) shotsOut().then(flush).catch(() => { });
      if (taps.some(t => !t.sent)) await flush().catch(e => { if (e?.signIn) throw e; });
      if (!shut()) { await goGot(); await sayGot(); await signOfLife().catch(() => { }); await partsAgain(); if (asked_?.over && !asked_.got && Date.now() - asked_.t < 6e5) await reply(asked_).catch(() => { }); } looked_ = Math.max(looked_, from); const is = is_();
      return is === tag ? null : { tag: is, list: laid() };
    },
    async piece(tap, k) { await ready; if (shut()) return null; const r = await graph(`:/look/${tap}-${k}.bin`); if (!r.ok) return null; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); return d.ok ? sureBin(`look/${tap}-${k}.bin`, new Uint8Array(await d.arrayBuffer())) : null; },
    async little(name) { await ready; if (shut() || !/^[\w-]{1,80}$/.test(name)) return null; const r = await graph(`:/go/${name}.json`); if (!r.ok) return null; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); return d.ok ? little_(`go/${name}.json`, d) : null; },
    async got() { await ready; if (shut()) return false; new_ = false; await sayGot(); return new_; },
    async talk(id) { await ready; if (shut() || !/^[\w-]{1,64}$/.test(id)) return null; const r = await graph(`:/talks/${id}.json`); if (!r.ok) throw r.status; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); if (!d.ok) throw d.status; return file_(`talks/${id}.json`, d); },
    async letter(tap) { await ready; if (shut()) return null; const r = await graph(`:/mail/${tap}.bin`); if (!r.ok) return null; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); return d.ok ? sureBin(`mail/${tap}.bin`, new Uint8Array(await d.arrayBuffer())) : null; },
    async call(tap) { await ready; if (shut()) return null; const r = await graph(`:/call/${tap}.bin`); if (!r.ok) return null; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); return d.ok ? sureBin(`call/${tap}.bin`, new Uint8Array(await d.arrayBuffer())) : null; },
    took(tap) { return now?.taken?.[tap]?.ok === true; },
    no(tap) { const a = now?.taken?.[tap]; return a && !a.ok ? a.say || "That didn\u2019t work. Try again." : ""; },
    async file(n) { await ready; if (!now) await fetchNow(); return (now && drawn_ || now)?.files?.[n] || null; },
    drew(x) { const r = rawOf.get(x); if (r) drawn_ = r; },
    async send(call, w) {
      await ready; const uid = w.uid || "", says_yes = call === "answer" || call === "quick", done = uid && says_yes ? now?.taken?.[uid] : null, no = says_yes && (read("refused") || {})[uid];
      if (no) return { ok: false, retry: false, say: no, list: laid() };
      if (done && !done.ok) return { ok: false, retry: false, say: done.say, list: laid() };
      if (call === "answer" && !done && !taps.some(t => t.tap.tap === uid)) { seen[uid] = asked(w); add({ do: "answer", tap: uid, uid, id: w.id, words: w.words, files: w.files, ask: w.ask, said: w.said, at: w.at, saw: card(w) }, seen[uid]); }
      if (call === "undo") {
        const a = taps.find(t => t.tap.do === "answer" && t.tap.uid === uid);
        if (a && !a.tried) { a.tap = empty(a.tap); store(); }
        else if (!taps.some(t => t.tap.do === "undo" && t.tap.uid === uid && uid)) add({ do: "undo", tap: `undo-${hex(crypto.getRandomValues(new Uint8Array(8)))}`, uid, id: String(w.id || "").startsWith("tap:") ? "" : w.id, words: w.words, files: w.files, ask: w.ask }, a?.q || seen[uid]);
      }
      if (call === "quick" && !done && !taps.some(t => t.tap.tap === uid)) { const qs = w.items.map(asked); w.items.forEach((i, k) => { seen[i.uid] = qs[k]; }); add({ do: "quick", tap: uid, uid, words: w.words, items: w.items.map(i => ({ ...i, saw: card(i) })), at: w.at }, qs); }
      if (call === "unquick") {
        const a = taps.find(t => t.tap.do === "quick" && t.tap.uid === uid);
        if (a && !a.tried) { a.tap = empty(a.tap); store(); }
        else if (!taps.some(t => t.tap.do === "unquick" && t.tap.uid === uid)) add({ do: "unquick", tap: `unquick-${hex(crypto.getRandomValues(new Uint8Array(8)))}`, uid, words: w.words, items: w.items.map(i => ({ uid: i.uid, id: "", ask: i.ask })), at: w.at }, w.items.map((i, k) => a?.q?.[k] || seen[i.uid]));
      }
      if (call === "drop") {
        const s = says.find(s => s.uid === w.of); if (s) { says = says.filter(x => x !== s); keepSays(); if (s.audio) { loose.delete(s.audio); (await box("talk")).delete(s.audio); } } if (!s || s.goes) add({ do: "drop", tap: uid, uid: w.of, at: w.at });
      }
      if (call === "say") {
        const audio = w.wav ? `${nameOf(w.at, uid)}.wav` : ""; if (w.wav) await (await box("talk")).put(audio, new Response(w.wav, { headers: { "Content-Type": "audio/wav" } })).catch(() => loose.set(audio, w.wav));
        says.push({ uid, at: w.at, words: w.words || "", file: w.file || "", audio, secs: w.secs || 0, ...(w.use ? { use: w.use, said: w.said } : {}), ...(w.about ? { about: w.about } : {}), ...(w.chat ? { chat: true, of: w.of } : {}), ...(w.back ? { back: true } : {}), ...(w.new && now?.list?.knows >= 26 ? { new: true } : {}), ...(w.talk ? { talk: w.talk } : {}), ...(w.to ? { to: w.to } : {}), ...(w.call ? { call: w.call } : {}), ...(w.mail ? { mail: w.mail } : {}), ...(w.email ? { email: w.email } : {}), ...(w.newfile ? { newfile: w.newfile } : {}), sheet: sheet_([w.file, w.about?.files]) }); keepSays(); w.kept?.(); await saysOut();
      }
      if (call === "cal") add({ do: "cal", tap: globalThis.crypto.randomUUID(), uid, ...Object.fromEntries(["act", "id", "words", "day", "last", "from", "to", "file", "remind", "over", "back"].filter(k => w[k] !== undefined).map(k => [k, w[k]])), at: w.at });
      if (call === "folder") add({ do: "folder", tap: uid, ...(w.row ? { row: w.row } : { file: w.file }), ...(w.what === "bank" ? { what: "bank" } : w.what === "paper" ? { what: "paper", paper: w.paper } : {}), at: w.at });
      if (call === "find") add({ do: "find", tap: uid, uid, box: w.box, at: w.at });
      if (call === "request") add({ do: "request", tap: uid, file: w.file, items: w.items, at: w.at });
      if (call === "down") add({ do: "down", tap: uid, file: w.file, act: w.act, ...Object.fromEntries(["ids", "to", "what", "mark", "words"].filter(k => w[k] !== undefined).map(k => [k, w[k]])), at: w.at });
      if (call === "paid" || call === "unpaid") add({ do: call, tap: uid, file: w.file, what: w.what || "", at: w.at });
      if (call === "key") add({ do: "key", tap: uid, cred: w.cred, spki: w.spki, at: w.at });
      if (call === "open") add({ do: "key", tap: uid, cred: w.cred, spki: w.spki, file: w.file, check: w.check, mark: w.mark, seal: w.seal, signed: w.signed, at: w.at });
      if (call === "ok") add({ do: "ok", tap: uid, file: w.file, check: w.check, mark: w.mark, pick: w.pick, ...(w.did ? { did: w.did } : {}), ...(w.answers ? { answers: w.answers } : {}), signed: w.signed, at: w.at });
      if (call === "no") add({ do: "no", tap: uid, file: w.file, check: w.check, what: w.what, words: w.words, at: w.at });
      if (call === "back") { const a = taps.find(t => t.tap.do === "ok" && t.tap.tap === uid); const tried = !a || a.tried; if (a) { a.off = true; if (!a.sent) a.tap = empty(a.tap); store(); } if (tried && !taps.some(t => t.tap.do === "undo" && t.tap.uid === uid)) add({ do: "undo", tap: `undo-${hex(crypto.getRandomValues(new Uint8Array(8)))}`, uid, check: w.check, at: w.at }); }
      if (call === "bdm") add({ do: "bdm", tap: uid, uid: w.id, mark: w.mark, at: w.at });
      if (call === "shelve" || call === "unshelve") add({ do: call, tap: uid, file: w.file, at: w.at, ...(w.saw ? { saw: w.saw } : {}) });
      if (call === "later") { const l = now?.list, q = l && !l.problem && [...l.questions, ...l.company].find(r => String(r.rows) === String(w.rows)); add({ do: "later", tap: uid, rows: w.rows, day: w.day, at: w.at }, q ? structuredClone(q) : taps.findLast(t => t.tap.do === "later" && String(t.tap.rows) === String(w.rows))?.q); }
      if (call === "light") add({ do: "light", tap: uid, id: w.id, words: w.words, how: w.how, at: w.at });
      if (call === "unlight") add({ do: "rule", tap: uid, id: w.id, to: "off", at: w.at }, structuredClone(w.q));
      if (call === "step") add({ do: "step", tap: uid, id: w.id, act: w.act, day: w.day || "", at: w.at }, w.q ? structuredClone(w.q) : undefined);
      if (call === "talk") { if (w.of) delete small[w.of]; add({ do: "talk", tap: uid, talk: w.talk, act: w.act, at: w.at, ...(w.act === "file" ? { file: w.file, of: w.of || "" } : w.act === "fix" ? { of: w.of, words: w.words } : {}) }); }
      if (call === "dial") add({ do: "dial", tap: uid, id: w.id, seal: w.seal, at: w.at });
      if (call === "new") { delete small[w.new]; add({ do: "new", tap: uid, new: w.new, act: w.act, at: w.at, ...Object.fromEntries(["file", "box", "seal", "signed"].filter(k => w[k] !== undefined).map(k => [k, w[k]])) }); }
      if (call === "mail") add({ do: "mail", tap: uid, mail: w.mail, act: w.act, at: w.at, ...Object.fromEntries(["file", "who", "how", "words", "mark", "seal", "letter", "signed"].filter(k => w[k] !== undefined).map(k => [k, w[k]])) });
      if (call === "email") add({ do: "email", tap: uid, act: w.act, at: w.at, ...Object.fromEntries(["id", "papers", "yes", "day", "file", "seal"].filter(k => w[k] !== undefined).map(k => [k, w[k]])) });
      if (call === "first" || call === "unline") add({ do: call, tap: uid, file: w.file, ...(w.id ? { id: w.id } : {}), at: w.at });
      if (call === "start") add({ do: "start", tap: uid, day: w.day, at: w.at });
      if (call === "device") add({ do: "device", tap: uid, what: w.what, of: w.of, at: w.at, ...(w.signed ? { signed: w.signed } : {}) });
      if (call === "seen") add({ do: "seen", tap: uid, ids: w.ids, at: w.at });
      if (call === "set") add({ do: "set", tap: uid, what: w.what, to: w.to, at: w.at });
      if (call === "rule") add({ do: "rule", tap: uid, id: w.id, to: w.to, at: w.at });
      if (call === "clear") { const went = says.filter(s => s.goes); for (const s of says) if (s.audio) (await box("talk")).delete(s.audio); says = []; keepSays(); for (const s of went) add({ do: "drop", tap: `drop-${hex(crypto.getRandomValues(new Uint8Array(8)))}`, uid: s.uid, at: w.at }); add({ do: "clear", tap: uid, at: w.at }); }
      if (call === "go") { const last = taps.filter(t => !["hello", "seen"].includes(t.tap.do)).at(-1); if (last?.tap.do !== "go" || last.tap.tap === has?.tap) add({ do: "go", tap: uid, at: w.at }); }
      try { await flush(); } catch (e) { if (e?.no) return { ok: false, retry: false, say: e.no, list: laid() }; throw e; }
      return { ok: true, list: laid(), ...(call === "go" ? { say: "On its way." } : {}) };
    },
  };
});
