globalThis.SOURCE = (() => {
  const SEAL = (() => {
    const KIND = { name: "ECDSA", namedCurve: "P-256" }, WAY = { name: "ECDSA", hash: "SHA-256" }, WHAT = "desk tap 1\n", SIGNS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const bytes = text => new TextEncoder().encode(text), hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join(""), b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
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
    return { mine, sign, number };
  })();
  const CLIENT = "121d92d6-16e4-41c1-a178-e0998a2a33e7", TENANT = "9c1c6d8e-eaa3-4612-82eb-af0b0503d7a7", LOGIN = "https://login.microsoftonline.com", GRAPH = "https://graph.microsoft.com";
  const OAUTH = `${LOGIN}/${TENANT}/oauth2/v2.0`, FOLDER = `${GRAPH}/v1.0/me/drive/special/approot`, SCOPE = `openid profile offline_access ${GRAPH}/Files.ReadWrite.AppFolder`;
  if (globalThis.top !== globalThis.self) { const e = document.createElement("body"); e.textContent = "Open this page by itself, not inside another one."; document.documentElement.append(e); globalThis.stop?.(); throw new Error("inside another page"); }
  const HERE = new URL("./", location).href;
  const read = (n, box = localStorage) => { try { return JSON.parse(box.getItem(n)); } catch { return null; } };
  const write = (n, x, box = localStorage) => { try { x == null ? box.removeItem(n) : box.setItem(n, JSON.stringify(x)); } catch { } };
  const code64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), sha = text => crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  const random = () => code64(crypto.getRandomValues(new Uint8Array(32))), hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
  let trouble = "", asking = null, life = 0;
  const out = () => ({ signIn: true, trouble });
  const begun = () => Object.fromEntries(Object.entries(read("pkce") || {}).filter(([, p]) => Date.now() - p.t < 36e5));
  async function signIn(quiet = false) {
    const state = random(), p = { verifier: random(), nonce: random(), hash: location.hash, quiet, t: Date.now() }, was = read("ms");
    write("pkce", { ...begun(), [state]: p }); if (quiet) write("asleep", Date.now(), sessionStorage);
    location.assign(`${OAUTH}/authorize?` + new URLSearchParams({ client_id: CLIENT, response_type: "code", response_mode: "query", redirect_uri: HERE, scope: SCOPE, state, nonce: p.nonce, code_challenge: code64(await sha(p.verifier)), code_challenge_method: "S256", ...(was?.who ? { login_hint: was.who } : {}), ...(quiet ? { prompt: "none" } : read("phone")?.out ? { prompt: "login" } : {}) }));
    return new Promise(() => { });
  }
  async function tokens(form) {
    const r = await fetch(`${OAUTH}/token`, { method: "POST", body: new URLSearchParams({ client_id: CLIENT, scope: SCOPE, ...form }) }), x = await r.json().catch(() => ({}));
    if (r.status >= 500 || r.status === 429) throw r.status;
    return x;
  }
  function keep(x, born) {
    const id = x.id_token ? JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(x.id_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0)))) : null, was = read("ms");
    write("ms", { access: x.access_token, until: Date.now() + x.expires_in * 1000, refresh: x.refresh_token || was?.refresh, born, who: id?.preferred_username || was?.who || "" }); const p = read("phone"); if (p?.out) { delete p.out; write("phone", p); }
    return id;
  }
  async function back() {
    const q = new URLSearchParams(location.search), state = q.get("state") || "", all = begun(), p = Object.hasOwn(all, state) ? all[state] : null;
    if (!q.get("code") && !q.get("error")) return;
    history.replaceState(null, "", location.pathname + (p?.hash || ""));
    if (!p) return;
    delete all[state]; write("pkce", all);
    if (q.get("error")) { if (p.quiet) write("asleep", Date.now(), sessionStorage); else trouble = said(q.get("error"), q.get("error_description")); return; }
    const x = await tokens({ grant_type: "authorization_code", code: q.get("code"), redirect_uri: HERE, code_verifier: p.verifier });
    if (!x.access_token) { trouble = said(x.error, x.error_description); return; }
    if (keep(x, Date.now())?.nonce !== p.nonce) { write("ms", null); trouble = "That sign-in doesn't belong to this page. Please try again."; return; }
    dropLast(); navigator.storage?.persist?.(); if (!me().said) { write("phone", { ...me(), said: true }); add({ do: "hello", tap: `hello-${me().id}` }); }
  }
  const said = (code, text) => `Microsoft said no: ${(/AADSTS\d+/.exec(text || "") || [code])[0]}.${code === "access_denied" ? " Tap Sign in, then Accept." : " Tell the CEO chat this number."}`;
  async function token(fresh) {
    const t = read("ms");
    if (!t) throw out();
    if (!fresh && Date.now() < t.until - 120000) return t.access;
    const x = await (asking ??= tokens({ grant_type: "refresh_token", refresh_token: t.refresh }).finally(() => { asking = null; }));
    const is = read("ms"); if (!is) throw out();
    if (is.refresh !== t.refresh) return is.access;
    if (x.access_token) { keep(x, t.born); return x.access_token; }
    if (document.visibilityState === "visible" && Date.now() - (read("asleep", sessionStorage) || 0) > 6e5) return signIn(true);
    dropLast(); globalThis.caches?.has("cards").then(there => there && caches.open("cards").then(c => { c.delete("day.json"); c.delete("plans.json"); })).catch(() => { }); throw out();
  }
  if (read("ms") && read("near")) { const l = document.createElement("link"); l.rel = "preconnect"; l.crossOrigin = "anonymous"; l.href = read("near"); document.head.append(l); }
  async function graph(path, how = {}, again = false) {
    const r = await fetch(FOLDER + path, { ...how, cache: "no-store", headers: { ...how.headers, Authorization: `Bearer ${await token(again)}` } });
    if (r.status === 401 && !again) return graph(path, how, true);
    if (r.status === 401) throw out();
    if (r.status === 429 || r.status === 423 || r.status >= 500) throw r.status;
    return r;
  }
  let told_ = 0; const WEEK = 6048e5, dropLast = () => { told_ = 0; write("last", null); globalThis.caches?.delete("last").catch(() => { }); };
  function keepLast() { const n = now, mine = life, mark_ = mark; if (!n || shut() || !globalThis.caches) return; caches.open("last").then(c => mine === life && c.put("now.json", new Response(JSON.stringify(n), { headers: { ETag: mark_ } }))).then(() => { if (mine === life && now === n) write("last", told_ = Date.now()); }).catch(() => { }); }
  const shut = () => !!now?.list?.closed;
  let now = null, mark = "", none = false;
  async function fetchNow() {
    const mine = life, r = await graph(":/now.json");
    if (r.status === 404) { now = null; mark = ""; none = true; return; }
    if (!r.ok) throw r.status;
    const it = await r.json();
    if (it.cTag === mark && now) { if (Date.now() - told_ > 6e4 && !shut()) write("last", told_ = Date.now()); return; }
    const from = it["@microsoft.graph.downloadUrl"], d = await fetch(from, { cache: "no-store" }); if (!d.ok) throw d.status; if (mine === life) write("near", new URL(from).origin);
    const got = await d.json(); if (mine !== life) throw out();
    now = got; mark = it.cTag; none = false; if (Date.parse(got.made) > looked_ - FRESH) proved(looked_); settle(); keepLast(); if (shut()) { dropLast(); globalThis.caches?.delete("cards"); for (const k in small) delete small[k]; has = asked_ = null; }
  }
  const me = () => { let p = read("phone"); if (!p) write("phone", p = { id: hex(crypto.getRandomValues(new Uint8Array(4))), n: 0 }); return p; };
  let taps = read("taps") || [];
  const store = () => write("taps", taps);
  addEventListener("storage", ev => { if (ev.key === "taps") taps = read("taps") || []; if (ev.key === "says") says = read("says") || []; });
  const onScreen = {}, card = w => onScreen[w.id] || Object.values(onScreen).findLast(q => q.ask === w.ask && (w.files || []).some(n => q.files.includes(n))) || kept_(w);
  const kept_ = w => { const q = taps.flatMap(t => [t.q].flat()).filter(q => q && (q.id === w.id || q.ask === w.ask)).at(-1); return q && (q.saw_ || q); };
  function add(what, q) {
    const p = me(); p.n += 1; write("phone", p);
    taps.push({ tap: { v: 1, knows: 28, uid: "", id: "", words: "", files: null, ask: "", at: new Date().toISOString(), ...what, phone: p.id, n: p.n }, q }); store();
  }
  const empty = tap => ({ ...tap, do: "hello", id: "", words: "", files: null, ask: "", items: undefined, saw: undefined, use: undefined, mark: undefined, what: undefined, to: undefined, rows: undefined, day: undefined, act: undefined, who: undefined, pages: undefined, about: undefined, chat: undefined, said: undefined, new: undefined, check: undefined, pick: undefined, signed: undefined, cred: undefined, spki: undefined, seal: undefined, did: undefined, answers: undefined });
  const box = async name => globalThis.caches ? caches.open(name) : { m: new Map(), async put(k, r) { this.m.set(k, r); }, async match(k) { return this.m.get(k); }, async delete(k) { this.m.delete(k); } };
  let says = read("says") || [], saying = null; const small = {};
  const loose = new Map();
  const keepSays = () => write("says", says), nameOf = (at, id) => `${at}-${id}`.replace(/[^0-9A-Za-z-]/g, "");
  for (const s of says) delete s.no;
  const saysOut = () => saying ??= (async () => {
    for (let s; !shut() && (s = says.find(s => !s.no));) {
      if (s.audio && !s.up) {
        const wav = loose.get(s.audio) || await (await (await box("talk")).match(s.audio))?.blob(); if (!wav) { s.no = "The recording is gone from this phone. Please say it once more."; keepSays(); continue; }
        const r = await graph(`:/in/${s.audio}:/content?@microsoft.graph.conflictBehavior=fail`, { method: "PUT", headers: { "Content-Type": "audio/wav" }, body: wav });
        if (r.status === 409) { const x = await r.json().catch(() => null); if (x?.error?.code !== "nameAlreadyExists") throw 409; }
        else if (!r.ok) { s.no = `Your OneDrive didn't take it (${r.status}). Tell the CEO chat.`; keepSays(); continue; }
        s.up = true; s.sha = hex(await crypto.subtle.digest("SHA-256", await wav.arrayBuffer()));
      }
      if (!says.includes(s)) continue;
      add({ do: "say", tap: s.uid, words: s.words, audio: s.audio, sha: s.sha, secs: s.secs, file: s.file, use: s.use, about: s.about, chat: s.chat, said: s.of, new: s.new, at: s.at }, s.said); says = says.filter(x => x !== s); keepSays(); if (s.audio) { loose.delete(s.audio); (await box("talk")).delete(s.audio); }
    }
  })().finally(() => { saying = null; });
  let said__ = null;
  function said_() {
    let all = structuredClone(now?.list.says || []);
    for (const { tap: t, sent, q } of taps) { if (t.do === "clear") all = all.filter(s => s.about && !s.chat && !["reading", "here", "you"].includes(small[s.id]?.state || s.state)); const gone = t.do === "drop" ? t.uid : t.said; if (gone) all = all.filter(s => s.id !== gone); if (t.do === "say" && !all.some(s => s.id === t.tap)) all.unshift({ id: t.tap, at: t.at, file: t.file, q: t.words || t.use && q || "", about: t.about, chat: t.chat, secs: t.secs, state: sent ? "sent" : "waits", a: "", bdm: "", link: "" }); }
    all.unshift(...says.map(s => ({ id: s.uid, at: s.at, file: s.file, q: s.words || s.said || "", about: s.about, chat: s.chat, secs: s.secs, new: s.new, state: "waits", no: s.no || "", a: "", bdm: "", link: "" })).reverse());
    return all.map(s => small[s.id] && !["here", "you"].includes(s.state) ? { ...s, ...small[s.id], q: small[s.id].q || s.q } : s);
  }
  async function sayGot() {
    const got = async name => { const r = await graph(`:/go/${name}.json`); if (!r.ok) return null; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); return d.ok ? d.json() : null; };
    if (now?.list.photos) for (const p of photos_().filter(p => p.state === "waits" && p.up == null).slice(0, 3)) { const a = await got(`${p.id}-a`); if (a) small[p.id] = { state: a.state, a: a.a || "", done: a.done || "" }; }
    for (const s of said_().filter(s => ["sent", "hears", "reading"].includes(s.state)).slice(0, 4)) {
      const a = await got(`${s.id}-a`), g = a || s.state === "reading" && s.q ? null : await got(s.id); if (a) small[s.id] = a; else if (g) small[s.id] = g.state ? g : { state: "reading", q: g.q || "" };
    }
  }
  let asked_ = null, sign = "", proof = 0, heard_ = 0, looked_ = 0, tried_ = 0;
  const newer = at => { if (at && at > sign) sign = at; }, nap = ms => new Promise(r => setTimeout(r, ms)), proved = t => { if (!t) return; if (t > proof) proof = t; heard_ = Date.now(); };
  const lies = async f => { const r = await graph(`:/${f}.json`); if (!r.ok) return null; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); return d.ok ? d.json() : null; };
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
  function pc_() {
    const way = onWay(); if (!asked_ && !proof && !way) return null; newer(now?.made); const age = proof ? Date.now() - proof : -1, open = !!asked_ && !asked_.got && asked_.t > heard_, last = !!asked_?.got && asked_.at >= heard_;
    return { state: open && asked_.over && !way ? "silent" : age >= 0 && age < FRESH ? "there" : open || way ? "looking" : quiet_() ? "silent" : "was", mic: asked_?.mic, wait: (last ? asked_.wait : now?.wait) || "", seen: sign, proof, waits: mine_().length > 0 };
  }
  const QUIET = 24e5; let readAt = 0;
  async function signOfLife() { newer(now?.made); if (shut() || (now?.list.knows || 0) < 21 || !sign || Date.now() - new Date(sign) < QUIET || Date.now() - readAt < 18e4) return; const r = await graph(":/alive.json"); if (r.ok) { const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); if (!d.ok) return; const { at } = await d.json(); if (at > sign) proved(readAt); newer(at); } else if (r.status !== 404) return; readAt = Date.now(); }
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
      add({ do: "photo", tap: s.uid, file: s.file, what: s.what, who: s.who, words: s.words, pages: s.pages, at: s.at }); shots = shots.filter(x => x !== s); keepShots(); const b = await box("photos"); for (let k = 0; k < s.pages.length; k++) { loose.delete(ofPage(s, k)); b.delete(ofPage(s, k)); }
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
        if (t.tap.do === "say") { says.push({ uid: t.tap.tap, at: t.tap.at, words: t.tap.words, file: t.tap.file, audio: t.tap.audio, secs: t.tap.secs, up: true, no }); keepSays(); }
        if (t.tap.uid) write("refused", Object.fromEntries([...Object.entries(read("refused") || {}).slice(-20), [t.tap.uid, no]]));
        t.tap = empty(t.tap); store(); throw { no };
      }
      t.sent = true; t.up = Date.now(); store();
    }
  })().finally(() => { going = null; });
  let has = null;
  async function goGot() {
    const mine = taps.filter(t => t.tap.do === "go").at(-1), g = mine ? mine.sent && mine.tap.tap : ["sent", "gathers"].includes(now?.list.go?.state) && now.list.go.tap; if (!g || has?.tap === g) return;
    const r = await graph(`:/go/${g}.json`); if (r.ok) { has = { tap: g, at: (await r.json()).createdDateTime || new Date().toISOString() }; newer(has.at); proved(looked_); }
  }
  let plans = null, moved = [];
  let nos = [];
  function settle() { for (const { tap: t, sent, off } of taps) { const a = sent && now.taken?.[t.tap]; if (a?.ok && t.do === "step" && t.act !== "done") moved.push({ ...t, uid: t.tap }); if (a?.say && !off && (t.do === "step" || (["later", "request", "paid", "unpaid", "ok", "no", "key"].includes(t.do) ? !a.ok : t.do === "go" && a.ok))) nos = [...nos.slice(-5), { uid: t.tap, files: [], ask: "", words: "", say: a.say, undo: true, phone: t.phone }]; } const left = taps.filter(t => !t.sent || !now.taken?.[t.tap.tap]); if (left.length !== taps.length) { taps = left; store(); } for (const s of now.list.says || []) if (["here", "you", "heard"].includes(s.state)) delete small[s.id]; for (const p of now.list.photos || []) if (p.state !== "waits") delete small[p.id]; }
  const singly = ({ tap: t, q }) => t.items ? t.items.map((i, k) => ({ tap: { ...t, ...i, do: t.do === "quick" ? "answer" : "undo" }, q: q?.[k] })) : [{ tap: t, q }];
  function laid() {
    const texts = now?.list.texts || { start: "", go: "", word: "Go", button: "Go", brand: "", old: "", lost: "No connection." };
    const x = now ? structuredClone(now.list) : { stamp: "none", texts, problem: "You\u2019re in. Your list comes as soon as your PC is on." };
    if (x.problem) return x;
    for (const q of [...(now.list.questions || []), ...(now.list.company || []), ...asleep(now.list).map(a => a[0])]) onScreen[q.id] = q;
    if (x.plans && plans) { for (const p of x.plans) p.steps ??= structuredClone(plans.plans.find(q => q.id === p.id)?.steps); x.plans_here = plans.id; for (const t of moved) globalThis.stepIn?.({ line: [], answers: [], plans: x.plans }, t); }
    for (const { tap: t, q } of taps.filter(t => !t.off).flatMap(singly)) {
      if (t.do === "answer" && !x.answers.some(e => e.uid === t.uid)) {
        const n = t.id === "tell" ? /\d{5}/.exec(t.words)?.[0] : "";
        const at_ = place(x, t); if (t.id !== "tell" && at_ !== "later") { for (const o of x.questions) if (t.files && (o.id === t.id || o.ask === t.ask)) o.files = o.files.filter(n => !t.files.includes(n)); x.questions = x.questions.filter(o => o.files.length); if (!t.files) x.company = x.company.filter(o => o.id !== t.id && o.ask !== t.ask); } if (at_ !== "today") wakes(x, t, at_ === "later");
        x.answers.push({ id: `tap:${t.uid}`, uid: t.uid, files: n ? [n] : t.files || [], ask: t.ask, words: n ? t.words.replace(/^\W*\d{5}[\s:,.-]*/, "") : t.words, saved: true, ...(q?.rows?.length ? { rows: q.rows } : {}), ...(q?.step ? { step: q.step } : {}) }); x.others = x.others.filter(o => !(t.ask && t.files?.includes(o.file)));
      }
      if (t.do === "undo" && t.check) { for (const q of x.questions) if (q.check?.id === t.check) q.check = { ...q.check, state: "back", at: t.at, tap: "" }; x.checked = { ...x.checked, [t.check]: "way" }; }
      if (t.do === "undo") {
        const e = x.answers.find(e => e.uid === t.uid && t.uid || e.id === t.id && t.id); if (!e) continue;
        x.answers = x.answers.filter(o => o !== e); if (q?.later_ && x.later) sleeps(x, q); else if (q) (q.files.length ? x.questions : x.company).unshift(structuredClone(q));
      }
      if (t.do === "request") { const had = x.requests?.[t.file]?.uids ? x.requests[t.file] : null; x.requests = { ...x.requests, [t.file]: { uid: t.tap, uids: [...(had?.uids || []), t.tap], at: t.at, items: [...(had?.items || []), ...t.items], state: "way" } }; }
      if (t.do === "undo") for (const [n, r] of Object.entries(x.requests || {})) if (r.uids?.includes(t.uid)) x.requests[n] = { state: "" };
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
      if (t.do === "step" && globalThis.stepIn) stepIn(x, { ...t, uid: t.tap }, q);
      if (t.do === "set" && x.settings) x.settings = { ...x.settings, [t.what]: t.to };
      if (t.do === "bdm") for (const q of x.bdm || []) if (q.id === t.uid) q.mark = t.mark === "open" ? "" : t.mark;
    }
    for (const q of x.questions.filter(q => q.check?.state)) { if (x.checked?.[q.check.id] === "back") q.check.state = "back"; x.questions = x.questions.filter(o => o !== q); x.work = [{ id: `check:${q.check.id}`, files: q.files, what: q.check.head || q.ask, said: { ok: "OK", no: "No", back: "Taken back" }[q.check.state] || "Your own words", state: "sent", at: q.check.at }, ...(x.work || [])]; (x.checks ??= {})[q.check.id] = q; }
    if (["sent", "gathers"].includes(x.go?.state) && has?.tap === x.go.tap) x.go = { state: "here", ...has };
    if (now.list.photos) x.photos = photos_();
    if (now.wait) x.wait = now.wait;
    if (now.list.seal?.devices[me().id] === "asks") x.wait = `This device is new. It shows the number ${shows.replaceAll("-", "\u2011")}. I ask you in the CEO chat whether that's yours.`;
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
  const lying = (name, stays = true) => async tag => {
    await ready; if (shut() || !read("ms")) return null; const mine = life, kept = stays ? await box("cards") : null, hit = stays && !tag && await kept.match(`${name}.json`); if (mine !== life) { globalThis.caches?.delete("cards"); throw out(); } if (hit) return { tag: hit.headers.get("ETag") || "x", [name]: await hit.json() };
    const r = await graph(`:/${name}.json`); if (r.status === 404) return null; if (!r.ok) throw r.status;
    const it = await r.json(); if (it.cTag === tag) return null;
    const d = await fetch(it["@microsoft.graph.downloadUrl"], { cache: "no-store" }); if (!d.ok) throw d.status;
    const text = await d.text(), all = JSON.parse(text); if (mine !== life) throw out();
    if (stays) await kept.put(`${name}.json`, new Response(text, { headers: { ETag: it.cTag } })).catch(() => { }); return { tag: it.cTag, [name]: all };
  };
  const is_ = () => `${none ? "none" : mark}|${taps.map(t => `${t.tap.tap}${t.sent ? "" : "-"}`).join()}|${has?.tap || ""}|${plans?.id || ""}|${said_().map(s => s.id + s.state + (s.q ? 1 : 0) + (s.no || "")).join()}|${now?.list.photos ? photos_().map(p => p.id + p.state + (p.up ?? "")).join() : ""}`;
  let seal = null, shows = "", mute = 0; const its_ = async s => { const p = read("phone"); shows = await SEAL.number(); if (p?.id !== s.id) write("phone", { n: 0, ...p, id: s.id }); seal = s; mute = 0; };
  const sealed = async () => { if (seal || Date.now() - mute < 6e4) return; try { await Promise.race([SEAL.mine(read("phone")?.id).then(its_), new Promise((_, no) => setTimeout(no, 4000))]); } catch { mute = Date.now(); } };
  const showKey = () => { const d = now?.list?.seal?.desk, p = me(); if (seal && d && p.desk !== d) { write("phone", { ...p, desk: d }); add({ do: "hello", tap: `hello-${hex(crypto.getRandomValues(new Uint8Array(8)))}` }); } };
  const ready = sealed().then(back).catch(e => { trouble ||= e?.signIn ? "" : "Microsoft couldn\u2019t be reached. Please try again."; });
  let inside = { graph, token, add, flush, shut, folder: FOLDER, get now() { return now; }, get taps() { return taps; } };
  return {
    takeInside() { const door = inside; inside = null; return door; },
    get shots() { return shots.length; },
    async photo({ uid, at, file, what, who, words, pages }) {
      await ready; if (shots.some(s => s.uid === uid) || taps.some(t => t.tap.tap === uid)) return { ok: true, list: laid() }; const s = { uid, at, file, what, who, words, up: 0, pages: [] }, mine = life, b = await box("photos");
      for (const [k, p] of pages.entries()) { const bytes = await p.arrayBuffer(); s.pages.push({ size: bytes.byteLength, sha: hex(await crypto.subtle.digest("SHA-256", bytes)) }); await b.put(ofPage(s, k), new Response(p, { headers: { "Content-Type": "image/jpeg" } })).catch(() => loose.set(ofPage(s, k), p)); }
      if (mine !== life) { for (let k = 0; k < s.pages.length; k++) { loose.delete(ofPage(s, k)); b.delete(ofPage(s, k)); } return { ok: true, list: null }; }
      shots.push(s); keepShots(); shotsOut().then(flush).catch(() => { }); return { ok: true, list: laid() };
    },
    ask: (tell, calm) => askPc(tell, calm).catch(() => { asked_ = null; tell?.(); }), get pc() { return pc_(); }, get number() { return seal ? shows.replaceAll("-", "\u2011") : ""; },
    signIn, get who() { return read("ms")?.who || ""; }, get open() { return taps.filter(t => !t.sent).length; }, get says() { if (!said__) { said__ = said_(); queueMicrotask(() => { said__ = null; }); } return said__; },
     cards: lying("cards"), rates: lying("rates"), day: lying("day"), desk: lying("desk", false), money: lying("money", false), calendar: lying("calendar", false),
    async plans(tag) { const r = await lying("plans")(tag); if (r) { plans = r.plans; if (plans.id === now?.list.plans_id) moved = []; } return r; },
    async last() {
      await ready; const at = read("last"), mine = life; if (now || !at || !read("ms") || !globalThis.caches) return null; if (Date.now() - at > WEEK) { dropLast(); return null; }
      const r = await (await caches.open("last")).match("now.json"), x = r ? await r.json() : null; if (!x || mine !== life || now) return null; now = x; mark = r.headers.get("ETag") || ""; return { list: laid(), at, tag: is_() };
    },
    signOut() { life += 1; dropLast(); write("phone", { ...me(), out: 1 }); for (const n of ["ms", "taps", "pkce", "refused", "says", "near", "shots"]) write(n, null); shots = []; for (const n of ["cards", "talk", "photos"]) globalThis.caches?.delete(n); for (const k in small) delete small[k]; taps = []; says = []; asked_ = null; sign = ""; readAt = proof = heard_ = looked_ = tried_ = 0; now = has = plans = null; nos = moved = []; mark = ""; none = false; trouble = ""; },
    async list(tag) {
      const from = Date.now(); await ready; await fetchNow(); showKey();
      if (says.some(s => !s.no) && !saying) saysOut().then(flush).catch(() => { });
      if (shots.some(s => !s.no) && !showing) shotsOut().then(flush).catch(() => { });
      if (taps.some(t => !t.sent)) await flush().catch(e => { if (e?.signIn) throw e; });
      if (!shut()) { await goGot(); await sayGot(); await signOfLife().catch(() => { }); if (asked_?.over && !asked_.got && Date.now() - asked_.t < 6e5) await reply(asked_).catch(() => { }); } looked_ = Math.max(looked_, from); const is = is_();
      return is === tag ? null : { tag: is, list: laid() };
    },
    async piece(tap, k) { await ready; if (shut()) return null; const r = await graph(`:/look/${tap}-${k}.bin`); if (!r.ok) return null; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); return d.ok ? new Uint8Array(await d.arrayBuffer()) : null; },
    async file(n) { await ready; if (!now) await fetchNow(); return now?.files?.[n] || null; },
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
        const s = says.find(s => s.uid === w.of); if (s) { says = says.filter(x => x !== s); keepSays(); if (s.audio) { loose.delete(s.audio); (await box("talk")).delete(s.audio); } } else add({ do: "drop", tap: uid, uid: w.of, at: w.at });
      }
      if (call === "say") {
        const audio = w.wav ? `${nameOf(w.at, uid)}.wav` : ""; if (w.wav) await (await box("talk")).put(audio, new Response(w.wav, { headers: { "Content-Type": "audio/wav" } })).catch(() => loose.set(audio, w.wav));
        says.push({ uid, at: w.at, words: w.words || "", file: w.file || "", audio, secs: w.secs || 0, ...(w.use ? { use: w.use, said: w.said } : {}), ...(w.about ? { about: w.about } : {}), ...(w.chat ? { chat: true, of: w.of } : {}), ...(w.new && now?.list?.knows >= 26 ? { new: true } : {}) }); keepSays(); w.kept?.(); await saysOut();
      }
      if (call === "cal") add({ do: "cal", tap: globalThis.crypto.randomUUID(), uid, ...Object.fromEntries(["act", "id", "words", "day", "last", "from", "to", "file", "remind", "over", "back"].filter(k => w[k] !== undefined).map(k => [k, w[k]])), at: w.at });
      if (call === "folder") add({ do: "folder", tap: uid, ...(w.row ? { row: w.row } : { file: w.file }), ...(w.what === "bank" ? { what: "bank" } : {}), at: w.at });
      if (call === "request") add({ do: "request", tap: uid, file: w.file, items: w.items, at: w.at });
      if (call === "paid" || call === "unpaid") add({ do: call, tap: uid, file: w.file, what: w.what || "", at: w.at });
      if (call === "key") add({ do: "key", tap: uid, cred: w.cred, spki: w.spki, at: w.at });
      if (call === "open") add({ do: "key", tap: uid, cred: w.cred, spki: w.spki, file: w.file, check: w.check, mark: w.mark, seal: w.seal, signed: w.signed, at: w.at });
      if (call === "ok") add({ do: "ok", tap: uid, file: w.file, check: w.check, mark: w.mark, pick: w.pick, ...(w.did ? { did: w.did } : {}), ...(w.answers ? { answers: w.answers } : {}), signed: w.signed, at: w.at });
      if (call === "no") add({ do: "no", tap: uid, file: w.file, check: w.check, what: w.what, words: w.words, at: w.at });
      if (call === "back") { const a = taps.find(t => t.tap.do === "ok" && t.tap.tap === uid); const tried = !a || a.tried; if (a) { a.off = true; if (!a.sent) a.tap = empty(a.tap); store(); } if (tried && !taps.some(t => t.tap.do === "undo" && t.tap.uid === uid)) add({ do: "undo", tap: `undo-${hex(crypto.getRandomValues(new Uint8Array(8)))}`, uid, check: w.check, at: w.at }); }
      if (call === "bdm") add({ do: "bdm", tap: uid, uid: w.id, mark: w.mark, at: w.at });
      if (call === "shelve" || call === "unshelve") add({ do: call, tap: uid, file: w.file, at: w.at, ...(w.saw ? { saw: w.saw } : {}) });
      if (call === "later") { const l = now?.list, q = l && !l.problem && [...l.questions, ...l.company].find(r => String(r.rows) === String(w.rows)); add({ do: "later", tap: uid, rows: w.rows, day: w.day, at: w.at }, q ? structuredClone(q) : taps.findLast(t => t.tap.do === "later" && String(t.tap.rows) === String(w.rows))?.q); }
      if (call === "step") add({ do: "step", tap: uid, id: w.id, act: w.act, day: w.day || "", at: w.at }, w.q ? structuredClone(w.q) : undefined);
      if (call === "set") add({ do: "set", tap: uid, what: w.what, to: w.to, at: w.at });
      if (call === "clear") { for (const s of says) if (s.audio) (await box("talk")).delete(s.audio); says = []; keepSays(); add({ do: "clear", tap: uid, at: w.at }); }
      if (call === "go") { const last = taps.filter(t => t.tap.do !== "hello").at(-1); if (last?.tap.do !== "go" || last.tap.tap === has?.tap) add({ do: "go", tap: uid, at: w.at }); }
      try { await flush(); } catch (e) { if (e?.no) return { ok: false, retry: false, say: e.no, list: laid() }; throw e; }
      return { ok: true, list: laid(), ...(call === "go" ? { say: "On its way." } : {}) };
    },
  };
})();
