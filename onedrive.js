globalThis.SOURCE = (() => {
  const CLIENT = "121d92d6-16e4-41c1-a178-e0998a2a33e7", TENANT = "9c1c6d8e-eaa3-4612-82eb-af0b0503d7a7", LOGIN = "https://login.microsoftonline.com", GRAPH = "https://graph.microsoft.com";
  const OAUTH = `${LOGIN}/${TENANT}/oauth2/v2.0`, FOLDER = `${GRAPH}/v1.0/me/drive/special/approot`, SCOPE = `openid profile offline_access ${GRAPH}/Files.ReadWrite.AppFolder`;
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
    location.assign(`${OAUTH}/authorize?` + new URLSearchParams({ client_id: CLIENT, response_type: "code", response_mode: "query", redirect_uri: HERE, scope: SCOPE, state, nonce: p.nonce, code_challenge: code64(await sha(p.verifier)), code_challenge_method: "S256", ...(was?.who ? { login_hint: was.who } : {}), ...(quiet ? { prompt: "none" } : {}) }));
    return new Promise(() => { });
  }
  async function tokens(form) {
    const r = await fetch(`${OAUTH}/token`, { method: "POST", body: new URLSearchParams({ client_id: CLIENT, scope: SCOPE, ...form }) }), x = await r.json().catch(() => ({}));
    if (r.status >= 500 || r.status === 429) throw r.status;
    return x;
  }
  function keep(x, born) {
    const id = x.id_token ? JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(x.id_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0)))) : null, was = read("ms");
    write("ms", { access: x.access_token, until: Date.now() + x.expires_in * 1000, refresh: x.refresh_token || was?.refresh, born, who: id?.preferred_username || was?.who || "" });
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
    navigator.storage?.persist?.(); if (!me().said) { write("phone", { ...me(), said: true }); add({ do: "hello", tap: `hello-${me().id}` }); }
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
    throw out();
  }
  if (read("ms") && read("near")) { const l = document.createElement("link"); l.rel = "preconnect"; l.crossOrigin = "anonymous"; l.href = read("near"); document.head.append(l); }
  async function graph(path, how = {}, again = false) {
    const r = await fetch(FOLDER + path, { ...how, cache: "no-store", headers: { ...how.headers, Authorization: `Bearer ${await token(again)}` } });
    if (r.status === 401 && !again) return graph(path, how, true);
    if (r.status === 401) throw out();
    if (r.status === 429 || r.status === 423 || r.status >= 500) throw r.status;
    return r;
  }
  let now = null, mark = "", none = false;
  async function fetchNow() {
    const mine = life, r = await graph(":/now.json");
    if (r.status === 404) { now = null; mark = ""; none = true; return; }
    if (!r.ok) throw r.status;
    const it = await r.json();
    if (it.cTag === mark && now) return;
    const from = it["@microsoft.graph.downloadUrl"], d = await fetch(from, { cache: "no-store" }); if (!d.ok) throw d.status; write("near", new URL(from).origin);
    const got = await d.json(); if (mine !== life) throw out();
    now = got; mark = it.cTag; none = false; settle();
  }
  const me = () => { let p = read("phone"); if (!p) write("phone", p = { id: hex(crypto.getRandomValues(new Uint8Array(4))), n: 0 }); return p; };
  let taps = read("taps") || [];
  const store = () => write("taps", taps);
  addEventListener("storage", ev => { if (ev.key === "taps") taps = read("taps") || []; if (ev.key === "says") says = read("says") || []; });
  function add(what, q) {
    const p = me(); p.n += 1; write("phone", p);
    taps.push({ tap: { v: 1, uid: "", id: "", words: "", files: null, ask: "", at: new Date().toISOString(), ...what, phone: p.id, n: p.n }, q }); store();
  }
  const empty = tap => ({ ...tap, do: "hello", id: "", words: "", files: null, ask: "", items: undefined });
  const box = async name => globalThis.caches ? caches.open(name) : { m: new Map(), async put(k, r) { this.m.set(k, r); }, async match(k) { return this.m.get(k); }, async delete(k) { this.m.delete(k); } };
  let says = read("says") || [], saying = null; const small = {};
  const loose = new Map();
  const keepSays = () => write("says", says), nameOf = (at, id) => `${at}-${id}`.replace(/[^0-9A-Za-z-]/g, "");
  for (const s of says) delete s.no;
  const saysOut = () => saying ??= (async () => {
    for (let s; (s = says.find(s => !s.no));) {
      if (s.audio && !s.up) {
        const wav = loose.get(s.audio) || await (await (await box("talk")).match(s.audio))?.blob(); if (!wav) { s.no = "The recording is gone from this phone. Please say it once more."; keepSays(); continue; }
        const r = await graph(`:/in/${s.audio}:/content?@microsoft.graph.conflictBehavior=fail`, { method: "PUT", headers: { "Content-Type": "audio/wav" }, body: wav });
        if (r.status === 409) { const x = await r.json().catch(() => null); if (x?.error?.code !== "nameAlreadyExists") throw 409; }
        else if (!r.ok) { s.no = `Your OneDrive didn't take it (${r.status}). Tell the CEO chat.`; keepSays(); continue; }
        s.up = true;
      }
      if (!says.includes(s)) continue;
      add({ do: "say", tap: s.uid, words: s.words, audio: s.audio, secs: s.secs, file: s.file, at: s.at }); says = says.filter(x => x !== s); keepSays(); if (s.audio) { loose.delete(s.audio); (await box("talk")).delete(s.audio); }
    }
  })().finally(() => { saying = null; });
  function said_() {
    let all = structuredClone(now?.list.says || []);
    for (const { tap: t, sent } of taps) { if (t.do === "clear") all = []; if (t.do === "say" && !all.some(s => s.id === t.tap)) all.unshift({ id: t.tap, at: t.at, file: t.file, q: t.words, secs: t.secs, state: sent ? "sent" : "waits", a: "", bdm: "", link: "" }); }
    all.unshift(...says.map(s => ({ id: s.uid, at: s.at, file: s.file, q: s.words, secs: s.secs, state: "waits", no: s.no || "", a: "", bdm: "", link: "" })).reverse());
    return all.map(s => small[s.id] && !["here", "you"].includes(s.state) ? { ...s, ...small[s.id], q: small[s.id].q || s.q } : s);
  }
  async function sayGot() {
    const got = async name => { const r = await graph(`:/go/${name}.json`); if (!r.ok) return null; const d = await fetch((await r.json())["@microsoft.graph.downloadUrl"], { cache: "no-store" }); return d.ok ? d.json() : null; };
    for (const s of said_().filter(s => ["sent", "hears", "reading"].includes(s.state)).slice(0, 4)) {
      const a = await got(`${s.id}-a`), g = a || s.state === "reading" && s.q ? null : await got(s.id); if (a) small[s.id] = a; else if (g) small[s.id] = { state: "reading", q: g.q || "" };
    }
  }
  let going = null;
  const flush = () => going ??= (async () => {
    for (const t of [...taps]) {
      if (t.sent) continue;
      const body = JSON.stringify(t.tap), name = `${t.tap.at}-${t.tap.tap}`.replace(/[^0-9A-Za-z-]/g, "");
      t.tried = true; store();
      const r = await graph(`:/in/${name}.json:/content?@microsoft.graph.conflictBehavior=fail`, { method: "PUT", headers: { "Content-Type": "text/plain" }, body: `${hex(await sha(body))}\n${body}` });
      if (r.status === 409) { const x = await r.json().catch(() => null); if (x?.error?.code !== "nameAlreadyExists") throw 409; }
      else if (!r.ok) {
        const no = `Your OneDrive didn't take it (${r.status}). Tell the CEO chat.`;
        if (t.tap.do === "say") { says.push({ uid: t.tap.tap, at: t.tap.at, words: t.tap.words, file: t.tap.file, audio: t.tap.audio, secs: t.tap.secs, up: true, no }); keepSays(); }
        if (t.tap.uid) write("refused", Object.fromEntries([...Object.entries(read("refused") || {}).slice(-20), [t.tap.uid, no]]));
        t.tap = empty(t.tap); store(); throw { no };
      }
      t.sent = true; store();
    }
  })().finally(() => { going = null; });
  let has = null;
  async function goGot() {
    const mine = taps.filter(t => t.tap.do === "go").at(-1), g = mine ? mine.sent && mine.tap.tap : now?.list.go?.state === "sent" && now.list.go.tap; if (!g || has?.tap === g) return;
    const r = await graph(`:/go/${g}.json`); if (r.ok) has = { tap: g, at: (await r.json()).createdDateTime || new Date().toISOString() };
  }
  function settle() { const left = taps.filter(t => !t.sent || !now.taken?.[t.tap.tap]); if (left.length !== taps.length) { taps = left; store(); } for (const s of now.list.says || []) if (["here", "you"].includes(s.state)) delete small[s.id]; }
  const singly = ({ tap: t, q }) => t.items ? t.items.map((i, k) => ({ tap: { ...t, ...i, do: t.do === "quick" ? "answer" : "undo" }, q: q?.[k] })) : [{ tap: t, q }];
  function laid() {
    const texts = now?.list.texts || { start: "", go: "", word: "Go", button: "Go", brand: "", old: "", lost: "No connection." };
    const x = now ? structuredClone(now.list) : { stamp: "none", texts, problem: "You\u2019re in. Your PC sends the list as soon as it is on." };
    if (x.problem) return x;
    for (const { tap: t, q } of taps.flatMap(singly)) {
      if (t.do === "answer" && !x.answers.some(e => e.uid === t.uid)) {
        const n = t.id === "tell" ? /\d{5}/.exec(t.words)?.[0] : "";
        if (t.id !== "tell") { for (const o of x.questions) if (t.files && (o.id === t.id || o.ask === t.ask)) o.files = o.files.filter(n => !t.files.includes(n)); x.questions = x.questions.filter(o => o.files.length); if (!t.files) x.company = x.company.filter(o => o.id !== t.id && o.ask !== t.ask); }
        x.answers.push({ id: `tap:${t.uid}`, uid: t.uid, files: n ? [n] : t.files || [], ask: t.ask, words: n ? t.words.replace(/^\W*\d{5}[\s:,.-]*/, "") : t.words, saved: true }); x.others = x.others.filter(o => !(t.ask && t.files?.includes(o.file)));
      }
      if (t.do === "undo") {
        const e = x.answers.find(e => e.uid === t.uid && t.uid || e.id === t.id && t.id); if (!e) continue;
        x.answers = x.answers.filter(o => o !== e); if (q) (q.files.length ? x.questions : x.company).unshift(structuredClone(q));
      }
      if (t.do === "go") x.go = { state: "sent", at: t.at, tap: t.tap };
    }
    if (x.go?.state === "sent" && has?.tap === x.go.tap) x.go = { state: "here", ...has };
    if (now.wait) x.wait = now.wait;
    x.back = (x.back || []).filter(b => b.phone === me().id);
    return x;
  }
  const seen = {};
  const asked = w => { const l = now?.list, one = q => q.id === w.id || q.ask === w.ask && (w.files || []).some(n => q.files.includes(n)); const q = l && !l.problem && [...l.questions, ...l.company].find(one); return q && { ...structuredClone(q), files: w.files || [] }; };
  async function cards(tag) {
    await ready; const mine = life, kept = await box("cards"), hit = !tag && await kept.match("cards.json"); if (hit) return { tag: hit.headers.get("ETag") || "x", cards: await hit.json() };
    const r = await graph(":/cards.json"); if (r.status === 404) return null; if (!r.ok) throw r.status;
    const it = await r.json(); if (it.cTag === tag) return null;
    const d = await fetch(it["@microsoft.graph.downloadUrl"], { cache: "no-store" }); if (!d.ok) throw d.status;
    const text = await d.text(), all = JSON.parse(text); if (mine !== life) throw out();
    await kept.put("cards.json", new Response(text, { headers: { ETag: it.cTag } })).catch(() => { }); return { tag: it.cTag, cards: all };
  }
  const ready = back().catch(e => { trouble ||= e?.signIn ? "" : "Microsoft couldn\u2019t be reached. Please try again."; });
  return {
    signIn, get who() { return read("ms")?.who || ""; }, get open() { return taps.filter(t => !t.sent).length; }, get says() { return said_(); }, cards,
    signOut() { life += 1; for (const n of ["ms", "taps", "pkce", "refused", "says", "near"]) write(n, null); for (const n of ["cards", "talk"]) globalThis.caches?.delete(n); for (const k in small) delete small[k]; taps = []; says = []; now = has = null; mark = ""; none = false; trouble = ""; },
    async list(tag) {
      await ready; if (says.some(s => !s.no) && !saying) saysOut().then(flush).catch(() => { });
      if (taps.some(t => !t.sent)) await flush().catch(e => { if (e?.signIn) throw e; });
      await fetchNow(); await goGot(); await sayGot(); const is = `${none ? "none" : mark}|${taps.map(t => `${t.tap.tap}${t.sent ? "" : "-"}`).join()}|${has?.tap || ""}|${said_().map(s => s.id + s.state + (s.q ? 1 : 0) + (s.no || "")).join()}`;
      return is === tag ? null : { tag: is, list: laid() };
    },
    async file(n) { await ready; if (!now) await fetchNow(); return now?.files?.[n] || null; },
    async send(call, w) {
      await ready; const uid = w.uid || "", says_yes = call === "answer" || call === "quick", done = uid && says_yes ? now?.taken?.[uid] : null, no = says_yes && (read("refused") || {})[uid];
      if (no) return { ok: false, retry: false, say: no, list: laid() };
      if (done && !done.ok) return { ok: false, retry: false, say: done.say, list: laid() };
      if (call === "answer" && !done && !taps.some(t => t.tap.tap === uid)) { seen[uid] = asked(w); add({ do: "answer", tap: uid, uid, id: w.id, words: w.words, files: w.files, ask: w.ask, at: w.at }, seen[uid]); }
      if (call === "undo") {
        const a = taps.find(t => t.tap.do === "answer" && t.tap.uid === uid);
        if (a && !a.tried) { a.tap = empty(a.tap); store(); }
        else if (!taps.some(t => t.tap.do === "undo" && t.tap.uid === uid && uid)) add({ do: "undo", tap: `undo-${hex(crypto.getRandomValues(new Uint8Array(8)))}`, uid, id: String(w.id || "").startsWith("tap:") ? "" : w.id, words: w.words, files: w.files, ask: w.ask }, a?.q || seen[uid]);
      }
      if (call === "quick" && !done && !taps.some(t => t.tap.tap === uid)) { const qs = w.items.map(asked); w.items.forEach((i, k) => { seen[i.uid] = qs[k]; }); add({ do: "quick", tap: uid, uid, words: w.words, items: w.items, at: w.at }, qs); }
      if (call === "unquick") {
        const a = taps.find(t => t.tap.do === "quick" && t.tap.uid === uid);
        if (a && !a.tried) { a.tap = empty(a.tap); store(); }
        else if (!taps.some(t => t.tap.do === "unquick" && t.tap.uid === uid)) add({ do: "unquick", tap: `unquick-${hex(crypto.getRandomValues(new Uint8Array(8)))}`, uid, words: w.words, items: w.items.map(i => ({ uid: i.uid, id: "", ask: i.ask })), at: w.at }, w.items.map((i, k) => a?.q?.[k] || seen[i.uid]));
      }
      if (call === "say") {
        const audio = w.wav ? `${nameOf(w.at, uid)}.wav` : ""; if (w.wav) await (await box("talk")).put(audio, new Response(w.wav, { headers: { "Content-Type": "audio/wav" } })).catch(() => loose.set(audio, w.wav));
        says.push({ uid, at: w.at, words: w.words || "", file: w.file || "", audio, secs: w.secs || 0 }); keepSays(); w.kept?.(); await saysOut();
      }
      if (call === "clear") { for (const s of says) if (s.audio) (await box("talk")).delete(s.audio); says = []; keepSays(); add({ do: "clear", tap: uid, at: w.at }); }
      if (call === "go") { const last = taps.filter(t => t.tap.do !== "hello").at(-1); if (last?.tap.do !== "go" || last.tap.tap === has?.tap) add({ do: "go", tap: uid, at: w.at }); }
      try { await flush(); } catch (e) { if (e?.no) return { ok: false, retry: false, say: e.no, list: laid() }; throw e; }
      return { ok: true, list: laid(), ...(call === "go" ? { say: "Go is waiting for your PC." } : {}) };
    },
  };
})();
