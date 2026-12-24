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
    const d = await fetch(it["@microsoft.graph.downloadUrl"], { cache: "no-store" }); if (!d.ok) throw d.status;
    const got = await d.json(); if (mine !== life) throw out();
    now = got; mark = it.cTag; none = false; settle();
  }
  const me = () => { let p = read("phone"); if (!p) write("phone", p = { id: hex(crypto.getRandomValues(new Uint8Array(4))), n: 0 }); return p; };
  let taps = read("taps") || [];
  const store = () => write("taps", taps);
  addEventListener("storage", ev => { if (ev.key === "taps") taps = read("taps") || []; });
  function add(what, q) {
    const p = me(); p.n += 1; write("phone", p);
    taps.push({ tap: { v: 1, uid: "", id: "", words: "", files: null, ask: "", at: new Date().toISOString(), ...what, phone: p.id, n: p.n }, q }); store();
  }
  const empty = tap => ({ ...tap, do: "hello", id: "", words: "", files: null, ask: "" });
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
  function settle() { const left = taps.filter(t => !t.sent || !now.taken?.[t.tap.tap]); if (left.length !== taps.length) { taps = left; store(); } }
  function laid() {
    const texts = now?.list.texts || { start: "", go: "", word: "Go", button: "Go", brand: "", old: "", lost: "No connection." };
    const x = now ? structuredClone(now.list) : { stamp: "none", texts, problem: "You\u2019re in. Your PC sends the list as soon as it is on." };
    if (x.problem) return x;
    for (const { tap: t, q } of taps) {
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
  const ready = back().catch(e => { trouble ||= e?.signIn ? "" : "Microsoft couldn\u2019t be reached. Please try again."; });
  return {
    signIn, get who() { return read("ms")?.who || ""; }, get open() { return taps.filter(t => !t.sent).length; },
    signOut() { life += 1; for (const n of ["ms", "taps", "pkce", "refused"]) write(n, null); taps = []; now = has = null; mark = ""; none = false; trouble = ""; },
    async list(tag) {
      await ready; if (taps.some(t => !t.sent)) await flush().catch(e => { if (e?.signIn) throw e; });
      await fetchNow(); await goGot(); const is = `${none ? "none" : mark}|${taps.map(t => t.tap.tap).join()}|${has?.tap || ""}`;
      return is === tag ? null : { tag: is, list: laid() };
    },
    async file(n) { await ready; if (!now) await fetchNow(); return now?.files?.[n] || null; },
    async send(call, w) {
      await ready; const uid = w.uid || "", done = uid && call === "answer" ? now?.taken?.[uid] : null, no = call === "answer" && (read("refused") || {})[uid];
      if (no) return { ok: false, retry: false, say: no, list: laid() };
      if (done && !done.ok) return { ok: false, retry: false, say: done.say, list: laid() };
      if (call === "answer" && !done && !taps.some(t => t.tap.tap === uid)) { seen[uid] = asked(w); add({ do: "answer", tap: uid, uid, id: w.id, words: w.words, files: w.files, ask: w.ask, at: w.at }, seen[uid]); }
      if (call === "undo") {
        const a = taps.find(t => t.tap.do === "answer" && t.tap.uid === uid);
        if (a && !a.tried) { a.tap = empty(a.tap); store(); }
        else if (!taps.some(t => t.tap.do === "undo" && t.tap.uid === uid && uid)) add({ do: "undo", tap: `undo-${hex(crypto.getRandomValues(new Uint8Array(8)))}`, uid, id: String(w.id || "").startsWith("tap:") ? "" : w.id, words: w.words, files: w.files, ask: w.ask }, a?.q || seen[uid]);
      }
      if (call === "go") { const last = taps.filter(t => t.tap.do !== "hello").at(-1); if (last?.tap.do !== "go" || last.tap.tap === has?.tap) add({ do: "go", tap: uid, at: w.at }); }
      try { await flush(); } catch (e) { if (e?.no) return { ok: false, retry: false, say: e.no, list: laid() }; throw e; }
      return { ok: true, list: laid(), ...(call === "go" ? { say: "Go is waiting for your PC." } : {}) };
    },
  };
})();
