(() => {
"use strict";

const SALT = "RAISA/R65/HB/1", QSALT = "RAISA/R65/HB/Q1", ITER = 150000, STORE = "r65.hb", TTL = 12 * 3600 * 1000;
const LEVELS = ["", "CONFIDENTIAL", "RESTRICTED", "SECRET", "TOP SECRET", "THAUMIEL"];
const CODE = "ENTER REFERENCE", REPLY = "STATE REPLY";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const sleep = ms => new Promise(r => setTimeout(r, ms));
const enc = new TextEncoder(), dec = new TextDecoder();
const normKey = s => s.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toUpperCase().replace(/[^A-Z0-9]/g, "");
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b64e = u => { let s = ""; for (const b of u) s += String.fromCharCode(b); return btoa(s); };
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

/* ---------- key and bundle ---------- */

const load = name => {
  const p = fetch(name, { cache: "no-cache" })
    .then(r => { if (!r.ok) throw new Error("fetch"); return r.text(); })
    .then(t => b64d(t.replace(/\s+/g, "")));
  p.catch(() => {});
  return p;
};
const sealed = load("data.enc"), asked = load("q.enc");

async function keyFrom(pass, salt) {
  const base = await crypto.subtle.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt: enc.encode(salt), iterations: ITER, hash: "SHA-256" }, base, 256));
}
async function open(raw, blob) {
  const key = await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
  try { return dec.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(0, 12) }, key, blob.subarray(12))); }
  catch (e) { return null; }
}
async function unseal(raw) {
  const plain = await open(raw, await sealed);
  return plain === null ? null : JSON.parse(plain);
}
function savedKey() {
  try {
    const s = localStorage.getItem(STORE);
    if (s === null) return null;
    const j = JSON.parse(s), age = j ? Date.now() - j.t : -1;
    if (j && typeof j.k === "string" && age >= 0 && age < TTL) return b64d(j.k);
  } catch (e) {}
  forget();
  return null;
}
function forget() { try { localStorage.removeItem(STORE); } catch (e) {} }

/* ---------- the prompt ---------- */

const caret = () => $("#lock .cur") || el("i", "cur");
function line() {
  const d = el("div", "ln"), t = el("span");
  d.append(t, caret());
  $("#vl").append(d);
  return t;
}
async function type(text) {
  const t = line(), vb = $("#vb");
  vb.classList.add("typing");
  for (const ch of "> " + text) { t.textContent += ch; await sleep(14); }
  vb.classList.remove("typing");
}
function reply() {
  return new Promise(done => {
    const d = el("div", "ln ans"), shown = el("span", "aw"), form = el("form"), i = el("input");
    i.id = "ai"; i.maxLength = 64; i.spellcheck = false; i.autocomplete = "off";
    i.setAttribute("autocapitalize", "characters");
    i.setAttribute("aria-label", "Reply");
    form.append(i);
    d.append(el("span", "", "> "), shown, caret(), form);
    $("#vl").append(d);
    i.addEventListener("input", () => { shown.textContent = i.value.toUpperCase(); });
    form.addEventListener("submit", e => {
      e.preventDefault();
      if (i.readOnly || !i.value.trim()) return;
      i.readOnly = true; i.blur(); i.removeAttribute("id");
      done(i.value);
    });
    i.focus({ preventScroll: true });
  });
}
async function ask() {
  const vl = $("#vl");
  for (;;) {
    vl.textContent = "";
    await type(CODE);
    const code = normKey(await reply());
    let data = null, raw = null, down = false, q = null;
    try { q = await open(await keyFrom(code, QSALT), await asked); }
    catch (e) { down = true; }
    if (!down) {
      await type(q || REPLY);
      const answer = normKey(await reply());
      if (q) {
        try { raw = await keyFrom(code + answer, SALT); data = await unseal(raw); }
        catch (e) { down = true; }
      }
    }
    if (data) {
      try { localStorage.setItem(STORE, JSON.stringify({ k: b64e(raw), t: Date.now() })); } catch (e) {}
      return data;
    }
    await type(down ? "NODE UNAVAILABLE" : "ACCESS DENIED");
    await sleep(1500);
    if (down) return null;
  }
}
$("#lock").addEventListener("click", () => { const i = $("#ai"); if (i && !i.readOnly) i.focus({ preventScroll: true }); });

/* ---------- the pages ---------- */

let book = null, by = new Map(), started = false;

const partOf = p => p.part || "";
function sections() {
  const out = [];
  for (const p of book.pages) {
    let s = out[out.length - 1];
    if (!s || s.name !== p.section || s.part !== partOf(p)) out.push(s = { part: partOf(p), name: p.section, pages: [] });
    s.pages.push(p);
  }
  return out;
}

function buildNav() {
  const nav = $("#nav");
  nav.textContent = "";
  let part = "";
  for (const s of sections()) {
    if (s.part !== part) { part = s.part; if (part) nav.append(el("h2", "part", part)); }
    nav.append(el(s.part ? "h3" : "h2", "sec", s.name));
    const ul = el("ul");
    for (const p of s.pages) {
      const li = el("li"), a = el("a");
      a.href = "#/" + p.slug;
      a.dataset.slug = p.slug;
      a.append(el("span", "t", p.title), el("span", "lv", "L" + p.clearance));
      li.append(a); ul.append(li);
    }
    nav.append(ul);
  }
}

function snippet(text, term) {
  const at = text.toLowerCase().indexOf(term);
  const out = el("span", "sn");
  if (at < 0) { out.textContent = text.slice(0, 90); return out; }
  const from = Math.max(0, at - 36), to = Math.min(text.length, at + term.length + 54);
  out.append((from ? "..." : "") + text.slice(from, at), el("mark", "", text.slice(at, at + term.length)), text.slice(at + term.length, to) + (to < text.length ? "..." : ""));
  return out;
}

function search() {
  const hits = $("#hits"), nav = $("#nav");
  const terms = $("#q").value.toLowerCase().split(/\s+/).filter(Boolean);
  hits.textContent = "";
  hits.hidden = !terms.length;
  nav.hidden = !!terms.length;
  if (!terms.length) return;
  const found = book.pages.filter(p => {
    const hay = (p.title + " " + partOf(p) + " " + p.section + " " + p.text).toLowerCase();
    return terms.every(t => hay.includes(t));
  });
  hits.append(el("p", "count", found.length ? `${found.length} of ${book.pages.length} pages` : "No match."));
  for (const p of found) {
    const a = el("a");
    a.href = "#/" + p.slug;
    a.append(el("b", "", p.title), snippet(p.text, terms[0]));
    hits.append(a);
  }
}

function tabs(root) {
  $$(".tabs", root).forEach((box, n) => {
    const panels = [...box.children].filter(c => c.classList.contains("tab-p"));
    if (!panels.length) return;
    const list = el("div", "tab-l");
    list.setAttribute("role", "tablist");
    const btns = panels.map((p, i) => {
      const b = el("button", "", p.dataset.tab);
      b.type = "button";
      b.id = `tab-${n}-${i}`;
      b.setAttribute("role", "tab");
      b.setAttribute("aria-controls", p.id = `tabp-${n}-${i}`);
      p.setAttribute("role", "tabpanel");
      p.setAttribute("aria-labelledby", b.id);
      p.tabIndex = 0;
      list.append(b);
      return b;
    });
    const pick = (i, focus) => {
      btns.forEach((b, j) => {
        b.setAttribute("aria-selected", j === i ? "true" : "false");
        b.tabIndex = j === i ? 0 : -1;
        panels[j].hidden = j !== i;
      });
      if (focus) btns[i].focus();
    };
    list.addEventListener("click", e => { const i = btns.indexOf(e.target.closest("button")); if (i >= 0) pick(i); });
    list.addEventListener("keydown", e => {
      const i = btns.indexOf(document.activeElement), last = btns.length - 1;
      const to = { ArrowRight: i === last ? 0 : i + 1, ArrowLeft: i === 0 ? last : i - 1, Home: 0, End: last }[e.key];
      if (i < 0 || to === undefined) return;
      e.preventDefault();
      pick(to, true);
    });
    box.classList.add("live");
    box.prepend(list);
    pick(0);
  });
}

function show(p, anchor, move) {
  const main = $("#main"), all = book.pages, at = all.indexOf(p);
  const art = el("article", "slip");

  const head = el("header", "ph");
  head.append(el("p", "crumbs", (p.part ? p.part + " / " : "") + p.section));
  head.append(el("h1", "", p.title));
  if (p.summary) head.append(el("p", "lede", p.summary));
  const bar = el("p", "clrbar"), pips = el("span", "pips");
  for (let i = 1; i <= 5; i++) pips.append(el("i", i <= p.clearance ? "on" : ""));
  pips.setAttribute("aria-hidden", "true");
  bar.append(pips, el("b", "", `LEVEL ${p.clearance} / ${LEVELS[p.clearance] || ""}`));
  head.append(bar);
  const meta = el("dl", "meta");
  const row = (k, v) => { const d = el("div"); d.append(el("dt", "", k), el("dd", "", v)); meta.append(d); };
  row("Revision", String(p.rev));
  if (p.author) row("Author", p.author);
  row("Page", `${at + 1} of ${all.length}`);
  head.append(meta);

  const body = el("div", "body");
  body.innerHTML = p.html;
  $$("img[data-asset]", body).forEach(i => { const u = book.assets[i.dataset.asset]; if (u) i.src = u; });
  tabs(body);

  const pn = el("nav", "pn");
  pn.setAttribute("aria-label", "Previous and next page");
  const link = (q, k, cls) => {
    if (!q) return el("span");
    const a = el("a", cls);
    a.href = "#/" + q.slug;
    a.append(el("span", "k", k), el("b", "", q.title));
    return a;
  };
  pn.append(link(all[at - 1], "Previous", "prev"), link(all[at + 1], "Next", "next"));

  art.append(head, body, pn);
  main.textContent = "";
  main.append(art);
  document.title = `${p.title} · ${book.n}`;
  $$("#nav a").forEach(a => a.dataset.slug === p.slug ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  const target = anchor && document.getElementById(anchor);
  if (target && body.contains(target)) jump(target);
  else if (move) { scrollTo(0, 0); main.focus({ preventScroll: true }); }
}

function missing(slug) {
  const main = $("#main"), art = el("article", "slip none");
  const head = el("header", "ph");
  head.append(el("p", "crumbs", "Not on file"), el("h1", "", "No page by that name"));
  const lede = el("p", "lede");
  lede.append("Nothing is filed under ", el("span", "mono", slug), ". It may have been renamed or withdrawn.");
  head.append(lede);
  art.append(head);
  main.textContent = "";
  main.append(art);
  document.title = `Not on file · ${book.n}`;
  $$("#nav a").forEach(a => a.removeAttribute("aria-current"));
}

function empty() {
  const art = el("article", "slip none"), head = el("header", "ph");
  head.append(el("p", "crumbs", "Empty"), el("h1", "", "No pages on file"));
  art.append(head);
  $("#main").append(art);
}

function jump(target) {
  for (let d = target.closest("details"); d; d = d.parentElement.closest("details")) d.open = true;
  const panel = target.closest(".tab-p");
  if (panel && panel.hidden) { const b = document.getElementById(panel.getAttribute("aria-labelledby")); if (b) b.click(); }
  target.scrollIntoView();
  if (!target.hasAttribute("tabindex")) target.tabIndex = -1;
  target.focus({ preventScroll: true });
}

function route() {
  if (!book) return;
  const move = started;
  started = true;
  menu(false);
  let h = location.hash;
  try { h = decodeURIComponent(h); } catch (e) {}
  const [slug, anchor] = h.replace(/^#\/?/, "").split("~");
  if (!book.pages.length) return;
  if (!slug) return show(book.pages[0], "", move);
  const p = by.get(slug);
  if (p) show(p, anchor, move); else missing(slug);
}

function menu(on) {
  document.body.classList.toggle("nav-open", on);
  $("#nav-btn").setAttribute("aria-expanded", on ? "true" : "false");
}

function start(data) {
  book = data;
  by = new Map(book.pages.map(p => [p.slug, p]));
  $("#hb-name").textContent = book.n;
  $("#ft-count").textContent = `${book.pages.length} page${book.pages.length === 1 ? "" : "s"} on file`;
  document.title = book.n;
  buildNav();
  if (!book.pages.length) empty();
  $("#lock").remove();
  $("#app").hidden = false;
  document.body.classList.remove("shut");
  route();
}

addEventListener("hashchange", route);
$("#q").addEventListener("input", search);
$("#find").addEventListener("submit", e => {
  e.preventDefault();
  const a = $("#hits a");
  if (a) location.hash = a.getAttribute("href");
});
$("#nav-btn").addEventListener("click", () => menu(!document.body.classList.contains("nav-open")));
$("#lock-btn").addEventListener("click", () => { forget(); location.reload(); });

/* footnotes and other in-page links must not disturb the route */
$("#main").addEventListener("click", e => {
  const a = e.target.closest("a[href^='#']");
  if (!a || a.getAttribute("href").startsWith("#/")) return;
  e.preventDefault();
  const t = document.getElementById(decodeURIComponent(a.getAttribute("href").slice(1)));
  if (t) jump(t);
});

/* paper shows everything */
let shutBefore = [];
addEventListener("beforeprint", () => {
  shutBefore = $$("#main details:not([open])");
  shutBefore.forEach(d => { d.open = true; });
  $$("#main .tab-p").forEach(p => { p.dataset.was = p.hidden ? "1" : ""; p.hidden = false; });
});
addEventListener("afterprint", () => {
  shutBefore.forEach(d => { d.open = false; });
  $$("#main .tab-p").forEach(p => { p.hidden = p.dataset.was === "1"; });
});

(async () => {
  if (!window.crypto || !crypto.subtle) { await type("TERMINAL NOT SUPPORTED"); return; }
  try { await sealed; } catch (e) { await type("NODE UNAVAILABLE"); return; }
  const raw = savedKey();
  if (raw) {
    let data = null;
    try { data = await unseal(raw); } catch (e) {}
    if (data) return start(data);
    forget();
  }
  const data = await ask();
  if (data) start(data);
})();

})();
