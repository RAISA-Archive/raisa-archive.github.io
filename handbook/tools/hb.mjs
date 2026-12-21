#!/usr/bin/env node
import { pbkdf2Sync, randomBytes, createCipheriv, createDecipheriv, createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import MarkdownIt from "markdown-it";
import container from "markdown-it-container";
import footnote from "markdown-it-footnote";

const HB = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO = path.resolve(HB, "..");
const PAGES = path.join(HB, "pages");
const ASSETS = path.join(HB, "assets");
const DRAFT = path.join(HB, "draft");
const VIEWER = path.join(HB, "viewer");
const KEYCHECK = path.join(HB, "keycheck.enc");
const SETTINGS = path.join(HB, "settings.yml.enc");
const MARK = path.join(DRAFT, ".open");

/* The folder the built pages are served from. */
const SERVED = "directory";

const SALT = "RAISA/R65/HB/1";
const QSALT = "RAISA/R65/HB/Q1";
const ITER = 150000;
const PROBE = "RAISA/R65/HB/1 key check";
const LIMIT = 5 * 1024 * 1024;
const MIME = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", svg: "image/svg+xml" };
const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*(?:\/[a-z0-9]+(?:-[a-z0-9]+)*)*$/;
const ASSET = /^[A-Za-z0-9][A-Za-z0-9._-]*\.(png|jpe?g|gif|webp|svg)$/;

class Stop extends Error {}
const stop = msg => { throw new Stop(msg); };
const say = msg => process.stdout.write(msg + "\n");
const rel = p => path.relative(REPO, p).split(path.sep).join("/");

/* ---------- key and blobs ---------- */

const normKey = s => s.normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toUpperCase().replace(/[^A-Z0-9]/g, "");

/* The key is written "CODE / ANSWER". Both parts open the pages; the code alone opens the question. */
let given = null;
function derive(pass) {
  const raw = pass || "", cut = raw.indexOf("/");
  if (cut < 0) stop('The key must be written as "CODE / ANSWER", with a "/" between the two parts.');
  const code = raw.slice(0, cut).trim(), answer = raw.slice(cut + 1).trim();
  if (!normKey(code) || !normKey(answer)) stop('The key must be written as "CODE / ANSWER". One part is empty.');
  given = { raw: raw.trim(), code, answer };
  return pbkdf2Sync(normKey(code) + normKey(answer), SALT, ITER, 32, "sha256");
}
const codeKey = () => pbkdf2Sync(normKey(given.code), QSALT, ITER, 32, "sha256");

function hidden(label) {
  return new Promise((done, fail) => {
    const inp = process.stdin;
    let buf = "";
    process.stderr.write(label);
    inp.setRawMode(true); inp.resume(); inp.setEncoding("utf8");
    const end = () => { inp.setRawMode(false); inp.pause(); inp.removeListener("data", on); process.stderr.write("\n"); };
    const on = d => {
      for (const ch of d) {
        if (ch === "\r" || ch === "\n" || ch === "\u0004") { end(); return done(buf); }
        if (ch === "\u0003") { end(); return fail(new Stop("Cancelled.")); }
        if (ch === "\u007f" || ch === "\b") buf = buf.slice(0, -1);
        else if (ch >= " ") buf += ch;
      }
    };
    inp.on("data", on);
  });
}

async function passphrase(envName, label) {
  if (process.env[envName]) return process.env[envName];
  if (process.stdin.isTTY) return hidden(label);
  stop(`No key. Set ${envName}, or run this in a terminal to be asked for it.`);
}

function seal(key, buf) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  const out = Buffer.concat([iv, c.update(buf), c.final(), c.getAuthTag()]);
  return out.toString("base64").replace(/.{76}/g, "$&\n").replace(/\n?$/, "\n");
}

function unseal(key, text) {
  const raw = Buffer.from(text.replace(/\s+/g, ""), "base64");
  if (raw.length < 28) throw new Error("short");
  const d = createDecipheriv("aes-256-gcm", key, raw.subarray(0, 12));
  d.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([d.update(raw.subarray(12, raw.length - 16)), d.final()]);
}

function readSealed(key, file) {
  try { return unseal(key, fs.readFileSync(file, "utf8")); }
  catch (e) { stop(`${rel(file)} does not decrypt with this key.`); }
}

function keyFits(key) {
  if (!fs.existsSync(KEYCHECK)) return null;
  try { return unseal(key, fs.readFileSync(KEYCHECK, "utf8")).toString() === PROBE; } catch (e) { return false; }
}

async function getKey() {
  const key = derive(await passphrase("HB_KEY", "Handbook key (code / answer): "));
  if (keyFits(key) === false) stop("Wrong key.");
  return key;
}

/* ---------- files ---------- */

function walk(dir, base = dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, base, out);
    else if (e.isFile()) out.push(path.relative(base, p).split(path.sep).join("/"));
  }
  return out.sort();
}

function put(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, data);
}

function prune(dir) {
  if (!fs.existsSync(dir)) return;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!e.isDirectory()) continue;
    const p = path.join(dir, e.name);
    prune(p);
    if (!fs.readdirSync(p).length) fs.rmdirSync(p);
  }
}

/* Every draft file and the sealed file it maps to. */
function draftMap() {
  const out = [];
  for (const f of walk(DRAFT)) {
    if (f === ".open") continue;
    if (f === "handbook.yml") out.push({ draft: f, sealed: SETTINGS });
    else if (f.startsWith("assets/")) {
      const name = f.slice(7);
      if (!ASSET.test(name)) stop(`draft/${f}: asset names are letters, digits, dot, dash, underscore, ending .png .jpg .gif .webp or .svg, with no folders.`);
      out.push({ draft: f, sealed: path.join(ASSETS, name + ".enc") });
    } else if (f.endsWith(".md")) {
      if (!SLUG.test(f.slice(0, -3))) stop(`draft/${f}: page names are lowercase letters, digits and dashes.`);
      out.push({ draft: f, sealed: path.join(PAGES, f + ".enc") });
    } else stop(`draft/${f}: not a page, an asset or handbook.yml. Move it out of draft/.`);
  }
  return out;
}

function sealedMap() {
  const out = [];
  if (fs.existsSync(SETTINGS)) out.push({ draft: "handbook.yml", sealed: SETTINGS });
  for (const f of walk(PAGES)) if (f.endsWith(".md.enc")) out.push({ draft: f.slice(0, -4), sealed: path.join(PAGES, f) });
  for (const f of walk(ASSETS)) if (f.endsWith(".enc")) out.push({ draft: "assets/" + f.slice(0, -4), sealed: path.join(ASSETS, f) });
  return out;
}

/* Sources as { settings, pages: Map slug -> text, assets: Map name -> Buffer }. */
function loadSealed(key) {
  const src = { settings: "", pages: new Map(), assets: new Map() };
  for (const m of sealedMap()) {
    const buf = readSealed(key, m.sealed);
    if (m.draft === "handbook.yml") src.settings = buf.toString("utf8");
    else if (m.draft.startsWith("assets/")) src.assets.set(m.draft.slice(7), buf);
    else src.pages.set(m.draft.slice(0, -3), buf.toString("utf8"));
  }
  return src;
}

function loadDraft() {
  const src = { settings: "", pages: new Map(), assets: new Map() };
  for (const m of draftMap()) {
    const buf = fs.readFileSync(path.join(DRAFT, m.draft));
    if (m.draft === "handbook.yml") src.settings = buf.toString("utf8");
    else if (m.draft.startsWith("assets/")) src.assets.set(m.draft.slice(7), buf);
    else src.pages.set(m.draft.slice(0, -3), buf.toString("utf8"));
  }
  return src;
}

/* ---------- front matter ---------- */

function fields(text, allowed, where) {
  const out = {};
  text.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim() || /^\s*#/.test(line)) return;
    const m = /^([a-z]+):(?:\s+(.*))?$/.exec(line.trimEnd());
    if (!m) stop(`${where}: line ${i + 1} is not "key: value".`);
    if (!allowed.includes(m[1])) stop(`${where}: unknown key "${m[1]}". Allowed: ${allowed.join(", ")}.`);
    if (m[1] in out) stop(`${where}: "${m[1]}" is set twice.`);
    let v = (m[2] || "").trim();
    const q = /^(["'])(.*)\1$/.exec(v);
    if (q) v = q[2];
    out[m[1]] = v;
  });
  return out;
}

function parsePage(slug, text) {
  const where = slug + ".md";
  const m = /^\uFEFF?---\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/.exec(text);
  if (!m) stop(`${where}: no front matter. The file must start with a --- block.`);
  const f = fields(m[1], ["title", "part", "section", "order", "clearance", "rev", "author", "summary"], where);
  if (!f.title) stop(`${where}: title is required.`);
  if (!/^[1-5]$/.test(f.clearance || "")) stop(`${where}: clearance must be a number from 1 to 5.`);
  if (!f.rev) stop(`${where}: rev is required (a date like 2026-01-31, or a number).`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(f.rev) && !/^\d+(\.\d+)*$/.test(f.rev)) stop(`${where}: rev must be a date (YYYY-MM-DD) or a number.`);
  if (/^\d{4}-/.test(f.rev) && Number.isNaN(Date.parse(f.rev))) stop(`${where}: rev is not a real date.`);
  if (f.order !== undefined && f.order !== "" && !/^-?\d+(\.\d+)?$/.test(f.order)) stop(`${where}: order must be a number.`);
  return {
    slug, title: f.title, part: f.part || "", section: f.section || "General",
    order: f.order ? Number(f.order) : 100, clearance: Number(f.clearance), rev: f.rev,
    author: f.author || "", summary: f.summary || "",
    body: text.slice(m[0].length)
  };
}

/* ---------- markdown ---------- */

const BOXES = { warning: "WARNING", notice: "NOTICE", hazard: "HAZARD", info: "FOR INFORMATION" };

function engine(settings) {
  const md = new MarkdownIt({ html: false, linkify: false, typographer: false });
  const esc = md.utils.escapeHtml;
  const tail = (tokens, i, name) => tokens[i].info.trim().slice(name.length).trim();
  const inline = (s, env) => md.renderInline(s, { slug: env.slug, pages: env.pages, assets: env.assets, errors: env.errors, used: env.used });
  md.use(footnote);

  for (const [kind, label] of Object.entries(BOXES)) {
    md.use(container, kind, {
      render(tokens, i, o, env) {
        if (tokens[i].nesting !== 1) return "</div></aside>\n";
        const t = tail(tokens, i, kind);
        return `<aside class="box box-${kind}"><p class="box-l"><b>${label}</b>${t ? `<span>${inline(t, env)}</span>` : ""}</p><div class="box-b">\n`;
      }
    });
  }
  md.use(container, "document", {
    render(tokens, i, o, env) {
      if (tokens[i].nesting !== 1) return "</section>\n";
      const t = tail(tokens, i, "document");
      return `<section class="memo"><p class="memo-lh">${esc(settings.letterhead)}</p>${t ? `<h3 class="memo-h">${inline(t, env)}</h3>` : ""}\n`;
    }
  });
  md.use(container, "log", {
    render(tokens, i, o, env) {
      if (tokens[i].nesting !== 1) return "</div></section>\n";
      const t = tail(tokens, i, "log");
      return `<section class="log"><p class="log-h"><b>LOG</b>${t ? `<span>${inline(t, env)}</span>` : ""}</p><div class="log-b">\n`;
    }
  });
  md.use(container, "collapsible", {
    render(tokens, i, o, env) {
      if (tokens[i].nesting !== 1) return "</div></details>\n";
      const t = tail(tokens, i, "collapsible");
      const a = t ? inline(t, env) : "Show", b = t ? inline(t, env) : "Hide";
      return `<details class="fold"><summary><span class="when-shut">+ ${a}</span><span class="when-open">- ${b}</span></summary><div class="fold-b">\n`;
    }
  });
  md.use(container, "clearance", {
    render(tokens, i, o, env) {
      if (tokens[i].nesting !== 1) return "</div></details>\n";
      const m = /^([1-5])(?:\s+(.*))?$/.exec(tail(tokens, i, "clearance"));
      if (!m) { env.errors.push(`${env.slug}.md: ":::clearance" needs a level from 1 to 5.`); return "<details><div>\n"; }
      return `<details class="clr clr-${m[1]}"><summary><span class="when-shut">LEVEL ${m[1]}. AUTHORISE TO OPEN</span><span class="when-open">LEVEL ${m[1]}. OPENED AND LOGGED</span>${m[2] ? `<span class="clr-t">${inline(m[2], env)}</span>` : ""}</summary><div class="clr-b">\n`;
    }
  });
  md.use(container, "footer", {
    render: (tokens, i) => tokens[i].nesting === 1 ? '<footer class="signoff">\n' : "</footer>\n"
  });
  md.use(container, "tabs", {
    render: (tokens, i) => tokens[i].nesting === 1 ? '<div class="tabs">\n' : (tokens[i].meta && tokens[i].meta.shut ? "</section>" : "") + "</div>\n"
  });

  /* "@tab Name" starts a panel inside :::tabs */
  md.block.ruler.before("paragraph", "hb_tab", (state, start, end, silent) => {
    if (state.sCount[start] - state.blkIndent >= 4) return false;
    const line = state.src.slice(state.bMarks[start] + state.tShift[start], state.eMarks[start]);
    const m = /^@tab[ \t]+(\S.*?)\s*$/.exec(line);
    if (!m) return false;
    if (silent) return true;
    const t = state.push("hb_tab", "", 0);
    t.meta = { name: m[1], shut: false, ok: false };
    t.map = [start, start + 1];
    state.line = start + 1;
    return true;
  }, { alt: ["paragraph", "reference", "blockquote", "list"] });
  md.renderer.rules.hb_tab = (tokens, i, o, env) => {
    const m = tokens[i].meta;
    if (!m.ok) { env.errors.push(`${env.slug}.md: "@tab ${m.name}" is outside a :::tabs block.`); return ""; }
    return `${m.shut ? "</section>" : ""}<section class="tab-p" data-tab="${esc(m.name)}"><h4 class="tab-n">${esc(m.name)}</h4>\n`;
  };

  /* [[slug]], [[slug|text]], [REDACTED], [DATA EXPUNGED] */
  md.inline.ruler.before("link", "hb_bracket", (state, silent) => {
    const s = state.src, p = state.pos;
    if (s.charCodeAt(p) !== 0x5B) return false;
    if (s.charCodeAt(p + 1) === 0x5B) {
      const e = s.indexOf("]]", p + 2);
      if (e < 0) return false;
      const inner = s.slice(p + 2, e);
      if (!inner.trim() || /[\[\]\n]/.test(inner)) return false;
      if (!silent) {
        const bar = inner.indexOf("|");
        const target = (bar < 0 ? inner : inner.slice(0, bar)).trim();
        const hash = target.indexOf("#");
        const t = state.push("hb_link", "", 0);
        t.meta = {
          slug: hash < 0 ? target : target.slice(0, hash),
          anchor: hash < 0 ? "" : target.slice(hash + 1),
          text: bar < 0 ? "" : inner.slice(bar + 1).trim()
        };
      }
      state.pos = e + 2;
      return true;
    }
    const m = /^\[(REDACTED|DATA EXPUNGED)\]/.exec(s.slice(p, p + 15));
    if (!m) return false;
    if (!silent) state.push("hb_redact", "", 0).content = m[0];
    state.pos = p + m[0].length;
    return true;
  });
  md.renderer.rules.hb_redact = (tokens, i) => `<span class="redact">${esc(tokens[i].content)}</span>`;
  md.renderer.rules.hb_link = (tokens, i, o, env) => {
    const m = tokens[i].meta, page = env.pages.get(m.slug);
    if (!page) { env.errors.push(`${env.slug}.md: [[${m.slug}]] points to a page that does not exist.`); return esc(m.text || m.slug); }
    return `<a class="il" href="#/${m.slug}${m.anchor ? "~" + esc(m.anchor) : ""}">${esc(m.text || page.title)}</a>`;
  };
  md.renderer.rules.hb_bar = (tokens, i) => `<span class="blk" role="img" aria-label="redacted">${esc(tokens[i].content.replace(/\S/g, "x"))}</span>`;

  md.core.ruler.push("hb_shape", state => {
    const T = state.Token, out = [], src = state.tokens;
    const tabs = [];
    let logs = 0, lines = 0;
    const ids = new Set();
    const plain = kids => kids.map(k => k.type === "softbreak" ? " " : k.children ? plain(k.children) : k.content).join("");

    for (let i = 0; i < src.length; i++) {
      const t = src[i];
      if (t.type === "container_tabs_open") tabs.push({ level: t.level, open: false });
      else if (t.type === "container_tabs_close") { const c = tabs.pop(); t.meta = { shut: !!(c && c.open) }; }
      else if (t.type === "hb_tab") {
        const c = tabs[tabs.length - 1];
        if (c && t.level === c.level + 1) { t.meta.ok = true; t.meta.shut = c.open; c.open = true; }
      }
      else if (t.type === "container_log_open") logs++;
      else if (t.type === "container_log_close") logs--;
      else if (t.type === "container_document_open" || t.type === "container_footer_open") lines++;
      else if (t.type === "container_document_close" || t.type === "container_footer_close") lines--;
      else if (t.type === "heading_open") {
        const base = plain(src[i + 1].children || []).toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "section";
        let id = base, n = 2;
        while (ids.has(id)) id = base + "-" + n++;
        ids.add(id);
        t.attrSet("id", id);
        src[i + 2].meta = { id };
      }
      else if (t.type === "th_open" || t.type === "td_open") {
        const m = /text-align:(\w+)/.exec(t.attrGet("style") || "");
        if (m) { t.attrs = t.attrs.filter(a => a[0] !== "style"); t.attrJoin("class", "a-" + m[1]); }
      }
      else if (t.type === "paragraph_open" && src[i + 1] && src[i + 1].type === "inline") {
        const kids = src[i + 1].children || [];
        /* an image alone on its line becomes a figure */
        if (kids.length && kids[0].type === "image") {
          const rest = plain(kids.slice(1)).trim();
          if (rest === "" || rest === "{.wide}") {
            const f = new T("hb_fig", "", 0);
            f.block = true; f.level = t.level;
            f.meta = { img: kids[0], wide: rest !== "" };
            out.push(f); i += 2; continue;
          }
        }
        /* in a document or a sign-off, a new line is a new line */
        if (lines > 0 && !logs) for (const k of kids) if (k.type === "softbreak") { k.type = "hardbreak"; k.tag = "br"; }
        /* in a log, each line is its own paragraph */
        if (logs > 0) {
          const groups = [[]];
          for (const k of kids) {
            if (k.type === "softbreak" || k.type === "hardbreak") groups.push([]);
            else if (k.type !== "text" || k.content) groups[groups.length - 1].push(k);
          }
          for (const g of groups) {
            if (!g.length) continue;
            const text = plain(g).trim();
            const po = new T("paragraph_open", "p", 1), il = new T("inline", "", 0), pc = new T("paragraph_close", "p", -1);
            po.block = pc.block = il.block = true; po.level = pc.level = t.level; il.level = t.level + 1;
            il.children = g; il.content = text;
            const s = g.findIndex(k => k.type === "strong_close");
            if (g[0].type === "strong_open" && s > 0 && /:$/.test(plain(g.slice(1, s)).trim())) { po.attrSet("class", "log-sp"); g[0].attrSet("class", "who"); }
            else if (/^<\s*(begin|end)\b[^<>]*>$/i.test(text)) po.attrSet("class", "log-mk");
            out.push(po, il, pc);
          }
          i += 2; continue;
        }
      }
      out.push(t);
    }
    state.tokens = out;

    /* ||text|| is a solid bar */
    const bars = kids => {
      const res = [];
      for (const k of kids) {
        if (k.children) k.children = bars(k.children);
        if (k.type !== "text" || !k.content.includes("||")) { res.push(k); continue; }
        let last = 0, m;
        const re = /\|\|(?=\S)([^|]*?\S)\|\|/g;
        while ((m = re.exec(k.content))) {
          if (m.index > last) { const x = new T("text", "", 0); x.content = k.content.slice(last, m.index); res.push(x); }
          const b = new T("hb_bar", "", 0); b.content = m[1]; res.push(b);
          last = re.lastIndex;
        }
        if (last < k.content.length) { const x = new T("text", "", 0); x.content = k.content.slice(last); res.push(x); }
      }
      return res;
    };
    for (const t of state.tokens) {
      if (t.type === "inline" && t.children) t.children = bars(t.children);
      if (t.type === "hb_fig" && t.meta.img.children) t.meta.img.children = bars(t.meta.img.children);
    }
  });

  const asset = (tok, env) => {
    const src = tok.attrGet("src") || "", m = /^assets\/(.+)$/.exec(src);
    if (!m || !ASSET.test(m[1])) { env.errors.push(`${env.slug}.md: image "${src}" must be a file in assets/, written as assets/name.png.`); return ""; }
    if (!env.assets.has(m[1])) { env.errors.push(`${env.slug}.md: image assets/${m[1]} is not in assets/.`); return ""; }
    env.used.add(m[1]);
    return m[1];
  };
  md.renderer.rules.hb_fig = (tokens, i, o, env) => {
    const { img, wide } = tokens[i].meta, name = asset(img, env);
    const cap = md.renderer.renderInline(img.children || [], o, env);
    return `<figure class="fig${wide ? " wide" : ""}"><img data-asset="${esc(name)}" alt="${esc(img.content)}">${cap ? `<figcaption>${cap}</figcaption>` : ""}</figure>\n`;
  };
  md.renderer.rules.image = (tokens, i, o, env) => `<img class="inl" data-asset="${esc(asset(tokens[i], env))}" alt="${esc(tokens[i].content)}">`;

  md.renderer.rules.heading_close = (tokens, i, o, env) => {
    const id = tokens[i].meta && tokens[i].meta.id;
    return `${id ? `<a class="anc" href="#/${env.slug}~${id}" aria-label="Link to this heading">#</a>` : ""}</${tokens[i].tag}>\n`;
  };
  md.renderer.rules.table_open = () => '<div class="tbl"><table>\n';
  md.renderer.rules.table_close = () => "</table></div>\n";
  md.renderer.rules.link_open = (tokens, i, o, env, self) => {
    const href = tokens[i].attrGet("href") || "";
    if (/^(https?:|mailto:)/i.test(href)) { tokens[i].attrSet("target", "_blank"); tokens[i].attrSet("rel", "noopener noreferrer"); }
    else if (!/^[#/]/.test(href)) env.errors.push(`${env.slug}.md: link "${href}" is not valid here. Use [[slug]] for another page, or a full https:// address.`);
    return self.renderToken(tokens, i, o);
  };
  return md;
}

const textOf = html => html
  .replace(/<span class="blk"[^>]*>[^<]*<\/span>/g, " ")
  .replace(/<a class="anc"[^>]*>#<\/a>/g, "")
  .replace(/<[^>]+>/g, " ")
  .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, "&")
  .replace(/\s+/g, " ").trim();

/* Parse and render everything. Returns the bundle and a list of problems. */
function compile(src) {
  const set = Object.assign({ name: "Handbook", letterhead: "SCP Foundation" },
    Object.fromEntries(Object.entries(fields(src.settings, ["name", "letterhead", "question"], "handbook.yml")).filter(e => e[1])));
  const pages = new Map();
  for (const [slug, text] of src.pages) pages.set(slug, parsePage(slug, text));
  const md = engine(set), errors = [], used = new Set(), list = [];
  for (const p of pages.values()) {
    const html = md.render(p.body, { slug: p.slug, pages, assets: src.assets, errors, used });
    list.push({ slug: p.slug, title: p.title, part: p.part, section: p.section, order: p.order, clearance: p.clearance, rev: p.rev, author: p.author, summary: p.summary, html, text: textOf(html) });
  }
  /* Parts by their lowest page, then sections by their lowest page, then pages. */
  const first = new Map(), low = (k, n) => first.set(k, Math.min(n, first.has(k) ? first.get(k) : Infinity));
  const pk = p => "p:" + p.part, sk = p => "s:" + p.part + "\n" + p.section;
  for (const p of list) { low(pk(p), p.order); low(sk(p), p.order); }
  list.sort((a, b) => first.get(pk(a)) - first.get(pk(b)) || a.part.localeCompare(b.part)
    || first.get(sk(a)) - first.get(sk(b)) || a.section.localeCompare(b.section)
    || a.order - b.order || a.title.localeCompare(b.title));
  const assets = {};
  for (const name of [...used].sort()) assets[name] = `data:${MIME[name.split(".").pop().toLowerCase()]};base64,${src.assets.get(name).toString("base64")}`;
  const unused = [...src.assets.keys()].filter(n => !used.has(n));
  return { bundle: { v: 1, n: set.name, pages: list, assets }, errors: [...new Set(errors)], unused, set };
}

/* ---------- commands ---------- */

async function cmdOpen(args) {
  const key = await getKey(), force = args.includes("--force");
  const keep = [];
  let n = 0;
  for (const m of sealedMap()) {
    const buf = readSealed(key, m.sealed), dst = path.join(DRAFT, m.draft);
    if (fs.existsSync(dst)) {
      if (fs.readFileSync(dst).equals(buf)) continue;
      if (!force) { keep.push(m.draft); continue; }
    }
    put(dst, buf); n++;
  }
  fs.mkdirSync(path.join(DRAFT, "assets"), { recursive: true });
  put(MARK, "");
  say(`Opened ${n} file${n === 1 ? "" : "s"} into ${rel(DRAFT)}/.`);
  if (keep.length) say(`Kept your edited copy of: ${keep.join(", ")}.\nRun "npm run open -- --force" to replace them with the sealed version.`);
}

async function cmdSeal() {
  if (!fs.existsSync(DRAFT)) stop('Nothing to seal: there is no draft/. Run "npm run open" first.');
  const sealed = sealedMap();
  if (sealed.length && !fs.existsSync(MARK)) stop('draft/ was never opened, so sealing it would delete the pages it lacks. Run "npm run open" first.');
  let key;
  if (fs.existsSync(KEYCHECK)) key = await getKey();
  else {
    const a = await passphrase("HB_KEY", "Handbook key (code / answer): ");
    if (!process.env.HB_KEY && await hidden("Again, to confirm: ") !== a) stop("The two entries differ.");
    key = derive(a);
    for (const m of sealed) readSealed(key, m.sealed);
  }
  const drafts = draftMap();
  const { errors } = compile(loadDraft());
  if (errors.length) stop("Not sealed. Fix these first:\n  " + errors.join("\n  "));
  let wrote = 0, same = 0, gone = 0;
  const want = new Set(drafts.map(m => m.sealed));
  for (const m of drafts) {
    const buf = fs.readFileSync(path.join(DRAFT, m.draft));
    if (fs.existsSync(m.sealed) && readSealed(key, m.sealed).equals(buf)) { same++; continue; }
    put(m.sealed, seal(key, buf)); wrote++;
  }
  for (const m of sealed) if (!want.has(m.sealed)) { fs.rmSync(m.sealed); gone++; }
  prune(PAGES);
  if (!fs.existsSync(KEYCHECK)) put(KEYCHECK, seal(key, Buffer.from(PROBE)));
  put(MARK, "");
  say(`Sealed: ${wrote} written, ${same} unchanged, ${gone} removed.`);
}

function cmdNew(args) {
  const slug = args[0], title = args.slice(1).join(" ").trim();
  if (!slug || !SLUG.test(slug)) stop('Usage: npm run new -- <slug> ["Title"]\nThe slug is lowercase letters, digits and dashes, with / for a folder.');
  if (sealedMap().length && !fs.existsSync(MARK)) stop('Run "npm run open" first, so draft/ holds the current pages.');
  const dst = path.join(DRAFT, slug + ".md");
  if (fs.existsSync(dst) || fs.existsSync(path.join(PAGES, slug + ".md.enc"))) stop(`${slug} already exists.`);
  const name = title || slug.split("/").pop().replace(/-/g, " ").replace(/^./, c => c.toUpperCase());
  put(dst, `---\ntitle: ${name}\npart: Handbook\nsection: General\norder: 100\nclearance: 2\nrev: ${new Date().toISOString().slice(0, 10)}\nauthor:\nsummary:\n---\n\n`);
  if (!fs.existsSync(MARK)) put(MARK, "");
  say(`Created ${rel(dst)}`);
}

function output(key, src, out) {
  const { bundle, errors, unused, set } = compile(src);
  if (errors.length) stop("Build failed:\n  " + errors.join("\n  "));
  if (!set.question) stop("Build failed:\n  handbook.yml has no question: line. The prompt needs one.");
  fs.mkdirSync(out, { recursive: true });
  for (const f of walk(VIEWER)) put(path.join(out, f), fs.readFileSync(path.join(VIEWER, f)));
  const data = seal(key, Buffer.from(JSON.stringify(bundle)));
  put(path.join(out, "data.enc"), data);
  put(path.join(out, "q.enc"), seal(codeKey(), Buffer.from(set.question.toUpperCase())));
  return { pages: bundle.pages.length, assets: Object.keys(bundle.assets).length, size: data.length, unused };
}

function report(r, out) {
  say(`Built ${r.pages} page${r.pages === 1 ? "" : "s"} and ${r.assets} image${r.assets === 1 ? "" : "s"} into ${path.relative(process.cwd(), out) || "."} (data.enc ${(r.size / 1024).toFixed(1)} KB).`);
  if (r.unused.length) say(`Not used by any page, left out: ${r.unused.join(", ")}.`);
  if (r.size > LIMIT) say(`WARNING: data.enc is over 5 MB. Readers download all of it before the first page shows. Shrink the images.`);
}

function flag(args, name) {
  const i = args.indexOf(name);
  return i < 0 ? null : (args[i + 1] || stop(`${name} needs a value.`));
}

async function cmdBuild(args) {
  const key = await getKey();
  const out = path.resolve(flag(args, "--out") || path.join(REPO, "_site", SERVED));
  report(output(key, args.includes("--draft") ? loadDraft() : loadSealed(key), out), out);
}

async function cmdPreview(args) {
  const key = await getKey();
  const port = Number(flag(args, "--port") || 8765);
  const site = path.join(REPO, "_site"), out = path.join(site, SERVED);
  const fromDraft = fs.existsSync(MARK) && !args.includes("--sealed");
  const stamp = () => fromDraft ? walk(DRAFT).map(f => f + fs.statSync(path.join(DRAFT, f)).mtimeMs).join("|") : "";
  let last = null;
  const build = () => {
    const s = stamp();
    if (s === last) return;
    last = s;
    try { report(output(key, fromDraft ? loadDraft() : loadSealed(key), out), out); }
    catch (e) { if (!(e instanceof Stop)) throw e; say(e.message); }
  };
  fs.mkdirSync(site, { recursive: true });
  for (const f of ["index.html", "404.html", "robots.txt"]) {
    if (fs.existsSync(path.join(REPO, f))) fs.copyFileSync(path.join(REPO, f), path.join(site, f));
  }
  build();
  const types = { html: "text/html; charset=utf-8", css: "text/css; charset=utf-8", js: "text/javascript; charset=utf-8", txt: "text/plain; charset=utf-8", enc: "text/plain; charset=utf-8" };
  http.createServer((req, res) => {
    let p;
    try { p = decodeURIComponent(new URL(req.url, "http://x").pathname); } catch (e) { p = "/"; }
    if (p === `/${SERVED}/data.enc`) build();
    let file = path.join(site, path.normalize(p));
    if (!(file === site || file.startsWith(site + path.sep))) file = site;
    if (fs.existsSync(file) && fs.statSync(file).isDirectory()) {
      if (!p.endsWith("/")) { res.writeHead(301, { Location: p + "/" }); return res.end(); }
      file = path.join(file, "index.html");
    }
    let code = 200;
    if (!fs.existsSync(file)) { file = path.join(site, "404.html"); code = 404; }
    if (!fs.existsSync(file)) { res.writeHead(404); return res.end("Not found"); }
    res.writeHead(code, { "Content-Type": types[path.extname(file).slice(1)] || "application/octet-stream", "Cache-Control": "no-store" });
    fs.createReadStream(file).pipe(res);
  }).listen(port, () => {
    say(`Serving the site on http://localhost:${port}/ and the directory on http://localhost:${port}/${SERVED}/`);
    say(fromDraft ? "Showing draft/. Reload the browser after each edit." : "Showing the sealed pages.");
  });
}

async function cmdCheck() {
  const bad = [];
  let tracked;
  try { tracked = execFileSync("git", ["ls-files", "-z"], { cwd: REPO, maxBuffer: 1 << 28 }).toString().split("\0").filter(f => f && fs.existsSync(path.join(REPO, f))); }
  catch (e) { stop("check needs git: it reads the list of tracked files."); }
  try { execFileSync("git", ["check-ignore", "-q", "handbook/draft/x.md"], { cwd: REPO }); }
  catch (e) { bad.push(".gitignore does not ignore handbook/draft/."); }

  for (const f of tracked) {
    if (!f.startsWith("handbook/")) continue;
    if (f.startsWith("handbook/draft/")) bad.push(`${f}: draft files must never be committed.`);
    else if (/^handbook\/(pages|assets)\//.test(f) && !f.endsWith(".enc")) bad.push(`${f}: only sealed .enc files belong here.`);
    else if (f.endsWith(".md") && f !== "handbook/README.md") bad.push(`${f}: plain Markdown under handbook/. Pages go in draft/ and are committed sealed.`);
    else if (/\.(png|jpe?g|gif|webp|svg|bmp|tiff?|pdf)$/i.test(f)) bad.push(`${f}: unsealed image. Put it in draft/assets/ and seal it.`);
    else if (f.endsWith(".enc") && !/^[A-Za-z0-9+/=\s]+$/.test(fs.readFileSync(path.join(REPO, f), "utf8"))) bad.push(`${f}: not a sealed file.`);
  }
  if (bad.length) stop("Check failed:\n  " + bad.join("\n  "));

  const key = await getKey();
  const src = loadSealed(key);
  const { errors } = compile(src);
  bad.push(...errors);

  /* The key, either half of it, and the handbook's own name must not be written anywhere. */
  const own = fields(src.settings, ["name", "letterhead", "question"], "handbook.yml");
  const secret = [given.raw, given.code, given.answer].filter(s => s.length >= 6).map(s => s.toLowerCase());
  const named = [own.name, own.letterhead].filter(s => s && s.length >= 6).map(s => s.toLowerCase());

  /* Look for page text or images that slipped into a committed file in the clear. */
  const marks = [];
  for (const [slug, text] of src.pages) {
    const lines = parsePage(slug, text).body.split(/\r?\n/).map(l => l.trim())
      .filter(l => l.length >= 32 && l.split(/\s+/).filter(w => /[A-Za-z]{2}/.test(w)).length >= 4);
    for (const l of [...new Set(lines)].sort((a, b) => b.length - a.length).slice(0, 6)) marks.push({ slug, line: l });
  }
  const sums = new Map([...src.assets].map(([n, b]) => [createHash("sha256").update(b).digest("hex"), n]));
  for (const f of tracked) {
    const file = path.join(REPO, f);
    if (!fs.existsSync(file) || !fs.statSync(file).isFile()) continue;
    const buf = fs.readFileSync(file);
    const hit = sums.get(createHash("sha256").update(buf).digest("hex"));
    if (hit) bad.push(`${f}: this is the image ${hit}, unsealed.`);
    const text = buf.toString("utf8"), low = text.toLowerCase();
    if (secret.some(s => low.includes(s))) bad.push(`${f}: holds the handbook key, or one part of it, in the clear.`);
    if (named.some(s => low.includes(s))) bad.push(`${f}: holds the handbook's name or letterhead in the clear.`);
    const m = marks.find(x => text.includes(x.line));
    if (m) bad.push(`${f}: holds text from the page "${m.slug}" in the clear.`);
  }
  if (bad.length) stop("Check failed:\n  " + bad.join("\n  "));
  say(`Check passed: ${src.pages.size} page${src.pages.size === 1 ? "" : "s"}, ${src.assets.size} image${src.assets.size === 1 ? "" : "s"}, nothing in the clear.`);
}

async function cmdRekey() {
  const old = await getKey();
  const src = sealedMap().map(m => ({ m, buf: readSealed(old, m.sealed) }));
  const a = await passphrase("HB_KEY_NEW", "New handbook key (code / answer): ");
  if (!process.env.HB_KEY_NEW && await hidden("Again, to confirm: ") !== a) stop("The two entries differ.");
  const key = derive(a);
  for (const { m, buf } of src) put(m.sealed, seal(key, buf));
  put(KEYCHECK, seal(key, Buffer.from(PROBE)));
  say(`Re-sealed ${src.length} file${src.length === 1 ? "" : "s"} under the new key. Update the HANDBOOK_KEY secret before merging.`);
}

const cmds = { open: cmdOpen, seal: cmdSeal, new: cmdNew, build: cmdBuild, preview: cmdPreview, check: cmdCheck, rekey: cmdRekey };
const [name, ...rest] = process.argv.slice(2);
if (!cmds[name]) {
  say("Usage: node tools/hb.mjs <open|seal|new|build|preview|check|rekey>");
  process.exit(name ? 1 : 0);
}
try { await cmds[name](rest); }
catch (e) {
  if (!(e instanceof Stop)) throw e;
  process.stderr.write(e.message + "\n");
  process.exit(1);
}
