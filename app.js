// FamVault web app — serverless: every device keeps the encrypted vault and syncs through
// each person's own Google Drive or OneDrive. No frameworks, no inline scripts, no innerHTML with user data.
import * as C from "./crypto.js";
import { FamVault, FamVaultError, PROVIDERS, STORAGE_NAME, CLOUD } from "./core.js";
import { LocalDrive } from "./localdrive.js";
import { CloudDrive, storageSession } from "./clouddrive.js";
import { GoogleDrive } from "./drive.js";
import { OneDrive } from "./onedrive.js";
import { IdbStore } from "./store-idb.js";
import { readImport, SOURCES } from "./importers.js";
import { native } from "./native.js";
import { bioAvailable, protectorFor } from "./bio.js";
import { createAuth, AuthNeeded } from "./auth.js";
import config from "./config.js";

const $app = document.getElementById("app");
const auth = createAuth(config);
const store = new IdbStore();
const ANDROID_APK_URL = config.credsafeApi ? new URL("../downloads/CredSafe-android.apk", config.credsafeApi.replace(/\/$/, "") + "/").href.replace("/api/../", "/") : "https://github.com/eric5474/famvault-app#android-app";
// CredSafe Cloud (the app's own server on Cloudflare): on when config names its API, or when the app is served by it
const cloud = new CloudDrive({ api: config.credsafeApi || "api", session: storageSession() });
const cloudAuth = { provider: "credsafe", hasToken: () => cloud.hasSession(), async signIn() { if (!cloud.hasSession()) throw new Error("Unlock CredSafe to sign in to CredSafe Cloud again"); }, async getToken() { return ""; }, signOut: () => cloud.signOut() };
{ const of = auth.of; auth.of = (p) => (p === "credsafe" ? cloudAuth : of(p)); }
let cloudReady = null;
function detectCloud() {
  if (cloudReady) return cloudReady;
  if (config.mode === "mock" && !config.credsafeApi) return (cloudReady = Promise.resolve(false));
  cloudReady = (async () => {
    try {
      const ctl = new AbortController(); setTimeout(() => ctl.abort(), 2500);
      const r = await fetch(new URL((config.credsafeApi || "api").replace(/\/$/, "") + "/health", location.href), { signal: ctl.signal });
      const ok = r.ok && (await r.json()).app === "CredSafe Cloud";
      if (ok && !auth.enabled.includes("credsafe")) auth.enabled.unshift("credsafe");
      return ok;
    } catch { return false; }
  })();
  return cloudReady;
}
const fv = new FamVault({
  drives: {
    local: new LocalDrive({ store }),
    google: new GoogleDrive({ base: config.driveBase || "https://www.googleapis.com", getToken: () => auth.google.getToken(), apiKey: config.googleApiKey || (config.mode === "mock" ? "mock-key" : "") }),
    microsoft: new OneDrive({ base: config.graphBase || "https://graph.microsoft.com", getToken: (o) => auth.microsoft.getToken(o) }),
    credsafe: cloud,
  },
  store,
});
const home = () => fv.provider || "google";
const storageOf = (p = home()) => STORAGE_NAME[p];

// Links people send each other: …/#join=<contact card> (an invite to sign up) and …/#card=<card> (the reply).
const appUrl = () => location.origin + location.pathname;
const inviteLink = () => `${appUrl()}#join=${fv.myCard()}`;
const replyLink = () => `${appUrl()}#card=${fv.myCard()}`;
function readLink() {
  const m = location.hash.match(/^#(join|card)=(FVC1\.[A-Za-z0-9_-]+)$/);
  if (m) {
    try { sessionStorage.setItem("famvault.link", JSON.stringify({ kind: m[1], card: m[2] })); } catch { /* */ }
    history.replaceState(null, "", location.pathname + location.search);
  }
  try { return JSON.parse(sessionStorage.getItem("famvault.link")); } catch { return null; }
}
let pendingLink = readLink();
const clearPendingLink = () => { pendingLink = null; try { sessionStorage.removeItem("famvault.link"); } catch { /* */ } };
// a link opened while FamVault is already open in this tab
addEventListener("hashchange", () => { pendingLink = readLink(); if (pendingLink && fv.unlocked) handlePendingLink(); });
const PREFS_KEY = "famvault.prefs";
const prefs = Object.assign({ autolockMin: 10, clipboardSec: 45 }, (() => { try { return JSON.parse(localStorage.getItem(PREFS_KEY)) || {}; } catch { return {}; } })());
const savePrefs = () => { try { localStorage.setItem(PREFS_KEY, JSON.stringify(prefs)); } catch { /* */ } };

// ---------------- tiny DOM helpers ----------------
function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "value") n.value = v;
    else if (k === "checked") n.checked = !!v;
    else if (k === "style") n.style.cssText = v;
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat(Infinity)) if (c !== null && c !== undefined && c !== false) n.append(c instanceof Node ? c : String(c));
  return n;
}
const ICONS = {
  logo: '<g transform="scale(.32)"><path fill="currentColor" fill-rule="nonzero" d="M50 6 L86 18 V46 C86 70 70 86 50 94 C30 86 14 70 14 46 V18 Z M44.3 49.2 L39 72 H61 L55.7 49.2 A10 10 0 1 0 44.3 49.2 Z"/></g>',
  fingerprint: '<path d="M6.5 7.5A7 7 0 0 1 19 12v1.5M5 11.2V12a14 14 0 0 0 1.2 5.6M12 5a7 7 0 0 0-2 .3"/><path d="M8.6 20a11 11 0 0 1-1.1-8 4.5 4.5 0 0 1 9 .5v1a14 14 0 0 1-.9 5"/><path d="M12 12v1.5a10 10 0 0 0 1.6 5.5M18.5 17.3a16 16 0 0 0 .5-3.3"/>',
  all: '<path d="M4 6h16M4 12h16M4 18h16"/>', star: '<path d="m12 3 2.7 5.6 6.1.9-4.4 4.3 1 6.1L12 17l-5.4 2.9 1-6.1-4.4-4.3 6.1-.9z"/>',
  vault: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="12" cy="12" r="3"/><path d="M12 9V7M15 12h2"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.6 3.3-5.5 6.5-5.5s5.9 1.9 6.5 5.5"/><circle cx="17" cy="9" r="2.6"/><path d="M17 14.2c2.4.2 4.1 1.8 4.6 4.8"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8M16 7l2 2M14 9l2 2"/>', passkey: '<circle cx="9" cy="7" r="3.5"/><path d="M3 20c.5-3.6 3-5.6 6-5.6 1.3 0 2.5.4 3.4 1"/><circle cx="17" cy="14" r="2.6"/><path d="M17 16.6V22m0-2h2"/>',
  import: '<path d="M12 3v12m0 0-4-4m4 4 4-4M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4"/>', gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1"/>',
  shield: '<path d="M12 3 4 6v6c0 4.8 3.4 8.9 8 10 4.6-1.1 8-5.2 8-10V6z"/><path d="m9 12 2 2 4-4"/>', plus: '<path d="M12 5v14M5 12h14"/>',
  copy: '<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
  eye: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>', eyeoff: '<path d="M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4M6.6 6.6C3.7 8.4 2 12 2 12s3.6 7 10 7a9.7 9.7 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
  open: '<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>', back: '<path d="m15 18-6-6 6-6"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/>', trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>', lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.3-5.7M20 4v5h-5"/>', dice: '<rect x="4" y="4" width="16" height="16" rx="3"/><circle cx="9" cy="9" r="1" fill="currentColor"/><circle cx="15" cy="15" r="1" fill="currentColor"/><circle cx="15" cy="9" r="1" fill="currentColor"/><circle cx="9" cy="15" r="1" fill="currentColor"/>',
  note: '<path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>', card: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 10h18M7 15h4"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>', dots: '<circle cx="5" cy="12" r="1.4" fill="currentColor"/><circle cx="12" cy="12" r="1.4" fill="currentColor"/><circle cx="19" cy="12" r="1.4" fill="currentColor"/>',
  cloud: '<path d="M7 18h10a4 4 0 0 0 .6-7.95A6 6 0 0 0 6.1 9.1 4.5 4.5 0 0 0 7 18z"/>', qr: '<rect x="4" y="4" width="6" height="6"/><rect x="14" y="4" width="6" height="6"/><rect x="4" y="14" width="6" height="6"/><path d="M14 14h2v2h-2zM18 14h2M14 18h2M18 18h2v2"/>',
  chat: '<path d="M4 5h16v11H9l-5 4z"/><path d="M8 9h8M8 12h5"/>', send: '<path d="M4 12 20 4l-6 16-3-7z"/><path d="m11 13 9-9"/>',
  timer: '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.5 2.5M9 2h6"/>', keep: '<path d="M6 3h12v18l-6-4-6 4z"/>',
  clip: '<path d="m20 11-8 8a5 5 0 0 1-7-7l8.5-8.5a3.3 3.3 0 0 1 4.7 4.7L9.7 16.7a1.7 1.7 0 0 1-2.4-2.4L15 6.6"/>',
  play: '<path d="M8 5v14l11-7z" fill="currentColor"/>', save: '<path d="M12 4v11m0 0-4-4m4 4 4-4M5 20h14"/>',
  camera: '<path d="M4 8h3l2-3h6l2 3h3v11H4z"/><circle cx="12" cy="13" r="3.5"/>', join: '<path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4M10 17l5-5-5-5M15 12H3"/>',
};
function icon(name) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", name === "logo" ? "0 0 32 32" : "0 0 24 24");
  if (name !== "logo") for (const [k, v] of Object.entries({ fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round" })) s.setAttribute(k, v);
  s.innerHTML = ICONS[name] || ""; // static, trusted markup
  return s;
}

function logoMark() { // CredSafe: a shield whose keyhole is a person (the family, protected)
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 512 512"); s.setAttribute("aria-hidden", "true");
  s.innerHTML = `<rect width="512" height="512" rx="116" fill="#5B3FF0"/><g transform="translate(96 96) scale(3.2)"><path fill="#fff" d="M50 6 L86 18 V46 C86 70 70 86 50 94 C30 86 14 70 14 46 V18 Z M44.3 49.2 L39 72 H61 L55.7 49.2 A10 10 0 1 0 44.3 49.2 Z"/></g>`; // static, trusted markup
  return el("span", { class: "mark" }, s);
}
const brand = () => el("div", { class: "brand" }, logoMark(), el("span", {}, "Cred", el("b", {}, "Safe")));
/** The providers' own marks, as their sign-in button guidelines ask. */
function providerMark(p) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("aria-hidden", "true"); s.setAttribute("class", "pmark");
  s.innerHTML = p === "credsafe"
    ? '<rect x="1" y="1" width="22" height="22" rx="6" fill="#5B3FF0"/><g transform="translate(4.2 3.8) scale(.156)"><path fill="#fff" fill-rule="evenodd" d="M50 6 L86 18 V46 C86 70 70 86 50 94 C30 86 14 70 14 46 V18 Z M44.3 49.2 L39 72 H61 L55.7 49.2 A10 10 0 1 0 44.3 49.2 Z"/></g>'
    : p === "local"
    ? '<rect x="6" y="2" width="12" height="20" rx="2.5" fill="none" stroke="currentColor" stroke-width="1.8"/><circle cx="12" cy="18" r="1.1" fill="currentColor"/>'
    : p === "microsoft"
    ? '<rect x="2" y="2" width="9.5" height="9.5" fill="#F25022"/><rect x="12.5" y="2" width="9.5" height="9.5" fill="#7FBA00"/><rect x="2" y="12.5" width="9.5" height="9.5" fill="#00A4EF"/><rect x="12.5" y="12.5" width="9.5" height="9.5" fill="#FFB900"/>'
    : '<path fill="#4285F4" d="M22.6 12.3c0-.8-.1-1.6-.2-2.3H12v4.4h5.9a5 5 0 0 1-2.2 3.3v2.7h3.6c2.1-1.9 3.3-4.8 3.3-8.1z"/><path fill="#34A853" d="M12 23c3 0 5.5-1 7.3-2.7l-3.6-2.7c-1 .7-2.2 1-3.7 1-2.9 0-5.3-1.9-6.2-4.5H2.1v2.8A11 11 0 0 0 12 23z"/><path fill="#FBBC05" d="M5.8 14.1a6.6 6.6 0 0 1 0-4.2V7.1H2.1a11 11 0 0 0 0 9.8z"/><path fill="#EA4335" d="M12 5.4c1.6 0 3.1.6 4.2 1.7l3.2-3.2A11 11 0 0 0 2.1 7.1l3.7 2.8C6.7 7.3 9.1 5.4 12 5.4z"/>'; // static, trusted markup
  return s;
}
function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg; t.classList.add("show");
  clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.remove("show"), 2600);
}
function hue(s) { let h = 0; for (const ch of s || "?") h = (h * 31 + ch.charCodeAt(0)) % 360; return h; }
function tile(text) {
  const letter = (text || "?").replace(/^https?:\/\/(www\.)?/, "").trim().charAt(0).toUpperCase() || "?";
  const h = hue(text);
  return el("div", { class: "favicon", style: `background:linear-gradient(135deg,hsl(${h} 62% 52%),hsl(${(h + 28) % 360} 58% 40%))` }, letter);
}
function avatar(name) { return el("div", { class: "avatar", style: `background:hsl(${hue(name)} 50% 45%)` }, (name || "?").charAt(0).toUpperCase()); }
function fmtDate(ts) { return ts ? new Date(ts).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—"; }
function ago(ts) {
  if (!ts) return "never";
  const s = Math.round((Date.now() - ts) / 1000);
  return s < 45 ? "just now" : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : fmtDate(ts);
}
const errMsg = (e) => (e instanceof Error ? e.message : String(e));

async function copy(text, what = "Copied") {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} — clears in ${prefs.clipboardSec}s`);
    clearTimeout(copy._t);
    copy._t = setTimeout(async () => { try { if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText(""); } catch { /* */ } }, prefs.clipboardSec * 1000);
  } catch { toast("Couldn't copy (clipboard needs HTTPS)"); }
}
const utf8b64 = (text) => C.b64(new TextEncoder().encode(text));
function download(filename, content, type = "text/plain") {
  // inside the Android app there's no browser download: ask Android where to save it
  if (native.can("saveFile")) {
    native.call("saveFile", filename, type, utf8b64(content)).then((r) => { if (r.ok) toast(`Saved ${r.name || filename}`); else if (r.code !== "cancelled") toast(r.message || "Couldn't save the file"); });
    return;
  }
  const a = el("a", { href: URL.createObjectURL(new Blob([content], { type })), download: filename });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

// ---------------- QR codes ----------------
function qrNode(text, size = 300) {
  const q = window.qrcode(0, "L"); q.addData(text); q.make();
  const n = q.getModuleCount(), cell = Math.max(2, Math.floor(size / (n + 8)));
  const cv = el("canvas", { width: (n + 8) * cell, height: (n + 8) * cell, class: "qr", "aria-label": "QR code" });
  const g = cv.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, cv.width, cv.height); g.fillStyle = "#000";
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (q.isDark(r, c)) g.fillRect((c + 4) * cell, (r + 4) * cell, cell, cell);
  return cv;
}
/** Show a code as QR + text with copy/share buttons. */
function codeBox(code, label) {
  return el("div", { class: "code-box stack" },
    el("div", { style: "text-align:center" }, qrNode(code)),
    el("div", { class: "mono small code-text" }, code),
    el("div", { class: "row", style: "justify-content:center;flex-wrap:wrap" },
      el("button", { type: "button", class: "btn sm", onclick: () => copy(code, `${label} copied`) }, icon("copy"), "Copy"),
      navigator.share ? el("button", { type: "button", class: "btn sm", onclick: () => navigator.share({ text: code }).catch(() => {}) }, "Share…") : null));
}
/** Scan a QR code with the camera. Resolves with the text, or null. */
function scanQr() {
  return new Promise(async (resolve) => {
    let stream, stopped = false;
    const video = el("video", { playsinline: true, muted: true, style: "width:100%;border-radius:12px;background:#000" });
    const cv = document.createElement("canvas");
    const stop = (v) => { stopped = true; stream?.getTracks().forEach((t) => t.stop()); ov.remove(); resolve(v); };
    const ov = el("div", { class: "overlay" }, el("div", { class: "dialog" }, el("header", {}, el("h3", {}, "Scan QR code"), el("button", { class: "icon-btn", onclick: () => stop(null) }, icon("x"))),
      el("div", { class: "body" }, video, el("p", { class: "small muted" }, "Point the camera at the code on the other phone."))));
    document.body.append(ov);
    try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } }); }
    catch { stop(null); toast("Camera not available — paste the code instead"); return; }
    video.srcObject = stream; await video.play();
    const tick = () => {
      if (stopped) return;
      if (video.videoWidth) {
        cv.width = video.videoWidth; cv.height = video.videoHeight;
        const g = cv.getContext("2d", { willReadFrequently: true }); g.drawImage(video, 0, 0);
        const r = window.jsQR(g.getImageData(0, 0, cv.width, cv.height).data, cv.width, cv.height);
        if (r?.data) return stop(r.data);
      }
      requestAnimationFrame(tick);
    };
    tick();
  });
}
/** Text area + "scan" button for receiving a code. */
function codeInput(placeholder) {
  const ta = el("textarea", { class: "mono small", rows: 3, placeholder, spellcheck: "false", autocomplete: "off" });
  const node = el("div", { class: "stack" }, ta, navigator.mediaDevices ? el("button", { type: "button", class: "btn sm", onclick: async () => { const t = await scanQr(); if (t) { ta.value = t; ta.dispatchEvent(new Event("input")); } } }, icon("camera"), "Scan QR code") : null);
  return { ta, node };
}

// ---------------- dialogs & forms ----------------
function dialog(title, body, buttons = []) {
  return new Promise((resolve) => {
    const close = (v) => { ov.remove(); document.removeEventListener("keydown", onKey); resolve(v); };
    const onKey = (e) => { if (e.key === "Escape") close(null); };
    const ov = el("div", { class: "overlay", onclick: (e) => { if (e.target === ov) close(null); } },
      el("div", { class: "dialog", role: "dialog", "aria-modal": "true" },
        el("header", {}, el("h3", {}, title), el("button", { class: "icon-btn", "aria-label": "Close", onclick: () => close(null) }, icon("x"))),
        el("div", { class: "body" }, body),
        buttons.length ? el("footer", {}, buttons.map((b) => el("button", { class: "btn " + (b.cls || ""), onclick: async (e) => {
          if (b.onClick) { e.target.disabled = true; try { const r = await b.onClick(); if (r !== false) close(r ?? b.value); } finally { e.target.disabled = false; } }
          else close(b.value);
        } }, b.label))) : null));
    document.addEventListener("keydown", onKey);
    document.body.append(ov);
    ov.querySelector("input, select, textarea")?.focus();
  });
}
const closeDialogs = () => document.querySelectorAll(".overlay").forEach((o) => o.remove());
const confirmDialog = (title, msg, okLabel = "Confirm", danger = true) =>
  dialog(title, el("p", { style: "margin:0" }, msg), [{ label: "Cancel", value: false }, { label: okLabel, value: true, cls: danger ? "danger solid" : "primary" }]);

function passwordField(props = {}) {
  const input = el("input", { type: "password", autocomplete: props.autocomplete || "current-password", ...props });
  const btn = el("button", { type: "button", class: "icon-btn", "aria-label": "Show password", onclick: () => {
    input.type = input.type === "password" ? "text" : "password"; btn.replaceChildren(icon(input.type === "password" ? "eye" : "eyeoff"));
  } }, icon("eye"));
  return { input, node: el("div", { class: "row", style: "position:relative" }, input, el("div", { style: "position:absolute;right:4px" }, btn)) };
}
function strengthBar(input) {
  const bar = el("div"); const lbl = el("div", { class: "small muted", style: "margin-top:4px" });
  const colors = ["transparent", "var(--danger)", "var(--warn)", "var(--accent-2)", "var(--ok)"];
  const upd = () => { const s = C.strength(input.value); bar.style.cssText = `width:${s.score * 25}%;background:${colors[s.score]}`; lbl.textContent = input.value ? `${s.label} · about ${s.bits} bits` : ""; };
  input.addEventListener("input", upd); upd();
  return el("div", {}, el("div", { class: "strength" }, bar), lbl);
}
function newPasswordFields(label = "Master password") {
  const a = passwordField({ required: true, autocomplete: "new-password" });
  const b = passwordField({ required: true, autocomplete: "new-password" });
  return {
    a, nodes: [el("label", { class: "field" }, el("span", {}, label), a.node, strengthBar(a.input)), el("label", { class: "field" }, el("span", {}, "Type it again"), b.node)],
    check() {
      if (a.input.value !== b.input.value) throw new Error("Passwords don't match");
      if (a.input.value.length < 10) throw new Error("Use at least 10 characters — a few random words works well");
      if (C.strength(a.input.value).score < 2) throw new Error("That password is too easy to guess");
    },
  };
}
function formHandler(form, errBox, fn) {
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = form.querySelector("button[type=submit]");
    errBox.classList.add("hidden");
    btn.disabled = true; const label = btn.textContent; btn.textContent = "Working…";
    try { await fn(); } catch (err) { errBox.textContent = errMsg(err); errBox.classList.remove("hidden"); }
    finally { btn.disabled = false; btn.textContent = label; }
  });
}
const lab = (t, ...n) => el("label", { class: "field" }, el("span", {}, t), ...n);
function authShell(...content) { $app.replaceChildren(el("div", { class: "auth" }, el("div", { class: "auth-card" }, brand(), ...content))); }

// ---------------- start-up & sign-in ----------------
async function boot() {
  if ("serviceWorker" in navigator && location.protocol === "https:" && !native.available) navigator.serviceWorker.register("sw.js").catch(() => {});
  // Android back button: close the top dialog, then the open item, then go back to the list
  native.onBack(() => {
    const ov = [...document.querySelectorAll(".overlay")].pop();
    if (ov) { ov.querySelector("header .icon-btn")?.click(); return true; }
    if (!fv.unlocked) return false;
    if (state.editing || state.showDetail) { state.editing = null; state.showDetail = false; render(); return true; }
    if (state.view === "chats" && state.chatWith) { state.chatWith = null; render(); return true; }
    if (state.view !== "items") { go("items"); return true; }
    return false;
  });
  if (!window.isSecureContext) return authShell(el("div", { class: "error", style: "margin-top:18px" }, "Open CredSafe over HTTPS (or on localhost). Browsers block the encryption features on insecure pages."));
  await detectCloud();
  if (!auth.enabled.length) return authShell(el("div", { class: "error", style: "margin-top:18px" }, "This copy of CredSafe isn't configured yet: add a Google and/or Microsoft client ID to config.js (see README)."));
  const dev = await fv.deviceInfo();
  if (dev.secretKey && await fv.localAccount()) return renderUnlock(); // works offline; storage connects after unlock
  const p = await fv.localProvider();
  if (p && auth.of(p).hasToken()) return afterConnect(p);
  renderWelcome();
}

/** The one place everybody starts: sign up or sign in with Google or Microsoft. */
function renderWelcome() {
  const err = el("div", { class: "error hidden" });
  const inviter = pendingLink?.kind === "join" ? (() => { try { return JSON.parse(new TextDecoder().decode(C.unb64u(pendingLink.card.slice(5)))).n; } catch { return null; } })() : null;
  const mockForm = el("div", { class: "hidden" });
  const go = async (p, extra = {}) => {
    err.classList.add("hidden");
    try { if (p !== "local") await auth.of(p).signIn(extra); await afterConnect(p); }
    catch (e) { err.textContent = errMsg(e); err.classList.remove("hidden"); }
  };
  const button = (p, sub) => el("button", { type: "button", class: `btn block provider ${p}`, disabled: !auth.enabled.includes(p), onclick: () => {
    if (auth.mode !== "mock") return go(p);
    // test mode: ask for the pretend account here instead of the real sign-in window
    const email = el("input", { type: "email", required: true, placeholder: p === "microsoft" ? "you@outlook.com" : "you@gmail.com" });
    const name = el("input", { type: "text", placeholder: "Your name" });
    const f = el("form", { class: "stack" }, el("div", { class: "warnbox small" }, `Test mode: a pretend ${PROVIDERS[p]} account on this computer.`),
      lab(`${PROVIDERS[p]} account email`, email), lab("Name", name), el("button", { type: "submit", class: "btn primary block" }, "Continue"));
    f.addEventListener("submit", (e) => { e.preventDefault(); go(p, { email: email.value.trim(), name: name.value.trim() }); });
    mockForm.replaceChildren(f); mockForm.classList.remove("hidden"); email.focus();
  } }, providerMark(p), el("span", { class: "grow" }, el("span", { class: "pt" }, `Continue with ${PROVIDERS[p]}`), el("span", { class: "ps" }, sub)));
  authShell(
    inviter ? el("div", { class: "invite-banner" }, avatar(inviter), el("div", {}, el("b", {}, `${inviter} invited you`), el("div", { class: "small" }, "Sign up below. You'll be added to each other's family contacts."))) : null,
    el("h1", {}, "Your family's passwords"),
    el("p", { class: "lead" }, auth.enabled.includes("credsafe")
      ? "Sign up with your email. Your passwords are encrypted on your phone — nobody else, not even us, can read them. Keep them on your phone, or sync them through CredSafe Cloud or your own Google Drive."
      : "Sign up or sign in with the email you already use. Your vault is encrypted on your devices and kept in that account's own cloud storage — nobody else, not Google, Microsoft or us, can read it."),
    auth.enabled.includes("credsafe") ? el("div", { class: "stack" },
      el("button", { type: "button", class: "btn primary block big", onclick: () => renderCloudStart("signup") }, "Sign up with email"),
      el("button", { type: "button", class: "btn block big", onclick: () => renderCloudStart("signin") }, "Log in"),
      el("div", { class: "or-line" }, el("span", {}, "or use your own cloud storage"))) : null,
    el("div", { class: "stack" },
      button("google", "Gmail or Google account · stored in Google Drive"),
      button("microsoft", "Outlook, Hotmail, Live or work account · stored in OneDrive")),
    mockForm, err,
    el("div", { class: "or-line" }, el("span", {}, "or")),
    el("button", { type: "button", class: "btn block provider local", onclick: () => go("local") }, providerMark("local"),
      el("span", { class: "grow" }, el("span", { class: "pt" }, "Start without an account"), el("span", { class: "ps" }, "Kept on this device only · connect Google or Microsoft later to back up and sync"))),
    el("button", { type: "button", class: "btn ghost sm block", style: "margin-top:10px", onclick: () => restoreFromFile() }, icon("import"), "Restore from a backup file"),
    !native.available ? el("a", { class: "btn ghost sm block", href: ANDROID_APK_URL, target: "_blank", rel: "noopener" }, "Get the Android app") : null,
    el("p", { class: "small faint", style: "margin-top:16px" }, "New here? The same buttons create your account. CredSafe only gets its own private folder — never your email, documents or photos. ", el("a", { href: "privacy.html", target: "_blank", rel: "noopener" }, "Privacy")));
}

async function afterConnect(provider) {
  let who;
  try { who = await fv.connect(provider); }
  catch (e) {
    if (e.code === "other_account") return authShell(el("div", { class: "error", style: "margin-top:16px" }, e.message),
      el("div", { class: "spacer" }), el("button", { class: "btn block", onclick: () => { auth.of(provider).signOut(); renderWelcome(); } }, "Use the other account"),
      el("div", { class: "spacer" }), el("button", { class: "btn danger block", onclick: async () => { if (await confirmDialog("Forget this device?", "Removes CredSafe data from this browser. Your vaults stay safe in your cloud storage.", "Forget")) { await fv.forgetDevice(); location.reload(); } } }, "Forget this device"));
    if (e instanceof AuthNeeded) return renderWelcome();
    return authShell(el("div", { class: "error", style: "margin-top:16px" }, errMsg(e)), el("button", { class: "btn block", onclick: () => location.reload() }, "Try again"));
  }
  const remote = await fv.findRemoteAccount();
  if (!remote) return renderCreate(who);
  if ((await fv.deviceInfo()).secretKey) return renderUnlock();
  renderSignInDevice(who);
}

const signedInAs = (who) => el("div", { class: "signed-in" }, providerMark(who.provider), el("div", { class: "grow" }, el("div", { class: "small muted" }, `Signed in to ${PROVIDERS[who.provider]}`), el("b", {}, who.email)),
  el("button", { class: "btn ghost sm", type: "button", onclick: () => { auth.of(who.provider).signOut(); fv.who = null; fv.provider = null; renderWelcome(); } }, "Change"));

// ---------------- sign up / log in with email (CredSafe Cloud sign-in) ----------------
function renderCloudStart(mode = "signup") {
  const err = el("div", { class: "error hidden" });
  const email = el("input", { type: "email", required: true, autocomplete: "email", placeholder: "you@example.com" });
  const back = el("button", { type: "button", class: "btn ghost sm block", onclick: () => renderWelcome() }, "Back");
  if (mode === "signup") {
    const name = el("input", { type: "text", required: true, autocomplete: "name" });
    const form = el("form", { class: "stack" }, lab("Email", email), lab("Your name", name), err, el("button", { type: "submit", class: "btn primary block" }, "Continue"));
    formHandler(form, err, async () => {
      const c = await cloud.config().catch(() => null);
      if (!c) throw new Error("Can't reach CredSafe Cloud. Check your internet connection.");
      if (c.signups !== "open") throw new Error("New sign-ups are closed. Ask the person who runs this CredSafe.");
      renderEmailCreate({ email: email.value.trim().toLowerCase(), name: name.value.trim() });
    });
    return authShell(el("h1", {}, "Sign up"),
      el("p", { class: "lead" }, "Your email is how you log in again later — on a new phone, after reinstalling, or on a computer."),
      form, el("div", { class: "spacer" }), el("button", { type: "button", class: "btn ghost sm block", onclick: () => renderCloudStart("signin") }, "I already have an account — log in"), back);
  }
  const sk = el("input", { type: "text", required: true, class: "mono", placeholder: "FV1-XXXXX-XXXXX-…", autocomplete: "off", spellcheck: "false" });
  const pw = passwordField({ required: true });
  const form = el("form", { class: "stack" }, lab("Email", email), lab("Secret Key (from your Emergency Kit)", sk), lab("Master password", pw.node), err,
    el("button", { type: "submit", class: "btn primary block" }, "Log in"));
  formHandler(form, err, async () => {
    const secrets = { password: pw.input.value, secretKey: sk.value.trim().toUpperCase() };
    const r = await fv.signInCloud({ email: email.value, ...secrets });
    if (r?.storage) return renderFindVault(r, secrets);
    startMain();
  });
  authShell(el("h1", {}, "Log in"), el("p", { class: "lead" }, "Log in with your email, the Secret Key from your Emergency Kit, and your master password."), form,
    el("div", { class: "spacer" }), el("button", { type: "button", class: "btn ghost sm block", onclick: () => {
      if (!email.value.trim()) { err.textContent = "Enter your email first"; return err.classList.remove("hidden"); }
      renderRecoverStart({ email: email.value.trim() });
    } }, "Forgot your password or lost your Emergency Kit?"), el("button", { type: "button", class: "btn ghost sm block", onclick: () => renderCloudStart("signup") }, "New here? Sign up"), back);
}

/** Sign-up, step 2: master password, and where to keep the vaults (on the phone by default). */
function renderEmailCreate({ email, name }) {
  const p = newPasswordFields(); const err = el("div", { class: "error hidden" });
  const opt = (value, title, sub, checked) => el("label", { class: "check storage-opt" }, el("input", { type: "radio", name: "storage", value, checked }),
    el("div", {}, el("b", {}, title), el("div", { class: "small muted" }, sub)));
  const where = el("div", { class: "stack" },
    opt("phone", "On this phone", native.can("backupWrite") ? "Encrypted on the phone, with an automatic backup file in Downloads/CredSafe." : "Encrypted on this device. Download a backup file from Settings now and then.", true),
    opt("cloud", "CredSafe Cloud", "Encrypted and synced, so it's on all your devices and you can share vaults with family.", false));
  const form = el("form", { class: "stack" }, ...p.nodes,
    el("div", { class: "field" }, el("span", {}, "Where to keep your vaults"), where,
      el("div", { class: "small faint" }, "Prefer your own Google Drive or OneDrive? Switch any time in Settings → Storage.")),
    el("div", { class: "note small" }, "Nobody can reset this password for you. You'll get an Emergency Kit, and you can choose family members who can help you back in."),
    err, el("button", { type: "submit", class: "btn primary block" }, "Create my account"));
  formHandler(form, err, async () => {
    p.check();
    const storage = where.querySelector("input:checked").value;
    cloud.signOut();
    try {
      if (storage === "cloud") { cloud.setPending({ email, name }); await fv.connect("credsafe"); }
      else { await fv.drives.local.setIdentity(email, name); await fv.connect("local"); }
      const { secretKey } = await fv.createAccount({ name, password: p.a.input.value, withCloud: true });
      renderEmergencyKit(secretKey, startMain);
    } catch (e) {
      fv.provider = null; fv.who = null;
      if (e.code === "exists") {
        err.replaceChildren(el("div", {}, `${email} already has an account. `), el("button", { type: "button", class: "btn sm", onclick: () => renderCloudStart("signin") }, "Log in instead"));
        return err.classList.remove("hidden");
      }
      throw e;
    }
  });
  authShell(el("h1", {}, "Create your CredSafe"),
    el("div", { class: "signed-in" }, providerMark("credsafe"), el("div", { class: "grow" }, el("div", { class: "small muted" }, `Signing up as ${name}`), el("b", {}, email)),
      el("button", { class: "btn ghost sm", type: "button", onclick: () => renderCloudStart("signup") }, "Change")),
    form);
}

/** After logging in: the vaults are on a phone (restore the backup file) or in Google Drive / OneDrive. */
function renderFindVault({ storage, storageEmail, email }, secrets) {
  const err = el("div", { class: "error hidden" });
  if (storage === "phone") {
    const pick = el("button", { type: "button", class: "btn primary block", onclick: async () => {
      err.classList.add("hidden");
      const input = el("input", { type: "file", accept: ".json,application/json,application/octet-stream,text/plain" });
      const file = await new Promise((resolve) => { input.onchange = () => resolve(input.files[0] || null); input.click(); });
      if (!file) return;
      try {
        await fv.restoreBackup(await file.text(), secrets);
        await startMain(); toast(`Restored ${fv.items.length} item${fv.items.length === 1 ? "" : "s"}`);
      } catch (e) { err.textContent = errMsg(e); err.classList.remove("hidden"); }
    } }, icon("import"), "Choose the backup file");
    return authShell(el("h1", {}, "Your vault is on your phone"),
      el("p", { class: "lead" }, `You're logged in as ${email}. This account keeps its vaults on the phone, not on our server — so bring them back from the phone's backup file.`),
      el("div", { class: "note small" }, native.can("backupWrite") ? "Look in Downloads → CredSafe for CredSafe-backup.json." : "Use the backup file from your phone (Downloads → CredSafe) or one you downloaded from Settings."),
      err, pick, el("div", { class: "spacer" }), el("button", { type: "button", class: "btn ghost sm block", onclick: () => { cloud.signOut(); renderWelcome(); } }, "Back"));
  }
  const p = storage === "microsoft" ? "microsoft" : "google";
  return authShell(el("h1", {}, `Your vault is in ${STORAGE_NAME[p]}`),
    el("p", { class: "lead" }, `You're logged in as ${email}. This account keeps its vaults in ${STORAGE_NAME[p]}${storageEmail ? ` (${storageEmail})` : ""}. Continue with that account to open them.`),
    err, el("button", { type: "button", class: `btn block provider ${p}`, onclick: async () => {
      err.classList.add("hidden");
      try {
        await signInTo(p);
        await fv.connect(p);
        await fv.unlock(secrets);
        startMain();
      } catch (e) { err.textContent = errMsg(e); err.classList.remove("hidden"); }
    } }, providerMark(p), el("span", { class: "grow" }, el("span", { class: "pt" }, `Continue with ${PROVIDERS[p]}`), storageEmail ? el("span", { class: "ps" }, storageEmail) : null)),
    el("div", { class: "spacer" }), el("button", { type: "button", class: "btn ghost sm block", onclick: () => { cloud.signOut(); renderWelcome(); } }, "Back"));
}

/** Settings: where the vaults are kept, and switching. */
function storageCard() {
  const h = home();
  const label = h === "local" ? "On this phone" : STORAGE_NAME[h];
  const card = el("div", { class: "card stack" }, el("div", { class: "row", style: "gap:8px" }, providerMark(h), el("b", { class: "grow" }, "Storage")),
    el("div", { class: "small" }, "Your vaults are kept: ", el("b", {}, label), h === "local" ? "" : ` (${fv.me.email})`),
    fv.cloudEmail ? el("div", { class: "small muted" }, `You log in with ${fv.cloudEmail}.`) : null);
  if (h === "local") {
    card.append(el("div", { class: "small muted" }, "Only on this device. Move them to CredSafe Cloud or your own Google Drive / OneDrive to have them on all your devices and share vaults with family — everything comes along, same password and Secret Key."),
      el("div", { class: "row", style: "flex-wrap:wrap" }, ...CLOUD.filter((p) => auth.enabled.includes(p)).map((p) =>
        el("button", { class: "btn sm" + (p === "credsafe" ? " primary" : ""), onclick: () => moveToCloudDialog(p) }, providerMark(p), `Move to ${STORAGE_NAME[p]}`))));
  } else card.append(el("div", { class: "small muted" }, `Synced through ${STORAGE_NAME[h]}: encrypted on your devices first, so ${h === "credsafe" ? "the server" : PROVIDERS[h]} only ever stores scrambled data.`));
  return card;
}

// ---------------- developer admin (CredSafe Cloud): accounts only, never their contents ----------------
let adminState = null;
async function loadAdminState() {
  try { adminState = { me: await cloud.me() }; } catch { adminState = { me: null }; }
  return adminState;
}
function developerCard() {
  const card = el("div", { class: "card stack" });
  (async () => {
    const st = adminState || await loadAdminState();
    const me = st.me;
    if (!me) return card.remove();
    if (me.admin) {
      card.append(el("b", {}, "Developer admin"), el("div", { class: "small muted" }, "Manage CredSafe Cloud accounts: who's signed up, block or delete accounts, open or close sign-ups. You can't see anyone's passwords — they're encrypted on their devices."),
        el("div", {}, el("button", { class: "btn sm primary", onclick: () => go("admin") }, "Open admin")));
    } else if (me.adminWhy === "fp_not_set" || me.adminWhy === "fp_mismatch") {
      card.append(el("b", {}, "Developer admin"), el("div", { class: "small muted" }, "To switch admin on for this account, set ADMIN_ACCOUNT_FP in the Cloudflare Worker's settings to this key fingerprint:"),
        el("div", { class: "secret-key" }, me.fingerprint));
    } else card.remove();
  })();
  return card;
}
function adminPage() {
  const page = el("div", { class: "page-inner stack" }, el("h2", {}, "Developer admin"),
    el("p", { class: "small muted", style: "margin:0" }, "CredSafe Cloud accounts. Vaults are end-to-end encrypted: this page shows accounts and storage used, never anything inside them."));
  const body = el("div", { class: "stack" }, el("div", { class: "small muted" }, "Loading…"));
  page.append(body);
  (async () => {
    let data;
    try { data = await cloud.adminUsers(); } catch (e) { return body.replaceChildren(el("div", { class: "error" }, errMsg(e))); }
    const mb = (b) => (b < 1e6 ? `${Math.max(1, Math.round(b / 1e3))} KB` : `${(b / 1e6).toFixed(1)} MB`);
    const signups = el("input", { type: "checkbox", checked: data.signups === "open", onchange: async (e) => { try { await cloud.adminSettings({ signups: e.target.checked ? "open" : "closed" }); toast(e.target.checked ? "Sign-ups open" : "Sign-ups closed"); } catch (er) { toast(errMsg(er)); e.target.checked = !e.target.checked; } } });
    const rows = data.users.map((u) => el("div", { class: "card member admin-user" }, avatar(u.name || u.email),
      el("div", { class: "grow" }, el("div", { class: "row", style: "gap:6px;flex-wrap:wrap" }, el("b", {}, u.name || "(no name)"), u.status === "blocked" ? el("span", { class: "pill danger" }, "blocked") : null, u.email === fv.me.email ? el("span", { class: "pill accent" }, "you") : null),
        el("div", { class: "small muted" }, u.email),
        el("div", { class: "small faint" }, `Joined ${fmtDate(u.created_at)} · last sign-in ${u.last_login ? fmtDate(u.last_login) : "—"} · ${u.files} files, ${mb(u.bytes)} · ${u.sessions} device${u.sessions === 1 ? "" : "s"} signed in`)),
      u.email === fv.me.email ? null : el("div", { class: "row", style: "flex-wrap:wrap" },
        el("button", { class: "btn sm", onclick: async () => { try { await cloud.adminSetStatus(u.id, u.status === "blocked" ? "active" : "blocked"); toast(u.status === "blocked" ? "Unblocked" : "Blocked"); render(); } catch (e) { toast(errMsg(e)); } } }, u.status === "blocked" ? "Unblock" : "Block"),
        el("button", { class: "btn sm danger", onclick: async () => {
          if (await confirmDialog(`Delete ${u.email}?`, "Deletes the account and all of its encrypted files from CredSafe Cloud. Vaults they shared with others disappear for those people too. This can't be undone.", "Delete account")) {
            try { await cloud.adminDelete(u.id); toast("Account deleted"); render(); } catch (e) { toast(errMsg(e)); }
          }
        } }, "Delete"))));
    body.replaceChildren(el("label", { class: "check card" }, signups, el("div", {}, el("b", {}, "Allow new sign-ups"), el("div", { class: "small muted" }, "When off, nobody new can create a CredSafe Cloud account. Existing accounts keep working."))),
      el("div", { class: "section-title" }, `Accounts (${data.users.length})`), ...rows);
  })();
  return page;
}

function renderCreate(who) {
  const name = el("input", { type: "text", required: true, autocomplete: "name", value: who.name && who.name !== who.email ? who.name : "" });
  const p = newPasswordFields(); const err = el("div", { class: "error hidden" });
  const form = el("form", { class: "stack" }, lab("Your name", name), ...p.nodes,
    el("div", { class: "note small" }, "Nobody can reset this password for you. You'll get an Emergency Kit, and you can choose family members who can help you back in."),
    err, el("button", { type: "submit", class: "btn primary block" }, "Create my vault"));
  formHandler(form, err, async () => { p.check(); const { secretKey } = await fv.createAccount({ name: name.value, password: p.a.input.value }); renderEmergencyKit(secretKey, startMain); });
  if (who.provider === "local") {
    return authShell(el("h1", {}, "Create your CredSafe"),
      el("div", { class: "signed-in" }, providerMark("local"), el("div", { class: "grow" }, el("b", {}, "On this device only"),
        el("div", { class: "small muted" }, "No account needed. Your vault is encrypted and stays on this device."))),
      el("div", { class: "warnbox small" }, "Until you connect Google Drive or OneDrive (Settings → Back up & sync), there's no backup: uninstalling CredSafe or clearing its data deletes the vault."),
      el("div", { class: "spacer" }), form,
      el("div", { class: "spacer" }), el("button", { class: "btn ghost sm block", type: "button", onclick: () => { fv.provider = null; renderWelcome(); } }, "Back"));
  }
  authShell(el("h1", {}, "Create your CredSafe"), signedInAs(who),
    el("p", { class: "small muted" }, `Your encrypted vault will be kept in this account's ${storageOf(who.provider)}.`), form);
}

function renderSignInDevice(who) {
  const sk = el("input", { type: "text", required: true, class: "mono", placeholder: "FV1-XXXXX-XXXXX-…", autocomplete: "off", spellcheck: "false" });
  const pw = passwordField({ required: true }); const err = el("div", { class: "error hidden" });
  const form = el("form", { class: "stack" }, lab("Secret Key (from your Emergency Kit)", sk), lab("Master password", pw.node), err, el("button", { type: "submit", class: "btn primary block" }, "Sign in"));
  formHandler(form, err, async () => { await fv.unlock({ password: pw.input.value, secretKey: sk.value }); startMain(); });
  authShell(el("h1", {}, "Welcome back"), signedInAs(who), el("p", { class: "lead" }, `Found your CredSafe in this ${storageOf(who.provider)}. This device needs your Secret Key once.`), form,
    el("div", { class: "spacer" }), el("button", { class: "btn ghost sm block", onclick: renderRecoverStart }, "Forgot your password or lost your Emergency Kit?"));
}

async function renderUnlock() {
  const dev = await fv.deviceInfo();
  const acc = await fv.localAccount();
  const provider = (await fv.localProvider()) || "google";
  const pw = passwordField({ required: true });
  const err = el("div", { class: "error hidden" });
  const form = el("form", { class: "stack" }, lab("Master password", pw.node), err, el("button", { type: "submit", class: "btn primary block" }, "Unlock"));
  formHandler(form, err, async () => { await fv.unlock({ password: pw.input.value }); startMain(); });
  // fingerprint / face
  const bio = await fv.biometrics();
  const avail = bio.enabled ? await bioAvailable() : { ok: false };
  let bioBox = null;
  if (bio.enabled && avail.ok) {
    const bioErr = el("div", { class: "error hidden" });
    const go = async () => {
      bioErr.classList.add("hidden");
      try { await fv.unlockWithBiometrics(protectorFor(fv.me || acc?.file)); startMain(); }
      catch (e) {
        if (e?.code === "cancelled") return;
        bioErr.textContent = errMsg(e); bioErr.classList.remove("hidden");
        if (["bio_invalidated", "need_password"].includes(e?.code)) bioBtn.remove();
      }
    };
    const bioBtn = bio.needsPassword ? null : el("button", { type: "button", class: "btn primary block bio-btn", onclick: go }, icon("fingerprint"), `Unlock with ${avail.label}`);
    bioBox = el("div", { class: "stack" }, bioBtn, bio.needsPassword ? el("div", { class: "note small" }, bio.reason) : null, bioErr,
      bioBtn ? el("div", { class: "or-line" }, "or use your master password") : null);
    // Android shows its own prompt straight away; browsers need a tap first
    if (bioBtn && native.available && !renderUnlock._shown) { renderUnlock._shown = true; setTimeout(go, 250); }
  }
  authShell(
    el("div", { class: "row", style: "margin-top:22px" }, avatar(acc?.file.name), el("div", { class: "grow" }, el("div", { style: "font-weight:650" }, acc?.file.name || ""), el("div", { class: "small muted row", style: "gap:6px" }, providerMark(provider), provider === "local" ? "On this device only" : dev.email))),
    el("div", { class: "spacer" }), bioBox, form, el("div", { class: "spacer" }),
    el("button", { class: "btn ghost sm block", onclick: async () => {
      if (provider === "credsafe") return renderRecoverStart({ email: dev.email });
      if (!auth.of(provider).hasToken()) { try { await auth.of(provider).signIn({ email: dev.email, hint: dev.email }); } catch (e) { return toast(errMsg(e)); } }
      try { await fv.connect(provider); renderRecoverStart(); } catch (e) { toast(errMsg(e)); }
    } }, "Forgot your password?"));
  setTimeout(() => pw.input.focus(), 50);
}

function emergencyKitText(secretKey) {
  const m = fv.me || {};
  return `FAMVAULT EMERGENCY KIT
=======================
Keep this somewhere safe (printed, in a drawer or safe).
${home() === "local" ? "Your vault is kept on one device only. The kit plus your master password open it on that device;\nonce you move CredSafe to Google Drive or OneDrive they open it on any device." : `Anyone with this kit AND your master password AND your ${PROVIDERS[home()]} account can open your vault.`}

Name:            ${m.name || ""}
${home() === "local" ? "Stored:          on this device only" : (PROVIDERS[home()] + " account:").padEnd(17) + (m.email || "")}
Secret Key:      ${secretKey}

Master password: _________________________________ (write by hand, or keep it in your head)

Created: ${new Date().toLocaleString()}

Web address:     ${appUrl()}

${home() === "local" ? "Back up & sync: in CredSafe, Settings → Back up & sync moves your vault to Google Drive or OneDrive." : `New phone or computer: open FamVault, tap "Continue with ${PROVIDERS[home()]}" with the same account, enter the Secret Key and master password.`}
Forgot your password: tap "Forgot your password?" and ask your recovery helpers to scan your codes.
`;
}
function renderEmergencyKit(secretKey, next) {
  const saved = el("input", { type: "checkbox" });
  const goBtn = el("button", { class: "btn primary block", disabled: true, onclick: next }, "Continue");
  saved.addEventListener("change", () => { goBtn.disabled = !saved.checked; });
  authShell(el("h1", {}, "Save your Emergency Kit"),
    el("p", { class: "lead" }, "This is your Secret Key. With your master password it opens your vault on a new device. It never leaves your devices."),
    el("div", { class: "secret-key" }, secretKey), el("div", { class: "spacer" }),
    el("div", { class: "row" }, el("button", { class: "btn grow", onclick: () => download("CredSafe-Emergency-Kit.txt", emergencyKitText(secretKey)) }, "Download kit"),
      el("button", { class: "btn grow", onclick: () => copy(secretKey, "Secret Key copied") }, icon("copy"), "Copy")),
    el("div", { class: "spacer" }), el("div", { class: "warnbox small" }, "Print it or write it down, then delete the download."),
    el("div", { class: "spacer" }), el("label", { class: "check" }, saved, el("span", {}, "I've saved my Emergency Kit")), el("div", { class: "spacer" }), goBtn);
}

// ---------------- recovery (person who forgot) ----------------
async function renderRecoverStart({ email } = {}) {
  let session;
  try { session = await fv.startRecovery(email ? { email } : {}); }
  catch (e) { return authShell(el("h1", {}, "Can't recover"), el("div", { class: "error" }, errMsg(e)), el("div", { class: "spacer" }), el("button", { class: "btn block", onclick: boot }, "Back")); }
  const progress = el("div", { class: "pill accent" });
  let need = session.threshold;
  const setProgress = () => { progress.textContent = need ? `${need} more helper${need > 1 ? "s" : ""} needed` : "Enough helpers have answered"; };
  setProgress();
  const answer = codeInput("Paste a helper's reply (starts with FVS1.)");
  const ansErr = el("div", { class: "error hidden" });
  const finish = el("div", { class: "hidden" });
  const addAnswer = async () => {
    ansErr.classList.add("hidden");
    try { need = await fv.addRecoveryAnswer(answer.ta.value); answer.ta.value = ""; setProgress(); toast("Reply accepted"); if (!need) finish.classList.remove("hidden"); }
    catch (e) { ansErr.textContent = errMsg(e); ansErr.classList.remove("hidden"); }
  };
  answer.ta.addEventListener("input", () => { if (answer.ta.value.trim().startsWith("FVS1.") && answer.ta.value.trim().length > 60) addAnswer(); });
  const p = newPasswordFields("New master password"); const err = el("div", { class: "error hidden" });
  const form = el("form", { class: "stack" }, ...p.nodes, err, el("button", { type: "submit", class: "btn primary block" }, "Set new password"));
  formHandler(form, err, async () => { p.check(); const { secretKey } = await fv.finishRecovery(p.a.input.value); renderEmergencyKit(secretKey, startMain); });
  finish.append(el("h3", {}, "Choose a new master password"), form);
  authShell(el("h1", {}, "Recover with family"),
    el("p", { class: "lead" }, `Any ${session.threshold} of your helpers can help. Show each one their code — they scan it in their CredSafe (Family → Help someone recover) and show you a reply.`),
    progress, el("div", { class: "spacer" }),
    ...session.requests.map((r) => el("details", { class: "card" }, el("summary", { style: "cursor:pointer;font-weight:600" }, `Code for ${r.helper.name}`),
      el("div", { class: "small muted", style: "margin:6px 0" }, `${r.helper.name}'s key: `, el("span", { class: "mono" }, r.helper.fingerprint)), codeBox(r.code, "Request code"))),
    el("div", { class: "spacer" }), el("h3", {}, "Replies from helpers"), answer.node, ansErr,
    el("button", { class: "btn sm", onclick: addAnswer }, "Add reply"), el("div", { class: "spacer" }), finish,
    el("div", { class: "spacer" }), el("button", { class: "btn ghost sm block", onclick: boot }, "Cancel"));
}

// ---------------- main app ----------------
const state = { view: "items", chatWith: null, unread: 0, filter: "all", q: "", selected: null, editing: null, showDetail: false, sync: { busy: false, at: 0, error: null } };
const sel = (i) => i && state.selected && i.id === state.selected.id && i.vaultId === state.selected.vaultId;
let lastActivity = Date.now();

async function startMain() {
  Object.assign(state, { view: "items", filter: "all", selected: null, editing: null, showDetail: false });
  await refreshBio();
  render();
  offerBiometrics();
  phoneBackupSoon(1500);
  syncNow({ quiet: true, full: true });
  if (pendingLink) setTimeout(handlePendingLink, 300);
  if (fv.chat.available) fv.chat.ensureMailbox().then(() => chatTick(true)).catch(() => {});
}
/** Someone opened an invite link (#join=) or a reply link (#card=): add them as a contact. */
async function handlePendingLink() {
  const link = pendingLink; clearPendingLink();
  if (!link) return;
  let c;
  try { c = await fv.addContact(link.card); }
  catch (e) { if (e.code !== "self") toast(errMsg(e)); return; }
  syncSoon();
  if (fv.chat.available) { try { await fv.chat.ensureMailbox(); } catch { /* the link still works without chat */ } }
  if (link.kind === "join") {
    await dialog(`You and ${c.name}`, el("div", { class: "stack" },
      el("p", { style: "margin:0" }, `${c.name} is now in your family contacts. Send them your link so they add you too:`),
      linkBox(replyLink(), "Your link"),
      el("p", { class: "small muted", style: "margin:0" }, "Then check each other's key fingerprints (next step) so you know nobody swapped the link on the way.")),
    [{ label: "Next", cls: "primary" }]);
  } else toast(`Added ${c.name}`);
  go("family");
  verifyDialog(c.accountId);
}
/** A link as QR + text with copy/share buttons. */
function linkBox(url, label) {
  return el("div", { class: "code-box stack" },
    el("div", { style: "text-align:center" }, qrNode(url)),
    el("div", { class: "mono small code-text" }, url.length > 90 ? url.slice(0, 60) + "…" + url.slice(-16) : url),
    el("div", { class: "row", style: "justify-content:center;flex-wrap:wrap" },
      el("button", { type: "button", class: "btn sm primary", onclick: () => navigator.clipboard.writeText(url).then(() => toast(`${label} copied`), () => toast("Couldn't copy")) }, icon("copy"), "Copy link"),
      navigator.share ? el("button", { type: "button", class: "btn sm", onclick: () => navigator.share({ title: "CredSafe", text: "Join me on CredSafe, our family password manager:", url }).catch(() => {}) }, "Share…") : null));
}
function lockApp(msg) {
  fv.lock(); state.selected = null; state.editing = null; state.bioOkAt = 0; renderUnlock._shown = false;
  closeDialogs(); renderUnlock();
  if (msg) toast(msg);
}

async function syncNow({ quiet = false, full = false } = {}) {
  if (!fv.unlocked || state.sync.busy) return;
  if (!auth.of(home()).hasToken()) { state.sync.error = "reconnect:" + home(); return render(); }
  if (!fv.who) { try { await fv.connect(home()); } catch (e) { state.sync.error = errMsg(e); return render(); } }
  state.sync.busy = true; updateSyncChip();
  try {
    const r = full || !quiet ? await fv.syncAll() : await fv.syncChanges();
    state.sync.at = Date.now(); state.sync.error = r.ok ? null : r.errors[0];
    const other = Object.keys(fv.links).find((p) => p !== home() && !auth.of(p).hasToken() && fv.vaults.some((v) => v.provider === p));
    if (!r.ok && other) state.sync.error = "reconnect:" + other;
    state.sync.changed = r.changed !== false;
    if (r.conflicts) toast(`${r.conflicts} item${r.conflicts > 1 ? "s were" : " was"} edited on two devices — kept both as "conflict copy"`);
    else if (!quiet) toast(r.ok ? "Synced" : r.errors[0]);
  } catch (e) {
    state.sync.error = e instanceof AuthNeeded ? "reconnect:" + e.provider + (e.shared ? ":shared" : "")
      : home() === "credsafe" && e.status === 401 ? "reconnect:credsafe" : navigator.onLine === false || e.status === 0 ? "offline" : errMsg(e);
  } finally { state.sync.busy = false; }
  if (state.sync.changed) phoneBackupSoon();
  if (fv.unlocked && state.sync.changed && !document.querySelector(".overlay") && !state.editing && state.view !== "chats") render(); else updateSyncChip();
}
// Live sync: local edits go up right away; other people's edits are picked up from Drive's
// change feed every few seconds while FamVault is open (one tiny request when nothing changed).
let syncTimer = null;
const syncSoon = () => { clearTimeout(syncTimer); syncTimer = setTimeout(() => syncNow({ quiet: true }), 300); phoneBackupSoon(); };
const LIVE_MS = config.liveSyncSeconds ? config.liveSyncSeconds * 1000 : 8000;
setInterval(() => { if (fv.unlocked && !document.hidden) syncNow({ quiet: true }); }, LIVE_MS);
setInterval(() => { if (fv.unlocked && !document.hidden) syncNow({ quiet: true, full: true }); }, 5 * 60000);
addEventListener("online", () => syncSoon());

function syncChip() {
  const s = state.sync, pending = fv.vaults.reduce((n, v) => n + (v.pendingCount || 0), 0);
  let text, cls = "";
  const re = s.error?.startsWith("reconnect:") ? s.error.split(":") : null;
  if (home() === "local" && !re && !s.busy && !fv.vaults.some((v) => v.provider !== "local")) {
    return el("button", { class: "sync-chip pill", id: "sync-chip", title: "Back up & sync", onclick: () => go("settings") }, providerMark("local"), "On this device only");
  }
  if (s.busy) text = "Syncing…";
  else if (re) { text = re[1] === "credsafe" ? "Sign in again" : `Reconnect ${STORAGE_NAME[re[1]]}`; cls = "warn"; }
  else if (s.error === "offline") { text = pending ? `Offline · ${pending} change${pending > 1 ? "s" : ""} saved here` : "Offline"; cls = "warn"; }
  else if (s.error) { text = "Sync problem"; cls = "danger"; }
  else if (pending) { text = `${pending} change${pending > 1 ? "s" : ""} to sync`; cls = "warn"; }
  else text = Date.now() - s.at < 30000 ? "Live · up to date" : `Synced ${ago(s.at)}`;
  return el("button", { class: `sync-chip pill ${cls}`, id: "sync-chip", title: s.error && !re && s.error !== "offline" ? s.error : "Sync now", onclick: async () => {
    if (re && re[1] === "credsafe") return lockApp("Unlock to sign in to CredSafe Cloud again");
    if (re) {
      try { if (re[2] === "shared") await auth.microsoft.allowShared(); else await auth.of(re[1]).signIn({ hint: fv.links[re[1]], email: fv.links[re[1]] }); state.sync.error = null; }
      catch (e) { return toast(errMsg(e)); }
    }
    syncNow();
  } }, icon("cloud"), text);
}
function updateSyncChip() { const c = document.getElementById("sync-chip"); if (c) c.replaceWith(syncChip()); }

const vaultName = (id) => fv.vault(id)?.name || "?";
const writableVaults = () => fv.vaults.filter((v) => v.status !== "lost" && v.integrity !== "bad");

function filteredItems() {
  let items = fv.items;
  if (state.filter === "fav") items = items.filter((i) => i.favorite);
  else if (state.filter.startsWith("cat:")) items = items.filter((i) => (i.type || "login") === state.filter.slice(4));
  else if (state.filter !== "all") items = items.filter((i) => i.vaultId === state.filter);
  const q = state.q.trim().toLowerCase();
  if (q) items = items.filter((i) => [i.title, i.username, i.url, i.notes].some((f) => (f || "").toLowerCase().includes(q)));
  return items;
}

function render() {
  if (!fv.unlocked) return renderUnlock();
  const shell = el("div", { class: "shell" + (state.showDetail ? " show-detail" : "") });
  shell.append(sidebar());
  if (state.view === "items") shell.append(listPane(), detailPane());
  else if (state.view === "chats") shell.append(chatPage());
  else shell.append(el("div", { class: "page" }, ({ generator: generatorPage, family: familyPage, settings: settingsPage, watchtower: watchtowerPage, vaults: vaultsPage, admin: adminPage })[state.view]()));
  shell.append(tabbar());
  const searching = document.activeElement?.type === "search";
  $app.replaceChildren(shell);
  if (searching) { const q = $app.querySelector("input[type=search]"); q?.focus(); q?.setSelectionRange(q.value.length, q.value.length); }
}
function go(view, extra = {}) { Object.assign(state, { view, showDetail: false, editing: null }, extra); render(); }

const CATS = [["login", "Logins", "key"], ["note", "Secure notes", "note"], ["card", "Credit cards", "card"]];
function vaultIco(v) {
  if (v.family) return el("span", { class: "vault-ico fam" }, (v.name || "?").charAt(0).toUpperCase());
  return el("span", { class: "vault-ico", style: `background:${v.type === "personal" ? "var(--grad)" : `hsl(${hue(v.name)} 55% 45%)`}` }, v.type === "personal" ? icon("lock") : (v.name || "?").charAt(0).toUpperCase());
}
function filterTitle() {
  if (state.filter === "all") return "All items";
  if (state.filter === "fav") return "Favorites";
  if (state.filter.startsWith("cat:")) return CATS.find((c) => c[0] === state.filter.slice(4))?.[1] || "Items";
  return fv.vault(state.filter)?.name || "Vault";
}
function sidebar() {
  const nav = el("nav", { class: "nav" });
  const link = (label, ic, on, click, count, extra) => el("a", { class: on ? "on" : "", onclick: click }, typeof ic === "string" ? icon(ic) : ic, el("span", { class: "grow" }, label), extra || null, count !== undefined ? el("span", { class: "count" }, count) : null);
  const isF = (f) => state.view === "items" && state.filter === f;
  nav.append(
    link("All items", "all", isF("all"), () => go("items", { filter: "all", selected: null }), fv.items.length),
    link("Favorites", "star", isF("fav"), () => go("items", { filter: "fav", selected: null }), fv.items.filter((i) => i.favorite).length),
    link("Chats", "chat", state.view === "chats", () => go("chats", { chatWith: null }), undefined, state.unread ? el("span", { class: "badge" }, state.unread) : null),
    el("h4", {}, "Categories"),
    ...CATS.map(([k, label, ic]) => link(label, ic, isF("cat:" + k), () => go("items", { filter: "cat:" + k, selected: null }), fv.items.filter((i) => (i.type || "login") === k).length)),
    el("h4", {}, "Vaults"),
    ...fv.vaults.map((v) => link(v.name, vaultIco(v), isF(v.vaultId), () => go("items", { filter: v.vaultId, selected: null }),
      fv.items.filter((i) => i.vaultId === v.vaultId).length, v.status === "lost" || v.status === "error" ? el("span", { class: "dot danger", title: v.error || "" }) : null)),
    el("a", { onclick: () => go("vaults"), class: state.view === "vaults" ? "on" : "faint" }, icon("vault"), el("span", { class: "grow" }, "Manage vaults")),
    el("a", { onclick: createVaultDialog, class: "faint" }, icon("plus"), "Create vault"),
    el("a", { onclick: joinVaultDialog, class: "faint" }, icon("join"), "Open a shared vault"),
    el("h4", {}, "Tools"),
    link("Watchtower", "shield", state.view === "watchtower", () => go("watchtower")),
    link("Password generator", "dice", state.view === "generator", () => go("generator")),
    link("Import", "import", false, () => importDialog()),
    link("Family & recovery", "users", state.view === "family", () => go("family")),
    link("Settings", "gear", state.view === "settings", () => go("settings")));
  return el("aside", { class: "sidebar" }, brand(), nav,
    el("div", { class: "sidebar-sync" }, syncChip()),
    el("div", { class: "me" }, avatar(fv.me.name), el("div", { class: "grow" }, el("div", { style: "font-weight:600;font-size:14px" }, fv.me.name), el("div", { class: "small muted" }, home() === "local" ? "On this device only" : fv.me.email)),
      el("button", { class: "icon-btn", title: "Lock", onclick: () => lockApp() }, icon("lock"))));
}
function tabbar() {
  const t = (label, ic, view, badge) => el("a", { class: state.view === view ? "on" : "", onclick: () => go(view, view === "chats" ? { chatWith: null } : {}) },
    el("span", { class: "tab-ico" }, icon(ic), badge ? el("span", { class: "badge" }, badge) : null), label);
  return el("nav", { class: "tabbar" }, t("Items", "all", "items"), t("Vaults", "vault", "vaults"), t("Chats", "chat", "chats", state.unread), t("Watchtower", "shield", "watchtower"), t("Family", "users", "family"), t("Settings", "gear", "settings"));
}

function listPane() {
  const list = el("div", { class: "list" });
  const v = fv.vault(state.filter);
  const countEl = el("span", { class: "small faint" });
  const row = (i) => el("div", { class: "item-row" + (sel(i) ? " on" : ""), onclick: () => { state.selected = { id: i.id, vaultId: i.vaultId }; state.editing = null; state.showDetail = true; render(); } },
    tile(i.title), el("div", { class: "grow" }, el("div", { class: "t" }, i.favorite ? "★ " : "", i.title || "(untitled)"),
      el("div", { class: "s" }, i.type === "note" ? "Secure note" : i.type === "card" ? "Card •••• " + (i.cardNumber || "").slice(-4) : i.username || i.url || "", v ? "" : ` · ${vaultName(i.vaultId)}`)),
    i.passkeys?.length ? el("span", { class: "row-pk", title: "Has a passkey" }, icon("passkey")) : null,
    i.unsynced ? el("span", { class: "dot warn", title: "Not synced yet" }) : null);
  const fill = () => {
    const items = filteredItems();
    countEl.textContent = `${items.length} item${items.length === 1 ? "" : "s"}`;
    if (!items.length) return list.replaceChildren(el("div", { class: "empty" }, icon("key"), el("p", {}, state.q ? "No matches." : "Nothing here yet."), !state.q && (!v || v.status !== "lost") ? el("button", { class: "btn primary", onclick: () => newItem() }, "Add an item") : null));
    const out = []; let letter = null;
    for (const i of items) {
      const L = /[a-z]/i.test((i.title || "#")[0]) ? i.title[0].toUpperCase() : "#";
      if (L !== letter && !state.q) { letter = L; out.push(el("div", { class: "letter" }, L)); }
      out.push(row(i));
    }
    list.replaceChildren(...out);
  };
  const search = el("input", { type: "search", placeholder: "Search", value: state.q, "aria-label": "Search items" });
  search.addEventListener("input", () => { state.q = search.value; fill(); });
  const vsel = el("select", { class: "vault-select", "aria-label": "Vault", onchange: (e) => { state.filter = e.target.value; render(); } },
    el("option", { value: "all" }, "All items"), el("option", { value: "fav" }, "Favorites"), ...fv.vaults.map((x) => el("option", { value: x.vaultId }, x.name)));
  vsel.value = state.filter;
  const head = el("div", { class: "list-head" }, vsel, search,
    v ? el("button", { class: "icon-btn", title: "Vault settings", onclick: () => vaultDialog(v.vaultId) }, icon("dots")) : null,
    el("button", { class: "btn primary sm", title: "New item", onclick: () => newItem() }, icon("plus")));
  const banner = v ? vaultBanner(v) : null;
  const chips = el("div", { class: "cat-chips" }, [["all", "All"], ["fav", "Favorites"], ...CATS.map(([k, label]) => ["cat:" + k, label])].map(([f, label]) =>
    el("button", { class: state.filter === f ? "on" : "", onclick: () => { state.filter = f; render(); } }, label)));
  fill();
  return el("section", { class: "list-pane" }, head, chips, el("div", { class: "list-title" }, el("h3", {}, filterTitle()), countEl), banner, list, el("div", { class: "mobile-sync" }, syncChip()),
    !v || v.status !== "lost" ? el("button", { class: "fab", "aria-label": "New item", onclick: () => newItem() }, icon("plus")) : null);
}
function vaultBanner(v) {
  if (v.status === "lost") return el("div", { class: "warnbox small banner" }, el("div", {}, v.error || "You no longer have access to this vault."),
    el("div", { class: "row", style: "margin-top:6px" }, el("button", { class: "btn sm", onclick: async () => { await fv.keepCopy(v.vaultId); toast("Saved a copy you own"); go("items", { filter: "all" }); } }, "Keep my copy"),
      el("button", { class: "btn sm", onclick: async () => { await fv.leaveVault(v.vaultId); go("items", { filter: "all" }); } }, "Remove")));
  if (v.status === "error") return el("div", { class: "error small banner" }, v.error || "Sync problem");
  if (v.type === "personal") return el("div", { class: "note small banner row", style: "gap:8px;flex-wrap:wrap" }, el("span", { class: "grow" }, "🔒 Only you can see these."),
    fv.items.some((i) => i.vaultId === v.vaultId) ? el("button", { class: "btn sm", onclick: () => shareManyDialog() }, icon("users"), "Share some") : null);
  const people = peopleIn(v);
  const who = v.provider === "local" ? "On this device only. To share it: Settings → Back up & sync."
    : people.length ? `Everyone here can see and edit: you, ${people.join(", ")}.` : v.isOwner ? "Only you so far." : "";
  return el("div", { class: "note small banner stack", style: "gap:8px" },
    el("div", {}, v.family ? el("span", { class: "pill fam", style: "margin-right:6px" }, "Family group") : null, who, !v.isOwner ? ` Owned by ${v.owner.name}.` : "",
      !v.isOwner && v.integrity !== "verified" ? el("span", { class: "pill warn", style: "margin-left:6px" }, "Owner not verified") : null),
    el("div", { class: "row", style: "flex-wrap:wrap" }, el("button", { class: "btn sm primary", onclick: () => shareManyDialog(v.vaultId) }, icon("plus"), "Add from Personal"),
      v.isOwner && v.provider !== "local" ? el("button", { class: "btn sm", onclick: () => vaultDialog(v.vaultId) }, "People") : null));
}

function newItem(type) {
  type = type || (state.filter.startsWith("cat:") ? state.filter.slice(4) : "login");
  const ok = writableVaults();
  const vaultId = ok.some((v) => v.vaultId === state.filter) ? state.filter : ok[0]?.vaultId;
  state.editing = { vaultId, type, title: "", username: "", password: type === "login" ? C.generatePassword({ length: 20 }) : "", url: "", notes: "", totp: "" };
  state.selected = null; state.showDetail = true; render();
}

let totpTimer = null;
function detailPane() {
  clearInterval(totpTimer);
  const pane = el("section", { class: "detail" }); const inner = el("div", { class: "detail-inner" }); pane.append(inner);
  const back = el("button", { class: "icon-btn mobile-only", onclick: () => { state.showDetail = false; state.editing = null; render(); } }, icon("back"));
  if (state.editing) { inner.append(back, editor(state.editing)); return pane; }
  const it = fv.items.find(sel);
  if (!it) {
    inner.append(el("div", { class: "empty", style: "margin-top:12vh" }, el("span", { style: "color:var(--accent)" }, icon("logo")), el("p", {}, "Select an item, or add a new one."),
      el("div", { class: "row", style: "justify-content:center;flex-wrap:wrap" }, el("button", { class: "btn", onclick: () => newItem("login") }, icon("key"), "Login"),
        el("button", { class: "btn", onclick: () => newItem("note") }, icon("note"), "Secure note"), el("button", { class: "btn", onclick: () => newItem("card") }, icon("card"), "Card")),
      !fv.items.length ? el("button", { class: "btn ghost sm", style: "margin-top:12px", onclick: () => importDialog() }, icon("import"), "Import from Bitwarden, 1Password or Google") : null));
    return pane;
  }
  const field = (label, value, { secret = false, link = false } = {}) => {
    if (!value) return null;
    let shown = !secret;
    const val = el("div", { class: "val" + (secret ? " pw" : "") }, secret ? "••••••••••••" : value);
    const actions = el("div", { class: "actions" });
    if (secret) { const b = el("button", { class: "icon-btn", title: "Reveal", onclick: async () => { if (!shown && !(await bioGuard())) return; shown = !shown; val.textContent = shown ? value : "••••••••••••"; b.replaceChildren(icon(shown ? "eyeoff" : "eye")); } }, icon("eye")); actions.append(b); }
    if (link) actions.append(el("button", { class: "icon-btn", title: "Open", onclick: () => window.open(/^https?:\/\//.test(value) ? value : "https://" + value, "_blank", "noopener,noreferrer") }, icon("open")));
    actions.append(el("button", { class: "icon-btn", title: "Copy", onclick: async () => { if (secret && !(await bioGuard())) return; copy(value, `${label} copied`); } }, icon("copy")));
    return el("div", { class: "f" }, el("div", { class: "grow" }, el("div", { class: "lbl" }, label), val), actions);
  };
  const totpBox = it.totp ? el("div", { class: "f" }) : null;
  if (totpBox) {
    const tick = async () => {
      try {
        const t = await C.totp(it.totp); const circ = 2 * Math.PI * 9;
        const ring = document.createElementNS("http://www.w3.org/2000/svg", "svg"); ring.setAttribute("viewBox", "0 0 22 22"); ring.setAttribute("class", "ring");
        ring.innerHTML = `<circle cx="11" cy="11" r="9" fill="none" stroke="var(--line)" stroke-width="2.5"/><circle cx="11" cy="11" r="9" fill="none" stroke="var(--accent)" stroke-width="2.5" stroke-dasharray="${circ}" stroke-dashoffset="${circ * (1 - t.remaining / t.period)}" transform="rotate(-90 11 11)"/>`;
        totpBox.replaceChildren(el("div", { class: "grow" }, el("div", { class: "lbl" }, "One-time password"), el("div", { class: "totp-code" }, t.code.slice(0, 3) + " " + t.code.slice(3))), ring,
          el("div", { class: "actions" }, el("button", { class: "icon-btn", title: "Copy", onclick: () => copy(t.code, "Code copied") }, icon("copy"))));
      } catch { totpBox.replaceChildren(el("div", { class: "lbl" }, "One-time password: invalid secret")); }
    };
    tick(); totpTimer = setInterval(tick, 1000);
  }
  const vault = fv.vault(it.vaultId);
  const canEdit = vault && vault.status !== "lost";
  const fields = el("div", { class: "fields" },
    field("Username", it.username), field("Password", it.password, { secret: true }), totpBox, field("Website", it.url, { link: true }),
    field("Cardholder", it.cardholder), field("Card number", it.cardNumber, { secret: true }), field("Expiry", it.expiry), field("Security code", it.cvv, { secret: true }), field("PIN", it.pin, { secret: true }));
  inner.append(...[
    el("div", { class: "row" }, back, el("div", { class: "grow" }),
      canEdit ? el("button", { class: "icon-btn", title: it.favorite ? "Unfavorite" : "Favorite", onclick: async () => { await fv.saveItem({ ...it, favorite: !it.favorite }); render(); syncSoon(); } }, icon("star")) : null,
      canEdit ? el("button", { class: "btn sm", onclick: () => { state.editing = { ...it }; render(); } }, icon("edit"), "Edit") : null),
    el("div", { class: "detail-head" }, tile(it.title), el("div", { class: "grow" }, el("h2", {}, it.title || "(untitled)"),
      el("div", { class: "row", style: "margin-top:4px;flex-wrap:wrap" }, el("span", { class: "pill accent" }, vault?.type === "personal" ? "🔒 Personal · only you" : `Shared · ${vault?.name || ""}`),
        it.unsynced ? el("span", { class: "pill warn" }, "Not synced yet") : null,
        it.passkeys?.length ? el("span", { class: "pill" }, icon("passkey"), "Passkey") : null,
        it.password && C.strength(it.password).score < 2 ? el("span", { class: "pill danger" }, "Weak password") : null,
        it.password && fv.items.some((o) => !(o.id === it.id && o.vaultId === it.vaultId) && o.password === it.password) ? el("span", { class: "pill warn" }, "Reused password") : null))),
    canEdit ? shareRow(it, vault) : null,
    fields.children.length ? fields : null,
    it.fields?.length ? el("div", {}, el("div", { class: "section-title" }, "More fields"), el("div", { class: "fields" }, it.fields.map((f) => field(f.label, f.value, { secret: f.secret })))) : null,
    it.passkeys?.length ? el("div", {}, el("div", { class: "section-title" }, `Passkey${it.passkeys.length > 1 ? "s" : ""}`),
      el("div", { class: "fields" }, it.passkeys.map((p) => el("div", { class: "f" }, el("span", { class: "pk-ico" }, icon("passkey")),
        el("div", { class: "grow" }, el("div", { class: "lbl" }, p.rpId), el("div", { class: "val" }, p.userName || p.userDisplayName || "Passkey"),
          el("div", { class: "small faint" }, [p.createdAt ? `Created ${fmtDate(p.createdAt)}` : "", p.format ? `from ${SOURCES[p.format] || p.format}` : ""].filter(Boolean).join(" · ")))))),
      el("div", { class: "small muted", style: "margin-top:6px" }, "Stored encrypted with this item. CredSafe's phone apps will sign in with it; in a browser, websites ask the password manager built into your phone or computer instead.")) : null,
    it.notes ? el("div", {}, el("div", { class: "section-title" }, "Notes"), el("div", { class: "card", style: "white-space:pre-wrap;word-break:break-word" }, it.notes)) : null,
    it.passwordHistory?.length ? el("details", {}, el("summary", { class: "section-title", style: "cursor:pointer" }, `Password history (${it.passwordHistory.length})`),
      el("div", { class: "fields" }, it.passwordHistory.map((h) => field(fmtDate(h.changedAt), h.password, { secret: true })))) : null,
    el("div", { class: "meta" }, `Last edited ${fmtDate(it.modifiedAt)} by ${fv.memberName(it.modifiedBy)} · Created ${fmtDate(it.createdAt)}${it.source?.importedAt ? ` · Imported from ${SOURCES[it.source.app] || "a file"} ${fmtDate(it.source.importedAt)}` : ""}`),
    canEdit ? el("div", { class: "row", style: "margin-top:18px" }, el("button", { class: "btn danger sm", onclick: async () => {
      if (await confirmDialog("Delete item?", vault.type === "shared" ? `"${it.title}" will be deleted for everyone in "${vault.name}".` : `Delete "${it.title}"?`, "Delete")) {
        await fv.deleteItem(it.vaultId, it.id); state.selected = null; state.showDetail = false; render(); toast("Deleted"); syncSoon();
      }
    } }, icon("trash"), "Delete")) : null].filter(Boolean));
  return pane;
}

function editor(draft) {
  const isNew = !draft.id;
  const inp = (key, props = {}) => { const { tag, ...rest } = props; const i = el(tag || "input", { ...(tag ? {} : { type: "text" }), value: draft[key] || "", ...rest }); i.addEventListener("input", () => { draft[key] = i.value; }); return i; };
  const type = el("select", { onchange: (e) => { draft.type = e.target.value; render(); } }, el("option", { value: "login" }, "Login"), el("option", { value: "note" }, "Secure note"), el("option", { value: "card" }, "Credit card"));
  type.value = draft.type || "login";
  const vsel = el("select", { onchange: (e) => { draft.vaultId = e.target.value; } }, ...writableVaults().map((v) => el("option", { value: v.vaultId }, vaultLabel(v))));
  vsel.value = draft.vaultId;
  const pw = passwordField({ value: draft.password || "", autocomplete: "new-password" }); pw.input.type = "text"; pw.input.classList.add("mono");
  pw.input.addEventListener("input", () => { draft.password = pw.input.value; });
  const err = el("div", { class: "error hidden" });
  const t = draft.type || "login";
  const form = el("form", { class: "stack" },
    el("h2", { style: "margin:4px 0 8px" }, isNew ? "New item" : "Edit item"),
    el("div", { class: "row" }, el("div", { class: "grow" }, lab("Type", type)), el("div", { class: "grow" }, lab("Vault", vsel))),
    lab("Title", inp("title", { required: true, placeholder: t === "login" ? "e.g. Netflix" : "" })),
    t === "login" ? [
      lab("Username or email", inp("username", { autocomplete: "off" })),
      lab("Password", el("div", { class: "row" }, el("div", { class: "grow" }, pw.node),
        el("button", { type: "button", class: "btn", title: "Generate", onclick: () => { pw.input.value = C.generatePassword({ length: 20 }); draft.password = pw.input.value; pw.input.dispatchEvent(new Event("input")); } }, icon("dice"))), strengthBar(pw.input)),
      lab("Website", inp("url", { type: "url", placeholder: "https://example.com", inputmode: "url" })),
      lab("One-time password secret (optional)", inp("totp", { class: "mono", placeholder: "otpauth://… or base32 secret", autocomplete: "off" })),
    ] : null,
    t === "card" ? [
      lab("Cardholder name", inp("cardholder")), lab("Card number", inp("cardNumber", { inputmode: "numeric", class: "mono", autocomplete: "off" })),
      el("div", { class: "row" }, el("div", { class: "grow" }, lab("Expiry (MM/YY)", inp("expiry"))), el("div", { class: "grow" }, lab("Security code", inp("cvv", { class: "mono", autocomplete: "off" }))), el("div", { class: "grow" }, lab("PIN", inp("pin", { class: "mono", autocomplete: "off" })))),
    ] : null,
    lab("Notes", inp("notes", { tag: "textarea", rows: t === "note" ? 10 : 4 })),
    err,
    el("div", { class: "row" }, el("button", { type: "submit", class: "btn primary" }, "Save"),
      el("button", { type: "button", class: "btn", onclick: () => { state.editing = null; if (isNew) state.showDetail = false; render(); } }, "Cancel")));
  formHandler(form, err, async () => {
    if (!draft.title?.trim()) throw new Error("Please add a title");
    const prevVault = state.selected?.vaultId;
    const saved = await fv.saveItem({ ...draft, title: draft.title.trim() });
    toast(prevVault && prevVault !== draft.vaultId ? `Moved to ${vaultName(draft.vaultId)}` : "Saved");
    state.editing = null; state.selected = { id: saved.id, vaultId: saved.vaultId }; render(); syncSoon();
  });
  return form;
}

// ---------------- shared vaults ----------------
function contactChecklist(excludeIds = [], provider = null) {
  const boxes = fv.contacts.filter((c) => !excludeIds.includes(c.accountId)).map((c) => ({ c, ok: !provider || fv.canShareWith(c.accountId, provider), box: el("input", { type: "checkbox" }) }));
  for (const b of boxes) if (!b.ok) b.box.disabled = true;
  return {
    boxes, chosen: () => boxes.filter((b) => b.box.checked).map((b) => b.c.accountId),
    node: boxes.length ? el("div", { class: "stack" }, boxes.map(({ c, box, ok }) => el("label", { class: "check" + (ok ? "" : " off") }, box, avatar(c.name), el("div", {}, el("div", {}, c.name, c.verified ? el("span", { class: "pill accent", style: "margin-left:6px" }, "verified") : null),
      el("div", { class: "small muted" }, ok ? FamVault.emailFor(c, provider || c.provider || "google") : `Uses ${PROVIDERS[c.provider || "google"]} — needs a ${PROVIDERS[provider]} sign-in to join (Settings → Linked sign-ins), then a new card`)))))
      : el("div", { class: "note small" }, "No family contacts yet. Add people under Family & recovery by exchanging contact cards."),
  };
}
// ---------------- vaults and the family group ----------------
const vaultLabel = (v) => v.type === "personal" ? `${v.name} (only you)` : v.family ? `${v.name} (family group)` : `${v.name} (shared)`;
const peopleIn = (v) => v.members.filter((m) => m.accountId !== fv.me.accountId).map((m) => m.name);
const sharedVaultsMine = () => fv.vaults.filter((v) => v.type === "shared" && v.isOwner && v.status !== "lost");

/** The Vaults section: Personal + every shared vault, create, open, share with the family group. */
function vaultsPage() {
  const page = el("div", { class: "page-inner stack" },
    el("div", { class: "row", style: "align-items:center" }, el("h2", { class: "grow", style: "margin:0" }, "Vaults"),
      el("button", { class: "btn primary sm", onclick: () => createVaultDialog() }, icon("plus"), "Create vault")),
    el("p", { class: "small muted", style: "margin:0" }, "Your Personal vault is only for you. Make as many shared vaults as you like — for the family, the kids, streaming, the house — and choose who gets each one."));
  const count = (v) => fv.items.filter((i) => i.vaultId === v.vaultId).length;
  const card = (v) => {
    const n = count(v);
    const people = v.type === "shared" ? peopleIn(v) : [];
    const sub = v.type === "personal" ? "Only you" : v.provider === "local" ? "On this device only · share it after Back up & sync" : people.length ? `Shared with ${people.join(", ")}` : "Only you so far";
    const actions = el("div", { class: "row", style: "flex-wrap:wrap" },
      el("button", { class: "btn sm primary", onclick: () => go("items", { filter: v.vaultId, selected: null }) }, "Open"));
    if (v.type === "shared" && v.isOwner && v.status !== "lost") {
      if (v.provider !== "local") {
        const sw = el("input", { type: "checkbox", checked: v.family, onchange: async (e) => {
          e.target.disabled = true;
          try {
            if (e.target.checked && !fv.familyGroup.length) { e.target.checked = false; e.target.disabled = false; return familyGroupDialog({ thenShare: v.vaultId }); }
            await fv.setVaultFamily(v.vaultId, e.target.checked); render(); syncSoon();
            toast(e.target.checked ? `"${v.name}" is shared with your family group` : `"${v.name}" no longer follows the family group`);
            if (e.target.checked && fv.familyGroup.length) setTimeout(() => shareInstructions(v.vaultId), 50);
          } catch (err) { toast(errMsg(err)); render(); }
        } });
        actions.prepend(el("label", { class: "check fam-toggle" }, sw, el("span", {}, "Share with family group")));
      }
      actions.append(el("button", { class: "btn sm", onclick: () => vaultDialog(v.vaultId) }, "People & settings"));
    } else if (v.type === "shared") actions.append(el("button", { class: "btn sm", onclick: () => vaultDialog(v.vaultId) }, v.isOwner ? "Settings" : "Details"));
    return el("div", { class: "card vault-card" + (v.family ? " is-family" : "") },
      el("div", { class: "row", style: "gap:12px;align-items:flex-start" }, vaultIco(v), el("div", { class: "grow" },
        el("div", { class: "row", style: "gap:6px;flex-wrap:wrap" }, el("b", {}, v.name), v.family ? el("span", { class: "pill fam" }, "Family group") : null, v.type === "shared" && !v.isOwner ? el("span", { class: "pill" }, `from ${v.owner?.name || "someone"}`) : null),
        el("div", { class: "small muted" }, `${n} item${n === 1 ? "" : "s"} · ${sub}`))),
      actions);
  };
  for (const v of fv.vaults) page.append(card(v));
  page.append(el("div", { class: "row", style: "flex-wrap:wrap" },
    el("button", { class: "btn sm", onclick: joinVaultDialog }, icon("join"), "Open a vault someone shared with me")));
  page.append(familyGroupCard());
  return page;
}

/** Create a vault: a name, and optionally share it with the family group and/or other people. */
async function createVaultDialog() {
  const name = el("input", { type: "text", placeholder: "e.g. Family, Kids' school, Streaming, House" });
  const local = home() === "local";
  const group = fv.familyGroup;
  const fam = el("input", { type: "checkbox", checked: group.length > 0 });
  const others = contactChecklist(group.map((c) => c.accountId), home());
  const body = el("div", { class: "stack" }, lab("Vault name", name));
  if (local) body.append(el("div", { class: "note small" }, "You can create and fill shared vaults now. They're kept on this device until you connect Google Drive or OneDrive (Settings → Back up & sync); then you can share them."));
  else {
    body.append(group.length
      ? el("label", { class: "check" }, fam, el("div", {}, el("div", {}, "Share with my family group"), el("div", { class: "small muted" }, group.map((c) => c.name).join(", "))))
      : el("div", { class: "note small" }, "You can share it later. Set up your family group under Family to share vaults with everyone at once."));
    if (others.boxes.length) body.append(el("details", {}, el("summary", { class: "small", style: "cursor:pointer" }, group.length ? "Also share with someone else" : "Share with people now"), el("div", { style: "margin-top:8px" }, others.node)));
    body.append(el("div", { class: "small faint" }, `Stored encrypted in your ${storageOf()}. You're the owner: only you can add or remove people.`));
  }
  let id = null;
  await dialog("Create vault", body, [{ label: "Cancel" }, { label: "Create vault", cls: "primary", onClick: async () => {
    if (!name.value.trim()) { toast("Name the vault"); return false; }
    try { id = await fv.createSharedVault(name.value.trim(), local ? [] : others.chosen(), { family: !local && group.length > 0 && fam.checked }); }
    catch (e) { toast(errMsg(e)); return false; }
  } }]);
  if (!id) return null;
  syncSoon();
  const v = fv.vault(id);
  go("items", { filter: id, selected: null });
  if (v && peopleIn(v).length) setTimeout(() => shareInstructions(id), 50); else toast(`"${name.value.trim()}" created`);
  return id;
}
const newVaultDialog = createVaultDialog;

/** Family page card: who's in the family group and which vaults are shared with it. */
function familyGroupCard() {
  const group = fv.familyGroup;
  const famVaults = fv.familyVaults;
  const card = el("div", { class: "card stack fam-card" }, el("div", { class: "row", style: "gap:10px" }, el("span", { class: "vault-ico fam" }, icon("users")), el("b", { class: "grow" }, "Family group")));
  if (!group.length) {
    card.append(el("div", { class: "small muted" }, "Choose the people who are your family once. Then share any number of vaults with all of them in one tap — and anyone you add later gets them too."),
      el("div", {}, el("button", { class: "btn sm primary", disabled: !fv.contacts.length, onclick: () => familyGroupDialog() }, icon("users"), "Choose family group")));
    if (!fv.contacts.length) card.append(el("div", { class: "small faint" }, "First add family members under Family (invite link or contact card)."));
    return card;
  }
  card.append(el("div", { class: "row", style: "gap:6px;flex-wrap:wrap" }, group.map((c) => el("span", { class: "chip" }, avatar(c.name), c.name, c.verified ? null : el("span", { class: "pill warn" }, "not verified")))),
    el("div", { class: "small" }, famVaults.length ? `Vaults shared with the group: ${famVaults.map((v) => v.name).join(", ")}` : "No vaults shared with the group yet."));
  const gaps = fv.familyGaps();
  if (gaps.length) card.append(el("div", { class: "warnbox small" }, "Some people in the group aren't in every family vault yet.",
    el("button", { class: "btn sm", style: "margin-left:8px", onclick: async () => { try { await fv.syncFamilyAccess(); render(); familyInviteDialog(); } catch (e) { toast(errMsg(e)); } } }, "Fix now")));
  card.append(el("div", { class: "row", style: "flex-wrap:wrap" },
    el("button", { class: "btn sm primary", onclick: () => shareVaultsWithGroupDialog() }, icon("plus"), "Share vaults with the group"),
    el("button", { class: "btn sm", onclick: () => familyGroupDialog() }, "Change people"),
    fv.familyInviteCode() ? el("button", { class: "btn sm", onclick: () => familyInviteDialog() }, "Invite code") : null));
  return card;
}

/** Pick who's in the family group. Adding gives them every family vault; removing takes them out. */
async function familyGroupDialog({ thenShare } = {}) {
  if (!fv.contacts.length) { toast("Add family members first (Family → invite link or contact card)"); return go("family"); }
  const current = new Set(fv.familyGroup.map((c) => c.accountId));
  const list = contactChecklist([], null);
  for (const b of list.boxes) b.box.checked = current.has(b.c.accountId) || (!current.size && b.c.verified);
  const famVaults = fv.familyVaults.filter((v) => v.isOwner);
  const ok = await dialog("Family group", el("div", { class: "stack" },
    el("p", { style: "margin:0" }, "Tick the people who are your family. Vaults you share with the family group go to all of them."),
    list.node,
    famVaults.length ? el("div", { class: "small muted" }, `Changes apply to: ${famVaults.map((v) => v.name).join(", ")}. Someone you untick is taken out of those vaults (they get new keys).`) : null),
    [{ label: "Cancel" }, { label: "Save", cls: "primary", value: true }]);
  if (!ok) return;
  const chosen = new Set(list.chosen());
  const add = [...chosen].filter((id) => !current.has(id));
  const remove = [...current].filter((id) => !chosen.has(id));
  try {
    if (remove.length) {
      const names = remove.map((id) => fv.contacts.find((c) => c.accountId === id)?.name).join(", ");
      if (famVaults.length && !(await confirmDialog(`Remove ${names}?`, `${names} will lose access to ${famVaults.map((v) => v.name).join(", ")}. They may already have seen those passwords.`, "Remove"))) return;
      await fv.setFamilyGroup(remove, false);
    }
    if (add.length) await fv.setFamilyGroup(add, true);
    render(); syncSoon(); toast("Family group saved");
    if (thenShare) { await fv.setVaultFamily(thenShare, true); render(); }
    if ((add.length || thenShare) && fv.familyInviteCode()) setTimeout(() => familyInviteDialog(), 50);
  } catch (e) { toast(errMsg(e)); render(); }
}

/** Choose which of my shared vaults the family group gets (or create one). */
async function shareVaultsWithGroupDialog() {
  const mine = sharedVaultsMine().filter((v) => v.provider !== "local");
  const boxes = mine.map((v) => ({ v, box: el("input", { type: "checkbox", checked: v.family }) }));
  const res = await dialog("Share vaults with the family group", el("div", { class: "stack" },
    el("p", { style: "margin:0" }, `Everyone in the group (${fv.familyGroup.map((c) => c.name).join(", ")}) gets the vaults you tick.`),
    boxes.length ? el("div", { class: "stack" }, boxes.map(({ v, box }) => el("label", { class: "check" }, box, vaultIco(v), el("div", {}, el("div", {}, v.name), el("div", { class: "small muted" }, `${fv.items.filter((i) => i.vaultId === v.vaultId).length} items`)))))
      : el("div", { class: "note small" }, "You don't have any shared vaults yet."),
    el("div", { class: "small muted" }, "Your Personal vault is never shared.")),
    [{ label: "Cancel" }, { label: "New vault…", value: "new" }, ...(boxes.length ? [{ label: "Save", cls: "primary", value: "save" }] : [])]);
  if (res === "new") return createVaultDialog();
  if (res !== "save") return;
  try {
    let changed = 0;
    for (const { v, box } of boxes) if (box.checked !== v.family) { await fv.setVaultFamily(v.vaultId, box.checked); changed++; }
    render(); syncSoon();
    if (changed) { toast("Saved"); if (boxes.some((b) => b.box.checked)) setTimeout(() => familyInviteDialog(), 50); }
  } catch (e) { toast(errMsg(e)); render(); }
}

/** One code that opens every family vault I own. */
function familyInviteDialog() {
  const code = fv.familyInviteCode(); if (!code) return;
  const vs = fv.familyVaults.filter((v) => v.isOwner && v.provider === home());
  return dialog("Tell your family", el("div", { class: "stack" },
    el("p", { style: "margin:0" }, `${fv.familyGroup.map((c) => c.name).join(", ")} can now open ${vs.length === 1 ? `"${vs[0].name}"` : `${vs.length} vaults (${vs.map((v) => v.name).join(", ")})`}. Each person does this once: in CredSafe, Vaults → "Open a vault someone shared with me", and scan or paste this code.`),
    codeBox(code, "Invite code"), el("p", { class: "small muted", style: "margin:0" }, "The code only works for people you added — it doesn't contain any passwords.")), [{ label: "Done", cls: "primary" }]);
}

/** Older entry points (sidebar, item share) now lead to the family group + vaults. */
async function familyVaultSetup({ then } = {}) {
  if (fv.familyVault) return fv.familyVault.vaultId;
  if (home() === "local") {
    const r = await dialog("Sharing needs cloud storage", el("p", { style: "margin:0" }, "Shared vaults go to family members through Google Drive or OneDrive. Move your CredSafe there first — it keeps everything you have, including vaults you made."),
      [{ label: "Not now" }, { label: "Back up & sync…", cls: "primary", value: "move" }]);
    if (r === "move") moveToCloudDialog();
    return null;
  }
  const list = contactChecklist([], home());
  for (const b of list.boxes) if (b.ok && b.c.verified) b.box.checked = true;
  const name = el("input", { type: "text", value: "Family" });
  let id = null;
  await dialog("Share with your family", el("div", { class: "stack" },
    el("p", { style: "margin:0" }, "This makes a vault shared with your family group. Everything else stays in your Personal vault."),
    lab("Vault name", name),
    list.boxes.length ? el("div", { class: "field" }, el("span", { class: "small muted" }, "Family group (they can see and edit)"), list.node)
      : el("div", { class: "note small" }, "No family contacts yet. You can add people to the group later from Family.")),
    [{ label: "Cancel" }, { label: "Create", cls: "primary", onClick: async () => {
      try { id = await fv.createFamilyVault(list.chosen(), name.value.trim() || "Family"); } catch (e) { toast(errMsg(e)); return false; }
    } }]);
  if (!id) return null;
  syncSoon();
  if (then) await then(id); else go("items", { filter: id, selected: null });
  if (peopleIn(fv.vault(id)).length) setTimeout(() => familyInviteDialog(), 50); else toast("Vault created");
  return id;
}

/** Share (move) one item from Personal to a shared vault, after showing who will see it. */
async function shareWithFamily(it) {
  const targets = writableVaults().filter((v) => v.type === "shared" && v.vaultId !== it.vaultId);
  if (!targets.length) {
    const id = await familyVaultSetup({ then: async (vid) => { await fv.moveItems([{ id: it.id, vaultId: it.vaultId }], vid); state.selected = { id: it.id, vaultId: vid }; render(); syncSoon(); } });
    if (id) toast(`"${it.title}" is now shared`);
    return;
  }
  const sorted = [...targets].sort((a, b) => (b.family - a.family));
  const sel = el("select", {}, sorted.map((v) => el("option", { value: v.vaultId }, vaultLabel(v))));
  const who = el("div", { class: "small muted" });
  const upd = () => { const v = fv.vault(sel.value); const p = peopleIn(v); who.textContent = p.length ? `${p.join(", ")} will be able to see and edit it.` : "Nobody else is in that vault yet."; };
  sel.addEventListener("change", upd); upd();
  const to = await dialog(`Share "${it.title}"`, el("div", { class: "stack" },
    sorted.length > 1 ? lab("Share in", sel) : el("p", { style: "margin:0" }, `It moves from Personal to "${sorted[0].name}".`), who),
    [{ label: "Cancel" }, { label: "Share", cls: "primary", onClick: () => sel.value }]);
  if (!to) return;
  try { await fv.moveItems([{ id: it.id, vaultId: it.vaultId }], to); state.selected = { id: it.id, vaultId: to }; render(); syncSoon(); toast(`Shared in "${fv.vault(to)?.name}"`); }
  catch (e) { toast(errMsg(e)); }
}

/** Move a shared item back to Personal. */
async function makePersonal(it) {
  const personal = fv.vaults.find((v) => v.type === "personal");
  const from = fv.vault(it.vaultId);
  if (!(await confirmDialog(`Make "${it.title}" personal?`, `It's removed from "${from?.name}" for everyone and kept only in your Personal vault.${from && !from.isOwner ? ` ${from.owner.name} and the others will no longer have it.` : ""} They may already have seen it — change the password if that matters.`, "Make personal", false))) return;
  try { await fv.moveItems([{ id: it.id, vaultId: it.vaultId }], personal.vaultId); state.selected = { id: it.id, vaultId: personal.vaultId }; render(); syncSoon(); toast("Now only you can see it"); }
  catch (e) { toast(errMsg(e)); }
}

/** Move to any other vault. */
async function moveToDialog(it) {
  const others = writableVaults().filter((v) => v.vaultId !== it.vaultId);
  const sel = el("select", {}, others.map((v) => el("option", { value: v.vaultId }, vaultLabel(v))));
  const to = await dialog(`Move "${it.title}"`, el("div", { class: "stack" }, lab("Move to", sel),
    el("div", { class: "small muted" }, "Whoever is in that vault will be able to see and edit it.")),
    [{ label: "Cancel" }, { label: "Move", cls: "primary", onClick: () => sel.value }]);
  if (!to) return;
  try { await fv.moveItems([{ id: it.id, vaultId: it.vaultId }], to); state.selected = { id: it.id, vaultId: to }; render(); syncSoon(); toast(`Moved to ${fv.vault(to)?.name}`); }
  catch (e) { toast(errMsg(e)); }
}

/** The row under an item's title: who can see it, and the one-tap share / make-personal action. */
function shareRow(it, vault) {
  const moreVaults = writableVaults().filter((v) => v.vaultId !== it.vaultId).length > 1;
  const more = moreVaults ? el("button", { class: "btn sm ghost", onclick: () => moveToDialog(it) }, "Move to…") : null;
  if (vault.type === "personal") {
    return el("div", { class: "share-row" }, el("div", { class: "grow small muted" }, "Only you can see this."),
      el("button", { class: "btn sm primary", onclick: () => shareWithFamily(it) }, icon("users"), "Share with family"), more);
  }
  const who = vault.members.filter((m) => m.accountId !== fv.me.accountId).map((m) => m.name);
  return el("div", { class: "share-row" }, el("div", { class: "grow small muted" }, who.length ? `Shared with ${who.join(", ")}` : "Shared vault (nobody else yet)"),
    el("button", { class: "btn sm", onclick: () => makePersonal(it) }, icon("lock"), vault.isOwner ? "Make personal" : "Move to my Personal"), more);
}

/** Pick several Personal items and share them in one go. */
async function shareManyDialog(target) {
  const personal = fv.vaults.find((v) => v.type === "personal");
  const items = fv.items.filter((i) => i.vaultId === personal.vaultId);
  if (!items.length) return toast("Your Personal vault is empty");
  const targets = writableVaults().filter((v) => v.type === "shared").sort((a, b) => (b.family - a.family));
  if (!targets.length) return familyVaultSetup({ then: async (vid) => shareManyDialog(vid) });
  const sel = el("select", {}, targets.map((v) => el("option", { value: v.vaultId }, vaultLabel(v))));
  if (target) sel.value = target;
  const q = el("input", { type: "search", placeholder: "Search" });
  const boxes = items.map((i) => ({ i, box: el("input", { type: "checkbox" }) }));
  const count = el("span", {});
  const upd = () => { const n = boxes.filter((b) => b.box.checked).length; count.textContent = n ? ` (${n})` : ""; };
  const rows = boxes.map(({ i, box }) => { box.addEventListener("change", upd); return el("label", { class: "check pick-row" }, box, tile(i.title), el("div", { class: "grow" }, el("div", {}, i.title || "(untitled)"), el("div", { class: "small muted" }, i.username || i.url || (i.type === "note" ? "Secure note" : i.type === "card" ? "Card" : "")))); });
  q.addEventListener("input", () => { const t = q.value.toLowerCase(); rows.forEach((r, k) => { const i = boxes[k].i; r.style.display = !t || `${i.title} ${i.username} ${i.url}`.toLowerCase().includes(t) ? "" : "none"; }); });
  const who = el("div", { class: "small muted" });
  const updWho = () => { const p = peopleIn(fv.vault(sel.value)); who.textContent = p.length ? `${p.join(", ")} will be able to see and edit them.` : "Nobody else is in that vault yet."; };
  sel.addEventListener("change", updWho); updWho();
  const ok = await dialog("Share passwords", el("div", { class: "stack" },
    targets.length > 1 ? lab("Share in", sel) : el("p", { style: "margin:0" }, `They move to "${targets[0].name}".`), who,
    q, el("div", { class: "pick-list" }, rows), el("div", { class: "small muted" }, "The rest stay in Personal, where only you can see them.")),
    [{ label: "Cancel" }, { label: el("span", {}, "Share", count), cls: "primary", onClick: () => boxes.some((b) => b.box.checked) || (toast("Tick at least one"), false) }]);
  if (!ok) return;
  const refs = boxes.filter((b) => b.box.checked).map((b) => ({ id: b.i.id, vaultId: b.i.vaultId }));
  try { const n = await fv.moveItems(refs, sel.value); render(); syncSoon(); toast(`${n} password${n === 1 ? "" : "s"} shared`); go("items", { filter: sel.value, selected: null }); }
  catch (e) { toast(errMsg(e)); }
}

function shareInstructions(vaultId) {
  const v = fv.vault(vaultId);
  return dialog("Tell your family", el("div", { class: "stack" },
    el("p", { style: "margin:0" }, `"${v.name}" is now shared in your ${storageOf(v.provider)}. Each person opens it once: in CredSafe, tap "Open a shared vault" and scan or paste this code.`),
    codeBox(fv.inviteCode(vaultId), "Invite code"), el("p", { class: "small muted", style: "margin:0" }, "The code only works for people you added — it doesn't contain any passwords.")), [{ label: "Done", cls: "primary" }]);
}
async function joinVaultDialog() {
  const code = codeInput("Paste the invite code (starts with FVI1.)");
  const hint = el("p", { class: "small muted", style: "margin:0" });
  const updateHint = () => {
    let inv = null; try { inv = fv.parseInvite(code.ta.value); } catch { /* not yet */ }
    const p = inv?.provider;
    hint.textContent = !p ? "" : p !== home() && !fv.links[p]
      ? `This vault is kept in ${inv.ownerName}'s ${STORAGE_NAME[p]}. You'll be asked to sign in to ${PROVIDERS[p]} once (any ${PROVIDERS[p]} account; tell ${inv.ownerName} which email so they can add it).`
      : p === "google" ? (auth.mode === "android" ? "If CredSafe says it can't find the vault, open it once in CredSafe on a computer or in the phone's browser — Google then lets this app open it too." : "Google will ask you to pick the vault file — that's how CredSafe gets permission to open just that file.")
      : auth.microsoft.hasShared() ? "" : "Microsoft will ask once to let CredSafe open files people share with you. CredSafe only opens the vault files you choose.";
  };
  code.ta.addEventListener("input", updateHint);
  await dialog("Open a shared vault", el("div", { class: "stack" },
    el("p", { style: "margin:0" }, "Someone in your family shared a vault with you. Scan or paste the invite code they showed you."), code.node, hint),
  [{ label: "Cancel" }, { label: "Open vault", cls: "primary", onClick: async () => {
    try {
      const inv = fv.parseInvite(code.ta.value);
      const p = inv.provider;
      if (p !== home() && !fv.links[p]) {
        // a vault stored with the other provider: sign in there once and remember it
        await signInTo(p);
        const email = await fv.linkProvider(p);
        toast(`Linked ${PROVIDERS[p]} sign-in ${email}`);
      }
      let ids = inv.vaults.map((x) => x.fileId);
      if (p === "google") ids = await auth.google.pickVaultFiles(ids);
      else if (!auth.microsoft.hasShared()) await auth.microsoft.allowShared(); // one-time Microsoft permission
      const opened = [], failed = [];
      for (const fileId of ids) { try { opened.push(await fv.joinSharedVault(fileId, p)); } catch (e) { failed.push(errMsg(e)); } }
      if (!opened.length) throw new Error(failed[0] || "Couldn't open the vault");
      syncSoon();
      if (opened.length === 1) { go("items", { filter: opened[0] }); toast(`Opened "${vaultName(opened[0])}"`); }
      else { go("vaults"); toast(`Opened ${opened.length} vaults: ${opened.map(vaultName).join(", ")}`); }
      if (failed.length) setTimeout(() => toast(failed[0]), 2500);
    } catch (e) { toast(errMsg(e)); return false; }
  } }]);
}

async function vaultDialog(vaultId) {
  const v = fv.vault(vaultId); if (!v) return;
  if (v.type === "personal") return dialog("Personal vault", el("p", {}, `Only you can see items in your personal vault. It's stored encrypted in your own ${storageOf(v.provider)}. To share a password, open it and tap "Share with family", or use "Share some with family" here.`), [{ label: "OK", cls: "primary" }]);
  const refresh = () => { closeDialogs(); render(); vaultDialog(vaultId); };
  const act = async (fn, msg) => { try { await fn(); toast(msg); refresh(); } catch (e) { toast(errMsg(e)); } };
  if (!v.isOwner) {
    return dialog(v.name, el("div", { class: "stack" },
      el("div", { class: "member" }, avatar(v.owner.name), el("div", { class: "grow" }, el("b", {}, v.owner.name), el("div", { class: "small muted" }, `Owner · ${v.owner.email}`)),
        el("span", { class: "pill " + (v.integrity === "verified" ? "accent" : "warn") }, v.integrity === "verified" ? "verified" : v.integrity === "known" ? "not verified" : "not in contacts")),
      v.integrity !== "verified" ? el("div", { class: "small muted" }, "To verify the owner, compare key fingerprints in person under Family & recovery.") : null,
      el("div", { class: "section-title" }, `Members (${v.members.length})`), v.members.map((m) => el("div", { class: "small" }, m.name, m.role === "owner" ? " (owner)" : "", m.accountId === fv.me.accountId ? " (you)" : "")),
      el("p", { class: "small muted" }, `You can view and edit everything here. It's stored in ${v.owner.name}'s ${storageOf(v.provider)}. Only the owner can add or remove people.`),
      el("button", { class: "btn sm danger", onclick: async () => {
        if (await confirmDialog("Leave vault?", `"${v.name}" will be removed from your devices. Ask ${v.owner.name} to remove you too.`, "Leave")) { await fv.leaveVault(vaultId); closeDialogs(); go("items", { filter: "all" }); }
      } }, "Leave this vault")), [{ label: "Close" }]);
  }
  const name = el("input", { type: "text", value: v.name });
  const local = v.provider === "local";
  const add = local ? { boxes: [] } : contactChecklist(v.members.map((m) => m.accountId), v.provider);
  const body = el("div", { class: "stack" },
    lab("Name", el("div", { class: "row" }, el("div", { class: "grow" }, name), el("button", { class: "btn sm", onclick: () => act(() => fv.renameVault(vaultId, name.value.trim()), "Renamed") }, "Rename"))),
    el("div", { class: "section-title" }, "People with access"),
    ...v.members.map((m) => el("div", { class: "member" }, avatar(m.name), el("div", { class: "grow" }, el("div", {}, m.name, m.accountId === fv.me.accountId ? " (you, owner)" : ""), el("div", { class: "small muted" }, m.email)),
      m.accountId !== fv.me.accountId ? el("button", { class: "btn sm danger", onclick: async () => {
        if (await confirmDialog("Remove from vault?", `${m.name} loses access to "${v.name}", and the vault switches to a new key so new changes are hidden from them. They may still remember passwords they saw — change important ones.`, "Remove")) await act(() => fv.removeMember(vaultId, m.accountId), `${m.name} removed`);
      } }, "Remove") : null)),
    add.boxes.length ? [el("div", { class: "section-title" }, "Add people"), add.node,
      el("button", { class: "btn sm primary", onclick: async () => { const ids = add.chosen(); if (!ids.length) return; try { for (const id of ids) await fv.addMember(vaultId, id); closeDialogs(); render(); shareInstructions(vaultId); } catch (e) { toast(errMsg(e)); } } }, "Add selected")] : null,
    local ? el("div", { class: "note small" }, "This vault is on this device only. To share it, move CredSafe to Google Drive or OneDrive: Settings → Back up & sync. The vault comes along.")
      : [el("div", { class: "section-title" }, "Family group"),
        el("label", { class: "check" }, el("input", { type: "checkbox", checked: v.family, onchange: async (e) => {
          if (e.target.checked && !fv.familyGroup.length) { closeDialogs(); return familyGroupDialog({ thenShare: vaultId }); }
          await act(() => fv.setVaultFamily(vaultId, e.target.checked), e.target.checked ? "Shared with the family group" : "No longer follows the family group");
        } }), el("div", {}, el("div", {}, "Share with my family group"), el("div", { class: "small muted" }, fv.familyGroup.length ? `${fv.familyGroup.map((c) => c.name).join(", ")} — and anyone you add to the group later` : "Choose your family group first"))),
        el("div", { class: "section-title" }, "Invite code"), el("button", { class: "btn sm", onclick: () => { closeDialogs(); shareInstructions(vaultId); } }, icon("qr"), "Show invite code")],
    el("div", { class: "section-title" }, "Danger zone"),
    el("button", { class: "btn sm danger", onclick: async () => {
      if (await confirmDialog("Delete vault?", `"${v.name}" and its ${fv.items.filter((i) => i.vaultId === vaultId).length} items will be deleted from your ${storageOf(v.provider)}. Members can keep their own copy.`, "Delete vault")) {
        try { await fv.deleteVault(vaultId); closeDialogs(); go("items", { filter: "all" }); toast("Vault deleted"); } catch (e) { toast(errMsg(e)); }
      }
    } }, icon("trash"), "Delete vault"));
  await dialog(`${v.name} — sharing`, body, [{ label: "Close" }]);
}

// ---------------- generator ----------------
function generatorPage() {
  const opts = { length: 20, upper: true, lower: true, digits: true, symbols: true };
  const out = el("div", { class: "gen-out" }); const lenLbl = el("span", { class: "mono" }); const sbar = el("div");
  const regen = () => { out.textContent = C.generatePassword(opts); lenLbl.textContent = opts.length; const s = C.strength(out.textContent); sbar.replaceChildren(el("span", { class: "pill accent" }, `${s.label} · ${s.bits} bits`)); };
  const range = el("input", { type: "range", min: 8, max: 64, value: 20, oninput: (e) => { opts.length = +e.target.value; regen(); } });
  const tog = (k, label) => el("label", { class: "check" }, el("input", { type: "checkbox", checked: opts[k], onchange: (e) => { opts[k] = e.target.checked; regen(); } }), label);
  regen();
  return el("div", { class: "page-inner stack" }, el("h2", {}, "Password generator"), el("p", { class: "muted", style: "margin:0" }, "Generated on your device with a cryptographic random source."),
    out, sbar, el("div", { class: "row" }, el("button", { class: "btn primary", onclick: () => copy(out.textContent, "Password copied") }, icon("copy"), "Copy"), el("button", { class: "btn", onclick: regen }, icon("refresh"), "New")),
    el("div", { class: "card stack" }, el("div", { class: "row" }, el("span", { class: "grow" }, "Length"), lenLbl), range,
      el("div", { class: "row", style: "flex-wrap:wrap;gap:18px" }, tog("upper", "A–Z"), tog("lower", "a–z"), tog("digits", "0–9"), tog("symbols", "!@#"))));
}

// ---------------- watchtower ----------------
function watchtowerPage() {
  const logins = fv.items.filter((i) => i.password);
  const weak = logins.filter((i) => C.strength(i.password).score < 2);
  const counts = new Map(); logins.forEach((i) => counts.set(i.password, (counts.get(i.password) || 0) + 1));
  const reused = logins.filter((i) => counts.get(i.password) > 1);
  const insecure = fv.items.filter((i) => /^http:\/\//i.test(i.url || ""));
  const old = logins.filter((i) => Date.now() - (i.modifiedAt || i.createdAt || Date.now()) > 365 * 864e5);
  const group = (title, desc, items, pill) => el("div", { class: "card" }, el("div", { class: "row" }, el("b", { class: "grow" }, title), el("span", { class: "pill " + (items.length ? pill : "") }, items.length)),
    el("div", { class: "small muted" }, desc), items.length ? el("div", { style: "margin-top:8px" }, items.map((i) => el("div", { class: "item-row", onclick: () => go("items", { filter: "all", selected: { id: i.id, vaultId: i.vaultId }, showDetail: true }) }, tile(i.title), el("div", { class: "grow" }, el("div", { class: "t" }, i.title), el("div", { class: "s" }, vaultName(i.vaultId)))))) : null);
  const score = logins.length ? Math.round(100 * (1 - new Set([...weak, ...reused]).size / logins.length)) : 100;
  return el("div", { class: "page-inner stack" }, el("h2", {}, "Watchtower"),
    el("p", { class: "muted", style: "margin:0" }, "Checks run on this device; nothing is sent anywhere."),
    el("div", { class: "card row" }, el("div", { style: `font-size:34px;font-weight:800;color:${score > 80 ? "var(--ok)" : score > 50 ? "var(--warn)" : "var(--danger)"}` }, score), el("div", { class: "grow" }, el("b", {}, "Security score"), el("div", { class: "small muted" }, `${logins.length} passwords checked`))),
    group("Weak passwords", "Easy to guess. Replace them with generated ones.", weak, "danger"),
    group("Reused passwords", "If one site leaks, the others are at risk.", reused, "warn"),
    group("Unsecured websites", "These sites use http:// instead of https://.", insecure, "warn"),
    group("Not changed in a year", "Consider rotating important ones.", old, ""));
}

// ---------------- family: contacts, recovery helpers, helping others ----------------
function familyPage() {
  const page = el("div", { class: "page-inner stack" }, el("h2", {}, "Family & recovery"));
  const fpEl = el("span", { class: "mono" });
  C.accountFingerprint(fv.me.publicKey, fv.me.signPublicKey).then((f) => { fpEl.textContent = f; });

  page.append(familyGroupCard());

  page.append(el("div", { class: "card stack invite-card" }, el("b", {}, "Invite someone new"),
    el("div", { class: "small muted" }, "Send this link to a family member. It opens CredSafe, they sign up with Google or Microsoft, and you're both added to each other's contacts."),
    el("details", {}, el("summary", { class: "btn sm primary", style: "display:inline-flex" }, icon("users"), "Get my invite link"), el("div", { style: "margin-top:10px" }, linkBox(inviteLink(), "Invite link")))));

  page.append(el("div", { class: "card stack" }, el("b", {}, "My contact card"),
    el("div", { class: "small muted" }, "Family members add you by scanning this. It holds only your name, email and public keys — nothing secret."),
    el("div", { class: "small" }, "My key fingerprint: ", fpEl),
    el("details", {}, el("summary", { class: "btn sm", style: "display:inline-flex" }, icon("qr"), "Show my card"), el("div", { style: "margin-top:10px" }, codeBox(fv.myCard(), "Contact card")))));

  const card = codeInput("Paste their contact card (starts with FVC1.)");
  const addErr = el("div", { class: "error hidden" });
  page.append(el("div", { class: "card stack" }, el("b", {}, "Add a family member"), card.node, addErr,
    el("button", { class: "btn sm primary", onclick: async () => {
      addErr.classList.add("hidden");
      try { const c = await fv.addContact(card.ta.value); toast(`Added ${c.name}`); render(); verifyDialog(c.accountId); }
      catch (e) { addErr.textContent = errMsg(e); addErr.classList.remove("hidden"); }
    } }, "Add contact")));

  page.append(el("div", { class: "section-title" }, `Contacts (${fv.contacts.length})`));
  if (!fv.contacts.length) page.append(el("div", { class: "note small" }, "No contacts yet. Exchange contact cards with family members to share vaults and set up recovery."));
  for (const c of fv.contacts) {
    page.append(el("div", { class: "card member" }, avatar(c.name), el("div", { class: "grow" },
      el("div", { class: "row", style: "gap:6px;flex-wrap:wrap" }, el("b", {}, c.name), c.verified ? el("span", { class: "pill accent" }, "verified") : el("span", { class: "pill warn" }, "not verified")),
      el("div", { class: "small muted row", style: "gap:6px" }, providerMark(c.provider || "google"), c.email, Object.keys(c.emails || {}).length > 1 ? el("span", { class: "faint" }, `· also ${Object.entries(c.emails).filter(([p]) => p !== (c.provider || "google")).map(([, e]) => e).join(", ")}`) : null),
      el("div", { class: "small mono faint" }, c.fingerprint)),
      el("div", { class: "row" }, !c.verified ? el("button", { class: "btn sm", onclick: () => verifyDialog(c.accountId) }, "Verify") : null,
        el("button", { class: "icon-btn", title: "Remove contact", onclick: async () => { if (await confirmDialog("Remove contact?", `Remove ${c.name} from your contacts?`, "Remove")) { try { await fv.removeContact(c.accountId); render(); syncSoon(); } catch (e) { toast(errMsg(e)); } } } }, icon("trash")))));
  }

  // recovery helpers
  const rec = fv.recovery;
  const recCard = el("div", { class: "card stack" }, el("b", {}, "My recovery helpers"));
  if (rec) {
    recCard.append(el("div", { class: "small" }, `Any ${rec.threshold} of these ${rec.helpers.length} can help you back in if you forget your master password:`),
      ...rec.helpers.map((h) => el("div", { class: "row small" }, avatar(h.name), el("span", { class: "grow" }, h.name), el("span", { class: "mono faint" }, h.fingerprint))),
      el("div", { class: "small muted" }, `Each helper holds only a piece of a key. They can't see your vault, even together, without access to your ${PROVIDERS[home()]} account.`),
      el("div", { class: "row" }, el("button", { class: "btn sm", onclick: recoverySetupDialog }, "Change helpers"),
        el("button", { class: "btn sm danger", onclick: async () => { if (await confirmDialog("Turn off family recovery?", "If you forget your master password, nobody will be able to help you back in.", "Turn off")) { await fv.disableRecovery(); render(); } } }, "Turn off")));
  } else {
    recCard.append(el("div", { class: "warnbox small" }, "Not set up. If you forget your master password, you'll lose access to your vaults."),
      el("button", { class: "btn sm primary", onclick: recoverySetupDialog }, "Choose recovery helpers"));
  }
  page.append(el("div", { class: "section-title" }, "Recovery"), recCard);

  page.append(el("div", { class: "card stack" }, el("b", {}, "Help someone recover"),
    el("div", { class: "small muted" }, "If a family member forgot their password, they'll show you a request code. Do this in person or on a call where you can see them."),
    el("button", { class: "btn sm", onclick: helpRecoverDialog }, "Scan or paste their request")));
  return page;
}

async function verifyDialog(accountId) {
  const c = fv.contacts.find((x) => x.accountId === accountId); if (!c) return;
  const mine = await C.accountFingerprint(fv.me.publicKey, fv.me.signPublicKey);
  const ok = await dialog(`Verify ${c.name}`, el("div", { class: "stack" },
    el("p", { style: "margin:0" }, `Ask ${c.name} to open Family & recovery and read out their key fingerprint. It should be:`),
    el("div", { class: "secret-key" }, c.fingerprint),
    el("p", { class: "small muted", style: "margin:0" }, `Yours, for them to check: `, el("span", { class: "mono" }, mine)),
    el("p", { class: "small muted", style: "margin:0" }, "Matching fingerprints prove nobody swapped the card on the way.")),
    [{ label: "Later", value: false }, { label: "They match", cls: "primary", value: true }]);
  if (ok) {
    await fv.setContactVerified(accountId, true); render(); syncSoon(); toast(`${c.name} verified`);
    if (!fv.inFamilyGroup(accountId) && home() !== "local") {
      const fams = fv.familyVaults.filter((v) => v.isOwner);
      if (await confirmDialog(`Add ${c.name} to your family group?`, fams.length ? `${c.name} will get the vaults you share with the family (${fams.map((v) => v.name).join(", ")}). Your Personal vault stays private.` : `Vaults you share with the family group will go to ${c.name} too. Your Personal vault stays private.`, "Add", false)) {
        try { await fv.setFamilyGroup([accountId], true); render(); toast(`${c.name} is in your family group`); if (fv.familyInviteCode()) familyInviteDialog(); } catch (e) { toast(errMsg(e)); }
      }
    }
  }
}

async function recoverySetupDialog() {
  const list = contactChecklist();
  const thr = el("select", {});
  const fillThr = () => { const n = Math.max(1, list.chosen().length); thr.replaceChildren(...Array.from({ length: n }, (_, i) => el("option", { value: i + 1 }, `${i + 1} of ${n}`))); thr.value = String(Math.min(2, n)); };
  list.boxes.forEach((b) => b.box.addEventListener("change", fillThr)); fillThr();
  await dialog("Recovery helpers", el("div", { class: "stack" },
    el("p", { style: "margin:0" }, "Pick family members you trust. If you forget your password, they scan a code on your phone to help you set a new one."), list.node,
    lab("How many helpers must agree", thr),
    el("div", { class: "small muted" }, "2 or more is safer: no single person can help someone else get into your account.")),
  [{ label: "Cancel" }, { label: "Save", cls: "primary", onClick: async () => {
    const ids = list.chosen(); if (!ids.length) { toast("Pick at least one helper"); return false; }
    try { await fv.setupRecovery(ids, parseInt(thr.value, 10)); render(); toast("Recovery helpers saved"); } catch (e) { toast(errMsg(e)); return false; }
  } }]);
}

async function helpRecoverDialog() {
  const req = codeInput("Paste their request code (starts with FVQ1.)");
  const out = el("div");
  await dialog("Help someone recover", el("div", { class: "stack" }, req.node, out), [{ label: "Close" }, { label: "Continue", cls: "primary", onClick: async () => {
    try {
      const who = await fv.describeRecoveryRequest(req.ta.value);
      const sure = await confirmDialog(`Help ${who.name}?`, `${who.name} is asking for your help to get back into CredSafe. Only continue if you're with them (or on a call you trust) and they asked you.${who.isContact ? "" : " Warning: they're not in your contacts."}`, "Yes, help them", false);
      if (!sure) return false;
      const reply = await fv.answerRecoveryRequest(req.ta.value);
      out.replaceChildren(el("p", { class: "small", style: "margin:0" }, `Show this to ${who.name} — they scan it on their screen:`), codeBox(reply, "Reply"));
      return false;
    } catch (e) { toast(errMsg(e)); return false; }
  } }]);
}

// ---------------- import from other password managers ----------------
const IMPORT_HOW = {
  bitwarden: { title: "Bitwarden", file: ".json", accept: ".json,.zip",
    steps: ["Open the Bitwarden web vault or desktop app.", "Tools (or Settings → Vault) → Export vault.", "File format: “.json” — not “.json (Encrypted)”.", "Enter your Bitwarden master password → Export."],
    direct: "Bitwarden", directSteps: ["Update the Bitwarden app and sign in to it on this phone.", "Tap the button: Android lists your password apps. Pick Bitwarden.", "Unlock Bitwarden and approve sending your items to CredSafe."],
    note: "Brings passwords, 2FA codes, notes, cards, identities and passkeys (the .json file includes passkeys too)." },
  "1password": { title: "1Password", file: ".1pux", accept: ".1pux,.zip,.csv",
    steps: ["Open the 1Password desktop app (Mac or Windows).", "File → Export → choose your account.", "Format: 1PUX → Export Data."],
    direct: "1Password", directSteps: ["Update the 1Password app and sign in to it on this phone.", "Tap the button: Android lists your password apps. Pick 1Password.", "Unlock 1Password and approve sending your items to CredSafe."],
    note: "Brings passwords, 2FA codes, notes, cards and other items. 1Password leaves passkeys out of export files: to bring passkeys too, import directly from the 1Password app in CredSafe's Android app." },
  google: { title: "Google Password Manager", file: ".csv", accept: ".csv",
    steps: ["Go to passwords.google.com (or Chrome → Settings → Passwords).", "Settings ⚙ → Export passwords → Download file.", "Confirm with your Google password or phone."],
    direct: "Google Password Manager", directSteps: ["Update Google Play services on this phone.", "Tap the button: Android lists your password apps. Pick Google Password Manager.", "Confirm with your screen lock."],
    note: "Brings website passwords and notes. Google only hands over passkeys app-to-app: import directly from Google Password Manager in CredSafe's Android app." },
  other: { title: "Other", file: ".csv or .json", accept: ".csv,.json",
    steps: ["Export a CSV from any password manager or browser (columns like name, url, username, password), or a Credential Exchange (.json) file."],
    note: "Credential Exchange files can include passkeys." },
};
async function importDialog(sourceKey = null) {
  const vaults = writableVaults();
  if (!vaults.length) return toast("No vault to import into yet");
  const vsel = el("select", {}, vaults.map((v) => el("option", { value: v.vaultId }, v.name)));
  const body = el("div", { class: "stack" });
  let parsed = null, plan = null;
  const tiles = () => el("div", { class: "import-tiles" }, Object.entries(IMPORT_HOW).map(([k, h]) =>
    el("button", { type: "button", class: "import-tile" + (k === sourceKey ? " on" : ""), onclick: () => { sourceKey = k; parsed = plan = null; draw(); } },
      el("b", {}, h.title), el("span", { class: "small muted" }, h.file))));
  const fileInput = el("input", { type: "file", class: "hidden", onchange: async (e) => {
    const f = e.target.files[0]; if (!f) return;
    try {
      parsed = await readImport({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) });
      plan = await fv.importItems(parsed.items, vsel.value, { dryRun: true });
    } catch (err) { parsed = plan = null; toast(errMsg(err)); }
    e.target.value = ""; draw();
  } });
  vsel.addEventListener("change", async () => { if (parsed) { plan = await fv.importItems(parsed.items, vsel.value, { dryRun: true }); draw(); } });
  const fromApps = async (expected = null) => {
    try {
      const r = await native.call("importFromApps");
      if (!r.ok) { if (r.code !== "cancelled") toast(r.code === "none" && expected ? `${expected} didn't offer to share its items. Update ${expected}, sign in to it, and try again, or use an export file.` : r.message); return; }
      if (expected && r.fromApp !== expected) toast(`You picked ${r.fromApp}: showing what's in ${r.fromApp}`);
      const text = await (await fetch(r.url, { cache: "no-store" })).text();
      parsed = await readImport({ name: "transfer.cxf.json", bytes: new TextEncoder().encode(text) });
      const key = { "1Password": "1password", "Google Password Manager": "google", Bitwarden: "bitwarden", Dashlane: "dashlane" }[r.fromApp] || "cxf";
      for (const it of parsed.items) it.source = { ...it.source, app: key };
      for (const it of parsed.items) for (const pk of it.passkeys) pk.format = key;
      parsed.source = key; parsed.fromApp = r.fromApp;
      parsed.warnings = parsed.warnings.filter((w) => !/Delete the export file/.test(w));
      sourceKey = "phone";
      plan = await fv.importItems(parsed.items, vsel.value, { dryRun: true });
    } catch (e) { parsed = plan = null; toast(errMsg(e)); }
    draw();
  };
  const draw = () => {
    const h = sourceKey && IMPORT_HOW[sourceKey];
    body.replaceChildren(...[
      native.canImportFromApps ? el("div", { class: "card stack import-direct" },
        el("b", {}, "Directly from an app on this phone"),
        el("div", { class: "small muted" }, "Moves passwords and passkeys straight from another password app on this phone, with no file. Android asks which app, then that app asks you to approve."),
        lab("Import into", sourceKey === "phone" || h ? el("span", {}, vaultName(vsel.value)) : vsel),
        el("div", { style: "display:flex;flex-wrap:wrap;gap:8px" },
          ...["Bitwarden", "1Password", "Google Password Manager"].map((a) => el("button", { type: "button", class: "btn primary", onclick: () => fromApps(a) }, icon("import"), `From ${a === "Google Password Manager" ? "Google" : a}`)),
          el("button", { type: "button", class: "btn", onclick: () => fromApps() }, "Another app…"))) : null,
      !native.canImportFromApps ? el("div", { class: "note small" }, /iPhone|iPad/.test(navigator.userAgent)
        ? "Importing straight from Bitwarden, 1Password or Google (no file, passkeys included) needs a CredSafe phone app. On iPhone that app isn't built yet, so use an export file below."
        : /Android/.test(navigator.userAgent)
          ? el("span", {}, "You're using CredSafe in the browser. To import straight from the Bitwarden, 1Password or Google app (no file, passkeys included), install the CredSafe Android app: ",
              el("a", { href: ANDROID_APK_URL, target: "_blank", rel: "noopener" }, "download it here"), ".")
          : "Importing straight from another password app (no file) works in the CredSafe Android app. On a computer, use an export file below.") : null,
      el("p", { style: "margin:0" }, native.canImportFromApps ? "Or use an export file:" : "Where are your passwords now?"), tiles(),
      h && h.direct && native.canImportFromApps ? el("div", { class: "card stack" }, el("b", {}, `Fastest: straight from the ${h.title} app, passkeys included`),
        el("ol", { class: "small", style: "margin:0;padding-left:20px" }, h.directSteps.map((t) => el("li", {}, t))),
        el("div", {}, el("button", { type: "button", class: "btn primary", onclick: () => fromApps(h.direct) }, icon("import"), `Import from ${h.title}`)),
        el("div", { class: "small muted" }, "Or use an export file:")) : null,
      h ? el("div", { class: "card stack" }, el("b", {}, `1. Export from ${h.title}`), el("ol", { class: "small", style: "margin:0;padding-left:20px" }, h.steps.map((t) => el("li", {}, t))),
        el("div", { class: "small muted" }, h.note)) : null,
      h ? el("div", { class: "card stack" }, el("b", {}, "2. Choose the file"), lab("Import into", vsel),
        el("button", { type: "button", class: "btn", onclick: () => { fileInput.accept = h.accept; fileInput.click(); } }, icon("import"), parsed ? "Choose a different file" : `Choose the ${h.file} file…`),
        el("div", { class: "small faint" }, "The file is read on this device only. Nothing is uploaded until it's encrypted.")) : null,
      plan ? el("div", { class: "card stack import-plan" }, el("b", {}, parsed.fromApp ? `Found ${parsed.items.length} item${parsed.items.length === 1 ? "" : "s"} in ${parsed.fromApp}` : `3. Found ${parsed.items.length} item${parsed.items.length === 1 ? "" : "s"} in your ${SOURCES[parsed.source] || "export"} file`),
        el("div", { class: "plan-row" }, stat(plan.added, "new"), stat(plan.updated, "updated"), stat(plan.unchanged, "already up to date"), stat(plan.passkeys, plan.passkeys === 1 ? "passkey" : "passkeys")),
        parsed.skipped ? el("div", { class: "small muted" }, `${parsed.skipped} skipped (deleted, archived or unsupported items).`) : null,
        plan.changes.some((c) => c.action === "update" && c.password) ? el("div", { class: "small muted" }, "Changed passwords are updated; the old ones stay in each item's password history.") : null,
        ...parsed.warnings.map((w) => el("div", { class: "warnbox small" }, w))) : null,
      fileInput].filter(Boolean));
    body.querySelector(".import-plan")?.scrollIntoView({ block: "nearest" });
  };
  const stat = (n, label) => el("div", { class: "stat" }, el("div", { class: "n" }, String(n)), el("div", { class: "small muted" }, label));
  draw();
  await dialog("Import passwords & passkeys", body, [{ label: "Cancel" }, { label: "Import", cls: "primary", onClick: async () => {
    if (!plan) { toast(sourceKey ? "Choose the export file first" : "Pick where your passwords are now"); return false; }
    if (!plan.added && !plan.updated) { toast("Everything is already up to date"); return; }
    try {
      const r = await fv.importItems(parsed.items, vsel.value);
      state.view = "items"; state.filter = vsel.value; render(); syncSoon();
      await dialog("Import finished", el("div", { class: "stack" }, el("p", { style: "margin:0" }, `${r.added} added, ${r.updated} updated${r.passkeys ? `, ${r.passkeys} passkey${r.passkeys === 1 ? "" : "s"} saved` : ""}.`),
        parsed.fromApp ? el("div", { class: "small muted" }, `Everything is now stored in CredSafe. You can keep using ${parsed.fromApp} or uninstall it — your passkeys stay here.`)
          : el("div", { class: "warnbox small" }, "Now delete the export file from your Downloads (and empty the bin): it holds your passwords unencrypted."),
        el("div", { class: "small muted" }, parsed.fromApp ? `To pick up later changes, run Import → Directly from an app again and choose ${parsed.fromApp} — CredSafe updates what changed and skips the rest.` : "To pick up later changes, export again and import the new file — CredSafe updates what changed and skips the rest.")), [{ label: "Done", cls: "primary" }]);
    } catch (e) { toast(errMsg(e)); return false; }
  } }]);
}

// ---------------- settings ----------------

// ---------------- family chat (end-to-end encrypted, see chat.js) ----------------
let chatView = null;            // the open conversation: {cid, update()}
let chatBusy = false;
/** Check for new messages: often while a chat is open, now and then otherwise. */
async function chatTick(force = false) {
  if (!fv.unlocked || chatBusy || !fv.chat.available || (document.hidden && !force)) return;
  chatBusy = true;
  try {
    const changed = await fv.chat.refresh();
    const unread = await fv.chat.unreadTotal();
    const badgeChanged = unread !== state.unread;
    state.unread = unread;
    if (chatView && changed.includes(chatView.cid)) await chatView.update();
    else if (state.view === "chats" && !state.chatWith && (changed.length || badgeChanged)) render();
    else if (badgeChanged && !document.querySelector(".overlay") && !state.editing && state.view !== "chats") render();
  } catch { /* offline: try again next tick */ }
  finally { chatBusy = false; }
}
let chatTicks = 0;
setInterval(() => { chatTicks++; if (state.view === "chats" || chatTicks % 5 === 0) chatTick(); }, 4000);

function chatPage() {
  chatView = null;
  const page = el("div", { class: "page chat-page" });
  if (!fv.chat.available) {
    page.append(el("div", { class: "page-inner stack" }, el("h2", {}, "Chats"),
      el("div", { class: "note" }, fv.chat.whyNot(null)),
      home() === "local" ? el("button", { class: "btn primary", onclick: () => go("settings") }, "Back up & sync") : null));
    return page;
  }
  if (state.chatWith && fv.contacts.some((c) => c.accountId === state.chatWith)) page.append(conversation(state.chatWith));
  else page.append(chatList());
  return page;
}

function chatList() {
  const wrap = el("div", { class: "page-inner stack" }, el("h2", {}, "Chats"),
    el("p", { class: "muted", style: "margin:0" }, "Private messages, photos and videos with your family. They're kept only on your phones, encrypted. Google Drive just passes them along and they're deleted from it as soon as they arrive."));
  const list = el("div", { class: "stack" }, el("div", { class: "muted small" }, "Loading…"));
  wrap.append(list);
  fv.chat.conversations().then((rows) => {
    if (!rows.length) {
      list.replaceChildren(el("div", { class: "note" }, "Add family members first (Family → Invite someone new). Then you can chat with them here."),
        el("button", { class: "btn primary", onclick: () => go("family") }, icon("users"), "Go to Family"));
      return;
    }
    const preview = (m) => !m ? "" : (m.mine ? "You: " : "") + (m.text || (m.att?.length ? (m.att[0].mime.startsWith("video") ? "🎬 Video" : m.att[0].mime.startsWith("image") ? "📷 Photo" : "📎 File") : ""));
    list.replaceChildren(...rows.map((r) => el("div", { class: "card member chat-row" + (r.canChat ? "" : " off"), onclick: () => { if (r.canChat) go("chats", { chatWith: r.contact.accountId }); else chatNotReady(r.contact); } },
      avatar(r.contact.name),
      el("div", { class: "grow", style: "min-width:0" },
        el("div", { class: "row", style: "gap:6px" }, el("b", { class: "grow" }, r.contact.name), r.timer ? el("span", { class: "small faint", title: "Disappearing messages" }, icon("timer"), TIMER_SHORT[r.timer]) : null, r.last ? el("span", { class: "small faint" }, chatTime(r.last.at)) : null),
        el("div", { class: "row", style: "gap:6px" }, el("div", { class: "small muted ellipsis grow" }, r.canChat ? preview(r.last) || "Say hello 👋" : "Can't chat yet: tap to see why"),
          r.unread ? el("span", { class: "badge" }, r.unread) : null)))));
  }).catch((e) => list.replaceChildren(el("div", { class: "error" }, errMsg(e))));
  return wrap;
}
function chatNotReady(c) {
  dialog(`Chat with ${c.name}`, el("div", { class: "stack" },
    el("p", { style: "margin:0" }, fv.chat.whyNot(c)),
    el("p", { class: "small muted", style: "margin:0" }, `Send ${c.name} your link too. When they open it, they get your chat details, and their reply link gives you theirs.`),
    linkBox(replyLink(), "Your link")), [{ label: "Close" }]);
}
function chatTime(ts) {
  const d = new Date(ts), now = new Date();
  if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
}
const TIMER_SHORT = { 0: "Off", 86400000: "24h", 604800000: "7d" };
const TIMER_LONG = { 0: "Off", 86400000: "24 hours after viewing", 604800000: "7 days after viewing" };
const fmtLeft = (ms) => (ms > 86400000 ? `${Math.ceil(ms / 86400000)}d` : ms > 3600000 ? `${Math.ceil(ms / 3600000)}h` : `${Math.max(1, Math.ceil(ms / 60000))}m`);
const fmtSize = (n) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
const fmtDur = (s) => `${Math.floor(s / 60)}:${String(Math.round(s % 60)).padStart(2, "0")}`;

function conversation(cid) {
  const c = fv.contacts.find((x) => x.accountId === cid);
  const msgsEl = el("div", { class: "chat-msgs" });
  const status = el("div", { class: "small muted chat-status hidden" });
  let files = [];
  const chips = el("div", { class: "chat-chips" });
  const ta = el("textarea", { rows: 1, placeholder: `Message ${c.name}`, "aria-label": "Message" });
  const picker = el("input", { type: "file", accept: "image/*,video/*", multiple: true, class: "hidden" });
  const showChips = () => chips.replaceChildren(...files.map((f, i) => el("span", { class: "pill chat-chip" },
    f.type.startsWith("video") ? "🎬 " : f.type.startsWith("image") ? "📷 " : "📎 ", f.name.length > 22 ? f.name.slice(0, 20) + "…" : f.name, ` · ${fmtSize(f.size)}`,
    el("button", { class: "icon-btn", title: "Remove", onclick: () => { files.splice(i, 1); showChips(); } }, icon("x")))));
  picker.addEventListener("change", () => {
    for (const f of picker.files) {
      if (f.size > 100 * 1048576) { toast(`${f.name} is over 100 MB`); continue; }
      files.push(f);
    }
    picker.value = ""; showChips();
  });
  ta.addEventListener("input", () => { ta.style.height = "auto"; ta.style.height = Math.min(ta.scrollHeight, 140) + "px"; });
  const sendBtn = el("button", { class: "btn primary chat-send", title: "Send", "aria-label": "Send" }, icon("send"));
  const send = async () => {
    const text = ta.value;
    if (!text.trim() && !files.length) return;
    const sending = files; files = []; ta.value = ""; ta.style.height = "auto"; showChips();
    sendBtn.disabled = true; status.classList.remove("hidden");
    try {
      status.textContent = sending.length ? "Encrypting…" : "Sending…";
      const prepared = [];
      for (const f of sending) prepared.push({ bytes: new Uint8Array(await f.arrayBuffer()), name: f.name, mime: f.type || "application/octet-stream", ...(await mediaInfo(f)) });
      await fv.chat.send(cid, { text, files: prepared }, (p) => {
        status.textContent = p.step === "upload" ? `Uploading ${p.index + 1} of ${p.of}…` : "Sending…";
      });
      status.classList.add("hidden");
    } catch (e) {
      status.textContent = navigator.onLine === false || e instanceof TypeError ? "Offline: will send when you're back online" : errMsg(e);
      if (e.code === "too_big" || e.code === "cant_chat") { ta.value = text; files = sending; showChips(); }
    } finally { sendBtn.disabled = false; await update(); ta.focus(); }
  };
  sendBtn.addEventListener("click", send);
  ta.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey && !matchMedia("(pointer: coarse)").matches) { e.preventDefault(); send(); } });

  let lastSig = null;
  async function update() {
    const msgs = await fv.chat.messages(cid);
    const timer = await fv.chat.timer(cid);
    timerBtn.replaceChildren(icon("timer"), el("span", {}, TIMER_SHORT[timer]));
    timerBtn.classList.toggle("on", !!timer);
    const minute = Math.floor(Date.now() / 60000);
    const sig = timer + "|" + msgs.map((m) => `${m.id}${m.sending ? "s" : ""}${m.read ? "r" : ""}${m.kept ? "k" : ""}${m.expiresAt ? minute : ""}`).join();
    if (sig === lastSig) return;
    lastSig = sig;
    const atBottom = msgsEl.scrollHeight - msgsEl.scrollTop - msgsEl.clientHeight < 80;
    const out = []; let day = null;
    const lastMine = [...msgs].reverse().find((m) => m.mine && !m.event);
    for (const m of msgs) {
      const d = new Date(m.at).toDateString();
      if (d !== day) { day = d; out.push(el("div", { class: "chat-day" }, new Date(m.at).toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" }))); }
      out.push(m.event ? el("div", { class: "chat-day chat-event" }, icon("timer"),
        `${m.event.by === "me" ? "You" : c.name} ${m.event.timer ? `turned on disappearing messages: ${TIMER_LONG[m.event.timer]}` : "turned off disappearing messages"}`)
        : bubble(cid, m, m === lastMine));
    }
    if (!msgs.length) out.push(el("div", { class: "empty" }, icon("chat"), el("p", {}, `Messages, photos and videos with ${c.name} are kept only on your two phones, encrypted. Only ${c.name} can read them.`)));
    msgsEl.replaceChildren(...out);
    if (atBottom || !update.done) msgsEl.scrollTop = msgsEl.scrollHeight;
    update.done = true;
    fv.chat.markRead(cid).then(() => fv.chat.unreadTotal()).then((n) => { if (n !== state.unread) { state.unread = n; document.querySelectorAll(".tabbar, .sidebar").length && updateBadges(); } }).catch(() => {});
  }
  const timerBtn = el("button", { class: "btn small chat-timer", title: "Disappearing messages", onclick: async () => {
    const cur = await fv.chat.timer(cid);
    const pick = await dialog("Disappearing messages", el("div", { class: "stack" },
      el("p", { style: "margin:0" }, `New messages disappear from both phones this long after ${c.name} (or you) first sees them. Tap Keep on a message to save it.`)),
      Object.entries(TIMER_LONG).map(([v, label]) => ({ label: (Number(v) === cur ? "✓ " : "") + (v === "0" ? "Off" : label.replace(" after viewing", "")), value: Number(v), cls: Number(v) === cur ? "primary" : "" })));
    if (pick === null || pick === undefined || pick === cur) return;
    try { await fv.chat.setTimer(cid, pick); } catch (e) { toast(errMsg(e)); }
    await update();
  } });
  chatView = { cid, update };
  update();
  const ticker = setInterval(() => { if (!document.body.contains(msgsEl)) return clearInterval(ticker); update(); }, 30000);
  setTimeout(() => chatTick(true), 50);

  return el("div", { class: "chat" },
    el("div", { class: "chat-head" },
      el("button", { class: "icon-btn", title: "Back", onclick: () => go("chats", { chatWith: null }) }, icon("back")),
      avatar(c.name), el("div", { class: "grow" }, el("b", {}, c.name), el("div", { class: "small muted" }, "🔒 Kept only on your phones")), timerBtn),
    msgsEl,
    el("div", { class: "chat-compose" }, chips, status,
      el("div", { class: "row", style: "align-items:flex-end;gap:6px" },
        el("button", { class: "icon-btn chat-attach", title: "Add photos or videos", "aria-label": "Add photos or videos", onclick: () => picker.click() }, icon("clip")),
        ta, sendBtn, picker)));
}
function updateBadges() { // refresh the unread badges without re-rendering the open chat
  const side = document.querySelector(".sidebar"), tabs = document.querySelector(".tabbar");
  if (side) side.replaceWith(sidebar());
  if (tabs) tabs.replaceWith(tabbar());
}

function bubble(cid, m, isLastMine) {
  const kids = [];
  if (m.att?.length) kids.push(el("div", { class: "chat-att" + (m.att.length > 1 ? " multi" : "") }, ...m.att.map((a) => attNode(a))));
  if (m.text) kids.push(el("div", { class: "chat-text" }, m.text));
  const timerInfo = m.ttl && !m.kept ? el("span", { class: "chat-ttl", title: "Disappearing message" }, icon("timer"), m.expiresAt ? fmtLeft(m.expiresAt - Date.now()) : "after viewing") : null;
  const meta = el("div", { class: "chat-meta" }, m.kept ? el("span", { class: "chat-ttl" }, icon("keep"), "Kept") : timerInfo, chatTime(m.at),
    m.mine && isLastMine ? ` · ${m.sending ? "Sending…" : m.read ? "Read" : "Sent"}` : "");
  const b = el("div", { class: "chat-bubble" + (m.mine ? " mine" : "") + (m.sending ? " sending" : "") }, ...kids, meta);
  const tools = el("div", { class: "chat-tools" });
  if (m.ttl) tools.append(el("button", { class: "icon-btn" + (m.kept ? " on" : ""), title: m.kept ? "Kept: tap to let it disappear" : "Keep (won't disappear)", "aria-label": m.kept ? "Stop keeping" : "Keep", onclick: async (e) => {
    e.stopPropagation();
    try { await fv.chat.keep(cid, m.id, !m.kept); await chatView?.update(); } catch (er) { toast(errMsg(er)); }
  } }, icon("keep")));
  if (!m.sending) tools.append(el("button", { class: "icon-btn", title: m.mine ? "Delete for everyone" : "Delete from this phone", "aria-label": "Delete", onclick: async (e) => {
    e.stopPropagation();
    const ok = m.mine ? await confirmDialog("Delete for everyone?", "This message, and any photo or video in it, is deleted from both phones.", "Delete")
      : await confirmDialog("Delete from this phone?", "It's removed from your phone only.", "Delete");
    if (!ok) return;
    try { await fv.chat.deleteMessage(cid, m.id); await chatView?.update(); } catch (er) { toast(errMsg(er)); }
  } }, icon("trash")));
  return el("div", { class: "chat-line" + (m.mine ? " mine" : "") }, b, tools);
}

const mediaCache = new Map(); // attachment id -> object URL (this session only)
async function attUrl(a) {
  if (mediaCache.has(a.id)) return mediaCache.get(a.id);
  const bytes = await fv.chat.openAttachment(a);
  const url = URL.createObjectURL(new Blob([bytes], { type: a.mime }));
  mediaCache.set(a.id, url);
  if (mediaCache.size > 40) { const [k, u] = mediaCache.entries().next().value; URL.revokeObjectURL(u); mediaCache.delete(k); }
  return url;
}
function attNode(a) {
  const isImg = a.mime.startsWith("image/"), isVid = a.mime.startsWith("video/");
  const ratio = a.w && a.h ? `aspect-ratio:${a.w}/${a.h}` : "aspect-ratio:4/3";
  if (isImg || isVid) {
    const box = el("button", { class: "chat-media", style: ratio, title: a.name, onclick: () => openMedia(a) });
    if (a.thumb) box.append(el("img", { src: a.thumb, alt: a.name }));
    if (isVid) box.append(el("span", { class: "chat-play" }, icon("play")), a.dur ? el("span", { class: "chat-dur" }, fmtDur(a.dur)) : null);
    // small photos: show the real image right away
    if (isImg && a.size < 3 * 1048576) attUrl(a).then((u) => { const img = box.querySelector("img") || box.appendChild(el("img", { alt: a.name })); img.src = u; }).catch(() => {});
    return box;
  }
  return el("button", { class: "chat-file", onclick: () => saveAtt(a) }, icon("note"), el("span", { class: "grow ellipsis" }, a.name), el("span", { class: "small faint" }, fmtSize(a.size)));
}
async function saveAtt(a) {
  try { const u = await attUrl(a); const link = el("a", { href: u, download: a.name }); document.body.append(link); link.click(); link.remove(); }
  catch (e) { toast(errMsg(e)); }
}
async function openMedia(a) {
  const holder = el("div", { class: "media-view" }, el("div", { class: "muted" }, a.mime.startsWith("video") ? "Decrypting video…" : "Decrypting photo…"));
  const p = dialog(a.name, holder, [...(native.available ? [] : [{ label: "Save", onClick: () => { saveAtt(a); return false; } }]), { label: "Close", cls: "primary" }]);
  try {
    const u = await attUrl(a);
    holder.replaceChildren(a.mime.startsWith("video") ? el("video", { src: u, controls: true, autoplay: true, playsinline: true }) : el("img", { src: u, alt: a.name }));
  } catch (e) { holder.replaceChildren(el("div", { class: "error" }, errMsg(e))); }
  return p;
}
/** A small preview (encrypted inside the message) plus size/length of a photo or video. */
async function mediaInfo(file) {
  const t = file.type || "";
  const shrink = (src, w, h) => {
    const k = Math.min(1, 360 / Math.max(w, h));
    const cv = el("canvas", { width: Math.max(1, Math.round(w * k)), height: Math.max(1, Math.round(h * k)) });
    cv.getContext("2d").drawImage(src, 0, 0, cv.width, cv.height);
    return cv.toDataURL("image/jpeg", 0.6);
  };
  try {
    if (t.startsWith("image/")) {
      const bmp = await createImageBitmap(file);
      const out = { w: bmp.width, h: bmp.height, thumb: shrink(bmp, bmp.width, bmp.height) };
      bmp.close?.(); return out;
    }
    if (t.startsWith("video/")) {
      const url = URL.createObjectURL(file);
      try {
        const v = el("video", { src: url, muted: true, playsinline: true, preload: "metadata" });
        await new Promise((ok, bad) => { v.onloadeddata = ok; v.onerror = bad; setTimeout(bad, 8000); });
        v.currentTime = Math.min(0.5, (v.duration || 1) / 2);
        await new Promise((ok) => { v.onseeked = ok; setTimeout(ok, 3000); });
        return { w: v.videoWidth, h: v.videoHeight, dur: Math.round(v.duration || 0), thumb: v.videoWidth ? shrink(v, v.videoWidth, v.videoHeight) : undefined };
      } finally { URL.revokeObjectURL(url); }
    }
  } catch { /* no preview */ }
  return {};
}

function settingsPage() {
  const autolock = el("select", { onchange: (e) => { prefs.autolockMin = +e.target.value; savePrefs(); toast("Saved"); } }, [1, 5, 10, 30, 60, 240].map((n) => el("option", { value: n }, n < 60 ? `${n} minute${n > 1 ? "s" : ""}` : `${n / 60} hour${n > 60 ? "s" : ""}`)));
  autolock.value = prefs.autolockMin;
  return el("div", { class: "page-inner stack" }, el("h2", {}, "Settings"),
    el("div", { class: "card stack" }, el("div", { class: "member" }, avatar(fv.me.name), el("div", { class: "grow" }, el("b", {}, fv.me.name), el("div", { class: "small muted row", style: "gap:6px" }, providerMark(home()), home() === "local" ? "Kept on this device only" : `${storageOf()}: ${fv.me.email}`))),
      el("div", { class: "row", style: "flex-wrap:wrap" },
        el("button", { class: "btn sm", onclick: async () => { if (await bioGuard()) download("CredSafe-Emergency-Kit.txt", emergencyKitText((await fv.deviceInfo()).secretKey)); } }, "Download Emergency Kit"),
        el("button", { class: "btn sm", onclick: changePasswordDialog }, "Change master password"),
        el("button", { class: "btn sm", onclick: () => syncNow() }, icon("refresh"), "Sync now"))),
    storageCard(),
    phoneBackupCard(),
    fv.cloudEmail ? developerCard() : null,
    linkedSignInsCard(),
    el("div", { class: "card stack" }, el("b", {}, "Security"), biometricSetting(), lab("Lock automatically after", autolock),
      el("div", { class: "row", style: "flex-wrap:wrap" }, el("button", { class: "btn sm", onclick: () => lockApp() }, icon("lock"), "Lock now"),
        el("button", { class: "btn sm danger", onclick: async () => {
          if (await confirmDialog("Remove CredSafe from this device?", home() === "local" ? "Your vault is only on this device, so this deletes it for good — passwords, passkeys and all. Move it to Google Drive or OneDrive first if you want to keep it." : `Deletes the encrypted copy and Secret Key from this browser and signs out. Your vaults stay in your ${storageOf()} and on your other devices. Unsynced changes made here will be lost.`, home() === "local" ? "Delete my vault" : "Remove from device")) {
            auth.google.signOut(); auth.microsoft.signOut(); clearPendingLink(); await fv.forgetDevice(); location.reload();
          }
        } }, "Remove from this device"))),
    el("div", { class: "card stack" }, el("b", {}, "Moving to a new phone"),
      el("div", { class: "small muted" }, home() === "local" ? "Your vault is only on this phone. First use Back up & sync above; then on the new phone open CredSafe, sign in with that Google or Microsoft account and enter your Secret Key and master password." : `Everything is already backed up (encrypted) in your ${storageOf()}. On the new phone, open CredSafe, tap "Continue with ${PROVIDERS[home()]}" with the same account, and enter your Secret Key and master password.`)),
    el("div", { class: "card stack" }, el("b", {}, "Import passwords & passkeys"),
      el("div", { class: "small muted" }, "Bring everything in from Bitwarden, 1Password or Google Password Manager. Import again any time to pick up changes — nothing is duplicated."),
      el("div", {}, el("button", { class: "btn sm primary", onclick: () => importDialog() }, icon("import"), "Import…"))),
    el("div", { class: "card stack" }, el("b", {}, "Export"),
      el("div", { class: "row", style: "flex-wrap:wrap" },
        el("button", { class: "btn sm", onclick: async () => {
          const p = passwordField({ autocomplete: "new-password" });
          await dialog("Encrypted export", el("div", { class: "stack" }, el("p", { style: "margin:0" }, "Choose a password to protect the export file."), p.node),
            [{ label: "Cancel" }, { label: "Export", cls: "primary", onClick: async () => { if (p.input.value.length < 8) { toast("Use 8+ characters"); return false; } download(`famvault-export-${new Date().toISOString().slice(0, 10)}.json`, await fv.exportEncrypted(p.input.value), "application/json"); } }]);
        } }, "Encrypted export"),
        el("button", { class: "btn sm danger", onclick: async () => {
          if (!(await confirmDialog("Export unencrypted CSV?", "Anyone who gets this file can read all your passwords. Only do this to move to another password manager, then delete it.", "Export CSV"))) return;
          const rows = [["vault", "title", "url", "username", "password", "notes", "otpauth"], ...fv.exportPlain().map((i) => [i.vault, i.title, i.url, i.username, i.password, i.notes, i.totp])];
          download("famvault-export.csv", rows.map((r) => r.map((c) => `"${String(c ?? "").replace(/"/g, '""')}"`).join(",")).join("\n"), "text/csv");
        } }, "Plain CSV export"))),
    el("div", { class: "card small muted stack" }, el("b", { style: "color:var(--text)" }, "How your data is protected"),
      el("div", {}, "Everything is encrypted on your device (AES-256-GCM) before it goes to Google Drive or OneDrive. Your key comes from your master password (PBKDF2, 650,000 rounds) combined with your 128-bit Secret Key. Shared vaults have their own key, sealed to each member's RSA-3072 key; the owner signs the member list. Recovery splits a key between your helpers (Shamir's secret sharing).")));
}
/** Settings card for a "this device only" vault. */
// ---------------- backup file on this phone ----------------
const PB_KEY = "credsafe.phoneBackup";
const pbState = () => { try { return JSON.parse(localStorage.getItem(PB_KEY)) || {}; } catch { return {}; } };
const pbSave = (patch) => { try { localStorage.setItem(PB_KEY, JSON.stringify({ ...pbState(), ...patch })); } catch { /* */ } };
const phoneBackupOn = () => native.can("backupWrite") && !!native.sync("backupInfo")?.on;
async function backupHash(text) {
  const t = text.replace(/"createdAt":\d+/, ""); // same content = same file, whatever the time
  return C.b64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t))));
}
let pbTimer = null;
/** Keep the phone backup file up to date: a few seconds after something changes, if the content did. */
function phoneBackupSoon(delay = 4000) {
  if (!native.can("backupWrite")) return;
  clearTimeout(pbTimer);
  pbTimer = setTimeout(async () => {
    if (!fv.unlocked || !phoneBackupOn()) return;
    try {
      const text = await fv.exportBackup();
      const hash = await backupHash(text);
      if (hash === pbState().hash && !pbState().error) return;
      const r = await native.call("backupWrite", utf8b64(text));
      if (r.ok) pbSave({ hash, at: Date.now(), error: null });
      else pbSave({ error: r.message || "Couldn't write the backup file" });
    } catch (e) { pbSave({ error: errMsg(e) }); }
    if (state.view === "settings" && !document.querySelector(".overlay")) render();
  }, delay);
}
async function choosePhoneBackup() {
  try {
    const text = await fv.exportBackup();
    const r = await native.call("backupChoose", utf8b64(text));
    if (!r.ok) { if (r.code !== "cancelled") toast(r.message || "Couldn't save there"); return false; }
    pbSave({ hash: await backupHash(text), at: Date.now(), error: null, name: r.name });
    toast(`Backup saved to ${r.name}`); render(); return true;
  } catch (e) { toast(errMsg(e)); return false; }
}
function phoneBackupCard() {
  const card = el("div", { class: "card stack" }, el("div", { class: "row", style: "gap:8px" }, icon("save"), el("b", { class: "grow" }, "Backup on this phone")));
  const restoreHint = el("div", { class: "small muted" }, fv.cloudEmail ? "If CredSafe is removed or the phone is reset, reinstall it, tap Log in, and choose this file. You'll need your Emergency Kit (Secret Key) and master password." : "If CredSafe is removed or the phone is reset, reinstall it and tap \"Restore from a backup file\" on the first screen. You'll need your Emergency Kit (Secret Key) and master password.");
  if (native.can("backupWrite")) {
    const info = native.sync("backupInfo") || {};
    const st = pbState();
    if (!info.on) {
      card.append(el("div", { class: "small muted" }, "Keep an encrypted copy of all your passwords and passkeys in a file on this phone (for example in Downloads). CredSafe updates it by itself whenever something changes, and it stays on the phone even if CredSafe is uninstalled."),
        el("div", {}, el("button", { class: "btn sm primary", onclick: choosePhoneBackup }, "Turn on phone backup")));
    } else {
      card.append(el("div", { class: "small" }, `Saved in `, el("b", {}, info.name || "your backup file"), st.at ? ` · updated ${fmtDate(st.at)}` : ""),
        st.error ? el("div", { class: "warnbox small" }, st.error) : el("div", { class: "small muted" }, "Updated automatically whenever your passwords or passkeys change. It's encrypted: without your Secret Key and master password it's useless."),
        el("div", { class: "row", style: "flex-wrap:wrap" },
          el("button", { class: "btn sm", onclick: async () => { pbSave({ hash: null }); phoneBackupSoon(0); toast("Saving…"); } }, "Save now"),
          el("button", { class: "btn sm", onclick: choosePhoneBackup }, "Change file"),
          el("button", { class: "btn sm", onclick: async () => { native.sync("backupStop"); pbSave({ hash: null, at: null, error: null }); toast("Phone backup turned off. The file stays where it is."); render(); } }, "Turn off")));
    }
    card.append(restoreHint);
  } else {
    card.append(el("div", { class: "small muted" }, "Download an encrypted copy of all your passwords and passkeys to keep on this device or a USB stick. In the Android app it updates by itself."),
      el("div", {}, el("button", { class: "btn sm primary", onclick: async () => { try { download(`CredSafe-backup-${new Date().toISOString().slice(0, 10)}.json`, await fv.exportBackup(), "application/json"); } catch (e) { toast(errMsg(e)); } } }, icon("save"), "Download backup file")),
      restoreHint);
  }
  return card;
}

/** First screen: restore a backup file onto this device. */
async function restoreFromFile() {
  const input = el("input", { type: "file", accept: ".json,application/json,application/octet-stream,text/plain" });
  const file = await new Promise((resolve) => { input.onchange = () => resolve(input.files[0] || null); input.click(); });
  if (!file) return;
  let cover;
  try { cover = FamVault.readBackup(await file.text()); } catch (e) { return toast(errMsg(e)); }
  const sk = el("input", { type: "text", class: "mono", placeholder: "FV1-XXXXX-XXXXX-…", autocomplete: "off", spellcheck: "false" });
  const pw = passwordField({ autocomplete: "current-password" });
  const ok = await dialog("Restore from backup", el("div", { class: "stack" },
    el("div", { class: "member" }, avatar(cover.name), el("div", { class: "grow" }, el("b", {}, cover.name || "CredSafe"), el("div", { class: "small muted" }, `${cover.email} · backed up ${fmtDate(cover.createdAt)}`),
      el("div", { class: "small muted" }, `${cover.itemCount ?? "?"} items in ${cover.vaultCount} vault${cover.vaultCount === 1 ? "" : "s"}`))),
    lab("Secret Key (from your Emergency Kit)", sk), lab("Master password", pw.node),
    el("div", { class: "small muted" }, "Everything comes back on this device: passwords, passkeys, notes, cards and family contacts. Then you can connect Google Drive or OneDrive again in Settings → Back up & sync.")),
    [{ label: "Cancel" }, { label: "Restore", cls: "primary", onClick: async () => {
      try { await fv.restoreBackup(cover.backup, { password: pw.input.value, secretKey: sk.value }); return true; }
      catch (e) { toast(errMsg(e)); return false; }
    } }]);
  if (!ok) return;
  await startMain();
  toast(`Restored ${fv.items.length} item${fv.items.length === 1 ? "" : "s"}`);
  if (native.can("backupChoose") && !phoneBackupOn()) {
    setTimeout(async () => { if (await confirmDialog("Keep a backup on this phone?", "Choose where to keep the encrypted backup file (for example your old one in Downloads). CredSafe keeps it up to date.", "Choose file", false)) choosePhoneBackup(); }, 2500);
  }
}

function backupCard() {
  return el("div", { class: "card stack backup-card" }, el("b", {}, "Back up & sync"),
    el("div", { class: "small muted" }, "Your vault is only on this device. Move it to Google Drive or OneDrive to back it up, use it on your other devices and share vaults with family. Everything you have comes along."),
    el("div", {}, el("button", { class: "btn sm primary", onclick: () => moveToCloudDialog() }, "Back up & sync…")));
}
async function moveToCloudDialog(preset) {
  const choice = preset || await dialog("Back up & sync", el("div", { class: "stack" },
    el("p", { style: "margin:0" }, "Where should CredSafe keep your encrypted vault?"),
    el("div", { class: "small muted" }, "Same master password and Secret Key afterwards. Only scrambled data is ever stored there.")),
    [{ label: "Cancel" }, ...CLOUD.filter((p) => auth.enabled.includes(p)).map((p) => ({ label: STORAGE_NAME[p], cls: "primary", value: p }))]);
  if (!choice) return;
  if (choice === "credsafe" && !fv.cloudEmail) {
    const email = el("input", { type: "email", placeholder: "you@example.com", autocomplete: "email" });
    const ok = await dialog("Your CredSafe Cloud account", el("div", { class: "stack" }, el("p", { style: "margin:0" }, "Which email should your CredSafe Cloud account use? You'll sign in with it, your master password and Secret Key."), lab("Email", email)),
      [{ label: "Cancel", value: false }, { label: "Continue", cls: "primary", value: true }]);
    if (!ok || !email.value.trim()) return;
    cloud.setPending({ email: email.value, name: fv.me?.name });
  } else try { await signInTo(choice); } catch (e) { return toast(errMsg(e)); }
  const pw = passwordField({ required: true });
  const done = await dialog(`Move to ${STORAGE_NAME[choice]}`, el("div", { class: "stack" },
    el("p", { style: "margin:0" }, "Enter your master password to move your vault."), lab("Master password", pw.node)),
    [{ label: "Cancel" }, { label: "Move my vault", cls: "primary", onClick: async () => {
      try { return await fv.moveToProvider(choice, pw.input.value); } catch (e) { toast(errMsg(e)); return false; }
    } }]);
  if (!done) return;
  render(); syncSoon();
  const sk = (await fv.deviceInfo()).secretKey;
  await dialog("Your vault is backed up", el("div", { class: "stack" },
    el("p", { style: "margin:0" }, `CredSafe now lives in ${STORAGE_NAME[choice]} (${done}) and syncs automatically. On a new device, tap “Continue with ${PROVIDERS[choice]}” and use your same Secret Key and master password.`),
    el("div", { class: "warnbox small" }, "Download your updated Emergency Kit — it now names your account."),
    el("button", { class: "btn", onclick: () => download("CredSafe-Emergency-Kit.txt", emergencyKitText(sk)) }, "Download Emergency Kit")),
    [{ label: "Done", cls: "primary" }]);
}
/** Sign in to a second provider from inside the app (test mode asks for the pretend account). */
async function signInTo(p) {
  if (auth.mode !== "mock") return auth.of(p).signIn({});
  const email = el("input", { type: "email", placeholder: p === "microsoft" ? "you@outlook.com" : "you@gmail.com" });
  const ok = await dialog(`Sign in to ${PROVIDERS[p]}`, el("div", { class: "stack" }, el("div", { class: "warnbox small" }, `Test mode: a pretend ${PROVIDERS[p]} account.`), lab(`${PROVIDERS[p]} account email`, email)),
    [{ label: "Cancel", value: false }, { label: "Continue", cls: "primary", value: true }]);
  if (!ok || !email.value.trim()) throw new Error("Sign-in cancelled");
  await auth.of(p).signIn({ email: email.value.trim(), name: fv.me?.name });
}
/** Settings card: an extra Google or Microsoft sign-in, to open vaults kept with the other provider. */
function linkedSignInsCard() {
  if (home() === "local") return null;
  const other = home() === "google" ? "microsoft" : "google";
  const linked = fv.links[other];
  return el("div", { class: "card stack" }, el("b", {}, "Linked sign-ins"),
    el("div", { class: "member" }, providerMark(home()), el("div", { class: "grow" }, el("div", {}, fv.me.email), el("div", { class: "small muted" }, `${PROVIDERS[home()]} · where your CredSafe lives`))),
    linked
      ? el("div", { class: "member" }, providerMark(other), el("div", { class: "grow" }, el("div", {}, linked), el("div", { class: "small muted" }, `${PROVIDERS[other]} · opens vaults kept in ${STORAGE_NAME[other]}`)),
          el("button", { class: "btn sm", onclick: async () => { try { await fv.unlinkProvider(other); auth.of(other).signOut(); render(); toast("Removed"); } catch (e) { toast(errMsg(e)); } } }, "Remove"))
      : el("div", { class: "stack" }, el("div", { class: "small muted" }, `Family members whose CredSafe is in ${STORAGE_NAME[other]} can only share vaults with a ${PROVIDERS[other]} account. Add one here (any ${PROVIDERS[other]} account works, even a free new one), then give them your updated contact card.`),
          el("button", { class: "btn sm", onclick: async () => {
            try { await signInTo(other); const email = await fv.linkProvider(other); render(); toast(`Linked ${email}. Send your contact card again to people who share with you.`); }
            catch (e) { toast(errMsg(e)); }
          } }, providerMark(other), `Add ${PROVIDERS[other]} sign-in`)));
}
// ---------------- fingerprint / face unlock ----------------
/** When "ask before showing or copying passwords" is on, check the fingerprint/face (good for a minute). */
async function bioGuard() {
  if (!state.bio?.enabled || !state.bio.askForPasswords) return true;
  if (Date.now() - (state.bioOkAt || 0) < 60e3) return true;
  try { await fv.confirmBiometrics(protectorFor(fv.me)); state.bioOkAt = Date.now(); return true; }
  catch (e) {
    if (e?.code === "invalidated") { await fv.disableBiometrics(); await refreshBio(); toast("Fingerprints on this device changed, so biometric unlock was turned off"); return true; }
    if (e?.code !== "cancelled") toast(errMsg(e));
    return false;
  }
}
async function refreshBio() { state.bio = await fv.biometrics(); }

/** Once per device, after a password unlock, offer fingerprint/face unlock. */
async function offerBiometrics() {
  if (state.bio?.enabled || prefs.bioOffered) return;
  const av = await bioAvailable();
  if (!av.ok) return;
  prefs.bioOffered = true; savePrefs();
  setTimeout(async () => {
    if (!fv.unlocked || document.querySelector(".overlay")) return;
    if (await confirmDialog(`Use ${av.label} to unlock?`, "Open CredSafe with your fingerprint or face instead of typing your master password every time. You can change this in Settings → Security.", "Turn on", false)) enableBioDialog();
  }, 1500);
}

function biometricSetting() {
  const box = el("div", { class: "stack bio-setting" });
  (async () => {
    const st = state.bio || await fv.biometrics();
    const av = await bioAvailable();
    const title = el("div", { class: "row", style: "gap:8px" }, icon("fingerprint"), el("b", { class: "grow" }, `Unlock with ${st.enabled ? (st.label || av.label || "fingerprint or face") : (av.label || "fingerprint or face")}`));
    if (st.enabled) {
      const ask = el("input", { type: "checkbox", checked: st.askForPasswords, onchange: async (e) => { await fv.setBiometricOption({ askForPasswords: e.target.checked }); await refreshBio(); toast("Saved"); } });
      box.replaceChildren(title,
        el("div", { class: "small muted" }, st.needsPassword ? st.reason : "On for this device. You'll still need your master password every 2 weeks, after changing it, and if fingerprints or faces on this device change."),
        el("label", { class: "check" }, ask, el("span", {}, "Also ask before showing or copying a password, and before downloading the Emergency Kit")),
        el("div", {}, el("button", { class: "btn sm", onclick: async () => { await fv.disableBiometrics(); await refreshBio(); toast("Biometric unlock turned off"); render(); } }, "Turn off")));
    } else if (av.ok) {
      box.replaceChildren(title,
        el("div", { class: "small muted" }, "Open CredSafe with your fingerprint or face instead of typing your master password. The key it uses never leaves this device."),
        el("div", {}, el("button", { class: "btn sm primary", onclick: enableBioDialog }, "Turn on")));
    } else {
      box.replaceChildren(title, el("div", { class: "small muted" }, av.why));
    }
  })().catch(() => {});
  return box;
}

async function enableBioDialog() {
  const pw = passwordField({ autocomplete: "current-password" });
  const av = await bioAvailable();
  await dialog(`Turn on ${av.label || "biometric"} unlock`, el("div", { class: "stack" },
    el("p", { style: "margin:0" }, "Enter your master password, then confirm with your fingerprint or face."),
    lab("Master password", pw.node),
    el("div", { class: "small muted" }, "Anyone whose fingerprint or face is set up on this device will be able to open CredSafe here.")),
    [{ label: "Cancel" }, { label: "Continue", cls: "primary", onClick: async () => {
      try { await fv.enableBiometrics({ password: pw.input.value, protector: protectorFor(fv.me) }); await refreshBio(); toast("Biometric unlock is on"); render(); }
      catch (e) { if (e?.code !== "cancelled") toast(errMsg(e)); return false; }
    } }]);
}

async function changePasswordDialog() {
  const old = passwordField({ autocomplete: "current-password" });
  const p = newPasswordFields("New master password");
  await dialog("Change master password", el("div", { class: "stack" }, lab("Current master password", old.node), ...p.nodes,
    el("div", { class: "small muted" }, "Your Secret Key stays the same. Your other devices will ask for the new password.")),
    [{ label: "Cancel" }, { label: "Change password", cls: "primary", onClick: async () => {
      try { p.check(); await fv.changePassword({ oldPassword: old.input.value, newPassword: p.a.input.value }); toast("Master password changed"); }
      catch (e) { toast(errMsg(e)); return false; }
    } }]);
}

// ---------------- auto-lock ----------------
for (const ev of ["pointerdown", "keydown", "touchstart", "scroll"]) addEventListener(ev, () => { lastActivity = Date.now(); }, { passive: true, capture: true });
setInterval(() => { if (fv.unlocked && Date.now() - lastActivity > prefs.autolockMin * 60e3) lockApp("Locked after inactivity"); }, 10000);
document.addEventListener("visibilitychange", () => {
  if (document.hidden || !fv.unlocked) return;
  if (Date.now() - lastActivity > prefs.autolockMin * 60e3) lockApp("Locked after inactivity"); else syncSoon();
});

boot().catch((e) => authShell(el("div", { class: "error", style: "margin-top:16px" }, errMsg(e))));
