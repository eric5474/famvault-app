// Bring passwords and passkeys in from other password managers.
//
// None of Bitwarden, 1Password or Google Password Manager lets another app read a personal
// vault directly, so FamVault reads the export file each of them can make. Importing again
// later updates what changed instead of adding duplicates (see FamVault.importItems in core.js).
//
//   Bitwarden          .json export (unencrypted)  → logins, 2FA, notes, cards, identities, passkeys
//   1Password          .1pux export                → logins, 2FA, notes, cards, other items (no passkeys:
//                                                    1Password only moves those through Credential Exchange)
//   1Password          .csv export                 → logins
//   Google / Chrome    .csv export                 → logins (passkeys only move via Credential Exchange)
//   Credential Exchange .json (FIDO CXF document)  → logins, 2FA, notes, cards, passkeys
//
// Everything here is pure: no network, no storage. Runs in browsers and in Node (tests).
import { parseCsv } from "./csv.js";

export const SOURCES = {
  bitwarden: "Bitwarden",
  "1password": "1Password",
  google: "Google Password Manager",
  cxf: "Credential Exchange",
  dashlane: "Dashlane",
  csv: "CSV file",
};

/** A normalized item ready for FamVault: {type, title, url, urls, username, password, totp, notes,
 *  cardholder, cardNumber, expiry, cvv, pin, favorite, fields:[{label,value,secret}], passkeys:[…],
 *  source:{app, id}} */
const blank = (o) => ({ type: "login", title: "", url: "", username: "", password: "", totp: "", notes: "", fields: [], passkeys: [], ...o });

const txt = new TextDecoder();
const str = (v) => (v === undefined || v === null ? "" : String(v));
const val = (x) => {
  if (x && typeof x === "object" && "value" in x) x = x.value;
  if (x && typeof x === "object" && "year" in x && "month" in x) return `${String(x.month).padStart(2, "0")}/${String(x.year).slice(-2)}`;
  return str(x);
};
/** Fields whose values should be hidden until revealed. */
const SECRETISH = /pass(word|phrase|code)?\b|\bpin\b|secret|private key|cvv|security code|verification|answer|credential|token|api key|license key|licence key|account number|routing|\bssn\b|social security/i;
const humanize = (k) => str(k).replace(/[_-]+/g, " ").replace(/([a-z])([A-Z])/g, "$1 $2").replace(/^./, (c) => c.toUpperCase()).trim();

/**
 * @param {{name: string, bytes: Uint8Array}} file
 * @returns {Promise<{source: string, items: object[], skipped: number, warnings: string[]}>}
 */
export async function readImport({ name, bytes }) {
  const lower = (name || "").toLowerCase();
  const isZip = bytes.length > 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
  if (isZip || lower.endsWith(".1pux")) {
    const zip = await unzip(bytes);
    if (zip.names.includes("export.data")) return from1pux(JSON.parse(txt.decode(await zip.read("export.data"))));
    const json = zip.names.find((n) => /\.json$/i.test(n));
    if (json) return readImport({ name: json, bytes: await zip.read(json) });
    throw new Error("That zip file isn't a 1Password (.1pux) or Bitwarden export");
  }
  const text = txt.decode(bytes).replace(/^\uFEFF/, "");
  if (lower.endsWith(".json") || /^\s*[{[]/.test(text)) {
    let data;
    try { data = JSON.parse(text); } catch { throw new Error("That .json file is damaged or incomplete"); }
    if (data && data.encrypted === true) throw new Error("This Bitwarden export is encrypted. Export again and choose the plain “.json” format (then delete it after importing).");
    if (data && Array.isArray(data.items) && ("encrypted" in data || data.items.some((i) => "type" in i && ("login" in i || "card" in i || "secureNote" in i)))) return fromBitwarden(data);
    if (data && Array.isArray(data.accounts) && data.version) return fromCxf(data);
    throw new Error("FamVault doesn't recognise this .json file. Use a Bitwarden .json export or a Credential Exchange file.");
  }
  return fromCsv(text);
}

// ---------------- Bitwarden ----------------
function fromBitwarden(data) {
  const folders = new Map((data.folders || []).map((f) => [f.id, f.name]));
  const items = [], warnings = [];
  let skipped = 0;
  for (const i of data.items) {
    if (i.deletedDate) { skipped++; continue; }
    const fields = (i.fields || []).filter((f) => f.type !== 3 && f.value !== null && f.value !== undefined && f.value !== "")
      .map((f) => ({ label: str(f.name) || "Field", value: f.type === 2 ? (String(f.value) === "true" ? "Yes" : "No") : str(f.value), secret: f.type === 1 }));
    const folder = i.folderId && folders.get(i.folderId);
    if (folder) fields.unshift({ label: "Folder (Bitwarden)", value: folder, secret: false });
    const base = { title: str(i.name), notes: str(i.notes), favorite: !!i.favorite, fields, source: { app: "bitwarden", id: i.id } };
    if (i.type === 1) {
      const l = i.login || {};
      const urls = (l.uris || []).map((u) => str(u.uri)).filter(Boolean);
      items.push(blank({ ...base, type: "login", username: str(l.username), password: str(l.password), totp: str(l.totp), url: urls[0] || "", urls,
        passkeys: (l.fido2Credentials || []).map((p) => ({
          format: "bitwarden", rpId: str(p.rpId), rpName: str(p.rpName), userName: str(p.userName), userDisplayName: str(p.userDisplayName),
          userHandle: str(p.userHandle), credentialId: str(p.credentialId), key: str(p.keyValue), keyAlgorithm: str(p.keyAlgorithm || "ECDSA"),
          keyCurve: str(p.keyCurve || "P-256"), counter: Number(p.counter) || 0, discoverable: str(p.discoverable) !== "false", createdAt: p.creationDate ? Date.parse(p.creationDate) || null : null,
        })).filter((p) => p.rpId && p.key) }));
    } else if (i.type === 2) {
      items.push(blank({ ...base, type: "note" }));
    } else if (i.type === 3) {
      const c = i.card || {};
      const mm = str(c.expMonth).padStart(2, "0"), yy = str(c.expYear).slice(-2);
      items.push(blank({ ...base, type: "card", cardholder: str(c.cardholderName), cardNumber: str(c.number).replace(/\s+/g, ""),
        expiry: c.expMonth && c.expYear ? `${mm}/${yy}` : "", cvv: str(c.code), fields: [...(c.brand ? [{ label: "Brand", value: str(c.brand), secret: false }] : []), ...fields] }));
    } else if (i.type === 4) {
      const id = i.identity || {};
      const pairs = [["Title", id.title], ["First name", id.firstName], ["Middle name", id.middleName], ["Last name", id.lastName], ["Email", id.email], ["Phone", id.phone],
        ["Address", [id.address1, id.address2, id.address3].filter(Boolean).join(", ")], ["City", id.city], ["State", id.state], ["Postal code", id.postalCode], ["Country", id.country],
        ["Company", id.company], ["Username", id.username], ["Passport number", id.passportNumber], ["Licence number", id.licenseNumber], ["National ID / SSN", id.ssn]];
      items.push(blank({ ...base, type: "note", fields: [...pairs.filter(([, v]) => v).map(([label, v]) => ({ label, value: str(v), secret: /passport|licen|ssn|national/i.test(label) })), ...fields] }));
    } else if (i.type === 5) {
      const k = i.sshKey || {};
      items.push(blank({ ...base, type: "note", fields: [{ label: "Public key", value: str(k.publicKey), secret: false }, { label: "Private key", value: str(k.privateKey), secret: true },
        { label: "Fingerprint", value: str(k.keyFingerprint), secret: false }, ...fields].filter((f) => f.value) }));
    } else { skipped++; }
  }
  if (items.some((i) => i.passkeys.length)) warnings.push("Delete the export file after importing: it holds your passkeys' private keys unencrypted.");
  return { source: "bitwarden", items, skipped, warnings };
}

// ---------------- 1Password (.1pux) ----------------
const OP_CAT = { "001": "login", "002": "card", "003": "note", "005": "password" };
function opValue(v) {
  if (!v || typeof v !== "object") return str(v);
  if ("monthYear" in v) { const m = String(v.monthYear); return m.length >= 6 ? `${m.slice(4, 6)}/${m.slice(2, 4)}` : m; }
  if ("date" in v && typeof v.date === "number") return new Date(v.date * 1000).toISOString().slice(0, 10);
  if ("address" in v && v.address) return [v.address.street, v.address.city, v.address.state, v.address.zip, v.address.country].filter(Boolean).join(", ");
  if ("sshKey" in v && v.sshKey) return str(v.sshKey.privateKey);
  if ("email" in v && v.email && typeof v.email === "object") return str(v.email.email_address);
  const k = Object.keys(v)[0];
  return k ? str(v[k]) : "";
}
function from1pux(data) {
  const items = [], warnings = [];
  let skipped = 0, passkeysLeft = 0;
  for (const acct of data.accounts || []) for (const vault of acct.vaults || []) for (const it of vault.items || []) {
    if (it.state === "archived" || it.trashed) { skipped++; continue; }
    const o = it.overview || {}, d = it.details || {};
    if (d.passkey) passkeysLeft++;
    const kind = OP_CAT[it.categoryUuid] || "other";
    const login = (d.loginFields || []);
    const pick = (des) => str(login.find((f) => f.designation === des)?.value);
    const urls = [...(o.url ? [o.url] : []), ...((o.urls || []).map((u) => u.url))].filter((u, i, a) => u && a.indexOf(u) === i);
    const fields = [], card = {};
    let totp = "";
    for (const sec of d.sections || []) for (const f of sec.fields || []) {
      const v = f.value || {};
      if ("totp" in v && v.totp) { if (!totp) totp = str(v.totp); continue; }
      const value = opValue(v);
      if (!value) continue;
      const id = str(f.id).toLowerCase();
      if (kind === "card") {
        if (id === "ccnum" || "creditCardNumber" in v) { card.cardNumber = value.replace(/\s+/g, ""); continue; }
        if (id === "cvv") { card.cvv = value; continue; }
        if (id === "expiry") { card.expiry = value; continue; }
        if (id === "cardholder") { card.cardholder = value; continue; }
        if (id === "pin") { card.pin = value; continue; }
      }
      const label = str(f.title) || str(sec.title) || (/^[a-z][a-z0-9_ -]*$/i.test(str(f.id)) && !/^(section_|totp_)/i.test(str(f.id)) ? humanize(f.id) : "") || "Field";
      fields.push({ label, value, secret: "concealed" in v || "creditCardNumber" in v || "sshKey" in v || SECRETISH.test(label) });
    }
    if (vault.attrs?.name && (data.accounts.length > 1 || (acct.vaults || []).length > 1)) fields.unshift({ label: "Vault (1Password)", value: str(vault.attrs.name), secret: false });
    const base = { title: str(o.title), notes: str(d.notesPlain), favorite: !!it.favIndex, fields, totp, source: { app: "1password", id: str(it.uuid) } };
    if (kind === "login" || kind === "password" || (kind === "other" && (pick("password") || d.password))) {
      items.push(blank({ ...base, type: "login", username: pick("username"), password: pick("password") || str(d.password), url: urls[0] || "", urls }));
    } else if (kind === "card") {
      items.push(blank({ ...base, type: "card", ...card }));
    } else {
      items.push(blank({ ...base, type: "note", url: urls[0] || "" }));
    }
  }
  if (passkeysLeft) warnings.push(`${passkeysLeft} passkey${passkeysLeft > 1 ? "s" : ""} stayed in 1Password: its .1pux export leaves passkeys out. The logins came across; the passkeys can move with Credential Exchange in FamVault's phone app.`);
  return { source: "1password", items, skipped, warnings };
}

// ---------------- FIDO Credential Exchange Format (CXF) ----------------
function fromCxf(data) {
  const items = [], warnings = [];
  let skipped = 0;
  for (const acct of data.accounts || []) for (const it of acct.items || []) {
    const urls = (it.scope?.urls || []).map(str).filter(Boolean);
    const out = blank({ title: str(it.title), favorite: !!it.favorite, url: urls[0] || "", urls, source: { app: "cxf", id: str(it.id) } });
    let used = false;
    for (const c of it.credentials || []) {
      used = true;
      if (c.type === "basic-auth") { out.username = val(c.username); out.password = val(c.password); }
      else if (c.type === "totp") out.totp = str(c.secret);
      else if (c.type === "note") out.notes = [out.notes, val(c.content)].filter(Boolean).join("\n\n");
      else if (c.type === "passkey") {
        out.passkeys.push({ format: "cxf", rpId: str(c.rpId), userName: str(c.username), userDisplayName: str(c.userDisplayName), userHandle: str(c.userHandle),
          credentialId: str(c.credentialId), key: str(c.key), keyAlgorithm: "ECDSA", keyCurve: "P-256", counter: 0, discoverable: true, createdAt: it.creationAt ? it.creationAt * 1000 : null });
        if (!out.url && c.rpId) out.url = `https://${c.rpId}`;
      } else if (c.type === "credit-card") {
        Object.assign(out, { type: "card", cardNumber: val(c.number).replace(/\s+/g, ""), cardholder: val(c.fullName), cvv: val(c.verificationNumber), pin: val(c.pin) });
        const e = val(c.expiryDate).match(/^(\d{4})-(\d{2})/); if (e) out.expiry = `${e[2]}/${e[1].slice(2)}`;
      } else if (c.type === "custom-fields") {
        for (const f of c.fields || []) if (val(f)) out.fields.push({ label: str(f.label) || "Field", value: val(f), secret: f.fieldType === "concealed-string" || SECRETISH.test(str(f.label)) });
      } else if (c.type === "generated-password") {
        if (!out.password) out.password = str(c.password);
      } else if (c.type === "ssh-key") {
        out.fields.push({ label: "SSH private key", value: str(c.privateKey), secret: true }, ...(c.keyType ? [{ label: "Key type", value: str(c.keyType), secret: false }] : []), ...(c.keyComment ? [{ label: "Comment", value: str(c.keyComment), secret: false }] : []));
      } else if (c.type === "item-reference" || c.type === "file") {
        used = false;
      } else {
        // address, api-key, drivers-license, identity-document, passport, person-name, wifi and future kinds:
        // keep every filled-in field, labelled from the standard's field names
        let any = false;
        for (const [k, f] of Object.entries(c)) {
          if (k === "type" || k === "extensions" || k === "id") continue;
          const v = val(f);
          if (!v || typeof (f?.value ?? f) === "object" && !("value" in (f || {}))) continue;
          const label = str(f?.label) || humanize(k);
          out.fields.push({ label: `${humanize(c.type)}: ${label}`.replace(/^(.+): \1$/i, "$1"), value: v, secret: f?.fieldType === "concealed-string" || SECRETISH.test(label) });
          any = true;
        }
        used = any;
      }
    }
    if (!used && !out.fields.length) { skipped++; continue; }
    if (out.type === "login" && !out.username && !out.password && !out.passkeys.length && (out.notes || out.fields.length)) out.type = "note";
    items.push(out);
  }
  if (items.some((i) => i.passkeys.length)) warnings.push("Delete the export file after importing: it holds passkeys' private keys.");
  return { source: "cxf", items, skipped, warnings };
}

// ---------------- CSV (Google / Chrome, 1Password, Bitwarden, others) ----------------
function fromCsv(text) {
  const rows = parseCsv(text).filter((r) => r.some((c) => c.trim()));
  if (rows.length < 1) throw new Error("That file is empty");
  const head = rows[0].map((h) => h.trim().toLowerCase());
  if (head.includes("uuid") && head.includes("title") && (head.includes("scope") || head.includes("autosubmit"))) return from1Password7Win(rows);
  if (head.includes("title") && head.includes("type") && rows[0].some((h) => /^.+\([a-z_]+\)$/i.test(h.trim()))) return from1Password7Mac(rows);
  const col = (...names) => head.findIndex((h) => names.includes(h));
  let source = "csv";
  if (head.includes("login_uri") || head.includes("login_password")) source = "bitwarden";
  else if (head.join(",") === "name,url,username,password,note" || head.join(",") === "name,url,username,password") source = "google";
  else if (head.includes("otpauth") || (head.includes("title") && head.includes("archived"))) source = "1password";
  const ix = { title: col("title", "name"), url: col("url", "website", "login_uri", "urls", "web site"), user: col("username", "login_username", "user", "login", "email"),
    pw: col("password", "login_password"), notes: col("notes", "note", "notesplain", "extra"), totp: col("otpauth", "totp", "login_totp", "one-time password"),
    fav: col("favorite", "favourite"), type: col("type"), archived: col("archived") };
  if (ix.pw < 0 && ix.user < 0) throw new Error("FamVault couldn't find username or password columns in this CSV");
  const items = [];
  let skipped = 0;
  for (const r of rows.slice(1)) {
    const g = (i) => (i >= 0 ? (r[i] || "").trim() : "");
    if (ix.archived >= 0 && /^true$/i.test(g(ix.archived))) { skipped++; continue; }
    if (ix.type >= 0 && g(ix.type) && !/^login$/i.test(g(ix.type))) {
      if (/^note$/i.test(g(ix.type))) { items.push(blank({ type: "note", title: g(ix.title) || "Note", notes: g(ix.notes), source: { app: source } })); continue; }
      skipped++; continue;
    }
    const url = g(ix.url).split(/\s*,\s*/)[0];
    items.push(blank({ type: "login", title: g(ix.title) || hostOf(url) || "Imported", url, username: g(ix.user), password: g(ix.pw), notes: g(ix.notes), totp: g(ix.totp),
      favorite: /^(1|true|yes)$/i.test(g(ix.fav)), source: { app: source } }));
  }
  const warnings = ["Delete the CSV file after importing — it contains your passwords in plain text."];
  return { source, items, skipped, warnings };
}

// 1Password 7 for Windows CSV: UUID, TITLE, USERNAME, PASSWORD, URL, NOTES and "N: LABEL" / "<section> N: LABEL" columns.
function from1Password7Win(rows) {
  const head = rows[0].map((h) => h.trim());
  const H = head.map((h) => h.toUpperCase());
  const idx = (n) => H.indexOf(n);
  const fixed = new Set(["UUID", "TITLE", "USERNAME", "PASSWORD", "URL", "URLS", "NOTES", "TAGS", "SCOPE", "AUTOSUBMIT", "EMAIL", "MASTER-PASSWORD", "ACCOUNT-KEY"]);
  const items = [];
  for (const r of rows.slice(1)) {
    const g = (i) => (i >= 0 ? (r[i] || "").trim() : "");
    const fields = [], card = {};
    head.forEach((h, i) => {
      const v = g(i); if (!v || fixed.has(H[i]) || /^SECTION \d+:/.test(H[i])) return;
      const label = h.replace(/^[^:]*?\d+:\s*/, "").toLowerCase().replace(/^./, (c) => c.toUpperCase());
      const L = label.toLowerCase();
      if (L === "cardholder name") card.cardholder = v; else if (L === "number" && /^[\d -]{12,}$/.test(v)) card.cardNumber = v.replace(/\D/g, "");
      else if (L === "verification number") card.cvv = v; else if (L === "expiry date") { const d = new Date(v); card.expiry = isNaN(d) ? v : `${String(d.getMonth() + 1).padStart(2, "0")}/${String(d.getFullYear()).slice(-2)}`; }
      else if (L === "pin") card.pin = v;
      else fields.push({ label, value: v, secret: SECRETISH.test(label) });
    });
    if (g(idx("ACCOUNT-KEY"))) fields.push({ label: "1Password account key", value: g(idx("ACCOUNT-KEY")), secret: true });
    const base = { title: g(idx("TITLE")) || "Imported", notes: g(idx("NOTES")), fields, source: { app: "1password", id: g(idx("UUID")) || undefined } };
    const url = g(idx("URL")) || g(idx("URLS")).split(/\s+/)[0];
    if (card.cardNumber) items.push(blank({ ...base, type: "card", ...card }));
    else if (g(idx("USERNAME")) || g(idx("PASSWORD")) || url) items.push(blank({ ...base, type: "login", username: g(idx("USERNAME")) || g(idx("EMAIL")), password: g(idx("PASSWORD")), url }));
    else items.push(blank({ ...base, type: "note" }));
  }
  return { source: "1password", items, skipped: 0, warnings: ["Delete the CSV file after importing — it contains your passwords in plain text."] };
}

// 1Password 7 for Mac CSV: Title, Type, Username, Password, URL, Notes and "label(key)" columns for every field.
function from1Password7Mac(rows) {
  const head = rows[0].map((h) => h.trim());
  const at = (name) => head.findIndex((h) => h.toLowerCase() === name);
  const skip = new Set(["title", "type", "username", "password", "url", "urls", "notes", "tags", "created date", "modified date"]);
  const items = [];
  for (const r of rows.slice(1)) {
    const g = (i) => (i >= 0 ? (r[i] || "").trim() : "");
    const type = g(at("type")).toLowerCase();
    const fields = [], card = {};
    head.forEach((h, i) => {
      const v = g(i); if (!v || skip.has(h.toLowerCase())) return;
      const m = h.match(/^(.*)\(([a-z_]+)\)$/i);
      const label = (m ? m[1] : h).trim(), key = m ? m[2].toLowerCase() : "";
      if (key === "username" && v === g(at("username"))) return;
      if (key === "password" && v === g(at("password"))) return;
      if (key === "birthdate" && fields.some((f) => f.value === v)) return;
      if (type === "credit card") {
        if (key === "cardholder") return void (card.cardholder = v);
        if (key === "ccnum") return void (card.cardNumber = v.replace(/\D/g, ""));
        if (key === "cvv") return void (card.cvv = v);
        if (key === "pin") return void (card.pin = v);
        if (key === "expiry") { const e = v.match(/^(\d{1,2})\/(\d{2,4})$/); return void (card.expiry = e ? `${e[1].padStart(2, "0")}/${e[2].slice(-2)}` : v); }
      }
      fields.push({ label: label.replace(/^./, (c) => c.toUpperCase()), value: v, secret: SECRETISH.test(label) });
    });
    const base = { title: g(at("title")) || "Imported", notes: g(at("notes")), fields, source: { app: "1password" } };
    if (type === "credit card") items.push(blank({ ...base, type: "card", ...card }));
    else if (type === "login" || type === "password" || g(at("password"))) items.push(blank({ ...base, type: "login", username: g(at("username")), password: g(at("password")), url: g(at("url")) || g(at("urls")).split(/\s+/)[0] }));
    else items.push(blank({ ...base, type: "note" }));
  }
  return { source: "1password", items, skipped: 0, warnings: ["Delete the CSV file after importing — it contains your passwords in plain text."] };
}

export function hostOf(u) {
  try { return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(u) ? u : "https://" + u).hostname.replace(/^www\./, "").toLowerCase(); } catch { return ""; }
}

// ---------------- tiny zip reader (for .1pux) ----------------
async function unzip(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65557); i--) if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error("That file isn't a complete zip/.1pux file");
  const count = dv.getUint16(eocd + 10, true);
  let p = dv.getUint32(eocd + 16, true);
  const files = new Map();
  for (let n = 0; n < count; n++) {
    if (dv.getUint32(p, true) !== 0x02014b50) throw new Error("That .1pux file is damaged");
    const method = dv.getUint16(p + 10, true), csize = dv.getUint32(p + 20, true);
    const nameLen = dv.getUint16(p + 28, true), extraLen = dv.getUint16(p + 30, true), commentLen = dv.getUint16(p + 32, true), lho = dv.getUint32(p + 42, true);
    files.set(txt.decode(bytes.subarray(p + 46, p + 46 + nameLen)), { method, csize, lho });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return {
    names: [...files.keys()],
    async read(name) {
      const f = files.get(name);
      const start = f.lho + 30 + dv.getUint16(f.lho + 26, true) + dv.getUint16(f.lho + 28, true);
      const data = bytes.slice(start, start + f.csize);
      if (f.method === 0) return data;
      if (f.method !== 8) throw new Error("This export uses a zip compression FamVault can't read");
      const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
      return new Uint8Array(await new Response(stream).arrayBuffer());
    },
  };
}
