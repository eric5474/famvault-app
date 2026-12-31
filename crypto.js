// FamVault crypto — runs in browsers, the extension, and Node 20+ (WebCrypto).
// Design follows 1Password's published model: two-secret key derivation
// (master password + device-held Secret Key), per-user RSA key pairs,
// per-vault AES-256-GCM keys, and items encrypted on the client only.
// No custom primitives: everything below is WebCrypto.

const subtle = globalThis.crypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder();

export const KDF_ITERATIONS = 650000; // PBKDF2-HMAC-SHA256, same count 1Password uses
export const FORMAT = "v1";

// ---------- byte helpers ----------
export function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}
export function b64(bytes) {
  bytes = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes;
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
export function unb64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
const utf8 = (s) => te.encode(s);

// Crockford base32 (no I, L, O, U) for human-typed Secret Keys
const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function base32Encode(bytes) {
  let bits = 0, value = 0, out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str, nBytes) {
  const map = { I: "1", L: "1", O: "0" };
  let bits = 0, value = 0; const out = [];
  for (let ch of str.toUpperCase()) {
    ch = map[ch] || ch;
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error("Secret Key has an invalid character");
    value = (value << 5) | v; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  if (out.length < nBytes) throw new Error("Secret Key is too short");
  return new Uint8Array(out.slice(0, nBytes));
}

// ---------- Secret Key ----------
// 128 random bits, shown as FV1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX
export function generateSecretKey() {
  const s = base32Encode(randomBytes(16)); // 26 chars
  return `FV1-${s.slice(0, 5)}-${s.slice(5, 10)}-${s.slice(10, 15)}-${s.slice(15, 20)}-${s.slice(20)}`;
}
export function parseSecretKey(sk) {
  const clean = sk.trim().toUpperCase().replace(/^FV1/, "").replace(/[\s-]/g, "");
  if (clean.length !== 26) throw new Error("Secret Key should have 26 characters after FV1");
  return base32Decode(clean, 16);
}

// ---------- KDF ----------
async function hkdf(ikm, salt, info, len = 32) {
  const k = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info: utf8(info) }, k, len * 8);
  return new Uint8Array(bits);
}
async function pbkdf2(pw, salt, iterations) {
  const k = await subtle.importKey("raw", pw, "PBKDF2", false, ["deriveBits"]);
  return new Uint8Array(await subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, k, 256));
}
export function newAccountSalt() { return b64(randomBytes(16)); }
export function normEmail(e) { return e.trim().toLowerCase(); }

/**
 * Two-secret key derivation. Returns
 *  - encKey: AES-GCM key that protects the user's private key (never leaves the device)
 *  - authKey: base64 token sent to the server to prove the user knows both secrets.
 *    It is HKDF-separated from encKey, so the server learns nothing that decrypts data.
 */
export async function deriveAccountKeys({ password, secretKey, email, salt, iterations = KDF_ITERATIONS }) {
  if (!password) throw new Error("Master password required");
  const em = utf8(normEmail(email));
  const pw = utf8(password.normalize("NFKD").trim());
  const pwSalt = await hkdf(unb64(salt), em, "FV1-pbkdf2-salt");
  const kPw = await pbkdf2(pw, pwSalt, iterations);
  const kSk = await hkdf(parseSecretKey(secretKey), em, "FV1-secret-key");
  const muk = new Uint8Array(32);
  for (let i = 0; i < 32; i++) muk[i] = kPw[i] ^ kSk[i];
  const encRaw = await hkdf(muk, new Uint8Array(0), "FV1-enc");
  const authRaw = await hkdf(muk, new Uint8Array(0), "FV1-auth");
  muk.fill(0); kPw.fill(0); kSk.fill(0);
  const encKey = await subtle.importKey("raw", encRaw, "AES-GCM", false, ["encrypt", "decrypt"]);
  encRaw.fill(0);
  return { encKey, authKey: b64(authRaw) };
}

// ---------- AES-GCM ----------
export async function aesEncrypt(key, plaintextBytes, aad) {
  const iv = randomBytes(12);
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8(aad) }, key, plaintextBytes));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return `${FORMAT}.${b64(out)}`;
}
export async function aesDecrypt(key, blob, aad) {
  const [ver, data] = blob.split(".");
  if (ver !== FORMAT) throw new Error("Unknown ciphertext format");
  const raw = unb64(data);
  try {
    return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: raw.subarray(0, 12), additionalData: utf8(aad) }, key, raw.subarray(12)));
  } catch { throw new Error("Decryption failed (wrong key or tampered data)"); }
}
export async function encryptJSON(key, obj, aad) { return aesEncrypt(key, utf8(JSON.stringify(obj)), aad); }
export async function decryptJSON(key, blob, aad) { return JSON.parse(td.decode(await aesDecrypt(key, blob, aad))); }

// ---------- user key pair (RSA-OAEP 3072) ----------
const RSA = { name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" };
const privAad = (email) => `privkey:${normEmail(email)}`;

export async function generateUserKeys(encKey, email) {
  const kp = await subtle.generateKey(RSA, true, ["encrypt", "decrypt"]);
  const spki = await subtle.exportKey("spki", kp.publicKey);
  const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey));
  const encPrivateKey = await aesEncrypt(encKey, pkcs8, privAad(email));
  pkcs8.fill(0);
  return { publicKey: b64(spki), encPrivateKey, privateKey: kp.privateKey, publicCryptoKey: kp.publicKey };
}
export async function unlockPrivateKey(encPrivateKey, encKey, email) {
  const pkcs8 = await aesDecrypt(encKey, encPrivateKey, privAad(email));
  const k = await subtle.importKey("pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-256" }, false, ["decrypt"]);
  pkcs8.fill(0);
  return k;
}
/** Re-encrypt the private key under a new account key (used when changing the master password). */
export async function rewrapPrivateKey(encPrivateKey, oldEncKey, newEncKey, email) {
  const pkcs8 = await aesDecrypt(oldEncKey, encPrivateKey, privAad(email));
  const out = await aesEncrypt(newEncKey, pkcs8, privAad(email));
  pkcs8.fill(0);
  return out;
}
export async function importPublicKey(b64spki) {
  return subtle.importKey("spki", unb64(b64spki), { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
}
/** Short fingerprint so family members can compare keys in person (guards against a lying server). */
export async function fingerprint(b64spki) {
  const h = new Uint8Array(await subtle.digest("SHA-256", unb64(b64spki)));
  return [...h.subarray(0, 10)].map((x) => x.toString(16).padStart(2, "0")).join("").toUpperCase().match(/.{4}/g).join(" ");
}

// ---------- vault keys ----------
export async function newVaultKey() {
  const raw = randomBytes(32);
  return importVaultKey(raw);
}
export async function importVaultKey(raw) {
  return subtle.importKey("raw", raw, "AES-GCM", true, ["encrypt", "decrypt"]);
}
/** Wrap a vault key for one person (their RSA public key). */
export async function wrapVaultKey(vaultKey, publicKeyB64) {
  const pub = await importPublicKey(publicKeyB64);
  const raw = new Uint8Array(await subtle.exportKey("raw", vaultKey));
  const wrapped = await subtle.encrypt({ name: "RSA-OAEP" }, pub, raw);
  raw.fill(0);
  return b64(wrapped);
}
export async function unwrapVaultKey(wrappedB64, privateKey) {
  const raw = new Uint8Array(await subtle.decrypt({ name: "RSA-OAEP" }, privateKey, unb64(wrappedB64)));
  const k = await importVaultKey(raw); raw.fill(0);
  return k;
}
export async function exportVaultKeyB64(k) { return b64(await subtle.exportKey("raw", k)); }

export const vaultAad = (vaultId) => `vault:${vaultId}`;
export const itemAad = (vaultId, itemId) => `item:${vaultId}:${itemId}`;
export function newId() { return b64(randomBytes(12)).replace(/\+/g, "-").replace(/\//g, "_"); }

// ---------- password generator (unbiased) ----------
export function randomInt(max) {
  const lim = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  do globalThis.crypto.getRandomValues(buf); while (buf[0] >= lim);
  return buf[0] % max;
}
export function generatePassword({ length = 20, upper = true, lower = true, digits = true, symbols = true } = {}) {
  const sets = [];
  if (lower) sets.push("abcdefghijkmnopqrstuvwxyz");
  if (upper) sets.push("ABCDEFGHJKLMNPQRSTUVWXYZ");
  if (digits) sets.push("23456789");
  if (symbols) sets.push("!@#$%^&*-_=+?.");
  if (!sets.length) sets.push("abcdefghijkmnopqrstuvwxyz");
  const all = sets.join("");
  length = Math.max(length, sets.length);
  const out = sets.map((s) => s[randomInt(s.length)]); // at least one of each
  while (out.length < length) out.push(all[randomInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = randomInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join("");
}

// ---------- TOTP (RFC 6238) ----------
export function parseTotp(input) {
  if (!input) return null;
  input = input.trim();
  let secret = input, algorithm = "SHA-1", digits = 6, period = 30;
  if (input.startsWith("otpauth://")) {
    const u = new URL(input);
    secret = u.searchParams.get("secret") || "";
    const a = (u.searchParams.get("algorithm") || "SHA1").toUpperCase();
    algorithm = a === "SHA256" ? "SHA-256" : a === "SHA512" ? "SHA-512" : "SHA-1";
    digits = parseInt(u.searchParams.get("digits") || "6", 10);
    period = parseInt(u.searchParams.get("period") || "30", 10);
  }
  return { secret: secret.replace(/[\s=]/g, "").toUpperCase(), algorithm, digits, period };
}
function rfc4648Decode(s) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0, value = 0; const out = [];
  for (const ch of s) {
    const v = A.indexOf(ch); if (v < 0) throw new Error("Invalid TOTP secret");
    value = (value << 5) | v; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}
export async function totp(input, now = Date.now()) {
  const p = parseTotp(input); if (!p || !p.secret) return null;
  const counter = Math.floor(now / 1000 / p.period);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
  const k = await subtle.importKey("raw", rfc4648Decode(p.secret), { name: "HMAC", hash: p.algorithm }, false, ["sign"]);
  const h = new Uint8Array(await subtle.sign("HMAC", k, msg));
  const o = h[h.length - 1] & 0xf;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  const code = String(bin % 10 ** p.digits).padStart(p.digits, "0");
  return { code, remaining: p.period - (Math.floor(now / 1000) % p.period), period: p.period };
}

// ---------- base64url + canonical JSON ----------
export function b64u(bytes) { return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
export function unb64u(s) { s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "="; return unb64(s); }
export function canonical(v) {
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (v && typeof v === "object") return "{" + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
  return JSON.stringify(v);
}

// ---------- account key bundle: RSA-OAEP (encryption) + ECDSA P-256 (signing) ----------
const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
export async function generateAccountKeys() {
  const rsa = await subtle.generateKey(RSA, true, ["encrypt", "decrypt"]);
  const ec = await subtle.generateKey(ECDSA, true, ["sign", "verify"]);
  const bundle = {
    rsa: b64(await subtle.exportKey("pkcs8", rsa.privateKey)),
    ec: b64(await subtle.exportKey("pkcs8", ec.privateKey)),
  };
  return {
    publicKey: b64(await subtle.exportKey("spki", rsa.publicKey)),
    signPublicKey: b64(await subtle.exportKey("spki", ec.publicKey)),
    bundle,
  };
}
export async function sealBundle(key, bundle, aad) { return encryptJSON(key, bundle, aad); }
export async function openBundle(key, sealed, aad) {
  return importBundle(await decryptJSON(key, sealed, aad));
}
/** Turn a decrypted key bundle back into usable (non-extractable) keys. */
export async function importBundle(bundle) {
  return {
    bundle,
    privateKey: await subtle.importKey("pkcs8", unb64(bundle.rsa), { name: "RSA-OAEP", hash: "SHA-256" }, false, ["decrypt"]),
    signKey: await subtle.importKey("pkcs8", unb64(bundle.ec), ECDSA, false, ["sign"]),
  };
}
export async function sign(signKey, data) {
  const bytes = typeof data === "string" ? utf8(data) : data;
  return b64(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signKey, bytes));
}
export async function verify(signPublicKeyB64, sigB64, data) {
  try {
    const k = await subtle.importKey("spki", unb64(signPublicKeyB64), ECDSA, false, ["verify"]);
    return await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, k, unb64(sigB64), typeof data === "string" ? utf8(data) : data);
  } catch { return false; }
}
/** Fingerprint over both public keys, for comparing in person. */
export async function accountFingerprint(publicKey, signPublicKey) {
  const a = unb64(publicKey), b = unb64(signPublicKey);
  const both = new Uint8Array(a.length + b.length); both.set(a); both.set(b, a.length);
  const h = new Uint8Array(await subtle.digest("SHA-256", both));
  return [...h.subarray(0, 10)].map((x) => x.toString(16).padStart(2, "0")).join("").toUpperCase().match(/.{4}/g).join(" ");
}
export async function rsaWrap(publicKeyB64, bytes) {
  const pub = await importPublicKey(publicKeyB64);
  return b64(await subtle.encrypt({ name: "RSA-OAEP" }, pub, bytes));
}
export async function rsaUnwrap(privateKey, wrappedB64) {
  return new Uint8Array(await subtle.decrypt({ name: "RSA-OAEP" }, privateKey, unb64(wrappedB64)));
}
export async function aesKeyFromRaw(raw, extractable = false) {
  return subtle.importKey("raw", raw, "AES-GCM", extractable, ["encrypt", "decrypt"]);
}

// ---------- ephemeral ECDH (for the recovery hand-off between two phones) ----------
export async function newEphemeral() {
  const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  return { privateKey: kp.privateKey, publicRaw: b64(await subtle.exportKey("raw", kp.publicKey)) };
}
async function ecdhKey(myPrivate, peerRawB64, info) {
  const peer = await subtle.importKey("raw", unb64(peerRawB64), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: peer }, myPrivate, 256));
  const raw = await hkdf(shared, new Uint8Array(0), info);
  return aesKeyFromRaw(raw);
}
/** Encrypt bytes so only the holder of the ephemeral private key for peerRaw can read them. */
export async function sealToPeer(peerRawB64, bytes, info) {
  const me = await newEphemeral();
  const k = await ecdhKey(me.privateKey, peerRawB64, info);
  return { p: me.publicRaw, c: await aesEncrypt(k, bytes, info) };
}
export async function openFromPeer(myPrivate, { p, c }, info) {
  const k = await ecdhKey(myPrivate, p, info);
  return aesDecrypt(k, c, info);
}

// ---------- Shamir secret sharing over GF(256) ----------
const EXP = new Uint8Array(510), LOG = new Uint8Array(256);
(() => { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x ^= (x << 1) ^ (x & 0x80 ? 0x11b : 0); x &= 0xff; } for (let i = 255; i < 510; i++) EXP[i] = EXP[i - 255]; })();
const gmul = (a, b) => (a && b ? EXP[LOG[a] + LOG[b]] : 0);
const gdiv = (a, b) => { if (!b) throw new Error("div0"); return a ? EXP[(LOG[a] + 255 - LOG[b]) % 255] : 0; };
/** Split secret into n shares, any t of which rebuild it. Share = Uint8Array [x, ...y]. */
export function shamirSplit(secret, n, t) {
  if (t < 1 || t > n || n > 255) throw new Error("Bad threshold");
  const shares = Array.from({ length: n }, (_, i) => { const s = new Uint8Array(secret.length + 1); s[0] = i + 1; return s; });
  for (let j = 0; j < secret.length; j++) {
    const coef = randomBytes(t); coef[0] = secret[j];
    for (let i = 0; i < n; i++) {
      const x = i + 1; let y = 0;
      for (let k = t - 1; k >= 0; k--) y = gmul(y, x) ^ coef[k];
      shares[i][j + 1] = y;
    }
  }
  return shares;
}
export function shamirCombine(shares) {
  const len = shares[0].length - 1;
  const out = new Uint8Array(len);
  for (let j = 0; j < len; j++) {
    let acc = 0;
    for (let i = 0; i < shares.length; i++) {
      const xi = shares[i][0]; let num = 1, den = 1;
      for (let m = 0; m < shares.length; m++) {
        if (m === i) continue;
        const xm = shares[m][0];
        num = gmul(num, xm); den = gmul(den, xm ^ xi);
      }
      acc ^= gmul(shares[i][j + 1], gdiv(num, den));
    }
    out[j] = acc;
  }
  return out;
}

// ---------- password strength (rough entropy estimate) ----------
export function strength(pw) {
  if (!pw) return { score: 0, label: "Empty" };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 32;
  let bits = pw.length * Math.log2(pool || 1);
  if (/(.)\1\1/.test(pw)) bits -= 10;
  if (/^(password|123456|qwerty|letmein)/i.test(pw)) bits = 5;
  const score = bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  return { score, bits: Math.round(bits), label: ["Empty", "Weak", "Fair", "Good", "Strong"][score] };
}
