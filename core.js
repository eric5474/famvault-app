// FamVault core — serverless, local-first family password manager.
//
// Every device keeps a full encrypted copy. Sync goes through each person's own cloud
// storage — Google Drive or Microsoft OneDrive, whichever account they signed up with:
// a private app folder holds their account file and personal vault; shared vaults are
// single encrypted files in the OWNER's storage, shared with chosen family members as
// editors. Google and Microsoft only ever store ciphertext.
//
// This file has no browser-only code, so the same logic runs in tests (Node) and is
// the reference for the Android port. See DESIGN.md.

import * as C from "./crypto.js";
import { parseCsv } from "./csv.js";
import { hostOf } from "./importers.js";
import { Chat } from "./chat.js";

export const ACCOUNT_FILE = "famvault-account.json";
export const PERSONAL_FILE = "famvault-personal.json";
export const VAULT_FORMAT = "famvault-vault-1";
export const ACCOUNT_FORMAT = "famvault-account-1";
const VAULT_MIME = "application/vnd.famvault+json";

const clone = (o) => JSON.parse(JSON.stringify(o));
const nowMs = () => Date.now();
export const itemAad = (vaultId, itemId, kv) => `item:${vaultId}:${itemId}:${kv}`;
export const nameAad = (vaultId, kv) => `vault:${vaultId}:${kv}`;

export class FamVaultError extends Error {
  constructor(code, message, extra) { super(message); this.code = code; Object.assign(this, extra); }
}

export const PROVIDERS = { google: "Google", microsoft: "Microsoft", credsafe: "CredSafe Cloud", local: "this device" };
export const STORAGE_NAME = { google: "Google Drive", microsoft: "OneDrive", credsafe: "CredSafe Cloud", local: "this device" };
/** Providers that store in the cloud (can sync between devices and share). "local" = this device only. */
export const CLOUD = ["google", "microsoft", "credsafe"];

// ---------------- vault file helpers (pure) ----------------
function membershipPayload(f) {
  return C.canonical({
    v: f.vaultId, kv: f.keyVersion, t: f.type, o: f.owner.accountId,
    m: [...f.members].sort((a, b) => a.accountId.localeCompare(b.accountId))
      .map((m) => ({ a: m.accountId, k: m.publicKey, s: m.signPublicKey, r: m.role, e: m.email })),
  });
}
export function validateVaultFile(f) {
  if (!f || f.format !== VAULT_FORMAT || !f.vaultId || !f.owner || !Array.isArray(f.members) || typeof f.items !== "object")
    throw new FamVaultError("bad_file", "This doesn't look like a CredSafe vault file");
  return f;
}
const pubRecord = (a) => ({ accountId: a.accountId, name: a.name, email: a.email, publicKey: a.publicKey, signPublicKey: a.signPublicKey });
const stripRec = (p) => ({ rev: p.rev, wid: p.wid, modifiedAt: p.modifiedAt, modifiedBy: p.modifiedBy, deleted: !!p.deleted, kv: p.kv, enc: p.enc ?? null });
const sameContent = (a, b) => {
  const strip = ({ modifiedAt, createdAt, passwordHistory, ...rest }) => rest;
  return C.canonical(strip(a)) === C.canonical(strip(b));
};

// ---------------- codes shared between people (contact cards, invites, recovery) ----------------
function encodeCode(prefix, obj) { return `${prefix}.${C.b64u(new TextEncoder().encode(JSON.stringify(obj)))}`; }
function decodeCode(prefix, code, what) {
  const s = String(code || "").trim().replace(/\s+/g, "");
  if (!s.startsWith(prefix + ".")) throw new FamVaultError("bad_code", `That isn't a ${what}`);
  try { return JSON.parse(new TextDecoder().decode(C.unb64u(s.slice(prefix.length + 1)))); }
  catch { throw new FamVaultError("bad_code", `That ${what} is damaged — copy it again`); }
}

// ---------------- the client ----------------
export class FamVault {
  /**
   * @param {{drives?: {google?, microsoft?}, drive?, provider?: string, store: {get,set,del,keys}}} deps
   * Each drive has the same small interface (see drive.js and onedrive.js).
   */
  constructor({ drive, drives, provider, store }) {
    this.drives = drives || { google: drive };
    this.provider = provider || null;   // where this account lives: "google" | "microsoft"
    this.store = store;
    this.who = null;
    this.#reset();
  }
  /** The drive of this account's home (where the account file and personal vault live). */
  get drive() { return this.drives[this.provider || "google"]; }
  #driveFor(provider = "google") {
    const d = this.drives[provider];
    if (!d) throw new FamVaultError("need_provider", `This needs ${STORAGE_NAME[provider] || provider}, which this app isn't set up for`, { provider });
    return d;
  }
  #reset() {
    this.keys = null;           // {privateKey, signKey, bundle}
    this.encKey = null;
    this.adk = null;            // account data key
    this.data = null;           // {contacts, sharedVaults, personal}
    this.vaults = [];           // decrypted views
    this.items = [];
    this.vkCache = new Map();   // `${vaultId}:${kv}` -> CryptoKey
    this.recoverySession = null;
    this.lastConflicts = 0;
  }
  get unlocked() { return !!this.keys; }
  /** Family chat (see chat.js). */
  get chat() {
    return (this._chat ||= new Chat(this, { saveData: () => this.#saveData(), driveFor: (p) => this.#driveFor(p), syncAccount: () => this.syncAccount() }));
  }

  // ---------- local storage ----------
  async #device() { return (await this.store.get("device")) || {}; }
  async #setDevice(patch) { await this.store.set("device", { ...(await this.#device()), ...patch }); }
  async localAccount() { return this.store.get("account"); }
  async #saveAccount(acc) {
    await this.store.set("account", acc);
    // a new master password (or recovery) on any device turns biometric unlock off here
    const bio = await this.store.get("bio");
    if (bio && acc?.file && (bio.accountId !== acc.file.accountId || bio.keysUpdatedAt !== (acc.file.keysUpdatedAt || 0))) await this.store.del("bio");
  }
  async #vaultRec(vaultId) { return this.store.get(`vault:${vaultId}`); }
  async #saveVaultRec(rec) { await this.store.set(`vault:${rec.vaultId}`, rec); }
  async #allVaultRecs() {
    const out = [];
    for (const k of await this.store.keys("vault:")) { const r = await this.store.get(k); if (r) out.push(r); }
    return out;
  }
  async deviceInfo() { return this.#device(); }

  get me() {
    const a = this._acc?.file;
    return a ? pubRecord(a) : null;
  }

  // ---------- cloud account (Google or Microsoft) ----------
  /** Sign-in finished for `provider`: read who it is. Fixes the device to that account. */
  async connect(provider) {
    const dev = await this.#device();
    provider = provider || this.provider || dev.provider || "google";
    const who = await this.#driveFor(provider).whoami();
    if (dev.email && (dev.email !== who.email || (dev.provider || "google") !== provider)) {
      throw new FamVaultError("other_account", `This device is set up for ${dev.email} (${PROVIDERS[dev.provider || "google"]}), but you signed in to ${PROVIDERS[provider]} as ${who.email}.`);
    }
    this.provider = provider;
    this.who = { ...who, provider };
    return this.who;
  }
  /** Is there already a FamVault account in this cloud account? */
  async findRemoteAccount() {
    const f = await this.drive.findAppData(ACCOUNT_FILE);
    if (!f) return null;
    const { content, version } = await this.drive.read(f.id);
    const file = JSON.parse(content);
    if (file.format !== ACCOUNT_FORMAT) throw new FamVaultError("bad_file", "Account file is damaged");
    return { fileId: f.id, version, file };
  }

  // ---------- account creation ----------
  async createAccount({ name, password, withCloud = false }) {
    if (!this.who) await this.connect();
    if (await this.drive.findAppData(ACCOUNT_FILE)) throw new FamVaultError("exists", `This ${PROVIDERS[this.provider]} account already has a CredSafe account. Sign in instead.`);
    const email = this.who.email, provider = this.provider;
    const accountId = C.newId();
    const secretKey = C.generateSecretKey();
    const salt = C.newAccountSalt();
    const { encKey, authKey } = await C.deriveAccountKeys({ password, secretKey, email, salt });
    const gen = await C.generateAccountKeys();
    // CredSafe Cloud sign-in: the server account (it keeps only a check value of the auth key). Made when the
    // vaults live on CredSafe Cloud, and also when someone signs up with email but keeps the vaults on the phone.
    const reg = typeof this.drive.register === "function" ? this.drive : withCloud ? this.drives.credsafe : null;
    if (reg && !reg.hasSession()) {
      await reg.register({ email, name: String(name).trim().slice(0, 80), salt, iterations: C.KDF_ITERATIONS, authKey, publicKey: gen.publicKey, signPublicKey: gen.signPublicKey,
        storage: provider === "credsafe" ? "cloud" : provider === "local" ? "phone" : provider });
    }
    const sealedKeys = await C.sealBundle(encKey, gen.bundle, `keys:${accountId}`);
    const keys = await C.openBundle(encKey, sealedKeys, `keys:${accountId}`);
    const adkRaw = C.randomBytes(32);
    const adk = await C.aesKeyFromRaw(adkRaw);
    const wrappedDataKey = await C.rsaWrap(gen.publicKey, adkRaw);
    const me = { accountId, name: String(name).trim().slice(0, 80), email, publicKey: gen.publicKey, signPublicKey: gen.signPublicKey };

    // personal vault (private app folder)
    const vaultId = C.newId();
    const vkRaw = C.randomBytes(32);
    const pfile = await this.#newVaultFile({ vaultId, type: "personal", name: "Personal", owner: me, members: [me], vkRaw, signKey: keys.signKey });
    const pv = await this.drive.create({ name: PERSONAL_FILE, appData: true, content: JSON.stringify(pfile) });

    const t = nowMs();
    const data = { contacts: {}, sharedVaults: {}, personal: { vaultId, fileId: pv.id, provider }, links: { [provider]: { email, updatedAt: t } } };
    if (reg) data.cloud = { email, updatedAt: t }; // this account signs in to CredSafe Cloud with this email
    const file = {
      format: ACCOUNT_FORMAT, ...me, provider, createdAt: t,
      kdf: { salt, iterations: C.KDF_ITERATIONS }, sealedKeys, keysUpdatedAt: t,
      recovery: null, recoveryUpdatedAt: t,
      wrappedDataKey, data: await C.encryptJSON(adk, data, `data:${accountId}`),
    };
    const af = await this.drive.create({ name: ACCOUNT_FILE, appData: true, content: JSON.stringify(file) });

    this._acc = { fileId: af.id, version: af.version, file, dirty: false };
    await this.#saveAccount(this._acc);
    await this.#setDevice({ email, provider, secretKey, deviceId: (await this.#device()).deviceId || C.newId() });
    await this.#saveVaultRec({ vaultId, fileId: pv.id, provider, version: pv.version, remote: pfile, pending: {}, sent: {}, status: "ok", lastSync: t });
    await this.store.set(`vk:${vaultId}:1`, pfile.members[0].wrappedKey);
    Object.assign(this, { keys, encKey, adk, data });
    await this.#rebuildViews();
    return { secretKey };
  }

  async #newVaultFile({ vaultId, type, name, owner, members, vkRaw, signKey, family = false }) {
    const vk = await C.aesKeyFromRaw(vkRaw);
    const f = {
      format: VAULT_FORMAT, vaultId, type, owner: pubRecord(owner), keyVersion: 1, createdAt: nowMs(),
      // the vault's "meta" (name, and whether it's the family's shared vault) is encrypted like its items
      encName: await C.encryptJSON(vk, family ? { name, family: true } : { name }, nameAad(vaultId, 1)),
      members: await Promise.all(members.map(async (m) => ({
        ...pubRecord(m), role: m.accountId === owner.accountId ? "owner" : "member", wrappedKey: await C.rsaWrap(m.publicKey, vkRaw),
      }))),
      items: {},
    };
    f.membershipSig = await C.sign(signKey, membershipPayload(f));
    return f;
  }

  // ---------- unlock / lock ----------
  /** Unlock with master password. Pass secretKey when this device doesn't have it yet. */
  async unlock({ password, secretKey }) {
    let acc = await this.localAccount();
    if (acc && !this.provider) this.provider = acc.file.provider || "google";
    if (!acc) {
      const remote = await this.findRemoteAccount();
      if (!remote) throw new FamVaultError("no_account", `No CredSafe account found in this ${STORAGE_NAME[this.provider || "google"]}`);
      acc = { ...remote, dirty: false };
    }
    const dev = await this.#device();
    const sk = secretKey || dev.secretKey;
    if (!sk) throw new FamVaultError("need_secret_key", "Enter your Secret Key from your Emergency Kit");
    const tryOpen = async (f) => {
      const { encKey, authKey } = await this.#derive({ password, secretKey: sk, email: f.email, salt: f.kdf.salt, iterations: f.kdf.iterations });
      try { return { encKey, authKey, keys: await C.openBundle(encKey, f.sealedKeys, `keys:${f.accountId}`) }; } catch { return null; }
    };
    let opened = await tryOpen(acc.file);
    if (!opened && (acc.file.provider === "credsafe") && this.drives.credsafe) {
      // the password was changed on another device, which signed this one out: sign in with the new one
      try {
        const pre = await this.drives.credsafe.prelogin(acc.file.email);
        const d = await this.#derive({ password, secretKey: sk, email: acc.file.email, salt: pre.salt, iterations: pre.iterations });
        await this.drives.credsafe.login(acc.file.email, d.authKey);
      } catch { /* wrong password, or offline */ }
    }
    if (!opened) {
      // the password may have been changed on another device: check the copy in Drive
      try {
        const remote = await this.findRemoteAccount();
        if (remote && (remote.file.keysUpdatedAt || 0) > (acc.file.keysUpdatedAt || 0)) {
          opened = await tryOpen(remote.file);
          if (opened) acc = { ...acc, fileId: remote.fileId, version: remote.version, file: { ...acc.file, kdf: remote.file.kdf, sealedKeys: remote.file.sealedKeys, keysUpdatedAt: remote.file.keysUpdatedAt } };
        }
      } catch { /* offline */ }
    }
    if (!opened) throw new FamVaultError("wrong_password", "Wrong master password or Secret Key");
    const { encKey, keys, authKey } = opened;
    if (this.provider === "credsafe" || acc.file.provider === "credsafe") {
      const d = this.drives.credsafe;
      if (d && !d.hasSession()) { try { await d.login(acc.file.email, authKey); } catch { /* offline: works from this device's copy, signs in next time */ } }
    }
    this._unlockSecrets = { password, secretKey: sk }; // only until the CredSafe Cloud check below is done
    const f = acc.file;
    this._acc = acc;
    await this.#saveAccount(acc);
    this.provider = f.provider || "google";
    await this.#setDevice({ email: f.email, provider: this.provider, secretKey: sk.trim().toUpperCase(), deviceId: dev.deviceId || C.newId() });
    await this.#openWithKeys(keys, encKey);
    const secrets = this._unlockSecrets; this._unlockSecrets = null;
    if (this.provider !== "credsafe" && this.data.cloud && this.drives.credsafe && !this.drives.credsafe.hasSession()) {
      try { await this.#cloudLogin(this.data.cloud.email, secrets.password, secrets.secretKey); } catch { /* offline or changed elsewhere: next time */ }
    }
    const bio = await this.store.get("bio");
    if (bio) await this.store.set("bio", { ...bio, passwordAt: nowMs() });
    return this.me;
  }

  // ---------- biometric unlock (fingerprint / face) ----------
  // A random 32-byte "biometric key" seals this account's key bundle on this device only. The
  // biometric key itself is guarded by the platform (Android Keystore, or a WebAuthn PRF passkey),
  // which only releases it after a fingerprint or face check. Nothing new goes to the cloud.
  // The master password is still needed every BIO_MAX_AGE, after a password change, and if the
  // phone's fingerprints change.
  static BIO_MAX_AGE = 14 * 24 * 3600 * 1000;

  /** {enabled, kind, needsPassword, reason} for this device. */
  async biometrics() {
    const bio = await this.store.get("bio");
    const acc = await this.localAccount();
    if (!bio || !acc || bio.accountId !== acc.file.accountId) return { enabled: false };
    if (bio.keysUpdatedAt !== (acc.file.keysUpdatedAt || 0)) return { enabled: false };
    const old = nowMs() - (bio.passwordAt || 0) > FamVault.BIO_MAX_AGE;
    return { enabled: true, kind: bio.kind, label: bio.label, needsPassword: old, reason: old ? "It's been 2 weeks: enter your master password once to keep using it." : "", askForPasswords: !!bio.askForPasswords };
  }

  /**
   * Turn biometric unlock on. Needs the master password again (proves it's you), and a protector:
   * {kind, label, protect(rawKey) -> record, release(record) -> rawKey}. protect() itself asks
   * for the fingerprint/face.
   */
  async enableBiometrics({ password, protector }) {
    if (!this.unlocked) throw new FamVaultError("locked", "Unlock first");
    const f = this._acc.file;
    const sk = (await this.#device()).secretKey;
    const d = await C.deriveAccountKeys({ password, secretKey: sk, email: f.email, salt: f.kdf.salt, iterations: f.kdf.iterations });
    try { await C.openBundle(d.encKey, f.sealedKeys, `keys:${f.accountId}`); }
    catch { throw new FamVaultError("wrong_password", "Wrong master password"); }
    const raw = C.randomBytes(32);
    try {
      const key = await C.aesKeyFromRaw(raw);
      const sealed = await C.sealBundle(key, this.keys.bundle, `bio:${f.accountId}`);
      const record = await protector.protect(raw);
      await this.store.set("bio", { accountId: f.accountId, kind: protector.kind, label: protector.label || "", record, sealed,
        keysUpdatedAt: f.keysUpdatedAt || 0, passwordAt: nowMs(), createdAt: nowMs(), askForPasswords: false });
    } finally { raw.fill(0); }
  }

  async disableBiometrics() { await this.store.del("bio"); }

  async setBiometricOption(patch) {
    const bio = await this.store.get("bio");
    if (bio) await this.store.set("bio", { ...bio, ...patch });
  }

  /** Unlock with fingerprint/face. Throws need_password when the master password is due. */
  async unlockWithBiometrics(protector) {
    const st = await this.biometrics();
    if (!st.enabled) throw new FamVaultError("bio_off", "Biometric unlock isn't on for this device");
    if (st.needsPassword) throw new FamVaultError("need_password", st.reason);
    const bio = await this.store.get("bio");
    const acc = await this.localAccount();
    let raw;
    try { raw = await protector.release(bio.record); }
    catch (e) {
      if (e?.code === "invalidated") { await this.store.del("bio"); throw new FamVaultError("bio_invalidated", "Fingerprints or face on this device changed, so biometric unlock was turned off. Use your master password."); }
      throw e;
    }
    let keys;
    try { keys = await C.importBundle(await C.decryptJSON(await C.aesKeyFromRaw(raw), bio.sealed, `bio:${bio.accountId}`)); }
    catch { throw new FamVaultError("bio_failed", "Biometric unlock didn't work. Use your master password."); }
    finally { raw.fill?.(0); }
    if (!this.provider) this.provider = acc.file.provider || "google";
    this._acc = acc;
    this.provider = acc.file.provider || "google";
    await this.#openWithKeys(keys, null);
    return this.me;
  }

  /** Ask for the fingerprint/face again (for showing or copying a password). Resolves true if it matched. */
  async confirmBiometrics(protector) {
    const bio = await this.store.get("bio");
    if (!bio) return false;
    const raw = await protector.release(bio.record);
    raw.fill?.(0);
    return true;
  }

  async #bioRestamp(f) {
    const bio = await this.store.get("bio");
    if (bio && bio.accountId === f.accountId) await this.store.set("bio", { ...bio, keysUpdatedAt: f.keysUpdatedAt || 0, passwordAt: nowMs() });
  }

  // the 650,000-round key derivation is slow: reuse the last result when the same inputs come twice
  #lastDerive = null;
  async #derive(p) {
    const k = JSON.stringify([p.password, p.secretKey, p.email, p.salt, p.iterations]);
    if (this.#lastDerive?.k === k) return this.#lastDerive.v;
    const v = await C.deriveAccountKeys(p);
    this.#lastDerive = { k, v };
    return v;
  }

  /** CredSafe Cloud on a new device: email + master password + Secret Key → server sign-in → unlock. */
  async signInCloud({ email, password, secretKey }) {
    const d = this.drives.credsafe;
    if (!d) throw new FamVaultError("no_cloud", "CredSafe Cloud isn't set up in this app");
    const e = String(email).trim().toLowerCase();
    const sk = String(secretKey || "").trim().toUpperCase();
    if (!sk) throw new FamVaultError("need_secret_key", "Enter your Secret Key from your Emergency Kit");
    let r;
    try { r = await this.#cloudLogin(e, password, sk); }
    catch (err) { if (err.status === 401) throw new FamVaultError("wrong_password", "Wrong email, master password or Secret Key"); throw err; }
    const storage = r.storage || "cloud";
    // vaults kept on a phone or in Google Drive / OneDrive: the app takes it from here (restore file / sign in there)
    if (storage !== "cloud") return { storage, storageEmail: r.storageEmail || null, email: e };
    await this.connect("credsafe");
    return this.unlock({ password, secretKey: sk });
  }
  async #cloudLogin(email, password, secretKey) {
    const d = this.drives.credsafe;
    const pre = await d.prelogin(email);
    const derived = await this.#derive({ password, secretKey, email, salt: pre.salt, iterations: pre.iterations });
    return d.login(email, derived.authKey);
  }
  /** The email this account signs in to CredSafe Cloud with (null if it doesn't). */
  get cloudEmail() { return this.provider === "credsafe" ? this._acc?.file.email : this.data?.cloud?.email || null; }

  async #openWithKeys(keys, encKey) {
    const f = this._acc.file;
    const adk = await C.aesKeyFromRaw(await C.rsaUnwrap(keys.privateKey, f.wrappedDataKey));
    const data = await C.decryptJSON(adk, f.data, `data:${f.accountId}`);
    const home = f.provider || "google";
    data.links = data.links || { [home]: { email: f.email, updatedAt: f.createdAt || 0 } };
    if (data.personal && !data.personal.provider) data.personal.provider = home;
    Object.assign(this, { keys, encKey, adk, data });
    await this.#ensureVaultRecs();
    await this.#rebuildViews();
  }

  lock() { const who = this.who; const acc = this._acc; this.#reset(); this.who = who; this._acc = acc; }
  /** Which provider this device's account uses (null on a fresh device). */
  async localProvider() { const d = await this.#device(); return d.provider || (d.email ? "google" : null); }

  /** Remove everything this device stores (keeps cloud data). */
  async forgetDevice() {
    for (const k of await this.store.keys("")) await this.store.del(k);
    this.#reset(); this._acc = null; this.who = null; this.provider = null;
  }

  // ---------- account data (contacts, shared vault list) ----------
  async #saveData() {
    const f = this._acc.file;
    f.data = await C.encryptJSON(this.adk, this.data, `data:${f.accountId}`);
    this._acc.dirty = true;
    await this.#saveAccount(this._acc);
  }

  static #mergeMaps(a = {}, b = {}) {
    const out = { ...a };
    for (const [k, v] of Object.entries(b)) if (!out[k] || (v.updatedAt || 0) > (out[k].updatedAt || 0)) out[k] = v;
    return out;
  }

  async #mergeAccount(local, remote) {
    const out = clone(remote);
    if ((local.keysUpdatedAt || 0) > (remote.keysUpdatedAt || 0)) {
      out.kdf = local.kdf; out.sealedKeys = local.sealedKeys; out.keysUpdatedAt = local.keysUpdatedAt;
    }
    if ((local.recoveryUpdatedAt || 0) > (remote.recoveryUpdatedAt || 0)) {
      out.recovery = local.recovery; out.recoveryUpdatedAt = local.recoveryUpdatedAt;
    }
    const aad = `data:${local.accountId}`;
    const ld = await C.decryptJSON(this.adk, local.data, aad);
    const rd = await C.decryptJSON(this.adk, remote.data, aad);
    const md = {
      personal: rd.personal || ld.personal,
      contacts: FamVault.#mergeMaps(rd.contacts, ld.contacts),
      sharedVaults: FamVault.#mergeMaps(rd.sharedVaults, ld.sharedVaults),
      links: FamVault.#mergeMaps(rd.links, ld.links),
    };
    if (rd.cloud || ld.cloud) md.cloud = [rd.cloud, ld.cloud].filter(Boolean).sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0))[0];
    if (rd.familyGroup || ld.familyGroup) md.familyGroup = { members: FamVault.#mergeMaps(rd.familyGroup?.members, ld.familyGroup?.members) };
    if (rd.chat || ld.chat) {
      const ms = [rd.chat?.mailbox, ld.chat?.mailbox].filter(Boolean).sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
      md.chat = { mailbox: ms[0] || null, drops: FamVault.#mergeMaps(rd.chat?.drops, ld.chat?.drops) };
      if (rd.chat?.outboxes || ld.chat?.outboxes) md.chat.outboxes = FamVault.#mergeMaps(rd.chat?.outboxes, ld.chat?.outboxes); // 0.1.4, removed on next start
    }
    if (C.canonical(md) !== C.canonical(rd)) out.data = await C.encryptJSON(this.adk, md, aad);
    return { file: out, data: md };
  }

  async syncAccount() {
    const acc = this._acc;
    const m = await this.drive.meta(acc.fileId);
    let file = acc.file, changed = acc.dirty;
    if (m.version !== acc.version) {
      const { content, version } = await this.drive.read(acc.fileId);
      const remote = JSON.parse(content);
      const merged = await this.#mergeAccount(acc.file, remote);
      file = merged.file; this.data = merged.data;
      acc.version = version;
      changed = C.canonical(file) !== C.canonical(remote);
    }
    if (changed) {
      const r = await this.drive.update(acc.fileId, JSON.stringify(file));
      acc.version = r.version;
    }
    acc.file = file; acc.dirty = false;
    await this.#saveAccount(acc);
  }

  // ---------- linked sign-ins (to open vaults stored with the other provider) ----------
  /** {google?: email, microsoft?: email}: the home account plus any extra sign-ins. */
  get links() {
    const out = {};
    for (const [p, l] of Object.entries(this.data?.links || {})) if (l && !l.removed && l.email) out[p] = l.email;
    return out;
  }
  /** After signing in to `provider` as well: remember that account so others can share with it. */
  async linkProvider(provider) {
    if (provider === this.provider) return this.links[provider];
    const who = await this.#driveFor(provider).whoami();
    this.data.links[provider] = { email: who.email, updatedAt: nowMs() };
    await this.#saveData();
    try { await this.syncAccount(); } catch { /* later */ }
    return who.email;
  }
  async unlinkProvider(provider) {
    if (provider === this.provider) throw new FamVaultError("home", "That's the account CredSafe lives in");
    if (this.vaults.some((v) => v.provider === provider && v.type === "shared")) throw new FamVaultError("in_use", `Leave the vaults stored in ${STORAGE_NAME[provider]} first`);
    this.data.links[provider] = { removed: true, updatedAt: nowMs() };
    await this.#saveData();
  }

  // ---------- contacts ----------
  myCard() {
    const m = this.me;
    return encodeCode("FVC1", { a: m.accountId, n: m.name, e: m.email, p: this.provider || "google", l: this.links, k: m.publicKey, s: m.signPublicKey, ...(this.data?.chat?.mailbox ? { m: this.data.chat.mailbox.fileId } : {}) });
  }
  async parseCard(card) {
    const c = decodeCode("FVC1", card, "CredSafe contact card");
    if (!c.a || !c.e || !c.k || !c.s) throw new FamVaultError("bad_code", "Contact card is incomplete");
    const provider = PROVIDERS[c.p] ? c.p : "google";
    const emails = {};
    for (const [p, e] of Object.entries(c.l || { [provider]: c.e })) if (PROVIDERS[p] && e) emails[p] = String(e).toLowerCase();
    return { accountId: c.a, name: c.n || c.e, email: String(c.e).toLowerCase(), provider, emails, publicKey: c.k, signPublicKey: c.s, ...(c.m ? { mailbox: String(c.m) } : {}), fingerprint: await C.accountFingerprint(c.k, c.s) };
  }
  /** The email a contact uses with `provider` (to share a file stored there), or null. */
  static emailFor(c, provider) { return c.emails?.[provider] || ((c.provider || "google") === provider ? c.email : null); }
  async addContact(card) {
    const c = await this.parseCard(card);
    if (c.accountId === this.me.accountId) throw new FamVaultError("self", "That's your own card");
    const old = this.data.contacts[c.accountId];
    if (old && !old.removed && (old.publicKey !== c.publicKey || old.signPublicKey !== c.signPublicKey)) {
      throw new FamVaultError("key_changed", `${c.name}'s keys are different from the ones you saved. Check with them in person before replacing.`);
    }
    this.data.contacts[c.accountId] = { ...c, ...(c.mailbox || old?.mailbox ? { mailbox: c.mailbox || old.mailbox } : {}), verified: old?.verified || false, addedAt: old?.addedAt || nowMs(), updatedAt: nowMs() };
    await this.#saveData();
    await this.#rebuildViews();
    return this.data.contacts[c.accountId];
  }
  async setContactVerified(accountId, verified = true) {
    const c = this.data.contacts[accountId]; if (!c) return;
    this.data.contacts[accountId] = { ...c, verified, updatedAt: nowMs() };
    await this.#saveData();
  }
  async removeContact(accountId) {
    if (this.vaults.some((v) => v.isOwner && v.members.some((m) => m.accountId === accountId))) {
      throw new FamVaultError("in_use", "Remove this person from your shared vaults first");
    }
    if (this._acc.file.recovery?.helpers.some((h) => h.accountId === accountId)) {
      throw new FamVaultError("in_use", "This person is one of your recovery helpers. Change your helpers first.");
    }
    this.data.contacts[accountId] = { accountId, removed: true, updatedAt: nowMs() };
    await this.#saveData();
  }
  get contacts() { return Object.values(this.data?.contacts || {}).filter((c) => !c.removed).sort((a, b) => a.name.localeCompare(b.name)); }

  // ---------- vault keys ----------
  async #vaultKey(file, kv = file.keyVersion) {
    const id = `${file.vaultId}:${kv}`;
    if (this.vkCache.has(id)) return this.vkCache.get(id);
    let wrapped = null;
    if (kv === file.keyVersion) wrapped = file.members.find((m) => m.accountId === this.me.accountId)?.wrappedKey;
    if (!wrapped) wrapped = await this.store.get(`vk:${id}`);
    if (!wrapped) throw new FamVaultError("no_key", "You don't have the key for this vault");
    const k = await C.aesKeyFromRaw(await C.rsaUnwrap(this.keys.privateKey, wrapped));
    this.vkCache.set(id, k);
    await this.store.set(`vk:${id}`, wrapped);
    return k;
  }
  async #vaultKeyRaw(file) {
    const wrapped = file.members.find((m) => m.accountId === this.me.accountId)?.wrappedKey;
    return C.rsaUnwrap(this.keys.privateKey, wrapped);
  }

  /** Check the owner's signature on the member list, and the owner against my saved contact. */
  async #checkMembership(f) {
    const owner = f.members.find((m) => m.role === "owner");
    if (!owner || owner.accountId !== f.owner.accountId || owner.publicKey !== f.owner.publicKey || owner.signPublicKey !== f.owner.signPublicKey) return "bad";
    if (!(await C.verify(f.owner.signPublicKey, f.membershipSig, membershipPayload(f)))) return "bad";
    if (f.owner.accountId === this.me.accountId) return f.owner.signPublicKey === this.me.signPublicKey ? "verified" : "bad";
    const c = this.data.contacts[f.owner.accountId];
    if (c && !c.removed) {
      if (c.publicKey !== f.owner.publicKey || c.signPublicKey !== f.owner.signPublicKey) return "bad";
      return c.verified ? "verified" : "known";
    }
    return "unknown";
  }

  // ---------- views ----------
  async #ensureVaultRecs() {
    const want = new Map();
    const home = this.provider || "google";
    if (this.data.personal) want.set(this.data.personal.vaultId, { fileId: this.data.personal.fileId, provider: this.data.personal.provider || home });
    for (const [vid, v] of Object.entries(this.data.sharedVaults)) if (!v.removed) want.set(vid, { fileId: v.fileId, provider: v.provider || "google" });
    for (const rec of await this.#allVaultRecs()) if (!want.has(rec.vaultId)) await this.store.del(`vault:${rec.vaultId}`);
    for (const [vaultId, { fileId, provider }] of want) {
      const rec = await this.#vaultRec(vaultId);
      if (!rec) await this.#saveVaultRec({ vaultId, fileId, provider, version: null, remote: null, pending: {}, sent: {}, status: "new" });
      else if (!rec.provider) await this.#saveVaultRec({ ...rec, provider });
    }
  }

  async #decryptRecord(file, id, r) {
    const k = await this.#vaultKey(file, r.kv);
    return C.decryptJSON(k, r.enc, itemAad(file.vaultId, id, r.kv));
  }

  #viewGen = 0;
  async #rebuildViews() {
    const gen = ++this.#viewGen; // a slower, older rebuild must not overwrite a newer one
    const vaults = [], items = [];
    for (const rec of await this.#allVaultRecs()) {
      const f = rec.remote;
      if (!f) { vaults.push({ vaultId: rec.vaultId, fileId: rec.fileId, provider: rec.provider || "google", name: "Loading…", type: "shared", status: rec.status, error: rec.error, members: [], isOwner: false, pendingCount: 0 }); continue; }
      let name = "Vault", integrity = "unknown", family = false;
      try {
        integrity = await this.#checkMembership(f);
        const k = await this.#vaultKey(f);
        const meta = await C.decryptJSON(k, f.encName, nameAad(f.vaultId, f.keyVersion));
        name = meta.name; family = f.type === "shared" && !!meta.family;
      } catch (e) { rec.status = rec.status === "lost" ? "lost" : "error"; rec.error = e.message; }
      const overlay = { ...f.items, ...rec.sent, ...rec.pending };
      for (const [id, r] of Object.entries(overlay)) {
        if (r.deleted || !r.enc) continue;
        try {
          const d = await this.#decryptRecord(f, id, r);
          items.push({ ...d, id, vaultId: f.vaultId, rev: r.rev, modifiedAt: r.modifiedAt, modifiedBy: r.modifiedBy, unsynced: !!rec.pending[id] });
        } catch { /* skip unreadable */ }
      }
      vaults.push({
        vaultId: f.vaultId, fileId: rec.fileId, provider: rec.provider || "google", type: f.type, name, family, status: rec.status, error: rec.error, integrity,
        isOwner: f.owner.accountId === this.me.accountId, owner: f.owner, keyVersion: f.keyVersion,
        members: f.members.map((m) => ({ accountId: m.accountId, name: m.name, email: m.email, role: m.role })),
        pendingCount: Object.keys(rec.pending).length, lastSync: rec.lastSync,
      });
    }
    const rank = (v) => (v.type === "personal" ? 0 : v.family ? 1 : 2);
    vaults.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
    items.sort((a, b) => (a.title || "").localeCompare(b.title || ""));
    if (gen !== this.#viewGen) return;
    this.vaults = vaults; this.items = items;
  }
  vault(vaultId) { return this.vaults.find((v) => v.vaultId === vaultId); }
  memberName(accountId) {
    if (accountId === this.me?.accountId) return "You";
    const c = this.data?.contacts[accountId];
    if (c && !c.removed) return c.name;
    for (const v of this.vaults) { const m = v.members.find((x) => x.accountId === accountId); if (m) return m.name; }
    return "Someone";
  }

  // ---------- items (work offline; synced later) ----------
  async saveItem(item) {
    const rec = await this.#vaultRec(item.vaultId);
    if (!rec?.remote) throw new FamVaultError("not_ready", "This vault hasn't finished syncing yet");
    if (rec.status === "lost") throw new FamVaultError("lost", "You no longer have access to this vault");
    const f = rec.remote;
    const id = item.id || C.newId();
    const prevView = this.items.find((i) => i.id === id && i.vaultId === item.vaultId);
    const cur = rec.pending[id] || rec.sent[id] || f.items[id];
    const { id: _a, vaultId, rev, modifiedAt, modifiedBy, unsynced, ...data } = item;
    const history = prevView && prevView.password && prevView.password !== data.password
      ? [{ password: prevView.password, changedAt: nowMs() }, ...(prevView.passwordHistory || [])].slice(0, 10)
      : (prevView?.passwordHistory || data.passwordHistory || []);
    const payload = { ...data, passwordHistory: history, createdAt: prevView?.createdAt || data.createdAt || nowMs() };
    const kv = f.keyVersion;
    const k = await this.#vaultKey(f, kv);
    const baseRev = rec.pending[id] ? rec.pending[id].baseRev : (cur?.rev || 0);
    rec.pending[id] = {
      rev: (cur?.rev || 0) + 1, baseRev, wid: C.newId(), modifiedAt: nowMs(), modifiedBy: this.me.accountId, deleted: false, kv,
      enc: await C.encryptJSON(k, payload, itemAad(vaultId, id, kv)),
    };
    await this.#saveVaultRec(rec);
    // moving between vaults = delete from the old one
    const old = this.items.find((i) => i.id === id && i.vaultId !== item.vaultId);
    if (old) await this.deleteItem(old.vaultId, id, { rebuild: false });
    await this.#rebuildViews();
    return this.items.find((i) => i.id === id && i.vaultId === vaultId);
  }

  async deleteItem(vaultId, id, { rebuild = true } = {}) {
    const rec = await this.#vaultRec(vaultId);
    const f = rec.remote;
    const cur = rec.pending[id] || rec.sent[id] || f.items[id];
    if (!cur) return;
    rec.pending[id] = { rev: (cur.rev || 0) + 1, baseRev: rec.pending[id] ? rec.pending[id].baseRev : cur.rev, wid: C.newId(),
      modifiedAt: nowMs(), modifiedBy: this.me.accountId, deleted: true, kv: f.keyVersion, enc: null };
    await this.#saveVaultRec(rec);
    if (rebuild) await this.#rebuildViews();
  }

  // ---------- sync ----------
  /** Sync account file and every vault. Safe to call often. */
  async syncAll() {
    if (!this.unlocked) return { ok: false };
    const errors = [];
    try { await this.syncAccount(); } catch (e) { errors.push(`Account: ${e.message}`); }
    await this.#ensureVaultRecs();
    this.lastConflicts = 0;
    for (const rec of await this.#allVaultRecs()) {
      try { await this.#syncVault(rec); } catch (e) { rec.status = "error"; rec.error = e.message; await this.#saveVaultRec(rec); errors.push(e.message); }
    }
    await this.#rebuildViews();
    return { ok: !errors.length, errors, conflicts: this.lastConflicts };
  }

  /**
   * Fast path, meant to run every few seconds: one call to Drive's change feed, then
   * sync only what changed (plus anything with local edits waiting). Falls back to a full
   * sync the first time.
   */
  async syncChanges() {
    if (!this.unlocked) return { ok: false };
    const home = this.provider || "google";
    const tokenKey = (p) => (p === "google" ? "changesToken" : `changesToken:${p}`);
    const recs = await this.#allVaultRecs();
    const providers = [...new Set([home, ...recs.map((r) => r.provider || "google")])];
    const tokens = {};
    for (const p of providers) tokens[p] = await this.store.get(tokenKey(p));
    if (providers.some((p) => !tokens[p])) {
      const fresh = {};
      for (const p of providers) { try { fresh[p] = await this.#driveFor(p).startPageToken(); } catch { /* not signed in there yet */ } }
      const r = await this.syncAll();
      if (r.ok) for (const [p, t] of Object.entries(fresh)) await this.store.set(tokenKey(p), t);
      return { ...r, changed: true };
    }
    const fileIds = new Set(), next = {}, feedErrors = [];
    for (const p of providers) {
      const watch = recs.filter((r) => (r.provider || "google") === p).map((r) => r.fileId);
      if (p === home) watch.push(this._acc.fileId);
      try {
        const c = await this.#driveFor(p).changes(tokens[p], watch);
        for (const id of c.fileIds) fileIds.add(id);
        next[p] = c.token;
      } catch (e) { if (p === home) throw e; feedErrors.push(e.message); }
    }
    const saveTokens = async () => { for (const [p, t] of Object.entries(next)) await this.store.set(tokenKey(p), t); };
    const due = recs.filter((r) => fileIds.has(r.fileId) || Object.keys(r.pending).length || r.status === "new");
    const accountChanged = fileIds.has(this._acc.fileId) || this._acc.dirty;
    if (!due.length && !accountChanged) { await saveTokens(); return { ok: !feedErrors.length, errors: feedErrors, changed: false, conflicts: 0 }; }
    const errors = [...feedErrors];
    this.lastConflicts = 0;
    if (accountChanged) {
      try { await this.syncAccount(); } catch (e) { errors.push(`Account: ${e.message}`); }
      await this.#ensureVaultRecs();
    }
    const todo = accountChanged ? (await this.#allVaultRecs()).filter((r) => fileIds.has(r.fileId) || Object.keys(r.pending).length || r.status === "new") : due;
    for (const rec of todo) {
      try { await this.#syncVault(rec); } catch (e) { rec.status = "error"; rec.error = e.message; await this.#saveVaultRec(rec); errors.push(e.message); }
    }
    if (errors.length === feedErrors.length) await saveTokens();
    await this.#rebuildViews();
    return { ok: !errors.length, errors, changed: true, conflicts: this.lastConflicts };
  }

  async #download(rec) {
    const { content, version } = await this.#driveFor(rec.provider).read(rec.fileId);
    const remote = validateVaultFile(JSON.parse(content));
    // anything we sent earlier that isn't there any more was overwritten by someone else: resend it
    for (const [id, s] of Object.entries(rec.sent || {})) {
      const r = remote.items[id];
      if (!(r && (r.wid === s.wid || r.rev > s.rev)) && !rec.pending[id]) rec.pending[id] = s;
    }
    rec.sent = {};
    rec.remote = remote; rec.version = version;
  }

  async #syncVault(rec) {
    for (let attempt = 0; attempt < 4; attempt++) {
      let m;
      const drive = this.#driveFor(rec.provider);
      try { m = await drive.meta(rec.fileId); }
      catch (e) {
        if (e.notFound || e.forbidden) { rec.status = "lost"; rec.error = "The owner removed this vault or your access to it"; await this.#saveVaultRec(rec); return; }
        throw e;
      }
      if (m.version !== rec.version || !rec.remote) await this.#download(rec);
      const f = rec.remote;
      if (!f.members.some((x) => x.accountId === this.me.accountId)) {
        rec.status = "lost"; rec.error = "You were removed from this vault"; await this.#saveVaultRec(rec); return;
      }
      if ((await this.#checkMembership(f)) === "bad") {
        rec.status = "error"; rec.error = "This vault's member list failed its security check. Ask the owner to look at it."; await this.#saveVaultRec(rec); return;
      }
      rec.status = "ok"; rec.error = null;
      const pendingIds = Object.keys(rec.pending);
      if (!pendingIds.length) { rec.lastSync = nowMs(); await this.#saveVaultRec(rec); return; }

      const next = clone(f);
      let changed = false;
      for (const id of pendingIds) changed = (await this.#applyPending(next, id, rec.pending[id])) || changed;
      if (!changed) { rec.pending = {}; rec.lastSync = nowMs(); await this.#saveVaultRec(rec); return; }

      // last-moment check: if someone wrote meanwhile, merge again rather than overwrite them
      const m2 = await drive.meta(rec.fileId);
      if (m2.version !== rec.version) continue;
      const r = await drive.update(rec.fileId, JSON.stringify(next));
      rec.sent = { ...rec.sent, ...Object.fromEntries(pendingIds.map((id) => [id, next.items[id] ? { ...next.items[id] } : rec.pending[id]])) };
      rec.pending = {};
      rec.remote = next; rec.version = r.version; rec.lastSync = nowMs();
      await this.#saveVaultRec(rec);
      return;
    }
    throw new FamVaultError("busy", "Vault is busy (others are editing) — will retry");
  }

  /** Merge one local change into the vault file. Returns true if the file changed. */
  async #applyPending(next, id, p0) {
    let p = { ...p0 };
    if (p.kv !== next.keyVersion) { // the owner rotated the key while we were offline
      if (!p.deleted) {
        const plain = await this.#decryptRecord(next, id, p0);
        const k = await this.#vaultKey(next);
        p.enc = await C.encryptJSON(k, plain, itemAad(next.vaultId, id, next.keyVersion));
      }
      p.kv = next.keyVersion;
    }
    const r = next.items[id];
    if (r && r.wid === p.wid) return false;
    if (!r || r.rev === (p.baseRev || 0)) { next.items[id] = stripRec(p); return true; }
    // someone else changed this item since we last saw it
    if (p.deleted) return false;                        // their edit beats our delete
    if (r.deleted) { next.items[id] = stripRec({ ...p, rev: r.rev + 1 }); return true; } // our edit beats their delete
    const mine = await this.#decryptRecord(next, id, p);
    const theirs = await this.#decryptRecord(next, id, r);
    if (sameContent(mine, theirs)) return false;
    const copyId = C.newId();
    const k = await this.#vaultKey(next);
    next.items[copyId] = {
      rev: 1, wid: C.newId(), modifiedAt: p.modifiedAt, modifiedBy: p.modifiedBy, deleted: false, kv: next.keyVersion,
      enc: await C.encryptJSON(k, { ...mine, title: `${mine.title || "Item"} (conflict copy)` }, itemAad(next.vaultId, copyId, next.keyVersion)),
    };
    this.lastConflicts++;
    return true;
  }

  // ---------- shared vaults (owner actions need to be online) ----------
  #contact(accountId) {
    const c = this.data.contacts[accountId];
    if (!c || c.removed) throw new FamVaultError("no_contact", "Add this person as a contact first");
    return c;
  }
  /** A contact as a member of a vault stored with `provider` (uses their email there). */
  #memberFor(c, provider) {
    const email = FamVault.emailFor(c, provider);
    if (!email) throw new FamVaultError("needs_link", `${c.name} ${c.provider === "local" ? "keeps CredSafe on their device only" : "signs in with " + PROVIDERS[c.provider || "google"]}. To join a vault stored in ${STORAGE_NAME[provider]}, they add a ${PROVIDERS[provider]} sign-in (Settings → Linked sign-ins) and send you their card again.`, { contact: c.accountId, provider });
    return { ...c, email };
  }

  async createSharedVault(name, memberIds = [], { family = false } = {}) {
    const provider = this.provider || "google";
    // with a family vault, everyone in the family group is included
    if (family) memberIds = [...new Set([...memberIds, ...this.familyGroup.filter((c) => this.canShareWith(c.accountId, provider)).map((c) => c.accountId)])];
    // "this device only": the vault can be made and filled now; people are added once it's in Google Drive or OneDrive
    if (provider === "local") memberIds = [];
    const members = [this.me, ...memberIds.map((id) => this.#memberFor(this.#contact(id), provider))];
    const vaultId = C.newId();
    const vkRaw = C.randomBytes(32);
    const file = await this.#newVaultFile({ vaultId, type: "shared", name, owner: this.me, members, vkRaw, signKey: this.keys.signKey, family });
    const created = await this.drive.create({
      name: `CredSafe shared vault ${vaultId.slice(0, 6)}.famvault`, mimeType: VAULT_MIME, content: JSON.stringify(file),
      writersCanShare: false, appProperties: { famvault: "vault", vaultId },
    });
    for (const m of members.slice(1)) await this.drive.share(created.id, m.email);
    await this.store.set(`vk:${vaultId}:1`, file.members[0].wrappedKey);
    await this.#saveVaultRec({ vaultId, fileId: created.id, provider, version: created.version, remote: file, pending: {}, sent: {}, status: "ok", lastSync: nowMs() });
    this.data.sharedVaults[vaultId] = { fileId: created.id, provider, updatedAt: nowMs() };
    await this.#saveData();
    await this.#rebuildViews();
    try { await this.syncAccount(); } catch { /* retried on next sync */ }
    return vaultId;
  }

  /** Owner: download fresh, change, sign, upload — retrying if a member wrote at the same time. */
  async #ownerWrite(vaultId, mutate) {
    const rec = await this.#vaultRec(vaultId);
    for (let attempt = 0; attempt < 5; attempt++) {
      await this.#download(rec);
      if (rec.remote.owner.accountId !== this.me.accountId) throw new FamVaultError("not_owner", "Only the vault owner can do this");
      const next = clone(rec.remote);
      const pendingIds = Object.keys(rec.pending);
      for (const id of pendingIds) await this.#applyPending(next, id, rec.pending[id]);
      await mutate(next);
      next.membershipSig = await C.sign(this.keys.signKey, membershipPayload(next));
      const drive = this.#driveFor(rec.provider);
      const m = await drive.meta(rec.fileId);
      if (m.version !== rec.version) continue;
      const r = await drive.update(rec.fileId, JSON.stringify(next));
      rec.pending = {}; rec.sent = {};
      rec.remote = next; rec.version = r.version; rec.lastSync = nowMs(); rec.status = "ok";
      await this.#saveVaultRec(rec);
      await this.#rebuildViews();
      return next;
    }
    throw new FamVaultError("busy", "The vault is busy, try again in a moment");
  }

  async renameVault(vaultId, name) {
    await this.#ownerWrite(vaultId, async (next) => {
      const k = await this.#vaultKey(next);
      const meta = await C.decryptJSON(k, next.encName, nameAad(vaultId, next.keyVersion));
      next.encName = await C.encryptJSON(k, { ...meta, name }, nameAad(vaultId, next.keyVersion));
    });
  }

  async addMember(vaultId, accountId) {
    const rec = await this.#vaultRec(vaultId);
    if ((rec.provider || "google") === "local") throw new FamVaultError("needs_cloud", "This vault is only on this device. To share it, move CredSafe to Google Drive or OneDrive first: Settings → Back up & sync.");
    const c = this.#memberFor(this.#contact(accountId), rec.provider || "google");
    await this.#ownerWrite(vaultId, async (next) => {
      if (next.members.some((m) => m.accountId === accountId)) return;
      const raw = await this.#vaultKeyRaw(next);
      next.members.push({ ...pubRecord(c), role: "member", wrappedKey: await C.rsaWrap(c.publicKey, raw) });
    });
    await this.#driveFor(rec.provider).share(rec.fileId, c.email);
  }
  /** Can this contact join a vault stored with `provider` right now? */
  canShareWith(accountId, provider = this.provider || "google") {
    if (provider === "local") return false;
    const c = this.data.contacts[accountId];
    return !!(c && !c.removed && FamVault.emailFor(c, provider));
  }

  // ---------- the family group and the vaults shared with it ----------
  // The family group is a list of contacts kept in the (encrypted) account data. Any number of shared
  // vaults can be "shared with the family group" (the family flag in the vault's encrypted meta).
  // The owner's devices keep those vaults' members in step with the group.
  #groupMap() {
    if (this.data.familyGroup) return this.data.familyGroup.members || {};
    // before 0.1.12 there was no group: start it from the people in the family vaults I own
    const m = {};
    for (const v of this.vaults) if (v.family && v.isOwner) for (const x of v.members) if (x.accountId !== this.me.accountId) m[x.accountId] = { updatedAt: 0 };
    return m;
  }
  /** Contacts in the family group. */
  get familyGroup() {
    const m = this.#groupMap();
    return this.contacts.filter((c) => m[c.accountId] && !m[c.accountId].removed);
  }
  inFamilyGroup(accountId) { return this.familyGroup.some((c) => c.accountId === accountId); }
  /** Vaults shared with the family group (any owner). */
  get familyVaults() { return this.vaults.filter((v) => v.family && v.status !== "lost"); }
  /** The family vault to suggest first: one I own, else the oldest I'm in. */
  get familyVault() {
    const fam = this.familyVaults;
    return fam.find((v) => v.isOwner) || fam[0] || null;
  }
  /** Contacts that could be added to a vault stored where this account lives. */
  familyCandidates(provider = this.provider || "google") {
    return this.contacts.filter((c) => this.canShareWith(c.accountId, provider));
  }
  /** Family-group people missing from family vaults I own: [{vaultId, contacts}] (only those who can be added). */
  familyGaps() {
    const out = [];
    for (const v of this.familyVaults) {
      if (!v.isOwner || v.provider === "local") continue;
      const missing = this.familyGroup.filter((c) => this.canShareWith(c.accountId, v.provider) && !v.members.some((m) => m.accountId === c.accountId));
      if (missing.length) out.push({ vaultId: v.vaultId, contacts: missing });
    }
    return out;
  }
  /** Old name: people missing from my first family vault. */
  familyMissing() { return this.familyGaps().find((g) => g.vaultId === this.familyVault?.vaultId)?.contacts || []; }

  /** Put contacts in (or take them out of) the family group. Adding also gives them every family vault I own; removing takes them out of those. */
  async setFamilyGroup(accountIds, inGroup = true) {
    const t = nowMs();
    const members = { ...this.#groupMap() };
    for (const id of accountIds) { this.#contact(id); members[id] = inGroup ? { updatedAt: t } : { removed: true, updatedAt: t }; }
    this.data.familyGroup = { members };
    await this.#saveData();
    const changed = [];
    for (const v of this.familyVaults) {
      if (!v.isOwner || v.provider === "local") continue;
      for (const id of accountIds) {
        const has = v.members.some((m) => m.accountId === id);
        if (inGroup && !has && this.canShareWith(id, v.provider)) { await this.addMember(v.vaultId, id); changed.push(v.vaultId); }
        if (!inGroup && has) { await this.removeMember(v.vaultId, id); changed.push(v.vaultId); }
      }
    }
    try { await this.syncAccount(); } catch { /* retried on next sync */ }
    await this.#rebuildViews();
    return [...new Set(changed)];
  }
  /** Add family-group people missing from the family vaults I own. Returns the vaultIds changed. */
  async syncFamilyAccess() {
    const changed = [];
    for (const g of this.familyGaps()) { for (const c of g.contacts) await this.addMember(g.vaultId, c.accountId); changed.push(g.vaultId); }
    return changed;
  }
  /** Share a vault I own with the family group (adds everyone in it), or stop (people stay until removed). */
  async setVaultFamily(vaultId, on) {
    await this.#ownerWrite(vaultId, async (next) => {
      const k = await this.#vaultKey(next);
      const meta = await C.decryptJSON(k, next.encName, nameAad(vaultId, next.keyVersion));
      const nm = { ...meta }; if (on) nm.family = true; else delete nm.family;
      next.encName = await C.encryptJSON(k, nm, nameAad(vaultId, next.keyVersion));
    });
    if (on) await this.syncFamilyAccess();
  }
  /** Create a vault shared with the family group (old name kept for the "Family" vault). */
  async createFamilyVault(memberIds = null, name = "Family") {
    if (memberIds?.length) await this.setFamilyGroup(memberIds, true);
    return this.createSharedVault(name, [], { family: true });
  }
  /** Move items to another vault (e.g. Personal → Family to share them, or back to make them private). */
  async moveItems(refs, toVaultId) {
    const to = this.vault(toVaultId);
    if (!to) throw new FamVaultError("no_vault", "That vault isn't available");
    if (to.status === "lost") throw new FamVaultError("lost", "You no longer have access to that vault");
    let moved = 0;
    for (const { id, vaultId } of refs) {
      if (vaultId === toVaultId) continue;
      const it = this.items.find((i) => i.id === id && i.vaultId === vaultId);
      if (!it) continue;
      await this.saveItem({ ...it, vaultId: toVaultId });
      moved++;
    }
    return moved;
  }

  /** Remove a member: revoke their Drive access, then switch the vault to a new key. */
  async removeMember(vaultId, accountId) {
    if (accountId === this.me.accountId) throw new FamVaultError("self", "You own this vault. Delete it instead.");
    const rec = await this.#vaultRec(vaultId);
    const member = rec.remote.members.find((m) => m.accountId === accountId);
    if (!member) return;
    await this.#driveFor(rec.provider).unshare(rec.fileId, member.email);
    await this.#rotate(vaultId, (members) => members.filter((m) => m.accountId !== accountId));
  }

  async #rotate(vaultId, filterMembers) {
    await this.#ownerWrite(vaultId, async (next) => {
      const oldKv = next.keyVersion;
      const oldKey = await this.#vaultKey(next, oldKv);
      const newRaw = C.randomBytes(32);
      const newKey = await C.aesKeyFromRaw(newRaw);
      const kv = oldKv + 1;
      const meta = await C.decryptJSON(oldKey, next.encName, nameAad(vaultId, oldKv));
      const items = {};
      for (const [id, r] of Object.entries(next.items)) {
        if (r.deleted || !r.enc) { items[id] = { ...r, kv, enc: null }; continue; }
        const plain = await this.#decryptRecord(next, id, r);
        items[id] = { ...r, kv, enc: await C.encryptJSON(newKey, plain, itemAad(vaultId, id, kv)) };
      }
      next.members = await Promise.all(filterMembers(next.members).map(async (m) => ({ ...m, wrappedKey: await C.rsaWrap(m.publicKey, newRaw) })));
      next.keyVersion = kv;
      next.encName = await C.encryptJSON(newKey, meta, nameAad(vaultId, kv));
      next.items = items;
      const mine = next.members.find((m) => m.accountId === this.me.accountId).wrappedKey;
      await this.store.set(`vk:${vaultId}:${kv}`, mine);
      this.vkCache.set(`${vaultId}:${kv}`, newKey);
    });
  }

  async deleteVault(vaultId) {
    const rec = await this.#vaultRec(vaultId);
    if (rec.remote?.type === "personal") throw new FamVaultError("personal", "Your personal vault can't be deleted");
    if (rec.remote && rec.remote.owner.accountId !== this.me.accountId) throw new FamVaultError("not_owner", "Only the owner can delete a vault. You can leave it instead.");
    try { await this.#driveFor(rec.provider).remove(rec.fileId); } catch (e) { if (!e.notFound) throw e; }
    await this.#forgetVault(vaultId);
  }

  async leaveVault(vaultId) {
    const rec = await this.#vaultRec(vaultId);
    if (rec?.remote?.owner.accountId === this.me.accountId) throw new FamVaultError("owner", "You own this vault. Delete it instead.");
    await this.#forgetVault(vaultId);
  }

  async #forgetVault(vaultId) {
    await this.store.del(`vault:${vaultId}`);
    for (const k of await this.store.keys(`vk:${vaultId}:`)) await this.store.del(k);
    this.data.sharedVaults[vaultId] = { removed: true, updatedAt: nowMs() };
    await this.#saveData();
    await this.#rebuildViews();
    try { await this.syncAccount(); } catch { /* later */ }
  }

  /** Keep a copy of a vault you lost access to, as a new vault you own. */
  async keepCopy(vaultId) {
    const items = this.items.filter((i) => i.vaultId === vaultId);
    const name = this.vault(vaultId)?.name || "Recovered vault";
    const newId = await this.createSharedVault(`${name} (copy)`, []);
    for (const it of items) await this.saveItem({ ...it, id: undefined, vaultId: newId });
    await this.#forgetVault(vaultId);
    return newId;
  }

  /** Invite code for one vault, or several of mine stored in the same place (e.g. all family vaults). */
  inviteCode(vaultIds) {
    const vs = (Array.isArray(vaultIds) ? vaultIds : [vaultIds]).map((id) => this.vault(id)).filter(Boolean);
    if (!vs.length) throw new FamVaultError("no_vault", "No vault to share");
    if (vs.some((v) => v.provider === "local")) throw new FamVaultError("needs_cloud", "This vault is only on this device. Move CredSafe to Google Drive or OneDrive first: Settings → Back up & sync.");
    const p = vs[0].provider || "google";
    const same = vs.filter((v) => (v.provider || "google") === p);
    if (same.length === 1) return encodeCode("FVI1", { f: same[0].fileId, v: same[0].vaultId, o: this.me.name, p });
    return encodeCode("FVI1", { vs: same.map((v) => [v.fileId, v.vaultId]), o: this.me.name, p });
  }
  /** One code for all the family vaults I own (in my storage). */
  familyInviteCode() {
    const ids = this.familyVaults.filter((v) => v.isOwner && v.provider === (this.provider || "google")).map((v) => v.vaultId);
    return ids.length ? this.inviteCode(ids) : null;
  }
  parseInvite(code) {
    const i = decodeCode("FVI1", code, "vault invite code");
    const vaults = Array.isArray(i.vs) ? i.vs.map(([f, v]) => ({ fileId: f, vaultId: v })) : [{ fileId: i.f, vaultId: i.v }];
    return { fileId: vaults[0].fileId, vaultId: vaults[0].vaultId, vaults, ownerName: i.o, provider: PROVIDERS[i.p] ? i.p : "google" };
  }

  /** After the member opened the shared file (Drive file picker or invite code). */
  async joinSharedVault(fileId, provider = "google") {
    if (provider !== this.provider && !this.links[provider]) {
      throw new FamVaultError("needs_link", `This vault is stored in ${STORAGE_NAME[provider]}. Add a ${PROVIDERS[provider]} sign-in first.`, { provider });
    }
    let content;
    try { ({ content } = await this.#driveFor(provider).read(fileId)); }
    catch (e) { if (e.notFound || e.forbidden) throw new FamVaultError("no_access", "You can't open that vault. Ask the owner to add you first."); throw e; }
    const f = validateVaultFile(JSON.parse(content));
    if (!f.members.some((m) => m.accountId === this.me.accountId)) throw new FamVaultError("not_member", "You're not a member of this vault yet. Ask the owner to add you.");
    this.data.sharedVaults[f.vaultId] = { fileId, provider, updatedAt: nowMs() };
    await this.#saveData();
    await this.#ensureVaultRecs();
    await this.syncAll();
    return f.vaultId;
  }

  // ---------- account recovery with family helpers ----------
  get recovery() { return this._acc?.file.recovery || null; }

  /** Split a recovery key between helpers: any `threshold` of them can help you back in. */
  async setupRecovery(helperIds, threshold) {
    const helpers = helperIds.map((id) => this.#contact(id));
    if (!helpers.length) throw new FamVaultError("helpers", "Pick at least one helper");
    if (threshold < 1 || threshold > helpers.length) throw new FamVaultError("threshold", "Bad number of helpers needed");
    const f = this._acc.file;
    const rk = C.randomBytes(32);
    const shares = C.shamirSplit(rk, helpers.length, threshold);
    f.recovery = {
      threshold,
      sealedKeys: await C.sealBundle(await C.aesKeyFromRaw(rk), this.keys.bundle, `recovery:${f.accountId}`),
      helpers: await Promise.all(helpers.map(async (h, i) => ({
        accountId: h.accountId, name: h.name, fingerprint: h.fingerprint, wrappedShare: await C.rsaWrap(h.publicKey, shares[i]),
      }))),
    };
    f.recoveryUpdatedAt = nowMs();
    this._acc.dirty = true;
    await this.#saveAccount(this._acc);
    await this.syncAccount();
  }
  async disableRecovery() {
    const f = this._acc.file;
    f.recovery = null; f.recoveryUpdatedAt = nowMs();
    this._acc.dirty = true;
    await this.#saveAccount(this._acc);
    await this.syncAccount();
  }

  /** Forgot password (signed in to Google on this device): make one request code per helper. */
  async startRecovery({ email } = {}) {
    let remote;
    if (email && this.drives.credsafe && (this.provider === "credsafe" || !this.provider)) {
      remote = { fileId: null, version: null, file: await this.drives.credsafe.recoveryFile(email), partial: true };
      this.provider = "credsafe";
    } else remote = await this.findRemoteAccount();
    if (!remote) throw new FamVaultError("no_account", `No CredSafe account found in this ${STORAGE_NAME[this.provider || "google"]}`);
    const rec = remote.file.recovery;
    if (!rec) throw new FamVaultError("no_recovery", "Family recovery wasn't set up for this account");
    const eph = await C.newEphemeral();
    this.recoverySession = { eph, remote, shares: new Map() };
    return {
      threshold: rec.threshold,
      requests: rec.helpers.map((h) => ({
        helper: { accountId: h.accountId, name: h.name, fingerprint: h.fingerprint },
        code: encodeCode("FVQ1", { a: remote.file.accountId, n: remote.file.name, h: h.accountId, w: h.wrappedShare, e: eph.publicRaw }),
      })),
    };
  }

  /** Helper side: read a request, return the reply code. */
  async describeRecoveryRequest(code) {
    const q = decodeCode("FVQ1", code, "recovery request");
    if (q.h !== this.me.accountId) throw new FamVaultError("not_you", "This request is meant for a different helper");
    const c = this.data.contacts[q.a];
    return { accountId: q.a, name: c && !c.removed ? c.name : q.n, isContact: !!(c && !c.removed) };
  }
  async answerRecoveryRequest(code) {
    const q = decodeCode("FVQ1", code, "recovery request");
    if (q.h !== this.me.accountId) throw new FamVaultError("not_you", "This request is meant for a different helper");
    const share = await C.rsaUnwrap(this.keys.privateKey, q.w);
    const sealed = await C.sealToPeer(q.e, share, `famvault-recovery:${q.a}`);
    share.fill(0);
    return encodeCode("FVS1", { a: q.a, h: q.h, ...sealed });
  }

  /** Requester side: add a helper's reply. Returns how many more are needed. */
  async addRecoveryAnswer(code) {
    const s = this.recoverySession;
    if (!s) throw new FamVaultError("no_session", "Start recovery first");
    const r = decodeCode("FVS1", code, "recovery reply");
    if (r.a !== s.remote.file.accountId) throw new FamVaultError("wrong", "This reply is for someone else's recovery");
    let share;
    try { share = await C.openFromPeer(s.eph.privateKey, r, `famvault-recovery:${r.a}`); }
    catch { throw new FamVaultError("stale", "This reply doesn't match the current request. Ask the helper to scan your new request."); }
    s.shares.set(r.h, share);
    return Math.max(0, s.remote.file.recovery.threshold - s.shares.size);
  }

  /** With enough replies: unlock, then set a new master password and a new Secret Key. */
  async finishRecovery(newPassword) {
    const s = this.recoverySession;
    const f = clone(s.remote.file);
    if (s.shares.size < f.recovery.threshold) throw new FamVaultError("need_more", "More helpers need to answer");
    const rk = C.shamirCombine([...s.shares.values()].slice(0, f.recovery.threshold));
    let keys;
    try { keys = await C.openBundle(await C.aesKeyFromRaw(rk), f.recovery.sealedKeys, `recovery:${f.accountId}`); }
    catch { throw new FamVaultError("bad_shares", "The helpers' answers didn't unlock the account"); }
    if (s.remote.partial) {
      // CredSafe Cloud: prove we hold the account's key to sign in, then fetch the whole account file
      const d = this.drives.credsafe;
      await d.loginWithKey(f.email, (t) => C.sign(keys.signKey, t));
      await this.connect("credsafe");
      const full = await this.findRemoteAccount();
      s.remote = full;
      Object.assign(f, clone(full.file));
    }
    const secretKey = C.generateSecretKey();
    const salt = C.newAccountSalt();
    const { encKey, authKey } = await C.deriveAccountKeys({ password: newPassword, secretKey, email: f.email, salt });
    if ((f.provider || this.provider) === "credsafe") await this.#cloudAuthUpdate(salt, authKey, keys);
    f.kdf = { salt, iterations: C.KDF_ITERATIONS };
    f.sealedKeys = await C.sealBundle(encKey, keys.bundle, `keys:${f.accountId}`);
    f.keysUpdatedAt = nowMs();
    this._acc = { fileId: s.remote.fileId, version: s.remote.version, file: f, dirty: true };
    await this.#saveAccount(this._acc);
    await this.#setDevice({ email: f.email, provider: f.provider || "google", secretKey, deviceId: (await this.#device()).deviceId || C.newId() });
    this.recoverySession = null;
    await this.#openWithKeys(keys, encKey);
    // the old shares have been used: deal fresh ones to the same helpers
    const helperIds = f.recovery.helpers.map((h) => h.accountId).filter((id) => this.data.contacts[id] && !this.data.contacts[id].removed);
    if (helperIds.length >= f.recovery.threshold) await this.setupRecovery(helperIds, f.recovery.threshold);
    else await this.syncAccount();
    return { secretKey };
  }

  // ---------- move a "this device only" account to the cloud ----------
  /**
   * Copies an account that lives only on this device to Google Drive or OneDrive (already signed in
   * there), so it's backed up and can sync to other devices and share. Same account, keys, contacts
   * and Secret Key; the master password is needed because the key lock is tied to the account's email.
   */
  async moveToProvider(provider, password) {
    if (this.provider !== "local") throw new FamVaultError("not_local", "This CredSafe is already stored in " + STORAGE_NAME[this.provider]);
    if (!CLOUD.includes(provider)) throw new FamVaultError("bad_provider", "Choose Google Drive or OneDrive");
    const drive = this.#driveFor(provider);
    const who = await drive.whoami();
    if (await drive.findAppData(ACCOUNT_FILE)) throw new FamVaultError("exists", `${who.email} already has a CredSafe account in ${STORAGE_NAME[provider]}. Use another ${PROVIDERS[provider]} account.`);
    const f = this._acc.file;
    const sk = (await this.#device()).secretKey;
    const old = await C.deriveAccountKeys({ password, secretKey: sk, email: f.email, salt: f.kdf.salt, iterations: f.kdf.iterations });
    try { await C.openBundle(old.encKey, f.sealedKeys, `keys:${f.accountId}`); }
    catch { throw new FamVaultError("wrong_password", "Wrong master password"); }

    if (provider === "credsafe" && this.data.cloud && !drive.hasSession()) await this.#cloudLogin(this.data.cloud.email, password, sk);
    if (typeof drive.register === "function" && !drive.hasSession()) {
      // CredSafe Cloud: make the server account first (its sign-in check comes from the new key derivation below)
      const s0 = C.newAccountSalt();
      const d0 = await C.deriveAccountKeys({ password, secretKey: sk, email: who.email, salt: s0 });
      await drive.register({ email: who.email, name: f.name, salt: s0, iterations: C.KDF_ITERATIONS, authKey: d0.authKey, publicKey: f.publicKey, signPublicKey: f.signPublicKey });
      this._moveSalt = { salt: s0, encKey: d0.encKey, authKey: d0.authKey };
    }
    await this.syncAll(); // everything saved into the local files first
    const local = this.drives.local;
    const prec = await this.#vaultRec(this.data.personal.vaultId);
    const { content } = await local.read(prec.fileId);
    const pv = await drive.create({ name: PERSONAL_FILE, appData: true, content });

    const t = nowMs();
    const ms = this._moveSalt; this._moveSalt = null;
    const salt = ms?.salt || C.newAccountSalt();
    const { encKey, authKey: newAuth } = ms || await C.deriveAccountKeys({ password, secretKey: sk, email: who.email, salt });
    if (provider === "credsafe" && !ms) await this.#cloudAuthUpdate(salt, newAuth); // already had a sign-in: same check as the account now
    if (this.data.cloud || provider === "credsafe") {
      try { await this.drives.credsafe.setStorage(provider === "credsafe" ? "cloud" : provider, provider === "credsafe" ? null : who.email); } catch { /* told next time */ }
      if (provider === "credsafe") this.data.cloud = { email: who.email, updatedAt: nowMs() };
    }
    this.data.personal = { ...this.data.personal, fileId: pv.id, provider };
    this.data.links = { ...this.data.links, local: { removed: true, updatedAt: t }, [provider]: { email: who.email, updatedAt: t } };
    const nf = { ...f, email: who.email, provider, kdf: { salt, iterations: C.KDF_ITERATIONS },
      sealedKeys: await C.sealBundle(encKey, this.keys.bundle, `keys:${f.accountId}`), keysUpdatedAt: t,
      data: await C.encryptJSON(this.adk, this.data, `data:${f.accountId}`) };
    const af = await drive.create({ name: ACCOUNT_FILE, appData: true, content: JSON.stringify(nf) });

    const oldFiles = [prec.fileId, this._acc.fileId];
    // shared vaults made while on this device only: move them too (still just me in them)
    for (const [vid, sv] of Object.entries(this.data.sharedVaults)) {
      if (sv.removed || (sv.provider || "google") !== "local") continue;
      const rec = await this.#vaultRec(vid);
      const vf = JSON.parse((await local.read(rec.fileId)).content);
      vf.owner = { ...vf.owner, email: who.email };
      vf.members = vf.members.map((m) => (m.accountId === f.accountId ? { ...m, email: who.email } : m));
      vf.membershipSig = await C.sign(this.keys.signKey, membershipPayload(vf));
      const created = await drive.create({ name: `CredSafe shared vault ${vid.slice(0, 6)}.famvault`, mimeType: VAULT_MIME, content: JSON.stringify(vf),
        writersCanShare: false, appProperties: { famvault: "vault", vaultId: vid } });
      this.data.sharedVaults[vid] = { fileId: created.id, provider, updatedAt: t };
      await this.#saveVaultRec({ ...rec, fileId: created.id, provider, version: created.version, remote: vf, pending: {}, sent: {}, status: "ok", lastSync: t });
      oldFiles.push(rec.fileId);
    }
    if (oldFiles.length > 2) nf.data = await C.encryptJSON(this.adk, this.data, `data:${f.accountId}`);
    this._acc = { fileId: af.id, version: af.version, file: nf, dirty: oldFiles.length > 2 };
    await this.#bioRestamp(nf);
    await this.#saveAccount(this._acc);
    await this.#saveVaultRec({ ...prec, fileId: pv.id, provider, version: pv.version, remote: JSON.parse(content), pending: {}, sent: {}, status: "ok", lastSync: t });
    await this.#setDevice({ email: who.email, provider });
    await this.store.del("changesToken:local");
    this.provider = provider; this.who = { ...who, provider }; this.encKey = encKey;
    for (const id of oldFiles) { try { await local.remove(id); } catch { /* already gone */ } }
    await this.#rebuildViews();
    return who.email;
  }

  // ---------- backup file (phone / computer) ----------
  // An encrypted copy of everything needed to bring the account back without Google or Microsoft:
  // the account file (keys sealed with master password + Secret Key) and every vault file, with
  // edits not yet uploaded folded in. Like Drive, it holds only ciphertext plus names, emails and
  // public keys. The Secret Key is NOT in it: restoring needs the Emergency Kit and the password.
  static BACKUP_FORMAT = "credsafe-backup-1";

  async exportBackup() {
    if (!this.unlocked) throw new FamVaultError("locked", "Unlock first");
    const vaults = [];
    for (const rec of await this.#allVaultRecs()) {
      if (!rec.remote || rec.status === "lost") continue;
      const next = clone(rec.remote);
      for (const [id, p] of Object.entries({ ...rec.sent, ...rec.pending })) {
        try { await this.#applyPending(next, id, p); } catch { /* keep the last synced copy of that item */ }
      }
      vaults.push({ vaultId: rec.vaultId, type: next.type, provider: rec.provider || "google", fileId: rec.fileId, file: next });
    }
    const keys = {};
    for (const k of await this.store.keys("vk:")) keys[k.slice(3)] = await this.store.get(k);
    const f = this._acc.file;
    return JSON.stringify({ format: FamVault.BACKUP_FORMAT, createdAt: nowMs(), app: "CredSafe",
      accountId: f.accountId, name: f.name, email: f.email, provider: this.provider || f.provider || "google",
      itemCount: this.items.length, account: f, vaults, keys });
  }

  /** Read a backup file's cover (no secrets needed): {name, email, createdAt, itemCount, vaultCount}. */
  static readBackup(text) {
    let b;
    try { b = typeof text === "string" ? JSON.parse(text) : text; } catch { throw new FamVaultError("bad_backup", "This isn't a CredSafe backup file"); }
    if (b?.format !== FamVault.BACKUP_FORMAT || b.account?.format !== ACCOUNT_FORMAT || !Array.isArray(b.vaults)) throw new FamVaultError("bad_backup", "This isn't a CredSafe backup file");
    return { name: b.name, email: b.email, provider: b.provider, createdAt: b.createdAt, itemCount: b.itemCount, vaultCount: b.vaults.length, backup: b };
  }

  /**
   * Restore a backup on a device with no CredSafe yet. It comes back as a "this device only" account
   * (same keys, items, passkeys, contacts and Secret Key); Settings → Back up & sync moves it to
   * Google Drive or OneDrive again. Shared vaults come back as they were at backup time and
   * reconnect when their storage is signed in.
   */
  async restoreBackup(text, { password, secretKey }) {
    const { backup: b } = FamVault.readBackup(text);
    if (await this.localAccount()) throw new FamVaultError("exists", "CredSafe is already set up on this device. Remove it from this device first (Settings) to restore a backup.");
    const f = clone(b.account);
    const sk = (secretKey || "").trim().toUpperCase();
    if (!sk) throw new FamVaultError("need_secret_key", "Enter your Secret Key from your Emergency Kit");
    const { encKey } = await C.deriveAccountKeys({ password, secretKey: sk, email: f.email, salt: f.kdf.salt, iterations: f.kdf.iterations });
    let keys;
    try { keys = await C.openBundle(encKey, f.sealedKeys, `keys:${f.accountId}`); }
    catch { throw new FamVaultError("wrong_password", "Wrong master password or Secret Key"); }
    const adk = await C.aesKeyFromRaw(await C.rsaUnwrap(keys.privateKey, f.wrappedDataKey));
    const data = await C.decryptJSON(adk, f.data, `data:${f.accountId}`);

    const local = this.drives.local;
    if (!local) throw new FamVaultError("no_local", "This app can't keep a vault on the device");
    await this.store.set("ld:identity", { email: f.email, name: f.name || "" });
    const t = nowMs();
    for (const [k, w] of Object.entries(b.keys || {})) await this.store.set(`vk:${k}`, w);
    for (const v of b.vaults) {
      if (v.type === "personal") {
        const pv = await local.create({ name: PERSONAL_FILE, appData: true, content: JSON.stringify(v.file) });
        data.personal = { ...(data.personal || {}), vaultId: v.vaultId, fileId: pv.id, provider: "local" };
        await this.#saveVaultRec({ vaultId: v.vaultId, fileId: pv.id, provider: "local", version: pv.version, remote: v.file, pending: {}, sent: {}, status: "ok", lastSync: t });
      } else {
        // shared: keep the backed-up copy until its Google Drive / OneDrive is connected again
        await this.#saveVaultRec({ vaultId: v.vaultId, fileId: v.fileId, provider: v.provider, version: null, remote: v.file, pending: {}, sent: {}, status: "ok", lastSync: t, restored: true });
      }
    }
    data.links = { ...(data.links || {}), local: { email: f.email, updatedAt: t } };
    const nf = { ...f, provider: "local", data: await C.encryptJSON(adk, data, `data:${f.accountId}`) };
    const af = await local.create({ name: ACCOUNT_FILE, appData: true, content: JSON.stringify(nf) });
    this._acc = { fileId: af.id, version: af.version, file: nf, dirty: false };
    await this.#saveAccount(this._acc);
    await this.#setDevice({ email: f.email, provider: "local", secretKey: sk, deviceId: C.newId() });
    this.provider = "local";
    this.who = { email: f.email, name: f.name || "", provider: "local" };
    await this.#openWithKeys(keys, encKey);
    return this.me;
  }

  // ---------- master password ----------
  async #cloudAuthUpdate(salt, authKey, keys = this.keys) {
    await this.drives.credsafe.updateAuth({ salt, iterations: C.KDF_ITERATIONS, authKey, sign: (t) => C.sign(keys.signKey, t), canonical: C.canonical });
  }

  async changePassword({ oldPassword, newPassword }) {
    const f = this._acc.file;
    const sk = (await this.#device()).secretKey;
    const old = await C.deriveAccountKeys({ password: oldPassword, secretKey: sk, email: f.email, salt: f.kdf.salt, iterations: f.kdf.iterations });
    try { await C.openBundle(old.encKey, f.sealedKeys, `keys:${f.accountId}`); }
    catch { throw new FamVaultError("wrong_password", "Current master password is wrong"); }
    const salt = C.newAccountSalt();
    const { encKey, authKey } = await C.deriveAccountKeys({ password: newPassword, secretKey: sk, email: f.email, salt });
    if (this.provider === "credsafe") await this.#cloudAuthUpdate(salt, authKey);
    else if (this.data.cloud && this.drives.credsafe) {
      // the CredSafe Cloud sign-in uses the new password too (needs the internet)
      const d = this.drives.credsafe, ce = this.data.cloud.email;
      if (!d.hasSession()) await this.#cloudLogin(ce, oldPassword, sk);
      const cs = C.newAccountSalt();
      const cd = await C.deriveAccountKeys({ password: newPassword, secretKey: sk, email: ce, salt: cs });
      await this.#cloudAuthUpdate(cs, cd.authKey);
    }
    f.kdf = { salt, iterations: C.KDF_ITERATIONS };
    f.sealedKeys = await C.sealBundle(encKey, this.keys.bundle, `keys:${f.accountId}`);
    f.keysUpdatedAt = nowMs();
    this.encKey = encKey;
    this._acc.dirty = true;
    await this.#bioRestamp(f);
    await this.#saveAccount(this._acc);
    await this.syncAccount();
  }

  // ---------- import / export ----------
  exportPlain() {
    return this.items.map((i) => ({ vault: this.vault(i.vaultId)?.name, title: i.title, username: i.username, password: i.password, url: i.url, notes: i.notes, totp: i.totp }));
  }
  async exportEncrypted(exportPassword) {
    const salt = C.randomBytes(16);
    const base = await globalThis.crypto.subtle.importKey("raw", new TextEncoder().encode(exportPassword), "PBKDF2", false, ["deriveKey"]);
    const key = await globalThis.crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: C.KDF_ITERATIONS, hash: "SHA-256" }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const data = await C.encryptJSON(key, { exportedAt: new Date().toISOString(), items: this.exportPlain() }, "famvault-export");
    return JSON.stringify({ format: "famvault-export-1", kdf: "PBKDF2-SHA256", iterations: C.KDF_ITERATIONS, salt: C.b64(salt), data });
  }
  async importCsv(text, vaultId) {
    const { readImport } = await import("./importers.js");
    const r = await readImport({ name: "import.csv", bytes: new TextEncoder().encode(text) });
    const res = await this.importItems(r.items, vaultId);
    return res.added + res.updated;
  }

  /**
   * Bring in items read by importers.js. Importing the same export again later is a re-sync:
   * an item already imported (same source app + id, or same website + username for CSV files)
   * is updated if it changed, not added twice. Password changes keep the old one in history.
   * With {dryRun: true} nothing is saved; the counts say what would happen.
   */
  async importItems(items, vaultId, { dryRun = false } = {}) {
    const rec = await this.#vaultRec(vaultId);
    if (!rec?.remote) throw new FamVaultError("not_ready", "This vault hasn't finished syncing yet");
    const existing = this.items.filter((i) => i.vaultId === vaultId);
    const bySource = new Map(), byLogin = new Map(), byCard = new Map(), byNote = new Map();
    for (const e of existing) {
      if (e.source?.app && e.source?.id) bySource.set(`${e.source.app}:${e.source.id}`, e);
      if ((e.type || "login") === "login") byLogin.set(`${hostOf(e.url)}|${(e.username || "").toLowerCase()}|${e.url || e.username ? "" : e.title}`, e);
      if (e.type === "card" && e.cardNumber) byCard.set(e.cardNumber.slice(-4) + "|" + (e.cardholder || "").toLowerCase(), e);
      if (e.type === "note") byNote.set((e.title || "").toLowerCase(), e);
    }
    const out = { added: 0, updated: 0, unchanged: 0, passkeys: 0, changes: [] };
    const SAME = ["type", "title", "url", "username", "password", "totp", "notes", "cardholder", "cardNumber", "expiry", "cvv", "pin"];
    for (const raw of items) {
      const it = { ...raw, passkeys: raw.passkeys || [], fields: raw.fields || [] };
      out.passkeys += it.passkeys.length;
      const match = (it.source?.id && bySource.get(`${it.source.app}:${it.source.id}`))
        || (it.type === "login" && byLogin.get(`${hostOf(it.url)}|${(it.username || "").toLowerCase()}|${it.url || it.username ? "" : it.title}`))
        || (it.type === "card" && it.cardNumber && byCard.get(it.cardNumber.slice(-4) + "|" + (it.cardholder || "").toLowerCase()))
        || (it.type === "note" && !it.source?.id && byNote.get((it.title || "").toLowerCase()))
        || null;
      if (!match) {
        out.added++; out.changes.push({ action: "add", title: it.title });
        if (!dryRun) await this.saveItem({ ...it, vaultId, source: { ...it.source, importedAt: nowMs() } });
        continue;
      }
      // merge passkeys by credential id; keep FamVault-only things (favorite you set, history)
      const pk = new Map((match.passkeys || []).map((p) => [p.credentialId, p]));
      for (const p of it.passkeys) pk.set(p.credentialId, { ...pk.get(p.credentialId), ...p });
      const next = { ...match };
      // Same app as last time: take its values. A different app (e.g. Google's copy of a login that
      // came from 1Password): keep the name and notes you have, fill gaps, take a changed password.
      const sameApp = !match.source?.app || match.source.app === it.source?.app;
      const KEYS = sameApp ? SAME : SAME.filter((k) => !["type", "title", "notes", "url"].includes(k));
      for (const k of KEYS) if (it[k] !== undefined && it[k] !== "" && it[k] !== match[k] && (sameApp || k === "password" || !match[k])) next[k] = it[k];
      next.passkeys = [...pk.values()];
      if (it.fields.length) next.fields = sameApp ? it.fields : [...(match.fields || []), ...it.fields.filter((f) => !(match.fields || []).some((m) => m.label === f.label && m.value === f.value))];
      if (it.urls?.length && sameApp) next.urls = it.urls;
      const changed = SAME.some((k) => next[k] !== match[k]) || C.canonical(next.passkeys || []) !== C.canonical(match.passkeys || []) || C.canonical(next.fields || []) !== C.canonical(match.fields || []);
      if (!changed) { out.unchanged++; continue; }
      out.updated++; out.changes.push({ action: "update", title: it.title, password: next.password !== match.password });
      if (!dryRun) await this.saveItem({ ...next, source: sameApp ? { ...(match.source || it.source), app: it.source?.app || match.source?.app, id: it.source?.id || match.source?.id, importedAt: nowMs() } : { ...match.source, importedAt: nowMs() } });
    }
    return out;
  }
}

export { parseCsv };

export function siteMatches(savedUrl, pageUrl) {
  try {
    const norm = (u) => new URL(/^[a-z]+:\/\//i.test(u) ? u : "https://" + u).hostname.replace(/^www\./, "").toLowerCase();
    const a = norm(savedUrl), b = norm(pageUrl);
    return a === b || b.endsWith("." + a);
  } catch { return false; }
}

/** Simple in-memory store (tests); the browser uses IndexedDB (store-idb.js). */
export class MemoryStore {
  constructor() { this.m = new Map(); }
  async get(k) { const v = this.m.get(k); return v === undefined ? undefined : structuredClone(v); }
  async set(k, v) { this.m.set(k, structuredClone(v)); } // like IndexedDB: keeps bytes (chat media) as bytes
  async del(k) { this.m.delete(k); }
  async keys(prefix = "") { return [...this.m.keys()].filter((k) => k.startsWith(prefix)); }
}
