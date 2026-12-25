// FamVault core — serverless, local-first family password manager.
//
// Every device keeps a full encrypted copy. Sync goes through each person's own
// Google Drive: a private app folder holds their account file and personal vault;
// shared vaults are single encrypted files in the OWNER's Drive, shared with chosen
// family members as editors. Google only ever stores ciphertext.
//
// This file has no browser-only code, so the same logic runs in tests (Node) and is
// the reference for the Android port. See DESIGN.md.

import * as C from "./crypto.js";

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
  constructor(code, message) { super(message); this.code = code; }
}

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
    throw new FamVaultError("bad_file", "This doesn't look like a FamVault vault file");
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
   * @param {{drive: import('./drive.js').GoogleDrive, store: {get,set,del,keys}}} deps
   */
  constructor({ drive, store }) {
    this.drive = drive;
    this.store = store;
    this.who = null;
    this.#reset();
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

  // ---------- local storage ----------
  async #device() { return (await this.store.get("device")) || {}; }
  async #setDevice(patch) { await this.store.set("device", { ...(await this.#device()), ...patch }); }
  async localAccount() { return this.store.get("account"); }
  async #saveAccount(acc) { await this.store.set("account", acc); }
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

  // ---------- Google account ----------
  async connect() {
    this.who = await this.drive.whoami();
    const dev = await this.#device();
    if (dev.email && dev.email !== this.who.email) {
      throw new FamVaultError("other_account", `This device is set up for ${dev.email}, but you signed in to Google as ${this.who.email}.`);
    }
    return this.who;
  }
  /** Is there already a FamVault account in this Google account's Drive? */
  async findRemoteAccount() {
    const f = await this.drive.findAppData(ACCOUNT_FILE);
    if (!f) return null;
    const { content, version } = await this.drive.read(f.id);
    const file = JSON.parse(content);
    if (file.format !== ACCOUNT_FORMAT) throw new FamVaultError("bad_file", "Account file is damaged");
    return { fileId: f.id, version, file };
  }

  // ---------- account creation ----------
  async createAccount({ name, password }) {
    if (!this.who) await this.connect();
    if (await this.drive.findAppData(ACCOUNT_FILE)) throw new FamVaultError("exists", "This Google account already has a FamVault account. Sign in instead.");
    const email = this.who.email;
    const accountId = C.newId();
    const secretKey = C.generateSecretKey();
    const salt = C.newAccountSalt();
    const { encKey } = await C.deriveAccountKeys({ password, secretKey, email, salt });
    const gen = await C.generateAccountKeys();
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
    const data = { contacts: {}, sharedVaults: {}, personal: { vaultId, fileId: pv.id } };
    const file = {
      format: ACCOUNT_FORMAT, ...me, createdAt: t,
      kdf: { salt, iterations: C.KDF_ITERATIONS }, sealedKeys, keysUpdatedAt: t,
      recovery: null, recoveryUpdatedAt: t,
      wrappedDataKey, data: await C.encryptJSON(adk, data, `data:${accountId}`),
    };
    const af = await this.drive.create({ name: ACCOUNT_FILE, appData: true, content: JSON.stringify(file) });

    this._acc = { fileId: af.id, version: af.version, file, dirty: false };
    await this.#saveAccount(this._acc);
    await this.#setDevice({ email, secretKey, deviceId: (await this.#device()).deviceId || C.newId() });
    await this.#saveVaultRec({ vaultId, fileId: pv.id, version: pv.version, remote: pfile, pending: {}, sent: {}, status: "ok", lastSync: t });
    await this.store.set(`vk:${vaultId}:1`, pfile.members[0].wrappedKey);
    Object.assign(this, { keys, encKey, adk, data });
    await this.#rebuildViews();
    return { secretKey };
  }

  async #newVaultFile({ vaultId, type, name, owner, members, vkRaw, signKey }) {
    const vk = await C.aesKeyFromRaw(vkRaw);
    const f = {
      format: VAULT_FORMAT, vaultId, type, owner: pubRecord(owner), keyVersion: 1, createdAt: nowMs(),
      encName: await C.encryptJSON(vk, { name }, nameAad(vaultId, 1)),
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
    if (!acc) {
      const remote = await this.findRemoteAccount();
      if (!remote) throw new FamVaultError("no_account", "No FamVault account found in this Google Drive");
      acc = { ...remote, dirty: false };
    }
    const dev = await this.#device();
    const sk = secretKey || dev.secretKey;
    if (!sk) throw new FamVaultError("need_secret_key", "Enter your Secret Key from your Emergency Kit");
    const tryOpen = async (f) => {
      const { encKey } = await C.deriveAccountKeys({ password, secretKey: sk, email: f.email, salt: f.kdf.salt, iterations: f.kdf.iterations });
      try { return { encKey, keys: await C.openBundle(encKey, f.sealedKeys, `keys:${f.accountId}`) }; } catch { return null; }
    };
    let opened = await tryOpen(acc.file);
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
    const { encKey, keys } = opened;
    const f = acc.file;
    this._acc = acc;
    await this.#saveAccount(acc);
    await this.#setDevice({ email: f.email, secretKey: sk.trim().toUpperCase(), deviceId: dev.deviceId || C.newId() });
    await this.#openWithKeys(keys, encKey);
    return this.me;
  }

  async #openWithKeys(keys, encKey) {
    const f = this._acc.file;
    const adk = await C.aesKeyFromRaw(await C.rsaUnwrap(keys.privateKey, f.wrappedDataKey));
    const data = await C.decryptJSON(adk, f.data, `data:${f.accountId}`);
    Object.assign(this, { keys, encKey, adk, data });
    await this.#ensureVaultRecs();
    await this.#rebuildViews();
  }

  lock() { const who = this.who; const acc = this._acc; this.#reset(); this.who = who; this._acc = acc; }

  /** Remove everything this device stores (keeps cloud data). */
  async forgetDevice() {
    for (const k of await this.store.keys("")) await this.store.del(k);
    this.#reset(); this._acc = null;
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
    };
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

  // ---------- contacts ----------
  myCard() {
    const m = this.me;
    return encodeCode("FVC1", { a: m.accountId, n: m.name, e: m.email, k: m.publicKey, s: m.signPublicKey });
  }
  async parseCard(card) {
    const c = decodeCode("FVC1", card, "FamVault contact card");
    if (!c.a || !c.e || !c.k || !c.s) throw new FamVaultError("bad_code", "Contact card is incomplete");
    return { accountId: c.a, name: c.n || c.e, email: String(c.e).toLowerCase(), publicKey: c.k, signPublicKey: c.s, fingerprint: await C.accountFingerprint(c.k, c.s) };
  }
  async addContact(card) {
    const c = await this.parseCard(card);
    if (c.accountId === this.me.accountId) throw new FamVaultError("self", "That's your own card");
    const old = this.data.contacts[c.accountId];
    if (old && !old.removed && (old.publicKey !== c.publicKey || old.signPublicKey !== c.signPublicKey)) {
      throw new FamVaultError("key_changed", `${c.name}'s keys are different from the ones you saved. Check with them in person before replacing.`);
    }
    this.data.contacts[c.accountId] = { ...c, verified: old?.verified || false, addedAt: old?.addedAt || nowMs(), updatedAt: nowMs() };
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
    if (this.data.personal) want.set(this.data.personal.vaultId, this.data.personal.fileId);
    for (const [vid, v] of Object.entries(this.data.sharedVaults)) if (!v.removed) want.set(vid, v.fileId);
    for (const rec of await this.#allVaultRecs()) if (!want.has(rec.vaultId)) await this.store.del(`vault:${rec.vaultId}`);
    for (const [vaultId, fileId] of want) {
      if (!(await this.#vaultRec(vaultId))) await this.#saveVaultRec({ vaultId, fileId, version: null, remote: null, pending: {}, sent: {}, status: "new" });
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
      if (!f) { vaults.push({ vaultId: rec.vaultId, fileId: rec.fileId, name: "Loading…", type: "shared", status: rec.status, members: [], isOwner: false, pendingCount: 0 }); continue; }
      let name = "Vault", integrity = "unknown";
      try {
        integrity = await this.#checkMembership(f);
        const k = await this.#vaultKey(f);
        name = (await C.decryptJSON(k, f.encName, nameAad(f.vaultId, f.keyVersion))).name;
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
        vaultId: f.vaultId, fileId: rec.fileId, type: f.type, name, status: rec.status, error: rec.error, integrity,
        isOwner: f.owner.accountId === this.me.accountId, owner: f.owner, keyVersion: f.keyVersion,
        members: f.members.map((m) => ({ accountId: m.accountId, name: m.name, email: m.email, role: m.role })),
        pendingCount: Object.keys(rec.pending).length, lastSync: rec.lastSync,
      });
    }
    vaults.sort((a, b) => (a.type === "personal" ? -1 : b.type === "personal" ? 1 : a.name.localeCompare(b.name)));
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
    const token = await this.store.get("changesToken");
    if (!token) {
      const fresh = await this.drive.startPageToken();
      const r = await this.syncAll();
      if (r.ok) await this.store.set("changesToken", fresh);
      return { ...r, changed: true };
    }
    const { fileIds, token: next } = await this.drive.changes(token);
    const recs = await this.#allVaultRecs();
    const due = recs.filter((r) => fileIds.has(r.fileId) || Object.keys(r.pending).length || r.status === "new");
    const accountChanged = fileIds.has(this._acc.fileId) || this._acc.dirty;
    if (!due.length && !accountChanged) { await this.store.set("changesToken", next); return { ok: true, changed: false, conflicts: 0 }; }
    const errors = [];
    this.lastConflicts = 0;
    if (accountChanged) {
      try { await this.syncAccount(); } catch (e) { errors.push(`Account: ${e.message}`); }
      await this.#ensureVaultRecs();
    }
    const todo = accountChanged ? (await this.#allVaultRecs()).filter((r) => fileIds.has(r.fileId) || Object.keys(r.pending).length || r.status === "new") : due;
    for (const rec of todo) {
      try { await this.#syncVault(rec); } catch (e) { rec.status = "error"; rec.error = e.message; await this.#saveVaultRec(rec); errors.push(e.message); }
    }
    if (!errors.length) await this.store.set("changesToken", next);
    await this.#rebuildViews();
    return { ok: !errors.length, errors, changed: true, conflicts: this.lastConflicts };
  }

  async #download(rec) {
    const { content, version } = await this.drive.read(rec.fileId);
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
      try { m = await this.drive.meta(rec.fileId); }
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
      const m2 = await this.drive.meta(rec.fileId);
      if (m2.version !== rec.version) continue;
      const r = await this.drive.update(rec.fileId, JSON.stringify(next));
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

  async createSharedVault(name, memberIds = []) {
    const members = [this.me, ...memberIds.map((id) => this.#contact(id))];
    const vaultId = C.newId();
    const vkRaw = C.randomBytes(32);
    const file = await this.#newVaultFile({ vaultId, type: "shared", name, owner: this.me, members, vkRaw, signKey: this.keys.signKey });
    const created = await this.drive.create({
      name: `FamVault shared vault ${vaultId.slice(0, 6)}.famvault`, mimeType: VAULT_MIME, content: JSON.stringify(file),
      writersCanShare: false, appProperties: { famvault: "vault", vaultId },
    });
    for (const m of members.slice(1)) await this.drive.share(created.id, m.email);
    await this.store.set(`vk:${vaultId}:1`, file.members[0].wrappedKey);
    await this.#saveVaultRec({ vaultId, fileId: created.id, version: created.version, remote: file, pending: {}, sent: {}, status: "ok", lastSync: nowMs() });
    this.data.sharedVaults[vaultId] = { fileId: created.id, updatedAt: nowMs() };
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
      const m = await this.drive.meta(rec.fileId);
      if (m.version !== rec.version) continue;
      const r = await this.drive.update(rec.fileId, JSON.stringify(next));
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
      next.encName = await C.encryptJSON(k, { name }, nameAad(vaultId, next.keyVersion));
    });
  }

  async addMember(vaultId, accountId) {
    const c = this.#contact(accountId);
    const rec = await this.#vaultRec(vaultId);
    await this.#ownerWrite(vaultId, async (next) => {
      if (next.members.some((m) => m.accountId === accountId)) return;
      const raw = await this.#vaultKeyRaw(next);
      next.members.push({ ...pubRecord(c), role: "member", wrappedKey: await C.rsaWrap(c.publicKey, raw) });
    });
    await this.drive.share(rec.fileId, c.email);
  }

  /** Remove a member: revoke their Drive access, then switch the vault to a new key. */
  async removeMember(vaultId, accountId) {
    if (accountId === this.me.accountId) throw new FamVaultError("self", "You own this vault. Delete it instead.");
    const rec = await this.#vaultRec(vaultId);
    const member = rec.remote.members.find((m) => m.accountId === accountId);
    if (!member) return;
    await this.drive.unshare(rec.fileId, member.email);
    await this.#rotate(vaultId, (members) => members.filter((m) => m.accountId !== accountId));
  }

  async #rotate(vaultId, filterMembers) {
    await this.#ownerWrite(vaultId, async (next) => {
      const oldKv = next.keyVersion;
      const oldKey = await this.#vaultKey(next, oldKv);
      const newRaw = C.randomBytes(32);
      const newKey = await C.aesKeyFromRaw(newRaw);
      const kv = oldKv + 1;
      const { name } = await C.decryptJSON(oldKey, next.encName, nameAad(vaultId, oldKv));
      const items = {};
      for (const [id, r] of Object.entries(next.items)) {
        if (r.deleted || !r.enc) { items[id] = { ...r, kv, enc: null }; continue; }
        const plain = await this.#decryptRecord(next, id, r);
        items[id] = { ...r, kv, enc: await C.encryptJSON(newKey, plain, itemAad(vaultId, id, kv)) };
      }
      next.members = await Promise.all(filterMembers(next.members).map(async (m) => ({ ...m, wrappedKey: await C.rsaWrap(m.publicKey, newRaw) })));
      next.keyVersion = kv;
      next.encName = await C.encryptJSON(newKey, { name }, nameAad(vaultId, kv));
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
    try { await this.drive.remove(rec.fileId); } catch (e) { if (!e.notFound) throw e; }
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

  inviteCode(vaultId) {
    const v = this.vault(vaultId);
    return encodeCode("FVI1", { f: v.fileId, v: vaultId, o: this.me.name });
  }
  parseInvite(code) {
    const i = decodeCode("FVI1", code, "vault invite code");
    return { fileId: i.f, vaultId: i.v, ownerName: i.o };
  }

  /** After the member opened the shared file (Drive file picker or invite code). */
  async joinSharedVault(fileId) {
    let content;
    try { ({ content } = await this.drive.read(fileId)); }
    catch (e) { if (e.notFound || e.forbidden) throw new FamVaultError("no_access", "You can't open that vault. Ask the owner to add you first."); throw e; }
    const f = validateVaultFile(JSON.parse(content));
    if (!f.members.some((m) => m.accountId === this.me.accountId)) throw new FamVaultError("not_member", "You're not a member of this vault yet. Ask the owner to add you.");
    this.data.sharedVaults[f.vaultId] = { fileId, updatedAt: nowMs() };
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
  async startRecovery() {
    const remote = await this.findRemoteAccount();
    if (!remote) throw new FamVaultError("no_account", "No FamVault account found in this Google Drive");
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
    const secretKey = C.generateSecretKey();
    const salt = C.newAccountSalt();
    const { encKey } = await C.deriveAccountKeys({ password: newPassword, secretKey, email: f.email, salt });
    f.kdf = { salt, iterations: C.KDF_ITERATIONS };
    f.sealedKeys = await C.sealBundle(encKey, keys.bundle, `keys:${f.accountId}`);
    f.keysUpdatedAt = nowMs();
    this._acc = { fileId: s.remote.fileId, version: s.remote.version, file: f, dirty: true };
    await this.#saveAccount(this._acc);
    await this.#setDevice({ email: f.email, secretKey, deviceId: (await this.#device()).deviceId || C.newId() });
    this.recoverySession = null;
    await this.#openWithKeys(keys, encKey);
    // the old shares have been used: deal fresh ones to the same helpers
    const helperIds = f.recovery.helpers.map((h) => h.accountId).filter((id) => this.data.contacts[id] && !this.data.contacts[id].removed);
    if (helperIds.length >= f.recovery.threshold) await this.setupRecovery(helperIds, f.recovery.threshold);
    else await this.syncAccount();
    return { secretKey };
  }

  // ---------- master password ----------
  async changePassword({ oldPassword, newPassword }) {
    const f = this._acc.file;
    const sk = (await this.#device()).secretKey;
    const old = await C.deriveAccountKeys({ password: oldPassword, secretKey: sk, email: f.email, salt: f.kdf.salt, iterations: f.kdf.iterations });
    try { await C.openBundle(old.encKey, f.sealedKeys, `keys:${f.accountId}`); }
    catch { throw new FamVaultError("wrong_password", "Current master password is wrong"); }
    const salt = C.newAccountSalt();
    const { encKey } = await C.deriveAccountKeys({ password: newPassword, secretKey: sk, email: f.email, salt });
    f.kdf = { salt, iterations: C.KDF_ITERATIONS };
    f.sealedKeys = await C.sealBundle(encKey, this.keys.bundle, `keys:${f.accountId}`);
    f.keysUpdatedAt = nowMs();
    this.encKey = encKey;
    this._acc.dirty = true;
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
    const rows = parseCsv(text);
    if (!rows.length) return 0;
    const head = rows[0].map((h) => h.trim().toLowerCase());
    const col = (...names) => head.findIndex((h) => names.includes(h));
    const ix = { title: col("title", "name"), url: col("url", "website", "login_uri", "urls"), user: col("username", "login_username", "user"),
      pw: col("password", "login_password"), notes: col("notes", "note", "notesplain"), totp: col("otpauth", "totp", "login_totp", "one-time password") };
    let n = 0;
    for (const r of rows.slice(1)) {
      if (!r.some((c) => c.trim())) continue;
      const g = (i) => (i >= 0 ? (r[i] || "").trim() : "");
      await this.saveItem({ vaultId, type: "login", title: g(ix.title) || g(ix.url) || "Imported", url: g(ix.url), username: g(ix.user), password: g(ix.pw), notes: g(ix.notes), totp: g(ix.totp) });
      n++;
    }
    return n;
  }
}

export function parseCsv(text) {
  const rows = []; let row = []; let cell = ""; let q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (c === '"') q = false;
      else cell += c;
    } else if (c === '"') q = true;
    else if (c === ",") { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(cell); rows.push(row); row = []; cell = "";
    } else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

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
  async get(k) { const v = this.m.get(k); return v === undefined ? undefined : clone(v); }
  async set(k, v) { this.m.set(k, clone(v)); }
  async del(k) { this.m.delete(k); }
  async keys(prefix = "") { return [...this.m.keys()].filter((k) => k.startsWith(prefix)); }
}
