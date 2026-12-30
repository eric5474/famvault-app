// FamVault chat — end-to-end encrypted messages, photos and videos between family contacts.
//
// No server, same as the vaults. Everything lives in the SENDER's own Google Drive:
//   • a "mailbox" file per person: for each contact they write to, the id of their outbox
//     to that contact and its key, sealed with that contact's public key (RSA-OAEP).
//     Its file id travels in the contact card, so only family who have the card can find it.
//   • an "outbox" per conversation: all messages I sent to one contact, plus how far I have
//     read their messages, encrypted as one blob with the conversation key (AES-256-GCM).
//   • one file per photo/video, encrypted with its own key (which sits inside the message).
// These files are shared "anyone with the link" so the other person can read them with the
// app's API key without any extra Drive permission. Google only ever stores ciphertext, and
// file ids are long random strings that are never published.
// Each person only ever writes their own files, so two people never collide on one file.

import * as C from "./crypto.js";

export const MAILBOX_FORMAT = "famvault-mailbox-1";
export const OUTBOX_FORMAT = "famvault-outbox-1";
export const MAX_ATTACHMENT = 100 * 1024 * 1024; // 100 MB per photo/video
const MIME = "application/vnd.famvault+json";
const nowMs = () => Date.now();
const te = new TextEncoder(), td = new TextDecoder();

export class ChatError extends Error { constructor(code, message) { super(message); this.code = code; } }

async function entryKey(ownerId, recipientId) { // hides who someone chats with from others holding the mailbox id
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(`fv-chat:${ownerId}:${recipientId}`)));
  return C.b64u(h.subarray(0, 16));
}
const outAad = (from, to) => `chat:${from}:${to}`;
const attAad = (id) => `chat-att:${id}`;

export class Chat {
  /**
   * @param fv the unlocked FamVault
   * @param hooks private helpers from core: saveData(), driveFor(p), syncAccount()
   */
  constructor(fv, hooks) { this.fv = fv; this.h = hooks; this.listeners = new Set(); }

  get #drive() { return this.h.driveFor("google"); }
  get #state() { return (this.fv.data.chat ||= { mailbox: null, outboxes: {} }); }
  get me() { return this.fv.me; }

  /** Chat works between Google Drive accounts (OneDrive coming later). */
  get available() { return this.fv.provider === "google" && !!this.#drive.apiKey; }
  get mailboxId() { return this.#state.mailbox?.fileId || null; }
  canChat(c) { return !!(c && !c.removed && c.mailbox); }
  whyNot(c) {
    if (!this.available) return this.fv.provider === "local" ? "Chat needs your FamVault in Google Drive: Settings → Back up & sync." : "Chat works with Google accounts for now.";
    if (!c?.mailbox) return `${c?.name || "They"} need${c ? "s" : ""} the latest FamVault and to send you their card again (Family → Share my card).`;
    return null;
  }

  // ---------- setup ----------
  /** Create my mailbox once (any device); its id goes into my contact card. */
  async ensureMailbox() {
    if (!this.available) return null;
    if (this.mailboxId) return this.mailboxId;
    try { await this.h.syncAccount(); } catch { /* offline: create anyway */ }
    if (this.mailboxId) return this.mailboxId;
    const file = { format: MAILBOX_FORMAT, accountId: this.me.accountId, entries: {}, updatedAt: nowMs() };
    const r = await this.#drive.create({ name: "FamVault chat mailbox.famvault", mimeType: MIME, content: JSON.stringify(file), appProperties: { famvault: "mailbox" } });
    await this.#drive.makePublic(r.id);
    this.#state.mailbox = { fileId: r.id, createdAt: nowMs(), updatedAt: nowMs() };
    await this.h.saveData();
    try { await this.h.syncAccount(); } catch { /* later */ }
    return r.id;
  }

  /** My outbox to a contact; created (and announced in my mailbox) on first use. */
  async #outbox(cid) {
    const o = this.#state.outboxes[cid];
    if (o && !o.removed) return o;
    const c = this.#contact(cid);
    await this.ensureMailbox();
    const keyRaw = C.randomBytes(32);
    const key = C.b64(keyRaw);
    const body = { from: this.me.accountId, to: cid, messages: {}, readUpTo: 0 };
    const file = { format: OUTBOX_FORMAT, enc: await C.encryptJSON(await C.aesKeyFromRaw(keyRaw), body, outAad(this.me.accountId, cid)) };
    const r = await this.#drive.create({ name: "FamVault chat.famvault", mimeType: MIME, content: JSON.stringify(file), appProperties: { famvault: "chat" } });
    await this.#drive.makePublic(r.id);
    const entry = await C.rsaWrap(c.publicKey, te.encode(JSON.stringify({ o: r.id, k: key })));
    const ek = await entryKey(this.me.accountId, cid);
    for (let i = 0; i < 5; i++) { // add the entry to my mailbox (another device of mine may write it too)
      const { content, version } = await this.#drive.read(this.mailboxId);
      const mb = JSON.parse(content);
      mb.entries[ek] = entry; mb.updatedAt = nowMs();
      if ((await this.#drive.meta(this.mailboxId)).version !== version) continue;
      await this.#drive.update(this.mailboxId, JSON.stringify(mb));
      break;
    }
    this.#state.outboxes[cid] = { fileId: r.id, key, createdAt: nowMs(), updatedAt: nowMs() };
    await this.h.saveData();
    try { await this.h.syncAccount(); } catch { /* later */ }
    await this.fv.store.set(`chat:out:${cid}`, { version: null, body });
    return this.#state.outboxes[cid];
  }

  #contact(cid) {
    const c = this.fv.data.contacts[cid];
    if (!c || c.removed) throw new ChatError("no_contact", "Add this person to your family contacts first");
    const why = this.whyNot(c);
    if (why) throw new ChatError("cant_chat", why);
    return c;
  }

  // ---------- reading ----------
  async #readOut(cid) { // my outbox (fresh from Drive when it changed, e.g. sent from my other phone)
    const o = this.#state.outboxes[cid];
    const cache = (await this.fv.store.get(`chat:out:${cid}`)) || { version: null, body: null };
    if (!o || o.removed) return cache;
    try {
      const v = (await this.#drive.meta(o.fileId)).version;
      if (v !== cache.version || !cache.body) {
        const { content, version } = await this.#drive.read(o.fileId);
        cache.body = await C.decryptJSON(await C.aesKeyFromRaw(C.unb64(o.key)), JSON.parse(content).enc, outAad(this.me.accountId, cid));
        cache.version = version;
        await this.fv.store.set(`chat:out:${cid}`, cache);
      }
    } catch (e) { if (!cache.body) throw e; }
    return cache;
  }

  async #readIn(cid) { // their outbox to me, found through their mailbox
    const c = this.fv.data.contacts[cid];
    const cache = (await this.fv.store.get(`chat:in:${cid}`)) || {};
    if (!c?.mailbox) return cache;
    if (cache.mailbox !== c.mailbox) Object.assign(cache, { mailbox: c.mailbox, mbVersion: null, outboxId: null, key: null, version: null, body: null });
    const mbv = await this.#drive.publicVersion(c.mailbox);
    if (mbv !== cache.mbVersion || !cache.outboxId) {
      const mb = JSON.parse(await this.#drive.readPublic(c.mailbox));
      if (mb.format !== MAILBOX_FORMAT || mb.accountId !== cid) throw new ChatError("bad_mailbox", `${c.name}'s chat mailbox doesn't match their card`);
      const w = mb.entries[await entryKey(cid, this.me.accountId)];
      if (w) {
        const { o, k } = JSON.parse(td.decode(await C.rsaUnwrap(this.fv.keys.privateKey, w)));
        if (o !== cache.outboxId) Object.assign(cache, { outboxId: o, key: k, version: null, body: null });
      }
      cache.mbVersion = mbv;
    }
    if (cache.outboxId) {
      const v = await this.#drive.publicVersion(cache.outboxId);
      if (v !== cache.version || !cache.body) {
        const f = JSON.parse(await this.#drive.readPublic(cache.outboxId));
        cache.body = await C.decryptJSON(await C.aesKeyFromRaw(C.unb64(cache.key)), f.enc, outAad(cid, this.me.accountId));
        cache.version = v;
      }
    }
    await this.fv.store.set(`chat:in:${cid}`, cache);
    return cache;
  }

  /** Check Drive for new messages. Returns the ids of conversations that changed. */
  async refresh(onlyCid = null) {
    if (!this.available || !this.fv.unlocked) return [];
    const changed = [];
    for (const c of this.fv.contacts) {
      if (onlyCid && c.accountId !== onlyCid) continue;
      if (!this.canChat(c)) continue;
      const before = await this.#sig(c.accountId);
      try { await this.#readIn(c.accountId); } catch { /* their files unreachable right now */ }
      try { await this.#readOut(c.accountId); } catch { /* offline */ }
      await this.#flush(c.accountId);
      if ((await this.#sig(c.accountId)) !== before) changed.push(c.accountId);
    }
    if (changed.length) for (const f of this.listeners) f(changed);
    return changed;
  }
  async #sig(cid) {
    const i = await this.fv.store.get(`chat:in:${cid}`), o = await this.fv.store.get(`chat:out:${cid}`), p = await this.fv.store.get(`chat:pending:${cid}`);
    return `${i?.version}|${o?.version}|${(p || []).length}`;
  }
  onChange(f) { this.listeners.add(f); return () => this.listeners.delete(f); }

  /** All messages with a contact, oldest first. */
  async messages(cid) {
    const out = (await this.fv.store.get(`chat:out:${cid}`))?.body;
    const inn = (await this.fv.store.get(`chat:in:${cid}`))?.body;
    const pending = (await this.fv.store.get(`chat:pending:${cid}`)) || [];
    const list = [];
    for (const [id, m] of Object.entries(out?.messages || {})) if (!m.deleted) list.push({ ...m, id, mine: true, read: (inn?.readUpTo || 0) >= m.at });
    for (const op of pending) if (op.add && !out?.messages?.[op.add.id]) list.push({ ...op.add, mine: true, sending: true });
    const deletedHere = new Set(pending.filter((p) => p.del).map((p) => p.del));
    for (const [id, m] of Object.entries(inn?.messages || {})) if (!m.deleted) list.push({ ...m, id, mine: false });
    return list.filter((m) => !deletedHere.has(m.id)).sort((a, b) => a.at - b.at || (a.id < b.id ? -1 : 1));
  }
  /** One line per contact for the chat list. */
  async conversations() {
    const rows = [];
    for (const c of this.fv.contacts) {
      const msgs = this.canChat(c) ? await this.messages(c.accountId) : [];
      const readUpTo = (await this.fv.store.get(`chat:out:${c.accountId}`))?.body?.readUpTo || 0;
      const localRead = (await this.fv.store.get(`chat:read:${c.accountId}`)) || 0;
      const seen = Math.max(readUpTo, localRead);
      rows.push({ contact: c, canChat: this.canChat(c), why: this.whyNot(c), last: msgs[msgs.length - 1] || null,
        unread: msgs.filter((m) => !m.mine && m.at > seen).length });
    }
    return rows.sort((a, b) => (b.last?.at || 0) - (a.last?.at || 0) || a.contact.name.localeCompare(b.contact.name));
  }
  async unreadTotal() { return (await this.conversations()).reduce((n, r) => n + r.unread, 0); }

  // ---------- sending ----------
  /**
   * Send text and/or files. files: [{bytes: Uint8Array, name, mime, thumb?, w?, h?, dur?}]
   * Attachments are encrypted and uploaded first; the message is then queued and written to
   * my outbox (kept and retried if the phone is offline).
   */
  async send(cid, { text = "", files = [] } = {}, onProgress = () => {}) {
    this.#contact(cid);
    text = String(text).trim();
    if (!text && !files.length) return null;
    const att = [];
    for (const [i, f] of files.entries()) {
      if (f.bytes.length > MAX_ATTACHMENT) throw new ChatError("too_big", `${f.name} is over ${MAX_ATTACHMENT / 1048576} MB`);
      onProgress({ step: "upload", index: i, of: files.length, name: f.name });
      const id = C.newId();
      const keyRaw = C.randomBytes(32);
      const iv = C.randomBytes(12);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode(attAad(id)) }, await C.aesKeyFromRaw(keyRaw), f.bytes));
      const blob = new Uint8Array(12 + ct.length); blob.set(iv); blob.set(ct, 12);
      const r = await this.#drive.create({ name: "FamVault chat file.famvault", mimeType: "application/octet-stream", content: blob, appProperties: { famvault: "chat-file" } });
      await this.#drive.makePublic(r.id);
      att.push({ id, fileId: r.id, k: C.b64(keyRaw), name: f.name || "file", mime: f.mime || "application/octet-stream", size: f.bytes.length,
        ...(f.thumb ? { thumb: f.thumb } : {}), ...(f.w ? { w: f.w, h: f.h } : {}), ...(f.dur ? { dur: f.dur } : {}) });
    }
    const msg = { id: C.newId(), at: nowMs(), ...(text ? { text } : {}), ...(att.length ? { att } : {}) };
    await this.#queue(cid, { add: msg });
    onProgress({ step: "send" });
    await this.#flush(cid);
    return msg;
  }
  /** Delete one of my messages for everyone (and its photo/video files). */
  async deleteMessage(cid, msgId) { await this.#queue(cid, { del: msgId }); await this.#flush(cid); }
  /** I've read everything up to now (the other person sees "Read"). */
  async markRead(cid) {
    const msgs = await this.messages(cid);
    const last = msgs.filter((m) => !m.mine).pop();
    if (!last) return;
    if (((await this.fv.store.get(`chat:read:${cid}`)) || 0) >= last.at) return;
    await this.fv.store.set(`chat:read:${cid}`, last.at);
    await this.#queue(cid, { read: last.at });
    try { await this.#flush(cid); } catch { /* later */ }
  }

  async #queue(cid, op) {
    const q = (await this.fv.store.get(`chat:pending:${cid}`)) || [];
    q.push(op);
    await this.fv.store.set(`chat:pending:${cid}`, q);
  }
  /** Write queued changes into my outbox (re-reading it first, so my other devices' messages stay). */
  async #flush(cid) {
    const q = (await this.fv.store.get(`chat:pending:${cid}`)) || [];
    if (!q.length) return;
    const o = await this.#outbox(cid);
    const key = await C.aesKeyFromRaw(C.unb64(o.key));
    for (let attempt = 0; attempt < 5; attempt++) {
      const { content, version } = await this.#drive.read(o.fileId);
      const body = await C.decryptJSON(key, JSON.parse(content).enc, outAad(this.me.accountId, cid));
      const removeFiles = [];
      for (const op of q) {
        if (op.add && !body.messages[op.add.id]) body.messages[op.add.id] = op.add;
        if (op.del && body.messages[op.del] && !body.messages[op.del].deleted) {
          for (const a of body.messages[op.del].att || []) removeFiles.push(a.fileId);
          body.messages[op.del] = { at: body.messages[op.del].at, deleted: true };
        }
        if (op.read) body.readUpTo = Math.max(body.readUpTo || 0, op.read);
      }
      if ((await this.#drive.meta(o.fileId)).version !== version) continue;
      const r = await this.#drive.update(o.fileId, JSON.stringify({ format: OUTBOX_FORMAT, enc: await C.encryptJSON(key, body, outAad(this.me.accountId, cid)) }));
      await this.fv.store.set(`chat:out:${cid}`, { version: r.version, body });
      const left = ((await this.fv.store.get(`chat:pending:${cid}`)) || []).slice(q.length); // ops queued while we wrote
      await this.fv.store.set(`chat:pending:${cid}`, left);
      for (const id of removeFiles) { try { await this.#drive.remove(id); } catch { /* already gone */ } }
      return;
    }
    throw new ChatError("busy", "Couldn't send right now, will retry");
  }

  // ---------- attachments ----------
  /** Download and decrypt a photo/video. Returns its bytes. */
  async openAttachment(a) {
    const blob = await this.#drive.readPublicBytes(a.fileId);
    try {
      return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(0, 12), additionalData: te.encode(attAad(a.id)) },
        await C.aesKeyFromRaw(C.unb64(a.k)), blob.subarray(12)));
    } catch { throw new ChatError("bad_file", "This photo or video couldn't be decrypted"); }
  }

  /** Delete the whole conversation on my side: my messages and files are removed for both. */
  async clearConversation(cid) {
    const msgs = (await this.messages(cid)).filter((m) => m.mine);
    for (const m of msgs) await this.#queue(cid, { del: m.id });
    await this.#flush(cid);
  }
}
