// FamVault chat: end-to-end encrypted messages, photos and videos between family contacts.
//
// Where things live
//   • On each phone: the whole conversation (texts, photos, videos), encrypted with the
//     account's data key (texts) and each attachment's own key (media). Nothing readable
//     is ever written to disk or sent anywhere.
//   • Google Drive is only a temporary drop box for phones that aren't online at the same
//     time. Each person has a "mailbox" file (its id travels in the contact card) that
//     points to one "drop" file per contact, sealed with that contact's public key. A drop
//     holds only the changes the other phone hasn't picked up yet. As soon as the other
//     phone confirms (an "ack" in its own drop), they are removed from Drive, photos and
//     videos included. Drive only ever sees ciphertext, and normally nothing at all.
//   These files are shared "anyone with the link" so the other person can read them with
//   the app's API key, with no extra Drive permission. File ids are long and random and
//   only travel inside contact cards and sealed entries. Each person writes only their own
//   files, so two people never collide on one file.
//
// Disappearing messages
//   Each chat has a timer: off, 24 hours or 7 days. A message sent with a timer disappears
//   from both phones that long after the other person first views it, unless either of
//   them taps Keep.

import * as C from "./crypto.js";

export const MAILBOX_FORMAT = "famvault-mailbox-1";
export const DROP_FORMAT = "famvault-drop-1";
export const MAX_ATTACHMENT = 100 * 1024 * 1024; // 100 MB per photo/video
export const TIMERS = { 0: "Off", 86400000: "24 hours", 604800000: "7 days" };
const MIME = "application/vnd.famvault+json";
const nowMs = () => Date.now();
const te = new TextEncoder(), td = new TextDecoder();

export class ChatError extends Error { constructor(code, message) { super(message); this.code = code; } }

async function entryKey(ownerId, recipientId) { // hides who someone chats with from others holding the mailbox id
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(`fv-chat:${ownerId}:${recipientId}`)));
  return C.b64u(h.subarray(0, 16));
}
const dropAad = (from, to) => `chat-drop:${from}:${to}`;
const attAad = (id) => `chat-att:${id}`;
const emptyDb = () => ({ messages: {}, events: [], timer: 0, myReadUpTo: 0, theirReadUpTo: 0 });

export class Chat {
  /**
   * @param fv the unlocked FamVault
   * @param hooks private helpers from core: saveData(), driveFor(p), syncAccount()
   */
  constructor(fv, hooks) { this.fv = fv; this.h = hooks; this.listeners = new Set(); this.locks = new Map(); }

  get #drive() { return this.h.driveFor(this.fv.provider === "credsafe" ? "credsafe" : "google"); }
  get #state() { return (this.fv.data.chat ||= { mailbox: null, drops: {} }); }
  get #store() { return this.fv.store; }
  get me() { return this.fv.me; }

  /** Chat works between Google Drive accounts (OneDrive coming later). */
  get available() { return (this.fv.provider === "google" && !!this.#drive.apiKey) || this.fv.provider === "credsafe"; }
  get mailboxId() { return this.#state.mailbox?.fileId || null; }
  canChat(c) { return !!(c && !c.removed && c.mailbox && (c.provider || "google") === (this.fv.provider || "google")); }
  whyNot(c) {
    if (!this.available) return this.fv.provider === "local" ? "Chat needs your CredSafe in Google Drive: Settings → Back up & sync." : "Chat works between people who both use Google, or both use CredSafe Cloud.";
    if (!c?.mailbox) return `${c?.name || "They"} need${c ? "s" : ""} the latest CredSafe and to send you their card again (Family → Share my card).`;
    return null;
  }

  // one sync at a time per conversation
  async #locked(cid, fn) {
    const prev = this.locks.get(cid) || Promise.resolve();
    let release; const p = new Promise((r) => (release = r));
    this.locks.set(cid, prev.then(() => p));
    await prev;
    try { return await fn(); } finally { release(); }
  }

  // ---------- the encrypted conversation on this phone ----------
  async #db(cid) {
    const enc = await this.#store.get(`chatdb:${cid}`);
    if (!enc) return emptyDb();
    return { ...emptyDb(), ...(await C.decryptJSON(this.fv.adk, enc, `chatdb:${this.me.accountId}:${cid}`)) };
  }
  async #saveDb(cid, db) { await this.#store.set(`chatdb:${cid}`, await C.encryptJSON(this.fv.adk, db, `chatdb:${this.me.accountId}:${cid}`)); }
  async #dropMedia(m) { for (const a of m?.att || []) await this.#store.del(`chatmedia:${a.id}`); }

  // ---------- setup ----------
  /** Create my mailbox once (any device); its id goes into my contact card. */
  async ensureMailbox() {
    if (!this.available) return null;
    await this.#migrate();
    if (this.mailboxId) return this.mailboxId;
    try { await this.h.syncAccount(); } catch { /* offline: create anyway */ }
    if (this.mailboxId) return this.mailboxId;
    const file = { format: MAILBOX_FORMAT, accountId: this.me.accountId, entries: {}, updatedAt: nowMs() };
    const r = await this.#drive.create({ name: "CredSafe chat mailbox.famvault", mimeType: MIME, content: JSON.stringify(file), appProperties: { famvault: "mailbox" } });
    await this.#drive.makePublic(r.id);
    this.#state.mailbox = { fileId: r.id, createdAt: nowMs(), updatedAt: nowMs() };
    await this.h.saveData();
    try { await this.h.syncAccount(); } catch { /* later */ }
    return r.id;
  }

  /** 0.1.4 kept full conversations in Drive: delete those files and their plain local copies. */
  async #migrate() {
    const st = this.#state;
    if (st.outboxes) {
      for (const o of Object.values(st.outboxes)) if (o?.fileId && !o.removed) { try { await this.#drive.remove(o.fileId); } catch { /* gone */ } }
      delete st.outboxes;
      st.drops ||= {};
      await this.h.saveData();
    }
    for (const p of ["chat:out:", "chat:in:"]) for (const k of await this.#store.keys(p)) await this.#store.del(k);
  }

  /** My drop file for a contact; created (and announced in my mailbox) on first use. */
  async #drop(cid) {
    const d = this.#state.drops?.[cid];
    if (d && !d.removed) return d;
    const c = this.#contact(cid);
    await this.ensureMailbox();
    const keyRaw = C.randomBytes(32);
    const key = C.b64(keyRaw);
    const body = { from: this.me.accountId, to: cid, ops: [], ack: [] };
    const file = { format: DROP_FORMAT, enc: await C.encryptJSON(await C.aesKeyFromRaw(keyRaw), body, dropAad(this.me.accountId, cid)) };
    const r = await this.#drive.create({ name: "CredSafe chat.famvault", mimeType: MIME, content: JSON.stringify(file), appProperties: { famvault: "chat" } });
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
    (this.#state.drops ||= {})[cid] = { fileId: r.id, key, createdAt: nowMs(), updatedAt: nowMs() };
    await this.h.saveData();
    try { await this.h.syncAccount(); } catch { /* later */ }
    return this.#state.drops[cid];
  }

  #contact(cid) {
    const c = this.fv.data.contacts[cid];
    if (!c || c.removed) throw new ChatError("no_contact", "Add this person to your family contacts first");
    const why = this.whyNot(c);
    if (why) throw new ChatError("cant_chat", why);
    return c;
  }

  // ---------- receiving ----------
  /** Their drop to me (found through their mailbox), or null when unchanged. */
  async #readTheirs(cid) {
    const c = this.fv.data.contacts[cid];
    const st = (await this.#store.get(`chat:peer:${cid}`)) || {};
    if (st.mailbox !== c.mailbox) Object.assign(st, { mailbox: c.mailbox, mbVersion: null, dropId: null, key: null, version: null });
    const mbv = await this.#drive.publicVersion(c.mailbox);
    if (mbv !== st.mbVersion || !st.dropId) {
      const mb = JSON.parse(await this.#drive.readPublic(c.mailbox));
      if (mb.format !== MAILBOX_FORMAT || mb.accountId !== cid) throw new ChatError("bad_mailbox", `${c.name}'s chat mailbox doesn't match their card`);
      const w = mb.entries[await entryKey(cid, this.me.accountId)];
      if (w) {
        const { o, k } = JSON.parse(td.decode(await C.rsaUnwrap(this.fv.keys.privateKey, w)));
        if (o !== st.dropId) Object.assign(st, { dropId: o, key: k, version: null });
      }
      st.mbVersion = mbv;
    }
    let body = null;
    if (st.dropId) {
      try {
        const v = await this.#drive.publicVersion(st.dropId);
        if (v !== st.version) {
          const f = JSON.parse(await this.#drive.readPublic(st.dropId));
          if (f.format === DROP_FORMAT) {
            const b = await C.decryptJSON(await C.aesKeyFromRaw(C.unb64(st.key)), f.enc, dropAad(cid, this.me.accountId));
            body = { ops: b.ops || [], ack: b.ack || [], version: v };
          } else body = { ops: [], ack: [], version: v }; // an old 0.1.4 file
        }
      } catch (e) { if (e.status !== 404) throw e; st.dropId = null; } // they recreated it: look again next time
    }
    await this.#store.set(`chat:peer:${cid}`, st); // only ids, versions and their drop key; no message content
    return body;
  }

  /** Apply their new changes to my copy. Photos/videos are downloaded first. */
  async #apply(db, ops, seen) {
    let changed = false;
    for (const op of ops) {
      if (seen.has(op.id)) continue;
      if (op.t === "msg") {
        const m = op.msg;
        if (!db.messages[m.id] && !(db.gone || []).includes(m.id)) {
          for (const a of m.att || []) { // must be on this phone before we confirm (then it leaves Drive)
            if (await this.#store.get(`chatmedia:${a.id}`)) continue;
            await this.#store.set(`chatmedia:${a.id}`, await this.#drive.readPublicBytes(a.fileId));
          }
          db.messages[m.id] = { ...m, ...(m.att ? { att: m.att.map(({ fileId, ...a }) => a) } : {}), mine: false };
        }
      } else if (op.t === "del") {
        const m = db.messages[op.mid];
        if (m && !m.mine) { await this.#dropMedia(m); delete db.messages[op.mid]; }
        (db.gone ||= []).push(op.mid);
      } else if (op.t === "view") {
        for (const mid of op.mids) { const m = db.messages[mid]; if (m?.mine && !m.viewedAt) m.viewedAt = op.vat; }
      } else if (op.t === "read") {
        db.theirReadUpTo = Math.max(db.theirReadUpTo || 0, op.upTo);
      } else if (op.t === "keep") {
        const m = db.messages[op.mid];
        if (m) { m.kept = !!op.on; m.keptBy = op.on ? "them" : null; }
      } else if (op.t === "timer") {
        db.timer = op.ttl; db.events.push({ at: op.at, by: "them", timer: op.ttl });
      }
      seen.add(op.id); changed = true;
    }
    if (db.gone?.length > 500) db.gone = db.gone.slice(-500);
    return changed;
  }

  /** Remove messages whose timer ran out (on this phone). Returns true if any went. */
  async #expire(db) {
    let gone = false;
    for (const [id, m] of Object.entries(db.messages)) {
      if (!m.ttl || m.kept || !m.viewedAt) continue;
      if (nowMs() >= m.viewedAt + m.ttl) { await this.#dropMedia(m); delete db.messages[id]; gone = true; }
    }
    return gone;
  }

  /**
   * Bring one conversation up to date: take in their changes, confirm them, send mine,
   * and clear from Drive whatever they've confirmed.
   */
  async #sync(cid) {
    return this.#locked(cid, async () => {
      const db = await this.#db(cid);
      const seen = new Set((await this.#store.get(`chat:seen:${cid}`)) || []);
      let changed = false, theirs = null, applyError = null;
      try {
        theirs = await this.#readTheirs(cid);
        if (theirs) {
          const n = seen.size;
          try { changed = (await this.#apply(db, theirs.ops, seen)) || changed; }
          catch (e) { applyError = e; changed = changed || seen.size > n; } // e.g. a video didn't download: keep what we have, retry the rest
        }
      } catch (e) { if (e instanceof ChatError && e.code === "bad_mailbox") throw e; /* offline or not set up yet */ }
      if (await this.#expire(db)) changed = true;
      if (changed) await this.#saveDb(cid, db);
      if (theirs) {
        const still = new Set(theirs.ops.map((o) => o.id));
        await this.#store.set(`chat:seen:${cid}`, [...seen].filter((id) => still.has(id)));
        await this.#store.set(`chat:theirack:${cid}`, theirs.ack);
        if (applyError) { // read this drop again next time
          const st = await this.#store.get(`chat:peer:${cid}`); st.version = null; await this.#store.set(`chat:peer:${cid}`, st);
        } else { const st = await this.#store.get(`chat:peer:${cid}`); st.version = theirs.version; await this.#store.set(`chat:peer:${cid}`, st); }
      }
      await this.#flush(cid);
      return changed;
    });
  }

  /** Check for new messages. Returns the ids of conversations that changed. */
  async refresh(onlyCid = null) {
    if (!this.available || !this.fv.unlocked) return [];
    const changed = [];
    for (const c of this.fv.contacts) {
      if (onlyCid && c.accountId !== onlyCid) continue;
      if (!this.canChat(c)) continue;
      try { if (await this.#sync(c.accountId)) changed.push(c.accountId); }
      catch { /* try again next time */ }
    }
    if (changed.length) for (const f of this.listeners) f(changed);
    return changed;
  }
  onChange(f) { this.listeners.add(f); return () => this.listeners.delete(f); }

  // ---------- reading (all from this phone) ----------
  /** All messages with a contact, oldest first, plus timer changes as {event}. */
  async messages(cid) {
    const db = await this.#db(cid);
    if (await this.#expire(db)) await this.#saveDb(cid, db);
    const pending = (await this.#store.get(`chat:pending:${cid}`)) || [];
    const waiting = new Set(pending.filter((p) => p.t === "msg").map((p) => p.msg.id));
    const list = Object.values(db.messages).map((m) => ({ ...m, sending: m.mine && waiting.has(m.id),
      read: m.mine && ((db.theirReadUpTo || 0) >= m.at || !!m.viewedAt),
      expiresAt: m.ttl && m.viewedAt && !m.kept ? m.viewedAt + m.ttl : null }));
    for (const e of db.events) list.push({ id: `ev-${e.at}`, at: e.at, event: e });
    return list.sort((a, b) => a.at - b.at || (a.id < b.id ? -1 : 1));
  }
  async timer(cid) { return (await this.#db(cid)).timer || 0; }

  /** One line per contact for the chat list. */
  async conversations() {
    const rows = [];
    for (const c of this.fv.contacts) {
      const ok = this.canChat(c);
      const msgs = ok ? (await this.messages(c.accountId)).filter((m) => !m.event) : [];
      const db = ok ? await this.#db(c.accountId) : emptyDb();
      rows.push({ contact: c, canChat: ok, why: this.whyNot(c), last: msgs[msgs.length - 1] || null, timer: db.timer || 0,
        unread: msgs.filter((m) => !m.mine && m.at > (db.myReadUpTo || 0)).length });
    }
    return rows.sort((a, b) => (b.last?.at || 0) - (a.last?.at || 0) || a.contact.name.localeCompare(b.contact.name));
  }
  async unreadTotal() { return (await this.conversations()).reduce((n, r) => n + r.unread, 0); }

  // ---------- sending ----------
  /**
   * Send text and/or files. files: [{bytes: Uint8Array, name, mime, thumb?, w?, h?, dur?}]
   * The message is saved on this phone right away; its photos/videos are encrypted and
   * dropped into Drive for the other phone, and removed from Drive once it has them.
   */
  async send(cid, { text = "", files = [] } = {}, onProgress = () => {}) {
    this.#contact(cid);
    text = String(text).trim();
    if (!text && !files.length) return null;
    for (const f of files) if (f.bytes.length > MAX_ATTACHMENT) throw new ChatError("too_big", `${f.name} is over ${MAX_ATTACHMENT / 1048576} MB`);
    const db = await this.#db(cid);
    const att = [];
    for (const [i, f] of files.entries()) {
      onProgress({ step: "upload", index: i, of: files.length, name: f.name });
      const id = C.newId();
      const keyRaw = C.randomBytes(32);
      const iv = C.randomBytes(12);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: te.encode(attAad(id)) }, await C.aesKeyFromRaw(keyRaw), f.bytes));
      const blob = new Uint8Array(12 + ct.length); blob.set(iv); blob.set(ct, 12);
      await this.#store.set(`chatmedia:${id}`, blob); // my copy, still encrypted
      const r = await this.#drive.create({ name: "CredSafe chat file.famvault", mimeType: "application/octet-stream", content: blob, appProperties: { famvault: "chat-file" } });
      await this.#drive.makePublic(r.id);
      att.push({ id, fileId: r.id, k: C.b64(keyRaw), name: f.name || "file", mime: f.mime || "application/octet-stream", size: f.bytes.length,
        ...(f.thumb ? { thumb: f.thumb } : {}), ...(f.w ? { w: f.w, h: f.h } : {}), ...(f.dur ? { dur: f.dur } : {}) });
    }
    const msg = { id: C.newId(), at: nowMs(), ...(text ? { text } : {}), ...(att.length ? { att } : {}), ...(db.timer ? { ttl: db.timer } : {}) };
    db.messages[msg.id] = { ...msg, ...(att.length ? { att: att.map(({ fileId, ...a }) => a) } : {}), mine: true };
    await this.#saveDb(cid, db);
    await this.#queue(cid, { t: "msg", msg });
    onProgress({ step: "send" });
    await this.#locked(cid, () => this.#flush(cid));
    return msg;
  }

  /** Delete one of my messages for everyone (and its photo/video). */
  async deleteMessage(cid, mid) {
    const db = await this.#db(cid);
    const m = db.messages[mid];
    if (!m) return;
    await this.#dropMedia(m); delete db.messages[mid];
    await this.#saveDb(cid, db);
    if (m.mine) { await this.#queue(cid, { t: "del", mid }); await this.#locked(cid, () => this.#flush(cid)); }
  }

  /** Keep a message (it won't disappear), or let it disappear again. Both phones follow. */
  async keep(cid, mid, on = true) {
    const db = await this.#db(cid);
    const m = db.messages[mid];
    if (!m) return;
    m.kept = !!on; m.keptBy = on ? "me" : null;
    await this.#saveDb(cid, db);
    await this.#queue(cid, { t: "keep", mid, on: !!on });
    await this.#locked(cid, () => this.#flush(cid));
  }

  /** Disappearing messages for new messages in this chat: 0 (off), 24 h or 7 days, in ms. */
  async setTimer(cid, ttl) {
    if (!(String(ttl) in TIMERS)) throw new ChatError("bad_timer", "Choose off, 24 hours or 7 days");
    this.#contact(cid);
    const db = await this.#db(cid);
    if ((db.timer || 0) === ttl) return;
    db.timer = ttl; db.events.push({ at: nowMs(), by: "me", timer: ttl });
    await this.#saveDb(cid, db);
    await this.#queue(cid, { t: "timer", ttl });
    await this.#locked(cid, () => this.#flush(cid));
  }

  /** I've seen everything on screen: starts their timers and shows "Read" to them. */
  async markRead(cid) {
    const db = await this.#db(cid);
    const theirs = Object.values(db.messages).filter((m) => !m.mine);
    const unseen = theirs.filter((m) => !m.viewedAt);
    const last = theirs.reduce((t, m) => Math.max(t, m.at), 0);
    if (!unseen.length && last <= (db.myReadUpTo || 0)) return;
    const vat = nowMs();
    for (const m of unseen) m.viewedAt = vat;
    db.myReadUpTo = Math.max(db.myReadUpTo || 0, last);
    await this.#saveDb(cid, db);
    if (unseen.length) await this.#queue(cid, { t: "view", mids: unseen.map((m) => m.id), vat });
    await this.#queue(cid, { t: "read", upTo: db.myReadUpTo });
    try { await this.#locked(cid, () => this.#flush(cid)); } catch { /* later */ }
  }

  async #queue(cid, op) {
    const q = (await this.#store.get(`chat:pending:${cid}`)) || [];
    q.push({ id: C.newId(), at: nowMs(), ...op });
    await this.#store.set(`chat:pending:${cid}`, q);
  }

  /**
   * Update my drop: remove what they've confirmed (deleting those photos/videos from Drive),
   * add my queued changes, and confirm theirs. Re-reads first so two of my devices can't clash.
   */
  async #flush(cid) {
    const q = (await this.#store.get(`chat:pending:${cid}`)) || [];
    const ack = (await this.#store.get(`chat:seen:${cid}`)) || [];
    const theirAck = new Set((await this.#store.get(`chat:theirack:${cid}`)) || []);
    if (!q.length && !this.#state.drops?.[cid] && !ack.length) return; // nothing to send or confirm yet
    const o = await this.#drop(cid);
    const key = await C.aesKeyFromRaw(C.unb64(o.key));
    for (let attempt = 0; attempt < 5; attempt++) {
      const { content, version } = await this.#drive.read(o.fileId);
      const f = JSON.parse(content);
      const body = f.format === DROP_FORMAT ? await C.decryptJSON(key, f.enc, dropAad(this.me.accountId, cid)) : { from: this.me.accountId, to: cid, ops: [], ack: [] };
      const before = C.canonical({ ops: body.ops, ack: body.ack });
      const removeFiles = [];
      // 1) what they've confirmed leaves Drive
      body.ops = body.ops.filter((op) => {
        if (!theirAck.has(op.id)) return true;
        if (op.t === "msg") for (const a of op.msg.att || []) removeFiles.push(a.fileId);
        return false;
      });
      // 2) my new changes (a deleted message's photos/videos leave Drive right away; the
      //    delete itself still goes out, in case their phone already took the message)
      const have = new Set(body.ops.map((x) => x.id));
      for (const op of q) {
        if (have.has(op.id) || theirAck.has(op.id)) continue;
        if (op.t === "del") {
          const i = body.ops.findIndex((x) => x.t === "msg" && x.msg.id === op.mid);
          if (i >= 0) { for (const a of body.ops[i].msg.att || []) removeFiles.push(a.fileId); body.ops.splice(i, 1); }
        }
        body.ops.push(op);
      }
      // 3) confirm what I've taken from them
      body.ack = ack;
      const unchanged = C.canonical({ ops: body.ops, ack: body.ack }) === before;
      if (!unchanged) {
        if ((await this.#drive.meta(o.fileId)).version !== version) continue;
        await this.#drive.update(o.fileId, JSON.stringify({ format: DROP_FORMAT, enc: await C.encryptJSON(key, body, dropAad(this.me.accountId, cid)) }));
      }
      const left = ((await this.#store.get(`chat:pending:${cid}`)) || []).filter((p) => !q.some((x) => x.id === p.id)); // queued while we wrote
      await this.#store.set(`chat:pending:${cid}`, left);
      for (const id of removeFiles) { try { await this.#drive.remove(id); } catch { /* already gone */ } }
      return;
    }
    throw new ChatError("busy", "Couldn't send right now, will retry");
  }

  // ---------- attachments ----------
  /** Decrypt a photo/video stored on this phone. Returns its bytes. */
  async openAttachment(a) {
    const blob = await this.#store.get(`chatmedia:${a.id}`);
    if (!blob) throw new ChatError("gone", "This photo or video is no longer on this phone");
    try {
      return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.subarray(0, 12), additionalData: te.encode(attAad(a.id)) },
        await C.aesKeyFromRaw(C.unb64(a.k)), blob.subarray(12)));
    } catch { throw new ChatError("bad_file", "This photo or video couldn't be decrypted"); }
  }
}
