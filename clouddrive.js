// "CredSafe Cloud": the app's own serverless storage on Cloudflare (worker/src/index.js).
// Same small interface as GoogleDrive / OneDrive / LocalDrive, plus sign-up and sign-in.
// Only encrypted files and a sign-in check value (from the auth key, never the password) go to the server.
import { DriveError } from "./drive.js";

export class CloudDrive {
  /**
   * @param {{api: string, session?: {get, set, clear}}} opts
   *   api: base URL of the API, e.g. "https://credsafe.example.workers.dev/api" or "/api"
   *   session: where the sign-in token is kept (localStorage in the app, memory in tests)
   */
  constructor({ api, session }) {
    this.api = String(api || "/api").replace(/\/$/, "");
    this.session = session || memorySession();
    this.pending = null; // {email, name} while signing up
  }

  hasSession() { return !!this.session.get()?.token; }
  get email() { return this.session.get()?.email || this.pending?.email || null; }
  /** Start a sign-up: who it's for. The account is created on the server by register(). */
  setPending({ email, name }) { this.pending = { email: String(email).trim().toLowerCase(), name: String(name || "").trim() }; }
  signOut() {
    const s = this.session.get();
    if (s?.token) this.#req("POST", "/logout").catch(() => {});
    this.session.clear();
  }

  async #req(method, path, { json, body, query, bytes = false, text = false, auth = true, headers = {} } = {}) {
    const url = new URL(this.api + path, typeof location !== "undefined" ? location.href : "http://localhost/");
    for (const [k, v] of Object.entries(query || {})) if (v !== undefined && v !== null) url.searchParams.set(k, v);
    const h = { ...headers };
    const tok = this.session.get()?.token;
    if (auth && tok) h.Authorization = `Bearer ${tok}`;
    if (json) h["Content-Type"] = "application/json";
    let res;
    try { res = await fetch(url, { method, headers: h, body: json ? JSON.stringify(json) : body }); }
    catch { throw new DriveError(0, "Can't reach CredSafe Cloud. Check your internet connection."); }
    if (!res.ok) {
      let msg = `CredSafe Cloud request failed (${res.status})`, code;
      try { const e = await res.json(); msg = e.error?.message || msg; code = e.error?.code; } catch { /* */ }
      if (res.status === 401 && code === "no_session") this.session.clear();
      const err = new DriveError(res.status, msg); err.code = code;
      throw err;
    }
    if (bytes) return { data: new Uint8Array(await res.arrayBuffer()), version: res.headers.get("X-Version") };
    if (text) return { data: await res.text(), version: res.headers.get("X-Version") };
    if (res.status === 204) return null;
    return res.json();
  }

  // ---------- accounts ----------
  async config() { return this.#req("GET", "/config", { auth: false }); }
  async prelogin(email) { return this.#req("POST", "/prelogin", { json: { email }, auth: false }); }
  async register({ email, name, salt, iterations, authKey, publicKey, signPublicKey, storage = "cloud" }) {
    const r = await this.#req("POST", "/signup", { json: { email, name, salt, iterations, authKey, publicKey, signPublicKey, storage }, auth: false });
    this.session.set({ token: r.token, email: r.email, name: r.name });
    this.pending = null;
    return r;
  }
  async login(email, authKey) {
    const r = await this.#req("POST", "/login", { json: { email, authKey }, auth: false });
    this.session.set({ token: r.token, email: r.email, name: r.name });
    this.pending = null;
    return r; // includes {storage, storageEmail}: where this account keeps its vaults
  }
  /** Sign in by proving the account's own signing key (after family recovery). sign(text) -> base64 signature. */
  async loginWithKey(email, sign) {
    const { nonce } = await this.#req("POST", "/login/challenge", { json: { email }, auth: false });
    const e = String(email).trim().toLowerCase();
    const r = await this.#req("POST", "/login/key", { json: { email: e, nonce, sig: await sign(`credsafe-login:${e}:${nonce}`) }, auth: false });
    this.session.set({ token: r.token, email: r.email, name: r.name });
    return r;
  }
  /** New master password: the server's sign-in check changes; proven with the account key. */
  async updateAuth({ salt, iterations, authKey, sign, canonical }) {
    const ts = Date.now();
    const email = this.session.get()?.email;
    const sig = await sign(canonical({ t: "credsafe-auth-update", e: email, salt, iter: iterations, a: authKey, ts }));
    return this.#req("POST", "/auth/update", { json: { salt, iterations, authKey, ts, sig } });
  }
  /** Tell the server where this account keeps its vaults: "phone" | "cloud" | "google" | "microsoft". */
  async setStorage(storage, storageEmail = null) { return this.#req("POST", "/me/storage", { json: { storage, storageEmail } }); }
  /** Is the saved sign-in still good? */
  async me() { return this.#req("GET", "/me"); }
  async recoveryFile(email) { return (await this.#req("POST", "/recovery-file", { json: { email }, auth: false })).file; }

  // ---------- developer admin ----------
  adminUsers() { return this.#req("GET", "/admin/users"); }
  adminSetStatus(id, status) { return this.#req("POST", `/admin/users/${encodeURIComponent(id)}`, { json: { status } }); }
  adminDelete(id) { return this.#req("DELETE", `/admin/users/${encodeURIComponent(id)}`); }
  adminSettings(patch) { return this.#req("POST", "/admin/settings", { json: patch }); }

  // ---------- storage interface (as GoogleDrive) ----------
  async whoami() {
    const s = this.session.get();
    if (s?.token) return { email: s.email, name: s.name || s.email };
    if (this.pending) return { email: this.pending.email, name: this.pending.name || this.pending.email };
    throw new DriveError(401, "Sign in to CredSafe Cloud");
  }
  async findAppData(name) {
    if (!this.hasSession()) return null; // signing up: nothing there yet
    const r = await this.#req("GET", "/files", { query: { name } });
    return r.files?.[0] || null;
  }
  async create({ name, content, appData = false, mimeType = "application/json", appProperties }) {
    const body = content instanceof Uint8Array ? content : new TextEncoder().encode(content);
    const r = await this.#req("POST", "/files", { body, headers: { "Content-Type": "application/octet-stream" },
      query: { name, appData: appData ? "1" : "0", mime: mimeType, props: appProperties ? JSON.stringify(appProperties) : undefined } });
    return { id: r.id, version: String(r.version) };
  }
  async meta(id) { return this.#req("GET", `/files/${encodeURIComponent(id)}/meta`); }
  async read(id) { const r = await this.#req("GET", `/files/${encodeURIComponent(id)}`, { text: true }); return { content: r.data, version: String(r.version) }; }
  async readBytes(id) { return (await this.#req("GET", `/files/${encodeURIComponent(id)}`, { bytes: true })).data; }
  async update(id, content) {
    const body = content instanceof Uint8Array ? content : new TextEncoder().encode(content);
    const r = await this.#req("PUT", `/files/${encodeURIComponent(id)}`, { body, headers: { "Content-Type": "application/octet-stream" } });
    return { version: String(r.version) };
  }
  async share(id, email) { return (await this.#req("POST", `/files/${encodeURIComponent(id)}/share`, { json: { email } })).id; }
  async unshare(id, email) { await this.#req("POST", `/files/${encodeURIComponent(id)}/unshare`, { json: { email } }); }
  async permissions(id) { return (await this.#req("GET", `/files/${encodeURIComponent(id)}/permissions`)).permissions; }
  async remove(id) { await this.#req("DELETE", `/files/${encodeURIComponent(id)}`); }
  // chat: "public" = any signed-in CredSafe Cloud user holding the id can read it (it's encrypted end to end)
  async makePublic(id) { await this.#req("POST", `/files/${encodeURIComponent(id)}/public`); }
  async publicVersion(id) { return String((await this.meta(id)).version); }
  async readPublic(id) { return (await this.read(id)).content; }
  async readPublicBytes(id) { return this.readBytes(id); }
  async startPageToken() { return (await this.#req("GET", "/changes/start")).token; }
  async changes(token) {
    const ids = new Set();
    let t = token;
    for (let i = 0; i < 20; i++) {
      const r = await this.#req("GET", "/changes", { query: { since: t } });
      for (const id of r.fileIds) ids.add(id);
      t = r.token;
      if (!r.more) break;
    }
    return { fileIds: ids, token: t };
  }
}

export function memorySession() {
  let s = null;
  return { get: () => s, set: (v) => { s = v; }, clear: () => { s = null; } };
}
export function storageSession(key = "credsafe.cloud.session") {
  return {
    get: () => { try { return JSON.parse(localStorage.getItem(key)); } catch { return null; } },
    set: (v) => { try { localStorage.setItem(key, JSON.stringify(v)); } catch { /* */ } },
    clear: () => { try { localStorage.removeItem(key); } catch { /* */ } },
  };
}
