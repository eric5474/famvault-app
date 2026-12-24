// Google Drive storage adapter (Drive REST v3, plain fetch).
// Scopes used: drive.appdata (private per-app folder) and drive.file (only files this app
// created or that the user picked). Both are Google "non-sensitive" scopes.
// The same class talks to the local Drive emulator in dev/tests by changing `base`.

export class DriveError extends Error {
  constructor(status, message) { super(message); this.status = status; }
  get notFound() { return this.status === 404; }
  get forbidden() { return this.status === 403 || this.status === 401; }
}

export const VAULT_MIME = "application/vnd.famvault+json";

export class GoogleDrive {
  /** @param {{base?: string, getToken: () => Promise<string>}} opts */
  constructor({ base = "https://www.googleapis.com", getToken }) {
    this.base = base.replace(/\/$/, "");
    this.getToken = getToken;
  }

  async #req(method, path, { query, json, body, headers = {}, raw = false } = {}) {
    const url = new URL(this.base + path);
    for (const [k, v] of Object.entries(query || {})) url.searchParams.set(k, v);
    const token = await this.getToken();
    const res = await fetch(url, {
      method,
      headers: { Authorization: `Bearer ${token}`, ...(json ? { "Content-Type": "application/json" } : {}), ...headers },
      body: json ? JSON.stringify(json) : body,
    });
    if (!res.ok) {
      let msg = `Drive request failed (${res.status})`;
      try { const e = await res.json(); msg = e.error?.message || msg; } catch { /* */ }
      throw new DriveError(res.status, msg);
    }
    if (raw) return res.text();
    if (res.status === 204) return null;
    const t = await res.text();
    return t ? JSON.parse(t) : null;
  }

  async whoami() {
    const r = await this.#req("GET", "/drive/v3/about", { query: { fields: "user(emailAddress,displayName)" } });
    return { email: r.user.emailAddress.toLowerCase(), name: r.user.displayName || r.user.emailAddress };
  }

  /** Find a file in the private app folder by exact name. */
  async findAppData(name) {
    const r = await this.#req("GET", "/drive/v3/files", {
      query: { spaces: "appDataFolder", q: `name='${name.replace(/'/g, "\\'")}' and trashed=false`, fields: "files(id,name,version)" },
    });
    return r.files?.[0] || null;
  }

  async create({ name, content, appData = false, mimeType = "application/json", appProperties, writersCanShare }) {
    const boundary = "famvault" + Math.random().toString(36).slice(2);
    const meta = { name, mimeType, ...(appData ? { parents: ["appDataFolder"] } : {}), ...(appProperties ? { appProperties } : {}),
      ...(writersCanShare !== undefined ? { writersCanShare } : {}) };
    const body = `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(meta)}\r\n` +
      `--${boundary}\r\nContent-Type: ${mimeType}\r\n\r\n${content}\r\n--${boundary}--`;
    const r = await this.#req("POST", "/upload/drive/v3/files", {
      query: { uploadType: "multipart", fields: "id,version" }, body, headers: { "Content-Type": `multipart/related; boundary=${boundary}` },
    });
    return { id: r.id, version: String(r.version) };
  }

  async meta(id) {
    const r = await this.#req("GET", `/drive/v3/files/${encodeURIComponent(id)}`, {
      query: { fields: "id,name,version,trashed,ownedByMe,capabilities(canEdit,canShare),owners(emailAddress,displayName)" },
    });
    if (r.trashed) throw new DriveError(404, "File is in the trash");
    return { id: r.id, name: r.name, version: String(r.version), ownedByMe: !!r.ownedByMe, canEdit: !!r.capabilities?.canEdit,
      owner: r.owners?.[0]?.emailAddress?.toLowerCase() };
  }

  /** Download content; returns {content, version}. */
  async read(id) {
    const m = await this.meta(id);
    const content = await this.#req("GET", `/drive/v3/files/${encodeURIComponent(id)}`, { query: { alt: "media" }, raw: true });
    return { content, version: m.version };
  }

  async update(id, content, mimeType = "application/json") {
    const r = await this.#req("PATCH", `/upload/drive/v3/files/${encodeURIComponent(id)}`, {
      query: { uploadType: "media", fields: "id,version" }, body: content, headers: { "Content-Type": mimeType },
    });
    return { version: String(r.version) };
  }

  async share(id, email) {
    const r = await this.#req("POST", `/drive/v3/files/${encodeURIComponent(id)}/permissions`, {
      query: { sendNotificationEmail: "false", fields: "id" }, json: { type: "user", role: "writer", emailAddress: email },
    });
    return r.id;
  }

  async permissions(id) {
    const r = await this.#req("GET", `/drive/v3/files/${encodeURIComponent(id)}/permissions`, { query: { fields: "permissions(id,emailAddress,role)" } });
    return (r.permissions || []).map((p) => ({ ...p, emailAddress: (p.emailAddress || "").toLowerCase() }));
  }

  async unshare(id, email) {
    const p = (await this.permissions(id)).find((x) => x.emailAddress === email.toLowerCase() && x.role !== "owner");
    if (p) await this.#req("DELETE", `/drive/v3/files/${encodeURIComponent(id)}/permissions/${encodeURIComponent(p.id)}`);
  }

  async remove(id) { await this.#req("DELETE", `/drive/v3/files/${encodeURIComponent(id)}`); }

  /** Token marking "now" in this user's Drive change feed. */
  async startPageToken() {
    const r = await this.#req("GET", "/drive/v3/changes/startPageToken");
    return r.startPageToken;
  }
  /** One cheap call: which files (that this app can see) changed since `token`? */
  async changes(token) {
    const ids = new Set();
    let page = token, next = token;
    while (page) {
      const r = await this.#req("GET", "/drive/v3/changes", {
        query: { pageToken: page, spaces: "drive,appDataFolder", includeRemoved: "true", pageSize: "1000", fields: "nextPageToken,newStartPageToken,changes(fileId,removed)" },
      });
      for (const c of r.changes || []) ids.add(c.fileId);
      page = r.nextPageToken || null;
      if (r.newStartPageToken) next = r.newStartPageToken;
    }
    return { fileIds: ids, token: next };
  }
}
