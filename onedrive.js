// Microsoft OneDrive storage adapter (Microsoft Graph v1.0, plain fetch).
// Same small interface as GoogleDrive in drive.js, so the core doesn't care which one it has.
//
// Permissions asked for at sign-in:
//   User.Read                 – your name and email
//   Files.ReadWrite.AppFolder – a private "Apps/FamVault" folder in your OneDrive (account file,
//                               personal vault, and the shared vaults you own)
//   offline_access            – stay signed in while FamVault is open
// Asked only when you open a vault someone else shares from their OneDrive:
//   Files.ReadWrite.All       – Microsoft has no narrower permission for opening a file that
//                               another person shared with you. FamVault only ever opens the
//                               vault files you choose.
//
// File ids are "driveId:itemId", because a shared vault lives in the owner's drive.
import { DriveError } from "./drive.js";

const sep = (id) => {
  const i = String(id).indexOf(":");
  if (i < 0) throw new DriveError(404, "Not a OneDrive file id");
  return [id.slice(0, i), id.slice(i + 1)];
};

export class OneDrive {
  /** @param {{base?: string, getToken: (opts?: {shared?: boolean}) => Promise<string>}} opts */
  constructor({ base = "https://graph.microsoft.com", getToken }) {
    this.base = base.replace(/\/$/, "");
    this.getToken = getToken;
    this.myDrive = null;
  }

  async #req(method, path, { query, json, body, headers = {}, raw = false, shared = false } = {}) {
    const url = new URL(this.base + "/v1.0" + path);
    for (const [k, v] of Object.entries(query || {})) url.searchParams.set(k, v);
    const token = await this.getToken({ shared });
    const res = await fetch(url, {
      method,
      headers: { Authorization: `Bearer ${token}`, ...(json ? { "Content-Type": "application/json" } : {}), ...headers },
      body: json ? JSON.stringify(json) : body,
    });
    if (!res.ok) {
      let msg = `OneDrive request failed (${res.status})`;
      try { const e = await res.json(); msg = e.error?.message || msg; } catch { /* */ }
      throw new DriveError(res.status, msg);
    }
    if (raw) return res.text();
    if (res.status === 204) return null;
    const t = await res.text();
    return t ? JSON.parse(t) : null;
  }

  async #mine() {
    // read from the app folder itself, which the narrow AppFolder permission can always see
    if (!this.myDrive) this.myDrive = (await this.#req("GET", "/me/drive/special/approot", { query: { $select: "id,parentReference" } })).parentReference.driveId;
    return this.myDrive;
  }
  async #itemPath(id) {
    const [d, i] = sep(id);
    return { path: `/drives/${encodeURIComponent(d)}/items/${encodeURIComponent(i)}`, shared: d !== (await this.#mine()) };
  }
  #toId(item) { return `${item.parentReference.driveId}:${item.id}`; }

  async whoami() {
    const r = await this.#req("GET", "/me", { query: { $select: "displayName,mail,userPrincipalName" } });
    const email = (r.mail || r.userPrincipalName || "").toLowerCase();
    return { email, name: r.displayName || email };
  }

  async findAppData(name) {
    try {
      const r = await this.#req("GET", `/me/drive/special/approot:/${encodeURIComponent(name)}`, { query: { $select: "id,cTag,parentReference" } });
      return { id: this.#toId(r), name, version: r.cTag };
    } catch (e) { if (e.notFound) return null; throw e; }
  }

  /** Everything goes in the private app folder; shared vaults are then shared from there. */
  async create({ name, content, mimeType = "application/json" }) {
    const r = await this.#req("PUT", `/me/drive/special/approot:/${encodeURIComponent(name)}:/content`, {
      query: { "@microsoft.graph.conflictBehavior": "fail" }, body: content, headers: { "Content-Type": mimeType },
    });
    return { id: this.#toId(r), version: r.cTag };
  }

  async meta(id) {
    const { path, shared } = await this.#itemPath(id);
    const r = await this.#req("GET", path, { shared, query: { $select: "id,name,cTag,parentReference,createdBy,deleted" } });
    if (r.deleted) throw new DriveError(404, "File was deleted");
    return { id, name: r.name, version: r.cTag, ownedByMe: !shared, canEdit: true, owner: (r.createdBy?.user?.email || "").toLowerCase() || undefined };
  }

  async read(id) {
    const m = await this.meta(id);
    const { path, shared } = await this.#itemPath(id);
    const content = await this.#req("GET", `${path}/content`, { shared, raw: true });
    return { content, version: m.version };
  }

  async update(id, content, mimeType = "application/json") {
    const { path, shared } = await this.#itemPath(id);
    const r = await this.#req("PUT", `${path}/content`, { shared, body: content, headers: { "Content-Type": mimeType } });
    return { version: r.cTag };
  }

  /** Give one person edit access, without Microsoft sending them an email. */
  async share(id, email) {
    const { path } = await this.#itemPath(id);
    const r = await this.#req("POST", `${path}/invite`, {
      json: { recipients: [{ email }], roles: ["write"], requireSignIn: true, sendInvitation: false },
    });
    return r?.value?.[0]?.id;
  }

  async permissions(id) {
    const { path, shared } = await this.#itemPath(id);
    const r = await this.#req("GET", `${path}/permissions`, { shared });
    return (r.value || []).map((p) => {
      const u = p.grantedToV2?.user || p.grantedTo?.user || p.grantedToIdentitiesV2?.[0]?.user || {};
      const owner = (p.roles || []).includes("owner");
      return { id: p.id, emailAddress: String(u.email || p.invitation?.email || "").toLowerCase(), role: owner ? "owner" : (p.roles || []).includes("write") ? "writer" : "reader" };
    });
  }

  async unshare(id, email) {
    const p = (await this.permissions(id)).find((x) => x.emailAddress === email.toLowerCase() && x.role !== "owner");
    if (!p) return;
    const { path } = await this.#itemPath(id);
    await this.#req("DELETE", `${path}/permissions/${encodeURIComponent(p.id)}`);
  }

  async remove(id) {
    const { path } = await this.#itemPath(id);
    await this.#req("DELETE", path);
  }

  // Change detection. OneDrive's delta feed doesn't cover files in other people's drives, so
  // the token is simply each watched file's content tag: one call lists the app folder, plus
  // one small call per vault shared with you from someone else's OneDrive.
  async startPageToken() { return JSON.stringify(await this.#tags([])); }
  async #tags(watchIds) {
    const tags = {};
    const r = await this.#req("GET", "/me/drive/special/approot/children", { query: { $select: "id,cTag,parentReference", $top: "999" } });
    for (const it of r.value || []) tags[this.#toId(it)] = it.cTag;
    for (const id of watchIds) {
      if (id in tags) continue;
      try { tags[id] = (await this.meta(id)).version; } catch (e) { tags[id] = e.notFound || e.forbidden ? "gone" : tags[id]; }
    }
    return tags;
  }
  async changes(token, watchIds = []) {
    let old = {};
    try { old = JSON.parse(token || "{}"); } catch { /* fresh */ }
    const now = await this.#tags(watchIds);
    const fileIds = new Set();
    for (const id of new Set([...Object.keys(now), ...watchIds])) if (now[id] !== old[id]) fileIds.add(id);
    return { fileIds, token: JSON.stringify(now) };
  }
}
