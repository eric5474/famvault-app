// "This device only" storage: the same small interface as GoogleDrive / OneDrive, but the files live in
// this browser's / phone's own storage (IndexedDB) and never leave it. Used when someone starts
// FamVault without a Google or Microsoft account. Later, FamVault.moveToProvider() copies the account
// to Google Drive or OneDrive so it's backed up and can sync and be shared.
import { DriveError } from "./drive.js";

const newId = () => "local-" + [...crypto.getRandomValues(new Uint8Array(12))].map((b) => b.toString(16).padStart(2, "0")).join("");

export class LocalDrive {
  /** @param {{store: {get,set,del,keys}}} deps — the same store FamVault uses; files are kept under "ld:" */
  constructor({ store }) { this.store = store; }

  async #file(id) {
    const f = await this.store.get(`ld:file:${id}`);
    if (!f) throw new DriveError(404, "File not found on this device");
    return f;
  }

  /** A stable made-up address for this device's account (CredSafe's key derivation needs one). */
  async whoami() {
    let me = await this.store.get("ld:identity");
    if (!me) { me = { email: `${newId()}@this-device.famvault`, name: "" }; await this.store.set("ld:identity", me); }
    return { email: me.email, name: me.name };
  }

  /** Use a real email for this device's account (signed up with email, vaults kept on the phone). */
  async setIdentity(email, name = "") { await this.store.set("ld:identity", { email: String(email).trim().toLowerCase(), name }); }

  async findAppData(name) {
    for (const k of await this.store.keys("ld:file:")) {
      const f = await this.store.get(k);
      if (f && f.name === name && f.appData) return { id: f.id, name: f.name, version: String(f.version) };
    }
    return null;
  }

  async create({ name, content, appData = false }) {
    const f = { id: newId(), name, content, appData, version: 1 };
    await this.store.set(`ld:file:${f.id}`, f);
    return { id: f.id, version: "1" };
  }

  async meta(id) {
    const f = await this.#file(id);
    return { id, name: f.name, version: String(f.version), ownedByMe: true, canEdit: true };
  }

  async read(id) {
    const f = await this.#file(id);
    return { content: f.content, version: String(f.version) };
  }

  async update(id, content) {
    const f = await this.#file(id);
    f.content = content; f.version += 1;
    await this.store.set(`ld:file:${id}`, f);
    return { version: String(f.version) };
  }

  async share() { throw new DriveError(400, "Vaults kept on this device only can't be shared. Move CredSafe to Google Drive or OneDrive first (Settings → Back up & sync)."); }
  async permissions() { return [{ id: "owner", emailAddress: "", role: "owner" }]; }
  async unshare() { /* nothing is shared */ }
  async remove(id) { await this.store.del(`ld:file:${id}`); }

  // Nothing else can change these files, so there are never outside changes to pick up.
  async startPageToken() { return "local"; }
  async changes(token) { return { fileIds: new Set(), token: token || "local" }; }
}
