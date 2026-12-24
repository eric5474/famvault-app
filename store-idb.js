// Tiny IndexedDB key-value store used by the web app (same interface as MemoryStore).
// Holds only encrypted vault copies, wrapped keys and the Secret Key for this device.
const DB = "famvault", OS = "kv";

function open() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(OS);
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

export class IdbStore {
  constructor() { this.db = open(); }
  async #tx(mode, fn) {
    const db = await this.db;
    return new Promise((resolve, reject) => {
      const t = db.transaction(OS, mode);
      const req = fn(t.objectStore(OS));
      t.oncomplete = () => resolve(req?.result);
      t.onerror = () => reject(t.error);
    });
  }
  get(k) { return this.#tx("readonly", (s) => s.get(k)); }
  set(k, v) { return this.#tx("readwrite", (s) => s.put(v, k)); }
  del(k) { return this.#tx("readwrite", (s) => s.delete(k)); }
  async keys(prefix = "") { return ((await this.#tx("readonly", (s) => s.getAllKeys())) || []).filter((k) => String(k).startsWith(prefix)); }
}
