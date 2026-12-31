// Bridge to the FamVault Android app (android/…/MainActivity.kt). In a normal browser this is inert.
// The app exposes window.FamVaultAndroid; every call answers later through window.__fvNative.resolve.
const bridge = typeof window !== "undefined" ? window.FamVaultAndroid : undefined;
const pending = new Map();
let seq = 0;
let backHandler = null;

if (typeof window !== "undefined") {
  window.__fvNative = {
    resolve(id, json) {
      const p = pending.get(id);
      if (!p) return;
      pending.delete(id);
      let data; try { data = JSON.parse(json); } catch { data = { ok: false, message: "Bad answer from the app" }; }
      p(data);
    },
    /** Android back button: close the top dialog or go back a screen. Returns true if handled. */
    back() { try { return !!(backHandler && backHandler()); } catch { return false; } },
  };
}

let info = null;
try { info = bridge ? JSON.parse(bridge.info()) : null; } catch { info = null; }

export const native = {
  available: !!bridge,
  info,
  canImportFromApps: !!info?.importFromApps,
  onBack(fn) { backHandler = fn; },
  /** Call a bridge method whose first argument is a callback id; resolves with its JSON answer. */
  call(method, ...args) {
    if (!bridge) return Promise.reject(new Error("Only available in the CredSafe Android app"));
    const id = `c${++seq}`;
    return new Promise((resolve) => { pending.set(id, resolve); bridge[method](id, ...args); });
  },
  openExternal(url) { if (bridge) bridge.openExternal(url); },
  /** Call a bridge method that answers right away (no callback). */
  sync(method, ...args) {
    if (!bridge || typeof bridge[method] !== "function") return null;
    try { return JSON.parse(bridge[method](...args)); } catch { return null; }
  },
  can(method) { return !!bridge && typeof bridge[method] === "function"; },
};
