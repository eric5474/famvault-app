// Google sign-in (access token for Drive) and the Drive file picker.
// mode "google": real Google Identity Services + Google Picker.
// mode "mock":   the local Drive emulator (dev/mock-drive.mjs) for testing.
import { VAULT_MIME } from "./drive.js";

export const SCOPES = "https://www.googleapis.com/auth/drive.appdata https://www.googleapis.com/auth/drive.file";
const TOKEN_KEY = "famvault.token";

export class AuthNeeded extends Error { constructor() { super("Please reconnect Google Drive"); } }

function loadScript(src) {
  return new Promise((resolve, reject) => {
    if (document.querySelector(`script[src="${src}"]`)) return resolve();
    const s = document.createElement("script");
    s.src = src; s.async = true; s.onload = resolve; s.onerror = () => reject(new Error("Couldn't load Google sign-in. Check your connection."));
    document.head.append(s);
  });
}

export function createAuth(config) {
  const saved = (() => { try { return JSON.parse(sessionStorage.getItem(TOKEN_KEY)); } catch { return null; } })();
  let token = saved && saved.exp > Date.now() + 60e3 ? saved : null;
  const keep = (t) => { token = t; try { sessionStorage.setItem(TOKEN_KEY, JSON.stringify(t)); } catch { /* */ } };
  const forget = () => { token = null; try { sessionStorage.removeItem(TOKEN_KEY); } catch { /* */ } };

  if (config.mode === "mock") {
    return {
      mode: "mock",
      hasToken: () => !!token,
      async signIn({ email, name, hint } = {}) {
        email = email || hint;
        if (!email) throw new Error("Enter your Google account email");
        const r = await (await fetch(`${config.driveBase}/mock/login`, { method: "POST", body: JSON.stringify({ email, name }) })).json();
        keep({ value: r.token, exp: Date.now() + 365 * 864e5 });
      },
      async getToken() { if (!token) throw new AuthNeeded(); return token.value; },
      signOut: forget,
      async pickVaultFile(fileId) {
        if (!fileId) throw new Error("In test mode, paste the invite code instead");
        const r = await fetch(`${config.driveBase}/mock/pick`, { method: "POST", headers: { Authorization: `Bearer ${token.value}` }, body: JSON.stringify({ fileId }) });
        if (!r.ok) throw new Error("You don't have access to that vault yet. Ask the owner to add you.");
        return fileId;
      },
    };
  }

  let tokenClient = null;
  async function ensureClient() {
    if (tokenClient) return;
    await loadScript("https://accounts.google.com/gsi/client");
    tokenClient = window.google.accounts.oauth2.initTokenClient({ client_id: config.googleClientId, scope: SCOPES, callback: () => {} });
  }
  return {
    mode: "google",
    hasToken: () => !!token && token.exp > Date.now() + 60e3,
    /** Must be called from a click (opens Google's popup). */
    async signIn({ hint } = {}) {
      await ensureClient();
      await new Promise((resolve, reject) => {
        tokenClient.callback = (resp) => {
          if (resp.error) return reject(new Error(resp.error_description || resp.error));
          if (!window.google.accounts.oauth2.hasGrantedAllScopes(resp, ...SCOPES.split(" "))) return reject(new Error("FamVault needs access to its own files in your Google Drive to sync."));
          keep({ value: resp.access_token, exp: Date.now() + (resp.expires_in - 60) * 1000 });
          resolve();
        };
        tokenClient.error_callback = (e) => reject(new Error(e.message || "Google sign-in was closed"));
        tokenClient.requestAccessToken({ prompt: token ? "" : "", login_hint: hint });
      });
    },
    async getToken() {
      if (token && token.exp > Date.now()) return token.value;
      throw new AuthNeeded();
    },
    signOut() {
      if (token && window.google?.accounts?.oauth2) window.google.accounts.oauth2.revoke(token.value, () => {});
      forget();
    },
    /** Opens Google's file picker so the user can open a vault shared with them. */
    async pickVaultFile(fileId) {
      await loadScript("https://apis.google.com/js/api.js");
      await new Promise((r) => window.gapi.load("picker", r));
      const g = window.google.picker;
      const view = new g.DocsView(g.ViewId.DOCS).setMimeTypes(VAULT_MIME).setIncludeFolders(false);
      if (fileId && typeof view.setFileIds === "function") view.setFileIds(fileId);
      return new Promise((resolve, reject) => {
        new g.PickerBuilder().addView(view).setOAuthToken(token.value).setDeveloperKey(config.googleApiKey).setAppId(config.googleAppId)
          .setTitle("Choose the shared FamVault vault").setCallback((d) => {
            if (d.action === g.Action.PICKED) resolve(d.docs[0].id);
            else if (d.action === g.Action.CANCEL) reject(new Error("No vault chosen"));
          }).build().setVisible(true);
      });
    },
  };
}
