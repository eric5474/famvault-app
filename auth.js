// Sign-in for the two places a FamVault can live: Google (Drive) and Microsoft (OneDrive).
//   mode "live": Google Identity Services + Google Picker, and Microsoft sign-in (OAuth with PKCE,
//                in a popup that comes back to auth-callback.html).
//   mode "mock": the local emulators in dev/mock-drive.mjs, for testing.
// Tokens are kept in sessionStorage only (gone when the browser tab closes).
import { VAULT_MIME } from "./drive.js";
import { native } from "./native.js";

export const GOOGLE_SCOPES = "https://www.googleapis.com/auth/drive.appdata https://www.googleapis.com/auth/drive.file";
export const MS_SCOPES = "openid profile offline_access User.Read Files.ReadWrite.AppFolder";
export const MS_SHARED_SCOPES = MS_SCOPES + " Files.ReadWrite.All";
const MS_AUTHORITY = "https://login.microsoftonline.com/common/oauth2/v2.0";

export class AuthNeeded extends Error {
  constructor(provider, shared = false) {
    super(provider === "microsoft" ? (shared ? "Allow CredSafe to open vaults shared with you in OneDrive" : "Please sign in to Microsoft again") : "Please reconnect Google Drive");
    this.provider = provider; this.shared = shared;
  }
}

function loadScript(src) {
  return new Promise((resolve, reject) => {
    if (document.querySelector(`script[src="${src}"]`)) return resolve();
    const s = document.createElement("script");
    s.src = src; s.async = true; s.onload = resolve; s.onerror = () => reject(new Error("Couldn't load the sign-in window. Check your connection."));
    document.head.append(s);
  });
}

function tokenSlot(key) {
  let t = null;
  try { t = JSON.parse(sessionStorage.getItem(key)); } catch { /* */ }
  return {
    get: () => t,
    set: (v) => { t = v; try { sessionStorage.setItem(key, JSON.stringify(v)); } catch { /* */ } },
    clear: () => { t = null; try { sessionStorage.removeItem(key); } catch { /* */ } },
    fresh: () => !!t && t.exp > Date.now() + 60e3,
  };
}

const b64u = (bytes) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export function createAuth(config) {
  if (native.available && config.mode !== "mock") return createNativeAuth(config);
  const mock = config.mode === "mock";
  const enabled = mock ? (config.providers || ["google", "microsoft"])
    : [config.googleClientId && "google", config.microsoftClientId && "microsoft"].filter(Boolean);

  // ---------------- Google ----------------
  const g = tokenSlot("famvault.token");
  let tokenClient = null;
  const google = {
    provider: "google",
    hasToken: () => (mock ? !!g.get() : g.fresh()),
    /** Must be called from a click (opens Google's popup). In mock mode pass {email, name}. */
    async signIn({ email, name, hint } = {}) {
      if (mock) {
        email = email || hint;
        if (!email) throw new Error("Enter the Google account email");
        const r = await (await fetch(`${config.driveBase}/mock/login`, { method: "POST", body: JSON.stringify({ email, name }) })).json();
        return g.set({ value: r.token, exp: Date.now() + 365 * 864e5 });
      }
      if (!tokenClient) {
        await loadScript("https://accounts.google.com/gsi/client");
        tokenClient = window.google.accounts.oauth2.initTokenClient({ client_id: config.googleClientId, scope: GOOGLE_SCOPES, callback: () => {} });
      }
      await new Promise((resolve, reject) => {
        tokenClient.callback = (resp) => {
          if (resp.error) return reject(new Error(resp.error_description || resp.error));
          if (!window.google.accounts.oauth2.hasGrantedAllScopes(resp, ...GOOGLE_SCOPES.split(" "))) return reject(new Error("CredSafe needs access to its own files in your Google Drive to sync."));
          g.set({ value: resp.access_token, exp: Date.now() + (resp.expires_in - 60) * 1000 });
          resolve();
        };
        tokenClient.error_callback = (e) => reject(new Error(e.message || "Google sign-in was closed"));
        tokenClient.requestAccessToken({ login_hint: hint });
      });
    },
    async getToken() {
      const t = g.get();
      if (t && (mock || t.exp > Date.now())) return t.value;
      throw new AuthNeeded("google");
    },
    signOut() {
      const t = g.get();
      if (!mock && t && window.google?.accounts?.oauth2) window.google.accounts.oauth2.revoke(t.value, () => {});
      g.clear();
    },
    /** Google's file picker, so the user can open vaults shared with them (Drive's drive.file rule). Resolves to the picked file ids. */
    async pickVaultFiles(fileIds = []) {
      if (mock) {
        if (!fileIds.length) throw new Error("In test mode, paste the invite code instead");
        for (const fileId of fileIds) {
          const r = await fetch(`${config.driveBase}/mock/pick`, { method: "POST", headers: { Authorization: `Bearer ${g.get().value}` }, body: JSON.stringify({ fileId }) });
          if (!r.ok) throw new Error("You don't have access to that vault yet. Ask the owner to add you.");
        }
        return fileIds;
      }
      await loadScript("https://apis.google.com/js/api.js");
      await new Promise((r) => window.gapi.load("picker", r));
      const P = window.google.picker;
      const view = new P.DocsView(P.ViewId.DOCS).setMimeTypes(VAULT_MIME).setIncludeFolders(false);
      if (fileIds.length && typeof view.setFileIds === "function") view.setFileIds(fileIds.join(","));
      return new Promise((resolve, reject) => {
        const b = new P.PickerBuilder().addView(view).setOAuthToken(g.get().value).setDeveloperKey(config.googleApiKey).setAppId(config.googleAppId)
          .setTitle(fileIds.length > 1 ? `Select all ${fileIds.length} shared CredSafe vaults` : "Choose the shared CredSafe vault");
        if (fileIds.length > 1) b.enableFeature(P.Feature.MULTISELECT_ENABLED);
        b.setCallback((d) => {
          if (d.action === P.Action.PICKED) resolve(d.docs.map((x) => x.id));
          else if (d.action === P.Action.CANCEL) reject(new Error("No vault chosen"));
        }).build().setVisible(true);
      });
    },
    async pickVaultFile(fileId) { return (await this.pickVaultFiles(fileId ? [fileId] : []))[0]; },
  };

  // ---------------- Microsoft ----------------
  const m = tokenSlot("famvault.token.ms");
  const redirectUri = () => new URL("auth-callback.html", location.href).href.split("#")[0];

  async function msPopup({ hint, shared }) {
    const verifier = b64u(crypto.getRandomValues(new Uint8Array(32)));
    const challenge = b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
    const state = b64u(crypto.getRandomValues(new Uint8Array(16)));
    const scope = shared ? MS_SHARED_SCOPES : MS_SCOPES;
    const q = new URLSearchParams({ client_id: config.microsoftClientId, response_type: "code", redirect_uri: redirectUri(), response_mode: "query",
      scope, state, code_challenge: challenge, code_challenge_method: "S256", prompt: hint ? "login" : "select_account" });
    if (hint) q.set("login_hint", hint);
    const popup = window.open(`${MS_AUTHORITY}/authorize?${q}`, "famvault-ms", "width=480,height=640");
    if (!popup) throw new Error("Allow pop-ups for this site to sign in with Microsoft");
    const params = await new Promise((resolve, reject) => {
      const bc = "BroadcastChannel" in window ? new BroadcastChannel("famvault-auth") : null;
      const done = (p) => { clearInterval(timer); bc?.close(); try { popup.close(); } catch { /* */ } resolve(p); };
      if (bc) bc.onmessage = (e) => { if (e.data?.state === state) done(new URLSearchParams(e.data.search)); };
      const timer = setInterval(() => {
        let href = null;
        try { href = popup.location.href; } catch { /* still on Microsoft's site */ }
        if (href && href.startsWith(redirectUri())) return done(new URL(href).searchParams);
        if (popup.closed) { clearInterval(timer); bc?.close(); reject(new Error("Microsoft sign-in was closed")); }
      }, 300);
    });
    if (params.get("error")) throw new Error(params.get("error_description") || params.get("error"));
    if (params.get("state") !== state) throw new Error("Sign-in answer didn't match. Try again.");
    await msToken({ grant_type: "authorization_code", code: params.get("code"), redirect_uri: redirectUri(), code_verifier: verifier, scope }, shared);
  }
  async function msToken(form, shared) {
    const r = await fetch(`${MS_AUTHORITY}/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: config.microsoftClientId, ...form }) });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error_description?.split("\r\n")[0] || "Microsoft sign-in failed");
    m.set({ value: j.access_token, refresh: j.refresh_token, exp: Date.now() + (j.expires_in - 60) * 1000, shared: !!(shared || m.get()?.shared) });
  }

  const microsoft = {
    provider: "microsoft",
    hasToken: () => !!m.get() && (mock || m.fresh() || !!m.get().refresh),
    hasShared: () => !!m.get()?.shared,
    async signIn({ email, name, hint } = {}) {
      if (mock) {
        email = email || hint;
        if (!email) throw new Error("Enter the Microsoft account email");
        const r = await (await fetch(`${config.driveBase}/mockms/login`, { method: "POST", body: JSON.stringify({ email, name }) })).json();
        return m.set({ value: r.token, exp: Date.now() + 365 * 864e5, email });
      }
      await msPopup({ hint });
    },
    /** One-time extra permission, asked when opening a vault someone shares from their OneDrive. */
    async allowShared() {
      if (mock) {
        const email = m.get()?.email;
        const r = await (await fetch(`${config.driveBase}/mockms/login`, { method: "POST", body: JSON.stringify({ email, shared: true }) })).json();
        return m.set({ ...m.get(), value: r.token, shared: true });
      }
      await msPopup({ shared: true });
    },
    async getToken({ shared = false } = {}) {
      const t = m.get();
      if (!t) throw new AuthNeeded("microsoft");
      if (shared && !t.shared) throw new AuthNeeded("microsoft", true);
      if (mock || t.exp > Date.now()) return t.value;
      if (t.refresh) {
        try { await msToken({ grant_type: "refresh_token", refresh_token: t.refresh, scope: t.shared ? MS_SHARED_SCOPES : MS_SCOPES }, t.shared); return m.get().value; }
        catch { /* fall through */ }
      }
      throw new AuthNeeded("microsoft");
    },
    signOut() { m.clear(); },
  };

  const local = { provider: "local", hasToken: () => true, async signIn() {}, async getToken() { return ""; }, signOut() {} }; // "this device only": nothing to sign in to
  return { mode: mock ? "mock" : "live", enabled, google, microsoft, local, of: (p) => (p === "microsoft" ? microsoft : p === "local" ? local : google) };
}

// ---------------- inside the FamVault Android app ----------------
// Google blocks its sign-in pages inside app WebViews, so the app signs in natively and hands
// the page a Drive / OneDrive access token. Tokens stay in memory and sessionStorage only.
function createNativeAuth(config) {
  const g = tokenSlot("famvault.token");
  const m = tokenSlot("famvault.token.ms");
  const fail = (r) => { const e = new Error(r.message || "Sign-in failed"); e.code = r.code; throw e; };
  const google = {
    provider: "google",
    hasToken: () => g.fresh(),
    async signIn({ hint, email } = {}) {
      const r = await native.call("signInGoogle", hint || email || "");
      if (!r.ok) fail(r);
      g.set({ value: r.accessToken, exp: Date.now() + r.expiresIn * 1000 });
    },
    async getToken() { if (g.fresh()) return g.get().value; throw new AuthNeeded("google"); },
    signOut() { g.clear(); try { window.FamVaultAndroid.signOutGoogle(); } catch { /* */ } },
    /** No Google file picker on Android: a vault someone shared opens directly once it has been opened
     *  on FamVault's website (Drive's permission belongs to the app, not the device). */
    async pickVaultFile(fileId) { return fileId; },
  };
  const microsoft = {
    provider: "microsoft",
    hasToken: () => !!m.get() && (m.fresh() || !!m.get().refresh),
    hasShared: () => !!m.get()?.shared,
    async signIn({ hint, email } = {}) {
      const r = await native.call("signInMicrosoft", config.microsoftClientId || "", false, hint || email || "");
      if (!r.ok) fail(r);
      m.set({ value: r.accessToken, refresh: r.refreshToken, exp: Date.now() + (r.expiresIn - 60) * 1000, shared: !!r.shared });
    },
    async allowShared() {
      const r = await native.call("signInMicrosoft", config.microsoftClientId || "", true, "");
      if (!r.ok) fail(r);
      m.set({ value: r.accessToken, refresh: r.refreshToken, exp: Date.now() + (r.expiresIn - 60) * 1000, shared: true });
    },
    async getToken({ shared = false } = {}) {
      const t = m.get();
      if (!t) throw new AuthNeeded("microsoft");
      if (shared && !t.shared) throw new AuthNeeded("microsoft", true);
      if (t.exp > Date.now()) return t.value;
      if (t.refresh) {
        const r = await native.call("refreshMicrosoft", config.microsoftClientId || "", t.refresh, !!t.shared);
        if (r.ok) { m.set({ value: r.accessToken, refresh: r.refreshToken || t.refresh, exp: Date.now() + (r.expiresIn - 60) * 1000, shared: !!t.shared }); return r.accessToken; }
      }
      throw new AuthNeeded("microsoft");
    },
    signOut() { m.clear(); },
  };
  const enabled = ["google", config.microsoftClientId && "microsoft"].filter(Boolean);
  const local = { provider: "local", hasToken: () => true, async signIn() {}, async getToken() { return ""; }, signOut() {} };
  return { mode: "android", enabled, google, microsoft, local, of: (p) => (p === "microsoft" ? microsoft : p === "local" ? local : google) };
}
