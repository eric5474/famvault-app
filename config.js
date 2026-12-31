// FamVault configuration. Fill in after registering the app with Google and/or Microsoft
// (see README → "Google setup" and "Microsoft setup"). Leave one empty to hide that button.
// These values are not secret: they identify the app, and only work from your own web address.
export default {
  mode: "live",
  googleClientId: "1039058397041-nk6seenu2jk4af48p9rrkr8e4110t759.apps.googleusercontent.com",     // OAuth client ID, e.g. 1234-abc.apps.googleusercontent.com
  googleApiKey: "AIzaSyAsv5v3iq_zKRxQ5WV5_hiYlEwxO-qSVbA",       // API key (restricted to the Google Picker API and your web address)
  googleAppId: "1039058397041",        // Google Cloud project number (digits only), used by the file picker
  microsoftClientId: "",  // Application (client) ID from Microsoft Entra app registrations
  // CredSafe Cloud (worker/ on Cloudflare): email sign-up / log in and optional sync. The Android app and the
  // GitHub Pages copy call it here; the copy served by the Worker itself would also find it at "api".
  credsafeApi: "https://credsafe.e54740040.workers.dev/api",
};
