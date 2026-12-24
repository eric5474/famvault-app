// FamVault configuration. Fill in after creating a Google Cloud project (see README → "Google setup").
// These values are not secret: they identify the app to Google, and only work from your own web address.
export default {
  mode: "google",
  googleClientId: "",   // OAuth client ID, e.g. 1234-abc.apps.googleusercontent.com
  googleApiKey: "",     // API key (restricted to the Google Picker API and your web address)
  googleAppId: "",      // Cloud project number (digits only), used by the file picker
};
