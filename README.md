# FamVault

FamVault is a family password manager. Everything is encrypted on your own device before it syncs to
your own Google Drive or OneDrive. This repository holds only the app's code and the Android app —
no passwords or personal data.

## Use it in a browser (computer, iPhone, Android)

Open **https://eric5474.github.io/famvault-app/** and tap **Continue with Google** or **Continue with Microsoft**.
On a phone you can add it to your home screen (Chrome ⋮ → *Add to Home screen*, Safari Share → *Add to Home Screen*).

## Android app (test version 0.1.3)

**Download:** [FamVault-android-0.1.3.apk](https://github.com/eric5474/famvault-app/raw/main/android/FamVault-android-0.1.3.apk)
(7 MB, Android 8 or newer)

The app adds **Import → Directly from an app on this phone**: it moves passwords *and passkeys* from
1Password, Google Password Manager, Bitwarden or Dashlane into FamVault without an export file.

To install:

1. Open the download link above on your Android phone.
2. When Android asks, allow your browser to **install unknown apps** (Settings opens; switch it on, go back).
3. Tap **Install**. If Play Protect warns about an unknown app, tap **More details → Install anyway**.
4. Open FamVault and sign in with the same Google or Microsoft account you use on the web.

> **Test version.** Google and Microsoft sign-in in the Android app start working once the app is
> registered with them (in progress). Until then, choose **Start without an account**: your vault stays
> on the phone, and *Settings → Back up & sync* moves it to Google Drive or OneDrive later. It isn't on the Play Store yet, so updates come as a new download here.

**Updating:** install the new file over the old one.

To check the file you downloaded is the real one, its SHA-256 is:
`9de55177e708fa34e273ad3476e9795450b0e6bc42a2f63a4b94e626742f7010`
