# CredSafe

CredSafe is a family password manager. Everything is encrypted on your own device before it syncs to
your own Google Drive or OneDrive. This repository holds only the app's code and the Android app —
no passwords or personal data.

## Use it in a browser (computer, iPhone, Android)

Open **https://eric5474.github.io/famvault-app/** and tap **Continue with Google** or **Continue with Microsoft**.
On a phone you can add it to your home screen (Chrome ⋮ → *Add to Home screen*, Safari Share → *Add to Home Screen*).

## Android app

Test version 0.1.11.

**Download:** [CredSafe-android-0.1.11.apk](https://github.com/eric5474/famvault-app/raw/main/android/CredSafe-android-0.1.11.apk)
(5 MB, Android 8 or newer)

The app adds **Import → Directly from an app on this phone**: it moves passwords *and passkeys* from
1Password, Google Password Manager, Bitwarden or Dashlane into CredSafe without an export file.

To install:

1. Open the download link above on your Android phone.
2. When Android asks, allow your browser to **install unknown apps** (Settings opens; switch it on, go back).
3. Tap **Install**. If Play Protect warns about an unknown app, tap **More details → Install anyway**.
4. Open CredSafe and sign in with the same Google or Microsoft account you use on the web.

> **Test version.** It isn't on the Play Store yet, so updates come as a new download here.
> Any Google account can now sign in (the app is no longer limited to test users).

**Updating:** install the new file over the old one.

To check the file you downloaded is the real one, its SHA-256 is:
`8e4e4869236422e647287b978d3459cdf9120440ec6fc966a144b483d94b6653`

## Backup on your phone

In the Android app, **Settings → Backup on this phone → Turn on phone backup** and choose where to keep
the file (for example `Downloads/CredSafe-backup.json`). CredSafe updates it by itself whenever a
password or passkey changes. The file is encrypted and stays on the phone even if CredSafe is uninstalled.

- **Updating the app** keeps everything; nothing to do.
- **After reinstalling or on a reset phone:** open CredSafe, tap **Restore from a backup file**, pick the
  file, and enter your **Secret Key** (Emergency Kit) and **master password**. Passwords, passkeys, notes,
  cards and family contacts come back. Then Settings → Back up & sync connects Google Drive or OneDrive again.
- On iPhone or a computer, **Download backup file** in Settings saves the same file by hand.
- Chats aren't in the backup.

## Sharing with the family

Your **Personal** vault is private: only you can see it. The **Family** vault holds just the passwords
you choose to share, like Wi-Fi, Netflix or the electricity account.

- **Set it up once:** Family & recovery → **Set up Family vault**, and tick who's in it.
- **Share one password:** open it and tap **Share with family**. It moves from Personal to Family.
- **Share several:** open Personal and tap **Share some with family**, then tick them.
- **Take one back:** open it in Family and tap **Make personal**. It's removed from everyone else's
  CredSafe (they may already have seen it, so change the password if that matters).
- **New family member:** after you verify them, CredSafe asks whether to add them to the Family vault.

Everyone in the Family vault can see, add and edit its passwords. Only the person who set it up can
add or remove people.

## Fingerprint and face unlock

In **Settings → Security → Unlock with fingerprint or face**, enter your master password once and
confirm with your finger or face. After that CredSafe opens with your fingerprint or face.

- **Android app (0.1.9 or newer):** uses Android's fingerprint or face unlock. The key is kept in the
  phone's secure hardware and Android wipes it if fingerprints or faces are added or removed.
- **iPhone, iPad, Mac and Windows (in the browser):** uses Face ID, Touch ID or Windows Hello. Needs a
  recent browser (Safari on iOS 18 or later, or Chrome). If your browser can't do it, Settings says so.
- You still need your master password every 2 weeks, after changing it, and on a new device.
- Optional: also ask for your fingerprint or face before showing or copying a password.
- Anyone whose fingerprint or face is set up on that phone or computer can open CredSafe there.

## Family chat

Open **Chats** to send messages, photos and videos (up to 100 MB each) to a family member.
Everything is encrypted on your phone first; only you and the person you're chatting with
can read it. Chats are kept only on your phones. Google Drive only passes new messages along
(encrypted) and they're deleted from it as soon as the other phone has them. You can turn on
disappearing messages (24 hours or 7 days after they're seen) and Keep the ones you want.

To chat, both of you need CredSafe 0.1.5 or newer and each other's **latest** contact card:
if someone shows "Can't chat yet", tap them and send your link again (they do the same).
Chat currently works between Google accounts.
