# CredSafe

CredSafe is a family password manager. Everything is encrypted on your own device before it syncs to
your own Google Drive or OneDrive. This repository holds only the app's code and the Android app —
no passwords or personal data.

## Use it in a browser (computer, iPhone, Android)

Open **https://credsafe.e54740040.workers.dev** (or https://eric5474.github.io/famvault-app/) and tap
**Sign up with email** — or **Log in** if you already have an account. Google Drive and OneDrive work too.
On a phone you can add it to your home screen (Chrome ⋮ → *Add to Home screen*, Safari Share → *Add to Home Screen*).

## Android app

Test version 0.3.1.

**Download:** [CredSafe-android-0.3.1.apk](https://github.com/eric5474/famvault-app/raw/main/android/CredSafe-android-0.3.1.apk)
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
`8fdafa06db2e434fabcf1aab396243856fc19f92b06ed6ef6e5ac9d1c6234498`

## Your account and where your passwords live

- **Sign up with email** once. Later — on a new phone, after reinstalling, or on a computer — tap **Log in**
  with the same email, your **Secret Key** (Emergency Kit) and **master password**. Don't sign up again.
- By default your vaults stay **on your phone**, encrypted, and the Android app keeps a backup file in
  **Downloads/CredSafe** automatically. Logging in on a new phone asks for that file.
- **Settings → Storage** moves them to **CredSafe Cloud** (synced on all your devices, needed for sharing
  with family) or to your own **Google Drive / OneDrive**. Nothing readable ever leaves your devices: the
  server only stores encrypted data and a check value for logging in, never your password.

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

## Vaults and sharing with the family

Open **Vaults** to see your vaults and make new ones.

- **Personal** is only for you and is never shared.
- **Shared vaults:** make as many as you like (Home, Kids' school, Streaming…) with **Create vault**,
  even before you've added anyone, and even in "this device only" mode (they move to Google Drive or
  OneDrive with Settings → Back up & sync, and can be shared from then on).
- **Family group:** under Family, choose the people who are your family once. Tick **Share with family
  group** on any number of vaults. Everyone in the group gets all of them, and anyone you add to the group
  later gets them too. Taking someone out of the group takes them out of all those vaults (with new keys).
- **One invite code** opens all the family vaults at once: Vaults → *Open a vault someone shared with me*.
- **Moving passwords:** open a password and tap **Share** (choose the vault) or **Make personal**;
  or in Personal, **Share some** to move several at once.

Everyone in a shared vault can see, add and edit its passwords. Only its owner can add or remove people.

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

## Autofill on Android (0.3.1 or newer)

CredSafe can fill your usernames and passwords in other apps and websites, and save new ones.

1. **Turn it on once:** CredSafe → Settings → Autofill → **Turn on autofill**, then choose CredSafe.
   (On some phones it's under Android Settings → Passwords & accounts → Autofill service.)
2. **In Chrome**, also turn on Chrome → Settings → Autofill services → **Autofill using another service**.
   Firefox, Samsung Internet, Edge and Brave work without this.
3. **Tap a login box.** CredSafe suggests the logins saved for that website or app. Pick one, confirm with
   your fingerprint (or master password), and it fills in.
4. **Apps:** the first time, tap **Search CredSafe…**, find the login, and keep
   "Suggest the one I pick for … next time" ticked. Logins imported from Bitwarden or Google that already
   name the app are suggested straight away.
5. **New logins:** when you sign in or sign up somewhere new, Android asks whether to save it to CredSafe.
   On Android 8 CredSafe asks the next time you open it.
6. **Nothing appears?** Open CredSafe → Settings → Autofill → **Autofill check**. It says whether Android asked
   CredSafe, in which app, and which boxes it found. Send a screenshot of it if suggestions still don't show.

Safety: CredSafe only suggests a website login on that same site (amazon.in, not amazon.in.evil.io), and a
login for an app only on the app you linked it to. Suggestions show only names and usernames; the password
is read from your vault after you unlock, and nothing is sent to any server to fill.

## Share a login with someone who doesn't use CredSafe (0.3.1 or newer)

Open the item and tap **Share a link**. Choose how long the link works: **1 hour, 5 hours, 7 hours, 12 hours,
24 hours or 1 week**. Optionally:

- **Only the first person who opens it**: the link stops working after one view.
- **Also ask for a passcode**: CredSafe suggests one; tell it to the person separately (a phone call), not in
  the same message as the link.

Copy the link or tap **Send…** to share it by WhatsApp, SMS or email. The person opens it in any browser,
without an account, and sees a copy of the item with Copy buttons.

- The item is encrypted on your phone. The key is in the link after **#**, which browsers never send to any
  server, so CredSafe Cloud stores only scrambled data and can't read it. It's deleted when the link expires.
- Passkeys, 2-factor codes and old passwords are never shared. Later changes to the item aren't shown.
- **Settings → Shared links** lists your links, how often each was opened, and lets you **Remove** one
  straight away.
- Needs an email log-in (Settings → Storage → Add email log-in), since the links are kept on CredSafe Cloud.

## Family chat

Open **Chats** to send messages, photos and videos (up to 100 MB each) to a family member.
Everything is encrypted on your phone first; only you and the person you're chatting with
can read it. Chats are kept only on your phones. Google Drive only passes new messages along
(encrypted) and they're deleted from it as soon as the other phone has them. You can turn on
disappearing messages (24 hours or 7 days after they're seen) and Keep the ones you want.

To chat, both of you need CredSafe 0.1.5 or newer and each other's **latest** contact card:
if someone shows "Can't chat yet", tap them and send your link again (they do the same).
Chat currently works between Google accounts.
