# CredSafe

CredSafe is a family password manager. Everything is encrypted on your own device before it syncs to
your own Google Drive or OneDrive. This repository holds only the app's code and the Android app —
no passwords or personal data.

## Use it in a browser (computer, iPhone, Android)

Open **https://eric5474.github.io/famvault-app/** and tap **Continue with Google** or **Continue with Microsoft**.
On a phone you can add it to your home screen (Chrome ⋮ → *Add to Home screen*, Safari Share → *Add to Home Screen*).

## Android app (test version 0.1.10)

**Download:** [CredSafe-android-0.1.10.apk](https://github.com/eric5474/famvault-app/raw/main/android/CredSafe-android-0.1.10.apk)
(5 MB, Android 8 or newer)

The app adds **Import → Directly from an app on this phone**: it moves passwords *and passkeys* from
1Password, Google Password Manager, Bitwarden or Dashlane into CredSafe without an export file.

To install:

1. Open the download link above on your Android phone.
2. When Android asks, allow your browser to **install unknown apps** (Settings opens; switch it on, go back).
3. Tap **Install**. If Play Protect warns about an unknown app, tap **More details → Install anyway**.
4. Open CredSafe and sign in with the same Google or Microsoft account you use on the web.

> **Test version.** Google and Microsoft sign-in in the Android app start working once the app is
> registered with them (in progress). Until then, choose **Start without an account**: your vault stays
> on the phone, and *Settings → Back up & sync* moves it to Google Drive or OneDrive later. It isn't on the Play Store yet, so updates come as a new download here.

**Updating:** install the new file over the old one.

To check the file you downloaded is the real one, its SHA-256 is:
`2f4b7fe1d412539d240c54086f68c79cd37323c02c1baba012e471f6d74fe926`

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
