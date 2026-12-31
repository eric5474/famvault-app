// Biometric unlock "protectors": they guard the 32-byte biometric key that core.js uses to seal
// the account keys on this device. Each has protect(raw) -> record and release(record) -> raw,
// and both ask for the fingerprint or face.
//
//  - android:  the CredSafe Android app keeps an AES key in the Android Keystore that can only be
//              used right after a strong fingerprint/face check (BiometricPrompt). It is wiped by
//              Android if fingerprints are added or removed.
//  - webauthn: on iPhone/iPad (Face ID, Touch ID), Mac (Touch ID), Windows (Windows Hello) and
//              Android Chrome, a device passkey with the PRF extension gives a secret only after
//              the device's own check. Needs a browser with PRF support.
import * as C from "./crypto.js";
import { native } from "./native.js";

export class BioError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

const RP_NAME = "CredSafe";
const PRF_INFO = "CredSafe-bio-v1";

// ---------- Android app ----------
const androidProtector = {
  kind: "android",
  get label() { return native.info?.biometricLabel || "fingerprint or face"; },
  async protect(raw) {
    const r = await native.call("bioEnroll", C.b64(raw));
    if (!r.ok) throw new BioError(r.code || "failed", r.message || "Couldn't turn on biometric unlock");
    return { blob: r.blob };
  },
  async release(record) {
    const r = await native.call("bioUnlock", record.blob);
    if (!r.ok) throw new BioError(r.code || "failed", r.message || "Not recognised");
    return C.unb64(r.key);
  },
};

// ---------- browsers (WebAuthn + PRF) ----------
async function wrapKeyFromPrf(prfOut) {
  const raw = await crypto.subtle.importKey("raw", prfOut, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(PRF_INFO) },
    raw, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
const webauthnError = (e) => {
  if (e instanceof BioError) return e;
  if (e?.name === "NotAllowedError") return new BioError("cancelled", "Cancelled or not recognised");
  if (e?.name === "InvalidStateError") return new BioError("failed", "This device already has a CredSafe unlock key. Try again.");
  return new BioError("failed", e?.message || "Biometric check failed");
};
async function prfGet(credId, salt) {
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: C.randomBytes(32), timeout: 60000, userVerification: "required",
    allowCredentials: [{ type: "public-key", id: C.unb64u(credId) }],
    extensions: { prf: { eval: { first: C.unb64u(salt) } } },
  } });
  const out = cred?.getClientExtensionResults?.().prf?.results?.first;
  if (!out) throw new BioError("unsupported", "This browser can't use Face ID, Touch ID or Windows Hello to unlock CredSafe yet");
  return new Uint8Array(out);
}

function webauthnProtector(who) {
  const label = /iPhone|iPad|Macintosh/.test(navigator.userAgent) ? "Face ID or Touch ID" : /Windows/.test(navigator.userAgent) ? "Windows Hello" : "fingerprint or face";
  return {
    kind: "webauthn", label,
    async protect(raw) {
      try {
        const salt = C.b64u(C.randomBytes(32));
        const cred = await navigator.credentials.create({ publicKey: {
          rp: { name: RP_NAME },
          user: { id: C.randomBytes(16), name: who?.email || "CredSafe", displayName: `CredSafe unlock · ${who?.name || who?.email || ""}`.trim() },
          challenge: C.randomBytes(32), timeout: 60000,
          pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
          authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" },
          extensions: { prf: { eval: { first: C.unb64u(salt) } } },
        } });
        const ext = cred.getClientExtensionResults?.() || {};
        if (ext.prf?.enabled === false) throw new BioError("unsupported", "This browser or device can't use biometrics to unlock CredSafe yet. Try Safari on iPhone (iOS 18 or later), Chrome, or the Android app.");
        const credId = C.b64u(new Uint8Array(cred.rawId));
        // some browsers return the PRF result at creation, others only on the first sign-in
        let out = ext.prf?.results?.first ? new Uint8Array(ext.prf.results.first) : await prfGet(credId, salt);
        const wk = await wrapKeyFromPrf(out); out.fill(0);
        return { credId, salt, wrapped: await C.aesEncrypt(wk, raw, `bio-wrap:${credId}`) };
      } catch (e) { throw webauthnError(e); }
    },
    async release(record) {
      try {
        const out = await prfGet(record.credId, record.salt);
        const wk = await wrapKeyFromPrf(out); out.fill(0);
        return new Uint8Array(await C.aesDecrypt(wk, record.wrapped, `bio-wrap:${record.credId}`));
      } catch (e) {
        if (e?.name === "OperationError") throw new BioError("invalidated", "The unlock key on this device was removed");
        throw webauthnError(e);
      }
    },
  };
}

/** Is fingerprint/face unlock possible here? {ok, label, why} */
export async function bioAvailable() {
  if (native.available) {
    const s = native.info?.biometrics;
    if (s === "ready") return { ok: true, label: androidProtector.label };
    if (s === "none_enrolled") return { ok: false, why: "Add a fingerprint or face in your phone's Settings → Security first." };
    if (s === "no_hardware" || s === "unavailable") return { ok: false, why: "This phone has no strong fingerprint or face sensor." };
    return { ok: false, why: "Update the CredSafe app to use fingerprint or face unlock." };
  }
  if (!window.PublicKeyCredential || !navigator.credentials?.create) return { ok: false, why: "This browser doesn't support Face ID, Touch ID or Windows Hello." };
  try {
    if (!(await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable())) return { ok: false, why: "Turn on Face ID, Touch ID, a fingerprint or Windows Hello on this device first." };
  } catch { return { ok: false, why: "This browser doesn't support Face ID, Touch ID or Windows Hello." }; }
  try {
    const caps = await PublicKeyCredential.getClientCapabilities?.();
    if (caps && caps["extension:prf"] === false) return { ok: false, why: "This browser can't use biometrics to unlock CredSafe yet. Try Safari on iPhone (iOS 18 or later), Chrome, or the Android app." };
  } catch { /* unknown: try it */ }
  return { ok: true, label: webauthnProtector().label };
}

/** The protector for this device (pass the signed-in person for the passkey's name). */
export function protectorFor(who) {
  return native.available ? androidProtector : webauthnProtector(who);
}
