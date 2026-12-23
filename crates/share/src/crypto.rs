//! Signatures, all computed by Windows' own cryptography (CNG).
#![allow(unsafe_code)]
use std::ptr::{null, null_mut};
use windows_sys::Win32::Security::Cryptography::*;

fn hash(alg: BCRYPT_ALG_HANDLE, key: Option<&[u8]>, parts: &[&[u8]], out: &mut [u8]) {
    let (secret, len) = key.map_or((null(), 0), |k| (k.as_ptr(), k.len() as u32));
    let mut h = null_mut();
    // SAFETY: every pointer comes with its length, and the hash object lives until it is destroyed.
    let ok = unsafe {
        let mut ok = BCryptCreateHash(alg, &mut h, null_mut(), 0, secret, len, 0) == 0;
        for p in parts {
            ok &= BCryptHashData(h, p.as_ptr(), p.len() as u32, 0) == 0;
        }
        ok &= BCryptFinishHash(h, out.as_mut_ptr(), out.len() as u32, 0) == 0;
        BCryptDestroyHash(h);
        ok
    };
    // Fixed algorithms and sizes: only a lack of memory can fail here. No answer may go out then.
    assert!(ok, "Windows' cryptography failed");
}

pub fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut out = [0; 64];
    hash(BCRYPT_SHA512_ALG_HANDLE, None, parts, &mut out);
    out
}

/// Random bytes from the system.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    // SAFETY: the buffer is as long as the call is told.
    let r = unsafe { BCryptGenRandom(null_mut(), out.as_mut_ptr(), N as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    assert!(r == 0, "Windows' random numbers failed");
    out
}

/// The key derivation of [MS-SMB2] 3.1.4.2: SP800-108 in counter mode with HMAC-SHA256, 128 bits.
pub fn derive(key: &[u8; 16], label: &[u8], context: &[u8]) -> [u8; 16] {
    let mut out = [0; 32];
    hash(BCRYPT_HMAC_SHA256_ALG_HANDLE, Some(key), &[&1u32.to_be_bytes(), label, &[0], context, &128u32.to_be_bytes()], &mut out);
    let mut first = [0; 16];
    first.copy_from_slice(&out[..16]);
    first
}

enum Method {
    Cmac([u8; 16]),
    /// An expanded AES-GCM key.
    Gmac(BCRYPT_KEY_HANDLE),
}

/// Signs and checks the messages of one login.
pub struct Signer(Method);

// SAFETY: CNG allows any number of threads to use one key at once, as long as each call keeps its
// own state, which these one-step calls do.
unsafe impl Send for Signer {}
unsafe impl Sync for Signer {}

impl Drop for Signer {
    fn drop(&mut self) {
        if let Method::Gmac(key) = self.0 {
            // SAFETY: the key was made in `new` and is used by nobody else any more.
            unsafe { BCryptDestroyKey(key) };
        }
    }
}

const SIGNATURE: std::ops::Range<usize> = 48..64;

impl Signer {
    pub fn new(key: [u8; 16], gmac: bool) -> Signer {
        if !gmac {
            return Signer(Method::Cmac(key));
        }
        let mut handle = null_mut();
        // SAFETY: the key is 16 bytes long and is copied.
        let r = unsafe { BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &mut handle, null_mut(), 0, key.as_ptr(), 16, 0) };
        assert!(r == 0, "Windows' cryptography failed");
        Signer(Method::Gmac(handle))
    }

    /// `message` has zeros in place of the signature.
    fn compute(&self, message: &[u8], server: bool) -> [u8; 16] {
        let mut out = [0; 16];
        match &self.0 {
            Method::Cmac(key) => hash(BCRYPT_AES_CMAC_ALG_HANDLE, Some(key), &[message], &mut out),
            Method::Gmac(key) => {
                // The message number, whose message this is, and whether it is a cancel request,
                // which carries the number of another message.
                let cancel = !server && message[12..14] == super::wire::CANCEL.to_le_bytes();
                let mut nonce = [0; 12];
                nonce[..8].copy_from_slice(&message[24..32]);
                nonce[8] = u8::from(server) | u8::from(cancel) << 1;
                let mut info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
                    cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
                    dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
                    pbNonce: nonce.as_mut_ptr(),
                    cbNonce: 12,
                    pbAuthData: message.as_ptr().cast_mut(),
                    cbAuthData: message.len() as u32,
                    pbTag: out.as_mut_ptr(),
                    cbTag: 16,
                    ..Default::default()
                };
                let mut n = 0;
                // SAFETY: every pointer in `info` is valid for this call and comes with its length.
                // The message is only read.
                let r = unsafe { BCryptEncrypt(*key, null(), 0, (&raw mut info).cast(), null_mut(), 0, null_mut(), 0, &mut n, 0) };
                assert!(r == 0, "Windows' cryptography failed");
            }
        }
        out
    }

    /// Fills in the signature of one of our messages, which has a whole header.
    pub fn sign(&self, message: &mut [u8]) {
        message[SIGNATURE].fill(0);
        let s = self.compute(message, true);
        message[SIGNATURE].copy_from_slice(&s);
    }

    /// Whether the client signed this. Leaves zeros in place of the signature.
    pub fn check(&self, message: &mut [u8]) -> bool {
        let mut theirs = [0; 16];
        theirs.copy_from_slice(&message[SIGNATURE]);
        message[SIGNATURE].fill(0);
        let ours = self.compute(message, false);
        ours.iter().zip(theirs).fold(0, |all, (a, b)| all | (a ^ b)) == 0
    }
}

/// The client's side of [`Signer::check`].
#[cfg(test)]
pub fn sign_as_client(key: [u8; 16], gmac: bool, message: &mut [u8]) {
    message[SIGNATURE].fill(0);
    let s = Signer::new(key, gmac).compute(message, false);
    message[SIGNATURE].copy_from_slice(&s);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn published_values() {
        assert_eq!(sha512(&[b"a", b"bc"])[..8], hex("ddaf35a193617aba"));
        // RFC 4493, example 3.
        let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
        let text = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411");
        let mut out = [0; 16];
        hash(BCRYPT_AES_CMAC_ALG_HANDLE, Some(&key), &[&text], &mut out);
        assert_eq!(out[..], hex("dfa66747de9ae63030ca32611497c827"));
        // Every input has a say in the key. That it is the right one, Windows' client confirms.
        let key = derive(&[1; 16], b"SMBSigningKey\0", &[2; 64]);
        assert_ne!(key, derive(&[1; 16], b"SMBAppKey\0", &[2; 64]));
        assert_ne!(key, derive(&[1; 16], b"SMBSigningKey\0", &[3; 64]));
        assert_ne!(key, derive(&[2; 16], b"SMBSigningKey\0", &[2; 64]));
    }

    #[test]
    fn a_changed_message_is_refused() {
        for gmac in [false, true] {
            let signer = Signer::new([7; 16], gmac);
            let mut m: Vec<u8> = (0..200u8).collect();
            m[48..64].fill(0);
            let s = signer.compute(&m, false);
            m[48..64].copy_from_slice(&s);
            assert!(signer.check(&mut m.clone()));
            for at in [0, 13, 24, 48, 63, 64, 199] {
                let mut bad = m.clone();
                bad[at] ^= 1;
                assert!(!signer.check(&mut bad), "byte {at}");
            }
            // An answer can't pass for a request.
            if gmac {
                signer.sign(&mut m);
                assert!(!signer.check(&mut m));
            }
            assert!(!Signer::new([8; 16], gmac).check(&mut m.clone()));
        }
    }
}
