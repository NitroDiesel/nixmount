//! Lets Windows itself decide who is calling. Its `Negotiate` package runs the whole exchange, so
//! this program never sees a password or a hash, only the caller's token and the session key.
#![allow(unsafe_code)]
use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authentication::Identity::*;
use windows_sys::Win32::Security::Credentials::SecHandle;
use windows_sys::Win32::Security::*;

/// Who logged in, from the token that Windows made for them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Who {
    /// The user's binary SID.
    pub user: Vec<u8>,
    /// The logon session. An administrator's elevated and ordinary programs have different ones,
    /// and so do two sign-ins of one user.
    pub logon: u64,
}

/// Reads user and logon session of a token.
///
/// # Safety
/// `token` is a valid token handle with TOKEN_QUERY access.
unsafe fn who(token: HANDLE) -> Option<Who> {
    let (mut buf, mut n) = ([0u64; 16], 0);
    // SAFETY: both buffers are as long as the calls are told, and aligned for their structures. A
    // SID in the first one is valid for its own length.
    unsafe {
        if GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut n) == 0 {
            return None;
        }
        let sid = (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let user = std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize).to_vec();
        let mut s: TOKEN_STATISTICS = zeroed();
        if GetTokenInformation(token, TokenStatistics, (&raw mut s).cast(), size_of::<TOKEN_STATISTICS>() as u32, &mut n) == 0 {
            return None;
        }
        let id = s.AuthenticationId;
        Some(Who { user, logon: (id.HighPart as u32 as u64) << 32 | u64::from(id.LowPart) })
    }
}

/// This program's right to accept logins, as the account it runs under.
pub struct Doorman(SecHandle);

// SAFETY: a credential handle is a number that any thread may use.
unsafe impl Send for Doorman {}
unsafe impl Sync for Doorman {}

impl Drop for Doorman {
    fn drop(&mut self) {
        // SAFETY: the handle came from AcquireCredentialsHandleW and no exchange borrows it now.
        unsafe { FreeCredentialsHandle(&self.0) };
    }
}

impl Doorman {
    pub fn new() -> std::io::Result<Doorman> {
        let name: Vec<u16> = "Negotiate\0".encode_utf16().collect();
        let (mut cred, mut expiry) = (SecHandle::default(), 0);
        // SAFETY: all pointers are valid or may be null.
        let r = unsafe {
            AcquireCredentialsHandleW(null(), name.as_ptr(), SECPKG_CRED_INBOUND, null(), null(), None, null(), &mut cred, &mut expiry)
        };
        if r != SEC_E_OK {
            return Err(std::io::Error::from_raw_os_error(r));
        }
        Ok(Doorman(cred))
    }

    /// What the server says before the client has shown who it is: the ways to log in.
    pub fn greeting(&self) -> Vec<u8> {
        Exchange::default().step(self, &[]).map_or_else(|_| vec![], |s| match s {
            Step::More(token) | Step::Done(token, ..) => token,
        })
    }
}

/// One login that is under way.
#[derive(Default)]
pub struct Exchange {
    context: Option<SecHandle>,
    steps: u32,
}

pub enum Step {
    More(Vec<u8>),
    /// The last answer, who it is, and the key of this login.
    Done(Vec<u8>, Who, [u8; 16]),
}

/// NTLM takes two and Kerberos one or two.
const MAX_STEPS: u32 = 6;

impl Drop for Exchange {
    fn drop(&mut self) {
        if let Some(c) = &self.context {
            // SAFETY: the context is ours and unused from here on.
            unsafe { DeleteSecurityContext(c) };
        }
    }
}

impl Exchange {
    pub fn step(&mut self, by: &Doorman, token: &[u8]) -> Result<Step, i32> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err(SEC_E_INVALID_TOKEN);
        }
        // SAFETY: the descriptors point to buffers that live through the call. The answer is
        // Windows' own buffer, which is freed once it has been copied.
        let (r, answer) = unsafe {
            let mut input = SecBuffer { cbBuffer: token.len() as u32, BufferType: SECBUFFER_TOKEN, pvBuffer: token.as_ptr() as *mut c_void };
            let input = SecBufferDesc { ulVersion: SECBUFFER_VERSION, cBuffers: 1, pBuffers: &mut input };
            let mut out = SecBuffer { cbBuffer: 0, BufferType: SECBUFFER_TOKEN, pvBuffer: null_mut() };
            let mut output = SecBufferDesc { ulVersion: SECBUFFER_VERSION, cBuffers: 1, pBuffers: &mut out };
            let old = self.context.as_ref().map_or(null(), |c| c as *const SecHandle);
            let (mut new, mut got, mut expiry) = (self.context.unwrap_or_default(), 0, 0);
            let first = if token.is_empty() { null() } else { &raw const input };
            let want = ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY | ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT | ASC_REQ_MUTUAL_AUTH;
            let r = AcceptSecurityContext(&by.0, old, first, want, SECURITY_NATIVE_DREP, &mut new, &mut output, &mut got, &mut expiry);
            let answer = if out.pvBuffer.is_null() {
                vec![]
            } else {
                let v = std::slice::from_raw_parts(out.pvBuffer.cast::<u8>(), out.cbBuffer as usize).to_vec();
                FreeContextBuffer(out.pvBuffer);
                v
            };
            if r == SEC_E_OK || r == SEC_I_CONTINUE_NEEDED {
                self.context = Some(new);
            }
            (r, answer)
        };
        match r {
            SEC_I_CONTINUE_NEEDED => Ok(Step::More(answer)),
            SEC_E_OK => {
                let (who, key) = self.result().ok_or(SEC_E_LOGON_DENIED)?;
                Ok(Step::Done(answer, who, key))
            }
            e => Err(e),
        }
    }

    fn result(&self) -> Option<(Who, [u8; 16])> {
        let context = self.context.as_ref()?;
        // SAFETY: the attribute gets the structure documented for it, whose buffer is freed after
        // it is copied, and the token is closed.
        unsafe {
            let mut token = null_mut();
            if QuerySecurityContextToken(context, &mut token) != SEC_E_OK {
                return None;
            }
            let who = who(token);
            CloseHandle(token);
            let mut key: SecPkgContext_SessionKey = zeroed();
            if QueryContextAttributesW(context, SECPKG_ATTR_SESSION_KEY, (&raw mut key).cast()) != SEC_E_OK {
                return None;
            }
            let bytes = std::slice::from_raw_parts(key.SessionKey, key.SessionKeyLength as usize);
            // A login without a secret, such as an anonymous one, can't sign anything.
            let first = bytes.first_chunk::<16>().copied().filter(|k| *k != [0; 16]);
            FreeContextBuffer(key.SessionKey.cast());
            Some((who?, first?))
        }
    }
}

/// User and logon session of this program.
#[cfg(test)]
pub fn myself() -> Who {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = null_mut();
    // SAFETY: `token` is a valid place for the handle, which is closed again.
    unsafe {
        assert_ne!(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token), 0);
        let me = who(token);
        CloseHandle(token);
        me.unwrap()
    }
}
