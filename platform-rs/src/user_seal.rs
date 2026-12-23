// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

//! Bytes only this Windows user can read back (DPAPI, user scope).
//!
//! The vault keeps a second copy of its key this way. Credential Manager can
//! refuse a process that was started outside an ordinary desktop logon
//! (`ERROR_NO_SUCH_LOGON_SESSION`, from SSH or the task scheduler), and its
//! entries can be removed by hand or by a cleaner; DPAPI answers in the first
//! case (measured 23.12.2026, same user, session 0) and survives the second.
//! The protection is the same as the credential's: the user's own logon.

#[cfg(windows)]
use std::io;

#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
};

#[cfg(windows)]
pub fn seal(plain: &[u8]) -> io::Result<Vec<u8>> {
    run(plain, true)
}

#[cfg(windows)]
pub fn open(sealed: &[u8]) -> io::Result<Vec<u8>> {
    run(sealed, false)
}

#[cfg(windows)]
fn run(data: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    // SAFETY: `input` points at `data` for the length of the call and is only
    // read. `out` is filled by the call and freed below, once copied.
    let ok = unsafe {
        if protect {
            CryptProtectData(&input, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call leaves `cbData` bytes at `pbData`, allocated
    // with LocalAlloc.
    unsafe {
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData as _);
        Ok(v)
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn what_is_sealed_opens_and_a_damaged_copy_does_not() {
        let mut s = super::seal(b"a key").unwrap();
        assert!(!s.windows(5).any(|w| w == b"a key"));
        assert_eq!(super::open(&s).unwrap(), b"a key");
        let n = s.len() / 2;
        s[n] ^= 1;
        assert!(super::open(&s).is_err());
    }
}
