use anyhow::{ensure, Result};
use std::{
    fs::File,
    io::{self, Read},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Security::{ImpersonateLoggedOnUser, RevertToSelf},
    System::RemoteDesktop::*,
};

struct Revert;
impl Drop for Revert {
    fn drop(&mut self) {
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort()
        }
    }
}
fn impersonate<T>(token: &OwnedHandle, f: impl FnOnce() -> T) -> Result<T> {
    ensure!(
        unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) } != 0,
        "probe impersonation failed"
    );
    let _revert = Revert;
    Ok(f())
}

pub fn token(sid: &str) -> Result<Option<OwnedHandle>> {
    let (mut entries, mut count) = (ptr::null_mut(), 0);
    ensure!(
        unsafe { WTSEnumerateSessionsW(ptr::null_mut(), 0, 1, &mut entries, &mut count) } != 0,
        "session enumeration failed"
    );
    let ids: Vec<_> = (0..count as usize)
        .map(|i| unsafe { (*entries.add(i)).SessionId })
        .collect();
    unsafe { WTSFreeMemory(entries.cast()) };
    for id in ids {
        let mut raw = ptr::null_mut();
        if id == 0 || unsafe { WTSQueryUserToken(id, &mut raw) } == 0 {
            continue;
        }
        let token = unsafe { OwnedHandle::from_raw_handle(raw) };
        let identity = impersonate(&token, || {
            win_common::AccessToken::current_user()?.identity()
        })??;
        if identity.user.as_str() == sid {
            return Ok(Some(token));
        }
    }
    Ok(None)
}
#[derive(Default)]
pub struct Counts {
    pub denied: u64,
    pub open: u64,
    pub retained: u64,
    pub unavailable: u64,
    pub fresh_write_denied: u64,
}
pub fn before(token: Option<&OwnedHandle>, p: &Path) -> Option<File> {
    impersonate(token?, || File::open(p)).ok()?.ok()
}
impl Counts {
    pub fn after(
        &mut self,
        token: Option<&OwnedHandle>,
        held: Option<File>,
        p: &Path,
        directory: bool,
        mask: u32,
    ) {
        if let Some(mut file) = held {
            if file.read(&mut [0u8; 1]).is_ok() {
                self.open += 1;
            }
        }
        let Some(token) = token else {
            self.unavailable += 1;
            return;
        };
        let observed = impersonate(token, || {
            let read = if directory {
                std::fs::read_dir(p).and_then(|mut d| d.next().transpose().map(|_| ()))
            } else {
                File::open(p).and_then(|mut f| f.read(&mut [0u8; 1]).map(|_| ()))
            };
            // Request only the approved data rights. Opening an existing target with
            // OPEN_EXISTING never truncates or writes to a user's file.
            let write = if mask & 6 != 0 {
                Some(
                    std::fs::OpenOptions::new()
                        .access_mode(mask & 6)
                        .custom_flags(0x02000000 | 0x00200000)
                        .open(p)
                        .map(|_| ()),
                )
            } else {
                None
            };
            (read, write)
        });
        let Ok((read, write)) = observed else {
            self.unavailable += 1;
            return;
        };
        match read {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => self.denied += 1,
            Ok(()) => self.retained += 1,
            _ => self.unavailable += 1,
        }
        if let Some(write) = write {
            match write {
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    self.fresh_write_denied += 1
                }
                Err(_) => self.unavailable += 1,
                _ => (),
            }
        }
    }
}
