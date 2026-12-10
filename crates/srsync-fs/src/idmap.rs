use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::sync::RwLock;

/// Cached uid/gid <-> user/group name resolver using thread-safe `getpw*_r` / `getgr*_r` (§8.8).
#[derive(Default)]
pub struct IdCache {
    uid_to_name: RwLock<HashMap<u32, Option<String>>>,
    gid_to_name: RwLock<HashMap<u32, Option<String>>>,
    name_to_uid: RwLock<HashMap<String, Option<u32>>>,
    name_to_gid: RwLock<HashMap<String, Option<u32>>>,
}

impl IdCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn user_name(&self, uid: u32) -> Option<String> {
        if let Ok(guard) = self.uid_to_name.read()
            && let Some(cached) = guard.get(&uid)
        {
            return cached.clone();
        }
        let resolved = lookup_uid(uid);
        if let Ok(mut guard) = self.uid_to_name.write() {
            guard.insert(uid, resolved.clone());
        }
        resolved
    }

    pub fn group_name(&self, gid: u32) -> Option<String> {
        if let Ok(guard) = self.gid_to_name.read()
            && let Some(cached) = guard.get(&gid)
        {
            return cached.clone();
        }
        let resolved = lookup_gid(gid);
        if let Ok(mut guard) = self.gid_to_name.write() {
            guard.insert(gid, resolved.clone());
        }
        resolved
    }

    pub fn uid_by_name(&self, name: &str) -> Option<u32> {
        if let Ok(guard) = self.name_to_uid.read()
            && let Some(cached) = guard.get(name)
        {
            return *cached;
        }
        let resolved = lookup_user_name(name);
        if let Ok(mut guard) = self.name_to_uid.write() {
            guard.insert(name.to_owned(), resolved);
        }
        resolved
    }

    pub fn gid_by_name(&self, name: &str) -> Option<u32> {
        if let Ok(guard) = self.name_to_gid.read()
            && let Some(cached) = guard.get(name)
        {
            return *cached;
        }
        let resolved = lookup_group_name(name);
        if let Ok(mut guard) = self.name_to_gid.write() {
            guard.insert(name.to_owned(), resolved);
        }
        resolved
    }
}

fn lookup_uid(uid: u32) -> Option<String> {
    let mut buf = vec![0u8; 1024];
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    loop {
        // SAFETY: `pwd` and `buf` are valid writable buffers; `result` receives a pointer into `pwd` or null.
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 65536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: `rc == 0` and `result` is non-null, so `pwd` is initialized and `pw_name` is a valid C string in `buf`.
        let name = unsafe { CStr::from_ptr((*result).pw_name) };
        return name.to_str().ok().map(ToOwned::to_owned);
    }
}

fn lookup_gid(gid: u32) -> Option<String> {
    let mut buf = vec![0u8; 1024];
    let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut result: *mut libc::group = std::ptr::null_mut();
    loop {
        // SAFETY: `grp` and `buf` are valid writable buffers; `result` receives a pointer into `grp` or null.
        let rc = unsafe {
            libc::getgrgid_r(
                gid as libc::gid_t,
                grp.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 65536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: `rc == 0` and `result` is non-null, so `grp` is initialized and `gr_name` is a valid C string in `buf`.
        let name = unsafe { CStr::from_ptr((*result).gr_name) };
        return name.to_str().ok().map(ToOwned::to_owned);
    }
}

fn lookup_user_name(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let mut buf = vec![0u8; 1024];
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    loop {
        // SAFETY: `cname` is NUL-terminated; `pwd` and `buf` are valid writable buffers.
        let rc = unsafe {
            libc::getpwnam_r(
                cname.as_ptr(),
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 65536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: `rc == 0` and `result` is non-null, so `pw_uid` is initialized.
        return Some(unsafe { (*result).pw_uid });
    }
}

fn lookup_group_name(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let mut buf = vec![0u8; 1024];
    let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut result: *mut libc::group = std::ptr::null_mut();
    loop {
        // SAFETY: `cname` is NUL-terminated; `grp` and `buf` are valid writable buffers.
        let rc = unsafe {
            libc::getgrnam_r(
                cname.as_ptr(),
                grp.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 65536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        // SAFETY: `rc == 0` and `result` is non-null, so `gr_gid` is initialized.
        return Some(unsafe { (*result).gr_gid });
    }
}
