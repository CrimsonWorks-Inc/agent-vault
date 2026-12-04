//! Locked memory for the VMK (rust/PLAN.md, "Intended changes": "the VMK held
//! in `mlock`ed memory"). New in the Rust port; the JS has no equivalent.
//!
//! This is the only module in av-store allowed to use `unsafe`. Each `unsafe`
//! block is a single libc call with a `// SAFETY:` comment, and the module
//! stays small enough to review in one sitting.
//!
//! [`LockedKey`] is how the vault holds its VMK: the 32 bytes live in a heap
//! box that never moves, are locked into RAM for as long as the box lives,
//! and are zeroed before they are unlocked and freed.

use av_core::secret::Key32;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroize;

/// Lock `len` bytes at `ptr`-backed `buf` into RAM so they are never swapped.
/// Returns `false` when the OS refuses (e.g. `RLIMIT_MEMLOCK`); callers keep
/// going and log once. No JS source: new in the Rust port.
#[cfg(unix)]
pub fn lock(buf: &mut [u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    // SAFETY: `buf` is a live, exclusively borrowed slice, so the pointer and
    // length describe valid memory for the whole call. mlock(2) only changes
    // the paging of the pages that contain it; it reads and writes nothing.
    let rc = unsafe { libc::mlock(buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
    rc == 0
}

/// Windows counterpart of `mlock`: `VirtualLock`. Same guarantee and same
/// refusal behaviour (best effort, logged once by the caller).
#[cfg(windows)]
pub fn lock(buf: &mut [u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    // SAFETY: `buf` is a live, exclusively borrowed slice, so the pointer and
    // length describe valid memory for the whole call. VirtualLock only
    // changes the paging of the pages that contain it.
    let rc = unsafe {
        windows_sys::Win32::System::Memory::VirtualLock(
            buf.as_mut_ptr().cast::<std::ffi::c_void>(),
            buf.len(),
        )
    };
    rc != 0
}

/// Undo [`lock`] after the buffer has been zeroized. No JS source: new in the
/// Rust port.
#[cfg(unix)]
pub fn unlock(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    // SAFETY: as in `lock`: a live slice, and munlock(2) touches only the
    // paging state of its pages. Failure (pages that were never locked) is
    // harmless and ignored.
    let _ = unsafe { libc::munlock(buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
}

/// Windows counterpart of `munlock`: `VirtualUnlock`.
#[cfg(windows)]
pub fn unlock(buf: &mut [u8]) {
    if buf.is_empty() {
        return;
    }
    // SAFETY: as in `lock`: a live slice, and VirtualUnlock touches only the
    // paging state of its pages. Failure is harmless and ignored.
    let _ = unsafe {
        windows_sys::Win32::System::Memory::VirtualUnlock(
            buf.as_mut_ptr().cast::<std::ffi::c_void>(),
            buf.len(),
        )
    };
}

/// Windows file and directory protection: the counterpart of mode 0600/0700.
/// Every Win32 call for this lives in this module, the one place in av-store
/// where `unsafe` is allowed; callers outside it stay safe code.
#[cfg(windows)]
pub mod winacl {
    use std::path::Path;

    /// The current process user's SID in string form (`S-1-5-21-...`).
    pub fn current_user_sid() -> std::io::Result<String> {
        current_process_sid(false)
    }

    fn current_process_sid(default_owner: bool) -> std::io::Result<String> {
        use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenOwner, TokenUser, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        // SAFETY: the token handle comes from this process. The aligned
        // buffer and its embedded SID remain live through the conversion.
        unsafe {
            let mut token = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let class = if default_owner { TokenOwner } else { TokenUser };
            let mut len = 0;
            GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut len);
            let mut buf = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
            let ok = GetTokenInformation(token, class, buf.as_mut_ptr().cast(), len, &mut len);
            let error = (ok == 0).then(std::io::Error::last_os_error);
            CloseHandle(token);
            if let Some(error) = error {
                return Err(error);
            }
            let sid = if default_owner {
                (*buf.as_ptr().cast::<TOKEN_OWNER>()).Owner
            } else {
                (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid
            };
            let mut wide = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut wide) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut n = 0usize;
            while *wide.add(n) != 0 {
                n += 1;
            }
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(wide, n));
            LocalFree(wide.cast());
            Ok(sid)
        }
    }

    /// The virtual service account SID for `NT SERVICE\<name>`.
    pub fn service_sid(name: &str) -> std::io::Result<String> {
        // SAFETY: `account` outlives the call; the SID buffer is sized by the
        // API itself and freed with LocalFree through the conversion helper.
        unsafe {
            use windows_sys::Win32::Foundation::GetLastError;
            use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
            use windows_sys::Win32::Security::LookupAccountNameW;
            let account: Vec<u16> = format!("NT SERVICE\\{name}")
                .encode_utf16()
                .chain([0])
                .collect();
            let mut sid_len: u32 = 0;
            let mut dom_len: u32 = 0;
            let mut use_: i32 = 0;
            LookupAccountNameW(
                std::ptr::null(),
                account.as_ptr(),
                std::ptr::null_mut(),
                &mut sid_len,
                std::ptr::null_mut(),
                &mut dom_len,
                &mut use_,
            );
            if sid_len == 0 {
                return Err(std::io::Error::from_raw_os_error(GetLastError() as i32));
            }
            let mut sid = vec![0u8; sid_len as usize];
            let mut dom = vec![0u16; dom_len.max(1) as usize];
            if LookupAccountNameW(
                std::ptr::null(),
                account.as_ptr(),
                sid.as_mut_ptr().cast(),
                &mut sid_len,
                dom.as_mut_ptr(),
                &mut dom_len,
                &mut use_,
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let mut wide: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid.as_mut_ptr().cast(), &mut wide) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut n = 0usize;
            while *wide.add(n) != 0 {
                n += 1;
            }
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(wide, n));
            windows_sys::Win32::Foundation::LocalFree(wide.cast());
            Ok(out)
        }
    }

    /// The SID for any account name (`alice`, `NT SERVICE\\x`, a domain
    /// account), in string form.
    pub fn sid_for_account(account_name: &str) -> std::io::Result<String> {
        // SAFETY: as in `service_sid`; the name outlives both calls.
        unsafe {
            use windows_sys::Win32::Foundation::GetLastError;
            use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
            use windows_sys::Win32::Security::{LookupAccountNameW, SidTypeUser};
            let account: Vec<u16> = account_name.encode_utf16().chain([0]).collect();
            let mut sid_len: u32 = 0;
            let mut dom_len: u32 = 0;
            let mut use_: i32 = 0;
            LookupAccountNameW(
                std::ptr::null(),
                account.as_ptr(),
                std::ptr::null_mut(),
                &mut sid_len,
                std::ptr::null_mut(),
                &mut dom_len,
                &mut use_,
            );
            if sid_len == 0 {
                return Err(std::io::Error::from_raw_os_error(GetLastError() as i32));
            }
            let mut sid = vec![0u8; sid_len as usize];
            let mut dom = vec![0u16; dom_len.max(1) as usize];
            if LookupAccountNameW(
                std::ptr::null(),
                account.as_ptr(),
                sid.as_mut_ptr().cast(),
                &mut sid_len,
                dom.as_mut_ptr(),
                &mut dom_len,
                &mut use_,
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if use_ != SidTypeUser {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "enrollment requires a user account",
                ));
            }
            let mut wide: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid.as_mut_ptr().cast(), &mut wide) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut n = 0usize;
            while *wide.add(n) != 0 {
                n += 1;
            }
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(wide, n));
            windows_sys::Win32::Foundation::LocalFree(wide.cast());
            Ok(out)
        }
    }

    /// System directory configured by Windows, without using caller environment variables.
    pub fn system_folder(folder: SystemFolder) -> std::io::Result<std::path::PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::{
            FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_System, SHGetKnownFolderPath,
        };

        let id = match folder {
            SystemFolder::ProgramFiles => FOLDERID_ProgramFiles,
            SystemFolder::ProgramData => FOLDERID_ProgramData,
            SystemFolder::System => FOLDERID_System,
        };
        // SAFETY: Windows allocates the NUL-terminated path and it is released
        // by CoTaskMemFree after copying it into an owned path.
        unsafe {
            let mut path = std::ptr::null_mut();
            let hr = SHGetKnownFolderPath(&id, 0, std::ptr::null_mut(), &mut path);
            if hr < 0 {
                CoTaskMemFree(path.cast());
                return Err(std::io::Error::from_raw_os_error(hr));
            }
            let mut len = 0;
            while *path.add(len) != 0 {
                len += 1;
            }
            let name = std::ffi::OsString::from_wide(std::slice::from_raw_parts(path, len));
            CoTaskMemFree(path.cast());
            Ok(name.into())
        }
    }

    /// Windows machine-wide paths used for privileged installation.
    pub enum SystemFolder {
        /// The trusted install location.
        ProgramFiles,
        /// The machine-wide data location.
        ProgramData,
        /// The Windows system binaries directory.
        System,
    }

    /// Whether a name addresses a flat endpoint in the local pipe namespace.
    pub fn is_local_control_pipe(name: &str) -> bool {
        name.to_ascii_lowercase()
            .strip_prefix(r"\\.\pipe\")
            .is_some_and(|suffix| {
                !suffix.is_empty()
                    && !suffix.contains("..")
                    && suffix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            })
    }

    /// A local pipe is live if Windows knows its name, including when busy.
    pub fn control_pipe_exists(name: &std::ffi::OsStr) -> bool {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
        use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

        if !is_local_control_pipe(&name.to_string_lossy()) {
            return false;
        }
        let name: Vec<u16> = name.encode_wide().chain([0]).collect();
        // SAFETY: the pipe name is NUL-terminated and valid for the call.
        unsafe {
            WaitNamedPipeW(name.as_ptr(), 1) != 0
                || !matches!(std::io::Error::last_os_error().raw_os_error(), Some(code) if code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_PATH_NOT_FOUND as i32)
        }
    }

    /// Get a handle's volume and file identifier for replacement checks.
    pub fn file_identity(file: &std::fs::File) -> std::io::Result<(u64, u64)> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the borrowed handle and writable structure live through the query.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((
            u64::from(info.dwVolumeSerialNumber),
            (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        ))
    }

    /// Check the owner SID on a regular file opened without following links.
    pub fn owns_regular_file(path: &Path) -> bool {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        let Ok(file) = crate::platform::open_options_private(&mut options).open(path) else {
            return false;
        };
        if !file
            .metadata()
            .is_ok_and(|m| m.is_file() && !crate::platform::is_link(&m))
        {
            return false;
        }
        let Ok(current) = current_user_sid() else {
            return false;
        };
        owner_of(&file).is_some_and(|owner| {
            owner == current || current_process_sid(true).is_ok_and(|default| default == owner)
        })
    }

    /// Read a validated directory’s owner without following its final component.
    pub fn directory_owner(path: &Path) -> Option<String> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
            READ_CONTROL,
        };
        let file = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OVERLAPPED,
            )
            .open(path)
            .ok()?;
        // The caller checks the path type separately. An owner can read the
        // descriptor even when the DACL grants no attribute access.
        owner_of(&file)
    }

    /// Read the owner via the named-object API. Use this only with a trusted
    /// parent that prevents replacement of the validated directory.
    pub fn directory_owner_below_trusted_parent(path: &Path) -> std::io::Result<String> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: the path and descriptor remain live until the SID is copied.
        unsafe {
            let mut owner = std::ptr::null_mut();
            let mut descriptor = std::ptr::null_mut();
            let status = GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            );
            if status != 0 {
                return Err(std::io::Error::from_raw_os_error(status as i32));
            }
            let mut wide = std::ptr::null_mut();
            let result = if ConvertSidToStringSidW(owner, &mut wide) != 0 {
                let mut len = 0;
                while *wide.add(len) != 0 {
                    len += 1;
                }
                let owner = String::from_utf16_lossy(std::slice::from_raw_parts(wide, len));
                LocalFree(wide.cast());
                Ok(owner)
            } else {
                Err(std::io::Error::last_os_error())
            };
            LocalFree(descriptor);
            result
        }
    }

    fn owner_of(file: &std::fs::File) -> Option<String> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;

        // SAFETY: the handle and descriptor stay live until the SID is copied.
        unsafe {
            let mut owner = std::ptr::null_mut();
            let mut descriptor = std::ptr::null_mut();
            if GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            ) != 0
            {
                return None;
            }
            let mut wide = std::ptr::null_mut();
            let result = if ConvertSidToStringSidW(owner, &mut wide) != 0 {
                let mut len = 0;
                while *wide.add(len) != 0 {
                    len += 1;
                }
                let owner = String::from_utf16_lossy(std::slice::from_raw_parts(wide, len));
                LocalFree(wide.cast());
                Some(owner)
            } else {
                None
            };
            LocalFree(descriptor);
            result
        }
    }

    /// Create a directory with an explicit DACL before exposing it to other users.
    pub fn create_secured_dir(path: &Path, sddl: &str) -> std::io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
        with_security_attributes(path, sddl, |name, attrs| {
            // SAFETY: the path and descriptor are valid throughout the call.
            if unsafe { CreateDirectoryW(name, attrs) } == 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        })
    }

    /// Create a private regular file exclusively, with no inherited access window.
    pub fn create_private_file(path: &Path) -> std::io::Result<std::fs::File> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };

        let me = current_user_sid()?;
        let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;{me})");
        with_security_attributes(path, &sddl, |name, attrs| {
            // SAFETY: the descriptor and path stay valid, and the successful
            // CreateFileW call transfers one owned handle to std::fs::File.
            unsafe {
                let handle = CreateFileW(
                    name,
                    GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    attrs,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                );
                if handle == INVALID_HANDLE_VALUE {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(std::fs::File::from_raw_handle(handle))
                }
            }
        })
    }

    fn with_security_attributes<T>(
        path: &Path,
        sddl: &str,
        operation: impl FnOnce(
            windows_sys::core::PCWSTR,
            &windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
        ) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

        let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
        if name.contains(&0) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        name.push(0);
        let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        // SAFETY: the SDDL is NUL-terminated and Windows owns the allocated
        // descriptor until we free it with LocalFree.
        unsafe {
            let mut descriptor = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let result = operation(name.as_ptr(), &attrs);
            LocalFree(descriptor);
            result
        }
    }

    /// Set a protected DACL on `path` admitting full access for SYSTEM and
    /// for each SID in `sids`, and nobody else. The Windows counterpart of
    /// mode 0600/0700 and of the system vault's 0700 owned by the daemon
    /// user (docs/windows.md).
    pub fn protect_path(path: &Path, sids: &[String]) -> std::io::Result<()> {
        // SAFETY: the descriptor comes from the SDDL converter and is freed
        // with LocalFree; `name` outlives the SetNamedSecurityInfoW call.
        unsafe {
            use windows_sys::Win32::Security::Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
                SE_FILE_OBJECT,
            };
            use windows_sys::Win32::Security::{
                DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
            };
            let mut aces = String::from("(A;OICI;FA;;;SY)");
            for s in sids {
                aces.push_str(&format!("(A;OICI;FA;;;{s})"));
            }
            let sddl: Vec<u16> = format!("D:P{aces}").encode_utf16().chain([0]).collect();
            let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            // The DACL is the first field a security descriptor exposes
            // through GetSecurityDescriptorDacl; SetNamedSecurityInfoW wants
            // the descriptor itself via its SE_OBJECT_TYPE form, so pass the
            // descriptor as the DACL source by reading it back.
            let mut present: i32 = 0;
            let mut defaulted: i32 = 0;
            let mut dacl = std::ptr::null_mut();
            let grc = windows_sys::Win32::Security::GetSecurityDescriptorDacl(
                sd,
                &mut present,
                &mut dacl,
                &mut defaulted,
            );
            if grc == 0 {
                windows_sys::Win32::Foundation::LocalFree(sd.cast());
                return Err(std::io::Error::last_os_error());
            }
            let name: Vec<u16> = path
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain([0])
                .collect();
            let rc = SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            );
            windows_sys::Win32::Foundation::LocalFree(sd.cast());
            if rc != 0 {
                return Err(std::io::Error::from_raw_os_error(rc as i32));
            }
            Ok(())
        }
    }

    /// Owner-only protection: SYSTEM plus the current user. The dev install
    /// counterpart of 0600/0700.
    pub fn protect_owner_only(path: &Path) -> std::io::Result<()> {
        let me = current_user_sid()?;
        protect_path(path, &[me])
    }

    /// Whether the explicit DACL on `path` admits the given SID.
    pub fn dacl_admits(path: &Path, sid: &str) -> std::io::Result<bool> {
        Ok(read_dacl(path)?.1.iter().any(|entry| entry.sid == sid))
    }

    /// Check that a private path grants access only to this user and SYSTEM.
    pub fn dacl_is_private(path: &Path) -> std::io::Result<bool> {
        let (protected, allowed) = read_dacl(path)?;
        let me = current_user_sid()?;
        Ok(protected
            && allowed.iter().any(|entry| entry.sid == me)
            && allowed
                .iter()
                .all(|entry| entry.sid == me || entry.sid == "S-1-5-18"))
    }

    /// Compare a protected DACL to the specified access principals.
    pub fn dacl_matches(path: &Path, principals: &[&str]) -> std::io::Result<bool> {
        let (protected, allowed) = read_dacl(path)?;
        Ok(protected
            && allowed.len() == principals.len()
            && principals
                .iter()
                .all(|wanted| allowed.iter().any(|entry| entry.sid == *wanted)))
    }

    /// Verify the complete list of allow ACEs on a protected DACL.
    /// Each expected entry contains a SID, access mask and ACE flags.
    pub fn dacl_matches_aces(path: &Path, expected: &[(&str, u32, u8)]) -> std::io::Result<bool> {
        let (protected, actual) = read_dacl(path)?;
        Ok(protected
            && actual.len() == expected.len()
            && expected.iter().all(|&(sid, mask, flags)| {
                actual
                    .iter()
                    .any(|entry| entry.sid == sid && entry.mask == mask && entry.flags == flags)
            }))
    }

    /// Every entry of a path's DACL, each an allow ACE (a DACL with any
    /// other kind of entry, or none at all, is an error), for callers that
    /// judge who may change a file rather than match an exact list. No JS
    /// source: new with 1Password sources, whose `op` binary is checked
    /// with it.
    pub fn dacl_allow_aces(path: &Path) -> std::io::Result<Vec<AllowAce>> {
        Ok(read_dacl(path)?.1)
    }

    /// One allow ACE: the trustee's SID string, its access mask and its ACE
    /// flags.
    pub struct AllowAce {
        /// The trustee, as a SID string (`S-1-5-32-544`).
        pub sid: String,
        /// The access mask.
        pub mask: u32,
        /// The ACE flags (inheritance).
        pub flags: u8,
    }

    fn read_dacl(path: &Path) -> std::io::Result<(bool, Vec<AllowAce>)> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::{
            GetAce, GetSecurityDescriptorControl, ACCESS_ALLOWED_ACE, ACE_HEADER,
            DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
        };
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();

        // SAFETY: Windows supplies the descriptor and its ACL. We read only
        // allowed ACEs while the descriptor lives, then free both allocations.
        unsafe {
            let mut dacl = std::ptr::null_mut();
            let mut descriptor = std::ptr::null_mut();
            let rc = GetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            );
            if rc != 0 {
                return Err(std::io::Error::from_raw_os_error(rc as i32));
            }
            let result = (|| {
                let mut control = 0;
                let mut revision = 0;
                if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if dacl.is_null() {
                    return Err(std::io::Error::other("the DACL is unrestricted"));
                }
                let mut allowed = Vec::new();
                for i in 0..(*dacl).AceCount {
                    let mut raw = std::ptr::null_mut();
                    if GetAce(dacl, u32::from(i), &mut raw) == 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let header = &*raw.cast::<ACE_HEADER>();
                    // Other ACE types can grant rights through different
                    // fields, so refuse to classify those DACLs as private.
                    if header.AceType != 0 {
                        return Err(std::io::Error::other("the DACL has an unsupported entry"));
                    }
                    let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
                    let mut wide = std::ptr::null_mut();
                    if ConvertSidToStringSidW(
                        std::ptr::addr_of_mut!((*ace).SidStart).cast(),
                        &mut wide,
                    ) == 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    let mut len = 0;
                    while *wide.add(len) != 0 {
                        len += 1;
                    }
                    allowed.push(AllowAce {
                        sid: String::from_utf16_lossy(std::slice::from_raw_parts(wide, len)),
                        mask: (*ace).Mask,
                        flags: header.AceFlags,
                    });
                    LocalFree(wide.cast());
                }
                Ok((control & SE_DACL_PROTECTED != 0, allowed))
            })();
            LocalFree(descriptor);
            result
        }
    }
}

/// Set once the first `mlock` refusal has been logged.
static LOCK_FAILURE_LOGGED: AtomicBool = AtomicBool::new(false);

/// Log, once per `flag`, that the VMK could not be locked into RAM (the vault
/// keeps working; the key may be swapped). Returns whether this call logged.
fn note_lock_failure(flag: &AtomicBool) -> bool {
    if flag.swap(true, Ordering::Relaxed) {
        return false;
    }
    #[cfg(unix)]
    tracing::warn!(
        "mlock refused: the vault master key is not held in locked memory and may be swapped to disk (raise RLIMIT_MEMLOCK to fix)"
    );
    #[cfg(windows)]
    tracing::warn!(
        "VirtualLock refused: the vault master key is not held in locked memory and may be swapped to disk"
    );
    true
}

/// A 32-byte key in locked memory, zeroed and unlocked on drop. Never
/// `Debug` with its bytes, never `Clone`: there is one copy of the VMK.
pub struct LockedKey {
    bytes: Box<[u8; 32]>,
    locked: bool,
}

impl LockedKey {
    /// Move a key into locked memory. The source `Key32` zeroizes itself
    /// when the caller drops it.
    pub fn new(key: &Key32) -> LockedKey {
        let mut bytes = Box::new([0u8; 32]);
        let locked = lock(bytes.as_mut_slice());
        if !locked {
            note_lock_failure(&LOCK_FAILURE_LOGGED);
        }
        bytes.copy_from_slice(key.expose());
        LockedKey { bytes, locked }
    }

    /// Whether the OS agreed to lock the page.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// A short-lived copy for an API that takes a `Key32` (it zeroizes
    /// itself on drop).
    pub fn key(&self) -> Key32 {
        Key32::from_bytes(*self.bytes)
    }

    /// The bytes, borrowed.
    pub fn expose(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl Drop for LockedKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            unlock(self.bytes.as_mut_slice());
        }
    }
}

impl std::fmt::Debug for LockedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LockedKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_and_unlock_a_buffer() {
        let mut b = vec![0u8; 64];
        // A page or two is far under any default RLIMIT_MEMLOCK.
        assert!(lock(&mut b));
        unlock(&mut b);
        assert!(lock(&mut []));
    }

    #[test]
    fn a_refused_mlock_is_logged_once() {
        let flag = AtomicBool::new(false);
        assert!(note_lock_failure(&flag), "the first refusal must log");
        assert!(
            !note_lock_failure(&flag),
            "a second refusal must not log again"
        );
        assert!(flag.load(Ordering::Relaxed));
    }

    #[test]
    fn a_locked_key_keeps_its_bytes_and_hides_them() {
        let k = Key32::from_bytes([0x5a; 32]);
        let l = LockedKey::new(&k);
        assert!(l.is_locked(), "the VMK page was not locked into RAM");
        assert_eq!(l.expose(), &[0x5a; 32]);
        assert_eq!(l.key().expose(), &[0x5a; 32]);
        assert!(!format!("{l:?}").contains("5a"));
    }

    #[cfg(windows)]
    #[test]
    fn virtual_lock_locks_and_unlocks_a_buffer() {
        let mut b = vec![0u8; 64];
        assert!(lock(&mut b), "VirtualLock refused a small buffer");
        unlock(&mut b);
        assert!(lock(&mut []));
    }

    #[cfg(windows)]
    #[test]
    fn an_owner_only_dacl_admits_the_owner_and_refuses_another_sid() {
        let dir = std::env::temp_dir().join(format!("av-dacl-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        super::winacl::protect_owner_only(&dir).unwrap();
        let me = super::winacl::current_user_sid().unwrap();
        assert!(super::winacl::dacl_admits(&dir, &me).unwrap());
        // A well-known SID that is not the owner must not be admitted.
        assert!(!super::winacl::dacl_admits(&dir, "S-1-5-32-545").unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, windows))]
#[test]
fn enrollment_refuses_a_group_sid() {
    use windows_sys::Win32::Security::{CreateWellKnownSid, LookupAccountSidW, WinWorldSid};

    let mut sid = [0usize; 16];
    let mut sid_size = std::mem::size_of_val(&sid) as u32;
    let mut name = [0u16; 256];
    let mut name_size = name.len() as u32;
    let mut domain = [0u16; 256];
    let mut domain_size = domain.len() as u32;
    let mut kind = 0;
    // SAFETY: Windows writes the SID and the localized name into the
    // supplied buffers, whose capacities are passed to the APIs.
    unsafe {
        assert_ne!(
            CreateWellKnownSid(
                WinWorldSid,
                std::ptr::null_mut(),
                sid.as_mut_ptr().cast(),
                &mut sid_size,
            ),
            0
        );
        assert_ne!(
            LookupAccountSidW(
                std::ptr::null(),
                sid.as_mut_ptr().cast(),
                name.as_mut_ptr(),
                &mut name_size,
                domain.as_mut_ptr(),
                &mut domain_size,
                &mut kind,
            ),
            0
        );
    }
    let name = String::from_utf16(&name[..name_size as usize]).unwrap();
    assert_eq!(
        winacl::sid_for_account(name.trim_end_matches('\0'))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
}
