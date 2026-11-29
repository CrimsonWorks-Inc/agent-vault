//! Socket peer credentials for the control socket: who is on the other end of
//! an accepted Unix-domain connection, this process's uid, the umask the
//! control socket is bound under, and the core-dump limits set at startup. The JS relied on file mode and group
//! ownership of `control.sock` (`#secureSocket` in `src/daemon/server.js`);
//! the Rust daemon also checks the peer uid against `AV_ENROLLED_UID`.
//!
//! **This is the only module in av-daemon where `unsafe` is allowed** (the
//! crate root is `#![deny(unsafe_code)]` and opts this module out). Rules:
//! each `unsafe` block makes exactly one libc call, carries a `// SAFETY:`
//! comment saying why its pointers and lengths are valid, and checks the
//! return value before reading any out-parameter. No other code in the crate
//! may add `unsafe`.

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

/// The uid and gid of the process on the other end of a Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    /// Effective uid of the peer.
    pub uid: u32,
    /// Effective gid of the peer.
    pub gid: u32,
}

/// Read the peer's credentials from a connected Unix-domain socket:
/// `getpeereid(2)` on macOS and the BSDs, `SO_PEERCRED` on Linux.
#[cfg(unix)]
pub fn peer_cred(socket: &impl AsRawFd) -> std::io::Result<PeerCred> {
    let fd = socket.as_raw_fd();
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: `fd` is a live descriptor borrowed from `socket` for the
        // duration of the call; `uid` and `gid` are valid, aligned, writable
        // locals the kernel fills in. The return value is checked before
        // either is read.
        let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(PeerCred { uid, gid })
    }
    #[cfg(target_os = "linux")]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `fd` is a live descriptor borrowed from `socket`; `cred` is
        // a valid, aligned `ucred` and `len` is exactly its size, as
        // `SO_PEERCRED` requires. The return value and the returned length
        // are checked before `cred` is read.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
            return Err(std::io::Error::last_os_error());
        }
        Ok(PeerCred {
            uid: cred.uid,
            gid: cred.gid,
        })
    }
}

/// The uid of the current process (`geteuid`), used to refuse running as root
/// (`process.getuid() === 0` in `bin/agent-vault-daemon.js`).
#[cfg(unix)]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, cannot fail and touches no memory.
    unsafe { libc::geteuid() }
}

/// Run `f` with the process umask set to `mask`, then restore it. Used to
/// bind the control socket so it is never created connectable by others
/// (`process.umask(0o077)` around `listen` in `Daemon.start()`).
#[cfg(unix)]
pub fn with_umask<T>(mask: u32, f: impl FnOnce() -> T) -> T {
    // SAFETY: `umask` takes a mode value, cannot fail and touches no memory.
    let previous = unsafe { libc::umask(mask as libc::mode_t) };
    let out = f();
    // SAFETY: as above; restores the value `umask` returned.
    unsafe { libc::umask(previous) };
    out
}

/// Keep the daemon's memory (decrypted secrets, the vault key) out of core
/// files: `RLIMIT_CORE` 0/0 everywhere and, on Linux, `PR_SET_DUMPABLE` 0,
/// which also stops other processes of the same user from attaching. The
/// service units set the same limit; this covers a daemon started by hand.
/// The JS set none, so a failure is reported, never fatal.
#[cfg(unix)]
pub fn disable_core_dumps() -> std::io::Result<()> {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `none` is a valid, initialised rlimit that outlives the call;
    // setrlimit only reads it.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE takes plain integer arguments and touches
        // no memory of ours.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// This process's core-file limit, `(soft, hard)`.
#[cfg(unix)]
pub fn core_limit() -> std::io::Result<(u64, u64)> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid, writable rlimit that outlives the call.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((lim.rlim_cur, lim.rlim_max))
}

/// Whether this process may leave a core file (`PR_GET_DUMPABLE`; always
/// reported as dumpable off Linux, where there is no such flag).
#[cfg(target_os = "linux")]
pub fn dumpable() -> bool {
    // SAFETY: PR_GET_DUMPABLE takes no pointers and only returns a value.
    unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) != 0 }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn startup_leaves_no_core_file_limit_to_raise() {
        disable_core_dumps().unwrap();
        assert_eq!(core_limit().unwrap(), (0, 0));
        // The hard limit is gone too: an unprivileged process cannot raise it back.
        let back = libc::rlimit {
            rlim_cur: 1 << 20,
            rlim_max: 1 << 20,
        };
        // SAFETY: as in disable_core_dumps.
        let rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &back) };
        if effective_uid() != 0 {
            assert_ne!(rc, 0, "the hard limit was raised back");
        }
        #[cfg(target_os = "linux")]
        assert!(!dumpable());
    }

    #[test]
    fn a_socket_pair_reports_this_process() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = peer_cred(&a).unwrap();
        assert_eq!(c.uid, effective_uid());
    }
}

// ---------------------------------------------------------------- Windows
// The Windows counterpart of the peer-credential check. The control channel
// is a named pipe, so identity is a SID taken from a process token, never a
// name the client supplies. All Win32 calls for the daemon live here, the
// one module in av-daemon where `unsafe` is allowed (docs/windows.md).

/// The default control pipe name when `AV_PIPE` is not set.
#[cfg(windows)]
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\agent-vault";

/// The control pipe name for this process: `AV_PIPE`, else the default.
#[cfg(windows)]
pub fn pipe_name() -> String {
    std::env::var("AV_PIPE")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_PIPE_NAME.to_string())
}

#[cfg(windows)]
fn sid_of_token(token: windows_sys::Win32::Foundation::HANDLE) -> std::io::Result<String> {
    // SAFETY: `token` is an open token handle owned by the caller; buffers
    // are sized by the API and the string SID is freed with LocalFree.
    unsafe {
        use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_USER};
        let mut len: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
        if len == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut buf = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
        if GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let user = &*(buf.as_ptr().cast::<TOKEN_USER>());
        sid_string(user.User.Sid)
    }
}

#[cfg(windows)]
fn sid_string(sid: windows_sys::Win32::Security::PSID) -> std::io::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    // SAFETY: callers supply a SID kept alive by its owning descriptor or token buffer.
    unsafe {
        let mut wide = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut wide) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut n = 0usize;
        while *wide.add(n) != 0 {
            n += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(wide, n));
        windows_sys::Win32::Foundation::LocalFree(wide.cast());
        Ok(sid)
    }
}

/// This process's user SID.
#[cfg(windows)]
pub fn current_user_sid() -> std::io::Result<String> {
    av_store::mlock::winacl::current_user_sid()
}

/// The `NT SERVICE\agent-vault` virtual account SID.
#[cfg(windows)]
pub fn service_user_sid() -> std::io::Result<String> {
    av_store::mlock::winacl::service_sid("agent-vault")
}

/// Identify the client token associated with the last byte read from the pipe.
#[cfg(windows)]
pub(crate) fn pipe_client_sid(
    handle: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> std::io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    sid_of_token(pipe_client_token(handle)?.as_raw_handle())
}

#[cfg(windows)]
fn pipe_client_token(
    handle: &tokio::net::windows::named_pipe::NamedPipeServer,
) -> std::io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Security::{RevertToSelf, TOKEN_QUERY};
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    // SAFETY: the borrowed pipe handle is live. Impersonation is thread-local
    // and there is no await or user code before restoring the thread token.
    unsafe {
        if ImpersonateNamedPipeClient(handle.as_raw_handle()) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut token = std::ptr::null_mut();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
        let error = (opened == 0).then(std::io::Error::last_os_error);
        if RevertToSelf() == 0 {
            std::process::abort();
        }
        if let Some(error) = error {
            return Err(error);
        }
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

/// Read the owner from this specific pipe instance, independent of process IDs.
#[cfg(windows)]
fn pipe_owner_sid(handle: std::os::windows::io::RawHandle) -> std::io::Result<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
    // SAFETY: the client keeps the handle open, and descriptor owns the SID.
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        let mut owner = std::ptr::null_mut();
        let status = GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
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
        let result = sid_string(owner);
        LocalFree(descriptor);
        result
    }
}

/// Create a local, byte-mode control pipe with an explicit protected DACL.
#[cfg(windows)]
pub(crate) fn create_pipe(
    name: &str,
    sids: &[String],
    first: bool,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    create_pipe_with_options(name, sids, &control_pipe_options(first))
}

#[cfg(windows)]
fn control_pipe_options(first: bool) -> tokio::net::windows::named_pipe::ServerOptions {
    let mut options = tokio::net::windows::named_pipe::ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    options
}

#[cfg(windows)]
fn create_pipe_with_options(
    name: &str,
    sids: &[String],
    options: &tokio::net::windows::named_pipe::ServerOptions,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    validate_pipe_name(name)?;
    // Only the daemon can create an instance. FILE_GENERIC_WRITE includes
    // FILE_CREATE_PIPE_INSTANCE, so clients receive specific data rights.
    let mut aces = String::new();
    for (index, sid) in sids.iter().enumerate() {
        validate_sid(sid)?;
        let access = if index == 0 { "GA" } else { "0x120083" };
        aces.push_str(&format!("(A;;{access};;;{sid})"));
    }
    let sddl = pipe_sddl(&current_user_sid()?, &aces);
    // SAFETY: the descriptor stays live through the create call, and this
    // block frees the allocation returned by the SDDL converter.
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
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = options.create_with_security_attributes_raw(
            name,
            (&mut attrs as *mut SECURITY_ATTRIBUTES).cast(),
        );
        LocalFree(descriptor);
        result
    }
}

#[cfg(windows)]
fn pipe_sddl(owner: &str, aces: &str) -> Vec<u16> {
    format!("O:{owner}D:P{aces}")
        .encode_utf16()
        .chain([0])
        .collect()
}

/// Convert a filesystem endpoint used by an embedded daemon to a local pipe.
#[cfg(windows)]
pub fn pipe_for_path(path: &std::path::Path) -> String {
    use std::hash::{Hash, Hasher};
    let text = path.to_string_lossy();
    if validate_pipe_name(&text).is_ok() {
        return text.into_owned();
    }
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    path.hash(&mut hash);
    format!("{DEFAULT_PIPE_NAME}-{:016x}", hash.finish())
}

#[cfg(windows)]
pub(crate) fn validate_sid(sid: &str) -> std::io::Result<()> {
    if sid.starts_with("S-1-") && sid[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        Ok(())
    } else {
        Err(std::io::ErrorKind::InvalidInput.into())
    }
}

#[cfg(windows)]
fn validate_pipe_name(name: &str) -> std::io::Result<()> {
    if !av_store::mlock::winacl::is_local_control_pipe(name) {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

#[cfg(windows)]
fn open_control_pipe(name: &str, flags: u32) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, READ_CONTROL,
        SECURITY_IDENTIFICATION, SYNCHRONIZE,
    };

    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

    validate_pipe_name(name)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.access_mode(
        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
    )
    .share_mode(0)
    .security_qos_flags(SECURITY_IDENTIFICATION)
    .custom_flags(flags);
    match opts.open(name) {
        Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
            let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
            // SAFETY: the local pipe name is NUL-terminated.
            if unsafe { WaitNamedPipeW(wide.as_ptr(), 100) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            opts.open(name)
        }
        result => result,
    }
}

#[cfg(windows)]
fn verify_pipe_server(file: &std::fs::File, expected: &str) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    if pipe_owner_sid(file.as_raw_handle())? != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the control pipe owner differs from the expected Windows identity",
        ));
    }
    Ok(())
}

/// Authenticate the pipe server before the caller can send an HTTP request.
#[cfg(windows)]
pub fn connect_pipe(name: &str, expected: &str) -> std::io::Result<std::fs::File> {
    let file = open_control_pipe(name, 0)?;
    verify_pipe_server(&file, expected)?;
    Ok(file)
}

/// Authenticate an asynchronous control connection before returning it.
#[cfg(windows)]
pub fn connect_pipe_async(
    name: &str,
    expected: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;
    let file = open_control_pipe(name, FILE_FLAG_OVERLAPPED)?;
    verify_pipe_server(&file, expected)?;
    // SAFETY: the owned, overlapped pipe handle is transferred to Tokio.
    unsafe {
        tokio::net::windows::named_pipe::NamedPipeClient::from_raw_handle(file.into_raw_handle())
    }
}

/// 0 when this process runs with an elevated administrator token, else 1.
/// The Windows counterpart of `effective_uid` for the root refusal only.
#[cfg(windows)]
pub fn effective_uid() -> Option<u32> {
    // SAFETY: handles opened here are closed here; the elevation struct is
    // sized by the API call itself.
    unsafe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION};
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) == 0 {
            return None;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        (ok != 0).then_some(u32::from(elev.TokenIsElevated == 0))
    }
}

/// Best-effort crash hygiene: no error dialogs and no crash dump offering
/// for the daemon process. Windows Error Reporting exclusions apply to the
/// account running the daemon.
#[cfg(windows)]
pub fn disable_core_dumps() -> std::io::Result<()> {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
    };
    use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;

    let executable = std::env::current_exe()?;
    let basename = executable
        .file_name()
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    use std::os::windows::ffi::OsStrExt;
    let name: Vec<u16> = basename.encode_wide().chain([0]).collect();
    // SAFETY: the flags are value arguments and the filename is NUL-terminated.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
        let result = WerAddExcludedApplication(name.as_ptr(), 0);
        if result < 0 {
            return Err(std::io::Error::from_raw_os_error(result));
        }
    }
    Ok(())
}

/// Enter the Windows service dispatcher. The SCM calls back here for this process.
#[cfg(windows)]
pub fn dispatch_windows_service() -> i32 {
    win_service::run()
}

// The Windows service entry: the SCM starts this binary with `--service`
// as `NT SERVICE\\agent-vault`. The service main reports running, runs
// the daemon until the SCM stops it, and then exits the process, which
// ends every listener with it (docs/windows.md).
#[cfg(windows)]
mod win_service {
    use std::ffi::OsString;
    use std::sync::Mutex;
    use std::time::Duration;

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    fn service_main(_args: Vec<OsString>) {
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let stop = Mutex::new(Some(stop));
        let handler = move |control| -> ServiceControlHandlerResult {
            match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    if let Some(stop) = stop.lock().unwrap().take() {
                        let _ = stop.send(());
                    }
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };
        let status_handle = match service_control_handler::register("agent-vault", handler) {
            Ok(h) => h,
            Err(_) => return,
        };
        let running = ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        };
        let _ = status_handle.set_service_status(ServiceStatus {
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            checkpoint: 1,
            wait_hint: Duration::from_secs(30),
            ..running
        });
        let ready = running.clone();
        let exit = crate::run_as_service(stopped, move || {
            let _ = status_handle.set_service_status(ready);
        });
        let stopped = ServiceStatus {
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(exit.code() as u32),
            ..running
        };
        let _ = status_handle.set_service_status(stopped);
    }

    define_windows_service!(ffi_service_main, service_main);

    pub fn run() -> i32 {
        match service_dispatcher::start("agent-vault", ffi_service_main) {
            Ok(()) => 0,
            Err(error) => {
                eprintln!("agent-vault-daemon: could not start the service dispatcher: {error}");
                1
            }
        }
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    fn run_installed_cli_as_enrolled_user(
        binary: &std::path::Path,
        username: &[u16],
        domain: &[u16],
        password: &[u16],
    ) -> u32 {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{
            CreateProcessWithLogonW, GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
            CREATE_NO_WINDOW, LOGON_WITH_PROFILE, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
            STARTUPINFOW,
        };
        let exe: Vec<u16> = binary.as_os_str().encode_wide().chain([0]).collect();
        let mut command: Vec<u16> = format!(r#""{}" --json status"#, binary.display())
            .encode_utf16()
            .chain([0])
            .collect();
        let directory: Vec<u16> = binary
            .parent()
            .unwrap()
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect();
        let mut process = PROCESS_INFORMATION::default();
        let stdout = std::io::stdout();
        let stdin = std::io::stdin();
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: stdin.as_raw_handle(),
            hStdOutput: stdout.as_raw_handle(),
            hStdError: stdout.as_raw_handle(),
            ..Default::default()
        };
        // SAFETY: the buffers are terminated and live throughout the call.
        // The linked process owns a primary token for the supplied account.
        unsafe {
            if CreateProcessWithLogonW(
                username.as_ptr(),
                domain.as_ptr(),
                password.as_ptr(),
                LOGON_WITH_PROFILE,
                exe.as_ptr(),
                command.as_mut_ptr(),
                CREATE_NO_WINDOW,
                std::ptr::null(),
                directory.as_ptr(),
                &startup,
                &mut process,
            ) == 0
            {
                panic!(
                    "could not start the installed CLI under the enrolled account: {}",
                    std::io::Error::last_os_error()
                );
            }
            let child = OwnedHandle::from_raw_handle(process.hProcess);
            let _thread = OwnedHandle::from_raw_handle(process.hThread);
            if WaitForSingleObject(child.as_raw_handle(), 15_000) != WAIT_OBJECT_0 {
                TerminateProcess(child.as_raw_handle(), 1);
                panic!("installed CLI did not exit within its deadline");
            }
            let mut code = 0;
            assert_ne!(GetExitCodeProcess(child.as_raw_handle(), &mut code), 0);
            code
        }
    }

    #[test]
    #[ignore = "requires the installed service and the standard account created by Windows smoke CI"]
    fn the_installed_service_accepts_an_enrolled_user_who_cannot_read_the_vault() {
        use std::io::{Read, Write};
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

        use av_store::mlock::winacl::{dacl_matches, system_folder, SystemFolder};
        use windows_sys::Win32::Security::{
            CreateWellKnownSid, EqualSid, GetTokenInformation, ImpersonateLoggedOnUser, LogonUserW,
            RevertToSelf, TokenGroups, WinBuiltinAdministratorsSid, LOGON32_LOGON_INTERACTIVE,
            LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, SID_AND_ATTRIBUTES, TOKEN_GROUPS,
        };

        let account = std::env::var("AV_SMOKE_ACCOUNT").unwrap();
        let (domain, username) = account.split_once('\\').unwrap();
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
        let domain = wide(domain);
        let username = wide(username);
        let mut line = zeroize::Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line).unwrap();
        let password = zeroize::Zeroizing::new(wide(line.trim_end_matches(['\r', '\n'])));

        let service = service_user_sid().unwrap();
        let vault = system_folder(SystemFolder::ProgramData)
            .unwrap()
            .join("agent-vault")
            .join("vault");
        let binary = system_folder(SystemFolder::ProgramFiles)
            .unwrap()
            .join("agent-vault/bin/agent-vault.exe");
        if std::env::var_os("AV_SMOKE_OFFLINE").is_some() {
            assert_eq!(
                run_installed_cli_as_enrolled_user(&binary, &username, &domain, &password),
                3
            );
            return;
        }
        assert_eq!(
            run_installed_cli_as_enrolled_user(&binary, &username, &domain, &password),
            0
        );
        assert!(
            dacl_matches(&vault, &["S-1-5-18", &service])
                .expect("read the administrator-owned vault DACL"),
            "the vault must grant access only to SYSTEM and the service"
        );

        struct RestoreIdentity;
        impl Drop for RestoreIdentity {
            fn drop(&mut self) {
                // SAFETY: the outer test established impersonation on this thread.
                if unsafe { RevertToSelf() } == 0 {
                    std::process::abort();
                }
            }
        }

        // SAFETY: all strings are NUL-terminated. LogonUserW returns an
        // owned token, and RestoreIdentity ends impersonation on this thread.
        let token = unsafe {
            let mut handle = std::ptr::null_mut();
            let mut error = None;
            for logon in [LOGON32_LOGON_INTERACTIVE, LOGON32_LOGON_NETWORK] {
                if LogonUserW(
                    username.as_ptr(),
                    domain.as_ptr(),
                    password.as_ptr(),
                    logon,
                    LOGON32_PROVIDER_DEFAULT,
                    &mut handle,
                ) != 0
                {
                    break;
                }
                error = Some(std::io::Error::last_os_error());
            }
            assert!(
                !handle.is_null(),
                "could not log on as the fixture user: {error:?}"
            );
            OwnedHandle::from_raw_handle(handle)
        };
        assert_ne!(
            sid_of_token(token.as_raw_handle()).unwrap(),
            current_user_sid().unwrap()
        );
        let mut admin_sid = [0usize; 16];
        let mut size = std::mem::size_of_val(&admin_sid) as u32;
        // SAFETY: Windows fills the aligned group buffer through the token
        // handle. Its GroupCount bounds the trailing SID_AND_ATTRIBUTES array.
        unsafe {
            assert_ne!(
                CreateWellKnownSid(
                    WinBuiltinAdministratorsSid,
                    std::ptr::null_mut(),
                    admin_sid.as_mut_ptr().cast(),
                    &mut size,
                ),
                0
            );
            let mut bytes = 0;
            GetTokenInformation(
                token.as_raw_handle(),
                TokenGroups,
                std::ptr::null_mut(),
                0,
                &mut bytes,
            );
            let mut buffer = vec![0usize; (bytes as usize).div_ceil(std::mem::size_of::<usize>())];
            assert_ne!(
                GetTokenInformation(
                    token.as_raw_handle(),
                    TokenGroups,
                    buffer.as_mut_ptr().cast(),
                    bytes,
                    &mut bytes
                ),
                0
            );
            let groups = buffer.as_ptr().cast::<TOKEN_GROUPS>();
            let entries = std::slice::from_raw_parts(
                std::ptr::addr_of!((*groups).Groups).cast::<SID_AND_ATTRIBUTES>(),
                (*groups).GroupCount as usize,
            );
            assert!(
                entries
                    .iter()
                    .all(|group| EqualSid(group.Sid, admin_sid.as_mut_ptr().cast()) == 0),
                "the probe must run with a standard-user token"
            );
        }

        // SAFETY: the token stays open through impersonation. The guard
        // restores the original identity even if a probe asserts.
        if unsafe { ImpersonateLoggedOnUser(token.as_raw_handle()) } == 0 {
            panic!(
                "could not impersonate the fixture user: {}",
                std::io::Error::last_os_error()
            );
        }
        let _restore = RestoreIdentity;
        let error = std::fs::read_dir(vault).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        let error = std::fs::OpenOptions::new()
            .write(true)
            .open(binary)
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);

        let mut pipe = connect_pipe(DEFAULT_PIPE_NAME, &service)
            .expect("authenticate the installed service from a standard-user token");
        pipe.write_all(b"GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut response = String::new();
        pipe.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 "),
            "the service rejected the enrolled user"
        );
    }

    #[tokio::test]
    async fn remote_open_is_refused_when_loopback_smb_is_available() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_READ_DATA, FILE_WRITE_DATA, SECURITY_ANONYMOUS, SYNCHRONIZE,
        };
        let open_remote = |name: String| {
            let (sender, result) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let outcome = std::fs::OpenOptions::new()
                    .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)
                    .security_qos_flags(SECURITY_ANONYMOUS)
                    .open(format!(r"\\localhost\pipe\{name}"));
                let _ = sender.send(outcome);
            });
            result.recv_timeout(std::time::Duration::from_secs(5))
        };
        let sid = current_user_sid().unwrap();
        let sids = [sid];
        let control = format!("av-remote-control-{}", std::process::id());
        let probe = format!("av-remote-probe-{}", std::process::id());
        let mut allow_remote = control_pipe_options(true);
        allow_remote.reject_remote_clients(false);
        let _control =
            create_pipe_with_options(&format!(r"\\.\pipe\{control}"), &sids, &allow_remote)
                .unwrap();
        let production = control_pipe_options(true);
        let _probe =
            create_pipe_with_options(&format!(r"\\.\pipe\{probe}"), &sids, &production).unwrap();
        match open_remote(control) {
            Ok(Ok(_)) => {
                assert_eq!(
                    open_remote(probe)
                        .expect("loopback SMB refused the test within its deadline")
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::PermissionDenied,
                );
                eprintln!(
                    "Loopback SMB reached the permissive pipe and the production pipe refused it"
                );
            }
            unavailable => {
                assert!(
                    std::env::var_os("AV_REQUIRE_LOOPBACK_SMB").is_none(),
                    "required loopback SMB positive control unavailable: {unavailable:?}"
                );
                eprintln!("Loopback SMB positive control unavailable: {unavailable:?}");
                // Inspect the options that actually create the production pipe.
                // This verifies the setting only when Windows cannot open the
                // positive control through its SMB redirector.
                assert!(format!("{production:?}").contains("reject_remote_clients: true"));
            }
        }
    }

    #[test]
    fn the_pipe_security_descriptor_explicitly_names_its_owner() {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        use windows_sys::Win32::Security::GetSecurityDescriptorOwner;

        let sid = current_user_sid().unwrap();
        let sddl = pipe_sddl(&sid, &format!("(A;;GA;;;{sid})"));
        // SAFETY: the SDDL is terminated and the owner is copied before
        // releasing the descriptor that contains it.
        unsafe {
            let mut descriptor = std::ptr::null_mut();
            assert_ne!(
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut descriptor,
                    std::ptr::null_mut(),
                ),
                0
            );
            let mut owner = std::ptr::null_mut();
            let mut defaulted = 0;
            assert_ne!(
                GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted),
                0
            );
            let owner = (!owner.is_null()).then(|| sid_string(owner).unwrap());
            LocalFree(descriptor);
            assert_eq!(owner.as_deref(), Some(sid.as_str()));
            assert_eq!(defaulted, 0);
        }
    }

    #[tokio::test]
    async fn the_control_client_supplies_an_identification_only_token() {
        use std::io::Write;
        use std::os::windows::io::AsRawHandle;
        use tokio::io::AsyncReadExt;
        use windows_sys::Win32::Security::{
            GetTokenInformation, SecurityIdentification, TokenImpersonationLevel,
        };
        let name = format!(
            r"\\.\pipe\agent-vault-identification-{}",
            std::process::id()
        );
        let sid = current_user_sid().unwrap();
        let mut server = create_pipe(&name, std::slice::from_ref(&sid), true).unwrap();
        let mut client = connect_pipe(&name, &sid).unwrap();
        client.write_all(b"x").unwrap();
        server.connect().await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), b'x');
        let token = pipe_client_token(&server).unwrap();
        let mut level = 0i32;
        let mut size = 0;
        // SAFETY: the handle stays open and the output buffers are sized for the API.
        assert_ne!(
            unsafe {
                GetTokenInformation(
                    token.as_raw_handle(),
                    TokenImpersonationLevel,
                    (&mut level as *mut i32).cast(),
                    std::mem::size_of_val(&level) as u32,
                    &mut size,
                )
            },
            0
        );
        assert_eq!(level, SecurityIdentification);
    }

    #[test]
    fn only_local_flat_pipe_names_are_accepted() {
        assert!(validate_pipe_name(DEFAULT_PIPE_NAME).is_ok());
        for name in [
            r"\\server\pipe\agent-vault",
            r"\\?\pipe\agent-vault",
            r"\\.\UNC\server\pipe\agent-vault",
            r"\\.\pipe\x/../../UNC/host/pipe/y",
            r"\\.\pipe\..",
            r"\\.\pipe\nested\name",
            r"\\.\pipe\x:y",
        ] {
            assert_eq!(
                validate_pipe_name(name).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn the_enrolled_client_may_connect_but_cannot_create_an_instance() {
        let name = format!(r"\\.\pipe\agent-vault-no-create-{}", std::process::id());
        let sid = current_user_sid().unwrap();
        let sids = ["S-1-5-18".into(), sid.clone()];
        let _server = create_pipe(&name, &sids, true).unwrap();
        let _client = connect_pipe(&name, &sid).unwrap();
        assert_eq!(
            create_pipe(&name, &sids, false).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn a_pipe_refuses_a_client_omitted_from_its_dacl() {
        let name = format!(r"\\.\pipe\agent-vault-acl-{}", std::process::id());
        let _server = create_pipe(&name, &["S-1-5-18".into()], true).unwrap();
        assert_eq!(
            open_control_pipe(&name, 0).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn a_first_instance_refuses_a_name_already_owned() {
        let name = format!(r"\\.\pipe\agent-vault-first-{}", std::process::id());
        let sid = current_user_sid().unwrap();
        let sids = [sid];
        let _squatter = create_pipe(&name, &sids, true).unwrap();
        assert!(create_pipe(&name, &sids, true).is_err());
    }

    #[tokio::test]
    async fn a_pipe_refuses_a_squatter_before_sending_data() {
        let name = format!(r"\\.\pipe\agent-vault-squatter-{}", std::process::id());
        let sid = current_user_sid().unwrap();
        let _server = create_pipe(&name, &[sid], true).unwrap();
        assert_eq!(
            connect_pipe(&name, "S-1-5-18").unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
}
