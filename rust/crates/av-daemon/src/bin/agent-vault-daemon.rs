//! `agent-vault-daemon`: the service entry point launchd and systemd start as
//! the `_agentvault` user. Ports `bin/agent-vault-daemon.js`; all of the work
//! is in [`av_daemon::run_from_env`].

fn main() {
    // launchd and systemd start it with no arguments; these are for people.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("agent-vault-daemon {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "agent-vault-daemon {}: the service the installer starts as the service user.\n\
             It takes no arguments; its settings come from the environment the\n\
             launchd plist or systemd unit sets. Run `agent-vault daemon` to run\n\
             one yourself, and `agent-vault -h` for every command.",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }
    #[cfg(windows)]
    if args.iter().any(|a| a == "--service") {
        std::process::exit(win_service::run());
    }
    std::process::exit(av_daemon::run_from_env().code());
}

/// The Windows service entry: the SCM starts this binary with `--service`
/// as `NT SERVICE\\agent-vault`. The service main reports running, runs
/// the daemon until the SCM stops it, and then exits the process, which
/// ends every listener with it (docs/windows.md).
#[cfg(windows)]
mod win_service {
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    static STOP: AtomicBool = AtomicBool::new(false);

    fn service_main(_args: Vec<OsString>) {
        let handler = move |control| -> ServiceControlHandlerResult {
            match control {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    STOP.store(true, Ordering::SeqCst);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotSupported,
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
        let _ = status_handle.set_service_status(running);
        // The daemon blocks until Ctrl-C or termination; the stop flag is
        // polled by a thread that exits the process, the same end the SCM
        // would force after its wait hint.
        std::thread::spawn(|| {
            while !STOP.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(200));
            }
            std::process::exit(0);
        });
        let _ = av_daemon::run_from_env();
        let stopped = ServiceStatus {
            current_state: ServiceState::Stopped,
            ..running
        };
        let _ = status_handle.set_service_status(stopped);
    }

    define_windows_service!(ffi_service_main, service_main);

    pub fn run() -> i32 {
        match service_dispatcher::start("agent-vault", ffi_service_main) {
            Ok(()) => 0,
            Err(_) => {
                // Not started by the SCM (run by hand with --service):
                // behave like a plain daemon so the mistake is visible.
                av_daemon::run_from_env().code()
            }
        }
    }
}
