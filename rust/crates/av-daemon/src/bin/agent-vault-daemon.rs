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
        let exit = av_daemon::run_as_service(stopped, move || {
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
