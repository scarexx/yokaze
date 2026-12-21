//! Current-user LAN proxy lease. Never call WinINet from the SCM service.
use serde::{Deserialize, Serialize};
use std::{fs, io, net::SocketAddr, path::Path, ptr::null, time::Duration};
use windows_sys::Win32::{Foundation::GlobalFree, Networking::WinInet::*};

const PROXY_BYPASS: &str = "<local>;localhost;127.*;[::1]";
const MAX_JOURNAL_FIELD_LEN: usize = 8192;
const LEASE_POLL_INTERVAL: Duration = Duration::from_secs(2);
const LEASE_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const MAX_CONSECUTIVE_IPC_ERRORS: u8 = 3;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
struct Settings {
    flags: u32,
    server: String,
    #[serde(default)]
    bypass: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    previous: Settings,
    endpoint: SocketAddr,
}

trait Proxy {
    fn get(&self) -> io::Result<Settings>;
    fn set(&self, settings: &Settings) -> io::Result<()>;
}

struct WinInet;
fn options(
    items: &mut [INTERNET_PER_CONN_OPTIONW; 3],
    flags_option: u32,
) -> INTERNET_PER_CONN_OPTION_LISTW {
    items[0].dwOption = flags_option;
    items[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    items[2].dwOption = INTERNET_PER_CONN_PROXY_BYPASS;
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        dwOptionCount: 3,
        pOptions: items.as_mut_ptr(),
        ..Default::default()
    }
}

/// # Safety
/// `ptr` must be either null or a NUL-terminated UTF-16 buffer allocated by WinINet
/// that must be released with `GlobalFree`.
unsafe fn take_wininet_string(ptr: *mut u16) -> io::Result<String> {
    if ptr.is_null() {
        return Ok(String::new());
    }
    let mut n = 0;
    while unsafe { *ptr.add(n) } != 0 {
        n += 1;
    }
    let text = String::from_utf16(unsafe { std::slice::from_raw_parts(ptr, n) });
    unsafe { GlobalFree(ptr.cast()) };
    text.map_err(io::Error::other)
}

impl Proxy for WinInet {
    fn get(&self) -> io::Result<Settings> {
        let mut items = [INTERNET_PER_CONN_OPTIONW::default(); 3];
        let mut list = options(&mut items, INTERNET_PER_CONN_FLAGS_UI);
        let mut len = list.dwSize;
        // SAFETY: all entries remain live and WinINet owns both returned NUL-terminated strings.
        unsafe {
            if InternetQueryOptionW(
                null(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&raw mut list).cast(),
                &mut len,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            // Free both WinINet-allocated buffers before propagating any UTF-16 error.
            let server = take_wininet_string(items[1].Value.pszValue);
            let bypass = take_wininet_string(items[2].Value.pszValue);
            Ok(Settings {
                flags: items[0].Value.dwValue,
                server: server?,
                bypass: bypass?,
            })
        }
    }

    fn set(&self, settings: &Settings) -> io::Result<()> {
        let mut server: Vec<_> = settings.server.encode_utf16().chain([0]).collect();
        let mut bypass: Vec<_> = settings.bypass.encode_utf16().chain([0]).collect();
        let mut items = [INTERNET_PER_CONN_OPTIONW::default(); 3];
        items[0].Value.dwValue = settings.flags;
        items[1].Value.pszValue = server.as_mut_ptr();
        items[2].Value.pszValue = bypass.as_mut_ptr();
        let list = options(&mut items, INTERNET_PER_CONN_FLAGS);
        // SAFETY: the strings, entries and list remain borrowed for the synchronous calls.
        unsafe {
            if InternetSetOptionW(
                null(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&raw const list).cast(),
                list.dwSize,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
                if InternetSetOptionW(null(), option, null(), 0) == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }
}

fn desired(endpoint: SocketAddr) -> io::Result<Settings> {
    if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
        return Err(io::Error::other("expected a local HTTP listener"));
    }
    Ok(Settings {
        flags: PROXY_TYPE_PROXY | PROXY_TYPE_DIRECT,
        server: endpoint.to_string(),
        bypass: PROXY_BYPASS.to_owned(),
    })
}

fn apply(api: &impl Proxy, path: &Path, endpoint: SocketAddr) -> io::Result<()> {
    let next = desired(endpoint)?;
    let previous = api.get()?;
    if previous.server.contains('@')
        || previous.server.len() > MAX_JOURNAL_FIELD_LEN
        || previous.bypass.len() > MAX_JOURNAL_FIELD_LEN
        || previous == next
    {
        return Err(io::Error::other("existing proxy cannot be safely leased"));
    }
    let file = fs::File::create_new(path)?;
    let lease = Lease { previous, endpoint };
    serde_json::to_writer(&file, &lease)?;
    file.sync_all()?;
    drop(file);
    if api.get()? != lease.previous {
        return Err(io::Error::other("proxy changed before activation"));
    }
    if let Err(e) = api.set(&next).and_then(|_| {
        if api.get()? == next {
            Ok(())
        } else {
            Err(io::Error::other("proxy activation unconfirmed"))
        }
    }) {
        let _ = restore(api, path);
        return Err(e);
    }
    Ok(())
}

fn restore(api: &impl Proxy, path: &Path) -> io::Result<()> {
    let lease: Lease = match crate::network::read_json(path, 65536) {
        Ok(value) => value,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let current = api.get()?;
    if current != lease.previous {
        if current != desired(lease.endpoint)? {
            return Err(io::Error::other(
                "proxy changed externally, keeping journal",
            ));
        }
        api.set(&lease.previous)?;
        if api.get()? != lease.previous {
            return Err(io::Error::other("proxy restoration unconfirmed"));
        }
    }
    fs::remove_file(path)
}

pub fn matches_endpoint(endpoint: SocketAddr) -> io::Result<bool> {
    Ok(WinInet.get()? == desired(endpoint)?)
}

pub fn activate(journal: &Path, endpoint: SocketAddr) -> io::Result<()> {
    apply(&WinInet, journal, endpoint)
}
pub fn recover(journal: &Path) -> io::Result<()> {
    restore(&WinInet, journal)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LeaseObservation {
    network: vpn_ipc::NetworkState,
    proxy_address: Option<SocketAddr>,
    session: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeasePollOutcome {
    Healthy,
    DefinitiveChange,
    TransientIpcError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseAction {
    Continue(Duration),
    Stop,
}

#[derive(Debug, Default)]
struct LeaseWatchdog {
    consecutive_ipc_errors: u8,
}

impl LeaseWatchdog {
    fn step(&mut self, outcome: LeasePollOutcome) -> LeaseAction {
        match outcome {
            LeasePollOutcome::Healthy => {
                self.consecutive_ipc_errors = 0;
                LeaseAction::Continue(LEASE_POLL_INTERVAL)
            }
            LeasePollOutcome::DefinitiveChange => LeaseAction::Stop,
            LeasePollOutcome::TransientIpcError => {
                self.consecutive_ipc_errors = self.consecutive_ipc_errors.saturating_add(1);
                if self.consecutive_ipc_errors >= MAX_CONSECUTIVE_IPC_ERRORS {
                    LeaseAction::Stop
                } else {
                    LeaseAction::Continue(LEASE_RETRY_INTERVAL)
                }
            }
        }
    }
}

fn classify_poll(
    journal_exists: bool,
    endpoint_matches: bool,
    observed: Option<LeaseObservation>,
    endpoint: SocketAddr,
    session: u64,
) -> LeasePollOutcome {
    if !journal_exists || !endpoint_matches {
        return LeasePollOutcome::DefinitiveChange;
    }
    match observed {
        Some(next)
            if next.network == vpn_ipc::NetworkState::Connected
                && next.proxy_address == Some(endpoint)
                && next.session == Some(session) =>
        {
            LeasePollOutcome::Healthy
        }
        Some(_) => LeasePollOutcome::DefinitiveChange,
        None => LeasePollOutcome::TransientIpcError,
    }
}

pub async fn run_lease(
    pipe: &str,
    pid: u32,
    journal: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use vpn_ipc::{Control, NetworkState, pipe::Client};
    let mut client = Client::connect_verified(pipe, pid).await?;
    let status = client.control(Control::Diagnostics).await?;
    let endpoint = status
        .proxy_address
        .filter(|_| status.network == NetworkState::Connected)
        .ok_or("connect a local System Proxy profile first")?;
    let session = status.details.as_ref().ok_or("upgrade service")?.session;
    activate(journal, endpoint)?;
    let mut watchdog = LeaseWatchdog::default();
    let mut delay = LEASE_POLL_INTERVAL;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(delay) => {}
        }
        let outcome = if !journal.exists() || !matches_endpoint(endpoint).unwrap_or(false) {
            LeasePollOutcome::DefinitiveChange
        } else {
            let observed = match Client::connect_verified(pipe, pid).await {
                Ok(mut monitor) => monitor
                    .control(Control::Diagnostics)
                    .await
                    .ok()
                    .map(|next| LeaseObservation {
                        network: next.network,
                        proxy_address: next.proxy_address,
                        session: next.details.map(|d| d.session),
                    }),
                Err(_) => None,
            };
            classify_poll(true, true, observed, endpoint, session)
        };
        match watchdog.step(outcome) {
            LeaseAction::Continue(next_delay) => delay = next_delay,
            LeaseAction::Stop => break,
        }
    }
    recover(journal)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    struct Model(RefCell<Settings>);
    impl Proxy for Model {
        fn get(&self) -> io::Result<Settings> {
            Ok(self.0.borrow().clone())
        }
        fn set(&self, s: &Settings) -> io::Result<()> {
            *self.0.borrow_mut() = s.clone();
            Ok(())
        }
    }
    #[test]
    fn proxy_lease_restores_only_owned_values() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("proxy.json");
        let old = Settings {
            flags: 9,
            server: "previous".into(),
            bypass: "*.corp.local;10.*".into(),
        };
        let api = Model(RefCell::new(old.clone()));
        let local = "127.0.0.1:8123".parse().unwrap();
        assert!(apply(&api, &path, "192.0.2.1:80".parse().unwrap()).is_err());
        apply(&api, &path, local).unwrap();
        assert_eq!(api.get().unwrap().bypass, "<local>;localhost;127.*;[::1]");
        let foreign = Settings {
            flags: 1,
            server: "changed".into(),
            bypass: "other".into(),
        };
        api.set(&foreign).unwrap();
        assert!(restore(&api, &path).is_err());
        assert!(api.get().unwrap() == foreign && path.exists());
        // Modifying only bypass externally is also detected as a foreign change.
        let mut tampered_bypass = desired(local).unwrap();
        tampered_bypass.bypass = "*.tampered.local".into();
        api.set(&tampered_bypass).unwrap();
        assert!(restore(&api, &path).is_err());
        assert!(api.get().unwrap() == tampered_bypass && path.exists());
        api.set(&desired(local).unwrap()).unwrap();
        restore(&api, &path).unwrap();
        restore(&api, &path).unwrap();
        assert_eq!(api.get().unwrap(), old);
    }

    #[test]
    fn apply_enforces_bypass_journal_size_limit() {
        let folder = tempfile::tempdir().unwrap();
        let local = "127.0.0.1:8123".parse().unwrap();

        let oversized_path = folder.path().join("oversized.json");
        let oversized = Settings {
            flags: PROXY_TYPE_DIRECT,
            server: String::new(),
            bypass: "a".repeat(MAX_JOURNAL_FIELD_LEN + 1),
        };
        let api = Model(RefCell::new(oversized));
        assert!(apply(&api, &oversized_path, local).is_err());
        assert!(!oversized_path.exists());

        let exact_path = folder.path().join("exact.json");
        let exact = Settings {
            flags: PROXY_TYPE_DIRECT,
            server: String::new(),
            bypass: "a".repeat(MAX_JOURNAL_FIELD_LEN),
        };
        let api = Model(RefCell::new(exact.clone()));
        apply(&api, &exact_path, local).unwrap();
        assert_eq!(api.get().unwrap(), desired(local).unwrap());
        restore(&api, &exact_path).unwrap();
        assert_eq!(api.get().unwrap(), exact);
    }

    #[test]
    fn restore_accepts_legacy_lease_json_without_bypass_field() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("legacy.json");
        let local: SocketAddr = "127.0.0.1:8123".parse().unwrap();
        fs::write(
            &path,
            r#"{"previous":{"flags":1,"server":"127.0.0.1:9000"},"endpoint":"127.0.0.1:8123"}"#,
        )
        .unwrap();
        let api = Model(RefCell::new(desired(local).unwrap()));
        restore(&api, &path).unwrap();
        assert!(!path.exists());
        assert_eq!(
            api.get().unwrap(),
            Settings {
                flags: 1,
                server: "127.0.0.1:9000".into(),
                bypass: String::new(),
            }
        );
    }

    #[test]
    fn lease_watchdog_tolerates_transient_ipc_errors_and_stops_on_definitive_change() {
        let endpoint: SocketAddr = "127.0.0.1:8123".parse().unwrap();
        let other_endpoint: SocketAddr = "127.0.0.1:8124".parse().unwrap();
        let session = 42;
        let healthy = Some(LeaseObservation {
            network: vpn_ipc::NetworkState::Connected,
            proxy_address: Some(endpoint),
            session: Some(session),
        });

        let mut watchdog = LeaseWatchdog::default();
        // Up to 2 consecutive transient IPC errors retry after 1s instead of tearing down.
        assert_eq!(
            watchdog.step(classify_poll(true, true, None, endpoint, session)),
            LeaseAction::Continue(LEASE_RETRY_INTERVAL)
        );
        assert_eq!(
            watchdog.step(classify_poll(true, true, None, endpoint, session)),
            LeaseAction::Continue(LEASE_RETRY_INTERVAL)
        );
        // Any healthy Diagnostics poll resets the consecutive error counter and restores 2s cadence.
        assert_eq!(
            watchdog.step(classify_poll(true, true, healthy, endpoint, session)),
            LeaseAction::Continue(LEASE_POLL_INTERVAL)
        );
        assert_eq!(watchdog.consecutive_ipc_errors, 0);

        // 3 consecutive transient IPC errors trigger teardown immediately on the 3rd failure.
        assert_eq!(
            watchdog.step(classify_poll(true, true, None, endpoint, session)),
            LeaseAction::Continue(LEASE_RETRY_INTERVAL)
        );
        assert_eq!(
            watchdog.step(classify_poll(true, true, None, endpoint, session)),
            LeaseAction::Continue(LEASE_RETRY_INTERVAL)
        );
        assert_eq!(
            watchdog.step(classify_poll(true, true, None, endpoint, session)),
            LeaseAction::Stop
        );

        // Definitive changes always stop immediately even with zero prior IPC errors.
        let definitive_cases = [
            classify_poll(false, true, healthy, endpoint, session),
            classify_poll(true, false, healthy, endpoint, session),
            classify_poll(
                true,
                true,
                Some(LeaseObservation {
                    network: vpn_ipc::NetworkState::Disconnected,
                    proxy_address: Some(endpoint),
                    session: Some(session),
                }),
                endpoint,
                session,
            ),
            classify_poll(
                true,
                true,
                Some(LeaseObservation {
                    network: vpn_ipc::NetworkState::Connected,
                    proxy_address: Some(other_endpoint),
                    session: Some(session),
                }),
                endpoint,
                session,
            ),
            classify_poll(
                true,
                true,
                Some(LeaseObservation {
                    network: vpn_ipc::NetworkState::Connected,
                    proxy_address: Some(endpoint),
                    session: Some(session + 1),
                }),
                endpoint,
                session,
            ),
            classify_poll(
                true,
                true,
                Some(LeaseObservation {
                    network: vpn_ipc::NetworkState::Connected,
                    proxy_address: Some(endpoint),
                    session: None,
                }),
                endpoint,
                session,
            ),
        ];
        for outcome in definitive_cases {
            assert_eq!(outcome, LeasePollOutcome::DefinitiveChange);
            let mut fresh = LeaseWatchdog::default();
            assert_eq!(fresh.step(outcome), LeaseAction::Stop);
        }
    }
}
