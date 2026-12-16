//! Current-user LAN proxy lease. Never call WinINet from the SCM service.
use serde::{Deserialize, Serialize};
use std::{fs, io, net::SocketAddr, path::Path, ptr::null};
use windows_sys::Win32::{Foundation::GlobalFree, Networking::WinInet::*};

#[derive(Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
struct Settings {
    flags: u32,
    server: String,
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
fn options(items: &mut [INTERNET_PER_CONN_OPTIONW; 2]) -> INTERNET_PER_CONN_OPTION_LISTW {
    items[0].dwOption = INTERNET_PER_CONN_FLAGS;
    items[1].dwOption = INTERNET_PER_CONN_PROXY_SERVER;
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        dwOptionCount: 2,
        pOptions: items.as_mut_ptr(),
        ..Default::default()
    }
}

impl Proxy for WinInet {
    fn get(&self) -> io::Result<Settings> {
        let mut items = [INTERNET_PER_CONN_OPTIONW::default(); 2];
        let mut list = options(&mut items);
        items[0].dwOption = INTERNET_PER_CONN_FLAGS_UI;
        let mut len = list.dwSize;
        // SAFETY: both entries remain live and WinINet owns the returned NUL-terminated string.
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
            let ptr = items[1].Value.pszValue;
            let server = if ptr.is_null() {
                String::new()
            } else {
                let mut n = 0;
                while *ptr.add(n) != 0 {
                    n += 1;
                }
                let text = String::from_utf16(std::slice::from_raw_parts(ptr, n));
                GlobalFree(ptr.cast());
                text.map_err(io::Error::other)?
            };
            Ok(Settings {
                flags: items[0].Value.dwValue,
                server,
            })
        }
    }

    fn set(&self, settings: &Settings) -> io::Result<()> {
        let mut server: Vec<_> = settings.server.encode_utf16().chain([0]).collect();
        let mut items = [INTERNET_PER_CONN_OPTIONW::default(); 2];
        items[0].Value.dwValue = settings.flags;
        items[1].Value.pszValue = server.as_mut_ptr();
        let list = options(&mut items);
        // SAFETY: the string, entries and list remain borrowed for the synchronous calls.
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
    })
}

fn apply(api: &impl Proxy, path: &Path, endpoint: SocketAddr) -> io::Result<()> {
    let next = desired(endpoint)?;
    let previous = api.get()?;
    if previous.server.contains('@') || previous.server.len() > 8192 || previous == next {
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
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {}
        }
        let Ok(mut monitor) = Client::connect_verified(pipe, pid).await else {
            break;
        };
        let Ok(next) = monitor.control(Control::Diagnostics).await else {
            break;
        };
        if !journal.exists()
            || !matches_endpoint(endpoint).unwrap_or(false)
            || next.network != NetworkState::Connected
            || next.proxy_address != Some(endpoint)
            || !next.details.is_some_and(|d| d.session == session)
        {
            break;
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
        };
        let api = Model(RefCell::new(old.clone()));
        let local = "127.0.0.1:8123".parse().unwrap();
        assert!(apply(&api, &path, "192.0.2.1:80".parse().unwrap()).is_err());
        apply(&api, &path, local).unwrap();
        let foreign = Settings {
            flags: 1,
            server: "changed".into(),
        };
        api.set(&foreign).unwrap();
        assert!(restore(&api, &path).is_err());
        assert!(api.get().unwrap() == foreign && path.exists());
        api.set(&desired(local).unwrap()).unwrap();
        restore(&api, &path).unwrap();
        restore(&api, &path).unwrap();
        assert!(api.get().unwrap() == old);
    }
}
