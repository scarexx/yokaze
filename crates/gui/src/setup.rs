use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr::null_mut,
    time::{SystemTime, UNIX_EPOCH},
};
use vpn_host::network::NetworkLifecycle;
use vpn_subscription::groups::RoutingSource;
use vpn_subscription::secrets::{protect, read as secret};
use windows_service::{service::*, service_manager::*};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::CreateDirectoryW,
    System::Threading::*,
    UI::Shell::*,
};
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Plan {
    pub profile: u64,
    pub dns: bool,
    pub tun: bool,
    pub uplink: u32,
    pub auto: bool,
    pub guard: Option<PathBuf>,
    pub game: Option<PathBuf>,
    pub service: Option<String>,
    pub choices: BTreeMap<String, String>,
}
pub fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("local profile")).join("yokaze")
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub fn path(id: u64) -> PathBuf {
    home().join(id.to_string())
}
pub fn plan() -> Plan {
    fs::read(home().join("draft.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}
pub fn save(p: &Plan) -> Result<()> {
    fs::create_dir_all(home())?;
    fs::write(home().join("draft.json"), serde_json::to_vec(p)?)?;
    Ok(())
}
pub fn list() -> Vec<u64> {
    let mut ids = fs::read_dir(home())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|&id| {
            path(id).join("profile.yaml").is_file() || path(id).join("awg.conf").is_file()
        })
        .collect::<Vec<_>>();
    ids.sort_unstable_by(|a, b| b.cmp(a));
    ids
}
pub fn source(id: u64) -> io::Result<RoutingSource> {
    let source = RoutingSource::open(&path(id).join("profile.yaml"))?;
    source.require_supported_transports()?;
    source.outbounds()?;
    Ok(source)
}
fn config(dir: &Path, p: &Plan, remote: bool) -> Result<PathBuf> {
    let mut policy = json!({"profile":dir.join("profile.yaml"),"provider_cache":dir.join("cache"),"selections":dir.join("groups.json"),"import_dns":p.dns});
    if remote {
        policy["subscription_source"] = json!(dir.join("source.json"));
        policy["refresh_seconds"] = json!(21600);
    }
    let mut backend = json!({"mode":"system_proxy"});
    let mut inbound = json!({"protocol":"http","tag":"http","listen":"127.0.0.1","port":17871});
    if p.tun {
        for app in p.guard.iter().chain(p.game.iter()) {
            if !app.is_absolute()
                || !app
                    .to_string_lossy()
                    .as_bytes()
                    .get(1)
                    .is_some_and(|&v| v == b':')
                || app
                    .extension()
                    .is_none_or(|s| !s.eq_ignore_ascii_case("exe"))
            {
                return Err("invalid app".into());
            }
        }
        if let Some(name) = &p.service {
            if name.is_empty()
                || name.len() > 100
                || !name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            {
                return Err("invalid name".into());
            }
            policy["services"] = json!({(name):"DIRECT"});
        }
        policy["gaming_apps"] = json!(p.game.iter().collect::<Vec<_>>());
        inbound = json!({"protocol":"tun","tag":"tun"});
        backend = json!({"mode":"wintun","dll":dir.join("wintun.dll"),"uplink_index":p.uplink,
 "guard_apps":p.guard.iter().collect::<Vec<_>>(),"kill_switch":p.guard.is_some(),
 "routes":{"journal":dir.join("lease.json"),"addresses":["198.18.0.2/30","fd32:4::2/126"],"dns_ipv4":["198.18.0.1"],"full_tun":true}});
    }
    let awg = dir.join("awg.conf");
    if awg.is_file() {
        if !p.tun {
            return Err("AWG requires TUN".into());
        }
        backend["routes"] =
            vpn_host::network::awg_routes(&secret(&awg, 1 << 20)?.0, &dir.join("lease.json"))?;
        let file = dir.join("network.json");
        fs::write(
            &file,
            json!({"backend":backend,"awg_profile":awg,"settings":dir.join("settings.json")})
                .to_string(),
        )?;
        return Ok(file);
    }
    let core = dir.join("core.json");
    fs::write(
        &core,
        json!({"inbounds":[inbound],"outbounds":[{"tag":"base","protocol":"freedom"}]}).to_string(),
    )?;
    let file = dir.join("network.json");
    fs::write(&file,json!({"backend":backend,"core_profile":core,"settings":dir.join("settings.json"),"health_url":"https://www.gstatic.com/generate_204","remnawave":policy}).to_string())?;
    Ok(file)
}
fn bounded(file: &Path, max: u64) -> io::Result<Vec<u8>> {
    let mut v = vec![];
    fs::File::open(file)?.take(max + 1).read_to_end(&mut v)?;
    if v.len() as u64 > max {
        return Err(io::Error::other("size limit"));
    }
    Ok(v)
}
pub enum Input {
    File(PathBuf),
    Url(String),
    Standalone(String),
    Refresh(u64),
}
pub async fn import(input: Input) -> Result<Plan> {
    let id = now();
    let dir = path(id);
    fs::create_dir_all(home())?;
    fs::create_dir(&dir)?;
    let mut p = Plan {
        profile: id,
        ..Plan::default()
    };
    let load = async {
        let yaml = dir.join("profile.yaml");
        let local = match input {
            Input::Standalone(url) => Ok(vpn_host::network::standalone_vless(&url).await?),
            Input::File(file) => Ok(bounded(&file, 1 << 20)?),
            Input::Url(s) if !s.trim().starts_with("https://") => Ok(s.into_bytes()),
            Input::Url(s) => Err(s),
            Input::Refresh(old) => Err(serde_json::from_slice::<serde_json::Value>(
                &secret(&path(old).join("source.json"), 8192)?.0,
            )?["url"]
                .as_str()
                .ok_or("missing URL")?
                .to_owned()),
        };
        match local {
            Ok(b) => {
                if b.len() > 1 << 20 {
                    return Err("size".into());
                }
                if vpn_host::network::awg_routes(&b, &dir.join("lease.json")).is_ok() {
                    fs::write(dir.join("awg.conf"), protect(&b, false)?)?;
                    p.tun = true;
                    return Ok(p);
                }
                let b = vpn_host::network::normalize_profile(&b).await?;
                vpn_subscription::preview(&b)?;
                fs::write(&yaml, protect(&b, false)?)?;
            }
            Err(url) => {
                let u = url::Url::parse(url.trim())?;
                if u.scheme() != "https"
                    || !u.username().is_empty()
                    || u.password().is_some()
                    || u.as_str().len() > 8192
                {
                    return Err("invalid URL".into());
                }
                let file = dir.join("source.json");
                fs::write(
                    &file,
                    protect(json!({"url":u.as_str()}).to_string().as_bytes(), false)?,
                )?;
                let network = NetworkLifecycle::from_file(&config(&dir, &p, true)?)?;
                network.refresh_subscription(&file).await?;
            }
        }
        let mut s = source(id)?;
        p.dns = s.import_dns().is_ok();
        Ok(p)
    }
    .await;
    if load.is_err() {
        let _ = fs::remove_dir_all(dir);
    }
    load
}
#[derive(Clone, Copy)]
pub struct ServiceInfoView {
    pub auto: bool,
    pub stopped: bool,
}
pub fn service_info() -> Option<ServiceInfoView> {
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let s = manager
        .open_service(
            "Yokaze",
            ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
        )
        .ok()?;
    Some(ServiceInfoView {
        auto: s.query_config().ok()?.start_type == ServiceStartType::AutoStart,
        stopped: s.query_status().ok()?.current_state == ServiceState::Stopped,
    })
}
pub fn pid() -> Option<u32> {
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let s = manager
        .open_service("Yokaze", ServiceAccess::QUERY_STATUS)
        .ok()?
        .query_status()
        .ok()?;
    s.process_id
        .filter(|&pid| pid != 0 && s.current_state == ServiceState::Running)
}
fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
pub fn elevate(action: &str) -> Result<()> {
    let exe = wide(std::env::current_exe()?);
    let args = wide(format!("--admin {action}"));
    let verb = wide("runas");
    let mut shell = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as _,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: exe.as_ptr(),
        lpParameters: args.as_ptr(),
        ..Default::default()
    };
    // Strings outlive ShellExecuteEx. Only fixed verbs are passed across UAC.
    unsafe {
        if ShellExecuteExW(&mut shell) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut code = 1;
        WaitForSingleObject(shell.hProcess, INFINITE);
        GetExitCodeProcess(shell.hProcess, &mut code);
        CloseHandle(shell.hProcess);
        if code != 0 {
            return Err("admin task failed".into());
        }
    }
    Ok(())
}

pub fn uplinks() -> Vec<(u32, String)> {
    use windows_sys::Win32::NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp};
    let mut table = null_mut();
    // Windows owns the counted rows until FreeMibTable.
    unsafe {
        if GetIfTable2(&mut table) != 0 {
            return vec![];
        }
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IF_ROW2>(),
            (*table).NumEntries as usize,
        );
        let mut result: Vec<_> = rows
            .iter()
            .filter(|r| {
                r.OperStatus == IfOperStatusUp
                    && matches!(r.Type, 6 | 71)
                    && r.InterfaceAndOperStatusFlags._bitfield & 1 != 0
            })
            .map(|r| {
                (
                    r.InterfaceIndex,
                    String::from_utf16_lossy(r.Alias.split(|&v| v == 0).next().unwrap_or_default()),
                )
            })
            .collect();
        FreeMibTable(table.cast());
        // Only physical adapters with an explicit default route are eligible.
        // Rank by the same combined route and interface metric, prefer IPv4.
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
        let mut costs = BTreeMap::new();
        for family in [AF_INET, AF_INET6] {
            let mut routes = null_mut();
            if GetIpForwardTable2(family, &mut routes) != 0 {
                continue;
            }
            let entries = std::slice::from_raw_parts(
                (&raw const (*routes).Table).cast::<MIB_IPFORWARD_ROW2>(),
                (*routes).NumEntries as usize,
            );
            for r in entries
                .iter()
                .filter(|r| r.DestinationPrefix.PrefixLength == 0 && r.ValidLifetime > 0)
            {
                let mut iface = MIB_IPINTERFACE_ROW {
                    Family: family,
                    InterfaceIndex: r.InterfaceIndex,
                    ..Default::default()
                };
                if GetIpInterfaceEntry(&mut iface) != 0 {
                    continue;
                }
                let cost = (
                    family != AF_INET,
                    r.Metric.saturating_add(iface.Metric),
                    r.InterfaceIndex,
                );
                costs
                    .entry(r.InterfaceIndex)
                    .and_modify(|v: &mut (bool, u32, u32)| *v = (*v).min(cost))
                    .or_insert(cost);
            }
            FreeMibTable(routes.cast());
        }
        result.retain(|(index, _)| costs.contains_key(index));
        result.sort_by_key(|(index, _)| costs[index]);
        result
    }
}
fn protected() -> Result<PathBuf> {
    let mut buf = [0; 260];
    // Obtain Program Files from the shell, never from an inherited environment variable.
    if unsafe {
        SHGetFolderPathW(
            null_mut(),
            CSIDL_PROGRAM_FILES as i32,
            null_mut(),
            0,
            buf.as_mut_ptr(),
        )
    } != 0
    {
        return Err("program files".into());
    }
    let dir = PathBuf::from(String::from_utf16(
        buf.split(|&v| v == 0).next().unwrap_or_default(),
    )?)
    .join("Yokaze Alpha");
    if !dir.try_exists()? {
        let mut sd = null_mut();
        // No interval with a user-readable directory. Inherit this ACL to files and subfolders.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)").as_ptr(),
                1,
                &mut sd,
                null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as _,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let created = CreateDirectoryW(wide(&dir).as_ptr(), &sa);
            let err = io::Error::last_os_error();
            LocalFree(sd);
            if created == 0 {
                return Err(err.into());
            }
        }
    }
    use std::os::windows::fs::MetadataExt;
    if fs::symlink_metadata(&dir)?.file_attributes() & 0x400 != 0 {
        return Err("reparse".into());
    }
    Ok(dir)
}
pub fn admin(action: &str) -> Result<()> {
    let root = protected()?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let mut access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::QUERY_CONFIG
        | ServiceAccess::CHANGE_CONFIG;
    if action == "uninstall" {
        access |= ServiceAccess::DELETE
    }
    let previous = match manager.open_service("Yokaze", access) {
        Ok(s) => Some(s),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => None,
        Err(e) => return Err(e.into()),
    };
    let exe = root.join("yokaze-service.exe");
    let current = root.join("active");
    if let Some(s) = &previous {
        let cfg = s.query_config()?;
        let id = fs::read_to_string(&current)?.parse::<u64>()?;
        let old = root.join(id.to_string());
        if !cfg
            .executable_path
            .to_string_lossy()
            .starts_with(&format!("\"{}\"", exe.display()))
        {
            return Err("foreign installation".into());
        }
        if matches!(action, "auto" | "manual") {
            use windows_sys::Win32::System::Services::{
                ChangeServiceConfigW, SERVICE_AUTO_START, SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
            };
            let mode = if action == "auto" {
                SERVICE_AUTO_START
            } else {
                SERVICE_DEMAND_START
            };
            // Only change startup type for the verified installation.
            unsafe {
                if ChangeServiceConfigW(
                    s.raw_handle().cast(),
                    SERVICE_NO_CHANGE,
                    mode,
                    SERVICE_NO_CHANGE,
                    std::ptr::null(),
                    std::ptr::null(),
                    null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                ) == 0
                {
                    return Err(io::Error::last_os_error().into());
                }
            }
            return Ok(());
        }
        if action == "stop" {
            s.stop()?;
            return Ok(());
        }
        if s.query_status()?.current_state != ServiceState::Stopped {
            return Err("stop first".into());
        }
        match action {
            "start" => {
                s.start::<&str>(&[])?;
                return Ok(());
            }
            "recover" => {
                return Ok(vpn_host::network::recover_network(
                    &old.join("network.json"),
                )?);
            }
            "guard" => {
                vpn_host::network::recover_persistent_guard()?;
                return Ok(());
            }
            _ => {}
        }
        if old.join("lease.json").try_exists()? {
            return Err("recover first".into());
        }
        if action == "uninstall" {
            s.delete()?;
            return Ok(());
        }
    }
    if action != "install" {
        return Err("operation".into());
    }
    let sid = vpn_host::identity::ProcessIdentity::from_pid(std::process::id() as u64)
        .sid
        .ok_or("sid")?;
    let p: Plan = serde_json::from_slice(&bounded(&home().join("draft.json"), 65536)?)?;
    let src = path(p.profile);
    let id = now();
    let dir = root.join(id.to_string());
    fs::create_dir(&dir)?;
    let awg = src.join("awg.conf");
    if awg.is_file() {
        fs::write(
            dir.join("awg.conf"),
            protect(&secret(&awg, 1 << 20)?.0, true)?,
        )?;
    } else {
        let yaml = secret(&src.join("profile.yaml"), 1 << 20)?.0;
        vpn_subscription::preview(&yaml)?;
        let mut s = RoutingSource::from_bytes(&yaml)?;
        s.require_supported_transports()?;
        s.outbounds()?.0.validate_selections(&p.choices)?;
        if p.dns {
            s.import_dns()?;
        }
        fs::write(dir.join("profile.yaml"), protect(&yaml, true)?)?;
        fs::write(dir.join("groups.json"), serde_json::to_vec(&p.choices)?)?;
    }
    let remote = src.join("source.json").try_exists()?;
    if remote {
        let data = secret(&src.join("source.json"), 8192)?.0;
        let doc: serde_json::Value = serde_json::from_slice(&data)?;
        let url = url::Url::parse(doc["url"].as_str().ok_or("source")?)?;
        if url.scheme() != "https" {
            return Err("scheme".into());
        }
        fs::write(
            dir.join("source.json"),
            protect(json!({"url":url.as_str()}).to_string().as_bytes(), true)?,
        )?;
    }
    let gui = std::env::current_exe()?;
    if p.tun {
        if !uplinks().iter().any(|(i, _)| *i == p.uplink) {
            return Err("uplink".into());
        }
        let dll = dir.join("wintun.dll");
        fs::write(&dll, bounded(&gui.with_file_name("wintun.dll"), 4 << 20)?)?;
        vpn_host::network::verify_wintun(&dll)?;
    }
    let network = config(&dir, &p, remote)?;
    NetworkLifecycle::from_file(&network)?;
    let binary = bounded(&gui.with_file_name("yokaze-service.exe"), 128 << 20)?;
    if Some(format!("{:x}", Sha256::digest(&binary)).as_str())
        != option_env!("YOKAZE_SERVICE_SHA256")
    {
        return Err("service build mismatch".into());
    }
    let tmp = dir.join("verified.exe");
    fs::write(&tmp, binary)?;
    fs::rename(tmp, &exe)?;
    let info = ServiceInfo {
        name: "Yokaze".into(),
        display_name: "Yokaze".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: if p.auto {
            ServiceStartType::AutoStart
        } else {
            ServiceStartType::OnDemand
        },
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![
            "--network-config".into(),
            network.into_os_string(),
            "--control-sid".into(),
            sid.into(),
        ],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let service = if let Some(s) = previous {
        s.change_config(&info)?;
        s
    } else {
        manager.create_service(&info, access)?
    };
    fs::write(current, id.to_string())?;
    service.start::<&str>(&[])?;
    Ok(())
}
