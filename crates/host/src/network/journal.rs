use std::{
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use windows_sys::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
                DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER,
                DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, FreeInterfaceDnsSettings,
                GetInterfaceDnsSettings, GetIpForwardEntry2, GetIpInterfaceEntry,
                GetUnicastIpAddressEntry, InitializeIpForwardEntry,
                InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
                MIB_UNICASTIPADDRESS_ROW, SetInterfaceDnsSettings, SetIpInterfaceEntry,
            },
            Ndis::NET_LUID_LH,
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, IpPrefixOriginManual, IpSuffixOriginManual, MIB_IPPROTO_NETMGMT,
            SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
        },
    },
    core::GUID,
};

const METRIC: u32 = 31337;
const JOURNAL_LIMIT: usize = 64 * 1024;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub journal: PathBuf,
    pub addresses: Vec<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub full_tun: bool,
    #[serde(default)]
    pub full_ipv4: bool,
    #[serde(default)]
    pub dns_ipv4: Vec<Ipv4Addr>,
}

const FULL_ROUTES: [&str; 4] = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];

impl MtuChange {
    fn valid(&self) -> bool {
        let min = if self.ipv4 { 576 } else { 1280 };
        (min..=65535).contains(&self.previous)
            && (min..=9000).contains(&self.requested)
            && self.previous != self.requested
    }
}
impl Configuration {
    fn has_family(&self, ipv4: bool) -> bool {
        self.addresses
            .iter()
            .filter_map(|s| s.parse::<IpNet>().ok())
            .any(|n| n.addr().is_ipv4() == ipv4)
    }
    pub fn validate(&self) -> io::Result<()> {
        self.operations().map(drop)
    }

    pub(super) fn captures(&self, ip: IpAddr) -> bool {
        self.full_tun
            || (self.full_ipv4 && ip.is_ipv4())
            || self
                .addresses
                .iter()
                .chain(&self.routes)
                .filter_map(|prefix| prefix.parse::<IpNet>().ok())
                .any(|prefix| prefix.contains(&ip))
    }

    fn operations(&self) -> io::Result<Vec<Operation>> {
        if !self.journal.is_absolute() {
            return Err(io::Error::other(
                "network journal requires an absolute path",
            ));
        }
        let mut operations = Vec::new();
        let mut prefixes = Vec::new();
        for (kind, entries) in [
            (Kind::Address, &self.addresses),
            (Kind::Route, &self.routes),
        ] {
            for entry in entries {
                let net: IpNet = entry
                    .parse()
                    .map_err(|_| io::Error::other("invalid TUN IP prefix"))?;
                if net.prefix_len() == 0 {
                    return Err(io::Error::other(
                        "default routes require validated physical egress binding",
                    ));
                }
                // Windows also installs connected routes for interface addresses.
                prefixes.push(net.trunc());
                let net = if kind == Kind::Route {
                    net.trunc()
                } else {
                    net
                };
                operations.push(Operation {
                    kind,
                    network: net.to_string(),
                    applied: false,
                    address_stamp: None,
                });
            }
        }
        if IpNet::aggregate(&prefixes)
            .iter()
            .any(|net| net.prefix_len() == 0)
        {
            return Err(io::Error::other(
                "combined routes cover an entire address family",
            ));
        }
        if self.dns_ipv4.len() > 8
            || self
                .dns_ipv4
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
        {
            return Err(io::Error::other("invalid Wintun IPv4 DNS servers"));
        }
        if self.full_tun || self.full_ipv4 {
            // Generated split defaults leave Windows default rows intact. Require
            // both source families and a DNS endpoint before any mutation.
            if (self.full_ipv4 && (self.full_tun || prefixes.iter().any(|p| p.addr().is_ipv6())))
                || !self.routes.is_empty()
                || self.dns_ipv4.is_empty()
                || [true, false]
                    .into_iter()
                    .filter(|v4| *v4 || self.full_tun)
                    .any(|v4| {
                        !self
                            .addresses
                            .iter()
                            .filter_map(|s| s.parse::<IpNet>().ok())
                            .any(|n| {
                                n.addr().is_ipv4() == v4
                                    && !n.addr().is_unspecified()
                                    && !n.addr().is_loopback()
                                    && !n.addr().is_multicast()
                                    && n.prefix_len() >= if v4 { 8 } else { 32 }
                            })
                    })
            {
                return Err(io::Error::other(
                    "full routing requires matching address families, DNS and no explicit routes",
                ));
            }
            operations.extend(
                FULL_ROUTES
                    .into_iter()
                    .take(if self.full_tun { 4 } else { 2 })
                    .map(|network| Operation {
                        kind: Kind::Route,
                        network: network.into(),
                        applied: false,
                        address_stamp: None,
                    }),
            );
        }
        Ok(operations)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Address,
    Route,
}

#[derive(Serialize, Deserialize)]
struct Operation {
    kind: Kind,
    network: String,
    applied: bool,
    #[serde(default)]
    address_stamp: Option<i64>,
}

#[derive(Serialize, Deserialize)]
struct State {
    version: u8,
    luid: u64,
    changes: Vec<Operation>,
    #[serde(default)]
    dns: Option<DnsChange>,
    #[serde(default)]
    mtu: Vec<MtuChange>,
}

#[derive(Serialize, Deserialize)]
struct MtuChange {
    ipv4: bool,
    previous: u32,
    requested: u32,
    applied: bool,
}

#[derive(Serialize, Deserialize)]
struct DnsChange {
    servers: Vec<Ipv4Addr>,
    applied: bool,
}

pub struct RouteLease {
    file: PathBuf,
    state: State,
}

#[derive(Serialize)]
pub struct JournalStatus {
    version: u8,
    adapter_luid: u64,
    confirmed_rows: usize,
    uncertain_rows: usize,
    dns_confirmed: Option<bool>,
    mtu_changes: usize,
}

pub fn inspect(path: &std::path::Path) -> io::Result<JournalStatus> {
    let state: State = super::read_json(path, JOURNAL_LIMIT as u64)?;
    let confirmed_rows = state.changes.iter().filter(|row| row.applied).count();
    Ok(JournalStatus {
        version: state.version,
        adapter_luid: state.luid,
        confirmed_rows,
        uncertain_rows: state.changes.len() - confirmed_rows,
        mtu_changes: state.mtu.len(),
        dns_confirmed: state.dns.map(|dns| dns.applied),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Resource {
    Address,
    Route,
    Dns,
    Mtu,
}

impl From<Kind> for Resource {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Address => Self::Address,
            Kind::Route => Self::Route,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    BeforeIntent,
    AfterIntent,
    AfterMutation,
    AfterConfirmation,
}

trait NetworkRows {
    fn mtu(&self, ipv4: bool) -> io::Result<u32>;
    fn replace_mtu(&self, ipv4: bool, expected: u32, requested: u32) -> io::Result<()>;
    fn exists(&self, op: &Operation) -> io::Result<bool>;
    fn create(&self, op: &Operation) -> io::Result<Option<i64>>;
    fn remove(&self, op: &Operation) -> io::Result<()>;
    fn get_dns(&self) -> io::Result<Vec<Ipv4Addr>>;
    fn set_dns(&self, servers: &[Ipv4Addr]) -> io::Result<()>;
}

struct WindowsRows(u64);

impl WindowsRows {
    fn interface(&self, ipv4: bool) -> io::Result<MIB_IPINTERFACE_ROW> {
        let mut row = MIB_IPINTERFACE_ROW {
            Family: if ipv4 { AF_INET } else { AF_INET6 },
            InterfaceLuid: NET_LUID_LH { Value: self.0 },
            ..Default::default()
        };
        // Query by the already verified Wintun LUID, never by a recycled index.
        result(unsafe { GetIpInterfaceEntry(&mut row) })?;
        Ok(row)
    }
}
impl NetworkRows for WindowsRows {
    fn mtu(&self, ipv4: bool) -> io::Result<u32> {
        Ok(self.interface(ipv4)?.NlMtu)
    }
    fn replace_mtu(&self, ipv4: bool, expected: u32, requested: u32) -> io::Result<()> {
        let mut row = self.interface(ipv4)?;
        if row.NlMtu != expected {
            return Err(io::Error::other("Wintun MTU changed externally"));
        }
        // SetIpInterfaceEntry requires SitePrefixLength=0 for IPv4.
        if ipv4 {
            row.SitePrefixLength = 0;
        }
        row.NlMtu = requested;
        result(unsafe { SetIpInterfaceEntry(&mut row) })?;
        if self.mtu(ipv4)? != requested {
            return Err(io::Error::other("Wintun MTU not confirmed"));
        }
        Ok(())
    }
    fn exists(&self, op: &Operation) -> io::Result<bool> {
        WindowsRow::new(self.0, op)?.exists()
    }
    fn create(&self, op: &Operation) -> io::Result<Option<i64>> {
        let row = WindowsRow::new(self.0, op)?;
        row.create()?;
        row.address_stamp()
    }
    fn remove(&self, op: &Operation) -> io::Result<()> {
        WindowsRow::new(self.0, op)?.remove_if_owned(op.address_stamp)
    }
    fn get_dns(&self) -> io::Result<Vec<Ipv4Addr>> {
        dns_servers(interface_guid(self.0)?)
    }
    fn set_dns(&self, servers: &[Ipv4Addr]) -> io::Result<()> {
        set_dns_servers(interface_guid(self.0)?, servers)
    }
}

impl RouteLease {
    pub fn new(config: &Configuration, luid: u64) -> io::Result<Self> {
        if !config.journal.is_absolute() {
            return Err(io::Error::other(
                "network journal requires an absolute path",
            ));
        }
        Ok(Self {
            file: config.journal.clone(),
            state: State {
                version: 1,
                luid,
                changes: Vec::new(),
                dns: None,
                mtu: vec![],
            },
        })
    }

    pub(super) fn install_mtu(&mut self, config: &Configuration, mtu: u16) -> io::Result<()> {
        self.install_mtu_with(config, mtu.into(), &WindowsRows(self.state.luid), |_, _| {
            Ok(())
        })
    }

    fn install_mtu_with(
        &mut self,
        config: &Configuration,
        requested: u32,
        rows: &impl NetworkRows,
        mut at: impl FnMut(Resource, Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        config.validate()?;
        for ipv4 in [true, false] {
            if !config.has_family(ipv4) {
                continue;
            }
            let previous = rows.mtu(ipv4)?;
            if previous == requested {
                continue;
            }
            let change = MtuChange {
                ipv4,
                previous,
                requested,
                applied: false,
            };
            if !change.valid() {
                return Err(io::Error::other("invalid Wintun MTU"));
            }
            at(Resource::Mtu, Stage::BeforeIntent)?;
            self.state.mtu.push(change);
            self.write()?;
            at(Resource::Mtu, Stage::AfterIntent)?;
            rows.replace_mtu(ipv4, previous, requested)?;
            at(Resource::Mtu, Stage::AfterMutation)?;
            self.state.mtu.last_mut().expect("pending MTU").applied = true;
            self.write()?;
            at(Resource::Mtu, Stage::AfterConfirmation)?;
        }
        Ok(())
    }

    pub fn install(&mut self, config: &Configuration) -> io::Result<()> {
        self.install_with(config, &WindowsRows(self.state.luid), |_, _| Ok(()))
    }

    fn install_with(
        &mut self,
        config: &Configuration,
        rows: &impl NetworkRows,
        mut at: impl FnMut(Resource, Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        for operation in config.operations()? {
            self.add(operation, rows, &mut at)?;
        }
        self.add_dns(&config.dns_ipv4, rows, &mut at)
    }

    fn add(
        &mut self,
        operation: Operation,
        rows: &impl NetworkRows,
        at: &mut impl FnMut(Resource, Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        let resource = Resource::from(operation.kind);
        if rows.exists(&operation)? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "refusing to overwrite an existing Windows row",
            ));
        }
        at(resource, Stage::BeforeIntent)?;
        self.state.changes.push(operation);
        self.write()?;
        at(resource, Stage::AfterIntent)?;
        let stamp = rows.create(self.state.changes.last().expect("pending operation"))?;
        at(resource, Stage::AfterMutation)?;
        let last = self.state.changes.last_mut().expect("pending operation");
        last.applied = true;
        last.address_stamp = stamp;
        self.write()?;
        at(resource, Stage::AfterConfirmation)
    }
    fn write(&self) -> io::Result<()> {
        let bytes = serde_json::to_vec(&self.state)?;
        if bytes.len() > JOURNAL_LIMIT {
            return Err(io::Error::other(
                "network journal exceeds its recovery limit",
            ));
        }
        crate::providers::write_atomic(&self.file, &bytes)
    }

    fn add_dns(
        &mut self,
        servers: &[Ipv4Addr],
        rows: &impl NetworkRows,
        at: &mut impl FnMut(Resource, Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        if servers.is_empty() {
            return Ok(());
        }
        let existing = rows.get_dns()?;
        if existing == servers {
            return Ok(());
        }
        at(Resource::Dns, Stage::BeforeIntent)?;
        if !existing.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Wintun already has IPv4 DNS servers",
            ));
        }
        self.state.dns = Some(DnsChange {
            servers: servers.to_vec(),
            applied: false,
        });
        self.write()?;
        at(Resource::Dns, Stage::AfterIntent)?;
        rows.set_dns(servers)?;
        at(Resource::Dns, Stage::AfterMutation)?;
        self.state
            .dns
            .as_mut()
            .expect("pending DNS operation")
            .applied = true;
        self.write()?;
        at(Resource::Dns, Stage::AfterConfirmation)?;
        if rows.get_dns()? != servers {
            return Err(io::Error::other(
                "Windows did not apply the expected Wintun DNS setting",
            ));
        }
        Ok(())
    }

    pub fn restore(&mut self) -> io::Result<()> {
        self.restore_with(&WindowsRows(self.state.luid), |_, _| Ok(()))
    }

    fn restore_with(
        &mut self,
        rows: &impl NetworkRows,
        mut at: impl FnMut(Resource, Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut uncertain = false;
        if let Some(dns) = &self.state.dns {
            at(Resource::Dns, Stage::BeforeIntent)?;
            at(Resource::Dns, Stage::AfterIntent)?;
            if rows.get_dns()? == dns.servers {
                if !dns.applied {
                    uncertain = true;
                } else {
                    rows.set_dns(&[])?;
                    at(Resource::Dns, Stage::AfterMutation)?;
                    if rows.get_dns()? == dns.servers {
                        return Err(io::Error::other(
                            "Windows did not release the Wintun DNS setting",
                        ));
                    }
                }
            }
            if !uncertain {
                self.state.dns = None;
                self.write()?;
                at(Resource::Dns, Stage::AfterConfirmation)?;
            }
        }
        for index in (0..self.state.changes.len()).rev() {
            let last = &self.state.changes[index];
            let resource = Resource::from(last.kind);
            at(resource, Stage::BeforeIntent)?;
            at(resource, Stage::AfterIntent)?;
            if last.applied {
                rows.remove(last)?;
                at(resource, Stage::AfterMutation)?;
            } else if rows.exists(last)? {
                uncertain = true;
                continue;
            }
            self.state.changes.remove(index);
            self.write()?;
            at(resource, Stage::AfterConfirmation)?;
        }
        for index in (0..self.state.mtu.len()).rev() {
            let change = &self.state.mtu[index];
            at(Resource::Mtu, Stage::BeforeIntent)?;
            at(Resource::Mtu, Stage::AfterIntent)?;
            let current = rows.mtu(change.ipv4)?;
            if current != change.previous {
                if !change.applied || current != change.requested {
                    uncertain = true;
                    continue;
                }
                rows.replace_mtu(change.ipv4, current, change.previous)?;
                at(Resource::Mtu, Stage::AfterMutation)?;
            }
            self.state.mtu.remove(index);
            self.write()?;
            at(Resource::Mtu, Stage::AfterConfirmation)?;
        }
        if uncertain {
            return Err(io::Error::other(
                "network journal still contains changes of uncertain ownership",
            ));
        }
        match fs::remove_file(&self.file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

fn interface_guid(luid: u64) -> io::Result<GUID> {
    let mut guid = GUID::default();
    result(unsafe { ConvertInterfaceLuidToGuid(&NET_LUID_LH { Value: luid }, &mut guid) })?;
    Ok(guid)
}

fn dns_servers(guid: GUID) -> io::Result<Vec<Ipv4Addr>> {
    let mut settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        ..Default::default()
    };
    result(unsafe { GetInterfaceDnsSettings(guid, &mut settings) })?;
    let parsed = if settings.NameServer.is_null() {
        Ok(Vec::new())
    } else {
        // The API owns this null-terminated string until FreeInterfaceDnsSettings.
        let mut length = 0;
        while length < 4096 && unsafe { *settings.NameServer.add(length) } != 0 {
            length += 1;
        }
        if length == 4096 {
            Err(io::Error::other(
                "Wintun DNS server setting exceeds the limit",
            ))
        } else {
            let wide = unsafe { std::slice::from_raw_parts(settings.NameServer, length) };
            parse_dns_servers(&String::from_utf16_lossy(wide))
        }
    };
    unsafe { FreeInterfaceDnsSettings(&mut settings) };
    parsed
}

fn parse_dns_servers(value: &str) -> io::Result<Vec<Ipv4Addr>> {
    value
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse()
                .map_err(|_| io::Error::other("unrecognized Wintun IPv4 DNS server setting"))
        })
        .collect()
}

fn set_dns_servers(guid: GUID, servers: &[Ipv4Addr]) -> io::Result<()> {
    let names = servers
        .iter()
        .map(Ipv4Addr::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut wide: Vec<_> = names.encode_utf16().chain([0]).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: DNS_SETTING_NAMESERVER.into(),
        NameServer: wide.as_mut_ptr(),
        ..Default::default()
    };
    result(unsafe { SetInterfaceDnsSettings(guid, &settings) })
}

pub fn recover(config: &Configuration, luid: Option<u64>) -> io::Result<()> {
    let path = &config.journal;
    if !path.is_absolute() {
        return Err(io::Error::other(
            "network journal requires an absolute path",
        ));
    }
    let state: State = match super::read_json(path, JOURNAL_LIMIT as u64) {
        Ok(state) => state,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    validate_recovery(config, &state, luid)?;
    RouteLease {
        file: path.to_owned(),
        state,
    }
    .restore()
}

fn validate_recovery(config: &Configuration, state: &State, luid: Option<u64>) -> io::Result<()> {
    if state.version != 1 || Some(state.luid) != luid {
        return Err(io::Error::other(
            "network journal belongs to a different adapter or version",
        ));
    }
    let mut expected = config.operations()?;
    if state.mtu.len() > 2
        || state.mtu.windows(2).any(|p| p[0].ipv4 == p[1].ipv4)
        || state
            .mtu
            .iter()
            .any(|m| !m.valid() || !config.has_family(m.ipv4))
    {
        return Err(io::Error::other("journal MTU outside configured lease"));
    }
    for row in &state.changes {
        let Some(index) = expected
            .iter()
            .position(|item| item.kind == row.kind && item.network == row.network)
        else {
            return Err(io::Error::other(
                "journal row is outside the configured lease",
            ));
        };
        expected.swap_remove(index);
    }
    if state
        .dns
        .as_ref()
        .is_some_and(|change| change.servers.is_empty() || change.servers != config.dns_ipv4)
    {
        return Err(io::Error::other(
            "journal DNS record is outside the configured lease",
        ));
    }
    Ok(())
}

enum WindowsRow {
    Address(MIB_UNICASTIPADDRESS_ROW),
    Route(MIB_IPFORWARD_ROW2),
}

impl WindowsRow {
    fn new(luid: u64, change: &Operation) -> io::Result<Self> {
        let prefix: IpNet = change
            .network
            .parse()
            .map_err(|_| io::Error::other("invalid journal prefix"))?;
        let interface = NET_LUID_LH { Value: luid };
        match change.kind {
            Kind::Address => {
                let mut row = MIB_UNICASTIPADDRESS_ROW::default();
                unsafe {
                    InitializeUnicastIpAddressEntry(&mut row);
                }
                row.InterfaceLuid = interface;
                row.Address = sockaddr(prefix.addr());
                row.OnLinkPrefixLength = prefix.prefix_len();
                row.PrefixOrigin = IpPrefixOriginManual;
                row.SuffixOrigin = IpSuffixOriginManual;
                Ok(Self::Address(row))
            }
            Kind::Route => {
                let mut row = MIB_IPFORWARD_ROW2::default();
                unsafe {
                    InitializeIpForwardEntry(&mut row);
                }
                row.InterfaceLuid = interface;
                row.DestinationPrefix.Prefix = sockaddr(prefix.network());
                row.DestinationPrefix.PrefixLength = prefix.prefix_len();
                row.NextHop = sockaddr(if prefix.addr().is_ipv4() {
                    Ipv4Addr::UNSPECIFIED.into()
                } else {
                    Ipv6Addr::UNSPECIFIED.into()
                });
                row.Metric = METRIC;
                row.Protocol = MIB_IPPROTO_NETMGMT;
                Ok(Self::Route(row))
            }
        }
    }

    fn create(&self) -> io::Result<()> {
        result(unsafe {
            match self {
                Self::Address(row) => CreateUnicastIpAddressEntry(row),
                Self::Route(row) => CreateIpForwardEntry2(row),
            }
        })
    }

    fn exists(&self) -> io::Result<bool> {
        present(unsafe {
            match *self {
                Self::Address(mut row) => GetUnicastIpAddressEntry(&mut row),
                Self::Route(mut row) => GetIpForwardEntry2(&mut row),
            }
        })
    }

    fn address_stamp(&self) -> io::Result<Option<i64>> {
        if let Self::Address(mut row) = *self {
            if present(unsafe { GetUnicastIpAddressEntry(&mut row) })? {
                return Ok(Some(row.CreationTimeStamp));
            }
            return Err(io::Error::other("new Wintun address is missing"));
        }
        Ok(None)
    }

    fn remove_if_owned(&self, address_stamp: Option<i64>) -> io::Result<()> {
        unsafe {
            match *self {
                Self::Address(row) => {
                    let mut current = row;
                    if present(GetUnicastIpAddressEntry(&mut current))?
                        && current.OnLinkPrefixLength == row.OnLinkPrefixLength
                        && current.PrefixOrigin == row.PrefixOrigin
                        && current.SuffixOrigin == row.SuffixOrigin
                    {
                        let stamp = address_stamp.ok_or_else(|| {
                            io::Error::other("Wintun address ownership is missing")
                        })?;
                        if current.CreationTimeStamp == stamp {
                            present(DeleteUnicastIpAddressEntry(&row))?;
                        }
                    }
                }
                Self::Route(row) => {
                    let mut current = row;
                    if present(GetIpForwardEntry2(&mut current))?
                        && current.Metric == row.Metric
                        && current.Protocol == row.Protocol
                    {
                        present(DeleteIpForwardEntry2(&row))?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(address) => {
            let mut socket = SOCKADDR_IN {
                sin_family: AF_INET,
                ..Default::default()
            };
            socket.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
            SOCKADDR_INET { Ipv4: socket }
        }
        IpAddr::V6(address) => {
            let mut socket = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..Default::default()
            };
            socket.sin6_addr.u.Byte = address.octets();
            SOCKADDR_INET { Ipv6: socket }
        }
    }
}

fn present(status: u32) -> io::Result<bool> {
    if matches!(status, ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND) {
        return Ok(false);
    }
    result(status).map(|()| true)
}

fn result(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::BTreeMap};

    #[derive(Default)]
    struct Model {
        mtu: RefCell<[u32; 2]>,
        rows: RefCell<BTreeMap<String, i64>>,
        dns: RefCell<Vec<Ipv4Addr>>,
    }

    impl NetworkRows for Model {
        fn mtu(&self, ipv4: bool) -> io::Result<u32> {
            Ok(self.mtu.borrow()[ipv4 as usize])
        }
        fn replace_mtu(&self, ipv4: bool, expected: u32, requested: u32) -> io::Result<()> {
            assert_eq!(self.mtu(ipv4)?, expected);
            self.mtu.borrow_mut()[ipv4 as usize] = requested;
            Ok(())
        }
        fn exists(&self, op: &Operation) -> io::Result<bool> {
            Ok(self.rows.borrow().contains_key(&op.network))
        }
        fn create(&self, op: &Operation) -> io::Result<Option<i64>> {
            assert!(
                self.rows
                    .borrow_mut()
                    .insert(op.network.clone(), 42)
                    .is_none()
            );
            Ok(Some(42))
        }
        fn remove(&self, op: &Operation) -> io::Result<()> {
            let mut rows = self.rows.borrow_mut();
            if rows.get(&op.network).copied() == op.address_stamp {
                rows.remove(&op.network);
            }
            Ok(())
        }
        fn get_dns(&self) -> io::Result<Vec<Ipv4Addr>> {
            Ok(self.dns.borrow().clone())
        }
        fn set_dns(&self, servers: &[Ipv4Addr]) -> io::Result<()> {
            *self.dns.borrow_mut() = servers.to_vec();
            Ok(())
        }
    }

    #[test]
    fn full_tun_owns_only_generated_split_defaults_and_restores_both_families() {
        let folder = tempfile::tempdir().unwrap();
        let mut config = Configuration {
            full_tun: true,
            full_ipv4: false,
            journal: folder.path().join("lease.json"),
            addresses: vec!["198.18.11.2/30".into()],
            routes: vec![],
            dns_ipv4: vec!["198.18.11.1".parse().unwrap()],
        };
        assert!(config.validate().is_err());
        config.addresses.push("fd32::2/126".into());
        let model = Model::default();
        let mut lease = RouteLease::new(&config, 17).unwrap();
        lease.install_with(&config, &model, |_, _| Ok(())).unwrap();
        for row in FULL_ROUTES {
            assert!(model.rows.borrow().contains_key(row));
        }
        let state = super::super::read_json(&config.journal, 65536).unwrap();
        validate_recovery(&config, &state, Some(17)).unwrap();
        config.full_tun = false;
        assert!(validate_recovery(&config, &state, Some(17)).is_err());
        lease.restore_with(&model, |_, _| Ok(())).unwrap();
        assert!(
            model.rows.borrow().is_empty()
                && model.dns.borrow().is_empty()
                && !config.journal.exists()
        );
    }

    #[test]
    fn combined_default_routes_are_rejected_before_any_write() {
        let folder = tempfile::tempdir().unwrap();
        for routes in [["0.0.0.0/1", "128.0.0.0/1"], ["::/1", "8000::/1"]] {
            let config = Configuration {
                full_tun: false,
                full_ipv4: false,
                journal: folder.path().join("network.json"),
                addresses: vec!["198.18.11.2/30".into()],
                routes: routes.map(str::to_owned).to_vec(),
                dns_ipv4: vec![],
            };
            let mut lease = RouteLease::new(&config, 3).unwrap();
            assert!(
                lease
                    .install_with(&config, &Model::default(), |_, _| panic!(
                        "a route write was attempted"
                    ))
                    .is_err()
            );
            assert!(!config.journal.exists());
        }
    }

    #[test]
    fn mtu_rollback_is_family_specific_and_preserves_uncertain_or_external_values() {
        for stage in [
            Stage::BeforeIntent,
            Stage::AfterIntent,
            Stage::AfterMutation,
            Stage::AfterConfirmation,
        ] {
            let folder = tempfile::tempdir().unwrap();
            let config = Configuration {
                journal: folder.path().join("mtu.json"),
                full_ipv4: true,
                full_tun: false,
                addresses: vec!["198.18.11.2/32".into()],
                dns_ipv4: vec![Ipv4Addr::new(192, 0, 2, 53)],
                routes: vec![],
            };
            let mut lease = RouteLease::new(&config, 17).unwrap();
            let rows = Model::default();
            *rows.mtu.borrow_mut() = [1500, 1600];
            assert!(
                lease
                    .install_mtu_with(&config, 1400, &rows, |_, s| if s == stage {
                        Err(io::Error::other("interrupted"))
                    } else {
                        Ok(())
                    })
                    .is_err()
            );
            if config.journal.exists() {
                let state = super::super::read_json(&config.journal, 65536).unwrap();
                validate_recovery(&config, &state, Some(17)).unwrap();
                lease.state = state;
            }
            if stage == Stage::AfterConfirmation {
                rows.mtu.borrow_mut()[1] = 1450;
                assert!(lease.restore_with(&rows, |_, _| Ok(())).is_err());
                assert_eq!(rows.mtu(true).unwrap(), 1450);
                rows.mtu.borrow_mut()[1] = 1400;
            }
            let uncertain = stage == Stage::AfterMutation;
            assert_eq!(lease.restore_with(&rows, |_, _| Ok(())).is_err(), uncertain);
            assert_eq!(config.journal.exists(), uncertain);
            assert_eq!(
                *rows.mtu.borrow(),
                [1500, if uncertain { 1400 } else { 1600 }]
            );
        }
    }

    #[test]
    fn connected_prefixes_are_included_in_full_tun_gate() {
        let folder = tempfile::tempdir().unwrap();
        for (address, route) in [("127.1.2.3/1", "128.0.0.0/1"), ("fd00::2/1", "::/1")] {
            let config = Configuration {
                full_tun: false,
                full_ipv4: false,
                journal: folder.path().join("network.json"),
                addresses: vec![address.into()],
                routes: vec![route.into()],
                dns_ipv4: vec![],
            };
            assert!(config.validate().is_err());
            assert!(!config.journal.exists());
        }
    }

    #[test]
    fn recovery_rejects_journal_entries_outside_the_original_lease() {
        let home = tempfile::tempdir().unwrap();
        let config = Configuration {
            full_tun: false,
            full_ipv4: false,
            journal: home.path().join("network.json"),
            addresses: vec!["198.18.11.2/30".into()],
            routes: vec!["192.0.2.0/24".into()],
            dns_ipv4: vec![Ipv4Addr::new(192, 0, 2, 53)],
        };
        let mut state = State {
            version: 1,
            luid: 17,
            changes: config.operations().unwrap(),
            dns: None,
            mtu: vec![],
        };
        assert!(validate_recovery(&config, &state, Some(17)).is_ok());
        assert!(validate_recovery(&config, &state, None).is_err());
        assert!(validate_recovery(&config, &state, Some(19)).is_err());
        state.dns = Some(DnsChange {
            servers: vec![Ipv4Addr::new(203, 0, 113, 53)],
            applied: true,
        });
        assert!(validate_recovery(&config, &state, Some(17)).is_err());
        state.dns = None;
        state.changes[1].network = "203.0.113.0/24".into();
        assert!(validate_recovery(&config, &state, Some(17)).is_err());
    }

    #[test]
    fn interrupted_writes_keep_foreign_rows_and_only_uncertain_owned_rows() {
        for install in [true, false] {
            for resource in [Resource::Address, Resource::Route, Resource::Dns] {
                for stage in [
                    Stage::BeforeIntent,
                    Stage::AfterIntent,
                    Stage::AfterMutation,
                    Stage::AfterConfirmation,
                ] {
                    let temp = tempfile::tempdir().unwrap();
                    let config = Configuration {
                        full_tun: false,
                        full_ipv4: false,
                        journal: temp.path().join("network.json"),
                        addresses: vec!["198.18.11.2/30".into()],
                        routes: vec!["198.19.3.0/24".into()],
                        dns_ipv4: vec![Ipv4Addr::new(192, 0, 2, 53)],
                    };
                    let model = Model::default();
                    let foreign = "203.0.113.0/24".to_owned();
                    model.rows.borrow_mut().insert(foreign.clone(), 7);
                    let mut lease = RouteLease::new(&config, 3).unwrap();
                    let fault = |r, s| {
                        if (r, s) == (resource, stage) {
                            Err(io::Error::other("test crash"))
                        } else {
                            Ok(())
                        }
                    };
                    if install {
                        assert!(lease.install_with(&config, &model, fault).is_err());
                    } else {
                        lease.install_with(&config, &model, |_, _| Ok(())).unwrap();
                        assert!(lease.restore_with(&model, fault).is_err());
                    }
                    drop(lease);
                    let reconstructed =
                        super::super::read_json(&config.journal, JOURNAL_LIMIT as u64);
                    let unresolved = install && stage == Stage::AfterMutation;
                    if let Ok(state) = reconstructed {
                        let mut recovered = RouteLease {
                            file: config.journal,
                            state,
                        };
                        assert_eq!(
                            recovered.restore_with(&model, |_, _| Ok(())).is_err(),
                            unresolved,
                            "{resource:?} {stage:?} install={install}"
                        );
                    } else {
                        assert!(!unresolved);
                    }
                    assert_eq!(model.rows.borrow().get(&foreign), Some(&7));
                    assert_eq!(
                        model.rows.borrow().len(),
                        if unresolved && resource != Resource::Dns {
                            2
                        } else {
                            1
                        }
                    );
                    assert_eq!(
                        !model.dns.borrow().is_empty(),
                        unresolved && resource == Resource::Dns
                    );
                }
            }
        }
    }
}
