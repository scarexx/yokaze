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
                GetInterfaceDnsSettings, GetIpForwardEntry2, GetUnicastIpAddressEntry,
                InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, MIB_IPFORWARD_ROW2,
                MIB_UNICASTIPADDRESS_ROW, SetInterfaceDnsSettings,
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
    pub routes: Vec<String>,
    #[serde(default)]
    pub dns_ipv4: Vec<Ipv4Addr>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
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
            },
        })
    }

    pub fn install(&mut self, config: &Configuration) -> io::Result<()> {
        let mut operations = Vec::new();
        for (kind, entries) in [
            (Kind::Address, &config.addresses),
            (Kind::Route, &config.routes),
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
                let net = if matches!(kind, Kind::Route) {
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
        if config.dns_ipv4.len() > 8
            || config
                .dns_ipv4
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
        {
            return Err(io::Error::other("invalid Wintun IPv4 DNS servers"));
        }
        for operation in operations {
            self.add(operation)?;
        }
        self.add_dns(&config.dns_ipv4)
    }

    fn add(&mut self, operation: Operation) -> io::Result<()> {
        let row = WindowsRow::new(self.state.luid, &operation)?;
        if row.exists()? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "refusing to overwrite an existing Windows row",
            ));
        }
        self.state.changes.push(operation);
        self.write()?;
        if let Err(error) = row.create() {
            self.state.changes.pop();
            return Err(error);
        }
        let last = self.state.changes.last_mut().expect("pending operation");
        last.applied = true;
        last.address_stamp = row.address_stamp()?;
        self.write()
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

    fn add_dns(&mut self, servers: &[Ipv4Addr]) -> io::Result<()> {
        if servers.is_empty() {
            return Ok(());
        }
        let guid = interface_guid(self.state.luid)?;
        let existing = dns_servers(guid)?;
        if existing == servers {
            return Ok(());
        }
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
        set_dns_servers(guid, servers)?;
        self.state
            .dns
            .as_mut()
            .expect("pending DNS operation")
            .applied = true;
        self.write()?;
        if dns_servers(guid)? != servers {
            return Err(io::Error::other(
                "Windows did not apply the expected Wintun DNS setting",
            ));
        }
        Ok(())
    }

    pub fn restore(&mut self) -> io::Result<()> {
        if let Some(dns) = &self.state.dns {
            let guid = interface_guid(self.state.luid)?;
            if dns_servers(guid)? == dns.servers {
                if !dns.applied {
                    return Err(io::Error::other(
                        "uncommitted DNS setting requires ownership verification",
                    ));
                }
                set_dns_servers(guid, &[])?;
                if dns_servers(guid)? == dns.servers {
                    return Err(io::Error::other(
                        "Windows did not release the Wintun DNS setting",
                    ));
                }
            }
            self.state.dns = None;
            self.write()?;
        }
        while let Some(last) = self.state.changes.last() {
            let row = WindowsRow::new(self.state.luid, last)?;
            if last.applied {
                row.remove_if_owned(last.address_stamp)?;
            } else if row.exists()? {
                return Err(io::Error::other(
                    "network recovery found an uncommitted Windows row whose ownership cannot be proven",
                ));
            }
            self.state.changes.pop();
            self.write()?;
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

pub fn recover(config: &Configuration, luid: u64) -> io::Result<()> {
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
    if state.version != 1 || state.luid != luid {
        return Err(io::Error::other(
            "network journal belongs to a different adapter or version",
        ));
    }
    RouteLease {
        file: path.to_owned(),
        state,
    }
    .restore()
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
