use std::{
    fs, io,
    mem::MaybeUninit,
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
                DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
                DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry,
                FreeInterfaceDnsSettings, GetInterfaceDnsSettings, GetIpForwardEntry2,
                GetIpInterfaceEntry, GetUnicastIpAddressEntry, InitializeIpForwardEntry,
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

const METRIC: u32 = 5;
const LEGACY_METRIC: u32 = 31337;
const INTERFACE_METRIC: u32 = 1;
const JOURNAL_LIMIT: usize = 64 * 1024;

#[derive(Clone, PartialEq, Eq, Deserialize)]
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
    #[serde(default)]
    pub dns_ipv6: Vec<Ipv6Addr>,
}

// Split defaults cover IPv4/IPv6 without deleting Windows default rows; `2001::/32`
// also overrides Teredo's more-specific prefix on longest-prefix-match.
const FULL_ROUTES: [&str; 5] = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", "2001::/32"];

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

    fn effective_dns_ipv6(&self) -> Vec<Ipv6Addr> {
        if !self.dns_ipv6.is_empty() {
            return self.dns_ipv6.clone();
        }
        if !self.full_tun {
            return Vec::new();
        }
        for entry in &self.addresses {
            if let Ok(net) = entry.parse::<ipnet::Ipv6Net>() {
                let anchor = if net.prefix_len() <= 126 {
                    let first = Ipv6Addr::from(u128::from(net.network()) | 1);
                    if first != net.addr() {
                        first
                    } else {
                        Ipv6Addr::from(u128::from(net.network()) | 2)
                    }
                } else {
                    Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)
                };
                return vec![anchor];
            }
        }
        Vec::new()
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
        if self.dns_ipv6.len() > 8
            || self
                .dns_ipv6
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast())
        {
            return Err(io::Error::other("invalid Wintun IPv6 DNS servers"));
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
                    .take(if self.full_tun { 5 } else { 2 })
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
    dns_v6: Option<DnsV6Change>,
    #[serde(default)]
    mtu: Vec<MtuChange>,
    #[serde(default)]
    interface_metric: Vec<MetricChange>,
}

#[derive(Serialize, Deserialize)]
struct MtuChange {
    ipv4: bool,
    previous: u32,
    requested: u32,
    applied: bool,
}

#[derive(Serialize, Deserialize)]
struct MetricChange {
    ipv4: bool,
    previous_automatic: bool,
    previous_metric: u32,
    applied: bool,
}

#[derive(Serialize, Deserialize)]
struct DnsChange {
    servers: Vec<Ipv4Addr>,
    applied: bool,
}

#[derive(Serialize, Deserialize)]
struct DnsV6Change {
    servers: Vec<Ipv6Addr>,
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
    fn replace_mtu(&self, ipv4: bool, expected: u32, requested: u32) -> io::Result<u32>;
    fn get_interface_metric(&self, ipv4: bool) -> io::Result<(bool, u32)>;
    fn set_interface_metric(&self, ipv4: bool, use_automatic: bool, metric: u32) -> io::Result<()>;
    fn exists(&self, op: &Operation) -> io::Result<bool>;
    fn create(&self, op: &Operation) -> io::Result<Option<i64>>;
    fn remove(&self, op: &Operation) -> io::Result<()>;
    fn get_dns(&self) -> io::Result<Vec<Ipv4Addr>>;
    fn set_dns(&self, servers: &[Ipv4Addr]) -> io::Result<()>;
    fn get_dns_v6(&self) -> io::Result<Vec<Ipv6Addr>>;
    fn set_dns_v6(&self, servers: &[Ipv6Addr]) -> io::Result<()>;
}

struct WindowsRows(u64);

impl WindowsRows {
    fn interface(&self, ipv4: bool) -> io::Result<MaybeUninit<MIB_IPINTERFACE_ROW>> {
        // Keep MIB_IPINTERFACE_ROW inside MaybeUninit because Windows IpHelper
        // BOOLEAN fields may hold non-0/1 values (e.g. 0xFF) which are UB as Rust `bool`.
        let mut row = MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
        unsafe {
            let ptr = row.as_mut_ptr();
            (*ptr).Family = if ipv4 { AF_INET } else { AF_INET6 };
            (*ptr).InterfaceLuid = NET_LUID_LH { Value: self.0 };
        }
        // Query by the already verified Wintun LUID, never by a recycled index.
        result(unsafe { GetIpInterfaceEntry(row.as_mut_ptr()) })?;
        Ok(row)
    }
}
impl NetworkRows for WindowsRows {
    fn mtu(&self, ipv4: bool) -> io::Result<u32> {
        let row = self.interface(ipv4)?;
        Ok(unsafe { (*row.as_ptr()).NlMtu })
    }
    fn replace_mtu(&self, ipv4: bool, expected: u32, requested: u32) -> io::Result<u32> {
        let try_set = |current_expected: u32, target: u32| -> io::Result<u32> {
            let mut row = self.interface(ipv4)?;
            let current = unsafe { (*row.as_ptr()).NlMtu };
            if current != current_expected {
                return Err(io::Error::other("Wintun MTU changed externally"));
            }
            unsafe {
                let ptr = row.as_mut_ptr();
                // SetIpInterfaceEntry requires SitePrefixLength=0 for IPv4.
                if ipv4 {
                    (*ptr).SitePrefixLength = 0;
                }
                (*ptr).NlMtu = target;
            }
            result(unsafe { SetIpInterfaceEntry(row.as_mut_ptr()) })?;
            let mut actual = self.mtu(ipv4)?;
            for _ in 0..4 {
                if actual == target {
                    return Ok(actual);
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
                actual = self.mtu(ipv4)?;
            }
            Ok(actual)
        };

        let min_mtu = if ipv4 { 576 } else { 1280 };
        let actual = try_set(expected, requested)?;
        if actual == requested {
            return Ok(actual);
        }
        super::write_service_log(
            "journal",
            &format!(
                "mtu_mismatch ipv4={ipv4} expected={expected} requested={requested} actual={actual}"
            ),
        );
        // Some Windows NDIS lightweight filters clamp jumbo MTU (e.g. 9000 -> 1500)
        // while still returning NO_ERROR. Any valid MTU <= requested is safe for TUN.
        if (min_mtu..=requested).contains(&actual) {
            return Ok(actual);
        }
        // If Windows rejected jumbo MTU (> 1500) and left a higher value (e.g. 65535),
        // retry with standard Ethernet MTU 1500 which is universally accepted.
        if requested > 1500 && actual > requested {
            let fallback = try_set(actual, 1500)?;
            super::write_service_log(
                "journal",
                &format!("mtu_fallback_1500 ipv4={ipv4} before={actual} after={fallback}"),
            );
            if (min_mtu..=requested).contains(&fallback) {
                return Ok(fallback);
            }
        }
        Err(io::Error::other(format!(
            "Wintun MTU not confirmed (ipv4={ipv4} expected={expected} requested={requested} actual={actual})"
        )))
    }
    fn get_interface_metric(&self, ipv4: bool) -> io::Result<(bool, u32)> {
        let row = self.interface(ipv4)?;
        // SAFETY: Read UseAutomaticMetric as raw u8 byte to avoid bool UB if Windows
        // populated a non-0/1 BOOLEAN value.
        let (auto_metric, metric) = unsafe {
            let ptr = row.as_ptr();
            let auto_ptr = (&raw const (*ptr).UseAutomaticMetric).cast::<u8>();
            (*auto_ptr != 0, (*ptr).Metric)
        };
        Ok((auto_metric, metric))
    }
    fn set_interface_metric(&self, ipv4: bool, use_automatic: bool, metric: u32) -> io::Result<()> {
        let mut row = self.interface(ipv4)?;
        unsafe {
            let ptr = row.as_mut_ptr();
            // SetIpInterfaceEntry requires SitePrefixLength=0 for IPv4.
            if ipv4 {
                (*ptr).SitePrefixLength = 0;
            }
            (*ptr).UseAutomaticMetric = use_automatic;
            (*ptr).Metric = metric;
        }
        result(unsafe { SetIpInterfaceEntry(row.as_mut_ptr()) })
    }
    fn exists(&self, op: &Operation) -> io::Result<bool> {
        WindowsRow::new(self.0, op)?.exists(op)
    }
    fn create(&self, op: &Operation) -> io::Result<Option<i64>> {
        let row = WindowsRow::new(self.0, op)?;
        row.create().inspect_err(|err| {
            super::write_service_log(
                "journal",
                &format!(
                    "row_create_err kind={:?} net={} os={:?} err={err}",
                    op.kind,
                    op.network,
                    err.raw_os_error()
                ),
            );
        })?;
        row.address_stamp().inspect_err(|err| {
            super::write_service_log(
                "journal",
                &format!(
                    "addr_stamp_err net={} os={:?} err={err}",
                    op.network,
                    err.raw_os_error()
                ),
            );
        })
    }
    fn remove(&self, op: &Operation) -> io::Result<()> {
        WindowsRow::new(self.0, op)?
            .remove_if_owned(op.address_stamp)
            .inspect_err(|err| {
                super::write_service_log(
                    "journal",
                    &format!(
                        "row_remove_err kind={:?} net={} os={:?} err={err}",
                        op.kind,
                        op.network,
                        err.raw_os_error()
                    ),
                );
            })
    }
    fn get_dns(&self) -> io::Result<Vec<Ipv4Addr>> {
        dns_servers(interface_guid(self.0)?).inspect_err(|err| {
            super::write_service_log(
                "journal",
                &format!("get_dns_err os={:?} err={err}", err.raw_os_error()),
            );
        })
    }
    fn set_dns(&self, servers: &[Ipv4Addr]) -> io::Result<()> {
        set_dns_servers(interface_guid(self.0)?, servers).inspect_err(|err| {
            super::write_service_log(
                "journal",
                &format!("set_dns_err os={:?} err={err}", err.raw_os_error()),
            );
        })
    }
    fn get_dns_v6(&self) -> io::Result<Vec<Ipv6Addr>> {
        dns_servers_v6(interface_guid(self.0)?).inspect_err(|err| {
            super::write_service_log(
                "journal",
                &format!("get_dns_v6_err os={:?} err={err}", err.raw_os_error()),
            );
        })
    }
    fn set_dns_v6(&self, servers: &[Ipv6Addr]) -> io::Result<()> {
        set_dns_servers_v6(interface_guid(self.0)?, servers).inspect_err(|err| {
            super::write_service_log(
                "journal",
                &format!("set_dns_v6_err os={:?} err={err}", err.raw_os_error()),
            );
        })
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
                dns_v6: None,
                mtu: vec![],
                interface_metric: vec![],
            },
        })
    }

    pub(super) fn install_mtu(&mut self, config: &Configuration, mtu: u16) -> io::Result<()> {
        self.install_mtu_with(
            config,
            mtu.into(),
            &WindowsRows(self.state.luid),
            |resource, stage| {
                super::write_service_log(
                    "journal",
                    &format!("step resource={resource:?} stage={stage:?}"),
                );
                Ok(())
            },
        )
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
            let confirmed = rows.replace_mtu(ipv4, previous, requested)?;
            at(Resource::Mtu, Stage::AfterMutation)?;
            if confirmed == previous {
                self.state.mtu.pop();
            } else {
                let pending = self.state.mtu.last_mut().expect("pending MTU");
                pending.requested = confirmed;
                pending.applied = true;
            }
            self.write()?;
            at(Resource::Mtu, Stage::AfterConfirmation)?;
        }
        Ok(())
    }

    pub fn install(&mut self, config: &Configuration) -> io::Result<()> {
        self.install_with(config, &WindowsRows(self.state.luid), |resource, stage| {
            super::write_service_log(
                "journal",
                &format!("step resource={resource:?} stage={stage:?}"),
            );
            Ok(())
        })
    }

    fn install_with(
        &mut self,
        config: &Configuration,
        rows: &impl NetworkRows,
        mut at: impl FnMut(Resource, Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        let operations = config.operations()?;
        if config.full_tun || config.full_ipv4 {
            self.install_interface_metrics(config, rows)?;
        }
        for operation in operations {
            self.add(operation, rows, &mut at)?;
        }
        self.add_dns(&config.dns_ipv4, rows, &mut at)?;
        let dns_v6 = config.effective_dns_ipv6();
        if !dns_v6.is_empty() {
            self.add_dns_v6(&dns_v6, rows, &mut at)?;
        }
        Ok(())
    }

    fn install_interface_metrics(
        &mut self,
        config: &Configuration,
        rows: &impl NetworkRows,
    ) -> io::Result<()> {
        for ipv4 in [true, false] {
            if !config.has_family(ipv4) {
                continue;
            }
            let (previous_automatic, previous_metric) = rows.get_interface_metric(ipv4)?;
            if !previous_automatic && previous_metric == INTERFACE_METRIC {
                continue;
            }
            self.state.interface_metric.push(MetricChange {
                ipv4,
                previous_automatic,
                previous_metric,
                applied: false,
            });
            self.write()?;
            rows.set_interface_metric(ipv4, false, INTERFACE_METRIC)?;
            self.state
                .interface_metric
                .last_mut()
                .expect("pending interface metric")
                .applied = true;
            self.write()?;
        }
        Ok(())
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
        crate::providers::write_atomic(&self.file, &bytes).inspect_err(|err| {
            super::write_service_log(
                "journal",
                &format!(
                    "write_atomic_err kind={:?} os={:?} err={err}",
                    err.kind(),
                    err.raw_os_error()
                ),
            );
        })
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

    fn add_dns_v6(
        &mut self,
        servers: &[Ipv6Addr],
        rows: &impl NetworkRows,
        at: &mut impl FnMut(Resource, Stage) -> io::Result<()>,
    ) -> io::Result<()> {
        if servers.is_empty() {
            return Ok(());
        }
        let existing = rows.get_dns_v6()?;
        if existing == servers {
            return Ok(());
        }
        at(Resource::Dns, Stage::BeforeIntent)?;
        if !existing.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Wintun already has IPv6 DNS servers",
            ));
        }
        self.state.dns_v6 = Some(DnsV6Change {
            servers: servers.to_vec(),
            applied: false,
        });
        self.write()?;
        at(Resource::Dns, Stage::AfterIntent)?;
        rows.set_dns_v6(servers)?;
        at(Resource::Dns, Stage::AfterMutation)?;
        self.state
            .dns_v6
            .as_mut()
            .expect("pending IPv6 DNS operation")
            .applied = true;
        self.write()?;
        at(Resource::Dns, Stage::AfterConfirmation)?;
        if rows.get_dns_v6()? != servers {
            return Err(io::Error::other(
                "Windows did not apply the expected Wintun IPv6 DNS setting",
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
        if let Some(dns_v6) = &self.state.dns_v6 {
            at(Resource::Dns, Stage::BeforeIntent)?;
            at(Resource::Dns, Stage::AfterIntent)?;
            if rows.get_dns_v6()? == dns_v6.servers {
                if !dns_v6.applied {
                    uncertain = true;
                } else {
                    rows.set_dns_v6(&[])?;
                    at(Resource::Dns, Stage::AfterMutation)?;
                    if rows.get_dns_v6()? == dns_v6.servers {
                        return Err(io::Error::other(
                            "Windows did not release the Wintun IPv6 DNS setting",
                        ));
                    }
                }
            }
            if !uncertain {
                self.state.dns_v6 = None;
                self.write()?;
                at(Resource::Dns, Stage::AfterConfirmation)?;
            }
        }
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
                let _ = rows.replace_mtu(change.ipv4, current, change.previous)?;
                at(Resource::Mtu, Stage::AfterMutation)?;
            }
            self.state.mtu.remove(index);
            self.write()?;
            at(Resource::Mtu, Stage::AfterConfirmation)?;
        }
        for index in (0..self.state.interface_metric.len()).rev() {
            let change = &self.state.interface_metric[index];
            let (current_auto, current_metric) = rows.get_interface_metric(change.ipv4)?;
            if (current_auto, current_metric) != (change.previous_automatic, change.previous_metric)
            {
                if !change.applied || current_auto || current_metric != INTERFACE_METRIC {
                    uncertain = true;
                    continue;
                }
                rows.set_interface_metric(
                    change.ipv4,
                    change.previous_automatic,
                    change.previous_metric,
                )?;
            }
            self.state.interface_metric.remove(index);
            self.write()?;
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

fn dns_servers_v6(guid: GUID) -> io::Result<Vec<Ipv6Addr>> {
    let mut settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: DNS_SETTING_IPV6.into(),
        ..Default::default()
    };
    result(unsafe { GetInterfaceDnsSettings(guid, &mut settings) })?;
    let parsed = if settings.NameServer.is_null() {
        Ok(Vec::new())
    } else {
        let mut length = 0;
        while length < 4096 && unsafe { *settings.NameServer.add(length) } != 0 {
            length += 1;
        }
        if length == 4096 {
            Err(io::Error::other(
                "Wintun IPv6 DNS server setting exceeds the limit",
            ))
        } else {
            let wide = unsafe { std::slice::from_raw_parts(settings.NameServer, length) };
            parse_dns_servers_v6(&String::from_utf16_lossy(wide))
        }
    };
    unsafe { FreeInterfaceDnsSettings(&mut settings) };
    parsed
}

fn parse_dns_servers_v6(value: &str) -> io::Result<Vec<Ipv6Addr>> {
    value
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|value| !value.is_empty())
        .map(|value| {
            value
                .parse()
                .map_err(|_| io::Error::other("unrecognized Wintun IPv6 DNS server setting"))
        })
        .collect()
}

fn set_dns_servers_v6(guid: GUID, servers: &[Ipv6Addr]) -> io::Result<()> {
    let names = servers
        .iter()
        .map(Ipv6Addr::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut wide: Vec<_> = names.encode_utf16().chain([0]).collect();
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: (DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6).into(),
        NameServer: wide.as_mut_ptr(),
        ..Default::default()
    };
    result(unsafe { SetInterfaceDnsSettings(guid, &settings) })
}

/// Validate the saved lease before using its identity to query Windows.
pub(super) fn validated_recovery_luid(config: &Configuration) -> io::Result<Option<u64>> {
    let state: State = match super::read_json(&config.journal, JOURNAL_LIMIT as u64) {
        Ok(state) => state,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if state.luid == 0 {
        return Err(io::Error::other("missing Wintun lease identity"));
    }
    validate_recovery(config, &state, Some(state.luid))?;
    Ok(Some(state.luid))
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
    if state.interface_metric.len() > 2
        || state
            .interface_metric
            .windows(2)
            .any(|p| p[0].ipv4 == p[1].ipv4)
        || state
            .interface_metric
            .iter()
            .any(|m| !config.has_family(m.ipv4))
    {
        return Err(io::Error::other(
            "journal interface metric outside configured lease",
        ));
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
    let expected_dns_v6 = config.effective_dns_ipv6();
    if state
        .dns_v6
        .as_ref()
        .is_some_and(|change| change.servers.is_empty() || change.servers != expected_dns_v6)
    {
        return Err(io::Error::other(
            "journal IPv6 DNS record is outside the configured lease",
        ));
    }
    Ok(())
}

// Wrap MIB_UNICASTIPADDRESS_ROW and MIB_IPFORWARD_ROW2 in MaybeUninit because
// windows-sys maps Win32 `BOOLEAN` fields (`Loopback`, `AutoconfigureAddress`,
// `Publish`, `Immortal`, `SkipAsSource`) to Rust `bool`, while Windows
// `InitializeIpForwardEntry` fills them with `0xFF` (unspecified). Storing `0xFF`
// in a Rust `bool` is instant UB and collides with `Result<WindowsRow, io::Error>`
// enum niche optimization (treating `0xFF` as `Err` and reinterpreting `InterfaceLuid`
// as `std::io::Error`).
enum WindowsRow {
    Address(MaybeUninit<MIB_UNICASTIPADDRESS_ROW>),
    Route(MaybeUninit<MIB_IPFORWARD_ROW2>),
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
                let mut row = MaybeUninit::<MIB_UNICASTIPADDRESS_ROW>::zeroed();
                unsafe {
                    let ptr = row.as_mut_ptr();
                    InitializeUnicastIpAddressEntry(ptr);
                    (*ptr).InterfaceLuid = interface;
                    (*ptr).Address = sockaddr(prefix.addr());
                    (*ptr).OnLinkPrefixLength = prefix.prefix_len();
                    (*ptr).PrefixOrigin = IpPrefixOriginManual;
                    (*ptr).SuffixOrigin = IpSuffixOriginManual;
                }
                Ok(Self::Address(row))
            }
            Kind::Route => {
                let mut row = MaybeUninit::<MIB_IPFORWARD_ROW2>::zeroed();
                unsafe {
                    let ptr = row.as_mut_ptr();
                    InitializeIpForwardEntry(ptr);
                    (*ptr).InterfaceLuid = interface;
                    (*ptr).DestinationPrefix.Prefix = sockaddr(prefix.network());
                    (*ptr).DestinationPrefix.PrefixLength = prefix.prefix_len();
                    (*ptr).NextHop = sockaddr(if prefix.addr().is_ipv4() {
                        Ipv4Addr::UNSPECIFIED.into()
                    } else {
                        Ipv6Addr::UNSPECIFIED.into()
                    });
                    (*ptr).Metric = METRIC;
                    (*ptr).Protocol = MIB_IPPROTO_NETMGMT;
                }
                Ok(Self::Route(row))
            }
        }
    }

    fn create(&self) -> io::Result<()> {
        result(unsafe {
            match self {
                Self::Address(row) => CreateUnicastIpAddressEntry(row.as_ptr()),
                Self::Route(row) => CreateIpForwardEntry2(row.as_ptr()),
            }
        })
    }

    fn exists(&self, op: &Operation) -> io::Result<bool> {
        match *self {
            Self::Address(mut row) => {
                let status = unsafe { GetUnicastIpAddressEntry(row.as_mut_ptr()) };
                if status == 0 {
                    let (prefix_len, prefix_origin, suffix_origin) = unsafe {
                        let ptr = row.as_ptr();
                        (
                            (*ptr).OnLinkPrefixLength,
                            (*ptr).PrefixOrigin,
                            (*ptr).SuffixOrigin,
                        )
                    };
                    super::write_service_log(
                        "journal",
                        &format!(
                            "addr_exists net={} prefix_len={prefix_len} origin={prefix_origin}/{suffix_origin}",
                            op.network
                        ),
                    );
                    return Ok(true);
                }
                present(status).inspect_err(|err| {
                    super::write_service_log(
                        "journal",
                        &format!(
                            "addr_exists_err net={} status={status} err={err}",
                            op.network
                        ),
                    );
                })
            }
            Self::Route(mut row) => {
                let (expected_metric, expected_protocol) = unsafe {
                    let ptr = row.as_ptr();
                    ((*ptr).Metric, (*ptr).Protocol)
                };
                let status = unsafe { GetIpForwardEntry2(row.as_mut_ptr()) };
                if status == 0 {
                    let (actual_metric, actual_protocol) = unsafe {
                        let ptr = row.as_ptr();
                        ((*ptr).Metric, (*ptr).Protocol)
                    };
                    if (actual_metric == expected_metric || actual_metric == LEGACY_METRIC)
                        && actual_protocol == expected_protocol
                    {
                        super::write_service_log(
                            "journal",
                            &format!(
                                "orphan_route_cleanup net={} metric={actual_metric} proto={actual_protocol}",
                                op.network
                            ),
                        );
                        let del = unsafe { DeleteIpForwardEntry2(row.as_ptr()) };
                        present(del).inspect_err(|err| {
                            super::write_service_log(
                                "journal",
                                &format!(
                                    "orphan_route_delete_err net={} status={del} err={err}",
                                    op.network
                                ),
                            );
                        })?;
                        return Ok(false);
                    }
                    super::write_service_log(
                        "journal",
                        &format!(
                            "route_exists_foreign net={} metric={actual_metric} proto={actual_protocol}",
                            op.network
                        ),
                    );
                    return Ok(true);
                }
                present(status).inspect_err(|err| {
                    super::write_service_log(
                        "journal",
                        &format!(
                            "route_exists_err net={} status={status} err={err}",
                            op.network
                        ),
                    );
                })
            }
        }
    }

    fn address_stamp(&self) -> io::Result<Option<i64>> {
        if let Self::Address(mut row) = *self {
            if present(unsafe { GetUnicastIpAddressEntry(row.as_mut_ptr()) })? {
                return Ok(Some(unsafe { (*row.as_ptr()).CreationTimeStamp }));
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
                    let row_ptr = row.as_ptr();
                    let cur_ptr = current.as_mut_ptr();
                    if present(GetUnicastIpAddressEntry(cur_ptr))?
                        && (*cur_ptr).OnLinkPrefixLength == (*row_ptr).OnLinkPrefixLength
                        && (*cur_ptr).PrefixOrigin == (*row_ptr).PrefixOrigin
                        && (*cur_ptr).SuffixOrigin == (*row_ptr).SuffixOrigin
                    {
                        let stamp = address_stamp.ok_or_else(|| {
                            io::Error::other("Wintun address ownership is missing")
                        })?;
                        if (*cur_ptr).CreationTimeStamp == stamp {
                            present(DeleteUnicastIpAddressEntry(row_ptr))?;
                        }
                    }
                }
                Self::Route(row) => {
                    let mut current = row;
                    let row_ptr = row.as_ptr();
                    let cur_ptr = current.as_mut_ptr();
                    if present(GetIpForwardEntry2(cur_ptr))?
                        && (*cur_ptr).Metric == (*row_ptr).Metric
                        && (*cur_ptr).Protocol == (*row_ptr).Protocol
                    {
                        present(DeleteIpForwardEntry2(row_ptr))?;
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

    struct Model {
        mtu: RefCell<[u32; 2]>,
        metric: RefCell<[(bool, u32); 2]>,
        rows: RefCell<BTreeMap<String, i64>>,
        dns: RefCell<Vec<Ipv4Addr>>,
        dns_v6: RefCell<Vec<Ipv6Addr>>,
    }

    impl Default for Model {
        fn default() -> Self {
            Self {
                mtu: RefCell::new([0, 0]),
                metric: RefCell::new([(true, 25), (true, 25)]),
                rows: RefCell::new(BTreeMap::new()),
                dns: RefCell::new(Vec::new()),
                dns_v6: RefCell::new(Vec::new()),
            }
        }
    }

    impl NetworkRows for Model {
        fn mtu(&self, ipv4: bool) -> io::Result<u32> {
            Ok(self.mtu.borrow()[ipv4 as usize])
        }
        fn replace_mtu(&self, ipv4: bool, expected: u32, requested: u32) -> io::Result<u32> {
            assert_eq!(self.mtu(ipv4)?, expected);
            self.mtu.borrow_mut()[ipv4 as usize] = requested;
            Ok(requested)
        }
        fn get_interface_metric(&self, ipv4: bool) -> io::Result<(bool, u32)> {
            Ok(self.metric.borrow()[ipv4 as usize])
        }
        fn set_interface_metric(
            &self,
            ipv4: bool,
            use_automatic: bool,
            metric: u32,
        ) -> io::Result<()> {
            self.metric.borrow_mut()[ipv4 as usize] = (use_automatic, metric);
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
        fn get_dns_v6(&self) -> io::Result<Vec<Ipv6Addr>> {
            Ok(self.dns_v6.borrow().clone())
        }
        fn set_dns_v6(&self, servers: &[Ipv6Addr]) -> io::Result<()> {
            *self.dns_v6.borrow_mut() = servers.to_vec();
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
            dns_ipv6: vec![],
        };
        assert!(config.validate().is_err());
        config.addresses.push("fd32::2/126".into());
        let model = Model::default();
        let mut lease = RouteLease::new(&config, 17).unwrap();
        lease.install_with(&config, &model, |_, _| Ok(())).unwrap();
        for row in FULL_ROUTES {
            assert!(model.rows.borrow().contains_key(row));
        }
        assert_eq!(
            *model.dns_v6.borrow(),
            vec!["fd32::1".parse::<Ipv6Addr>().unwrap()]
        );
        assert_eq!(*model.metric.borrow(), [(false, 1), (false, 1)]);
        let state = super::super::read_json(&config.journal, 65536).unwrap();
        validate_recovery(&config, &state, Some(17)).unwrap();
        config.full_tun = false;
        assert!(validate_recovery(&config, &state, Some(17)).is_err());
        lease.restore_with(&model, |_, _| Ok(())).unwrap();
        assert!(
            model.rows.borrow().is_empty()
                && model.dns.borrow().is_empty()
                && model.dns_v6.borrow().is_empty()
                && *model.metric.borrow() == [(true, 25), (true, 25)]
                && !config.journal.exists()
        );
    }

    #[test]
    fn full_tun_covers_teredo_ipv6_prefix_and_restores_cleanly() {
        let folder = tempfile::tempdir().unwrap();
        let full_config = Configuration {
            full_tun: true,
            full_ipv4: false,
            journal: folder.path().join("full-tun.json"),
            addresses: vec!["198.18.11.2/30".into(), "fd32::2/126".into()],
            routes: vec![],
            dns_ipv4: vec!["198.18.11.1".parse().unwrap()],
            dns_ipv6: vec![],
        };
        let full_routes: Vec<String> = full_config
            .operations()
            .unwrap()
            .into_iter()
            .filter(|op| op.kind == Kind::Route)
            .map(|op| op.network)
            .collect();
        assert_eq!(
            full_routes,
            vec!["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", "2001::/32"]
        );

        let model = Model::default();
        model
            .rows
            .borrow_mut()
            .insert("203.0.113.0/24".to_owned(), 7);
        model
            .rows
            .borrow_mut()
            .insert("2001:db8::/32".to_owned(), 9);
        let mut lease = RouteLease::new(&full_config, 17).unwrap();
        lease
            .install_with(&full_config, &model, |_, _| Ok(()))
            .unwrap();
        for route in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1", "2001::/32"] {
            assert_eq!(model.rows.borrow().get(route), Some(&42));
        }
        let state = super::super::read_json(&full_config.journal, 65536).unwrap();
        validate_recovery(&full_config, &state, Some(17)).unwrap();
        lease.restore_with(&model, |_, _| Ok(())).unwrap();
        assert!(!full_config.journal.exists());
        assert_eq!(model.rows.borrow().len(), 2);
        assert_eq!(model.rows.borrow().get("203.0.113.0/24"), Some(&7));
        assert_eq!(model.rows.borrow().get("2001:db8::/32"), Some(&9));

        let ipv4_only = Configuration {
            full_tun: false,
            full_ipv4: true,
            journal: folder.path().join("full-ipv4.json"),
            addresses: vec!["198.18.11.2/30".into()],
            routes: vec![],
            dns_ipv4: vec!["198.18.11.1".parse().unwrap()],
            dns_ipv6: vec![],
        };
        let ipv4_routes: Vec<String> = ipv4_only
            .operations()
            .unwrap()
            .into_iter()
            .filter(|op| op.kind == Kind::Route)
            .map(|op| op.network)
            .collect();
        assert_eq!(ipv4_routes, vec!["0.0.0.0/1", "128.0.0.0/1"]);

        let mut v4_lease = RouteLease::new(&ipv4_only, 19).unwrap();
        v4_lease
            .install_with(&ipv4_only, &model, |_, _| Ok(()))
            .unwrap();
        assert_eq!(model.rows.borrow().get("0.0.0.0/1"), Some(&42));
        assert_eq!(model.rows.borrow().get("128.0.0.0/1"), Some(&42));
        assert!(!model.rows.borrow().contains_key("2001::/32"));
        let v4_state = super::super::read_json(&ipv4_only.journal, 65536).unwrap();
        validate_recovery(&ipv4_only, &v4_state, Some(19)).unwrap();
        v4_lease.restore_with(&model, |_, _| Ok(())).unwrap();
        assert!(!ipv4_only.journal.exists());
        assert_eq!(model.rows.borrow().len(), 2);
        assert_eq!(model.rows.borrow().get("203.0.113.0/24"), Some(&7));
        assert_eq!(model.rows.borrow().get("2001:db8::/32"), Some(&9));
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
                dns_ipv6: vec![],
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
                dns_ipv6: vec![],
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
                dns_ipv6: vec![],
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
            dns_ipv6: vec![],
        };
        let mut state = State {
            version: 1,
            luid: 17,
            changes: config.operations().unwrap(),
            dns: None,
            dns_v6: None,
            mtu: vec![],
            interface_metric: vec![],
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
                        dns_ipv6: vec![],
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

    #[test]
    fn windows_route_row_survives_initialize_ip_forward_entry_sentinels() {
        // InitializeIpForwardEntry fills Win32 BOOLEAN fields (Loopback/Publish/Immortal)
        // with 0xFF. Verify WindowsRow::new preserves Ok(WindowsRow::Route(_)) and its
        // exact LUID/Metric/Protocol without enum-niche corruption in both debug & release builds.
        let luid = 0x0035_0080_0100_0000u64;
        for (kind, net) in [
            (Kind::Address, "172.19.0.1/30"),
            (Kind::Address, "fdfe:dcba:9876::1/126"),
            (Kind::Route, "0.0.0.0/1"),
            (Kind::Route, "128.0.0.0/1"),
            (Kind::Route, "::/1"),
            (Kind::Route, "8000::/1"),
            (Kind::Route, "2001::/32"),
        ] {
            let op = Operation {
                kind,
                network: net.into(),
                applied: false,
                address_stamp: None,
            };
            let row = WindowsRow::new(luid, &op).expect("valid WindowsRow must never become Err");
            match (kind, row) {
                (Kind::Address, WindowsRow::Address(raw)) => {
                    assert_eq!(unsafe { (*raw.as_ptr()).InterfaceLuid.Value }, luid);
                }
                (Kind::Route, WindowsRow::Route(raw)) => {
                    let ptr = raw.as_ptr();
                    assert_eq!(unsafe { (*ptr).InterfaceLuid.Value }, luid);
                    assert_eq!(unsafe { (*ptr).Metric }, METRIC);
                    assert_eq!(unsafe { (*ptr).Protocol }, MIB_IPPROTO_NETMGMT);
                }
                _ => panic!("unexpected WindowsRow variant for {net}"),
            }
        }
    }

    #[test]
    fn clamped_mtu_updates_journal_and_restores_cleanly() {
        struct ClampingModel {
            inner: Model,
            cap: u32,
        }
        impl NetworkRows for ClampingModel {
            fn mtu(&self, ipv4: bool) -> io::Result<u32> {
                self.inner.mtu(ipv4)
            }
            fn replace_mtu(&self, ipv4: bool, expected: u32, requested: u32) -> io::Result<u32> {
                assert_eq!(self.mtu(ipv4)?, expected);
                let applied = if requested == 9000 {
                    requested.min(self.cap)
                } else {
                    requested
                };
                self.inner.mtu.borrow_mut()[ipv4 as usize] = applied;
                Ok(applied)
            }
            fn get_interface_metric(&self, ipv4: bool) -> io::Result<(bool, u32)> {
                self.inner.get_interface_metric(ipv4)
            }
            fn set_interface_metric(
                &self,
                ipv4: bool,
                use_automatic: bool,
                metric: u32,
            ) -> io::Result<()> {
                self.inner.set_interface_metric(ipv4, use_automatic, metric)
            }
            fn exists(&self, op: &Operation) -> io::Result<bool> {
                self.inner.exists(op)
            }
            fn create(&self, op: &Operation) -> io::Result<Option<i64>> {
                self.inner.create(op)
            }
            fn remove(&self, op: &Operation) -> io::Result<()> {
                self.inner.remove(op)
            }
            fn get_dns(&self) -> io::Result<Vec<Ipv4Addr>> {
                self.inner.get_dns()
            }
            fn set_dns(&self, servers: &[Ipv4Addr]) -> io::Result<()> {
                self.inner.set_dns(servers)
            }
            fn get_dns_v6(&self) -> io::Result<Vec<Ipv6Addr>> {
                self.inner.get_dns_v6()
            }
            fn set_dns_v6(&self, servers: &[Ipv6Addr]) -> io::Result<()> {
                self.inner.set_dns_v6(servers)
            }
        }

        let folder = tempfile::tempdir().unwrap();
        let config = Configuration {
            full_tun: true,
            full_ipv4: false,
            journal: folder.path().join("lease.json"),
            addresses: vec!["198.19.254.2/30".into(), "fd32:4::2/126".into()],
            routes: vec![],
            dns_ipv4: vec!["198.19.254.1".parse().unwrap()],
            dns_ipv6: vec![],
        };

        // Case 1: IPv4 starts at 65535 (clamped to 1500), IPv6 already at 1500 (no-op).
        let rows = ClampingModel {
            inner: Model {
                mtu: RefCell::new([1500, 65535]),
                ..Default::default()
            },
            cap: 1500,
        };
        let mut lease = RouteLease::new(&config, 17).unwrap();
        lease
            .install_mtu_with(&config, 9000, &rows, |_, _| Ok(()))
            .unwrap();
        assert_eq!(*rows.inner.mtu.borrow(), [1500, 1500]);
        // Only IPv4 changed (65535 -> 1500); IPv6 stayed at 1500 so its entry was popped.
        assert_eq!(lease.state.mtu.len(), 1);
        assert!(lease.state.mtu[0].ipv4);
        assert_eq!(lease.state.mtu[0].requested, 1500);
        assert!(lease.state.mtu[0].applied);

        // Rollback cleanly restores IPv4 back to 65535 and leaves IPv6 at 1500.
        lease.restore_with(&rows, |_, _| Ok(())).unwrap();
        assert_eq!(*rows.inner.mtu.borrow(), [1500, 65535]);
        assert!(!config.journal.exists());
    }
}
