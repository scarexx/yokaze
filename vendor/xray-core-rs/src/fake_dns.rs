use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use xray_config::{DnsFakeIpConfig, DnsQueryStrategy};
use xray_transport::RouteProbe;

/// Stateful, bounded mapping between DNS names and synthetic IPv4 addresses.
///
/// The mapper owns no ingress or transport concerns. Callers decide how DNS
/// messages are parsed and synthesized, and which addresses must be reserved
/// by their embedding.
#[derive(Debug)]
pub(crate) struct FakeIpMapper {
    query_strategy: DnsQueryStrategy,
    /// Set for `queryStrategy: "UseSystem"`: a family without a route gets
    /// no answers, as Xray-core's `checkSystem` leaves it.
    route_probe: Option<Arc<dyn RouteProbe>>,
    ttl: u32,
    network_base: u32,
    address_count: u64,
    first_offset: u64,
    allocation_span: u64,
    max_mappings: usize,
    reserved_ipv4: Box<[Ipv4Addr]>,
    next_offset: u64,
    entries: Vec<Option<FakeIpEntry>>,
    lease_index: BTreeSet<(Instant, usize)>,
    by_domain: HashMap<Arc<str>, usize>,
    by_ipv4: HashMap<Ipv4Addr, usize>,
    /// Optional `(network_base, prefix)` for IPv6 Fake-IP synthesis (`prefix <= 96`).
    /// The bottom 32 bits mirror the IPv4 pool offset, keeping A and AAAA leases in 1:1 sync.
    ipv6_pool: Option<(u128, u8)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeIpSnapshotEntry {
    pub domain: String,
    pub ip: Ipv4Addr,
    pub remaining_ttl_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FakeIpLookup {
    Mapped(Arc<str>),
    InPoolUnmapped,
    Outside,
}

#[derive(Debug)]
struct FakeIpEntry {
    domain: Arc<str>,
    ip: Ipv4Addr,
    reusable_after: Instant,
}

/// The pool definition carried-over mappings must share to be adopted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FakeIpPool {
    network_base: u32,
    address_count: u64,
    max_mappings: usize,
}

impl FakeIpMapper {
    /// Builds a mapper from core DNS configuration.
    ///
    /// Sequential allocation starts at a random point of the pool, so a core
    /// restart does not hand the same first addresses to different domains
    /// while applications may still hold previously advertised fake IPs.
    ///
    /// Returns `None` when TTL is zero, the pool is not IPv4, has no
    /// allocatable address, or is smaller than the configured mapping capacity
    /// after reservations.
    pub(crate) fn from_config(
        config: &DnsFakeIpConfig,
        query_strategy: DnsQueryStrategy,
        reserved_ipv4: &[Ipv4Addr],
    ) -> Option<Self> {
        Self::from_config_with_start(config, query_strategy, reserved_ipv4, rand::random())
    }

    /// Same as [`Self::from_config`], with allocation starting at
    /// `start % allocatable addresses` past the first allocatable address.
    pub(crate) fn from_config_with_start(
        config: &DnsFakeIpConfig,
        query_strategy: DnsQueryStrategy,
        reserved_ipv4: &[Ipv4Addr],
        start: u64,
    ) -> Option<Self> {
        if !config.enabled || config.ttl == 0 {
            return None;
        }
        let IpAddr::V4(ipv4_network) = config.ipv4_pool.network() else {
            return None;
        };
        let ipv4_prefix = config.ipv4_pool.prefix();
        if ipv4_prefix > 32 {
            return None;
        }

        let address_count = 1_u64 << u32::from(32 - ipv4_prefix);
        let first_offset: u64 = if address_count > 2 { 1 } else { 0 };
        let allocation_span = if address_count > 2 {
            address_count - 2
        } else {
            address_count
        };
        if allocation_span == 0 {
            return None;
        }

        let mask = if ipv4_prefix == 0 {
            0
        } else {
            u32::MAX << u32::from(32 - ipv4_prefix)
        };
        let network_base = u32::from(ipv4_network) & mask;
        let allocation_range = first_offset..first_offset.saturating_add(allocation_span);
        let mut reserved_ipv4 = reserved_ipv4.to_vec();
        reserved_ipv4.sort_unstable();
        reserved_ipv4.dedup();
        let reserved_address_count = reserved_ipv4
            .iter()
            .filter(|ip| {
                u32::from(**ip)
                    .checked_sub(network_base)
                    .map(u64::from)
                    .is_some_and(|offset| allocation_range.contains(&offset))
            })
            .count();
        let available_addresses = allocation_span - reserved_address_count as u64;
        if config.pool_size == 0 || u64::from(config.pool_size) > available_addresses {
            return None;
        }

        Some(Self {
            query_strategy,
            route_probe: None,
            ttl: config.ttl,
            network_base,
            address_count,
            first_offset,
            allocation_span,
            max_mappings: usize::try_from(config.pool_size).ok()?,
            reserved_ipv4: reserved_ipv4.into_boxed_slice(),
            next_offset: start % allocation_span,
            entries: Vec::new(),
            lease_index: BTreeSet::new(),
            by_domain: HashMap::new(),
            by_ipv4: HashMap::new(),
            ipv6_pool: None,
        })
    }

    /// Configures an IPv6 Fake-IP pool (`prefix <= 96`, e.g. `fc00::/18`).
    pub(crate) fn with_ipv6_pool(mut self, network: Ipv6Addr, prefix: u8) -> Self {
        if prefix <= 96 {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << u32::from(128 - prefix)
            };
            self.ipv6_pool = Some((u128::from(network) & mask, prefix));
        }
        self
    }

    pub(crate) fn has_ipv6_pool(&self) -> bool {
        self.ipv6_pool.is_some()
    }

    pub(crate) fn ttl(&self) -> u32 {
        self.ttl
    }

    /// Narrows the answers to the families `probe` reports a route for.
    pub(crate) fn with_route_probe(mut self, probe: Arc<dyn RouteProbe>) -> Self {
        self.route_probe = Some(probe);
        self
    }

    /// Whether an `A` query (or with `ipv6`, an `AAAA` query) may be
    /// answered: the strategy allows the family, and with a route probe the
    /// system has a route for it.
    pub(crate) fn answers(&self, ipv6: bool) -> bool {
        let allowed = match self.query_strategy {
            DnsQueryStrategy::UseIp => true,
            DnsQueryStrategy::UseIpv4 => !ipv6,
            DnsQueryStrategy::UseIpv6 => ipv6,
        };
        allowed
            && self.route_probe.as_ref().is_none_or(|probe| {
                let routes = probe.families();
                if ipv6 {
                    routes.ipv6
                } else {
                    routes.ipv4
                }
            })
    }

    #[cfg(test)]
    pub(crate) fn mapping_count(&self) -> usize {
        self.by_domain.len()
    }

    /// Returns a stable synthetic IPv4 address for a normalized DNS name.
    ///
    /// A mapping is never reassigned before the TTL most recently advertised
    /// for it has elapsed. Capacity exhaustion therefore fails closed until
    /// the earliest lease becomes reusable.
    pub(crate) fn allocate_ipv4(&mut self, domain: &str) -> Option<Ipv4Addr> {
        self.allocate_ipv4_at(domain, Instant::now())
    }

    fn allocate_ipv4_at(&mut self, domain: &str, now: Instant) -> Option<Ipv4Addr> {
        let domain = normalize_dns_domain(domain)?;
        let reusable_after = now.checked_add(Duration::from_secs(u64::from(self.ttl)))?;
        if let Some(&slot) = self.by_domain.get(domain.as_str()) {
            let entry = self.entries.get_mut(slot)?.as_mut()?;
            let ip = entry.ip;
            self.lease_index.remove(&(entry.reusable_after, slot));
            entry.reusable_after = reusable_after;
            self.lease_index.insert((reusable_after, slot));
            return Some(ip);
        }

        if self.by_domain.len() >= self.max_mappings {
            let (slot, ip) = self.remove_earliest_expired(now)?;
            self.insert_mapping(slot, Arc::from(domain), ip, reusable_after)?;
            return Some(ip);
        }

        let slot = self.entries.len();
        let ip = self.next_available_ipv4()?;
        self.insert_mapping(slot, Arc::from(domain), ip, reusable_after)?;
        Some(ip)
    }

    /// Resolves a synthetic IPv4 address back to its DNS name. Reverse lookups
    /// deliberately do not extend the lease because they advertise no DNS TTL.
    pub(crate) fn domain_for_ipv4(&mut self, ip: Ipv4Addr) -> Option<Arc<str>> {
        let slot = *self.by_ipv4.get(&ip)?;
        Some(Arc::clone(&self.entries.get(slot)?.as_ref()?.domain))
    }

    /// Returns a stable synthetic IPv6 address paired 1:1 with the domain's IPv4 slot.
    pub(crate) fn allocate_ipv6(&mut self, domain: &str) -> Option<Ipv6Addr> {
        let (v6_base, _) = self.ipv6_pool?;
        let v4 = self.allocate_ipv4(domain)?;
        let offset = u32::from(v4).checked_sub(self.network_base)?;
        Some(Ipv6Addr::from(v6_base | u128::from(offset)))
    }

    /// Resolves a synthetic IPv4 or IPv6 address back to its DNS name.
    pub(crate) fn lookup_ip(&mut self, ip: IpAddr) -> FakeIpLookup {
        match ip {
            IpAddr::V4(v4) => self.lookup_ipv4(v4),
            IpAddr::V6(v6) => {
                let Some((v6_base, prefix)) = self.ipv6_pool else {
                    return FakeIpLookup::Outside;
                };
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << u32::from(128 - prefix)
                };
                let raw = u128::from(v6);
                if (raw & mask) != v6_base {
                    return FakeIpLookup::Outside;
                }
                let host_bits = raw & !mask;
                let Ok(offset) = u32::try_from(host_bits) else {
                    return FakeIpLookup::InPoolUnmapped;
                };
                let Some(raw_v4) = self.network_base.checked_add(offset) else {
                    return FakeIpLookup::InPoolUnmapped;
                };
                if let Some(domain) = self.domain_for_ipv4(Ipv4Addr::from(raw_v4)) {
                    FakeIpLookup::Mapped(domain)
                } else {
                    FakeIpLookup::InPoolUnmapped
                }
            }
        }
    }

    /// Classifies a client-supplied IPv4 address without erasing whether an
    /// absent mapping still belongs to the configured fake-IP pool.
    pub(crate) fn lookup_ipv4(&mut self, ip: Ipv4Addr) -> FakeIpLookup {
        if let Some(domain) = self.domain_for_ipv4(ip) {
            return FakeIpLookup::Mapped(domain);
        }
        if self.contains_ipv4(ip) {
            FakeIpLookup::InPoolUnmapped
        } else {
            FakeIpLookup::Outside
        }
    }

    fn contains_ipv4(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip)
            .checked_sub(self.network_base)
            .map(u64::from)
            .is_some_and(|offset| offset < self.address_count)
    }

    fn next_available_ipv4(&mut self) -> Option<Ipv4Addr> {
        for _ in 0..self.allocation_span {
            let offset = self.first_offset + (self.next_offset % self.allocation_span);
            self.next_offset = (self.next_offset + 1) % self.allocation_span;
            let raw_ip = self.network_base.checked_add(u32::try_from(offset).ok()?)?;
            let ip = Ipv4Addr::from(raw_ip);
            if self.reserved_ipv4.binary_search(&ip).is_ok() {
                continue;
            }
            if !self.by_ipv4.contains_key(&ip) {
                return Some(ip);
            }
        }
        None
    }

    fn insert_mapping(
        &mut self,
        slot: usize,
        domain: Arc<str>,
        ip: Ipv4Addr,
        reusable_after: Instant,
    ) -> Option<()> {
        let entry = FakeIpEntry {
            domain: Arc::clone(&domain),
            ip,
            reusable_after,
        };
        if slot == self.entries.len() {
            self.entries.push(Some(entry));
        } else {
            *self.entries.get_mut(slot)? = Some(entry);
        }
        self.by_domain.insert(domain, slot);
        self.by_ipv4.insert(ip, slot);
        self.lease_index
            .insert((reusable_after, slot))
            .then_some(())
    }

    fn remove_earliest_expired(&mut self, now: Instant) -> Option<(usize, Ipv4Addr)> {
        let &(reusable_after, slot) = self.lease_index.first()?;
        if reusable_after > now {
            return None;
        }
        self.lease_index.remove(&(reusable_after, slot));
        let entry = self.entries.get_mut(slot)?.take()?;
        self.by_domain.remove(entry.domain.as_ref());
        self.by_ipv4.remove(&entry.ip);
        Some((slot, entry.ip))
    }

    fn pool(&self) -> FakeIpPool {
        FakeIpPool {
            network_base: self.network_base,
            address_count: self.address_count,
            max_mappings: self.max_mappings,
        }
    }

    /// Whether this mapper could have handed out `ip`: an allocatable pool
    /// address the embedding did not reserve.
    fn is_allocatable(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip)
            .checked_sub(self.network_base)
            .map(u64::from)
            .and_then(|offset| offset.checked_sub(self.first_offset))
            .is_some_and(|position| position < self.allocation_span)
            && self.reserved_ipv4.binary_search(&ip).is_err()
    }

    fn snapshot(&self) -> FakeIpSnapshot {
        FakeIpSnapshot {
            pool: self.pool(),
            ipv6_pool: self.ipv6_pool,
            entries: self
                .entries
                .iter()
                .flatten()
                .map(|entry| (Arc::clone(&entry.domain), entry.ip, entry.reusable_after))
                .collect(),
        }
    }

    pub(crate) fn export_entries(&self) -> Vec<(String, IpAddr)> {
        Self::export_raw_entries(
            self.network_base,
            self.ipv6_pool,
            self.entries
                .iter()
                .flatten()
                .map(|entry| (entry.domain.as_ref(), entry.ip)),
        )
    }

    fn export_raw_entries<'a>(
        network_base: u32,
        ipv6_pool: Option<(u128, u8)>,
        entries: impl Iterator<Item = (&'a str, Ipv4Addr)>,
    ) -> Vec<(String, IpAddr)> {
        let mut exported = Vec::new();
        for (domain, ip) in entries {
            exported.push((domain.to_owned(), IpAddr::V4(ip)));
            if let Some((v6_base, _)) = ipv6_pool {
                if let Some(offset) = u32::from(ip).checked_sub(network_base) {
                    let v6 = Ipv6Addr::from(v6_base | u128::from(offset));
                    exported.push((domain.to_owned(), IpAddr::V6(v6)));
                }
            }
        }
        exported
    }

    fn ipv4_from_cached_ip(&self, ip: IpAddr) -> Option<Ipv4Addr> {
        match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(v6) => {
                let (v6_base, prefix) = self.ipv6_pool?;
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << u32::from(128 - prefix)
                };
                let raw = u128::from(v6);
                if (raw & mask) != v6_base {
                    return None;
                }
                let offset = u32::try_from(raw & !mask).ok()?;
                self.network_base.checked_add(offset).map(Ipv4Addr::from)
            }
        }
    }

    /// Imports persisted `(domain, fake_ip)` pairs into this mapper, bounded
    /// strictly by `poolSize` and skipping out-of-pool, reserved, or
    /// conflicting mappings. Paired IPv4 and IPv6 entries for the same domain
    /// share one 1:1 slot cleanly.
    pub(crate) fn import_entries(&mut self, entries: &[(String, IpAddr)], now: Instant) -> usize {
        let reusable_after = now
            .checked_add(Duration::from_secs(u64::from(self.ttl)))
            .unwrap_or(now);
        let mut imported = 0;
        for (domain, addr) in entries {
            if self.by_domain.len() >= self.max_mappings {
                break;
            }
            let Some(domain) = normalize_dns_domain(domain) else {
                continue;
            };
            let Some(ip) = self.ipv4_from_cached_ip(*addr) else {
                continue;
            };
            if !self.is_allocatable(ip)
                || self.by_ipv4.contains_key(&ip)
                || self.by_domain.contains_key(domain.as_str())
            {
                continue;
            }
            if self
                .insert_mapping(self.entries.len(), Arc::from(domain), ip, reusable_after)
                .is_some()
            {
                imported += 1;
            }
        }
        imported
    }

    /// Exports active unexpired mappings with positive remaining TTL in whole
    /// seconds, bounded strictly to `self.max_mappings`.
    pub(crate) fn export_snapshot(&self, now: Instant) -> Vec<FakeIpSnapshotEntry> {
        let mut exported = Vec::with_capacity(self.by_domain.len().min(self.max_mappings));
        for entry in self.entries.iter().flatten() {
            if exported.len() >= self.max_mappings {
                break;
            }
            let Some(remaining) = entry.reusable_after.checked_duration_since(now) else {
                continue;
            };
            let remaining_ttl_secs = remaining.as_secs();
            if remaining_ttl_secs == 0 {
                continue;
            }
            exported.push(FakeIpSnapshotEntry {
                domain: entry.domain.to_string(),
                ip: entry.ip,
                remaining_ttl_secs,
            });
        }
        exported
    }

    /// Imports persisted `(domain, ip, remaining_ttl_secs)` snapshot entries,
    /// validating domain length (`1..=253`), allocatable non-reserved pool IP,
    /// uniqueness (skipping domain or IP collisions), clamping TTL to
    /// `1..=self.ttl`, and bounding total mappings to `self.max_mappings`.
    pub(crate) fn import_snapshot(
        &mut self,
        entries: &[FakeIpSnapshotEntry],
        now: Instant,
    ) -> usize {
        let max_ttl = u64::from(self.ttl);
        let mut imported = 0;
        for entry in entries {
            if self.by_domain.len() >= self.max_mappings {
                break;
            }
            let Some(domain) = normalize_dns_domain(&entry.domain) else {
                continue;
            };
            if domain.len() > 253 {
                continue;
            }
            if !self.is_allocatable(entry.ip)
                || self.by_ipv4.contains_key(&entry.ip)
                || self.by_domain.contains_key(domain.as_str())
            {
                continue;
            }
            let ttl_secs = entry.remaining_ttl_secs.clamp(1, max_ttl);
            let Some(reusable_after) = now.checked_add(Duration::from_secs(ttl_secs)) else {
                continue;
            };
            if self
                .insert_mapping(
                    self.entries.len(),
                    Arc::from(domain),
                    entry.ip,
                    reusable_after,
                )
                .is_some()
            {
                imported += 1;
            }
        }
        imported
    }

    /// Adopts the mappings of a stopped mapper with the same pool, returning
    /// how many. A lease still running is extended to at least a full TTL
    /// from `now`, since applications keep addresses past it; one already
    /// run out stays reusable, so a table full of stale mappings cannot fail
    /// the new mapper closed. Allocation goes on from this mapper's own
    /// random start and skips the adopted addresses as it skips any mapped
    /// one.
    fn restore(&mut self, snapshot: FakeIpSnapshot, now: Instant) -> usize {
        if snapshot.pool != self.pool() {
            return 0;
        }
        let extended = now.checked_add(Duration::from_secs(u64::from(self.ttl)));
        let mut restored = 0;
        for (domain, ip, saved) in snapshot.entries {
            if self.by_domain.len() >= self.max_mappings {
                break;
            }
            if !self.is_allocatable(ip)
                || self.by_ipv4.contains_key(&ip)
                || self.by_domain.contains_key(&domain)
            {
                continue;
            }
            let reusable_after = match extended {
                Some(extended) if saved > now => saved.max(extended),
                _ => saved,
            };
            if self
                .insert_mapping(self.entries.len(), domain, ip, reusable_after)
                .is_some()
            {
                restored += 1;
            }
        }
        restored
    }
}

/// The mappings of a stopped mapper, at most `poolSize` of them.
struct FakeIpSnapshot {
    pool: FakeIpPool,
    ipv6_pool: Option<(u128, u8)>,
    entries: Vec<(Arc<str>, Ipv4Addr, Instant)>,
}

static PROCESS_FAKE_IP_STORE: LazyLock<FakeIpStore> = LazyLock::new(FakeIpStore::new);

/// Where a stopping [`Core`](crate::Core) leaves its fake-IP mappings for
/// the next `Core` started with the same store.
///
/// Applications keep the fake IPs they were given in caches and connection
/// pools past the DNS TTL. A `Core` started with fake IP takes the mappings
/// held here and, when they come from the same `ipv4Pool` and `poolSize`,
/// adopts them, so those addresses keep naming the same domains instead of
/// being unmapped. Any other `Core` started with the store drops them. A
/// store holds at most one set, at most `poolSize` mappings, replaced each
/// time a `Core` using it stops; nothing is written to disk.
///
/// Every `Core` uses [`FakeIpStore::process`] unless given another with
/// [`Core::with_fake_ip_store`](crate::Core::with_fake_ip_store). Clones
/// share what is held.
#[derive(Clone, Default)]
pub struct FakeIpStore(Arc<Mutex<Option<FakeIpSnapshot>>>);

impl FakeIpStore {
    /// An empty store of its own, shared only by the cores given it or one
    /// of its clones.
    pub fn new() -> Self {
        Self::default()
    }

    /// The process-wide store every `Core` uses by default.
    pub fn process() -> Self {
        PROCESS_FAKE_IP_STORE.clone()
    }

    /// Drops the held mappings, for a host done with fake IP before it is
    /// done with the process.
    pub fn clear(&self) {
        drop(self.take());
    }

    fn take(&self) -> Option<FakeIpSnapshot> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    fn save(&self, snapshot: FakeIpSnapshot) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(snapshot);
    }

    pub(crate) fn export(&self) -> Vec<(String, IpAddr)> {
        let guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(snapshot) = guard.as_ref() else {
            return Vec::new();
        };
        FakeIpMapper::export_raw_entries(
            snapshot.pool.network_base,
            snapshot.ipv6_pool,
            snapshot
                .entries
                .iter()
                .map(|(domain, ip, _)| (domain.as_ref(), *ip)),
        )
    }

    pub(crate) fn export_snapshot(&self, now: Instant) -> Vec<FakeIpSnapshotEntry> {
        let guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(snapshot) = guard.as_ref() else {
            return Vec::new();
        };
        let mut exported =
            Vec::with_capacity(snapshot.entries.len().min(snapshot.pool.max_mappings));
        for (domain, ip, reusable_after) in &snapshot.entries {
            if exported.len() >= snapshot.pool.max_mappings {
                break;
            }
            let Some(remaining) = reusable_after.checked_duration_since(now) else {
                continue;
            };
            let remaining_ttl_secs = remaining.as_secs();
            if remaining_ttl_secs == 0 {
                continue;
            }
            exported.push(FakeIpSnapshotEntry {
                domain: domain.to_string(),
                ip: *ip,
                remaining_ttl_secs,
            });
        }
        exported
    }

    /// How many mappings the store holds.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(0, |snapshot| snapshot.entries.len())
    }
}

impl std::fmt::Debug for FakeIpStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FakeIpStore")
            .finish_non_exhaustive()
    }
}

/// Carries a running core's fake-IP mappings across a restart.
///
/// Built as the core starts, it moves the mappings its store holds into the
/// new mapper. Dropped as the core stops, or with a running core, it leaves
/// the mapper's mappings in the store for the next core.
pub(crate) struct FakeIpCarryOver {
    mapper: Arc<Mutex<FakeIpMapper>>,
    store: FakeIpStore,
    adopted: usize,
}

impl FakeIpCarryOver {
    /// Takes what `store` holds: `mapper` adopts the mappings when they come
    /// from its pool, and they are dropped otherwise, as they are by a core
    /// without fake IP (`None`), which carries nothing over.
    pub(crate) fn adopt(
        store: &FakeIpStore,
        mapper: Option<Arc<Mutex<FakeIpMapper>>>,
    ) -> Option<Self> {
        let held = store.take();
        let mapper = mapper?;
        let adopted = held.map_or(0, |snapshot| {
            mapper
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .restore(snapshot, Instant::now())
        });
        Some(Self {
            mapper,
            store: store.clone(),
            adopted,
        })
    }

    /// How many mappings the mapper took over as the core started.
    pub(crate) fn adopted(&self) -> usize {
        self.adopted
    }

    pub(crate) fn mapper(&self) -> &Arc<Mutex<FakeIpMapper>> {
        &self.mapper
    }
}

impl Drop for FakeIpCarryOver {
    fn drop(&mut self) {
        let mapper = self.mapper.lock().unwrap_or_else(PoisonError::into_inner);
        // A mapper without mappings leaves what another core saved meanwhile.
        if mapper.by_domain.is_empty() {
            return;
        }
        let snapshot = mapper.snapshot();
        drop(mapper);
        self.store.save(snapshot);
    }
}

impl std::fmt::Debug for FakeIpCarryOver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FakeIpCarryOver")
            .field("adopted", &self.adopted)
            .finish_non_exhaustive()
    }
}

fn normalize_dns_domain(domain: &str) -> Option<String> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    (!domain.is_empty()).then_some(domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xray_config::IpCidr;

    fn config(network: Ipv4Addr, prefix: u8, pool_size: u32, ttl: u32) -> DnsFakeIpConfig {
        DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: IpCidr::new(IpAddr::V4(network), prefix).unwrap(),
            pool_size,
            ttl,
        }
    }

    #[test]
    fn allocation_is_stable_and_reverse_lookup_normalizes_domain() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 32_768, 60);
        let mut mapper = FakeIpMapper::from_config(
            &config,
            DnsQueryStrategy::UseIp,
            &[Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 2)],
        )
        .unwrap();

        let first = mapper.allocate_ipv4("Example.COM.").unwrap();
        let second = mapper.allocate_ipv4("example.com").unwrap();

        assert_ne!(mapper.lookup_ipv4(first), FakeIpLookup::Outside);
        assert!(![Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 2)].contains(&first));
        assert_eq!(second, first);
        assert_eq!(
            mapper.domain_for_ipv4(first).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn allocation_skips_embedding_reservations_without_double_counting_duplicates() {
        let config = config(Ipv4Addr::new(192, 0, 2, 0), 29, 4, 60);
        let reserved = [
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 3),
        ];
        let mut mapper =
            FakeIpMapper::from_config_with_start(&config, DnsQueryStrategy::UseIp, &reserved, 0)
                .unwrap();

        let first = mapper.allocate_ipv4("first.example").unwrap();
        let second = mapper.allocate_ipv4("second.example").unwrap();

        assert_eq!(first, Ipv4Addr::new(192, 0, 2, 2));
        assert_eq!(second, Ipv4Addr::new(192, 0, 2, 4));
    }

    #[test]
    fn capacity_fails_closed_until_the_earliest_advertised_lease_expires() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 120);
        let mut mapper =
            FakeIpMapper::from_config_with_start(&config, DnsQueryStrategy::UseIp, &[], 0).unwrap();
        let start = Instant::now();
        let first = mapper.allocate_ipv4_at("first.example", start).unwrap();
        let second = mapper
            .allocate_ipv4_at("second.example", start + Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            mapper.allocate_ipv4_at("first.example", start + Duration::from_secs(60)),
            Some(first)
        );
        assert_eq!(
            mapper.domain_for_ipv4(second).as_deref(),
            Some("second.example")
        );

        assert_eq!(
            mapper.allocate_ipv4_at("third.example", start + Duration::from_secs(120)),
            None
        );
        let third = mapper
            .allocate_ipv4_at("third.example", start + Duration::from_secs(121))
            .unwrap();

        assert_eq!(first, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(second, Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(third, second);
        assert_eq!(
            mapper.lookup_ipv4(second),
            FakeIpLookup::Mapped(Arc::from("third.example"))
        );
        assert_eq!(
            mapper.lookup_ipv4(Ipv4Addr::new(203, 0, 113, 1)),
            FakeIpLookup::Outside
        );
    }

    #[test]
    fn full_single_address_pool_never_reassigns_before_refreshed_ttl() {
        let config = config(Ipv4Addr::new(198, 19, 0, 1), 32, 1, 60);
        let mut mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]).unwrap();
        let start = Instant::now();
        let first_ip = mapper.allocate_ipv4_at("first.example", start).unwrap();

        assert_eq!(
            mapper.allocate_ipv4_at("first.example", start + Duration::from_secs(30)),
            Some(first_ip)
        );
        assert_eq!(
            mapper.allocate_ipv4_at("second.example", start + Duration::from_secs(60)),
            None
        );
        assert_eq!(
            mapper.lookup_ipv4(first_ip),
            FakeIpLookup::Mapped(Arc::from("first.example"))
        );

        assert_eq!(
            mapper.allocate_ipv4_at("second.example", start + Duration::from_secs(90)),
            Some(first_ip)
        );
        assert_eq!(
            mapper.lookup_ipv4(first_ip),
            FakeIpLookup::Mapped(Arc::from("second.example"))
        );
    }

    #[test]
    fn lookup_distinguishes_live_mapping_from_unmapped_pool_addresses() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 30, 1, 60);
        let mut mapper = FakeIpMapper::from_config(
            &config,
            DnsQueryStrategy::UseIp,
            &[Ipv4Addr::new(198, 18, 0, 1)],
        )
        .unwrap();
        let mapped = mapper.allocate_ipv4("mapped.example").unwrap();

        assert_eq!(
            mapper.lookup_ipv4(mapped),
            FakeIpLookup::Mapped(Arc::from("mapped.example"))
        );
        assert_eq!(
            mapper.lookup_ipv4(Ipv4Addr::new(198, 18, 0, 1)),
            FakeIpLookup::InPoolUnmapped
        );
        assert_eq!(
            mapper.lookup_ipv4(Ipv4Addr::new(198, 18, 0, 0)),
            FakeIpLookup::InPoolUnmapped
        );
        assert_eq!(
            mapper.lookup_ipv4(Ipv4Addr::new(198, 18, 0, 3)),
            FakeIpLookup::InPoolUnmapped
        );
    }

    #[test]
    fn allocation_start_differs_between_mappers_so_restarts_do_not_reuse_addresses() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 32_768, 60);
        let reserved = [Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 18, 0, 2)];
        let firsts: Vec<_> = (0..8)
            .map(|_| {
                FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &reserved)
                    .unwrap()
                    .allocate_ipv4("example.com")
                    .unwrap()
            })
            .collect();

        assert!(firsts.iter().any(|ip| *ip != firsts[0]), "{firsts:?}");
    }

    #[test]
    fn seeded_start_allocates_sequentially_and_wraps_past_reservations() {
        let config = config(Ipv4Addr::new(192, 0, 2, 0), 29, 4, 60);
        let reserved = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 3)];
        // Allocatable offsets are .1..=.6; start 4 points at .5.
        let mut mapper =
            FakeIpMapper::from_config_with_start(&config, DnsQueryStrategy::UseIp, &reserved, 4)
                .unwrap();

        let allocated: Vec<_> = ["a.example", "b.example", "c.example", "d.example"]
            .into_iter()
            .map(|domain| mapper.allocate_ipv4(domain).unwrap())
            .collect();

        assert_eq!(
            allocated,
            [
                Ipv4Addr::new(192, 0, 2, 5),
                Ipv4Addr::new(192, 0, 2, 6),
                Ipv4Addr::new(192, 0, 2, 2),
                Ipv4Addr::new(192, 0, 2, 4),
            ]
        );
    }

    #[test]
    fn restore_adopts_a_stopped_mappers_mappings_and_extends_only_running_leases() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 60);
        let start = Instant::now();
        let mut stopped = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]).unwrap();
        let expired = stopped.allocate_ipv4_at("expired.example", start).unwrap();
        let running = stopped
            .allocate_ipv4_at("running.example", start + Duration::from_secs(40))
            .unwrap();

        let mut started = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]).unwrap();
        let now = start + Duration::from_secs(70);
        assert_eq!(started.restore(stopped.snapshot(), now), 2);

        assert_eq!(
            started.lookup_ipv4(expired),
            FakeIpLookup::Mapped(Arc::from("expired.example"))
        );
        assert_eq!(
            started.lookup_ipv4(running),
            FakeIpLookup::Mapped(Arc::from("running.example"))
        );
        // The expired lease makes room at once; the running one was extended
        // from its own deadline at 100 s to a full TTL from the restore.
        assert_eq!(
            started.allocate_ipv4_at("new.example", start + Duration::from_secs(75)),
            Some(expired)
        );
        assert_eq!(
            started.allocate_ipv4_at("newer.example", start + Duration::from_secs(129)),
            None
        );
        assert_eq!(
            started.allocate_ipv4_at("newer.example", start + Duration::from_secs(130)),
            Some(running)
        );
    }

    #[test]
    fn restore_skips_another_pool_and_addresses_the_new_mapper_reserves() {
        let config_a = config(Ipv4Addr::new(192, 0, 2, 0), 29, 4, 60);
        let mut stopped =
            FakeIpMapper::from_config_with_start(&config_a, DnsQueryStrategy::UseIp, &[], 0)
                .unwrap();
        let first = stopped.allocate_ipv4("first.example").unwrap();
        let second = stopped.allocate_ipv4("second.example").unwrap();
        assert_eq!(first, Ipv4Addr::new(192, 0, 2, 1));

        let other_size = config(Ipv4Addr::new(192, 0, 2, 0), 29, 3, 60);
        let mut other =
            FakeIpMapper::from_config(&other_size, DnsQueryStrategy::UseIp, &[]).unwrap();
        assert_eq!(other.restore(stopped.snapshot(), Instant::now()), 0);
        assert_eq!(other.mapping_count(), 0);

        let mut reserving =
            FakeIpMapper::from_config(&config_a, DnsQueryStrategy::UseIp, &[first]).unwrap();
        assert_eq!(reserving.restore(stopped.snapshot(), Instant::now()), 1);
        assert_eq!(reserving.lookup_ipv4(first), FakeIpLookup::InPoolUnmapped);
        assert_eq!(
            reserving.domain_for_ipv4(second).as_deref(),
            Some("second.example")
        );
        assert_ne!(reserving.allocate_ipv4("first.example"), Some(first));
    }

    #[test]
    fn a_store_hands_its_mappings_to_the_next_mapper_of_the_pool_and_drops_them_otherwise() {
        let config_a = config(Ipv4Addr::new(198, 18, 0, 0), 15, 64, 60);
        let config_b = config(Ipv4Addr::new(198, 20, 0, 0), 15, 64, 60);
        let mapper = |config: &DnsFakeIpConfig| {
            Some(Arc::new(Mutex::new(
                FakeIpMapper::from_config(config, DnsQueryStrategy::UseIp, &[]).unwrap(),
            )))
        };
        let store = FakeIpStore::new();
        let leave = |config: &DnsFakeIpConfig| {
            let carry_over = FakeIpCarryOver::adopt(&store, mapper(config)).unwrap();
            let ip = carry_over
                .mapper()
                .lock()
                .unwrap()
                .allocate_ipv4("carried.example")
                .unwrap();
            drop(carry_over);
            ip
        };

        let ip = leave(&config_a);
        assert_eq!(store.held(), 1);
        let carry_over = FakeIpCarryOver::adopt(&store, mapper(&config_a)).unwrap();
        assert_eq!(carry_over.adopted(), 1);
        assert_eq!(store.held(), 0);
        assert_eq!(
            carry_over
                .mapper()
                .lock()
                .unwrap()
                .domain_for_ipv4(ip)
                .as_deref(),
            Some("carried.example")
        );
        drop(carry_over);
        assert_eq!(store.held(), 1);

        // A core without fake IP, or with another pool, drops them.
        assert!(FakeIpCarryOver::adopt(&store, None).is_none());
        assert_eq!(store.held(), 0);
        leave(&config_a);
        let carry_over = FakeIpCarryOver::adopt(&store, mapper(&config_b)).unwrap();
        assert_eq!(carry_over.adopted(), 0);
        assert_eq!(store.held(), 0);
        // Its mapper made no mapping, so stopping it leaves nothing.
        drop(carry_over);
        assert_eq!(store.held(), 0);

        leave(&config_a);
        store.clear();
        assert_eq!(store.held(), 0);
        assert_eq!(FakeIpStore::new().held(), 0);
    }

    #[test]
    fn response_metadata_is_preserved_from_core_config() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 123);
        let mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIpv6, &[]).unwrap();

        assert_eq!(mapper.ttl(), 123);
        assert!(mapper.answers(true));
        assert!(!mapper.answers(false));
    }

    #[test]
    fn disabled_config_does_not_construct_mapper() {
        let mut config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 60);
        config.enabled = false;

        let mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]);

        assert!(mapper.is_none());
    }

    #[test]
    fn zero_ttl_config_does_not_construct_mapper() {
        let config = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 0);

        let mapper = FakeIpMapper::from_config(&config, DnsQueryStrategy::UseIp, &[]);

        assert!(mapper.is_none());
    }

    #[test]
    fn snapshot_export_and_import_round_trip_preserves_active_entries_and_skips_expired() {
        let cfg = config(Ipv4Addr::new(198, 18, 0, 0), 15, 8, 120);
        let reserved = [Ipv4Addr::new(198, 18, 0, 1)];
        let start = Instant::now();
        let mut source =
            FakeIpMapper::from_config_with_start(&cfg, DnsQueryStrategy::UseIp, &reserved, 0)
                .unwrap();
        let expired_ip = source.allocate_ipv4_at("expired.example", start).unwrap();
        let active_a = source
            .allocate_ipv4_at("alpha.example", start + Duration::from_secs(70))
            .unwrap();
        let active_b = source
            .allocate_ipv4_at("beta.example", start + Duration::from_secs(100))
            .unwrap();

        let export_now = start + Duration::from_secs(130);
        let snapshot = source.export_snapshot(export_now);
        assert_eq!(snapshot.len(), 2);
        assert!(!snapshot.iter().any(|e| e.ip == expired_ip));
        assert!(snapshot.contains(&FakeIpSnapshotEntry {
            domain: "alpha.example".to_owned(),
            ip: active_a,
            remaining_ttl_secs: 60,
        }));
        assert!(snapshot.contains(&FakeIpSnapshotEntry {
            domain: "beta.example".to_owned(),
            ip: active_b,
            remaining_ttl_secs: 90,
        }));

        let mut target =
            FakeIpMapper::from_config_with_start(&cfg, DnsQueryStrategy::UseIp, &reserved, 5)
                .unwrap();
        let import_now = export_now + Duration::from_secs(5);
        assert_eq!(target.import_snapshot(&snapshot, import_now), 2);
        assert_eq!(
            target.domain_for_ipv4(active_a).as_deref(),
            Some("alpha.example")
        );
        assert_eq!(
            target.domain_for_ipv4(active_b).as_deref(),
            Some("beta.example")
        );
        let reexported = target.export_snapshot(import_now);
        assert_eq!(reexported, snapshot);
    }

    #[test]
    fn snapshot_import_rejects_invalid_domains_out_of_pool_reserved_and_collisions() {
        let cfg = config(Ipv4Addr::new(192, 0, 2, 0), 29, 4, 60);
        let reserved = [Ipv4Addr::new(192, 0, 2, 1)];
        let mut mapper =
            FakeIpMapper::from_config_with_start(&cfg, DnsQueryStrategy::UseIp, &reserved, 0)
                .unwrap();
        let now = Instant::now();
        let overlong = format!("{}.example", "a".repeat(250));
        assert!(overlong.len() > 253);

        let entries = vec![
            // Valid (normalized from uppercase + trailing dot)
            FakeIpSnapshotEntry {
                domain: "One.Example.".to_owned(),
                ip: Ipv4Addr::new(192, 0, 2, 2),
                remaining_ttl_secs: 30,
            },
            // Empty domain
            FakeIpSnapshotEntry {
                domain: ".".to_owned(),
                ip: Ipv4Addr::new(192, 0, 2, 3),
                remaining_ttl_secs: 30,
            },
            // Domain > 253 bytes
            FakeIpSnapshotEntry {
                domain: overlong,
                ip: Ipv4Addr::new(192, 0, 2, 3),
                remaining_ttl_secs: 30,
            },
            // Out of pool
            FakeIpSnapshotEntry {
                domain: "outside.example".to_owned(),
                ip: Ipv4Addr::new(8, 8, 8, 8),
                remaining_ttl_secs: 30,
            },
            // Network address (not allocatable)
            FakeIpSnapshotEntry {
                domain: "network.example".to_owned(),
                ip: Ipv4Addr::new(192, 0, 2, 0),
                remaining_ttl_secs: 30,
            },
            // Broadcast address (not allocatable)
            FakeIpSnapshotEntry {
                domain: "broadcast.example".to_owned(),
                ip: Ipv4Addr::new(192, 0, 2, 7),
                remaining_ttl_secs: 30,
            },
            // Reserved IP
            FakeIpSnapshotEntry {
                domain: "reserved.example".to_owned(),
                ip: Ipv4Addr::new(192, 0, 2, 1),
                remaining_ttl_secs: 30,
            },
            // Duplicate domain with different IP
            FakeIpSnapshotEntry {
                domain: "one.example".to_owned(),
                ip: Ipv4Addr::new(192, 0, 2, 3),
                remaining_ttl_secs: 30,
            },
            // Duplicate IP with different domain
            FakeIpSnapshotEntry {
                domain: "collision.example".to_owned(),
                ip: Ipv4Addr::new(192, 0, 2, 2),
                remaining_ttl_secs: 30,
            },
            // Valid second entry
            FakeIpSnapshotEntry {
                domain: "two.example".to_owned(),
                ip: Ipv4Addr::new(192, 0, 2, 4),
                remaining_ttl_secs: 45,
            },
        ];

        assert_eq!(mapper.import_snapshot(&entries, now), 2);
        assert_eq!(mapper.mapping_count(), 2);
        assert_eq!(
            mapper
                .domain_for_ipv4(Ipv4Addr::new(192, 0, 2, 2))
                .as_deref(),
            Some("one.example")
        );
        assert_eq!(
            mapper
                .domain_for_ipv4(Ipv4Addr::new(192, 0, 2, 4))
                .as_deref(),
            Some("two.example")
        );
    }

    #[test]
    fn snapshot_import_clamps_ttl_and_enforces_max_mappings() {
        let cfg = config(Ipv4Addr::new(198, 18, 0, 0), 15, 2, 60);
        let mut mapper =
            FakeIpMapper::from_config_with_start(&cfg, DnsQueryStrategy::UseIp, &[], 0).unwrap();
        let now = Instant::now();

        let entries = vec![
            FakeIpSnapshotEntry {
                domain: "zero-ttl.example".to_owned(),
                ip: Ipv4Addr::new(198, 18, 0, 10),
                remaining_ttl_secs: 0,
            },
            FakeIpSnapshotEntry {
                domain: "huge-ttl.example".to_owned(),
                ip: Ipv4Addr::new(198, 18, 0, 11),
                remaining_ttl_secs: 99_999,
            },
            FakeIpSnapshotEntry {
                domain: "over-capacity.example".to_owned(),
                ip: Ipv4Addr::new(198, 18, 0, 12),
                remaining_ttl_secs: 30,
            },
        ];

        assert_eq!(mapper.import_snapshot(&entries, now), 2);
        assert_eq!(mapper.mapping_count(), 2);
        assert_eq!(
            mapper.lookup_ipv4(Ipv4Addr::new(198, 18, 0, 12)),
            FakeIpLookup::InPoolUnmapped
        );

        let exported = mapper.export_snapshot(now);
        assert_eq!(exported.len(), 2);
        assert!(exported.contains(&FakeIpSnapshotEntry {
            domain: "zero-ttl.example".to_owned(),
            ip: Ipv4Addr::new(198, 18, 0, 10),
            remaining_ttl_secs: 1,
        }));
        assert!(exported.contains(&FakeIpSnapshotEntry {
            domain: "huge-ttl.example".to_owned(),
            ip: Ipv4Addr::new(198, 18, 0, 11),
            remaining_ttl_secs: 60,
        }));
    }
}
