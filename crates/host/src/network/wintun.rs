use std::{
    fs::OpenOptions,
    io::{self, Read},
    net::{Ipv4Addr, Ipv6Addr},
    os::windows::{
        fs::OpenOptionsExt,
        io::{FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use bytes::{Bytes, BytesMut};
use sha2::{Digest, Sha256};
use tokio::{sync::mpsc, task::JoinHandle};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, GetLastError},
    NetworkManagement::{
        IpHelper::{FreeMibTable, GetIfEntry2, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2},
        Ndis::NET_LUID_LH,
    },
    Storage::FileSystem::FILE_SHARE_READ,
    System::Threading::CreateMutexW,
};
use windows_sys::core::GUID;
use wintun_bindings::{Adapter, Session, Wintun};
use xray_tun::{TunEndpoint, TunError};

const ADAPTER_NAME: &str = "Yokaze Wintun";
const LEGACY_ADAPTER_NAME: &str = "Nexus Wintun";
const ADAPTER_GUID: u128 = 0x58abdb6d_3747_4ba0_a4e5_20b763e05791;
const ADAPTER_GUID_FILE: &str = "adapter-guid.txt";
const IF_OPER_STATUS_UP: i32 = 1;
const IF_OPER_STATUS_NOT_PRESENT: i32 = 6;
const DLL_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
const RING_CAPACITIES: [u32; 3] = [8 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024];
const PACKET_QUEUE: usize = 1024;
const INBOUND_BATCH_LIMIT: usize = 128;
/// Bounds buffered inbound batches between the Wintun reader thread and ingest
/// task so worst-case queued packets (`16 * 128 = 2048`) stay comparable to
/// `PACKET_QUEUE` while absorbing single-packet wakeups.
const INBOUND_BATCH_QUEUE: usize = 16;
const INBOUND_SLAB_CAPACITY: usize = 256 * 1024;
const INBOUND_DROP_BURST_LIMIT: usize = 1024;
const OUTBOUND_BATCH_LIMIT: usize = 128;
const IPPROTO_IGMP: u8 = 2;

struct PacketSlab {
    buf: BytesMut,
    slab_capacity: usize,
}

impl PacketSlab {
    fn new(slab_capacity: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(slab_capacity),
            slab_capacity,
        }
    }

    fn copy_from_slice(&mut self, bytes: &[u8]) -> Bytes {
        if bytes.is_empty() {
            return Bytes::new();
        }
        debug_assert!(self.buf.is_empty());
        if self.buf.capacity() < bytes.len() {
            self.buf = BytesMut::with_capacity(bytes.len().max(self.slab_capacity));
        }
        self.buf.extend_from_slice(bytes);
        self.buf.split().freeze()
    }

    #[cfg(test)]
    fn remaining_capacity(&self) -> usize {
        self.buf.capacity()
    }
}

fn collect_inbound_batch<P, E, F, B>(
    first: P,
    mut try_next: F,
    as_bytes: B,
    subnet_broadcasts: &[Ipv4Addr],
    slab: &mut PacketSlab,
    batch_limit: usize,
    drop_burst_limit: usize,
) -> Result<(Vec<Bytes>, usize), E>
where
    F: FnMut() -> Result<Option<P>, E>,
    B: Fn(&P) -> &[u8],
{
    let mut batch = Vec::new();
    let mut dropped = 0usize;
    {
        let bytes = as_bytes(&first);
        if !should_drop_inbound_ip_packet(bytes, subnet_broadcasts) {
            batch.reserve(16);
            batch.push(slab.copy_from_slice(bytes));
        } else {
            dropped += 1;
        }
    }
    drop(first);

    while batch.len() < batch_limit && dropped < drop_burst_limit {
        let Some(packet) = try_next()? else {
            break;
        };
        {
            let bytes = as_bytes(&packet);
            if !should_drop_inbound_ip_packet(bytes, subnet_broadcasts) {
                if batch.is_empty() {
                    batch.reserve(16);
                }
                batch.push(slab.copy_from_slice(bytes));
            } else {
                dropped += 1;
            }
        }
        drop(packet);
    }

    Ok((batch, dropped))
}

enum OutboundPacketOutcome {
    Sent,
    BufferOverflow,
}

#[derive(Debug, PartialEq, Eq)]
enum OutboundBatchError<E> {
    PacketTooLarge(std::num::TryFromIntError),
    Send(E),
}

fn drain_ready_batch<T>(
    batch: &mut Vec<T>,
    first: T,
    mut try_next: impl FnMut() -> Option<T>,
    limit: usize,
) {
    batch.clear();
    let limit = limit.max(1);
    batch.push(first);
    while batch.len() < limit {
        let Some(next) = try_next() else {
            break;
        };
        batch.push(next);
    }
}

fn write_outbound_batch<I, E, W, D>(
    packets: I,
    mut write_packet: W,
    mut record_drops: D,
) -> Result<usize, OutboundBatchError<E>>
where
    I: IntoIterator<Item = Bytes>,
    W: FnMut(u16, &[u8]) -> Result<OutboundPacketOutcome, E>,
    D: FnMut(usize),
{
    let mut batch_drops = 0usize;
    for packet in packets {
        let length = match u16::try_from(packet.len()) {
            Ok(length) => length,
            Err(error) => {
                if batch_drops > 0 {
                    record_drops(batch_drops);
                }
                return Err(OutboundBatchError::PacketTooLarge(error));
            }
        };
        if length == 0 {
            continue;
        }
        match write_packet(length, &packet) {
            Ok(OutboundPacketOutcome::Sent) => {}
            Ok(OutboundPacketOutcome::BufferOverflow) => {
                batch_drops += 1;
            }
            Err(error) => {
                if batch_drops > 0 {
                    record_drops(batch_drops);
                }
                return Err(OutboundBatchError::Send(error));
            }
        }
    }
    if batch_drops > 0 {
        record_drops(batch_drops);
    }
    Ok(batch_drops)
}

fn is_ipv6_link_local(addr: Ipv6Addr) -> bool {
    (addr.segments()[0] & 0xffc0) == 0xfe80
}

/// Drops non-routable Layer-3 packets (multicast, broadcast, link-local, loopback,
/// unspecified, IGMP, and TUN subnet directed broadcasts) directly at the Wintun ring
/// before allocation, channel enqueue, or routing. Prevents Windows mDNS/LLMNR/SSDP
/// discovery traffic from looping back through Wintun or starving active UDP flows.
pub(super) fn should_drop_inbound_ip_packet(packet: &[u8], subnet_broadcasts: &[Ipv4Addr]) -> bool {
    let Some(&first) = packet.first() else {
        return true;
    };
    match first >> 4 {
        4 => {
            if packet.len() < 20 {
                return true;
            }
            if packet[9] == IPPROTO_IGMP {
                return true;
            }
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            src.is_multicast()
                || src.is_broadcast()
                || src.is_unspecified()
                || dst.is_multicast()
                || dst.is_broadcast()
                || dst.octets()[0] == 0
                || dst.is_link_local()
                || dst.is_loopback()
                || subnet_broadcasts.contains(&dst)
        }
        6 => {
            if packet.len() < 40 {
                return true;
            }
            let Ok(src_bytes): Result<[u8; 16], _> = packet[8..24].try_into() else {
                return true;
            };
            let Ok(dst_bytes): Result<[u8; 16], _> = packet[24..40].try_into() else {
                return true;
            };
            let src = Ipv6Addr::from(src_bytes);
            let dst = Ipv6Addr::from(dst_bytes);
            src.is_multicast()
                || src.is_unspecified()
                || dst.is_multicast()
                || is_ipv6_link_local(dst)
                || dst.is_unspecified()
                || dst.is_loopback()
        }
        _ => true,
    }
}

static LAST_WINTUN_LOG: Mutex<Option<String>> = Mutex::new(None);

unsafe extern "system" fn wintun_logger(
    level: i32,
    _timestamp: u64,
    message: windows_sys::core::PCWSTR,
) {
    if message.is_null() {
        return;
    }
    let mut len = 0usize;
    while len < 512 && unsafe { *message.add(len) } != 0 {
        len += 1;
    }
    let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(message, len) });
    let tag = match level {
        0 => "INFO",
        1 => "WARN",
        _ => "ERR",
    };
    super::write_service_log("wintun_dll", &format!("[{tag}] {text}"));
    if level >= 1
        && let Ok(mut guard) = LAST_WINTUN_LOG.lock()
    {
        *guard = Some(format!("[{tag}] {text}"));
    }
}

fn take_last_wintun_log() -> Option<String> {
    LAST_WINTUN_LOG.lock().ok().and_then(|mut g| g.take())
}

fn strip_verbatim_drive(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\")
        && rest.as_bytes().get(1) == Some(&b':')
    {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

pub struct PersistentAdapter {
    adapter: Arc<Adapter>,
    _lock: OwnedHandle,
}

pub fn verify(path: &Path) -> io::Result<()> {
    drop(load(path)?);
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AdapterRow {
    alias: String,
    description: String,
    guid: u128,
    luid: u64,
    oper_status: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExistingAdapter {
    alias: String,
    guid: u128,
    luid: u64,
    oper_status: i32,
}

fn guid_to_u128(guid: GUID) -> u128 {
    (u128::from(guid.data1) << 96)
        | (u128::from(guid.data2) << 80)
        | (u128::from(guid.data3) << 64)
        | u128::from(u64::from_be_bytes(guid.data4))
}

fn is_reserved_alias(alias: &str) -> bool {
    [ADAPTER_NAME, LEGACY_ADAPTER_NAME]
        .into_iter()
        .any(|reserved| alias.eq_ignore_ascii_case(reserved))
}

fn adapter_guid_state_path(journal: Option<&Path>) -> Option<PathBuf> {
    let journal = journal?;
    if !journal.is_absolute() {
        return None;
    }
    Some(journal.with_file_name(ADAPTER_GUID_FILE))
}

fn owned_adapter_guids(journal: Option<&Path>) -> Vec<u128> {
    let mut guids = vec![ADAPTER_GUID];
    if let Some(path) = adapter_guid_state_path(journal)
        && let Ok(text) = std::fs::read_to_string(&path)
        && let Ok(parsed) = u128::from_str_radix(text.trim(), 16)
        && parsed != 0
        && !guids.contains(&parsed)
    {
        guids.push(parsed);
    }
    guids
}

fn persist_adapter_guid(journal: Option<&Path>, guid: u128) {
    let Some(path) = adapter_guid_state_path(journal) else {
        return;
    };
    if guid == ADAPTER_GUID {
        let _ = std::fs::remove_file(&path);
        return;
    }
    if let Err(err) = crate::providers::write_atomic(&path, format!("{guid:032x}\n").as_bytes()) {
        super::write_service_log(
            "wintun_guid",
            &format!("failed to persist fallback adapter guid: {err}"),
        );
    }
}

fn generate_fallback_guid() -> u128 {
    loop {
        let mut raw = rand::random::<u128>();
        // Standard RFC 4122 version 4 UUID bits.
        raw = (raw & !(0xF << 76)) | (0x4 << 76);
        raw = (raw & !(0x3 << 62)) | (0x2 << 62);
        if raw != 0 && raw != ADAPTER_GUID {
            return raw;
        }
    }
}

fn enumerate_interface_rows() -> io::Result<Vec<AdapterRow>> {
    struct Table(*mut MIB_IF_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
    let mut table = std::ptr::null_mut();
    let result = unsafe { GetIfTable2(&mut table) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    if table.is_null() {
        return Err(io::Error::other("Windows returned no interface table"));
    }
    let table = Table(table);
    // GetIfTable2 owns a variable length array and guarantees NumEntries rows.
    let rows: &[MIB_IF_ROW2] = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table.0).Table).cast(),
            (*table.0).NumEntries as usize,
        )
    };
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let alias_len = row
            .Alias
            .iter()
            .position(|&part| part == 0)
            .unwrap_or(row.Alias.len());
        let desc_len = row
            .Description
            .iter()
            .position(|&part| part == 0)
            .unwrap_or(row.Description.len());
        out.push(AdapterRow {
            alias: String::from_utf16_lossy(&row.Alias[..alias_len]),
            description: String::from_utf16_lossy(&row.Description[..desc_len]),
            guid: guid_to_u128(row.InterfaceGuid),
            luid: unsafe { row.InterfaceLuid.Value },
            oper_status: row.OperStatus,
        });
    }
    Ok(out)
}

fn select_owned_adapter(
    rows: &[AdapterRow],
    owned_guids: &[u128],
) -> io::Result<Option<ExistingAdapter>> {
    let mut owned_rows: Vec<&AdapterRow> = Vec::new();
    for row in rows {
        let owned = owned_guids.contains(&row.guid);
        if is_reserved_alias(&row.alias) && !owned {
            return Err(io::Error::other("ambiguous Yokaze Wintun adapter identity"));
        }
        if owned {
            owned_rows.push(row);
        }
    }
    if owned_rows.is_empty() {
        return Ok(None);
    }
    // Prefer present & active adapters, canonical alias, and primary GUID over stale/renamed
    // Windows PnP rows left behind by an interrupted WintunCreateAdapter or abrupt service crash.
    owned_rows.sort_by_key(|row| {
        (
            row.oper_status == IF_OPER_STATUS_NOT_PRESENT,
            row.oper_status != IF_OPER_STATUS_UP,
            !is_reserved_alias(&row.alias),
            row.guid != ADAPTER_GUID,
        )
    });
    let chosen = owned_rows[0];
    Ok(Some(ExistingAdapter {
        alias: chosen.alias.clone(),
        guid: chosen.guid,
        luid: chosen.luid,
        oper_status: chosen.oper_status,
    }))
}

fn existing_adapter(owned_guids: &[u128]) -> io::Result<Option<ExistingAdapter>> {
    let rows = enumerate_interface_rows()?;
    let chosen = select_owned_adapter(&rows, owned_guids)?;
    if let Some(found) = &chosen
        && (!found.alias.eq_ignore_ascii_case(ADAPTER_NAME)
            || found.oper_status == IF_OPER_STATUS_NOT_PRESENT)
    {
        let owned_count = rows
            .iter()
            .filter(|row| owned_guids.contains(&row.guid))
            .count();
        super::write_service_log(
            "wintun_scan",
            &format!(
                "owned_rows={owned_count} chosen_alias={:?} oper={} luid={} guid={:032x}",
                found.alias, found.oper_status, found.luid, found.guid
            ),
        );
    }
    Ok(chosen)
}

pub fn existing_luid(journal: Option<&Path>) -> io::Result<Option<u64>> {
    let owned_guids = owned_adapter_guids(journal);
    Ok(existing_adapter(&owned_guids)?.map(|found| found.luid))
}

fn select_lease_adapter(
    rows: &[AdapterRow],
    owned_guids: &[u128],
    luid: u64,
) -> io::Result<Option<u64>> {
    let mut exact = None;
    let mut another_owned = false;
    for row in rows {
        let owned = owned_guids.contains(&row.guid);
        if is_reserved_alias(&row.alias) && !owned {
            return Err(io::Error::other("ambiguous Yokaze Wintun adapter identity"));
        }
        if row.luid == luid {
            if !owned || exact.is_some() || row.oper_status == IF_OPER_STATUS_NOT_PRESENT {
                return Err(io::Error::other(
                    "cannot confirm the exact Wintun lease adapter",
                ));
            }
            exact = Some(row.luid);
        } else if owned {
            another_owned = true;
        }
    }
    if exact.is_none() && another_owned {
        return Err(io::Error::other(
            "a different Yokaze adapter owns the current interface",
        ));
    }
    Ok(exact)
}

/// Lease cleanup is tied to the journal LUID, not to the adapter preferred
/// for opening a new tunnel. This only inspects Windows and protected metadata.
pub(super) fn exact_recovery_luid(journal: &Path, luid: u64) -> io::Result<Option<u64>> {
    let mut guids = vec![ADAPTER_GUID];
    let path = adapter_guid_state_path(Some(journal))
        .ok_or_else(|| io::Error::other("Wintun lease path must be absolute"))?;
    match super::read_text(&path, 64) {
        Ok(text) => {
            let guid = u128::from_str_radix(text.trim(), 16).map_err(io::Error::other)?;
            if guid == 0 {
                return Err(io::Error::other("invalid stored Wintun adapter identity"));
            }
            if guid != ADAPTER_GUID {
                guids.push(guid);
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    if let Some(exact) = select_lease_adapter(&enumerate_interface_rows()?, &guids, luid)? {
        return Ok(Some(exact));
    }
    let mut row = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };
    match unsafe { GetIfEntry2(&mut row) } {
        ERROR_FILE_NOT_FOUND => Ok(None),
        0 => Err(io::Error::other("Wintun lease interface is still live")),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

pub(super) fn is_official_package(bytes: &[u8]) -> bool {
    bytes.len() <= 4 * 1024 * 1024 && format!("{:x}", Sha256::digest(bytes)) == DLL_SHA256
}

fn load(path: &Path) -> io::Result<Wintun> {
    if !path.is_absolute() {
        return Err(io::Error::other("Wintun requires an absolute package path"));
    }
    let path = path.canonicalize()?;
    // Keep an open read handle without delete or write sharing through the load.
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)?;
    let mut data = Vec::new();
    (&mut file).take(4 * 1024 * 1024).read_to_end(&mut data)?;
    if !is_official_package(&data) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected the official Wintun 0.14.1 AMD64 DLL",
        ));
    }
    let load_path = strip_verbatim_drive(&path);
    // SAFETY: The absolute path is pinned by a hash of the official signed file.
    let loaded = unsafe { wintun_bindings::load_from_path(&load_path) }.map_err(|err| {
        super::write_service_log("wintun_load", &format!("load_from_path failed: {err}"));
        io::Error::other(format!("Wintun load_from_path failed: {err}"))
    })?;
    drop(file);
    wintun_bindings::set_logger(&loaded, Some(wintun_logger));
    Ok(loaded)
}

pub(super) fn acquire_management_lock() -> io::Result<OwnedHandle> {
    // Legacy releases use this same lock when opening the owned adapter.
    let name: Vec<_> = "Global\\Nexus-Wintun-58abdb6d37474ba0"
        .encode_utf16()
        .chain([0])
        .collect();
    let raw = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    let result = unsafe { GetLastError() };
    if raw.is_null() {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let lock = unsafe { OwnedHandle::from_raw_handle(raw) };
    if result == ERROR_ALREADY_EXISTS {
        return Err(io::Error::other(
            "Yokaze adapter is already managed by another process",
        ));
    }
    Ok(lock)
}

impl PersistentAdapter {
    pub fn open_or_create(path: &Path, journal: Option<&Path>) -> io::Result<Self> {
        let lock = acquire_management_lock()?;
        let owned_guids = owned_adapter_guids(journal);
        let has_journal = journal.map(Path::try_exists).transpose()?.unwrap_or(false);
        let existing = existing_adapter(&owned_guids)?;
        if existing.is_none() && has_journal {
            return Err(io::Error::other("the journal's Wintun adapter is missing"));
        }
        let library = load(path)?;
        let _ = take_last_wintun_log();

        let mut expected_guid = ADAPTER_GUID;
        let mut opened_adapter = None;
        if let Some(found) = &existing
            && !found.alias.is_empty()
        {
            match Adapter::open(&library, &found.alias) {
                Ok(adapter) => {
                    expected_guid = found.guid;
                    opened_adapter = Some(adapter);
                }
                Err(open_err) => {
                    let detail = take_last_wintun_log().unwrap_or_default();
                    super::write_service_log(
                        "wintun_open",
                        &format!(
                            "open({:?}) failed ({open_err}) oper={} has_journal={has_journal} {detail}; retrying create",
                            found.alias, found.oper_status
                        ),
                    );
                }
            }
        }

        let adapter = if let Some(adapter) = opened_adapter {
            adapter
        } else {
            let _ = take_last_wintun_log();
            match Adapter::create(&library, ADAPTER_NAME, "Yokaze", Some(ADAPTER_GUID)) {
                Ok(adapter) => {
                    expected_guid = ADAPTER_GUID;
                    adapter
                }
                Err(first_err) if !has_journal => {
                    let first_detail = take_last_wintun_log().unwrap_or_default();
                    super::write_service_log(
                        "wintun_create_retry",
                        &format!(
                            "primary create failed ({first_err} {first_detail}); resetting wintun driver and retrying"
                        ),
                    );
                    let deleted = unsafe { library.WintunDeleteDriver() };
                    super::write_service_log(
                        "wintun_create_retry",
                        &format!("WintunDeleteDriver returned {deleted}; waiting 500ms"),
                    );
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    let _ = take_last_wintun_log();
                    match Adapter::create(&library, ADAPTER_NAME, "Yokaze", Some(ADAPTER_GUID)) {
                        Ok(adapter) => {
                            expected_guid = ADAPTER_GUID;
                            adapter
                        }
                        Err(second_err) => {
                            let second_detail = take_last_wintun_log().unwrap_or_default();
                            let fallback_guid = generate_fallback_guid();
                            super::write_service_log(
                                "wintun_create_fallback",
                                &format!(
                                    "primary create retry failed ({second_err} {second_detail}); creating with fresh Yokaze guid={fallback_guid:032x}"
                                ),
                            );
                            let _ = take_last_wintun_log();
                            let adapter = Adapter::create(
                                &library,
                                ADAPTER_NAME,
                                "Yokaze",
                                Some(fallback_guid),
                            )
                            .map_err(|err| {
                                let detail = take_last_wintun_log().unwrap_or_default();
                                io::Error::other(format!(
                                    "Wintun adapter init failed: {err} {detail}"
                                ))
                            })?;
                            expected_guid = fallback_guid;
                            adapter
                        }
                    }
                }
                Err(err) => {
                    let detail = take_last_wintun_log().unwrap_or_default();
                    return Err(io::Error::other(format!(
                        "Wintun adapter init failed: {err} {detail}"
                    )));
                }
            }
        };

        // Re-assert our logger after Adapter::open/create because wintun-bindings
        // calls set_default_logger_if_unset once on first adapter initialization.
        wintun_bindings::set_logger(&library, Some(wintun_logger));
        let actual_guid = adapter.get_guid();
        if actual_guid != expected_guid && !owned_guids.contains(&actual_guid) {
            return Err(io::Error::other(
                "found an adapter with a Yokaze alias and a different identity",
            ));
        }
        persist_adapter_guid(journal, actual_guid);
        let luid = unsafe { adapter.get_luid().Value };
        super::write_service_log(
            "wintun_ready",
            &format!("luid={luid} guid={actual_guid:032x}"),
        );
        Ok(Self {
            adapter,
            _lock: lock,
        })
    }

    pub fn luid(&self) -> u64 {
        unsafe { self.adapter.get_luid().Value }
    }
}

pub(super) enum Endpoint {
    Core(Arc<TunEndpoint>),
    Awg(Box<super::awg::Peer>),
}

pub struct PacketBridge {
    session: Arc<Session>,
    read: JoinHandle<io::Result<()>>,
    ingest: JoinHandle<()>,
    write: JoinHandle<io::Result<()>>,
    failure: Arc<Mutex<Option<String>>>,
}

struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl PacketBridge {
    pub fn start(
        adapter: &PersistentAdapter,
        endpoint: Endpoint,
        subnet_broadcasts: Vec<Ipv4Addr>,
    ) -> io::Result<Self> {
        let mut session = None;
        let mut last_err = None;
        for capacity in RING_CAPACITIES {
            let _ = take_last_wintun_log();
            match adapter.adapter.start_session(capacity) {
                Ok(s) => {
                    super::write_service_log(
                        "wintun_session",
                        &format!("started ring_capacity={capacity}"),
                    );
                    session = Some(s);
                    break;
                }
                Err(err) => {
                    let detail = take_last_wintun_log().unwrap_or_default();
                    super::write_service_log(
                        "wintun_session",
                        &format!("start_session({capacity}) failed: {err} {detail}"),
                    );
                    last_err = Some(format!(
                        "Wintun start_session({capacity}) failed: {err} {detail}"
                    ));
                }
            }
        }
        let session = session.ok_or_else(|| {
            io::Error::other(last_err.unwrap_or_else(|| "Wintun start_session failed".into()))
        })?;
        let failure: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let record_failure = |slot: &Arc<Mutex<Option<String>>>, msg: String| {
            if let Ok(mut guard) = slot.lock()
                && guard.is_none()
            {
                *guard = Some(msg);
            }
        };
        let (sender, mut receiver) = mpsc::channel::<Vec<Bytes>>(INBOUND_BATCH_QUEUE);
        let input = session.clone();
        let read_fail = failure.clone();
        let read = tokio::task::spawn_blocking(move || {
            let mut slab = PacketSlab::new(INBOUND_SLAB_CAPACITY);
            loop {
                let packet = match input.receive_blocking() {
                    Ok(packet) => packet,
                    Err(wintun_bindings::Error::ShuttingDown) => return Ok(()),
                    Err(error) => {
                        record_failure(&read_fail, format!("read receive_blocking: {error}"));
                        return Err(error.into());
                    }
                };
                let (batch, _dropped) = match collect_inbound_batch(
                    packet,
                    || input.try_receive(),
                    |packet| packet.bytes(),
                    &subnet_broadcasts,
                    &mut slab,
                    INBOUND_BATCH_LIMIT,
                    INBOUND_DROP_BURST_LIMIT,
                ) {
                    Ok(result) => result,
                    Err(wintun_bindings::Error::ShuttingDown) => return Ok(()),
                    Err(error) => {
                        record_failure(&read_fail, format!("read try_receive: {error}"));
                        return Err(error.into());
                    }
                };
                if batch.is_empty() {
                    continue;
                }
                if sender.blocking_send(batch).is_err() {
                    record_failure(&read_fail, "read channel closed".into());
                    return Ok(());
                }
            }
        });
        let ingest_fail = failure.clone();
        let (ingest, endpoint, awg_rx) = match endpoint {
            Endpoint::Core(endpoint) => {
                let input = endpoint.clone();
                let ingest = tokio::spawn(async move {
                    while let Some(batch) = receiver.recv().await {
                        for packet in batch {
                            match input.push_inbound(packet).await {
                                Ok(())
                                | Err(TunError::QueueFull | TunError::PacketTooLarge { .. }) => {}
                                Err(TunError::QueueClosed) => {
                                    record_failure(
                                        &ingest_fail,
                                        "core tun push_inbound closed".into(),
                                    );
                                    return;
                                }
                            }
                        }
                    }
                    record_failure(&ingest_fail, "ingest receiver closed".into());
                });
                (ingest, Some(endpoint), None)
            }
            Endpoint::Awg(peer) => {
                let (awg_in_tx, awg_in_rx) = mpsc::channel::<Bytes>(PACKET_QUEUE);
                let (tx, rx) = mpsc::channel(PACKET_QUEUE);
                let mut peer_task = AbortOnDrop(tokio::spawn(peer.run(awg_in_rx, tx)));
                let ingest = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = &mut peer_task.0 => {
                                record_failure(&ingest_fail, "awg peer task exited".into());
                                break;
                            }
                            batch = receiver.recv() => {
                                let Some(batch) = batch else {
                                    record_failure(&ingest_fail, "awg ingest receiver closed".into());
                                    break;
                                };
                                for packet in batch {
                                    match awg_in_tx.try_send(packet) {
                                        Ok(()) => {}
                                        Err(mpsc::error::TrySendError::Full(packet)) => {
                                            if awg_in_tx.send(packet).await.is_err() {
                                                record_failure(&ingest_fail, "awg_in_tx closed".into());
                                                return;
                                            }
                                        }
                                        Err(mpsc::error::TrySendError::Closed(_)) => {
                                            record_failure(&ingest_fail, "awg_in_tx closed".into());
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                });
                (ingest, None, Some(rx))
            }
        };
        let output = session.clone();
        let write_fail = failure.clone();
        let write = tokio::spawn(async move {
            let write_batch = |packets: std::vec::Drain<'_, Bytes>| -> io::Result<()> {
                let result = write_outbound_batch(
                    packets,
                    |length, packet| match output.allocate_send_packet(length) {
                        Ok(mut writable) => {
                            writable.bytes_mut().copy_from_slice(packet);
                            output.send_packet(writable);
                            Ok(OutboundPacketOutcome::Sent)
                        }
                        Err(wintun_bindings::Error::Io(error))
                            if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) =>
                        {
                            Ok(OutboundPacketOutcome::BufferOverflow)
                        }
                        Err(error) => Err(error),
                    },
                    |drops| {
                        if let Some(endpoint) = &endpoint {
                            endpoint.record_tun_fd_outbound_drops(drops);
                        }
                    },
                );
                match result {
                    Ok(_) => Ok(()),
                    Err(OutboundBatchError::PacketTooLarge(error)) => {
                        record_failure(&write_fail, format!("outbound packet too large: {error}"));
                        Err(io::Error::other(error))
                    }
                    Err(OutboundBatchError::Send(error)) => {
                        record_failure(&write_fail, format!("allocate_send_packet: {error}"));
                        Err(error.into())
                    }
                }
            };
            if let Some(endpoint) = &endpoint {
                loop {
                    let Ok(mut batch) = endpoint.poll_outbound_batch(OUTBOUND_BATCH_LIMIT).await
                    else {
                        record_failure(&write_fail, "core tun poll_outbound closed".into());
                        break;
                    };
                    write_batch(batch.drain(..))?;
                }
            } else if let Some(mut rx) = awg_rx {
                let mut awg_batch = Vec::with_capacity(OUTBOUND_BATCH_LIMIT);
                loop {
                    let Some(first) = rx.recv().await else {
                        record_failure(&write_fail, "awg_rx closed".into());
                        break;
                    };
                    drain_ready_batch(
                        &mut awg_batch,
                        first,
                        || rx.try_recv().ok(),
                        OUTBOUND_BATCH_LIMIT,
                    );
                    write_batch(awg_batch.drain(..))?;
                }
            }
            Ok(())
        });
        Ok(Self {
            session,
            read,
            ingest,
            write,
            failure,
        })
    }

    pub fn failed(&self) -> bool {
        self.read.is_finished() || self.write.is_finished() || self.ingest.is_finished()
    }

    pub fn failure_reason(&self) -> Option<String> {
        self.failure.lock().ok().and_then(|g| g.clone())
    }

    pub async fn stop(mut self) -> io::Result<()> {
        self.ingest.abort();
        self.write.abort();
        let result = self.session.shutdown().map_err(io::Error::from);
        let _ = (&mut self.ingest).await;
        let _ = (&mut self.write).await;
        let read = (&mut self.read).await.map_err(io::Error::other)?;
        result.and(read)
    }
}

impl Drop for PacketBridge {
    fn drop(&mut self) {
        self.ingest.abort();
        self.write.abort();
        let _ = self.session.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_selects_exact_identity_instead_of_preferred_live_adapter() {
        let original = row("Yokaze Wintun", ADAPTER_GUID, 11, 2);
        let newer = row("Nexus Wintun", 123, 22, IF_OPER_STATUS_UP);
        assert_eq!(
            select_lease_adapter(&[original, newer], &[ADAPTER_GUID, 123], 11).unwrap(),
            Some(11)
        );
        let newer = row("Yokaze Wintun", 123, 22, IF_OPER_STATUS_UP);
        assert!(select_lease_adapter(&[newer], &[ADAPTER_GUID, 123], 11).is_err());
        let reused = row("Ethernet", 123, 11, IF_OPER_STATUS_UP);
        assert!(select_lease_adapter(&[reused], &[ADAPTER_GUID], 11).is_err());
        let ghost = row(
            "Yokaze Wintun",
            ADAPTER_GUID,
            11,
            IF_OPER_STATUS_NOT_PRESENT,
        );
        assert!(select_lease_adapter(&[ghost], &[ADAPTER_GUID], 11).is_err());
        let unrelated = row("Ethernet", 123, 19, IF_OPER_STATUS_UP);
        assert_eq!(
            select_lease_adapter(&[unrelated], &[ADAPTER_GUID], 11).unwrap(),
            None
        );
    }

    fn row(alias: &str, guid: u128, luid: u64, oper_status: i32) -> AdapterRow {
        AdapterRow {
            alias: alias.to_owned(),
            description: "Yokaze Tunnel".to_owned(),
            guid,
            luid,
            oper_status,
        }
    }

    #[test]
    fn guid_u128_round_trips_exact_layout() {
        let windows = GUID::from_u128(ADAPTER_GUID);
        assert_eq!(guid_to_u128(windows), ADAPTER_GUID);
    }

    #[test]
    fn accepts_owned_adapter_with_windows_renamed_alias() {
        let rows = vec![row("Подключение по локальной сети* 2", ADAPTER_GUID, 42, 2)];
        let found = select_owned_adapter(&rows, &[ADAPTER_GUID])
            .expect("owned GUID must not hard-fail on renamed alias")
            .expect("owned row should be returned");
        assert_eq!(found.alias, "Подключение по локальной сети* 2");
        assert_eq!(found.luid, 42);
    }

    #[test]
    fn prefers_active_canonical_row_over_stale_ghost_row() {
        let fallback = 0x11223344_5566_4777_8899_aabbccddeeff;
        let rows = vec![
            row(
                "Yokaze Wintun 2",
                ADAPTER_GUID,
                10,
                IF_OPER_STATUS_NOT_PRESENT,
            ),
            row("Yokaze Wintun", fallback, 20, IF_OPER_STATUS_UP),
        ];
        let found = select_owned_adapter(&rows, &[ADAPTER_GUID, fallback])
            .unwrap()
            .unwrap();
        assert_eq!(found.luid, 20);
        assert_eq!(found.guid, fallback);
    }

    #[test]
    fn rejects_foreign_adapter_with_reserved_yokaze_alias() {
        let foreign = 0xdeadbeef_0000_4000_8000_000000000001;
        let rows = vec![row("Yokaze Wintun", foreign, 99, IF_OPER_STATUS_UP)];
        let err = select_owned_adapter(&rows, &[ADAPTER_GUID]).unwrap_err();
        assert!(err.to_string().contains("ambiguous"));
    }

    fn ipv4_packet(proto: u8, src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[3] = 20;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt
    }

    fn ipv6_packet(next_hdr: u8, src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        pkt[6] = next_hdr;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt
    }

    #[test]
    fn inbound_filter_drops_multicast_broadcast_link_local_loopback_and_igmp() {
        let tun_src = Ipv4Addr::new(198, 19, 254, 2);
        let broadcasts = [Ipv4Addr::new(198, 19, 254, 3)];
        let v6_src: Ipv6Addr = "fd32:4::2".parse().unwrap();

        // Must drop: Windows discovery & non-routable traffic.
        for pkt in [
            ipv4_packet(17, tun_src, Ipv4Addr::new(224, 0, 0, 251)), // mDNS
            ipv4_packet(17, tun_src, Ipv4Addr::new(224, 0, 0, 252)), // LLMNR
            ipv4_packet(17, tun_src, Ipv4Addr::new(239, 255, 255, 250)), // SSDP
            ipv4_packet(17, tun_src, Ipv4Addr::BROADCAST),           // 255.255.255.255
            ipv4_packet(17, tun_src, Ipv4Addr::new(198, 19, 254, 3)), // TUN subnet broadcast
            ipv4_packet(17, tun_src, Ipv4Addr::new(169, 254, 1, 1)), // IPv4 link-local
            ipv4_packet(17, tun_src, Ipv4Addr::new(127, 255, 255, 255)), // Loopback broadcast
            ipv4_packet(17, tun_src, Ipv4Addr::UNSPECIFIED),         // 0.0.0.0
            ipv4_packet(2, tun_src, Ipv4Addr::new(1, 1, 1, 1)),      // IGMP
            ipv6_packet(17, v6_src, "ff02::1:3".parse().unwrap()),   // IPv6 LLMNR
            ipv6_packet(58, v6_src, "ff02::2".parse().unwrap()),     // ICMPv6 RS
            ipv6_packet(17, v6_src, "fe80::1".parse().unwrap()),     // IPv6 link-local
            ipv6_packet(17, v6_src, Ipv6Addr::LOCALHOST),            // ::1
            ipv6_packet(17, v6_src, Ipv6Addr::UNSPECIFIED),          // ::
            vec![],                                                  // empty
            vec![0x45; 12],                                          // truncated IPv4
        ] {
            assert!(should_drop_inbound_ip_packet(&pkt, &broadcasts));
        }

        // Must allow: real unicast TCP/UDP and TUN DNS gateway.
        for pkt in [
            ipv4_packet(17, tun_src, Ipv4Addr::new(104, 29, 144, 34)), // Discord voice UDP
            ipv4_packet(6, tun_src, Ipv4Addr::new(162, 159, 136, 234)), // Discord gateway TCP
            ipv4_packet(17, tun_src, Ipv4Addr::new(198, 19, 254, 1)),  // TUN DNS
            ipv4_packet(17, tun_src, Ipv4Addr::new(198, 18, 0, 42)),   // Fake-IP
            ipv6_packet(6, v6_src, "2606:4700:4700::1111".parse().unwrap()),
            ipv6_packet(17, v6_src, "fd32:4::1".parse().unwrap()),
        ] {
            assert!(!should_drop_inbound_ip_packet(&pkt, &broadcasts));
        }
    }

    #[test]
    fn packet_slab_shares_backing_rolls_over_and_handles_oversized_and_empty_packets() {
        let mut slab = PacketSlab::new(256);

        // Normal packets carve contiguous zero-copy slices from the same backing slab.
        let p1 = slab.copy_from_slice(&[0x11; 100]);
        let p2 = slab.copy_from_slice(&[0x22; 100]);
        assert_eq!(p1.as_ref(), &[0x11; 100]);
        assert_eq!(p2.as_ref(), &[0x22; 100]);
        assert_eq!(
            p2.as_ptr() as usize,
            p1.as_ptr() as usize + p1.len(),
            "consecutive packets that fit must share one slab allocation"
        );
        assert_eq!(slab.remaining_capacity(), 56);

        // Empty packet returns empty Bytes without consuming or rolling the slab.
        let empty = slab.copy_from_slice(&[]);
        assert!(empty.is_empty());
        assert_eq!(slab.remaining_capacity(), 56);

        // Packet exceeding remaining capacity rolls over to a fresh slab while preserving p1/p2.
        let p3 = slab.copy_from_slice(&[0x33; 80]);
        assert_eq!(p3.as_ref(), &[0x33; 80]);
        assert_ne!(p3.as_ptr() as usize, p2.as_ptr() as usize + p2.len());
        assert_eq!(slab.remaining_capacity(), 256 - 80);
        assert_eq!(p1.as_ref(), &[0x11; 100]);
        assert_eq!(p2.as_ref(), &[0x22; 100]);

        // Oversized packet (> slab_capacity) allocates exact size without retaining a giant slab.
        let big = vec![0x44; 400];
        let p_big = slab.copy_from_slice(&big);
        assert_eq!(p_big.as_ref(), big.as_slice());
        assert_eq!(slab.remaining_capacity(), 0);

        // Subsequent normal packet resumes with a standard-sized slab.
        let p4 = slab.copy_from_slice(&[0x55; 32]);
        assert_eq!(p4.as_ref(), &[0x55; 32]);
        assert_eq!(slab.remaining_capacity(), 256 - 32);
    }

    #[test]
    fn inbound_batch_collector_accounts_drops_without_consuming_slab_and_enforces_limits() {
        let tun_src = Ipv4Addr::new(198, 19, 254, 2);
        let broadcasts = [Ipv4Addr::new(198, 19, 254, 3)];
        let valid = ipv4_packet(17, tun_src, Ipv4Addr::new(104, 29, 144, 34));
        let mdns = ipv4_packet(17, tun_src, Ipv4Addr::new(224, 0, 0, 251));
        let bcast = ipv4_packet(17, tun_src, Ipv4Addr::new(198, 19, 254, 3));

        // Mixed stream: dropped packets increment drop count and consume zero slab bytes.
        let mut slab = PacketSlab::new(INBOUND_SLAB_CAPACITY);
        let cap_before = slab.remaining_capacity();
        let mut queued = std::collections::VecDeque::from([
            mdns.clone(),
            valid.clone(),
            bcast.clone(),
            valid.clone(),
        ]);
        let (batch, dropped) = collect_inbound_batch::<Vec<u8>, (), _, _>(
            valid.clone(),
            || Ok(queued.pop_front()),
            |pkt| pkt.as_slice(),
            &broadcasts,
            &mut slab,
            INBOUND_BATCH_LIMIT,
            INBOUND_DROP_BURST_LIMIT,
        )
        .unwrap();
        assert_eq!(batch.len(), 3);
        assert_eq!(dropped, 2);
        assert_eq!(cap_before - slab.remaining_capacity(), 3 * valid.len());
        assert_eq!(
            batch[1].as_ptr() as usize,
            batch[0].as_ptr() as usize + batch[0].len()
        );
        assert_eq!(
            batch[2].as_ptr() as usize,
            batch[1].as_ptr() as usize + batch[1].len()
        );

        // Batch limit stops draining accepted packets at batch_limit.
        let mut more_valid = std::collections::VecDeque::from(vec![valid.clone(); 10]);
        let (batch, dropped) = collect_inbound_batch::<Vec<u8>, (), _, _>(
            valid.clone(),
            || Ok(more_valid.pop_front()),
            |pkt| pkt.as_slice(),
            &broadcasts,
            &mut slab,
            4,
            10,
        )
        .unwrap();
        assert_eq!(batch.len(), 4);
        assert_eq!(dropped, 0);
        assert_eq!(more_valid.len(), 7);

        // Drop burst limit bounds continuous non-routable flood and allocates nothing from slab.
        let cap_before_flood = slab.remaining_capacity();
        let mut flood = std::collections::VecDeque::from(vec![mdns.clone(); 10]);
        let (batch, dropped) = collect_inbound_batch::<Vec<u8>, (), _, _>(
            mdns,
            || Ok(flood.pop_front()),
            |pkt| pkt.as_slice(),
            &broadcasts,
            &mut slab,
            4,
            5,
        )
        .unwrap();
        assert!(batch.is_empty());
        assert_eq!(dropped, 5);
        assert_eq!(slab.remaining_capacity(), cap_before_flood);
        assert_eq!(flood.len(), 6);
    }

    #[test]
    fn drain_ready_batch_reuses_buffer_and_enforces_limit() {
        let mut batch = Vec::with_capacity(4);
        let base_ptr = batch.as_ptr();
        let base_cap = batch.capacity();

        let mut queued = std::collections::VecDeque::from([
            Bytes::from_static(b"p2"),
            Bytes::from_static(b"p3"),
        ]);
        drain_ready_batch(
            &mut batch,
            Bytes::from_static(b"p1"),
            || queued.pop_front(),
            4,
        );
        assert_eq!(
            batch,
            vec![
                Bytes::from_static(b"p1"),
                Bytes::from_static(b"p2"),
                Bytes::from_static(b"p3"),
            ]
        );
        assert_eq!(batch.as_ptr(), base_ptr);
        assert_eq!(batch.capacity(), base_cap);

        // Refilling clears previous contents, reuses the same allocation, and caps at limit.
        let mut burst = std::collections::VecDeque::from([
            Bytes::from_static(b"b2"),
            Bytes::from_static(b"b3"),
            Bytes::from_static(b"b4"),
            Bytes::from_static(b"b5"),
            Bytes::from_static(b"b6"),
        ]);
        drain_ready_batch(
            &mut batch,
            Bytes::from_static(b"b1"),
            || burst.pop_front(),
            4,
        );
        assert_eq!(
            batch,
            vec![
                Bytes::from_static(b"b1"),
                Bytes::from_static(b"b2"),
                Bytes::from_static(b"b3"),
                Bytes::from_static(b"b4"),
            ]
        );
        assert_eq!(batch.as_ptr(), base_ptr);
        assert_eq!(batch.capacity(), base_cap);
        assert_eq!(
            burst.into_iter().collect::<Vec<_>>(),
            vec![Bytes::from_static(b"b5"), Bytes::from_static(b"b6")]
        );

        // Draining after send keeps backing allocation intact for subsequent iterations.
        let consumed: Vec<Bytes> = batch.drain(..).collect();
        assert_eq!(consumed.len(), 4);
        assert!(batch.is_empty());
        let mut tail = std::collections::VecDeque::from([Bytes::from_static(b"b6")]);
        drain_ready_batch(
            &mut batch,
            Bytes::from_static(b"b5"),
            || tail.pop_front(),
            4,
        );
        assert_eq!(
            batch,
            vec![Bytes::from_static(b"b5"), Bytes::from_static(b"b6")]
        );
        assert_eq!(batch.as_ptr(), base_ptr);
        assert_eq!(batch.capacity(), base_cap);
    }

    #[test]
    fn write_outbound_batch_coalesces_buffer_overflow_drops_and_skips_empty() {
        let mut sent = Vec::new();
        let mut drop_flushes = Vec::new();
        let packets = vec![
            Bytes::new(),
            Bytes::from_static(b"ok1"),
            Bytes::from_static(b"drop"),
            Bytes::from_static(b"drop"),
            Bytes::from_static(b"ok2"),
            Bytes::new(),
            Bytes::from_static(b"drop"),
        ];
        let drops = write_outbound_batch::<_, &'static str, _, _>(
            packets,
            |len, data| {
                assert_eq!(len as usize, data.len());
                if data == b"drop" {
                    Ok(OutboundPacketOutcome::BufferOverflow)
                } else {
                    sent.push(data.to_vec());
                    Ok(OutboundPacketOutcome::Sent)
                }
            },
            |count| drop_flushes.push(count),
        )
        .unwrap();
        assert_eq!(drops, 3);
        assert_eq!(drop_flushes, vec![3]);
        assert_eq!(sent, vec![b"ok1".to_vec(), b"ok2".to_vec()]);

        // Zero drops must not invoke the drop recorder at all.
        let mut zero_drop_flushes = Vec::new();
        let zero = write_outbound_batch::<_, &'static str, _, _>(
            vec![Bytes::from_static(b"clean")],
            |_, _| Ok(OutboundPacketOutcome::Sent),
            |count| zero_drop_flushes.push(count),
        )
        .unwrap();
        assert_eq!(zero, 0);
        assert!(zero_drop_flushes.is_empty());

        // Mid-batch send error still flushes accumulated drops once before returning Err.
        let mut err_drop_flushes = Vec::new();
        let err = write_outbound_batch(
            vec![
                Bytes::from_static(b"drop"),
                Bytes::from_static(b"drop"),
                Bytes::from_static(b"fatal"),
                Bytes::from_static(b"drop"),
            ],
            |_, data| match data {
                b"drop" => Ok(OutboundPacketOutcome::BufferOverflow),
                b"fatal" => Err("ring failure"),
                _ => Ok(OutboundPacketOutcome::Sent),
            },
            |count| err_drop_flushes.push(count),
        )
        .unwrap_err();
        assert_eq!(err, OutboundBatchError::Send("ring failure"));
        assert_eq!(err_drop_flushes, vec![2]);

        // Oversized packet (> u16::MAX) flushes accumulated drops once before returning PacketTooLarge.
        let mut large_drop_flushes = Vec::new();
        let oversized = Bytes::from(vec![0u8; usize::from(u16::MAX) + 1]);
        let err = write_outbound_batch::<_, &'static str, _, _>(
            vec![Bytes::from_static(b"drop"), oversized],
            |_, _| Ok(OutboundPacketOutcome::BufferOverflow),
            |count| large_drop_flushes.push(count),
        )
        .unwrap_err();
        assert!(matches!(err, OutboundBatchError::PacketTooLarge(_)));
        assert_eq!(large_drop_flushes, vec![1]);
    }
}
