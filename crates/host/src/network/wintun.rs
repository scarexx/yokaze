use std::{
    fs::OpenOptions,
    io::{self, Read},
    os::windows::{
        fs::OpenOptionsExt,
        io::{FromRawHandle, OwnedHandle},
    },
    path::Path,
    sync::Arc,
};

use bytes::Bytes;
use sha2::{Digest, Sha256};
use tokio::{sync::mpsc, task::JoinHandle};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_BUFFER_OVERFLOW, GetLastError},
    NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_ROW2, MIB_IF_TABLE2},
    Storage::FileSystem::FILE_SHARE_READ,
    System::Threading::CreateMutexW,
};
use windows_sys::core::GUID;
use wintun_bindings::{Adapter, Session, Wintun};
use xray_tun::TunEndpoint;

const ADAPTER_NAME: &str = "Yokaze Wintun";
const LEGACY_ADAPTER_NAME: &str = "Nexus Wintun";
const ADAPTER_GUID: u128 = 0x58abdb6d_3747_4ba0_a4e5_20b763e05791;
const DLL_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
const RING_CAPACITY: u32 = 4 * 1024 * 1024;
const PACKET_QUEUE: usize = 256;

pub struct PersistentAdapter {
    adapter: Arc<Adapter>,
    _lock: OwnedHandle,
}

pub fn verify(path: &Path) -> io::Result<()> {
    drop(load(path)?);
    Ok(())
}

fn existing_adapter() -> io::Result<Option<(&'static str, u64)>> {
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
    let table = Table(table);
    // GetIfTable2 owns a variable length array and guarantees NumEntries rows.
    let rows: &[MIB_IF_ROW2] = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table.0).Table).cast(),
            (*table.0).NumEntries as usize,
        )
    };
    let expected = GUID::from_u128(ADAPTER_GUID);
    let mut existing = None;
    for row in rows {
        let name_len = row
            .Alias
            .iter()
            .position(|&part| part == 0)
            .unwrap_or(row.Alias.len());
        let name = String::from_utf16_lossy(&row.Alias[..name_len]);
        let guid = row.InterfaceGuid;
        let owned = (guid.data1, guid.data2, guid.data3, guid.data4)
            == (
                expected.data1,
                expected.data2,
                expected.data3,
                expected.data4,
            );
        if let Some(alias) = [ADAPTER_NAME, LEGACY_ADAPTER_NAME]
            .into_iter()
            .find(|alias| name.eq_ignore_ascii_case(alias))
        {
            if !owned || existing.is_some() {
                return Err(io::Error::other("ambiguous Yokaze Wintun adapter identity"));
            }
            existing = Some((alias, unsafe { row.InterfaceLuid.Value }));
        } else if owned {
            return Err(io::Error::other(
                "Yokaze Wintun identity has an unexpected interface alias",
            ));
        }
    }
    Ok(existing)
}

pub fn existing_luid() -> io::Result<Option<u64>> {
    Ok(existing_adapter()?.map(|(_, luid)| luid))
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
    if format!("{:x}", Sha256::digest(&data)) != DLL_SHA256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected the official Wintun 0.14.1 AMD64 DLL",
        ));
    }
    // SAFETY: The absolute path is pinned by a hash of the official signed file.
    let loaded = unsafe { wintun_bindings::load_from_path(&path) }.map_err(io::Error::from)?;
    drop(file);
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
        let existing = existing_adapter()?;
        if existing.is_none() && journal.map(Path::try_exists).transpose()?.unwrap_or(false) {
            return Err(io::Error::other("the journal's Wintun adapter is missing"));
        }
        let library = load(path)?;
        let adapter = match existing {
            Some((alias, _)) => Adapter::open(&library, alias),
            None => Adapter::create(&library, ADAPTER_NAME, "Yokaze", Some(ADAPTER_GUID)),
        }
        .map_err(io::Error::from)?;
        if adapter.get_guid() != ADAPTER_GUID {
            return Err(io::Error::other(
                "found an adapter with a Yokaze alias and a different identity",
            ));
        }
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
}

impl PacketBridge {
    pub fn start(adapter: &PersistentAdapter, endpoint: Endpoint) -> io::Result<Self> {
        let session = adapter
            .adapter
            .start_session(RING_CAPACITY)
            .map_err(io::Error::from)?;
        let (sender, mut receiver) = mpsc::channel::<Bytes>(PACKET_QUEUE);
        let input = session.clone();
        let read = tokio::task::spawn_blocking(move || {
            loop {
                let packet = match input.receive_blocking() {
                    Ok(packet) => packet,
                    Err(wintun_bindings::Error::ShuttingDown) => return Ok(()),
                    Err(error) => return Err(error.into()),
                };
                let data = Bytes::copy_from_slice(packet.bytes());
                drop(packet);
                if sender.blocking_send(data).is_err() {
                    return Ok(());
                }
            }
        });
        let (ingest, endpoint, mut awg_rx) = match endpoint {
            Endpoint::Core(endpoint) => {
                let input = endpoint.clone();
                let ingest = tokio::spawn(async move {
                    while let Some(packet) = receiver.recv().await {
                        if input.push_inbound(packet).await.is_err() {
                            break;
                        }
                    }
                });
                (ingest, Some(endpoint), None)
            }
            Endpoint::Awg(peer) => {
                let (tx, rx) = mpsc::channel(PACKET_QUEUE);
                (tokio::spawn(peer.run(receiver, tx)), None, Some(rx))
            }
        };
        let output = session.clone();
        let write = tokio::spawn(async move {
            loop {
                let batch = if let Some(endpoint) = &endpoint {
                    let Ok(batch) = endpoint.poll_outbound_batch(32).await else {
                        break;
                    };
                    batch
                } else {
                    let Some(packet) = awg_rx.as_mut().unwrap().recv().await else {
                        break;
                    };
                    vec![packet]
                };
                for packet in batch {
                    let length = u16::try_from(packet.len()).map_err(io::Error::other)?;
                    if length == 0 {
                        continue;
                    }
                    match output.allocate_send_packet(length) {
                        Ok(mut writable) => {
                            writable.bytes_mut().copy_from_slice(&packet);
                            output.send_packet(writable);
                        }
                        Err(wintun_bindings::Error::Io(error))
                            if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) =>
                        {
                            if let Some(endpoint) = &endpoint {
                                endpoint.record_tun_fd_outbound_drops(1);
                            }
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            }
            Ok(())
        });
        Ok(Self {
            session,
            read,
            ingest,
            write,
        })
    }

    pub fn failed(&self) -> bool {
        self.read.is_finished() || self.write.is_finished() || self.ingest.is_finished()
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
