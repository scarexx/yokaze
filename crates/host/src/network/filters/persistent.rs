//! Opt-in lab policy. Only the permit depends on the lifetime of the service.
use std::{
    collections::BTreeSet,
    io,
    os::windows::ffi::OsStrExt,
    path::PathBuf,
    ptr::{null, null_mut},
};

use sha2::{Digest, Sha256};
use windows_sys::{
    Win32::{
        Foundation::{FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE},
        NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

use super::{APP_GUARD_LAYERS, APP_GUARD_SUBLAYER_WEIGHT, AppGuard, AppId, status};

const PROVIDER: GUID = GUID::from_u128(0x8feb5534_3964_4bc1_8588_3b9eb63ab76c);
const LAYER: GUID = GUID::from_u128(0x753925c5_1208_46df_9b24_d87caa8c68a9);
const MARKER: &[u8] = b"yokaze-persistent-app-guard-v1";
const LEGACY_SUBLAYER_WEIGHT: u16 = 0x100;
const SUBLAYER_WEIGHT: u16 = APP_GUARD_SUBLAYER_WEIGHT;
const FAMILIES: [GUID; 4] = APP_GUARD_LAYERS;
const MAX_APPS: usize = 16;

pub(in crate::network) struct PersistentGuard(Option<AppGuard>);

impl PersistentGuard {
    pub fn install(luid: u64, apps: &[PathBuf]) -> io::Result<Self> {
        if luid == 0 || apps.is_empty() || apps.len() > MAX_APPS {
            return Err(io::Error::other(
                "persistent guard requires a Wintun adapter and 1 to 16 apps",
            ));
        }
        let mut apps_deduped = Vec::with_capacity(apps.len());
        let mut seen_ids = BTreeSet::new();
        for path in apps {
            if !path.is_absolute() || !path.is_file() {
                return Err(io::Error::other(
                    "WFP application path must be an existing absolute file",
                ));
            }
            let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
            let mut blob = null_mut();
            status(unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob) })?;
            let app = AppId(blob);
            // SAFETY: BFE returned a valid FWP_BYTE_BLOB owned by `app`.
            let id_bytes = unsafe { app.0.as_ref().and_then(|b| bytes(b)) }
                .ok_or_else(ownership)?
                .to_vec();
            if seen_ids.insert(id_bytes) {
                apps_deduped.push(app);
            }
        }
        let apps = apps_deduped;

        let permanent = open(false)?;
        transaction(permanent.0, || {
            // Atomically replace any stale Yokaze-owned persistent objects left behind
            // after a crash, reboot, or bridge failure so reconnect never bricks with
            // FWP_E_ALREADY_EXISTS.
            cleanup_existing_in_txn(permanent.0)?;
            let mut provider = PROVIDER;
            let object = FWPM_PROVIDER0 {
                providerKey: provider,
                displayData: display(),
                flags: FWPM_PROVIDER_FLAG_PERSISTENT,
                providerData: marker(),
                ..Default::default()
            };
            status(unsafe { FwpmProviderAdd0(permanent.0, &object, null_mut()) })?;
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: LAYER,
                displayData: display(),
                providerKey: &mut provider,
                flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
                providerData: marker(),
                weight: SUBLAYER_WEIGHT,
            };
            status(unsafe { FwpmSubLayerAdd0(permanent.0, &sublayer, null_mut()) })?;
            add_filters(permanent.0, &apps, None)
        })?;

        // The committed block set stays in force if opening or committing the
        // dynamic session fails. The lifecycle owns cleanup of that state.
        let installed = Self(None);
        Ok(installed.with_permit(luid, &apps))
    }

    fn with_permit(mut self, luid: u64, apps: &[AppId]) -> Self {
        let result = open(true).and_then(|dynamic| {
            transaction(dynamic.0, || add_filters(dynamic.0, apps, Some(luid)))?;
            Ok(dynamic)
        });
        self.0 = result.ok();
        self
    }

    pub fn ready(&self) -> bool {
        self.0.is_some()
    }

    pub fn remove(&mut self) -> io::Result<()> {
        self.0.take();
        recover().map(drop)
    }
}

pub(in crate::network) fn recover() -> io::Result<usize> {
    verified_blocks(true)
}

pub(in crate::network) fn inspect() -> io::Result<usize> {
    verified_blocks(false)
}

fn verified_blocks(remove: bool) -> io::Result<usize> {
    let engine = open(false)?;
    transaction(engine.0, || verified_blocks_in_txn(engine.0, remove))
}

fn is_owned_sublayer(sublayer: &FWPM_SUBLAYER0) -> bool {
    same(sublayer.subLayerKey, LAYER)
        && sublayer.flags == FWPM_SUBLAYER_FLAG_PERSISTENT
        && is_provider(sublayer.providerKey)
        && matches!(sublayer.weight, LEGACY_SUBLAYER_WEIGHT | SUBLAYER_WEIGHT)
        && unsafe { bytes(&sublayer.providerData) } == Some(MARKER)
}

fn verified_blocks_in_txn(engine: HANDLE, remove: bool) -> io::Result<usize> {
    let mut provider = Allocation::<FWPM_PROVIDER0>(null_mut());
    let result = unsafe { FwpmProviderGetByKey0(engine, &PROVIDER, &mut provider.0) };
    if result == FWP_E_PROVIDER_NOT_FOUND as u32 {
        let mut sublayer = Allocation::<FWPM_SUBLAYER0>(null_mut());
        let result = unsafe { FwpmSubLayerGetByKey0(engine, &LAYER, &mut sublayer.0) };
        return if result == FWP_E_SUBLAYER_NOT_FOUND as u32 {
            Ok(0)
        } else {
            Err(ownership())
        };
    }
    status(result)?;
    // SAFETY: BFE owns valid returned objects until their allocations are freed.
    let provider = unsafe { provider.0.as_ref() }.ok_or_else(ownership)?;
    if !same(provider.providerKey, PROVIDER)
        || provider.flags != FWPM_PROVIDER_FLAG_PERSISTENT
        || !provider.serviceName.is_null()
        || unsafe { bytes(&provider.providerData) } != Some(MARKER)
    {
        return Err(ownership());
    }
    let mut sublayer = Allocation::<FWPM_SUBLAYER0>(null_mut());
    status(unsafe { FwpmSubLayerGetByKey0(engine, &LAYER, &mut sublayer.0) })?;
    let sublayer = unsafe { sublayer.0.as_ref() }.ok_or_else(ownership)?;
    if !is_owned_sublayer(sublayer) {
        return Err(ownership());
    }
    let keys = collect_block_keys(engine)?;
    if !remove {
        return Ok(keys.len());
    }
    for key in &keys {
        status(unsafe { FwpmFilterDeleteByKey0(engine, key) })?;
    }
    delete_ignoring(
        unsafe { FwpmSubLayerDeleteByKey0(engine, &LAYER) },
        FWP_E_SUBLAYER_NOT_FOUND as u32,
    )?;
    delete_ignoring(
        unsafe { FwpmProviderDeleteByKey0(engine, &PROVIDER) },
        FWP_E_PROVIDER_NOT_FOUND as u32,
    )?;
    Ok(keys.len())
}

fn cleanup_existing_in_txn(engine: HANDLE) -> io::Result<()> {
    let mut provider = Allocation::<FWPM_PROVIDER0>(null_mut());
    let prov_res = unsafe { FwpmProviderGetByKey0(engine, &PROVIDER, &mut provider.0) };
    if prov_res == FWP_E_PROVIDER_NOT_FOUND as u32 {
        let mut sublayer = Allocation::<FWPM_SUBLAYER0>(null_mut());
        let sub_res = unsafe { FwpmSubLayerGetByKey0(engine, &LAYER, &mut sublayer.0) };
        if sub_res == FWP_E_SUBLAYER_NOT_FOUND as u32 {
            return Ok(());
        }
        status(sub_res)?;
        let sublayer = unsafe { sublayer.0.as_ref() }.ok_or_else(ownership)?;
        if !is_owned_sublayer(sublayer) {
            return Err(ownership());
        }
        return delete_ignoring(
            unsafe { FwpmSubLayerDeleteByKey0(engine, &LAYER) },
            FWP_E_SUBLAYER_NOT_FOUND as u32,
        );
    }
    status(prov_res)?;
    // SAFETY: BFE owns valid returned objects until their allocations are freed.
    let provider = unsafe { provider.0.as_ref() }.ok_or_else(ownership)?;
    if !same(provider.providerKey, PROVIDER)
        || provider.flags != FWPM_PROVIDER_FLAG_PERSISTENT
        || !provider.serviceName.is_null()
        || unsafe { bytes(&provider.providerData) } != Some(MARKER)
    {
        return Err(ownership());
    }
    let mut sublayer = Allocation::<FWPM_SUBLAYER0>(null_mut());
    let sub_res = unsafe { FwpmSubLayerGetByKey0(engine, &LAYER, &mut sublayer.0) };
    if sub_res != FWP_E_SUBLAYER_NOT_FOUND as u32 {
        status(sub_res)?;
        let sublayer = unsafe { sublayer.0.as_ref() }.ok_or_else(ownership)?;
        if !is_owned_sublayer(sublayer) {
            return Err(ownership());
        }
        for key in collect_block_keys(engine)? {
            status(unsafe { FwpmFilterDeleteByKey0(engine, &key) })?;
        }
        delete_ignoring(
            unsafe { FwpmSubLayerDeleteByKey0(engine, &LAYER) },
            FWP_E_SUBLAYER_NOT_FOUND as u32,
        )?;
    }
    delete_ignoring(
        unsafe { FwpmProviderDeleteByKey0(engine, &PROVIDER) },
        FWP_E_PROVIDER_NOT_FOUND as u32,
    )
}

fn delete_ignoring(code: u32, not_found: u32) -> io::Result<()> {
    if code == not_found {
        Ok(())
    } else {
        status(code)
    }
}

fn open(dynamic: bool) -> io::Result<AppGuard> {
    let session = FWPM_SESSION0 {
        flags: if dynamic {
            FWPM_SESSION_FLAG_DYNAMIC
        } else {
            0
        },
        txnWaitTimeoutInMSec: 3000,
        ..Default::default()
    };
    let mut engine = null_mut();
    status(unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) })?;
    Ok(AppGuard(engine))
}

fn transaction<T>(engine: HANDLE, run: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    status(unsafe { FwpmTransactionBegin0(engine, 0) })?;
    finish_transaction(
        run,
        || status(unsafe { FwpmTransactionCommit0(engine) }),
        || {
            unsafe { FwpmTransactionAbort0(engine) };
        },
    )
}

fn finish_transaction<T>(
    run: impl FnOnce() -> io::Result<T>,
    commit: impl FnOnce() -> io::Result<()>,
    abort: impl FnOnce(),
) -> io::Result<T> {
    let outcome = run().and_then(|value| {
        commit()?;
        Ok(value)
    });
    if outcome.is_err() {
        abort();
    }
    outcome
}

fn add_filters(engine: HANDLE, apps: &[AppId], tunnel: Option<u64>) -> io::Result<()> {
    for app in apps {
        let app_id =
            unsafe { app.0.as_ref().and_then(|blob| bytes(blob)) }.ok_or_else(ownership)?;
        for (family, key) in FAMILIES.into_iter().enumerate() {
            let mut luid = tunnel.unwrap_or_default();
            with_filter(
                app_id,
                app.0,
                family,
                key,
                tunnel.map(|_| &mut luid),
                |filter| status(unsafe { FwpmFilterAdd0(engine, filter, null_mut(), null_mut()) }),
            )?;
        }
    }
    Ok(())
}

fn with_filter<T>(
    app_id: &[u8],
    app: *mut FWP_BYTE_BLOB,
    family: usize,
    layer: GUID,
    tunnel: Option<&mut u64>,
    run: impl FnOnce(&FWPM_FILTER0) -> T,
) -> T {
    let permit = tunnel.is_some();
    let mut conditions = [
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app },
            },
        },
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_NONE_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            },
        },
        FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint64: tunnel.map_or(null_mut(), |luid| luid),
                },
            },
        },
    ];
    let mut provider = PROVIDER;
    run(&FWPM_FILTER0 {
        filterKey: filter_key(app_id, family, permit),
        displayData: display(),
        providerKey: &mut provider,
        providerData: marker(),
        layerKey: layer,
        subLayerKey: LAYER,
        flags: if permit {
            0
        } else {
            FWPM_FILTER_FLAG_PERSISTENT
        },
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 {
                uint8: if permit { 15 } else { 0 },
            },
        },
        numFilterConditions: if permit { 3 } else { 2 },
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: if permit {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            },
            ..Default::default()
        },
        ..Default::default()
    })
}

struct Allocation<T>(*mut T);

impl<T> Drop for Allocation<T> {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

fn collect_block_keys(engine: HANDLE) -> io::Result<Vec<GUID>> {
    let mut keys = Vec::new();
    for layer in FAMILIES {
        let mut provider = PROVIDER;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider,
            layerKey: layer,
            flags: FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED | FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME,
            actionMask: u32::MAX,
            ..Default::default()
        };
        let mut cursor = null_mut();
        status(unsafe { FwpmFilterCreateEnumHandle0(engine, &template, &mut cursor) })?;
        let mut entries = Allocation::<*mut FWPM_FILTER0>(null_mut());
        let mut count = 0;
        let result = unsafe {
            FwpmFilterEnum0(
                engine,
                cursor,
                (MAX_APPS + 1) as u32,
                &mut entries.0,
                &mut count,
            )
        };
        unsafe { FwpmFilterDestroyEnumHandle0(engine, cursor) };
        status(result)?;
        if count as usize > MAX_APPS || (count != 0 && entries.0.is_null()) {
            return Err(ownership());
        }
        for index in 0..count as usize {
            let filter = unsafe { (*entries.0.add(index)).as_ref() }.ok_or_else(ownership)?;
            keys.push(verified_block(filter)?);
        }
    }
    Ok(keys)
}

fn verified_block(filter: &FWPM_FILTER0) -> io::Result<GUID> {
    let family = FAMILIES
        .iter()
        .position(|&layer| same(layer, filter.layerKey))
        .ok_or_else(ownership)?;
    if !same(filter.subLayerKey, LAYER)
        || !is_provider(filter.providerKey)
        || unsafe { bytes(&filter.providerData) } != Some(MARKER)
        || filter.flags != FWPM_FILTER_FLAG_PERSISTENT
        || filter.action.r#type != FWP_ACTION_BLOCK
        || filter.numFilterConditions != 2
        || filter.filterCondition.is_null()
        || filter.weight.r#type != FWP_UINT8
        || unsafe { filter.weight.Anonymous.uint8 } != 0
    {
        return Err(ownership());
    }
    let conditions = unsafe { std::slice::from_raw_parts(filter.filterCondition, 2) };
    let flags = conditions
        .iter()
        .find(|condition| same(condition.fieldKey, FWPM_CONDITION_FLAGS))
        .ok_or_else(ownership)?;
    if flags.matchType != FWP_MATCH_FLAGS_NONE_SET
        || flags.conditionValue.r#type != FWP_UINT32
        || unsafe { flags.conditionValue.Anonymous.uint32 } != FWP_CONDITION_FLAG_IS_LOOPBACK
    {
        return Err(ownership());
    }
    let app = conditions
        .iter()
        .find(|condition| same(condition.fieldKey, FWPM_CONDITION_ALE_APP_ID))
        .ok_or_else(ownership)?;
    if app.matchType != FWP_MATCH_EQUAL || app.conditionValue.r#type != FWP_BYTE_BLOB_TYPE {
        return Err(ownership());
    }
    let id = unsafe {
        app.conditionValue
            .Anonymous
            .byteBlob
            .as_ref()
            .and_then(|blob| bytes(blob))
    }
    .ok_or_else(ownership)?;
    same(filter.filterKey, filter_key(id, family, false))
        .then_some(filter.filterKey)
        .ok_or_else(ownership)
}

fn filter_key(app_id: &[u8], family: usize, permit: bool) -> GUID {
    let mut hash = Sha256::new();
    hash.update(MARKER);
    hash.update([family as u8, u8::from(permit)]);
    hash.update(app_id);
    let bytes = hash.finalize();
    GUID::from_u128(u128::from_be_bytes(
        bytes[..16].try_into().expect("16 hash bytes"),
    ))
}

fn marker() -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: MARKER.len() as u32,
        data: MARKER.as_ptr().cast_mut(),
    }
}

unsafe fn bytes(blob: &FWP_BYTE_BLOB) -> Option<&[u8]> {
    (!blob.data.is_null() && (1..=32768).contains(&blob.size))
        .then(|| unsafe { std::slice::from_raw_parts(blob.data, blob.size as usize) })
}

fn display() -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: windows_sys::core::w!("Yokaze persistent app guard lab").cast_mut(),
        description: null_mut(),
    }
}

fn is_provider(key: *mut GUID) -> bool {
    unsafe { key.as_ref() }.is_some_and(|&key| same(key, PROVIDER))
}

fn same(a: GUID, b: GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

fn ownership() -> io::Error {
    io::Error::other("WFP object ownership or definition could not be verified")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_install_and_removal_do_not_commit_partial_state() {
        use std::{cell::RefCell, collections::BTreeSet};
        for install in [true, false] {
            let entries = [
                "provider",
                "sublayer",
                "block_connect_v4",
                "block_connect_v6",
                "block_recv_accept_v4",
                "block_recv_accept_v6",
            ];
            let mut initial = BTreeSet::from(["foreign"]);
            if !install {
                initial.extend(entries);
            }
            for fail in 0..=entries.len() + 1 {
                let committed = RefCell::new(initial.clone());
                let pending = RefCell::new(initial.clone());
                let change = finish_transaction(
                    || {
                        for (step, key) in entries.into_iter().enumerate() {
                            if step == fail {
                                return Err(io::Error::other("failed object mutation"));
                            }
                            if install {
                                pending.borrow_mut().insert(key);
                            } else {
                                pending.borrow_mut().remove(key);
                            }
                        }
                        Ok(())
                    },
                    || {
                        if fail == entries.len() {
                            return Err(io::Error::other("failed commit"));
                        }
                        *committed.borrow_mut() = pending.borrow().clone();
                        Ok(())
                    },
                    || {
                        *pending.borrow_mut() = committed.borrow().clone();
                    },
                );
                if fail <= entries.len() {
                    assert!(change.is_err());
                    assert_eq!(*committed.borrow(), initial);
                } else {
                    assert!(change.is_ok());
                    assert_eq!(
                        committed.borrow().len(),
                        if install { entries.len() + 1 } else { 1 }
                    );
                    assert!(committed.borrow().contains("foreign"));
                }
                assert_eq!(*pending.borrow(), *committed.borrow());
            }
        }
    }

    #[test]
    fn recovery_accepts_only_the_expected_immutable_block() {
        let mut id = [1, 2, 3];
        let mut blob = FWP_BYTE_BLOB {
            size: id.len() as u32,
            data: id.as_mut_ptr(),
        };
        for (family, layer) in FAMILIES.into_iter().enumerate() {
            with_filter(&id, &mut blob, family, layer, None, |created| {
                assert!(verified_block(created).is_ok());
                for foreign in [
                    FWPM_FILTER0 {
                        filterKey: GUID::default(),
                        ..*created
                    },
                    FWPM_FILTER0 {
                        subLayerKey: GUID::default(),
                        ..*created
                    },
                    FWPM_FILTER0 {
                        providerKey: null_mut(),
                        ..*created
                    },
                    FWPM_FILTER0 {
                        providerData: FWP_BYTE_BLOB::default(),
                        ..*created
                    },
                    FWPM_FILTER0 {
                        flags: 0,
                        ..*created
                    },
                    FWPM_FILTER0 {
                        numFilterConditions: 1,
                        ..*created
                    },
                ] {
                    assert!(verified_block(&foreign).is_err());
                }
            });
            let mut luid = 17;
            with_filter(&id, &mut blob, family, layer, Some(&mut luid), |created| {
                assert_eq!(created.action.r#type, FWP_ACTION_PERMIT);
                assert_eq!(created.flags, 0);
                assert_eq!(created.numFilterConditions, 3);
                assert!(verified_block(created).is_err());
            });
        }
    }

    #[test]
    fn filter_keys_are_distinct_for_connect_recv_accept_and_permit_filters() {
        assert_eq!(SUBLAYER_WEIGHT, 0x200);
        assert_eq!(FAMILIES.len(), 4);
        assert!(same(FAMILIES[0], FWPM_LAYER_ALE_AUTH_CONNECT_V4));
        assert!(same(FAMILIES[1], FWPM_LAYER_ALE_AUTH_CONNECT_V6));
        assert!(same(FAMILIES[2], FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4));
        assert!(same(FAMILIES[3], FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6));

        let mut seen = BTreeSet::new();
        for app_id in [&b"app-alpha"[..], &b"app-beta"[..]] {
            for family in 0..FAMILIES.len() {
                for permit in [false, true] {
                    let key = filter_key(app_id, family, permit);
                    assert!(same(key, filter_key(app_id, family, permit)));
                    assert!(
                        seen.insert((key.data1, key.data2, key.data3, key.data4)),
                        "duplicate filter key for family={family} permit={permit}"
                    );
                }
            }
            // Explicit check: CONNECT vs RECV_ACCEPT keys differ for both IPv4 and IPv6.
            for permit in [false, true] {
                assert!(!same(
                    filter_key(app_id, 0, permit),
                    filter_key(app_id, 2, permit)
                ));
                assert!(!same(
                    filter_key(app_id, 1, permit),
                    filter_key(app_id, 3, permit)
                ));
            }
        }
        assert_eq!(seen.len(), 16);
    }

    #[test]
    fn owned_sublayer_check_accepts_current_and_legacy_weights_for_cleanup() {
        let mut provider = PROVIDER;
        let base = FWPM_SUBLAYER0 {
            subLayerKey: LAYER,
            displayData: display(),
            providerKey: &mut provider,
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerData: marker(),
            weight: SUBLAYER_WEIGHT,
        };
        assert!(is_owned_sublayer(&base));
        assert!(is_owned_sublayer(&FWPM_SUBLAYER0 {
            weight: LEGACY_SUBLAYER_WEIGHT,
            ..base
        }));
        for foreign in [
            FWPM_SUBLAYER0 {
                weight: 0x300,
                ..base
            },
            FWPM_SUBLAYER0 {
                subLayerKey: GUID::default(),
                ..base
            },
            FWPM_SUBLAYER0 {
                providerKey: null_mut(),
                ..base
            },
            FWPM_SUBLAYER0 { flags: 0, ..base },
            FWPM_SUBLAYER0 {
                providerData: FWP_BYTE_BLOB::default(),
                ..base
            },
        ] {
            assert!(!is_owned_sublayer(&foreign));
        }
    }
}
