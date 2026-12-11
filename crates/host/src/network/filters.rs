use std::{
    io,
    os::windows::ffi::OsStrExt,
    path::PathBuf,
    ptr::{null, null_mut},
};

use windows_sys::{
    Win32::{
        Foundation::HANDLE, NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

#[cfg(feature = "experimental-persistent-guard")]
pub(super) mod persistent;

const SUBLAYER: GUID = GUID::from_u128(0x71a1b50c_3441_4eee_bcd4_f13713d20002);

/// Dynamic filters are scoped to this BFE session and to the named apps.
pub struct AppGuard(HANDLE);

impl AppGuard {
    pub fn install(luid: u64, apps: &[PathBuf]) -> io::Result<Option<Self>> {
        if apps.is_empty() {
            return Ok(None);
        }
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: 3000,
            ..Default::default()
        };
        let mut engine = null_mut();
        // SAFETY: BFE reads the session synchronously and returns an owned engine handle.
        status(unsafe {
            FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine)
        })?;
        let guard = Self(engine);
        status(unsafe { FwpmTransactionBegin0(engine, 0) })?;
        let result = guard
            .add_filters(luid, apps)
            .and_then(|_| status(unsafe { FwpmTransactionCommit0(engine) }));
        if result.is_err() {
            unsafe {
                FwpmTransactionAbort0(engine);
            }
        }
        result?;
        Ok(Some(guard))
    }

    fn add_filters(&self, mut luid: u64, apps: &[PathBuf]) -> io::Result<()> {
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: windows_sys::core::w!("Yokaze app guard").cast_mut(),
                description: null_mut(),
            },
            weight: 0x100,
            ..Default::default()
        };
        status(unsafe { FwpmSubLayerAdd0(self.0, &sublayer, null_mut()) })?;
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
            let mut conditions = [
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app.0 },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_NOT_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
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
            ];
            for layer in [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ] {
                let filter = FWPM_FILTER0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: windows_sys::core::w!("Yokaze block outside tunnel").cast_mut(),
                        description: null_mut(),
                    },
                    layerKey: layer,
                    subLayerKey: SUBLAYER,
                    numFilterConditions: conditions.len() as u32,
                    filterCondition: conditions.as_mut_ptr(),
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_BLOCK,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                // SAFETY: The filter, its conditions and borrowed values live across the synchronous call.
                status(unsafe { FwpmFilterAdd0(self.0, &filter, null_mut(), null_mut()) })?;
            }
        }
        Ok(())
    }
}

impl Drop for AppGuard {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

struct AppId(*mut FWP_BYTE_BLOB);
impl Drop for AppId {
    fn drop(&mut self) {
        unsafe {
            FwpmFreeMemory0((&raw mut self.0).cast());
        }
    }
}

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
