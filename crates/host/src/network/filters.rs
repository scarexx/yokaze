use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    os::windows::ffi::OsStrExt,
    path::PathBuf,
    ptr::{null, null_mut},
};

use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::*,
        Networking::WinSock::{IPPROTO_TCP, IPPROTO_UDP},
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

#[cfg(feature = "experimental-persistent-guard")]
pub(super) mod persistent;

const SUBLAYER: GUID = GUID::from_u128(0x71a1b50c_3441_4eee_bcd4_f13713d20002);
const FULL_TUN_SUBLAYER: GUID = GUID::from_u128(0x9b4c7a12_63d8_4f20_a191_77e04d5c8e31);
const APP_GUARD_SUBLAYER_WEIGHT: u16 = 0x200;
const FULL_TUN_SUBLAYER_WEIGHT: u16 = 0x200;
const APP_GUARD_LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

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
            weight: APP_GUARD_SUBLAYER_WEIGHT,
            ..Default::default()
        };
        status(unsafe { FwpmSubLayerAdd0(self.0, &sublayer, null_mut()) })?;
        for path in apps {
            let app = app_id_from_path(path)?;
            for layer in APP_GUARD_LAYERS {
                for permit in [true, false] {
                    with_app_guard_filter(app.0, &mut luid, layer, permit, |filter| {
                        // SAFETY: The filter, its conditions and borrowed values live across the synchronous call.
                        status(unsafe { FwpmFilterAdd0(self.0, filter, null_mut(), null_mut()) })
                    })?;
                }
            }
        }
        Ok(())
    }
}

fn with_app_guard_filter<T>(
    app: *mut FWP_BYTE_BLOB,
    luid: &mut u64,
    layer: GUID,
    permit: bool,
    run: impl FnOnce(&FWPM_FILTER0) -> T,
) -> T {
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
            fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
            matchType: if permit {
                FWP_MATCH_EQUAL
            } else {
                FWP_MATCH_NOT_EQUAL
            },
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint64: luid },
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
    let filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: if permit {
                windows_sys::core::w!("Yokaze permit inside tunnel").cast_mut()
            } else {
                windows_sys::core::w!("Yokaze block outside tunnel").cast_mut()
            },
            description: null_mut(),
        },
        layerKey: layer,
        subLayerKey: SUBLAYER,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 {
                uint8: if permit { 15 } else { 0 },
            },
        },
        numFilterConditions: conditions.len() as u32,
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
    };
    run(&filter)
}

impl Drop for AppGuard {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

/// Dynamic BFE session guard installed during Full TUN operation.
///
/// Automatically torn down by Windows BFE if the service exits or crashes
/// (`FWPM_SESSION_FLAG_DYNAMIC`). Always blocks DNS/DoT/DoQ (UDP/TCP 53, 853)
/// on all non-Wintun interfaces for every process except `yokaze-service`, and
/// optionally blocks all non-Wintun public WAN egress (while permitting loopback,
/// Wintun, DHCP, and non-DNS LAN/link-local traffic).
pub struct FullTunLeakGuard {
    engine: HANDLE,
    block_physical_wan: bool,
}

impl FullTunLeakGuard {
    pub fn install(luid: u64, block_physical_wan: bool) -> io::Result<Self> {
        if luid == 0 {
            return Err(io::Error::other(
                "full TUN leak guard requires a valid Wintun LUID",
            ));
        }
        let self_exe = std::env::current_exe()?;
        let self_app = app_id_from_path(&self_exe)?;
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
        let guard = Self {
            engine,
            block_physical_wan,
        };
        status(unsafe { FwpmTransactionBegin0(engine, 0) })?;
        let result = guard
            .add_filters(luid, &self_app, block_physical_wan)
            .and_then(|_| status(unsafe { FwpmTransactionCommit0(engine) }));
        if result.is_err() {
            unsafe {
                FwpmTransactionAbort0(engine);
            }
        }
        result?;
        Ok(guard)
    }

    pub fn blocks_physical_wan(&self) -> bool {
        self.block_physical_wan
    }

    fn add_filters(
        &self,
        mut luid: u64,
        self_app: &AppId,
        block_physical_wan: bool,
    ) -> io::Result<()> {
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: FULL_TUN_SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: windows_sys::core::w!("Yokaze Full TUN leak guard").cast_mut(),
                description: null_mut(),
            },
            weight: FULL_TUN_SUBLAYER_WEIGHT,
            ..Default::default()
        };
        status(unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, null_mut()) })?;

        let layers = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ];

        // Weight 15 (PERMIT): yokaze-service own sockets (bootstrap DNS, VPN dialer, Freedom).
        for layer in layers {
            let mut cond = [FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: self_app.0,
                    },
                },
            }];
            self.add_filter(
                layer,
                15,
                FWP_ACTION_PERMIT,
                windows_sys::core::w!("Yokaze permit service process"),
                &mut cond,
            )?;
        }

        // Weight 14 (PERMIT): loopback traffic (127.0.0.0/8, ::1).
        for layer in layers {
            let mut cond = [FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                },
            }];
            self.add_filter(
                layer,
                14,
                FWP_ACTION_PERMIT,
                windows_sys::core::w!("Yokaze permit loopback"),
                &mut cond,
            )?;
        }

        // Weight 13 (PERMIT): traffic bound to the Wintun tunnel adapter.
        for layer in layers {
            let mut cond = [FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT64,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                },
            }];
            self.add_filter(
                layer,
                13,
                FWP_ACTION_PERMIT,
                windows_sys::core::w!("Yokaze permit Wintun tunnel"),
                &mut cond,
            )?;
        }

        // Weight 12 (BLOCK): block DNS (UDP/TCP 53) and DoT/DoQ (TCP/UDP 853) on every
        // non-Wintun interface (including LAN gateway :53 and ISP IPv4/IPv6 DNS) to stop
        // Windows SMHNR and IPv6 RDNSS leaks.
        for layer in layers {
            for (proto, port) in [
                (IPPROTO_UDP as u8, 53u16),
                (IPPROTO_TCP as u8, 53u16),
                (IPPROTO_TCP as u8, 853u16),
                (IPPROTO_UDP as u8, 853u16),
            ] {
                let mut cond = [
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        matchType: FWP_MATCH_NOT_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT64,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                        },
                    },
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint8: proto },
                        },
                    },
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT16,
                            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                        },
                    },
                ];
                self.add_filter(
                    layer,
                    12,
                    FWP_ACTION_BLOCK,
                    windows_sys::core::w!("Yokaze block non-tunnel DNS"),
                    &mut cond,
                )?;
            }
        }

        if block_physical_wan {
            // Weight 11 (PERMIT): DHCPv4 (UDP 67/68) and DHCPv6 (UDP 546/547).
            for port in [67u16, 68u16] {
                self.add_udp_port_permit(FWPM_LAYER_ALE_AUTH_CONNECT_V4, 11, port)?;
            }
            for port in [546u16, 547u16] {
                self.add_udp_port_permit(FWPM_LAYER_ALE_AUTH_CONNECT_V6, 11, port)?;
            }

            // Weight 10 (PERMIT): non-DNS LAN / RFC1918 / link-local / multicast traffic.
            for (addr, prefix) in [
                (Ipv4Addr::new(10, 0, 0, 0), 8u8),
                (Ipv4Addr::new(172, 16, 0, 0), 12),
                (Ipv4Addr::new(192, 168, 0, 0), 16),
                (Ipv4Addr::new(169, 254, 0, 0), 16),
                (Ipv4Addr::new(224, 0, 0, 0), 4),
                (Ipv4Addr::BROADCAST, 32),
            ] {
                let mut mask = v4_addr_mask(addr, prefix);
                let mut cond = [FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &mut mask,
                        },
                    },
                }];
                self.add_filter(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    10,
                    FWP_ACTION_PERMIT,
                    windows_sys::core::w!("Yokaze permit IPv4 LAN"),
                    &mut cond,
                )?;
            }
            for (addr, prefix) in [
                (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10u8),
                (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
                (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
            ] {
                let mut mask = v6_addr_mask(addr, prefix);
                let mut cond = [FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut mask,
                        },
                    },
                }];
                self.add_filter(
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    10,
                    FWP_ACTION_PERMIT,
                    windows_sys::core::w!("Yokaze permit IPv6 LAN"),
                    &mut cond,
                )?;
            }

            // Weight 1 (BLOCK): block all remaining public non-Wintun outbound flows.
            for layer in layers {
                let mut cond = [FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_NOT_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                    },
                }];
                self.add_filter(
                    layer,
                    1,
                    FWP_ACTION_BLOCK,
                    windows_sys::core::w!("Yokaze block non-tunnel WAN"),
                    &mut cond,
                )?;
            }
        }
        Ok(())
    }

    fn add_udp_port_permit(&self, layer: GUID, weight: u8, port: u16) -> io::Result<()> {
        let mut cond = [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint8: IPPROTO_UDP as u8,
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                },
            },
        ];
        self.add_filter(
            layer,
            weight,
            FWP_ACTION_PERMIT,
            windows_sys::core::w!("Yokaze permit DHCP"),
            &mut cond,
        )
    }

    fn add_filter(
        &self,
        layer: GUID,
        weight: u8,
        action: FWP_ACTION_TYPE,
        name: windows_sys::core::PCWSTR,
        conditions: &mut [FWPM_FILTER_CONDITION0],
    ) -> io::Result<()> {
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.cast_mut(),
                description: null_mut(),
            },
            layerKey: layer,
            subLayerKey: FULL_TUN_SUBLAYER,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action,
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: Filter, conditions, and borrowed values live across the synchronous call.
        status(unsafe { FwpmFilterAdd0(self.engine, &filter, null_mut(), null_mut()) })
    }
}

impl Drop for FullTunLeakGuard {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.engine);
        }
    }
}

fn app_id_from_path(path: &std::path::Path) -> io::Result<AppId> {
    if !path.is_absolute() || !path.is_file() {
        return Err(io::Error::other(
            "WFP application path must be an existing absolute file",
        ));
    }
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut blob = null_mut();
    status(unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob) })?;
    Ok(AppId(blob))
}

fn v4_addr_mask(addr: Ipv4Addr, prefix: u8) -> FWP_V4_ADDR_AND_MASK {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX
            .checked_shl(u32::from(32u8.saturating_sub(prefix)))
            .unwrap_or(0)
    };
    FWP_V4_ADDR_AND_MASK {
        addr: u32::from(addr) & mask,
        mask,
    }
}

fn v6_addr_mask(addr: Ipv6Addr, prefix: u8) -> FWP_V6_ADDR_AND_MASK {
    FWP_V6_ADDR_AND_MASK {
        addr: addr.octets(),
        prefixLength: prefix,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_mask_helpers_encode_host_order_v4_and_v6_prefixes() {
        let rfc1918 = v4_addr_mask(Ipv4Addr::new(192, 168, 1, 5), 16);
        assert_eq!(rfc1918.addr, 0xC0A8_0000);
        assert_eq!(rfc1918.mask, 0xFFFF_0000);

        let bcast = v4_addr_mask(Ipv4Addr::BROADCAST, 32);
        assert_eq!(bcast.addr, 0xFFFF_FFFF);
        assert_eq!(bcast.mask, 0xFFFF_FFFF);

        let link_local = v6_addr_mask(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10);
        assert_eq!(link_local.prefixLength, 10);
        assert_eq!(&link_local.addr[..2], &[0xfe, 0x80]);
    }

    fn guid_tuple(guid: GUID) -> (u32, u16, u16, [u8; 8]) {
        (guid.data1, guid.data2, guid.data3, guid.data4)
    }

    #[test]
    fn app_guard_covers_connect_and_recv_accept_layers_at_full_tun_weight() {
        use std::collections::BTreeSet;

        assert_eq!(APP_GUARD_SUBLAYER_WEIGHT, 0x200);
        assert_eq!(APP_GUARD_SUBLAYER_WEIGHT, FULL_TUN_SUBLAYER_WEIGHT);
        assert_ne!(guid_tuple(SUBLAYER), guid_tuple(FULL_TUN_SUBLAYER));

        let unique_layers: BTreeSet<_> = APP_GUARD_LAYERS.into_iter().map(guid_tuple).collect();
        assert_eq!(unique_layers.len(), 4);
        assert!(unique_layers.contains(&guid_tuple(FWPM_LAYER_ALE_AUTH_CONNECT_V4)));
        assert!(unique_layers.contains(&guid_tuple(FWPM_LAYER_ALE_AUTH_CONNECT_V6)));
        assert!(unique_layers.contains(&guid_tuple(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)));
        assert!(unique_layers.contains(&guid_tuple(FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)));

        let mut app_id = [1u8, 2, 3, 4];
        let mut blob = FWP_BYTE_BLOB {
            size: app_id.len() as u32,
            data: app_id.as_mut_ptr(),
        };
        let mut luid = 42u64;
        for layer in APP_GUARD_LAYERS {
            with_app_guard_filter(&mut blob, &mut luid, layer, true, |permit| {
                assert_eq!(guid_tuple(permit.layerKey), guid_tuple(layer));
                assert_eq!(guid_tuple(permit.subLayerKey), guid_tuple(SUBLAYER));
                assert_eq!(permit.action.r#type, FWP_ACTION_PERMIT);
                assert_eq!(permit.weight.r#type, FWP_UINT8);
                assert_eq!(unsafe { permit.weight.Anonymous.uint8 }, 15);
                assert_eq!(permit.numFilterConditions, 3);
                let conds = unsafe { std::slice::from_raw_parts(permit.filterCondition, 3) };
                assert_eq!(
                    guid_tuple(conds[1].fieldKey),
                    guid_tuple(FWPM_CONDITION_IP_LOCAL_INTERFACE)
                );
                assert_eq!(conds[1].matchType, FWP_MATCH_EQUAL);
            });
            with_app_guard_filter(&mut blob, &mut luid, layer, false, |block| {
                assert_eq!(guid_tuple(block.layerKey), guid_tuple(layer));
                assert_eq!(guid_tuple(block.subLayerKey), guid_tuple(SUBLAYER));
                assert_eq!(block.action.r#type, FWP_ACTION_BLOCK);
                assert_eq!(block.weight.r#type, FWP_UINT8);
                assert_eq!(unsafe { block.weight.Anonymous.uint8 }, 0);
                assert_eq!(block.numFilterConditions, 3);
                let conds = unsafe { std::slice::from_raw_parts(block.filterCondition, 3) };
                assert_eq!(
                    guid_tuple(conds[1].fieldKey),
                    guid_tuple(FWPM_CONDITION_IP_LOCAL_INTERFACE)
                );
                assert_eq!(conds[1].matchType, FWP_MATCH_NOT_EQUAL);
            });
        }
    }
}
