use std::{io, time::Duration};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub mod pipe;
pub mod probe;

#[cfg(test)]
mod route_dry_run;

pub const VERSION: u16 = 1;
pub const CONTROL_VERSION: u16 = 2;
pub const MAX_FRAME: usize = 1024 * 1024;
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceMode {
    WindowsService,
    Foreground,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkState {
    Unavailable,
    Disconnected,
    Connecting,
    Connected,
    Stopping,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDecision {
    pub revision: u64,
    pub rule_line: Option<usize>,
    pub rule: Option<String>,
    pub provider: Option<String>,
    pub target: Option<String>,
    pub group: Option<String>,
    pub node: Option<String>,
    pub transport: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowState {
    Dialing,
    Open,
    Closed,
    Rejected,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowEvent {
    pub id: u64,
    pub pid: u64,
    pub process: Option<String>,
    pub process_path: Option<String>,
    pub destination: std::net::SocketAddr,
    pub domain: Option<String>,
    pub route: RouteDecision,
    pub state: FlowState,
    pub sent: u64,
    pub received: u64,
    pub duration_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub instance: String,
    pub sequence: u64,
    pub service_mode: ServiceMode,
    pub network: NetworkState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flows: Vec<FlowEvent>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Command {
    GetStatus,
    Subscribe,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendMode {
    #[default]
    SystemProxy,
    FullTun,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteMode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRule {
    pub service: String,
    pub suffix: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRule {
    pub app: String,
    pub target: String,
}

/// Independent next-connect options for inline AWG. Plain RC1 retains its
/// old profile schema; the service persists these in a separate sidecar.
/// Promoted to enabled-by-default after RC2 soak; users can still toggle
/// either bit off for rollback/troubleshooting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwgExperiments {
    pub tx: bool,
    pub fair: bool,
}

impl Default for AwgExperiments {
    fn default() -> Self {
        Self {
            tx: true,
            fair: true,
        }
    }
}

/// Presence is the capability advertisement. Absence does not mean "off".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwgExperimentStatus {
    pub desired: AwgExperiments,
    /// Published policy for the selected inline AWG UDP path, not a ping
    /// result or a claim that the latest datagram used the fast path.
    pub applied: Option<AwgExperiments>,
    pub applicable: bool,
    pub pending_reconnect: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Control {
    Connect {
        outbound: Option<String>,
    },
    Disconnect,
    Select {
        outbound: String,
    },
    Profiles,
    UseProfile {
        profile: String,
    },
    Diagnostics,
    Connections {
        after: u64,
    },
    CloseConnection {
        session: u64,
        id: u64,
    },
    Groups {
        offset: usize,
    },
    SelectGroup {
        group: String,
        member: String,
    },
    RefreshSubscription,
    ApplySubscription,
    Preferences {
        gaming: bool,
        auto_connect: bool,
    },
    SetAwgExperiments {
        session: u64,
        expected: AwgExperiments,
        desired: AwgExperiments,
    },
    SetMode {
        mode: BackendMode,
    },
    SetRouteMode {
        mode: RouteMode,
    },
    SetDomainRules {
        rules: Vec<DomainRule>,
    },
    SetAppRules {
        rules: Vec<AppRule>,
    },
    ProbeGroups,
    CheckPrimary,
    CancelCheck,
    ExplainRoute {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        process: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        #[serde(default = "default_tcp")]
        tcp: bool,
    },
}

fn default_tcp() -> bool {
    true
}

/// WireGuard netstack counters since service process start.
#[derive(Debug, Serialize, Deserialize)]
pub struct WireguardDrops {
    pub rx_full: u64,
    pub tx_full: u64,
}

/// Counters for the current TUN endpoint. Do not sum overlapping categories.
#[derive(Debug, Serialize, Deserialize)]
pub struct TunDrops {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_budget: Option<u64>,
    pub udp_channel_dropped_packets: u64,
    pub udp_oversize_datagrams: u64,
    pub outbound_dropped_packets: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PrimaryCheck {
    Running,
    Complete {
        elapsed_ms: [Option<u64>; 3],
        unix_seconds: u64,
    },
    Interrupted,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Metrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_check: Option<PrimaryCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_udp: Option<WireguardDrops>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_drops: Option<TunDrops>,
    pub sent: u64,
    pub received: u64,
    pub opened: u64,
    pub completed: u64,
    pub connects: u64,
    pub disconnects: u64,
    pub switches: u64,
    pub rule_revision: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub id: u64,
    pub active: bool,
    pub tcp: bool,
    pub destination: String,
    pub port: u16,
    pub outbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub started_unix_ms: u64,
    pub sent: u64,
    pub received: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GroupMember {
    pub group: String,
    pub kind: String,
    pub member: String,
    pub selected: bool,
    pub resolved: Option<String>,
    pub delay_ms: Option<u64>,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Connect,
    Disconnect,
    Switch,
    Preferences,
    UseProfile,
    Refresh,
    CloseConnection,
    AutoConnect,
    SetMode,
    SetRouteMode,
    SetDomainRules,
    SetAppRules,
    Probe,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiagnosticEvent {
    pub unix_seconds: u64,
    pub operation: Operation,
    pub success: bool,
    pub network: NetworkState,
    pub rollback_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowFailure {
    pub unix_seconds: u64,
    pub tcp: bool,
    pub stage: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Details {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_experiments: Option<AwgExperimentStatus>,
    #[serde(default)]
    pub events: Vec<DiagnosticEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flow_failures: Vec<FlowFailure>,
    pub session: u64,
    /// Elapsed time in the confirmed session, including time with the GUI closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_seconds: Option<u64>,
    pub backend: String,
    pub full_tun: bool,
    pub gaming: bool,
    pub gaming_path: String,
    #[serde(default)]
    pub supports_gaming: bool,
    #[serde(default)]
    pub has_selector: bool,
    pub auto_connect: bool,
    pub persistent_settings: bool,
    pub subscription: String,
    pub last_refresh_unix: Option<u64>,
    pub refresh_pending_reconnect: bool,
    #[serde(default)]
    pub can_switch_mode: bool,
    #[serde(default)]
    pub route_mode: RouteMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub import_dns: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_explanation: Option<RouteDecision>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_rules: Vec<AppRule>,
    #[serde(default)]
    pub kernel_offload_routes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_pmtu: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offload_routes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failover_switches: Option<u64>,
    pub metrics: Metrics,
    pub connections: Vec<Connection>,
    pub members: Vec<GroupMember>,
    pub more: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ControlStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Box<Details>>,
    pub network: NetworkState,
    pub profile: String,
    pub profiles: Vec<String>,
    pub outbound: Option<String>,
    pub rollback_pending: bool,
    pub uplink_index: Option<u32>,
    pub proxy_address: Option<std::net::SocketAddr>,
    pub protection: ProtectionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_guard_lab: Option<bool>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionState {
    Unknown,
    Inactive,
    Dynamic,
    Persistent,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Hello { version: u16 },
    Query { id: u64, command: Command },
    Control { id: u64, command: Control },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    Hello { version: u16 },
    Incompatible { supported: u16 },
    Status { id: u64, snapshot: Snapshot },
    Event { snapshot: Snapshot },
    Controlled { id: u64, status: ControlStatus },
    Denied { id: u64, reason: String },
}

pub async fn receive<T: DeserializeOwned>(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<T> {
    let len = reader.read_u32_le().await? as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    let mut buffer = vec![0; len];
    reader.read_exact(&mut buffer).await?;
    serde_json::from_slice(&buffer)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

pub async fn send(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &impl Serialize,
) -> io::Result<()> {
    let data = serde_json::to_vec(message)?;
    if data.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame too large",
        ));
    }
    writer.write_u32_le(data.len() as u32).await?;
    writer.write_all(&data).await
}

pub async fn deadline<T>(task: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(REQUEST_TIMEOUT, task).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loss_counters_distinguish_older_services_from_zero() {
        let mut value = serde_json::to_value(Metrics::default()).unwrap();
        assert!(value.get("wg_udp").is_none() && value.get("tun_drops").is_none());
        let old: Metrics = serde_json::from_value(value.clone()).unwrap();
        assert!(old.wg_udp.is_none() && old.tun_drops.is_none());
        value["wg_udp"] = serde_json::json!({"rx_full":0, "tx_full":7});
        value["tun_drops"] = serde_json::json!({
            "udp_channel_dropped_packets":12, "udp_oversize_datagrams":2, "outbound_dropped_packets":3
        });
        let current: Metrics = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(current).unwrap(), value);
    }

    #[tokio::test]
    async fn rejects_oversized_frame_before_receiving_body() {
        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer.write_u32_le(MAX_FRAME as u32 + 1).await.unwrap();
        let error = receive::<Request>(&mut reader).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn round_trips_frames_above_legacy_64kib_limit_and_rejects_above_max_frame() {
        assert_eq!(MAX_FRAME, 1024 * 1024);
        let rules: Vec<AppRule> = (0..1800)
            .map(|i| AppRule {
                app: format!(r"C:\Program Files\ExampleApp{i}\example-binary-{i}.exe"),
                target: "DIRECT".into(),
            })
            .collect();
        let large_request = Request::Control {
            id: 7,
            command: Control::SetAppRules { rules },
        };
        let encoded_len = serde_json::to_vec(&large_request).unwrap().len();
        assert!(encoded_len > 64 * 1024);
        assert!(encoded_len < MAX_FRAME);

        let (mut writer, mut reader) = tokio::io::duplex(encoded_len + 64);
        send(&mut writer, &large_request).await.unwrap();
        let decoded: Request = receive(&mut reader).await.unwrap();
        assert_eq!(
            serde_json::to_value(&decoded).unwrap(),
            serde_json::to_value(&large_request).unwrap()
        );

        let oversized_request = Request::Control {
            id: 8,
            command: Control::UseProfile {
                profile: "a".repeat(MAX_FRAME),
            },
        };
        let send_err = send(&mut writer, &oversized_request).await.unwrap_err();
        assert_eq!(send_err.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn rejects_invalid_and_truncated_frames() {
        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer.write_u32_le(1).await.unwrap();
        writer.write_all(b"[").await.unwrap();
        assert_eq!(
            receive::<Request>(&mut reader).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        writer.write_u32_le(5).await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(
            receive::<Request>(&mut reader).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn control_modes_and_legacy_details_round_trip() {
        for control in [
            Control::SetMode {
                mode: BackendMode::FullTun,
            },
            Control::SetRouteMode {
                mode: RouteMode::Global,
            },
            Control::ProbeGroups,
        ] {
            let encoded = serde_json::to_vec(&control).unwrap();
            let decoded: Control = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(
                serde_json::to_value(&decoded).unwrap(),
                serde_json::to_value(&control).unwrap()
            );
        }

        let legacy_event: DiagnosticEvent = serde_json::from_value(serde_json::json!({
            "unix_seconds": 1,
            "operation": "connect",
            "success": false,
            "network": "disconnected",
            "rollback_pending": false
        }))
        .unwrap();
        assert_eq!(legacy_event.reason, None);

        let legacy_details: Details = serde_json::from_value(serde_json::json!({
            "session": 99,
            "backend": "system_proxy",
            "full_tun": false,
            "gaming": false,
            "gaming_path": "only_clients_ignoring_proxy_bypass",
            "auto_connect": false,
            "persistent_settings": true,
            "subscription": "idle",
            "last_refresh_unix": null,
            "refresh_pending_reconnect": false,
            "metrics": {
                "sent": 0,
                "received": 0,
                "opened": 0,
                "completed": 0,
                "connects": 0,
                "disconnects": 0,
                "switches": 0,
                "rule_revision": null
            },
            "connections": [],
            "members": [],
            "more": false
        }))
        .unwrap();
        assert!(!legacy_details.can_switch_mode);
        assert_eq!(legacy_details.route_mode, RouteMode::Rule);
        assert_eq!(legacy_details.last_error, None);
        assert!(!legacy_details.import_dns);
        assert_eq!(legacy_details.route_explanation, None);
        assert!(legacy_details.app_rules.is_empty());
        assert_eq!(legacy_details.effective_pmtu, None);
        assert_eq!(legacy_details.offload_routes, None);
        assert_eq!(legacy_details.failover_switches, None);
        let legacy_reencoded = serde_json::to_value(&legacy_details).unwrap();
        assert!(legacy_reencoded.get("effective_pmtu").is_none());
        assert!(legacy_reencoded.get("offload_routes").is_none());
        assert!(legacy_reencoded.get("failover_switches").is_none());

        let mut populated_json = legacy_reencoded;
        populated_json["effective_pmtu"] = serde_json::json!(9000);
        populated_json["offload_routes"] = serde_json::json!(14);
        populated_json["failover_switches"] = serde_json::json!(2);
        let populated: Details = serde_json::from_value(populated_json.clone()).unwrap();
        assert_eq!(populated.effective_pmtu, Some(9000));
        assert_eq!(populated.offload_routes, Some(14));
        assert_eq!(populated.failover_switches, Some(2));
        assert_eq!(serde_json::to_value(&populated).unwrap(), populated_json);
        assert_eq!(VERSION, 1);
        assert_eq!(CONTROL_VERSION, 2);

        let set_apps = Control::SetAppRules {
            rules: vec![AppRule {
                app: "cs2.exe".into(),
                target: "DIRECT".into(),
            }],
        };
        let encoded_apps = serde_json::to_vec(&set_apps).unwrap();
        let decoded_apps: Control = serde_json::from_slice(&encoded_apps).unwrap();
        assert_eq!(
            serde_json::to_value(&decoded_apps).unwrap(),
            serde_json::to_value(&set_apps).unwrap()
        );

        let explain = Control::ExplainRoute {
            host: Some("discord.com".into()),
            process: Some("discord.exe".into()),
            port: Some(443),
            tcp: true,
        };
        let encoded = serde_json::to_vec(&explain).unwrap();
        let decoded: Control = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            serde_json::to_value(&decoded).unwrap(),
            serde_json::to_value(&explain).unwrap()
        );

        let legacy_conn: Connection = serde_json::from_value(serde_json::json!({
            "id": 7,
            "active": true,
            "tcp": true,
            "destination": "example.com",
            "port": 443,
            "outbound": "NL",
            "started_unix_ms": 1000,
            "sent": 10,
            "received": 20
        }))
        .unwrap();
        assert_eq!(legacy_conn.process, None);
        assert_eq!(legacy_conn.rule_line, None);
        assert_eq!(legacy_conn.rule, None);
        assert_eq!(legacy_conn.target, None);

        let enriched_conn = Connection {
            id: 8,
            active: true,
            tcp: true,
            destination: "discord.com".into(),
            port: 443,
            outbound: Some("NL-01".into()),
            process: Some("discord.exe".into()),
            rule_line: Some(14),
            rule: Some("DOMAIN-SUFFIX,discord.com".into()),
            target: Some("Proxy".into()),
            started_unix_ms: 2000,
            sent: 100,
            received: 400,
        };
        let round_tripped: Connection =
            serde_json::from_slice(&serde_json::to_vec(&enriched_conn).unwrap()).unwrap();
        assert_eq!(round_tripped, enriched_conn);
    }
}

#[cfg(test)]
mod awg_runtime_tests {
    use super::*;
    #[test]
    fn awg_experiments_are_default_on_and_require_both_bits() {
        let defaults = AwgExperiments::default();
        assert!(defaults.tx && defaults.fair);
        for tx in [false, true] {
            for fair in [false, true] {
                let desired = AwgExperiments { tx, fair };
                let cmd = Control::SetAwgExperiments {
                    session: 7,
                    expected: defaults,
                    desired,
                };
                let wire = serde_json::to_vec(&cmd).unwrap();
                assert!(matches!(serde_json::from_slice::<Control>(&wire).unwrap(),
                    Control::SetAwgExperiments {session:7, expected, desired: flags} if expected==defaults && flags==desired));
            }
        }
        assert!(serde_json::from_str::<AwgExperiments>(r#"{"tx":true}"#).is_err());
        assert!(
            serde_json::from_str::<AwgExperiments>(r#"{"tx":true,"fair":true,"hidden":true}"#)
                .is_err()
        );
    }

    #[test]
    fn flow_failure_round_trips_and_defaults_empty() {
        let item = FlowFailure {
            unix_seconds: 1_797_700_000,
            tcp: true,
            stage: "relay".into(),
            reason: "xhttp_eof".into(),
            outbound: Some("NL-01".into()),
            port: Some(443),
        };
        let wire = serde_json::to_vec(&item).unwrap();
        let decoded: FlowFailure = serde_json::from_slice(&wire).unwrap();
        assert_eq!(decoded, item);
    }
}
