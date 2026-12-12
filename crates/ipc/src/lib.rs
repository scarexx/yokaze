use std::{io, time::Duration};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub mod pipe;

pub const VERSION: u16 = 1;
pub const CONTROL_VERSION: u16 = 2;
pub const MAX_FRAME: usize = 64 * 1024;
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

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Control {
    Connect { outbound: Option<String> },
    Disconnect,
    Select { outbound: String },
    Profiles,
    UseProfile { profile: String },
    Diagnostics,
    Connections { after: u64 },
    CloseConnection { session: u64, id: u64 },
    Groups { offset: usize },
    SelectGroup { group: String, member: String },
    RefreshSubscription,
    Preferences { gaming: bool, auto_connect: bool },
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Metrics {
    pub sent: u64,
    pub received: u64,
    pub opened: u64,
    pub completed: u64,
    pub connects: u64,
    pub disconnects: u64,
    pub switches: u64,
    pub rule_revision: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Connection {
    pub id: u64,
    pub active: bool,
    pub tcp: bool,
    pub destination: String,
    pub port: u16,
    pub outbound: Option<String>,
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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiagnosticEvent {
    pub unix_seconds: u64,
    pub operation: Operation,
    pub success: bool,
    pub network: NetworkState,
    pub rollback_pending: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Details {
    #[serde(default)]
    pub events: Vec<DiagnosticEvent>,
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

    #[tokio::test]
    async fn rejects_oversized_frame_before_receiving_body() {
        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer.write_u32_le(MAX_FRAME as u32 + 1).await.unwrap();
        let error = receive::<Request>(&mut reader).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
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
}
