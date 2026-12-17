use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    Stable,
    #[default]
    Prerelease,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateSettings {
    pub auto_check: bool,
    pub background_download: bool,
    pub install_on_startup: bool,
    pub channel: Channel,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self {
            auto_check: true,
            background_download: true,
            install_on_startup: true,
            channel: Channel::Prerelease,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpdateState {
    NeverChecked,
    Authorizing,
    Checking,
    Installing,
    UpToDate,
    Available,
    Downloading,
    Verifying,
    Ready,
    DeferredVpn,
    AuthRequired,
    NetworkError,
    SignatureError,
    NoSpace,
    RolledBack,
    Installed,
    Cancelled,
    #[default]
    Unavailable,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UpdateActions {
    pub check: bool,
    pub connect: bool,
    pub disconnect: bool,
    pub download: bool,
    pub cancel: bool,
    pub install: bool,
    pub configure: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct UpdateSnapshot {
    pub operation_id: u64,
    pub state: UpdateState,
    pub settings: UpdateSettings,
    pub username: Option<String>,
    pub last_checked_unix: Option<u64>,
    pub target_version: Option<String>,
    pub downloaded: u64,
    pub total: Option<u64>,
    pub notes: Option<String>,
    pub device_authorization: Option<DeviceAuthorization>,
    pub actions: UpdateActions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCommand {
    Check,
    Connect,
    Disconnect,
    Download,
    Cancel,
    Install,
    Configure(UpdateSettings),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateRequest {
    pub operation_id: u64,
    pub command: UpdateCommand,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceAuthorization {
    pub verification_uri: &'static str,
    pub user_code: String,
    pub expires_in_s: u64,
}

pub trait UpdatePort: Send {
    fn snapshot(&self) -> UpdateSnapshot;
    fn dispatch(&mut self, request: UpdateRequest) -> UpdateSnapshot;
}

/// Shipping factory: no live transport can be produced while the owner has
/// not separately provisioned a trusted signer, app and verified helper.
pub fn release_update_port() -> Box<dyn UpdatePort> {
    crate::release_update_port_with_config(None)
}

#[derive(Default)]
pub struct OfflineUpdatePort(UpdateSnapshot);
impl UpdatePort for OfflineUpdatePort {
    fn snapshot(&self) -> UpdateSnapshot {
        self.0.clone()
    }
    fn dispatch(&mut self, request: UpdateRequest) -> UpdateSnapshot {
        self.0.operation_id = self.0.operation_id.max(request.operation_id);
        self.snapshot()
    }
}

impl UpdateSnapshot {
    /// Gate display actions only; never used as a trust decision.
    pub fn allows(&self, command: &UpdateCommand) -> bool {
        match command {
            UpdateCommand::Check => self.actions.check,
            UpdateCommand::Connect => self.actions.connect,
            UpdateCommand::Disconnect => self.actions.disconnect,
            UpdateCommand::Download => self.actions.download,
            UpdateCommand::Cancel => self.actions.cancel,
            UpdateCommand::Install => self.actions.install,
            UpdateCommand::Configure(_) => self.actions.configure,
        }
    }

    /// The caller assigns a new id on cancellation, logout and channel changes.
    pub fn accept(&mut self, response: Self) -> bool {
        if self.operation_id == 0 || self.operation_id != response.operation_id {
            return false;
        }
        *self = response;
        true
    }
}
