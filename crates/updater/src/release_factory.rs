use crate::{OfflineUpdatePort, ReleasePortConfig, UpdatePort};

/// Current shipping path: the application has not handed us a verified
/// release configuration, then neither Credential Manager nor HTTPS starts.
pub fn release_update_port_with_config(config: Option<ReleasePortConfig>) -> Box<dyn UpdatePort> {
    #[cfg(all(feature = "github-https", windows))]
    {
        if let (Some(config), Some(provision)) = (config, crate::Provisioning::release()) {
            return live::spawn(provision, config)
                .unwrap_or_else(|_| Box::<OfflineUpdatePort>::default());
        }
    }
    #[cfg(not(all(feature = "github-https", windows)))]
    {
        let _ = config;
    }
    Box::<OfflineUpdatePort>::default()
}

#[cfg(all(feature = "github-https", windows))]
mod live {
    use crate::{
        AccessToken, AuthError, DriverReply, GitHubDevice, GitHubHttps, Provisioning,
        QueuedUpdatePort, ReleaseDriver, ReleasePortConfig, TokenVault, UpdateActions,
        UpdateDriver, UpdatePort, UpdateSnapshot, UpdateState, WindowsTokenVault, Work,
        WorkControl,
    };
    use std::io;

    enum NativeVault {
        Windows(WindowsTokenVault),
        Anonymous,
    }

    impl TokenVault for NativeVault {
        fn store(&mut self, token: &AccessToken) -> Result<(), AuthError> {
            match self {
                Self::Windows(vault) => vault.store(token),
                Self::Anonymous => Err(AuthError::NotConfigured),
            }
        }
        fn load(&mut self, now_unix: u64) -> Result<Option<AccessToken>, AuthError> {
            match self {
                Self::Windows(vault) => vault.load(now_unix),
                Self::Anonymous => Ok(None),
            }
        }
        fn clear(&mut self) -> Result<(), AuthError> {
            match self {
                Self::Windows(vault) => vault.clear(),
                Self::Anonymous => Ok(()),
            }
        }
    }

    type NativeDriver = ReleaseDriver<GitHubDevice<GitHubHttps>, GitHubHttps, NativeVault>;

    // Neither TLS client nor Windows APIs are constructed from the GPUI thread.
    // Initialization only runs in an already consented background worker.
    struct LazyGitHub {
        config: Option<ReleasePortConfig>,
        driver: Option<NativeDriver>,
    }

    fn driver(config: ReleasePortConfig, p: &Provisioning) -> Option<NativeDriver> {
        let vault = match p.client_id() {
            Some(client_id) => NativeVault::Windows(WindowsTokenVault::new(client_id).ok()?),
            None => NativeVault::Anonymous,
        };
        let device = GitHubDevice(GitHubHttps::new().ok()?);
        let release = GitHubHttps::new().ok()?;
        ReleaseDriver::new(device, release, vault, config).ok()
    }

    impl UpdateDriver for LazyGitHub {
        fn execute(
            &mut self,
            provision: &Provisioning,
            work: Work,
            control: &WorkControl<'_>,
            publish: &mut dyn FnMut(UpdateSnapshot),
        ) -> DriverReply {
            if !control.cancelled() {
                if self.driver.is_none()
                    && let Some(config) = self.config.take()
                {
                    self.driver = driver(config, provision);
                }
                if let Some(driver) = &mut self.driver {
                    return driver.execute(provision, work, control, publish);
                }
            }
            DriverReply {
                snapshot: UpdateSnapshot::default(),
                auth_poll_after: None,
                check_after: None,
            }
        }

        fn shutdown(&mut self) {
            if let Some(driver) = &mut self.driver {
                driver.shutdown();
            }
        }
    }

    pub(super) fn spawn(
        provision: Provisioning,
        config: ReleasePortConfig,
    ) -> io::Result<Box<dyn UpdatePort>> {
        let initial = UpdateSnapshot {
            settings: config.settings.clone(),
            state: UpdateState::NeverChecked,
            actions: UpdateActions {
                check: true,
                connect: provision.client_id().is_some(),
                configure: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let policy = config.background;
        QueuedUpdatePort::start(
            provision,
            policy,
            initial,
            LazyGitHub {
                config: Some(config),
                driver: None,
            },
        )
        .map(|port| Box::new(port) as Box<dyn UpdatePort>)
    }
}
