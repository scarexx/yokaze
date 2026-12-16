#[cfg(all(windows, feature = "experimental-wfp-redirect"))]
pub mod wfp;

#[cfg(all(windows, feature = "experimental-wfp-redirect"))]
pub mod redirect;

#[cfg(windows)]
pub mod browser_proxy;
#[cfg(windows)]
pub mod flows;
#[cfg(windows)]
pub mod http;
#[cfg(windows)]
pub mod identity;
#[cfg(windows)]
pub mod network;
#[cfg(windows)]
pub mod policy;
#[cfg(windows)]
pub mod providers;

#[cfg(windows)]
pub mod service_app;

#[cfg(windows)]
pub mod system_proxy;
