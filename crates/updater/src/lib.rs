//! Update policy and bounded contracts. No live GitHub transport or external
//! installer is enabled from this crate alone.
#![deny(unsafe_code)]

mod auth;
mod device_http;
#[cfg(feature = "github-https")]
mod github_https;
mod helper;
mod manifest;
mod policy;
mod provisioning;
mod release_driver;
mod release_factory;
mod releases;
mod session;
mod stage;
mod view;
mod worker;

pub use auth::*;
pub use device_http::*;
#[cfg(feature = "github-https")]
pub use github_https::*;
pub mod install_journal;

pub use helper::*;
pub use manifest::*;
pub use policy::*;
pub use provisioning::{
    format_key_pin, parse_client_id, parse_key_id, parse_key_pin, parse_trusted_keys,
};
pub use release_driver::*;
pub use release_factory::*;
pub use releases::*;
pub use semver::Version;
pub use session::*;
pub use stage::*;
pub use view::*;
pub use worker::*;

#[cfg(test)]
mod cycle_tests;
#[cfg(test)]
mod release_driver_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod worker_tests;
