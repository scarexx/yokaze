//! Offline update policy. No credentials, storage, network, process or elevation APIs.
//! A verified byte stream is not permission to install or extract a package.
#![forbid(unsafe_code)]

mod manifest;
mod policy;
mod view;

pub use manifest::*;
pub use policy::*;
pub use view::*;

#[cfg(test)]
mod tests;
