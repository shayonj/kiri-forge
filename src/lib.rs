//! Kiri Forge, Kiri's own build engine, the parts that need no container
//! engine: reading a Dockerfile, walking the build context, the rules of
//! COPY and ADD, and the image config and history a build produces.
//!
//! Every part is checked against the golden vectors (`golden/` of the builder
//! test data, fetched by `scripts/fetch-test-data.sh`),
//! which record what BuildKit v0.33.1 does for the same inputs.

pub mod admit;
pub mod build;
pub mod cache;
#[cfg(feature = "bundled")]
pub mod cache_export;
pub mod context;
// The code that reads what a client sends: no unwrap, expect or panic
// outside tests (a constant pattern's compile is allowed where it is).
#[cfg_attr(
    not(test),
    warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
pub mod convert;
pub mod copy;
pub mod copyindex;
#[cfg_attr(
    not(test),
    warn(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
pub mod dockerfile;
#[doc(hidden)]
pub mod fault;
pub mod fetch;
pub mod held;
pub mod isolate;
pub mod layertar;
pub mod ports;
mod private;
#[cfg(feature = "bundled")]
pub mod registry;
#[cfg(feature = "bundled")]
pub mod rpc;
#[cfg(feature = "bundled")]
pub mod sandbox;
pub mod splice;
#[cfg(feature = "bundled")]
pub mod standalone;
#[cfg(feature = "bundled")]
pub mod store_gc;
pub mod timing;
#[cfg(feature = "bundled")]
pub mod update;
pub mod walksum;
#[cfg(feature = "bundled")]
pub mod worker;
