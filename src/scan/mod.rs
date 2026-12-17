//! Offline scope validation and safety constraints. No network I/O.
mod fixture;
pub use fixture::{Fixture, NetApi, ScanEvent, replay};
pub mod plan;
pub mod rate;
