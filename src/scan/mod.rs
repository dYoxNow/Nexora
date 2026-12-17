//! Built-in active scan, safe for OT by default. Scope validation and the
//! limiter are offline; the engine reaches the network only through
//! [`api::NetApi`], implemented for Windows in `crate::system`.
pub mod api;
pub mod arp;
pub mod events;
#[doc(hidden)]
pub mod fake;
pub mod icmp;
pub mod plan;
pub mod rate;
pub mod runner;
pub mod tcp;

pub use api::NetApi;
pub use events::{Recorder, ScanEvent};
pub use runner::{ScanHandle, start};
