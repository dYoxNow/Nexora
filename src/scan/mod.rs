//! Built-in active scan, safe for OT by default. Scope validation and the
//! limiter are offline; the engine reaches the network only through
//! [`api::NetApi`], implemented for Windows in `crate::system`.
//!
//! The scanner-level interface used by the UI is [`NetApi`] (re-exported from
//! `fixture`): the DEMO [`Fixture`] and the real engine ([`LiveScanner`]) both
//! implement it.
pub mod api;
pub mod arp;
pub mod catalog;
pub mod egress;
pub mod events;
#[doc(hidden)]
pub mod fake;
mod fixture;
pub mod icmp;
mod live;
pub mod oui;
pub mod plan;
pub mod probes;
pub mod rate;
pub mod runner;
pub mod service;
pub mod snmp_walk;
pub mod tcp;

pub use events::Recorder;
pub use fixture::{Fixture, NetApi, ScanEvent, replay};
pub use live::LiveScanner;
pub use runner::{ScanHandle, start};
