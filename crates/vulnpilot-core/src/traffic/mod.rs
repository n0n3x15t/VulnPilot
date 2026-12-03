//! Traffic: a read-only, scope-limited intercepting proxy. You browse your own in-scope websites through it and
//! VulnPilot records and analyses what it sees. It never edits, holds or rewrites anything.
//!
//! * Only hosts in the scope file are decrypted and recorded. Everything else is tunnelled byte-for-byte,
//!   still encrypted, and only counted.
//! * The certificate VulnPilot uses to decrypt is created on this machine, is name-constrained to the scope's
//!   host names, and can be removed in one step.
//! * Secrets are redacted before anything is stored; captures expire.
//! * Upstream connections follow Tor mode like every other connection.

pub mod analyse;
pub mod ca;
pub mod capture;
pub mod har;
pub mod proxy;
pub mod manager;
pub mod session;

pub use capture::{Entry, EntrySummary, TrafficStore};
pub use proxy::{start, TrafficConfig, TrafficHandle};
