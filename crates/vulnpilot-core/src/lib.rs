//! VulnPilot core engine: no UI, no CLI parsing.
//!
//! Safety model (enforced in code, not docs):
//! * every request goes through [`client::ScopedClient`], the single choke point;
//! * scope, method policy, rate limit, per-host concurrency and the audit log live there;
//! * checks only ever receive a `ScopedClient`, never a raw HTTP client;
//! * evidence is redacted at construction ([`model::Evidence::new`]).

pub mod audit;
pub mod check;
pub mod checks;
pub mod client;
pub mod model;
pub mod ownership;
pub mod paths;
pub mod redact;
pub mod report;
pub mod scanner;
pub mod scope;

pub use client::{ActiveCap, ClientError, ClientOptions, ScopedClient, ScopedResponse};
pub use model::{Evidence, Finding, Severity, Tier};
pub use scope::{HostEntry, Scope};
