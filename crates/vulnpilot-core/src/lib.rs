//! VulnPilot core engine: no UI, no CLI parsing.
//!
//! Safety model (enforced in code, not docs):
//! * every request goes through [`client::ScopedClient`], the single choke point;
//! * scope, method policy, rate limit, per-host concurrency and the audit log live there;
//! * checks only ever receive a `ScopedClient`, never a raw HTTP client;
//! * evidence is redacted at construction ([`model::Evidence::new`]).

pub mod alert;
pub mod audit;
pub mod config;
pub mod crawl;
pub mod dep_audit;
pub mod check;
pub mod checklist;
pub mod checks;
pub mod client;
pub mod codescan;
pub mod deps;
pub mod diff;
pub mod dns;
pub mod epss;
pub mod feeds;
pub mod intel;
pub mod kev;
pub mod model;
pub mod nuclei;
pub mod osv;
pub mod ownership;
pub mod paths;
pub mod pipeline;
pub mod rdap;
pub mod recon;
pub mod recon_extra;
pub mod recon_intel;
pub mod recon_deep;
pub mod redact;
pub mod report;
pub mod registry;
pub mod render;
pub mod sbom;
pub mod stack;
pub mod scanner;
pub mod scopeproxy;
pub mod schedule;
pub mod scriptwatch;
pub mod scope;
pub mod scoring;
pub mod store;
pub mod store_feeds;
pub mod sync;
pub mod threat;
pub mod tor;
pub mod traffic;
pub mod tools;
pub mod ui_api;
pub mod util;

pub use client::{ActiveCap, ClientError, ClientOptions, ScopedClient, ScopedResponse};
pub use model::{Evidence, Finding, Severity, Tier};
pub use scope::{HostEntry, Scope};
