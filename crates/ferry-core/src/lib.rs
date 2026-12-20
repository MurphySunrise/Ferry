//! The Ferry core: profile loading, rule routing, the mixed inbound, the
//! control API and everything that ties the other crates together.

pub mod api;
#[cfg(not(feature = "full"))]
mod builtin;
pub mod compat;
pub mod config;
pub mod core;
pub mod dispatcher;
pub mod exits;
#[cfg(feature = "full")]
pub mod dns;
pub mod features;
pub mod fsutil;
pub mod geoip;
pub mod geosite;
pub mod inbound;
pub mod listeners;
pub mod loader;
pub mod logbus;
pub mod mrs;
pub mod process;
pub mod profiles;
pub mod providers;
pub mod proxies;
pub mod rules;
pub mod service;
pub mod sniff;
pub mod stats;
pub mod strict;
pub mod sysproxy;

#[cfg(all(test, feature = "full"))]
mod entry_failover_tests;
