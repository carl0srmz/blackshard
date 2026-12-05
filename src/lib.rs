// The service, driver and UI halves are Windows-only; on other systems (where the engine is built
// and tested) what only they use is expected to be unused.
#![cfg_attr(not(windows), allow(dead_code, unused_imports))]

pub mod amsi;
pub mod archive;
pub mod atomic_file;
pub mod behavior;
pub mod boot_scan;
pub mod canary;
pub mod clean_digests;
pub mod config;
pub mod deadline_queue;
pub mod definitions;
pub mod detection;
pub mod dll_search;
pub mod driver_installer;
#[cfg(windows)]
pub mod elevation;
pub mod engine;
pub mod history;
pub mod ipc;
pub mod lnk;
pub mod mail;
pub mod memory_scan;
pub mod notification_agent;
pub mod notifications;
pub mod paths;
pub mod pdf;
#[cfg(windows)]
pub mod persistence;
pub mod quarantine;
pub mod readiness;
#[cfg(windows)]
pub mod realtime;
pub mod remediation;
pub mod repair;
pub mod rollback;
pub mod rootkit_scan;
pub mod rules;
pub mod scan_budget;
pub mod scan_manager;
pub mod scan_priority;
pub mod self_test;
pub mod service;
pub mod service_log;
pub mod shards;
pub mod similarity;
pub mod single_flight;
pub mod trust;
#[cfg(windows)]
pub mod ui;
pub mod update_client;
pub mod updater;
pub mod vba;
pub mod verdict_cache;

pub mod clamdb;
pub mod command_rules;

/// The product version, with the commit of the CI build that produced it when there is one
/// (`0.1.0+abc1234`), so a screenshot or bug report identifies the exact build.
pub fn product_version() -> String {
    match option_env!("BLACKSHARD_BUILD_ID") {
        Some(build) if !build.is_empty() => format!("{}+{build}", env!("CARGO_PKG_VERSION")),
        _ => env!("CARGO_PKG_VERSION").to_owned(),
    }
}
