//! Phoswire for Linux: a light zero-trust application firewall.
//!
//! The library holds everything behind the `phoswire` command, which is
//! both the command line and (as `phoswire daemon`) the service.

pub mod btf;
pub mod config;
pub mod conns;
pub mod engine;
pub mod ipc;
pub mod patterns;
pub mod procs;
pub mod service;
pub mod systemd;
