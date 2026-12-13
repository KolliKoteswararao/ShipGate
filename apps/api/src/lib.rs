//! ShipGate API library crate (the binary in `main.rs` is a thin wrapper so
//! integration tests can exercise the same code).

#![forbid(unsafe_code)]

pub mod app;
pub mod billing;
pub mod certificate;
pub mod config;
pub mod crypto;
pub mod db;
pub mod engine;
pub mod error;
pub mod github;
pub mod middleware;
pub mod password;
pub mod pdf;
pub mod routes;
pub mod state;
pub mod tokens;
