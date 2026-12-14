//! The ShipGate scan engine: sandboxed scanners, live probes, the 19 checks,
//! weighted scoring, the event stream and the background queue.

pub mod autofix;
pub mod checks;
pub mod cigate;
pub mod docker_sandbox;
pub mod events;
pub mod fixjobs;
pub mod lifecycle;
pub mod live;
pub mod orchestrator;
pub mod policy;
pub mod queue;
pub mod registry;
pub mod scanners;
pub mod scoring;
pub mod types;
pub mod workspace;
