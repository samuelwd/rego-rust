// The source files of `rego-rust-server`. The server is a program and not a
// library, so each of its targets includes these files as its own modules.

#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/answer.rs"]
mod answer;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/api.rs"]
mod api;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/audit.rs"]
mod audit;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/audit_config.rs"]
mod audit_config;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/auth.rs"]
mod auth;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/authorize.rs"]
mod authorize;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/authzen.rs"]
mod authzen;
#[path = "../../crates/rego-rust-server/src/authzen_mapping.rs"]
mod authzen_mapping;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/body.rs"]
mod body;
#[path = "../../crates/rego-rust-server/src/buffers.rs"]
mod buffers;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/bundle.rs"]
mod bundle;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/changes.rs"]
mod changes;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/client.rs"]
mod client;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/config.rs"]
mod config;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/connections.rs"]
mod connections;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/decisions.rs"]
mod decisions;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/download.rs"]
mod download;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/events.rs"]
mod events;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/files.rs"]
mod files;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/fips.rs"]
mod fips;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/gate.rs"]
mod gate;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/hosts.rs"]
mod hosts;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/layers.rs"]
mod layers;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/listen.rs"]
mod listen;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/load.rs"]
mod load;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/loads.rs"]
mod loads;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/log.rs"]
mod log;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/metrics.rs"]
mod metrics;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/policies.rs"]
mod policies;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/query.rs"]
mod query;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/records.rs"]
mod records;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/saved.rs"]
mod saved;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/server.rs"]
mod server;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/service.rs"]
mod service;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/settings.rs"]
mod settings;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/shares.rs"]
mod shares;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/signature.rs"]
mod signature;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/socket.rs"]
mod socket;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/sources.rs"]
mod sources;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/status.rs"]
mod status;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/target.rs"]
mod target;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/texts.rs"]
mod texts;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/tls.rs"]
mod tls;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/weight.rs"]
mod weight;
#[path = "../../crates/rego-rust-server/src/world.rs"]
mod world;
#[allow(dead_code, unused_imports)]
#[path = "../../crates/rego-rust-server/src/writes.rs"]
mod writes;
