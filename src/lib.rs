#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod activity;
pub mod api;
pub mod artifact_store;
pub mod auth;
mod between;
pub mod blobs;
pub mod breaks;
pub mod checks;
pub mod draft;
pub mod engine;
pub mod facts;
mod go_signature;
mod go_use;
pub mod ingestion;
pub mod load;
pub mod mcp;
pub mod model;
mod npm_links;
pub mod oracle;
mod parallel;
pub mod presubmit;
pub mod primitives;
pub mod ratchet;
pub mod release;
pub mod repos;
pub mod runtime;
pub mod scip;
pub mod search;
mod settle;
pub mod store;
pub mod supply;
pub mod syntax;
pub mod text;
mod typescript;
