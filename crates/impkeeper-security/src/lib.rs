//! WP02 security primitives: policy, approvals, encrypted vault, secret
//! broker, grants, audit chain, redaction/scanner, remote boundary and
//! fail-closed Linux sandbox profiles.

pub mod approvals;
pub mod audit;
pub mod broker;
pub mod browser;
pub mod certificate;
pub mod enrollment;
pub mod enrollment_store;
pub mod paths;
pub mod policy;
pub mod product_api;
pub mod remote;
pub mod sandbox;
pub mod scanner;
pub mod secret_input;
pub mod session_store;
pub mod vault;
pub mod web_ui;
