//! DNS filtering for hosts files and AdGuard rules.
//!
//! # example
//!
//! ```
//! use bulwark_filter::list::compile_one;
//! use bulwark_filter::rule::ClientInfo;
//! use bulwark_wire::consts::TYPE_A;
//!
//! let engine = compile_one("||ads.example.com^\n@@||good.ads.example.com^");
//! let client = ClientInfo::default();
//!
//! assert!(engine.check("ads.example.com", TYPE_A, &client).is_blocked());
//! assert!(engine.check("x.ads.example.com", TYPE_A, &client).is_blocked());
//! assert!(!engine.check("good.ads.example.com", TYPE_A, &client).is_blocked());
//! ```

#![forbid(unsafe_code)]

mod domain_map;
pub mod engine;
pub mod glob;
pub mod list;
mod parser;
mod plain;
pub mod rule;
mod token;

#[cfg(test)]
mod model_tests;
#[cfg(test)]
mod tests;
