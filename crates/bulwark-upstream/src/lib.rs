//! DNS upstream transports, pooling, failover, and request coalescing.

#![forbid(unsafe_code)]

pub mod bootstrap;
pub mod doh;
pub mod doq;
pub mod dot;
pub mod error;
pub mod plain;
pub mod pool;
pub mod spec;
pub mod tlsconf;
pub mod transport;

#[cfg(test)]
mod tests;
