//! DNS upstream transports, pooling, failover, and request coalescing.

#![forbid(unsafe_code)]

pub mod bootstrap;
pub mod doh;
pub mod error;
pub mod pool;
pub mod spec;
pub mod tlsconf;
pub mod transport;

mod connection;
mod doh_h12;
mod doh_h3;
mod doq;
mod selection;
mod stream;
mod udp;

#[cfg(test)]
mod tests;
