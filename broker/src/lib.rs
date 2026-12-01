//! Default-deny egress broker for contained AI agents.
//!
//! The decisions live in small pure modules ([`policy`], [`head`], [`credential`], [`http`]'s framing,
//! [`audit`]'s redactor) so they can be tested without a network. [`proxy`] and [`intercept`] are the
//! I/O glue that strings them together; [`tls`] mints the certificates intercept mode presents.

pub mod audit;
pub mod config;
pub mod credential;
pub mod head;
pub mod http;
pub mod intercept;
pub mod policy;
pub mod proxy;
pub mod rule;
pub mod session;
pub mod tls;
