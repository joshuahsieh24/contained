//! Default-deny egress broker for contained AI agents.
//!
//! The decisions live in small pure modules ([`policy`], [`head`], [`audit`]'s redactor) so they can be tested
//! without a network. [`proxy`] is the I/O glue that strings them together.

pub mod audit;
pub mod config;
pub mod credential;
pub mod head;
pub mod http;
pub mod policy;
pub mod proxy;
pub mod tls;
