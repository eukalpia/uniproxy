//! Distributed tracing without I/O: the W3C trace context ([`context`]), ids ([`ids`]), the
//! sampling decision ([`Ratio`]), a span ([`Span`]) and the OTLP form of spans ([`otlp`]).

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod context;
pub mod ids;
pub mod otlp;
mod sample;
mod span;

pub use sample::Ratio;
pub use span::{Kind, Span, Value, cut};
