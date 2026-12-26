//! HAProxy-compatible samples, fetches, converters, matchers and ACL conditions.
//!
//! Data flow, as in HAProxy (configuration.txt section 7):
//! `fetch(args) [,converter(args)]* [-m method] [-i ...] patterns` → bool.
//!
//! - [`sample::Sample`]: a typed value (bool, int, ip, string, binary).
//! - [`ctx::Ctx`]: what a fetch can see about the current request/connection. The HTTP and
//!   TCP layers implement it; tests use [`ctx::TestCtx`].
//! - `fetch` module: the fetch table (`src`, `path`, `hdr(name)`, ...).
//! - `conv` module: converters (`lower`, `map(...)`, `base64`, ...).
//! - `pattern` module: matching methods (`-m str|beg|end|sub|reg|ip|int|found|len|dom|dir|bool`)
//!   and flags (`-i`, `-n`, `-f file`, `-u`, `--`).
//! - `cond` module: conditions (`acl` names, `{ anonymous }`, `!`, `||`, implicit AND) and
//!   their parser from HAProxy syntax.
//!
//! Hot-path rule: evaluating a compiled condition does not allocate unless a converter
//! has to build a new string (and then into a reusable scratch buffer).

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod cast;
pub mod cond;
pub mod conn_error;
pub mod conv;
pub mod ctx;
pub mod fact;
pub mod fetch;
pub mod lists;
pub mod mmdb;
pub mod names;
pub mod pattern;
pub mod rdp;
pub mod sample;
pub mod stick;
pub mod tls;
pub mod var_cond;
pub mod wire;
