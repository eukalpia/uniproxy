//! What the importers of foreign configurations share: diagnostics with lines, the reading of files, how
//! values are written into YAML, and the last check of the result by UniProxy itself.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod diag;
pub mod output;
pub mod read_file;
pub mod refused;
pub mod text;
