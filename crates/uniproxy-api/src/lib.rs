//! Sans-IO core of the runtime API: the stats socket / master CLI command language of HAProxy
//! (management.txt 9.3 and 9.4).
//!
//! The crate parses command lines into [`Command`] values and executes them against a
//! [`Backend`] that the embedding runtime implements. It opens no sockets and reads no
//! configuration. Permission levels are enforced in [`execute`]; see [`keywords::DOCUMENTED`]
//! for the table.
//!
//! ```text
//! let cmds = parse_line("show info;show stat")?;
//! let mut session = Session::new(Level::User);
//! for cmd in &cmds {
//!     let reply = execute(cmd, &mut session, &mut backend);
//! }
//! ```

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod backend;
pub mod certs;
pub mod command;
pub mod exec;
pub mod keywords;
pub mod level;
pub mod model;
pub mod parse;
pub mod render;

pub use certs::{CertDetails, CertFiles, CertInfo, CertListing};
pub use backend::{
    Backend, CliSocket, FrontendControl, MapMatch, MapRow, MapTable, ServerControl, StickTable,
    TableEntry, TableValue,
};
pub use command::{
    AdminState, Command, CounterScope, DataFilter, Format, FrontendCmd, HealthState, InfoOpts,
    MapCmd, MapEntry, MapKind, PromptMode, RateLimit, Secret, ServerCmd, ServerRef, Severity,
    StatOpts, StatTarget, TableQuery, Weight,
};
pub use exec::{Response, Session, execute};
pub use level::Level;
pub use model::{
    Activity, DATA_TYPES, INFO_FIELDS, Info, MapSummary, ProxyKind, Resolver, STAT_FIELDS,
    ServerConn, ServerConns, ServerState, StatRow, TableSummary,
};
pub use parse::{
    Limits, ParseError, parse_line, parse_line_with_payload, parse_text, parse_with_limits,
    payload_pattern,
};
pub use render::{
    render_activity, render_backends, render_cli_sockets, render_help, render_info,
    render_libs, render_servers_conn, render_servers_state, render_stat, render_threads,
};
