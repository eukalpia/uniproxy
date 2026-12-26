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

pub mod acme;
pub use acme::AcmeControl;
pub mod backend;
pub mod errors;
pub mod events;
pub mod fields;
pub mod filters;
pub mod certs;
pub mod crt_lists;
pub mod command;
pub mod exec;
pub mod keywords;
pub mod level;
pub mod model;
pub mod parse;
pub mod quic;
pub mod schema;
pub mod render;
pub mod roster;
pub mod sess;
pub mod state_file;
pub mod talk;
pub mod trace;
pub mod trust;
pub mod peers;
pub mod vrrp;
pub mod ocsp;

pub use certs::{CertDetails, CertFiles, CertInfo, CertListing};
pub use ocsp::{OcspEntry, OcspFiles, OcspFormat};
pub use crt_lists::{CrtListFiles, SniLine};
pub use trace::{TRACE_RING, TraceSettings, TraceSource, TraceState};
pub use trust::{CrlDetails, FileKind, TrustFiles, TrustInfo, TrustItem, TrustListing};
pub use backend::{
    Backend, CliSocket, EventRing, FrontendControl, MapMatch, MapRow, MapTable, ServerControl, StickTable,
    TableEntry, TableValue,
};
pub use command::{
    AdminState, BackendCmd, Command, CounterScope, DataFilter, ErrorSide, EventsOptions, Format, WaitCondition, FrontendCmd, HealthState, InfoOpts,
    MapCmd, MapEntry, MapKind, PromptChange, PromptMode, RateLimit, Secret, ServerCmd, ServerRef, Severity,
    StatOpts, StatTarget, TableKey, TableQuery, TrustOp, Weight,
};
pub use talk::{Raw, RawPayload, RawStep, Step, Talk};
pub use exec::{MAX_SESSIONS_SHOWN, MAX_SHOW_BYTES, OF_OPERATORS, Response, Session, WAIT_USAGE, execute, execute_alone, hide_variable, is_left_out};
pub use level::Level;
pub use roster::{Purged, Roster, RosterCmd};
pub use errors::render_errors;
pub use events::MAX_EVENT_LINES;
pub use quic::{QuicFilter, QuicFormat, QuicQuery, QuicRequest, QuicRow};
pub use sess::{SessOf, SessQuery, SessionRow, SessionRows};
pub use model::{
    ErrorReport,
    Activity, DATA_TYPES, Info, MapSummary, ProxyKind, Resolver,
    ServerConn, ServerConns, ServerState, StatRow, TableSummary, ThreadActivity,
};
pub use parse::{
    Limits, ParseError, parse_line, parse_line_with_payload, parse_text, parse_text_with_limits, parse_with_limits,
    payload_pattern,
};
pub use render::{
    render_activity, render_backends, render_cli_sockets, render_info,
    render_libs, render_servers_conn, render_servers_state, render_stat, render_threads, stat_begin, stat_end, stat_row,
};
