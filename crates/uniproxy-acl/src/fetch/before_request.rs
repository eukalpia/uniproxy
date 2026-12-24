//! The fetches that a `set-var` of the global section may use: they need no request, no connection and
//! no server. HAProxy marks them `SMP_USE_CONST`.

const BEFORE_ANY_REQUEST: &[&str] = &[
    "act_conn",
    "always_false",
    "always_true",
    "bin",
    "bool",
    "date",
    "date_us",
    "dump_all_vars",
    "env",
    "h2_enabled",
    "hostname",
    "int",
    "ipv4",
    "ipv6",
    "master_id",
    "meth",
    "nbproc",
    "pid",
    "proc",
    "quic_enabled",
    "rand",
    "str",
    "tgroup",
    "thread",
    "uptime",
    "uuid",
    "var",
    "worker_id",
];

/// Whether the fetch `name` can be asked when there is no request.
pub fn before_any_request(name: &str) -> bool {
    BEFORE_ANY_REQUEST.contains(&name)
}
