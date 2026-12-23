//! The limit on open files, and how many connections fit under it. A proxy that has no descriptor
//! left can neither take a client nor reach a server for those it has; so it takes no more
//! clients than it can serve, and the others wait in the queue of the system.

use uniproxy_config::model::RunAs;
use uniproxy_io::rlimit;
use uniproxy_rt::note;

/// A client, and the server that is asked for it.
const PER_CONNECTION: u64 = 2;

/// For what else is open: listeners, logs, health checks, the admin port, connections that wait
/// for the next request.
const OTHERS: u64 = 1024;

/// Sets the limit on open files and says how many connections may be open at once: `wanted`
/// (`limits.max_connections`), or as many as the limit has room for.
///
/// The limit is `run.max_open_files`; without it, what `wanted` takes, as far as the system
/// and `run.open_files_hard` allow. What the system refuses is an error with `run.strict_limits`, and a note otherwise.
pub(crate) fn connections(run: &RunAs, wanted: u32) -> Result<u32, String> {
    let needed = u64::from(wanted) * PER_CONNECTION + OTHERS;
    if run.max_open_files.is_some() || run.open_files_hard.is_some() {
        match rlimit::set_open_files(run.max_open_files, run.open_files_hard) {
            Ok(()) => {}
            Err(e) if run.strict_limits => return Err(format!("run.max_open_files: {e}")),
            Err(e) => note!("run.max_open_files: {e}; the limit stays as the system set it"),
        }
    }
    let limit = match run.max_open_files {
        Some(_) => rlimit::open_files().map(|(soft, _)| soft),
        None => rlimit::raise_open_files(needed.min(run.open_files_hard.unwrap_or(u64::MAX))),
    };
    let limit = limit.map_err(|e| format!("the limit on open files: {e}"))?;
    let fit = room(limit);
    if fit >= wanted {
        return Ok(wanted);
    }
    let short = format!("{limit} open files are allowed, and limits.max_connections: {wanted} takes {needed}");
    if run.strict_limits {
        return Err(format!("run.strict_limits: {short}"));
    }
    note!("note: {short}: at most {fit} connections at once, the others wait (ulimit -n, LimitNOFILE=, run.max_open_files)");
    Ok(fit)
}

/// How many connections fit under a limit of `limit` open files.
fn room(limit: u64) -> u32 {
    let others = OTHERS.min(limit / 4);
    u32::try_from((limit - others) / PER_CONNECTION).unwrap_or(u32::MAX).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_leave_room_for_the_rest() {
        assert_eq!(room(201_024), 100_000);
        assert_eq!(room(1024), 384);
        assert_eq!(room(256), 96);
        assert_eq!(room(0), 1);
        assert_eq!(room(u64::MAX), u32::MAX);
        for limit in [3, 64, 1000, 4096, 65_536, 1 << 20] {
            assert!(u64::from(room(limit)) * PER_CONNECTION < limit, "{limit}");
        }
    }
}
