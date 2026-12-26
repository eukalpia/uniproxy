//! The limit on open files, and how many connections fit under it. A proxy that has no descriptor
//! left can neither take a client nor reach a server for those it has; so it takes no more
//! clients than it can serve, and the others wait in the queue of the system.

use uniproxy_config::model::{Action, Config};
use uniproxy_io::rlimit;
use uniproxy_rt::note;

/// A client, and the server that is asked for it.
const PER_CONNECTION: u64 = 2;

/// For what else is open: listeners, logs, health checks, the admin port, connections that wait
/// for the next request.
const OTHERS: u64 = 1024;

/// For the files that the sites send, which stay open between requests, and those of the caches on the
/// disk.
const FILES: u64 = 4096;

/// For the pipes that large bodies go through, each of which has two ends.
const PIPES: u64 = 2048;

/// With fewer files than this there are no pipes: clients come first, and bodies can be copied.
const FEW: u64 = 8192;

/// What may be open at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Room {
    pub connections: u32,
    /// Files that a site sends.
    pub files: usize,
    pub pipes: usize,
}

/// Sets the limit on open files and says what may be open at once under it: the connections that
/// `limits.max_connections` wants, or as many as there is room for, and files if a site sends some.
///
/// The limit is `run.max_open_files`; without it, as much as the system and `run.open_files_hard` allow. What the system refuses is an error with `run.strict_limits`, and a note otherwise.
pub(crate) fn divide(config: &Config) -> Result<Room, String> {
    let (run, wanted) = (&config.run, config.limits.max_connections);
    let mut routes = config.sites.iter().flat_map(|site| &site.routes);
    let files = routes.any(|r| matches!(&r.action, Action::Proxy(p) if p.files.is_some()))
        || config.sites.iter().any(|site| site.cache.as_ref().is_some_and(|c| c.disk.is_some()));
    let pipes = if cfg!(target_os = "linux") { config.limits.max_pipes.map_or(PIPES, |n| u64::from(n) * 2) } else { 0 };
    let needed = u64::from(wanted) * PER_CONNECTION + OTHERS + of(files, FILES) + pipes;
    if run.max_open_files.is_some() || run.open_files_hard.is_some() {
        match rlimit::set_open_files(run.max_open_files, run.open_files_hard) {
            Ok(()) => {}
            Err(e) if run.strict_limits => return Err(format!("run.max_open_files: {e}")),
            Err(e) => note!("run.max_open_files: {e}; the limit stays as the system set it"),
        }
    }
    let limit = match run.max_open_files {
        Some(_) => rlimit::open_files().map(|(soft, _)| soft),
        None => {
            let most = run.open_files_hard.unwrap_or(u64::MAX);
            // First what all that takes, for which root may raise the hard limit. Then all that the system allows: a
            // client of HTTP/2 or HTTP/3 may have a hundred requests at once, each with a server of its own.
            let raised = rlimit::raise_open_files(needed.min(most)).and_then(|_| rlimit::open_files());
            raised.and_then(|(_, hard)| rlimit::raise_open_files(hard.min(most)))
        }
    };
    let limit = limit.map_err(|e| format!("the limit on open files: {e}"))?;
    let Room { connections: fit, files, pipes } = room(limit, files, pipes);
    if fit >= wanted {
        return Ok(Room { connections: wanted, files, pipes });
    }
    let short = format!("{limit} open files are allowed, and limits.max_connections: {wanted} takes {needed}");
    if run.strict_limits {
        return Err(format!("run.strict_limits: {short}"));
    }
    note!("note: {short}: at most {fit} connections at once, the others wait (ulimit -n, LimitNOFILE=, run.max_open_files)");
    Ok(Room { connections: fit, files, pipes })
}

fn of(there: bool, n: u64) -> u64 {
    if there { n } else { 0 }
}

/// What fits under a limit of `limit` open files, `pipes` of which are wanted for pipes.
fn room(limit: u64, files: bool, pipes: u64) -> Room {
    let others = OTHERS.min(limit / 4);
    let files = of(files, FILES.min(limit / 8));
    let pipes = of(limit >= FEW, pipes.min(limit / 16));
    let connections = u32::try_from((limit - others - files - pipes) / PER_CONNECTION).unwrap_or(u32::MAX).max(1);
    Room { connections, files: files as usize, pipes: pipes as usize / 2 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_leave_room_for_the_rest() {
        let alone = |limit| {
            let Room { connections, files, pipes } = room(limit, false, 0);
            assert_eq!((files, pipes), (0, 0));
            connections
        };
        assert_eq!(alone(201_024), 100_000);
        assert_eq!(alone(1024), 384);
        assert_eq!(alone(256), 96);
        assert_eq!(alone(0), 1);
        assert_eq!(alone(u64::MAX), u32::MAX);
        assert_eq!(room(205_120, true, 0), Room { connections: 100_000, files: 4096, pipes: 0 });
        assert_eq!(room(207_168, true, PIPES), Room { connections: 100_000, files: 4096, pipes: 1024 });
        assert_eq!(room(1024, true, PIPES), Room { connections: 320, files: 128, pipes: 0 });
        for limit in [3, 64, 1000, 4096, 65_536, 1 << 20] {
            for (files, pipes) in [(false, 0), (true, 0), (true, PIPES)] {
                let Room { connections, files, pipes } = room(limit, files, pipes);
                assert!(u64::from(connections) * PER_CONNECTION + (files + 2 * pipes) as u64 <= limit, "{limit}");
            }
        }
    }
}
