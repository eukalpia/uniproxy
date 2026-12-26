//! The limit on open files, and how many connections fit under it. A proxy that has no descriptor
//! left can neither take a client nor reach a server for those it has; so it takes no more
//! clients than it can serve, and the others wait in the queue of the system.

use uniproxy_config::model::{Action, Config, UdpListener};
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Room {
    pub connections: u32,
    /// Sessions of each UDP listener, each with a socket to a server.
    pub sessions: Vec<u32>,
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
    let sessions: Vec<Option<u32>> = config.udp.iter().map(|u| u.max_sessions).collect();
    let needed = u64::from(wanted) * PER_CONNECTION + OTHERS + of(files, FILES) + pipes + all_sessions(&sessions);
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
    let Room { connections: fit, sessions: fits, files, pipes } = room(limit, files, pipes, &sessions);
    // (Those that nobody has asked for are as many as there is room for, without a word.)
    if let Some((most, u)) = sessions.iter().zip(&fits).zip(&config.udp).find_map(|((wanted, fit), u)| wanted.filter(|n| n > fit).map(|_| (*fit, u))) {
        let short = format!("udp {}: {limit} open files are allowed: at most {most} sessions, and not as many as max_sessions says", u.base.listen);
        if run.strict_limits {
            return Err(format!("run.strict_limits: {short}"));
        }
        note!("note: {short} (ulimit -n, LimitNOFILE=, run.max_open_files)");
    }
    // Without sites and TCP listeners there are no connections to have room for.
    let connections = !(config.sites.is_empty() && config.tcp.is_empty() && config.log_forwards.is_empty());
    if fit >= wanted || !connections {
        return Ok(Room { connections: fit.min(wanted), sessions: fits, files, pipes });
    }
    let short = format!("{limit} open files are allowed, and limits.max_connections: {wanted} takes {needed}");
    if run.strict_limits {
        return Err(format!("run.strict_limits: {short}"));
    }
    note!("note: {short}: at most {fit} connections at once, the others wait (ulimit -n, LimitNOFILE=, run.max_open_files)");
    Ok(Room { connections: fit, sessions: fits, files, pipes })
}

fn of(there: bool, n: u64) -> u64 {
    if there { n } else { 0 }
}

/// The files that all these sessions take. `None`: the listener does not say how many it wants.
fn all_sessions(wanted: &[Option<u32>]) -> u64 {
    wanted.iter().map(|n| u64::from(n.unwrap_or(UdpListener::DEFAULT_SESSIONS))).sum()
}

/// How many sessions each listener may have, all together a quarter of the open files at most; or half of them,
/// if the configuration says how many it wants. Those that say it get it before the others share the rest.
fn sessions_of(limit: u64, wanted: &[Option<u32>]) -> Vec<u32> {
    let is_said = wanted.iter().any(Option::is_some);
    let most = if is_said { limit / 2 } else { limit / 4 };
    let said: u64 = wanted.iter().flatten().map(|n| u64::from(*n)).sum();
    let others = wanted.iter().filter(|n| n.is_none()).count() as u64;
    // What is said may take all but one session for each of the others.
    let for_said = most.saturating_sub(others);
    let rest = most.saturating_sub(said.min(for_said)).checked_div(others).unwrap_or(0).min(UdpListener::DEFAULT_SESSIONS.into());
    let share = |n: u32| if said <= for_said { n } else { (u128::from(n) * u128::from(for_said) / u128::from(said)) as u32 };
    wanted.iter().map(|n| n.map_or(rest as u32, share).max(1)).collect()
}

/// What fits under a limit of `limit` open files, `pipes` of which are wanted for pipes.
fn room(limit: u64, files: bool, pipes: u64, sessions: &[Option<u32>]) -> Room {
    let others = OTHERS.min(limit / 4);
    let files = of(files, FILES.min(limit / 8));
    let pipes = of(limit >= FEW, pipes.min(limit / 16));
    let sessions = sessions_of(limit, sessions);
    let taken = others + files + pipes + sessions.iter().map(|n| u64::from(*n)).sum::<u64>();
    let connections = u32::try_from(limit.saturating_sub(taken) / PER_CONNECTION).unwrap_or(u32::MAX).max(1);
    Room { connections, sessions, files: files as usize, pipes: pipes as usize / 2 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connections_leave_room_for_the_rest() {
        let alone = |limit| {
            let Room { connections, files, pipes, sessions } = room(limit, false, 0, &[]);
            assert_eq!((files, pipes, sessions.len()), (0, 0, 0));
            connections
        };
        assert_eq!(alone(201_024), 100_000);
        assert_eq!(alone(1024), 384);
        assert_eq!(alone(256), 96);
        assert_eq!(alone(0), 1);
        assert_eq!(alone(u64::MAX), u32::MAX);
        let of = |connections, files, pipes| Room { connections, files, pipes, sessions: Vec::new() };
        assert_eq!(room(205_120, true, 0, &[]), of(100_000, 4096, 0));
        assert_eq!(room(207_168, true, PIPES, &[]), of(100_000, 4096, 1024));
        assert_eq!(room(1024, true, PIPES, &[]), of(320, 128, 0));
        for limit in [8, 64, 1000, 4096, 65_536, 1 << 20] {
            for (files, pipes) in [(false, 0), (true, 0), (true, PIPES)] {
                for sessions in [&[][..], &[None], &[None, Some(1_000_000)]] {
                    let Room { connections, files, pipes, sessions } = room(limit, files, pipes, sessions);
                    let sessions: u64 = sessions.iter().map(|n| u64::from(*n)).sum();
                    assert!(u64::from(connections) * PER_CONNECTION + (files + 2 * pipes) as u64 + sessions <= limit, "{limit}");
                }
            }
        }
    }

    #[test]
    fn sessions_of_datagrams_have_their_share_and_leave_the_rest() {
        const D: u32 = UdpListener::DEFAULT_SESSIONS;
        // Enough for everybody, and for what is asked for.
        assert_eq!(sessions_of(1 << 20, &[None, Some(100_000)]), [D, 100_000]);
        // A quarter of all files by default, and a half if somebody wants more.
        assert_eq!(sessions_of(1024, &[None]), [256]);
        assert_eq!(sessions_of(1024, &[None, None]), [128, 128]);
        assert_eq!(sessions_of(65_536, &[Some(1_000_000)]), [32_768]);
        assert_eq!(sessions_of(65_536, &[Some(100)]), [100]);
        assert_eq!(room(1024, false, 0, &[None]).connections, 256);
        assert_eq!(sessions_of(0, &[None]), [1]);
        // A few are not made fewer because another listener says nothing.
        assert_eq!(sessions_of(65_536, &[Some(100), None]), [100, 32_668]);
        assert_eq!(sessions_of(65_536, &[None, Some(20_000), None]), [6384, 20_000, 6384]);
        assert_eq!(sessions_of(1024, &[Some(100), Some(200), None]), [100, 200, 212]);
        // Too many share what there is, and nobody is left without.
        assert_eq!(sessions_of(1024, &[Some(1000), Some(3000)]), [128, 384]);
        assert_eq!(sessions_of(1024, &[Some(1_000_000), None]), [511, 1]);
        assert_eq!(sessions_of(u64::MAX, &[Some(u32::MAX), None, Some(u32::MAX)]), [u32::MAX, D, u32::MAX]);
    }
}
