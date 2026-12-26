//! The syslog servers of the configuration that have a name. All names are looked up at the same time, and nobody
//! waits for them for long. If they are not known when the logs are opened, whoever writes there asks as well.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_config::Config;
use uniproxy_config::model::RunAs;
use uniproxy_log::{Found, LogDirective, Server};
use uniproxy_rt::note;

use crate::lifecycle::after_crash;

/// How long the names are waited for when somebody is there to read what is wrong, and when the clients
/// wait for a worker that takes the place of one that has crashed.
const PATIENCE: [Duration; 2] = [Duration::from_secs(10), Duration::from_secs(1)];

/// Whether they are asked for only when this process is another user: with the rights of root it listens to nobody it
/// need not. In a chroot the system would not find its own files any more, so there it is asked before.
pub(crate) fn may_wait(run: &RunAs) -> bool {
    uniproxy_io::effective_uid() == 0 && run.chroot.is_none() && (run.user.is_some() || run.group.is_some())
}

/// Their addresses. A name that is not found is an error that says where it stands; only after a crash the
/// worker says it and serves, and those that write to the server ask for its name again and again.
pub(crate) fn find(config: &Config) -> Result<Arc<Found>, String> {
    let named = named(config);
    if named.is_empty() {
        return Ok(Arc::default());
    }
    let found = Found::look_up(named.iter().map(|(server, _)| server.clone()), PATIENCE[usize::from(after_crash())]);
    let missing: Vec<String> = named.iter().filter_map(|(server, place)| found.of(server).err().map(|e| format!("{place}: {e}"))).collect();
    if !missing.is_empty() && !after_crash() {
        return Err(missing.join("\n"));
    }
    missing.iter().for_each(|m| note!("warning: {m}; going on without it, and asking again"));
    Ok(Arc::new(found))
}

/// Every server with a name, and where it stands in the configuration.
fn named(config: &Config) -> Vec<(Server, String)> {
    let targets = config.log_targets().filter_map(|t| {
        let server = LogDirective::parse(&t.text).ok()?.destination.server()?.clone();
        Some((server, format!("{}:{}:{}: неверная директива log", t.file, t.line, t.col)))
    });
    let of_rings = config.rings.iter().flat_map(|r| &r.servers).map(|s| (s.server.clone(), format!("{}:{}: неверный адрес сервера журнала", s.file, s.line)));
    targets.chain(of_rings).filter(|(server, _)| server.addr().is_none()).collect()
}
