//! The second half of the start. When everything is open and read, the process becomes the user that it runs as; and
//! only then it speaks with others: who answers it must not find it with the rights of root. All of it is done
//! before the first client comes.

use std::path::Path;
use std::sync::Arc;

use uniproxy_config::Config;
use uniproxy_config::model::RunAs;
use uniproxy_core::agents::AgentSet;
use uniproxy_core::health::{Begun, Checks};
use uniproxy_core::lb::Pool;
use uniproxy_core::names::Names;
use uniproxy_core::overview::Overview;
use uniproxy_log::Around;
use uniproxy_rt::note;
use uniproxy_tls::ServedCerts;

use super::{Services, ocsp_policy};
use crate::{lifecycle, log_forward, log_servers, rings, server_state, servers, stats_file};

/// What waits until the servers have the addresses of their names.
pub(super) struct Waiting {
    pub(super) checked: Vec<(Arc<Pool>, Checks)>,
    /// What an earlier process has known of the servers.
    pub(super) saved: Vec<server_state::Loaded>,
    /// The rules ask whether certificates of clients are revoked, and these are the ones that may have issued them.
    pub(super) issuers: Option<Arc<ServedCerts>>,
}

impl Services {
    /// The statistics of everything that has servers.
    fn overviews(&self) -> Vec<Overview> {
        let of_tcp = (!self.tcp.is_empty()).then(|| self.meters.overview().clone());
        self.http.iter().map(|h| h.svc.overview()).chain(of_tcp).chain(self.udp.overview()).collect()
    }

    /// `stats_file`: this process writes it at its end. With a chroot that is in there, and so it is read there, too.
    pub(super) fn read_counters(&self, config: &Config, dir: Option<&Path>) {
        if let Some(file) = &config.stats_file {
            stats_file::start(file, dir, self.overviews());
            lifecycle::at_the_end(stats_file::save);
        }
    }

    /// Looks up the names of the servers and the peers, those for which `now` says yes. The servers have their addresses
    /// then, if somebody knows them, and follow them from now on.
    fn find_servers(&self, config: &Config, now: impl Fn(&Names) -> bool) -> Result<(), String> {
        if now(&self.names) {
            servers::look_up(config, &self.names)?;
            let of_sites = self.http.iter().flat_map(|h| h.svc.pools());
            let of_tcp = self.tcp.iter().flat_map(|t| std::iter::once(&t.pool).chain(t.routes.iter().map(|r| &r.pool)));
            for pool in of_sites.chain(of_tcp).chain(self.udp.each.iter().map(|u| &u.pool)) {
                pool.servers().iter().for_each(|server| self.names.attach(server));
            }
        }
        self.peers.as_ref().map_or(Ok(()), |p| p.find_members(now))
    }

    /// The servers have their addresses: now they get what an earlier process has known of them, and the state that they
    /// have until their first check.
    fn begin_servers(&self, Waiting { checked, saved, .. }: Waiting, config: &Config, dir: Option<&Path>) {
        let overviews = self.overviews();
        saved.iter().for_each(|file| file.apply(&overviews, &checked));
        if let Some(state) = &config.server_state {
            if writes_in_chroot(config) {
                server_state::read_own(state, dir).apply(&overviews, &checked);
            }
            server_state::keep(state, dir, overviews);
        }
        let begun = checked.into_iter().map(|(pool, checks)| Begun::of(pool, checks)).collect();
        *self.checks.lock().unwrap_or_else(|p| p.into_inner()) = begun;
    }

    /// Before root becomes another user: makes the place where that one will write certificates. (Within a
    /// chroot it is the operator who makes it.)
    pub(crate) fn make_storage(&self, run: &RunAs) -> Result<(), String> {
        if uniproxy_io::effective_uid() == 0
            && run.chroot.is_none()
            && let (Some(user), group) = lifecycle::identity(run)?
            && let Some(http) = &self.http
        {
            let (uid, gid) = (Some(user.uid), group.or(Some(user.gid)));
            http.acme.lock().unwrap_or_else(|p| p.into_inner()).iter().for_each(|acme| acme.make_storage(uid, gid));
            http.internal.lock().unwrap_or_else(|p| p.into_inner()).iter().for_each(|internal| internal.make_storage(uid, gid));
        }
        Ok(())
    }

    /// Whatever speaks with others, or begins with what they say, once the process is the user that it stays (after
    /// [`lifecycle::drop_privileges`]). No client comes before it is done.
    pub(crate) fn start_after_drop(&self, config: &Config, dir: Option<&Path>) -> Result<(), String> {
        self.find_servers(config, |names| !needs_files(config, names))?;
        if let Some(mut waiting) = self.waiting.lock().unwrap_or_else(|p| p.into_inner()).take() {
            if let Some(issuers) = waiting.issuers.take() {
                let revocations = uniproxy_tls::Revocations::start(ocsp_policy(&config.tls.ocsp), move || issuers.client_issuers());
                self.lookups.ask_about_certs(revocations.map_err(|e| format!("tls.ocsp: {e}"))?);
            }
            self.begin_servers(waiting, config, dir);
        }
        if config.run.chroot.is_some() {
            self.read_counters(config, dir);
        }
        self.find_log_servers(config)?;
        let agents = std::mem::take(&mut *self.agents.lock().unwrap_or_else(|p| p.into_inner()));
        if !agents.is_empty() {
            self.lookups.ask_agents(Arc::new(AgentSet::start(agents)?));
        }
        if let Some(http) = &self.http {
            lifecycle::unless_after_crash(http.svc.start_disk_caches())?;
            if let Some(internal) = http.internal.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
                lifecycle::unless_after_crash(internal.begin(std::time::SystemTime::now()))?;
            }
        }
        let acme = self.http.as_ref().map(|h| h.acme.lock().unwrap_or_else(|p| p.into_inner()));
        if let Some(acme) = acme.as_ref().and_then(|acme| acme.as_ref()) {
            acme.check_storage(config.run.user.as_deref());
        }
        if config.run.chroot.is_some() && acme.is_some_and(|acme| acme.is_some()) {
            note!(
                "warning: run.chroot is set while ACME is enabled; ensure the ACME state directory, \
                 CA trust store, and resolver configuration exist inside the chroot"
            );
        }
        Ok(())
    }

    /// The names of the log servers, if they are not known yet: one that is not found is an error here, too. Then the
    /// rings begin to send.
    fn find_log_servers(&self, config: &Config) -> Result<(), String> {
        if !self.log_names_wait {
            return rings::forward(&self.around, &config.rings);
        }
        let names = log_servers::find(config)?;
        log_forward::check_loops(&config.log_forwards, &config.log.targets, &names)?;
        rings::forward(&Around { names, rings: self.around.rings.clone(), patient: self.around.patient }, &config.rings)
    }

    /// Makes the directories that the process could not make as the user that it will run as, and asks the system for
    /// what it would not find in a chroot.
    pub(crate) fn before_drop(&self, config: &Config) -> Result<(), String> {
        self.find_servers(config, |names| needs_files(config, names))?;
        let Some(http) = &self.http else { return Ok(()) };
        lifecycle::unless_after_crash(http.svc.make_cache_dirs(lifecycle::owner(&config.run)?, config.run.chroot.as_deref()))
    }
}

/// Whether the names are to be looked up before the process enters its chroot: the system reads its own files for
/// that, and in there it may have none.
fn needs_files(config: &Config, names: &Names) -> bool {
    config.run.chroot.is_some() && names.asks_system()
}

/// Whether this process writes the state of the servers itself, and from within a chroot. (A master writes it for its
/// workers, and is in none.)
pub(super) fn writes_in_chroot(config: &Config) -> bool {
    config.run.chroot.is_some() && std::env::var_os(crate::supervisor::WORKER_ENV).is_none()
}
