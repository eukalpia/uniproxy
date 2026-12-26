//! Servers that come and go: `add server`, `del server`, `purge server`.

use std::sync::Arc;
use std::time::Duration;

use uniproxy_api::{Purged, Roster, ServerRef};
use uniproxy_core::health::check_with_alert;
use uniproxy_core::lb::{NameTaken, Pool, Server, Stays};
use uniproxy_core::overview::{self, Backend, Overview};
use uniproxy_rt::{self as rt, note};
use uniproxy_stats::Registry;

use super::Api;

/// How often a server that is to go is looked at.
const POLL: Duration = Duration::from_millis(50);

impl<'a> Api<'a> {
    fn owned(&self, name: &str) -> Result<(&'a Overview, &'a Backend), String> {
        let all = self.admin.proxies.iter().flat_map(|p| p.backends.iter().map(move |b| (p, b)));
        all.into_iter().find(|(_, b)| super::names(b, name)).ok_or_else(|| "No such backend.".into())
    }
}

/// `add server` gave it this name, or the configuration: an address is no name here.
fn named(pool: &Pool, name: &str) -> Result<Arc<Server>, String> {
    let found = match super::numbered(name) {
        Some(id) => pool.servers().iter().find(|s| s.id() == id).cloned(),
        None => pool.server_named(name),
    };
    found.ok_or_else(|| "No such server.".into())
}

impl Roster for Api<'_> {
    fn keywords(&self) -> Vec<&'static str> {
        self.admin.maker.iter().flat_map(|m| m.keywords()).collect()
    }

    fn add(&mut self, to: &ServerRef, words: &[String]) -> Result<Vec<String>, String> {
        let (owner, backend) = self.owned(&to.backend)?;
        if backend.pool.server_named(&to.server).is_some() {
            return Err(NameTaken.to_string());
        }
        let maker = self.admin.maker.as_ref().ok_or("Servers cannot be added here.")?;
        let made = maker.make(owner.mode, &backend.name, &to.server, words)?;
        let spec = &made.newcomer.spec;
        if let Some(other) = backend.pool.servers().iter().find(|s| spec.number != 0 && s.id() == spec.number) {
            return Err(format!("custom id {} already used by server '{}'", spec.number, other.name()));
        }
        let has = |guid: &str| self.backends().any(|b| b.pool.servers().iter().any(|s| s.guid() == Some(guid)));
        if let Some(guid) = spec.guid.as_deref().filter(|g| has(g)) {
            return Err(crate::guid_taken(guid));
        }
        let tracked = match &made.track {
            Some((of, server)) => Some(named(&self.owned(of.as_ref().unwrap_or(&to.backend))?.1.pool, server)?),
            None => None,
        };
        let server = overview::add_server(&owner.stats, backend, made.newcomer.spec).map_err(|e| e.to_string())?;
        if let Some(tracked) = &tracked {
            server.track(tracked);
        }
        if let Some(check) = &made.newcomer.check {
            check_with_alert(&server, check, Duration::ZERO, made.newcomer.alert.clone());
        }
        note!("server {}/{} added by the runtime API, in maintenance until it is enabled", backend.name, server.name());
        Ok(made.warnings)
    }

    fn del(&mut self, server: &ServerRef) -> Result<(), String> {
        let (owner, backend) = self.owned(&server.backend)?;
        let server = named(&backend.pool, &server.server)?;
        remove(&owner.stats, backend, &server).map_err(|e| e.to_string())
    }

    fn purge(&mut self, server: &ServerRef) -> Result<bool, String> {
        let (owner, backend) = self.owned(&server.backend)?;
        let server = named(&backend.pool, &server.server)?;
        retire(owner, backend, &server).map_err(|e| e.to_string())
    }

    fn purge_all(&mut self, backend: &str) -> Result<Purged, String> {
        let (owner, backend) = self.owned(backend)?;
        let mut done = Purged::default();
        for server in backend.pool.servers().iter() {
            match retire(owner, backend, server) {
                Ok(true) => done.removed += 1,
                Ok(false) => done.scheduled += 1,
                Err(_) => done.skipped += 1,
            }
        }
        Ok(done)
    }
}

fn remove(stats: &Registry, backend: &Backend, server: &Arc<Server>) -> Result<(), Stays> {
    overview::remove_server(stats, &backend.pool, server)?;
    note!("server {}/{} removed by the runtime API", backend.name, server.name());
    Ok(())
}

/// Takes a server out now, or as soon as nothing uses it. Returns whether it is gone.
fn retire(owner: &Overview, backend: &Backend, server: &Arc<Server>) -> Result<bool, Stays> {
    if server.is_needed() {
        return Err(Stays::Named);
    }
    let waits = server.is_leaving();
    server.retire();
    match remove(&owner.stats, backend, server) {
        Err(Stays::InUse) => {}
        done => return done.map(|()| true),
    }
    if !waits {
        let (stats, backend, server) = (owner.stats.clone(), backend.clone(), server.clone());
        rt::spawn(async move {
            // Until it is gone, or somebody has changed its state and keeps it.
            while server.is_leaving() && remove(&stats, &backend, &server) == Err(Stays::InUse) {
                rt::sleep(POLL).await;
            }
        });
    }
    Ok(false)
}
