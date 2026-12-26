//! The response caches of the sites: what the configuration says of them, and those on the disk, which
//! all threads share and which begin with the process.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use uniproxy_cache::disk::{Disk, DiskConfig, Host, Volume};
use uniproxy_cache::{Cache, CacheConfig, Flights, Forgotten, Stale, Valid, fingerprint};
use uniproxy_config::Config;
use uniproxy_config::model::{ReplaceUse, Route, RuleText, Site, SiteCache, SsiUse, is_format};
use uniproxy_route::{RouteId, Router};
use uniproxy_rt::file::OwnDir;
use uniproxy_rt::{self as rt, note};

use super::HttpService;
use crate::decide::{host_without_port, unix_now};

/// `cache` of a site.
pub(crate) struct SiteCaches {
    memory: CacheConfig,
    forgotten: Arc<Forgotten>,
    flights: Arc<Flights>,
    disk: Option<OnDisk>,
    /// The hosts that routes of the site have their servers asked for, without a port.
    pub hosts: Vec<Vec<u8>>,
    /// How long a request waits for what another one fetches (`coalesce.wait`).
    pub wait: Duration,
    /// The same if there is an old answer (`stale.after`).
    pub after: Duration,
    /// Answers of a server in the place of which an old one is given (`stale.statuses`).
    pub errors: Vec<u16>,
}

struct OnDisk {
    path: PathBuf,
    config: DiskConfig,
    /// Once the process runs as the user that it is to run as.
    cache: OnceLock<Disk>,
}

/// How long a request waits for another one, if the configuration does not say it: only those that can do something
/// with an old answer do then.
const WAIT: Duration = Duration::from_secs(5);

impl SiteCaches {
    fn of(cache: &SiteCache, routes: &[Route], config_dir: Option<&Path>) -> Result<SiteCaches, String> {
        let mut valid = Valid::default();
        if let Some((status, _)) = cache.valid.iter().find(|(status, time)| !valid.set(*status, time.as_secs().max(u64::from(!time.is_zero())))) {
            return Err(format!("cache.valid: an answer with the status {status} is never stored"));
        }
        let secs = |time: Duration| time.as_secs();
        let stale = cache.stale.as_ref();
        let memory = CacheConfig {
            total_max_size: cache.size.0 as usize,
            max_object_size: cache.max_object.0 as usize,
            max_age: cache.max_age.as_secs().max(1),
            process_vary: cache.vary,
            stale: stale.map(|s| Stale { on: true, if_error: secs(s.if_error), while_revalidate: secs(s.while_revalidate), most: secs(s.max) }).unwrap_or_default(),
            keep: secs(cache.keep),
            valid,
            coalesce: cache.coalesce.is_some(),
            slice: cache.slice.map(|size| size.0),
            ..CacheConfig::new(cache.size.0 as usize)
        };
        memory.validate().map_err(|e| format!("cache: {e}"))?;
        let on_disk = |disk: &uniproxy_config::model::CacheDisk| {
            let config = DiskConfig { size: disk.size.0, max_object: disk.max_object.0, min_free: disk.min_free.0 };
            config.validate().map_err(|e| format!("cache.disk: {e}"))?;
            let path = config_dir.map_or_else(|| disk.path.clone(), |dir| dir.join(&disk.path));
            Ok::<_, String>(OnDisk { path, config, cache: OnceLock::new() })
        };
        let wait = cache.coalesce.unwrap_or(WAIT);
        let set = routes.iter().flat_map(|route| &route.headers.set).filter(|(name, _)| name.eq_ignore_ascii_case("host"));
        let mut hosts: Vec<Vec<u8>> = set.map(|(_, host)| host_without_port(host.as_bytes()).to_ascii_lowercase()).collect();
        hosts.sort_unstable();
        hosts.dedup();
        Ok(SiteCaches {
            memory,
            forgotten: Arc::default(),
            flights: Arc::default(),
            disk: cache.disk.as_ref().map(on_disk).transpose()?,
            hosts,
            wait,
            after: stale.map_or(wait, |s| s.after),
            errors: stale.map(|s| s.statuses.clone()).unwrap_or_default(),
        })
    }

    /// The cache of one thread.
    pub(crate) fn of_thread(&self) -> Option<Cache> {
        let disk = self.disk.as_ref().and_then(|disk| disk.cache.get()).cloned();
        Cache::with(self.memory, self.forgotten.clone(), disk, self.flights.clone()).ok()
    }
}

/// Per site.
pub(super) fn of_sites(config: &Config, config_dir: Option<&Path>, errors: &mut Vec<String>) -> Vec<Option<SiteCaches>> {
    let of = |site: &Site| {
        let made = SiteCaches::of(site.cache.as_ref()?, &site.routes, config_dir);
        made.map_err(|e| errors.push(format!("site {}: {e}", site.key()))).ok()
    };
    config.sites.iter().map(of).collect()
}

/// What stands for a route in the keys of a cache: two routes of a site have answers of their own.
pub(crate) enum Mark {
    /// Its place, as long as the process runs.
    Place([u8; 8]),
    /// What makes its answers. The next process may have other routes, and finds the files of this one.
    Shape([u8; 16]),
}

impl Mark {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Mark::Place(bytes) => bytes,
            Mark::Shape(bytes) => bytes,
        }
    }
}

/// Per route.
pub(super) fn marks(router: &Router) -> Vec<Mark> {
    let shape_of = |id| {
        let site = router.site_config(router.site_of(id));
        site.cache.as_ref()?.disk.as_ref()?;
        Some(shape(site, router.route_config(id)))
    };
    let shapes: Vec<Option<String>> = router.route_ids().map(shape_of).collect();
    let of = |(id, shape): (RouteId, &Option<String>)| {
        let Some(shape) = shape else { return Mark::Place((id.index() as u64).to_be_bytes()) };
        // Of two that are alike, one may be switched off (`be_unpublished`): then the servers tell them apart.
        let is_alone = shapes.iter().flatten().filter(|other| *other == shape).count() == 1;
        let servers = router.route_config(id).action.proxy().map(|p| p.backends.iter().map(|b| &b.addr).collect::<Vec<_>>());
        let servers = if is_alone { String::new() } else { format!("{servers:?}") };
        Mark::Shape(fingerprint(&[shape.as_bytes(), servers.as_bytes()]))
    };
    router.route_ids().zip(&shapes).map(of).collect()
}

/// All of the configuration that shapes the answers of a route on their way into the cache, or says which
/// requests it takes. What is stored under another shape is not used. The servers are not in it: one
/// more of them changes no answer. (Nor is the place in the file, which any edit changes.)
fn shape(site: &Site, route: &Route) -> String {
    let texts = |rules: &[RuleText]| rules.iter().map(|r| r.text.clone()).collect::<Vec<_>>();
    let acls: Vec<_> = site.acls.iter().map(|acl| (&acl.name, &acl.body.text)).collect();
    let matcher = &route.matcher;
    let replaced = |r: &Option<ReplaceUse>| match r {
        Some(ReplaceUse::On(r)) => Some((r.strings.iter().map(|s| (s.from.clone(), s.to.text.clone(), s.once)).collect::<Vec<_>>(), r.types.clone(), r.ignore_case)),
        Some(ReplaceUse::Off) | None => None,
    };
    let around = |r: &Option<ReplaceUse>| match r {
        Some(ReplaceUse::On(r)) if r.before.is_some() || r.after.is_some() => format!("{:?}", [&r.before, &r.after].map(|t| t.as_ref().map(|t| &t.text))),
        _ => String::new(),
    };
    // (Answers with texts that were made for one request are not stored any more.)
    let is_for_one = |r: &Option<ReplaceUse>| match r {
        Some(ReplaceUse::On(r)) => r.strings.iter().map(|s| &s.to).chain(&r.before).chain(&r.after).any(is_format),
        Some(ReplaceUse::Off) | None => false,
    };
    // (Without the key the shape is the one that it was before there was such a key.)
    let used = if route.replace.is_some() { &route.replace } else { &site.replace };
    let replace = replaced(used).map(|r| format!("{r:?}")).unwrap_or_default() + &around(used) + if is_for_one(used) { "for one" } else { "" };
    let ssi = match route.ssi.as_ref().or(site.ssi.as_ref()) {
        Some(ssi @ SsiUse::On(_)) => format!("{ssi:?}"),
        Some(SsiUse::Off) | None => String::new(),
    };
    let of_site = (site.key(), acls, texts(&site.http_request), texts(&site.http_response), &site.response_headers, &site.compress, &site.decompress, texts(&site.spoe));
    let of_route = (texts(&route.http_request), texts(&route.http_response), &route.headers, &route.response_headers, texts(&route.spoe));
    let takes = (route.name.as_ref().map(|n| &n.name), &matcher.path, &matcher.methods, &matcher.headers, &matcher.query, matcher.cond.as_ref().map(|c| &c.text));
    format!("{of_site:?}{of_route:?}{takes:?}{replace}{ssi}")
}

impl HttpService {
    fn on_disk(&self) -> impl Iterator<Item = (&String, &SiteCaches, &OnDisk)> {
        self.site_keys.iter().zip(&self.site_caches).filter_map(|(host, caches)| {
            let caches = caches.as_ref()?;
            Some((host, caches, caches.disk.as_ref()?))
        })
    }

    /// Makes the directories of the caches on the disk, if they are missing, for the user and the group
    /// `owner`; without them for the one that the process runs as. `root`: what will be the root of the
    /// file system by the time they are used (`run.chroot`).
    pub fn make_cache_dirs(&self, owner: Option<(u32, u32)>, root: Option<&Path>) -> Result<(), String> {
        for (host, _, disk) in self.on_disk() {
            let path = match root {
                Some(root) => root.join(disk.path.strip_prefix("/").unwrap_or(&disk.path)),
                None => disk.path.clone(),
            };
            OwnDir::make(&path, owner).map_err(|e| format!("site {host}: cache.disk {}: {e}", path.display()))?;
        }
        Ok(())
    }

    /// Begins with the caches on the disk. The process runs as the user that it stays by now, and no
    /// thread serves yet.
    pub fn start_disk_caches(&self) -> Result<(), String> {
        // (The configuration has looked at the paths. A link of the system or a mount may still lead to one place.)
        let taken = RefCell::new(HashMap::new());
        self.start_disk_caches_in(|path| {
            let dir = OwnDir::open(path)?;
            match taken.borrow_mut().insert(dir.id()?, path.to_owned()) {
                None => Ok(Box::new(dir)),
                Some(other) => Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("it is the same directory as {}, which another site has", other.display()))),
            }
        })
    }

    /// The same with directories that `open` opens. (The tests have some on a disk that is slow.)
    pub fn start_disk_caches_in(&self, open: impl Fn(&Path) -> io::Result<Box<dyn Volume>>) -> Result<(), String> {
        for (site, caches, disk) in self.on_disk() {
            let host = Host { now: unix_now, stopping: rt::shutdown_requested, tell: |what| note!("{what}") };
            let started = open(&disk.path).and_then(|dir| Disk::start(site, dir, disk.config, &caches.memory, host));
            let started = started.map_err(|e| format!("site {site}: cache.disk {}: {e}", disk.path.display()))?;
            let _ = disk.cache.set(started);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marks_of(routes: &str) -> Vec<Vec<u8>> {
        let yaml = format!("sites:\n  a.test:\n    cache: {{ size: 1m, disk: {{ path: /c, size: 1g }} }}\n{routes}");
        let config = uniproxy_config::from_yaml(&yaml, "t.yaml").unwrap_or_else(|e| panic!("{e:?}"));
        marks(&Router::build(&config)).iter().map(|m| m.bytes().to_vec()).collect()
    }

    /// The files outlive the configuration that they were stored with.
    #[test]
    fn a_route_has_the_same_mark_until_its_answers_are_made_in_another_way() {
        let of = |beta: &str, all: &str| marks_of(&format!("    routes:\n      - header: {{ x-beta: \"1\" }}\n{beta}      - path: /*\n{all}"));
        let to = |port| format!("        to: [\"127.0.0.1:{port}\"]\n");
        let first = of(&to(1), &to(2));
        assert_ne!(first[0], first[1]);
        assert_eq!(of(&to(3), &to(4)), first, "other servers");
        // The place of a route is not what it is.
        let turned = marks_of(&format!("    # a line more\n    routes:\n      - path: /a\n{}      - header: {{ x-beta: \"1\" }}\n{}      - path: /*\n{}", to(9), to(1), to(2)));
        assert_eq!(turned[1..], first);
        for change in ["        ssi: on\n", "        replace: [{ from: a, to: b }]\n", "        response_headers: { set: { x-a: b } }\n", "        headers: { set: { x-a: b } }\n", "        http_request:\n          - set-path /x\n", "        http_response:\n          - del-header etag\n"] {
            let changed = of(&to(1), &(to(2) + change));
            assert_eq!(changed[0], first[0], "{change}");
            assert_ne!(changed[1], first[1], "{change}");
        }
        let of_site = |more: &str| of(&to(1), &(to(2) + more));
        for change in ["    ssi: on\n", "    ssi: { silent: true }\n", "    replace: { after: x }\n", "    compress: on\n", "    acls: { a: \"path /x\" }\n", "    http_response:\n      - del-header etag\n"] {
            assert!(of_site(change).iter().zip(&first).all(|(a, b)| a != b), "{change}");
        }
    }

    #[test]
    fn of_two_routes_that_differ_in_their_servers_each_has_its_own() {
        let to = |port, more| format!("      - path: /*\n        to: [\"127.0.0.1:{port}\"]\n{more}");
        let off = "        be_unpublished: true\n";
        let marks = marks_of(&format!("    routes:\n{}{}", to(1, off), to(2, "")));
        assert_ne!(marks[0], marks[1]);
        let turned = marks_of(&format!("    routes:\n{}{}", to(2, off), to(1, "")));
        assert_eq!([&turned[1], &turned[0]], [&marks[0], &marks[1]]);
    }
}
