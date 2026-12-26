//! `show info`: the process as HAProxy describes itself. Where this proxy has no such thing the number is zero, as with
//! HAProxy when it is not used (a limit of its memory, busy polling), and what is not counted is left out: never a
//! made-up number.

use std::time::{SystemTime, UNIX_EPOCH};

use uniproxy_api::Info;
use uniproxy_core::gate::Fast;
use uniproxy_rt as rt;

use crate::Admin;

/// The counters of the DNS servers that tell of a question without an answer.
const NOT_RESOLVED: [&str; 9] = ["snd_error", "cname_error", "any_err", "nx", "timeout", "refused", "other", "invalid", "too_big"];

/// Fields that are zero, and always will be.
const ZERO: [&str; 8] = ["Memmax_MB", "Memmax_bytes", "Unstoppable Jobs", "BusyPolling", "DebugCommandsIssued", "Niced_tasks", "FipsMode", "Tainted"];

pub(super) fn of(admin: &Admin) -> Info {
    let mut i = Info::default();
    ZERO.iter().for_each(|name| i.set(name, "0"));
    process(admin, &mut i);
    limits(admin, &mut i);
    clients(admin, &mut i);

    let threads = rt::figures::threads();
    let sum = |of: fn(&rt::figures::Work) -> usize| threads.iter().map(|t| of(&t.work)).sum::<usize>().to_string();
    i.set("Tasks", sum(|w| w.tasks));
    i.set("Run_queue", sum(|w| w.ready));
    i.set("Idle_pct", rt::overload::idle().to_string());
    i.set("Maxpipes", rt::most_pipes(admin.threads).to_string());
    i.set("PipesUsed", sum(|w| w.pipes_used));
    i.set("PipesFree", sum(|w| w.pipes_free));

    let peers = crate::pages::peers_state(admin);
    let connected = peers.sections.iter().flat_map(|section| &section.members).filter(|m| m.established).count();
    i.set("ActivePeers", connected.to_string());
    i.set("ConnectedPeers", connected.to_string());
    let counters = admin.resolvers.iter().flat_map(|r| &r.servers).flat_map(|(_, counts)| counts.all());
    let failed: u64 = counters.filter(|(name, _)| NOT_RESOLVED.contains(name)).map(|(_, n)| n).sum();
    i.set("FailedResolutions", failed.to_string());
    i
}

fn process(admin: &Admin, i: &mut Info) {
    let version = env!("CARGO_PKG_VERSION");
    i.set("Name", "UniProxy");
    i.set("Version", version);
    i.set("Build info", version);
    if !admin.released.is_empty() {
        i.set("Release_date", admin.released.clone());
    }
    i.set("Nbproc", "1");
    i.set("Process_num", "1");
    i.set("NbThreadGroups", "1");
    i.set("Pid", std::process::id().to_string());
    i.set("Nbthread", admin.threads.to_string());
    let up = admin.started.elapsed();
    let secs = up.as_secs();
    i.set("Uptime", format!("{}d {}h{:02}m{:02}s", secs / 86400, secs / 3600 % 24, secs / 60 % 60, secs % 60));
    i.set_fraction("Uptime_sec", up.as_secs_f64());
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    i.set_fraction("Start_time_sec", now.saturating_sub(up).as_secs_f64());
    i.set("Stopping", u8::from(rt::shutdown_requested()).to_string());
    i.set("TotalWarnings", rt::note::startup_warnings().to_string());
    i.set("node", admin.node.clone());
    if let Some(d) = &admin.description {
        i.set("description", d.clone());
    }
    let [master, worker] = uniproxy_acl::fetch::process_ids();
    for (name, id) in [("Master_id", master), ("Worker_id", worker)] {
        if let Some(id) = id {
            i.set(name, id);
        }
    }
}

fn limits(admin: &Admin, i: &mut Info) {
    let g = &admin.global;
    i.set("Maxconn", g.max_connections().to_string());
    i.set("Hard_maxconn", admin.hard_maxconn.to_string());
    // As the open-files sizing reckons it: two descriptors per connection and room for the rest.
    i.set("Maxsock", (2 * u64::from(admin.hard_maxconn) + 1024).to_string());
    if let Some(soft) = admin.open_files {
        i.set("Ulimit-n", soft.to_string());
    }
    i.set("MaxSslConns", g.max_tls_connections().unwrap_or(0).to_string());
    i.set("ConnRateLimit", g.max_per_second(Fast::Connections).to_string());
    i.set("SessRateLimit", g.max_per_second(Fast::Sessions).to_string());
    i.set("SslRateLimit", g.max_per_second(Fast::Tls).to_string());
    i.set("CompressBpsRateLim", g.max_per_second(Fast::Compressed).to_string());
    i.set("MaxconnReached", g.was_full().to_string());
    // Not HAProxy's: those that rested and were ended because all places were taken.
    i.set("CumIdleConnsEvicted", g.evicted().to_string());
}

fn clients(admin: &Admin, i: &mut Info) {
    let all = admin.snapshot().frontends;
    let open = all.iter().map(|f| f.connections_current).sum::<i64>().max(0) as u64;
    let sum = |of: fn(&uniproxy_stats::FrontendStats) -> u64| all.iter().map(of).sum::<u64>().to_string();
    let listeners = admin.proxies.iter().flat_map(|p| &p.frontends).filter(|gate| !gate.is_shut()).count();
    i.set("CurrConns", open.to_string());
    i.set("CurrSslConns", admin.global.open_tls().to_string());
    i.set("CumConns", sum(|f| f.connections_total));
    i.set("CumReq", sum(|f| f.requests_total));
    i.set("Listeners", listeners.to_string());
    i.set("Jobs", (open + listeners as u64).to_string());
    i.set("TotalBytesOut", sum(|f| f.bytes_out));
    // A connection of a client is a session, and has one only.
    for (rate, most) in [("ConnRate", "MaxConnRate"), ("SessRate", "MaxSessRate")] {
        i.set(rate, sum(|f| f.connections_rate));
        i.set(most, sum(|f| f.connections_rate_max));
    }
}
