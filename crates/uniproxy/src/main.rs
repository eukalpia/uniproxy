//! `uniproxy`, the proxy binary: a master process that opens the ports and keeps a worker
//! running, and the worker that serves. `uniproxy --help` lists the arguments.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;

use uniproxy_config::Config;
use uniproxy_config::model::{CpuMap, SpreadConnections};
use uniproxy_rt::Runtime;

mod admin;
mod advice;
mod certs;
mod doors;
mod cli;
mod lifecycle;
mod open_files;
mod server_state;
mod stats_file;
mod servers;
mod newcomers;
mod notify;
mod programs;
mod services;
mod sockopts;
mod supervisor;
mod tcp_listeners;
mod tcp_log;
mod tracks;
mod udp_listeners;
mod http3;
mod log_forward;
mod log_servers;
mod master_cli;
mod peers;
mod rings;
mod vrrp;

use cli::{Args, Command};
use uniproxy_rt::note;

/// An HTTP/2 request asks for memory a dozen times, and what a thread frees it soon needs again: the
/// allocator of the system takes a fifth of the time that this one leaves for requests.
#[cfg(target_os = "linux")]
#[global_allocator]
static MEMORY: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() -> ExitCode {
    let started = std::time::Instant::now();
    let args = match cli::parse(std::env::args().skip(1), |p| p.is_file()) {
        Ok(Command::Run(args)) => args,
        Ok(Command::Help) => {
            say(cli::HELP);
            return ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            say(concat!("uniproxy ", env!("CARGO_PKG_VERSION"), "\n"));
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            note!("{e}");
            return ExitCode::from(2);
        }
    };
    let worker = std::env::var_os(supervisor::WORKER_ENV).is_some();
    let done = if args.check {
        check(&args)
    } else if args.ca_cert {
        ca_cert(&args)
    } else if !worker && args.no_supervisor && args.master.is_some() {
        Err("-S is the command socket of the master process: start without --no-supervisor".into())
    } else if !worker && !args.no_supervisor {
        supervisor::run(&args)
    } else {
        lifecycle::install_signal_handling();
        let watched = if worker { lifecycle::watch_master() } else { Ok(()) };
        watched.and_then(|()| serve(&args, worker, started))
    };
    lifecycle::remove_pidfile();
    let code = match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            note::quiet(false);
            note!("{e}");
            if worker {
                master_cli::line::report();
            }
            ExitCode::FAILURE
        }
    };
    note::flush();
    code
}

/// `--check`: everything that can be known without opening a port.
fn check(args: &Args) -> Result<(), String> {
    let config = args.source.load()?;
    // Users and groups must exist (looked up, not switched to).
    if let Some(u) = &config.run.user {
        uniproxy_io::privs::lookup_user(u).map_err(|e| format!("run.user: {e}"))?;
    }
    if let Some(g) = &config.run.group {
        uniproxy_io::privs::lookup_group(g).map_err(|e| format!("run.group: {e}"))?;
    }
    vrrp::check(&config)?;
    let said = services::check(&config, args.source.dir())?;
    said.iter().chain(&advice::of(&config)).for_each(|w| note!("warning: {w}"));
    no_warnings(&config)?;
    say("Configuration is valid\n");
    Ok(())
}

/// `run.zero_warning`: a warning so far is a reason not to start.
fn no_warnings(config: &Config) -> Result<(), String> {
    match uniproxy_rt::note::startup_warnings() {
        n @ 1.. if config.run.zero_warning => Err(format!("run.zero_warning: {n} warning(s), see above or in the same configuration without `quiet`")),
        _ => Ok(()),
    }
}

/// `--ca-cert`: what clients have to trust.
fn ca_cert(args: &Args) -> Result<(), String> {
    say(&certs::root_of(&args.source.load()?, args.source.dir())?);
    Ok(())
}

/// Prints an answer to the command line. (Nobody has to read it to the end.)
fn say(text: &str) {
    let _ = std::io::stdout().write_all(text.as_bytes());
}

/// Serves until a signal ends the process.
fn serve(args: &Args, worker: bool, started: std::time::Instant) -> Result<(), String> {
    let mut config = match supervisor::handed_over()? {
        Some(text) => args.source.parse(&text)?,
        None => args.source.load()?,
    };
    note::quiet(config.run.quiet);
    // (It counts for the threads that are started from here on.)
    let usual_nice = uniproxy_io::nice::get();
    renice(config.run.nice_at_start);
    advice::of(&config).iter().for_each(|w| note!("warning: {w}"));
    if !worker && !config.vrrp.is_empty() {
        return Err("vrrp: the addresses are kept by the master process: start without --no-supervisor".into());
    }
    let h2 = config.limits.http2.enabled;
    let quic = config.listen.http3.is_some();
    uniproxy_acl::fetch::set_process(uniproxy_acl::fetch::Process { started, stopping: uniproxy_rt::shutdown_requested, h2, quic });
    // Without `worker-id` the worker is named by a UUID made at start, as HAProxy does.
    uniproxy_admin::set_anon_key(config.run.anon_key);
    if let Some(id) = config.run.worker_id.clone().or_else(uniproxy_acl::fetch::uuid_v7) {
        uniproxy_acl::fetch::set_worker_id(id);
    }
    // Only a worker is given its master's identifier; a process with no master has none.
    if worker && let Ok(id) = std::env::var(supervisor::MASTER_ENV) {
        uniproxy_acl::fetch::set_master_id(id);
    }
    let _ = lifecycle::HARD_STOP.set(config.run.hard_stop_after);
    let room = open_files::divide(&config)?;
    config.limits.max_connections = room.connections;
    config.udp.iter_mut().zip(&room.sessions).for_each(|(u, n)| u.max_sessions = Some(*n));
    uniproxy_rt::limit_pipes(room.pipes.div_ceil(args.threads.max(1)));
    uniproxy_rt::spread(match config.limits.spread_connections {
        SpreadConnections::Load => uniproxy_rt::Spread::Load,
        SpreadConnections::Even => uniproxy_rt::Spread::Even,
        SpreadConnections::Off => uniproxy_rt::Spread::Off,
    });
    let [client, server] = sockopts::buffers(&config);
    uniproxy_io::sockbuf::set(client, server);
    if !worker {
        sockopts::note_backlog(&config);
    }
    let runtime = Runtime::new(args.threads);
    let services = services::Services::build(&config, &runtime, args.threads, room.files, args.source.dir())?;
    let _ = lifecycle::CONNECTIONS.set(services.global.clone());
    // Without a master this process writes the pid file; a worker never does. Not before the ports are open: a
    // second start by mistake ends there, and leaves the file of the first one alone.
    if !worker && let Some(p) = &config.run.pidfile {
        lifecycle::write_pidfile(p)?;
    }
    renice(config.run.nice.or(config.run.nice_at_start.map(|_| usual_nice)));
    uniproxy_rt::overload::warn_when_blocked(config.run.warn_blocked_after);
    // Every port is open and every key file read: drop root now, before this process speaks with anybody.
    let rights = services.rights(&config);
    sockopts::enter_namespaces(&config)?;
    services.before_drop(&config)?;
    services.make_storage(&config.run)?;
    lifecycle::drop_privileges(&config.run, rights)?;
    services.start_after_drop(&config, args.source.dir())?;
    // With no master, this process writes its own state, from here on without the rights it had.
    if !worker && let Some(state) = config.server_state.as_ref().filter(|s| s.save) {
        server_state::check_dir("server_state.file", &server_state::path_of(state, args.source.dir()))?;
    }
    if let Some(file) = &config.stats_file {
        lifecycle::unless_after_crash(server_state::check_dir("stats_file", &stats_file::path_of(file, args.source.dir())))?;
    }
    services::Services::check_rights(rights, &config)?;
    let cpus = pinned_cpus(&config)?;
    no_warnings(&config)?;
    // The config's parse tree and build temporaries are freed: give their pages back.
    drop(config);
    uniproxy_io::mem::release_free_memory();
    // Tell the workers before this one (if any), and the master, that this one serves.
    services.take_over();
    if worker {
        master_cli::line::report();
    }
    uniproxy_io::inherit::signal_ready();
    if !worker {
        let systemd = notify::Systemd::from_env();
        systemd.ready();
        systemd.keep_telling();
    }
    uniproxy_rt::note::mark_serving();
    let services = Arc::new(services);
    runtime
        .run(move |ctx| {
            if !cpus.is_empty() {
                let cpu = cpus[ctx.index % cpus.len()];
                if let Err(e) = uniproxy_io::pin_current_thread(cpu) {
                    note!("run.cpu_map: cannot pin thread {} to CPU {cpu}: {e}", ctx.index);
                }
            }
            let services = services.clone();
            async move {
                services.run_on(&ctx);
                std::future::pending::<()>().await;
            }
        })
        .map_err(|e| format!("runtime: {e}"))
}

/// Sets the priority of the process, if one is asked for. Without the right to it the process goes on
/// with the one it has.
fn renice(priority: Option<i32>) {
    if let Some(n) = priority
        && let Err(e) = uniproxy_io::nice::set(n)
    {
        note!("warning: run.nice: cannot set the priority to {n}: {e}");
    }
}

/// `run.cpu_map: auto`: thread i goes to the i-th CPU this process may use (Linux only).
/// Empty: threads run anywhere.
fn pinned_cpus(config: &Config) -> Result<Vec<usize>, String> {
    match config.run.cpu_map {
        CpuMap::Off => Ok(Vec::new()),
        CpuMap::Auto if cfg!(target_os = "linux") => uniproxy_io::allowed_cpus().map_err(|e| format!("run.cpu_map: {e}")),
        CpuMap::Auto => {
            note!("note: run.cpu_map: auto works on Linux only; ignored on this system");
            Ok(Vec::new())
        }
    }
}
