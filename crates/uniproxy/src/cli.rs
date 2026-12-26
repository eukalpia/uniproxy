//! The command line, and where the configuration comes from.

use std::path::{Path, PathBuf};

use uniproxy_config::Config;
use uniproxy_rt::overload::MAX_THREADS;

use crate::master_cli;

pub(crate) const HELP: &str = "\
uniproxy - reverse proxy and load balancer

Usage:
  uniproxy [-c FILE] [--threads N]           run the proxy
  uniproxy [-c FILE] --check                 check the configuration and exit
  uniproxy [-c FILE] --ca-cert               print the root certificate of `tls: internal` and exit
  uniproxy --to ADDR[,ADDR] [--listen ADDR]  proxy everything to these servers, no file needed

Options:
  -c, --config FILE   configuration (default: ./uniproxy.yaml, then /etc/uniproxy/uniproxy.yaml)
      --check         check the configuration, its rules and files, and exit
      --ca-cert       print the certificate that clients have to trust for sites with
                      `tls: internal` (PEM, without its key), and exit
      --to ADDR       servers for all requests: 127.0.0.1:3000, https://10.0.0.5, ...
      --listen ADDR   address for --to (default: :8080)
      --threads N     event-loop threads, 1024 at most (default: one per CPU)
  -S, --master-socket ADDR[,OPTIONS]
                      take commands for the master process there, as HAProxy does: show proc, reload,
                      `@1 <command>` for the worker. ADDR: /run/uniproxy-master.sock (for its owner
                      alone), or 127.0.0.1:9999. OPTIONS: mode,660 user,U group,G level,operator
      --no-supervisor one process: no reload and no restart after a crash
  -V, --version       print the version
  -h, --help          print this help

Signals:
  TERM, INT           stop accepting, finish what is in flight, exit; a second one exits at once
  HUP, USR2           reload the configuration without dropping connections
";

/// Looked for in this order when no `-c` is given.
const DEFAULT_FILES: [&str; 2] = ["uniproxy.yaml", "/etc/uniproxy/uniproxy.yaml"];

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Run(Args),
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Args {
    pub source: Source,
    pub check: bool,
    /// Print the root certificate of `tls: internal`.
    pub ca_cert: bool,
    pub threads: usize,
    /// Run a single process (no master): for containers whose runtime restarts it, or debugging.
    pub no_supervisor: bool,
    /// The command socket of the master. A worker has it on its command line too, and leaves it alone.
    pub master: Option<Box<master_cli::Spec>>,
}

/// Where the configuration comes from. It is read again on every reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Source {
    File(PathBuf),
    /// Written from `--to` and `--listen`.
    Inline(String),
}

impl Source {
    /// The name errors are reported with.
    pub(crate) fn name(&self) -> String {
        match self {
            Source::File(p) => p.display().to_string(),
            Source::Inline(_) => "--to".into(),
        }
    }

    /// The directory that relative paths in the configuration start from.
    pub(crate) fn dir(&self) -> Option<&Path> {
        match self {
            Source::File(p) => p.parent(),
            Source::Inline(_) => None,
        }
    }

    /// The configuration as it is now.
    pub(crate) fn read(&self) -> Result<String, String> {
        match self {
            Source::File(p) => std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", self.name())),
            Source::Inline(text) => Ok(text.clone()),
        }
    }

    /// Reads and checks the configuration.
    pub(crate) fn load(&self) -> Result<Config, String> {
        self.parse(&self.read()?)
    }

    /// Checks `text`, which was read from here, down to the socket options the system accepts.
    pub(crate) fn parse(&self, text: &str) -> Result<Config, String> {
        let config = uniproxy_config::from_yaml(text, &self.name())
            .map_err(|errs| errs.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))?;
        crate::sockopts::check(&config)?;
        Ok(config)
    }
}

/// What a master that was started with `own` gives its workers. The number of threads is the one that it has
/// opened its sockets for: the system may give the program fewer processors later (a limit of the
/// container), and a worker that counted them anew would leave some of the sockets without a reader.
pub(crate) fn of_worker(own: impl Iterator<Item = String>, threads: usize) -> Vec<String> {
    own.chain(["--threads".into(), threads.to_string(), "--no-supervisor".into()]).collect()
}

/// Parses the arguments (without the program name). `exists` tells whether a file is there.
pub(crate) fn parse(args: impl Iterator<Item = String>, exists: impl Fn(&Path) -> bool) -> Result<Command, String> {
    let (mut config, mut to, mut listen, mut master) = (None, None, None, None);
    let (mut check, mut ca_cert, mut no_supervisor, mut threads) = (false, false, false, None);
    let mut args = args;
    while let Some(arg) = args.next() {
        // `--key value` and `--key=value`.
        let (key, mut inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg, None),
        };
        let mut value = |what: &str| inline.take().or_else(|| args.next()).ok_or(format!("{key} needs {what}"));
        match key.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "-c" | "--config" => config = Some(PathBuf::from(value("a file")?)),
            "--to" => to = Some(value("an address")?),
            "--listen" => listen = Some(value("an address")?),
            "-S" | "--master-socket" => master = Some(Box::new(master_cli::Spec::parse(&value("an address")?)?)),
            "--threads" => {
                let v = value("a number")?;
                threads = Some(v.parse().ok().filter(|n| (1..=MAX_THREADS).contains(n)).ok_or(format!("bad --threads value: {v} (1 to {MAX_THREADS})"))?);
            }
            "--check" => check = true,
            "--ca-cert" => ca_cert = true,
            "--no-supervisor" => no_supervisor = true,
            _ => return Err(format!("unknown argument: {key} (see uniproxy --help)")),
        }
        if let Some(v) = inline {
            return Err(format!("{key} takes no value, but got \"{v}\""));
        }
    }
    let source = match (config, to) {
        (Some(_), Some(_)) => return Err("use either -c or --to, not both".into()),
        (Some(file), None) => Source::File(file),
        (None, Some(to)) => Source::Inline(quick(&to, listen.take().as_deref().unwrap_or(":8080"))),
        (None, None) => match DEFAULT_FILES.iter().map(Path::new).find(|p| exists(p)) {
            Some(p) => Source::File(p.to_path_buf()),
            None => {
                return Err(format!(
                    "no configuration: give one with -c FILE, or put it in {}.\nTo try UniProxy without a file: uniproxy --to 127.0.0.1:3000",
                    DEFAULT_FILES.join(" or ")
                ));
            }
        },
    };
    if listen.is_some() {
        return Err("--listen goes with --to; with a file, set listen: in it".into());
    }
    let threads = threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get().min(MAX_THREADS)));
    Ok(Command::Run(Args { source, check, ca_cert, threads, no_supervisor, master }))
}

/// The configuration of `--to`: every request, whatever its host, goes to these servers.
fn quick(to: &str, listen: &str) -> String {
    // JSON strings are YAML strings: nothing in an argument can become configuration.
    let quoted = |s: &str| format!("\"{}\"", s.trim().replace('\\', "\\\\").replace('"', "\\\""));
    let servers: Vec<String> = to.split(',').map(quoted).collect();
    format!("listen: {{ http: {} }}\nsites:\n  \"*\":\n    tls: off\n    to: [{}]\n", quoted(listen), servers.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(line: &str) -> Result<Command, String> {
        parse(line.split_whitespace().map(str::to_string), |p| p == Path::new("/etc/uniproxy/uniproxy.yaml"))
    }

    fn args(line: &str) -> Args {
        match cli(line) {
            Ok(Command::Run(a)) => a,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn the_file_is_given_or_found() {
        assert_eq!(args("-c a.yaml --check").source, Source::File("a.yaml".into()));
        assert_eq!(args("--config=a.yaml").source, Source::File("a.yaml".into()));
        assert_eq!(args("--threads 3").source, Source::File("/etc/uniproxy/uniproxy.yaml".into()));
        assert_eq!(args("--threads=3").threads, 3);
        assert_eq!((args("-c a.yaml --ca-cert").ca_cert, args("-c a.yaml --check").ca_cert), (true, false));
        let none = parse(std::iter::empty(), |_| false).unwrap_err();
        assert!(none.contains("-c FILE") && none.contains("--to 127.0.0.1:3000"), "{none}");
    }

    #[test]
    fn a_worker_has_the_threads_of_its_master() {
        for own in ["-c a.yaml", "-c a.yaml --threads 2", "--threads=9 --config=a.yaml"] {
            let line = of_worker(own.split(' ').map(str::to_string), 5).join(" ");
            let of_worker = args(&line);
            assert_eq!((of_worker.threads, of_worker.no_supervisor, of_worker.source), (5, true, Source::File("a.yaml".into())), "{line}");
        }
    }

    #[test]
    fn mistakes_are_named() {
        for (line, why) in [
            ("--bogus", "unknown argument: --bogus"),
            ("-c", "-c needs a file"),
            ("--threads 0", "bad --threads value: 0"),
            ("--threads 1025", "bad --threads value: 1025 (1 to 1024)"),
            ("--check=yes", "--check takes no value"),
            ("-c a.yaml -S 10.0.0.1:9999", "no password"),
            ("-c a.yaml --to 127.0.0.1:1", "either -c or --to"),
            ("-c a.yaml --listen :1", "--listen goes with --to"),
        ] {
            let e = cli(line).unwrap_err();
            assert!(e.contains(why), "{line}: {e}");
        }
        assert_eq!(cli("--help"), Ok(Command::Help));
        assert_eq!(cli("-V"), Ok(Command::Version));
    }

    #[test]
    fn to_becomes_a_configuration_for_every_host() {
        let c = args("--to 127.0.0.1:3000,https://10.0.0.5 --listen 127.0.0.1:9000").source.load().unwrap();
        assert_eq!(c.sites[0].host, "*");
        let uniproxy_config::model::Action::Proxy(p) = &c.sites[0].routes[0].action else { panic!() };
        assert_eq!(p.backends.iter().map(|b| b.tls).collect::<Vec<_>>(), [false, true]);
        // An argument stays a value, whatever is in it.
        let hostile = Source::Inline(quick("x\"]\n  evil.test: {to: y}", ":1"));
        assert!(hostile.load().is_err());
    }
}
