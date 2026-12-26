//! One connection to the master's command socket, on a thread of its own.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};

use uniproxy_addr::Addr;
use uniproxy_api::{CliSocket, Command, Limits, PromptMode, Raw, RawStep, Response, Session as State, Severity, Talk, execute_alone, parse_line, render_cli_sockets};
use uniproxy_admin::Level;

use super::{BEGUN, Board, Proc, line};
use crate::supervisor;

/// How long a client may be silent, or not read, until it sets another time.
const SILENCE: Duration = Duration::from_secs(60);
/// ... and how long it may take for one command, however many pieces that comes in.
const COMMAND: Duration = Duration::from_secs(600);
/// A worker answers a command, or gives it up, sooner than that.
const ANSWER: Duration = Duration::from_secs(150);
/// A reload takes less, with all that the master does for it.
const RELOAD: Duration = Duration::from_secs(120);
/// Payloads for the workers, which have a limit of their own.
const PAYLOAD: usize = 1024 * 1024;
const PIECE: usize = 64 * 1024;

const DENIED: &str = "Permission denied\n";

const HELP: &str = "\
The following commands are valid at this level:
  @!<pid>                                 : send a command to the <pid> process
  @<relative pid>                         : send a command to the <relative pid> process
  @@<relative pid> [command]              : talk to the <relative pid> process until it ends the connection
  @master                                 : send a command to the master process
  echo <text>                             : print text to the output
  hard-reload                             : achieve a hard-reload (-st) of haproxy
  help [<command>]                        : list matching or all commands
  operator                                : lower the level of the current CLI session to operator
  prompt [help | i | p | timed]*          : toggle interactive mode with prompt
  quit                                    : disconnect
  reload                                  : achieve a soft-reload (-sf) of haproxy
  set severity-output [none|number|string]: set presence of severity level in feedback information
  set timeout cli <delay>                 : change CLI timeout (maximum idle time)
  show cli level                          : display the level of the current CLI session
  show cli sockets                        : dump list of cli sockets
  show proc                               : show processes status
  show startup-logs                       : report logs emitted during HAProxy startup
  show version                            : show version of the current process
  user                                    : lower the level of the current CLI session to user
";

const PROMPT_USAGE: &str = "\
Usage: prompt [help | i | p | timed]*
Changes the default prompt and interactive mode. Available options:
  help    display this help
  i       set to interactive mode only (no prompt, multi-command)
  p       set to prompt+interactive mode (prompt + multi-command)
  timed   toggle displaying the current date in the prompt
Without any argument, toggles between i<->p.
";

/// The connection is over.
struct Over;

pub(super) struct Session {
    client: UnixStream,
    board: Arc<Board>,
    addr: Addr,
    talk: Talk,
    /// The level, and what was set for the commands of the workers.
    state: State,
    is_prompt: bool,
    is_timed: bool,
    /// The worker that gets the commands without a prefix. `None`: the master.
    target: Option<u32>,
    /// When the last command came.
    last: Instant,
}

impl Session {
    pub(super) fn new(client: UnixStream, board: Arc<Board>, level: Level, addr: Addr) -> Session {
        let talk = Talk::new(limits());
        Session { client, board, addr, talk, state: State::new(level), is_prompt: false, is_timed: false, target: None, last: Instant::now() }
    }

    pub(super) fn serve(mut self) {
        while self.step().is_ok() {}
    }

    fn step(&mut self) -> Result<(), Over> {
        match self.talk.next_raw(self.is_prompt) {
            RawStep::More => self.receive(),
            RawStep::Say(text) => self.send(text.as_bytes()),
            RawStep::End(why) => {
                self.send(why.as_bytes())?;
                Err(Over)
            }
            RawStep::Pass(raw) => {
                self.last = Instant::now();
                self.run(raw)
            }
        }
    }

    fn silence(&self) -> Duration {
        self.state.timeout_cli().map_or(SILENCE, |s| Duration::from_secs(s.max(1).into()))
    }

    fn receive(&mut self) -> Result<(), Over> {
        let mut room = [0; 16 * 1024];
        self.client.set_read_timeout(Some(self.silence())).map_err(|_| Over)?;
        match self.client.read(&mut room) {
            Ok(n @ 1..) if self.last.elapsed() < COMMAND => {
                self.talk.feed(&room[..n]);
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(()),
            _ => Err(Over),
        }
    }

    /// Sends `bytes`, as long as there is somebody who reads them.
    fn send(&self, bytes: &[u8]) -> Result<(), Over> {
        let limit = self.silence();
        self.client.set_write_timeout(Some(limit)).map_err(|_| Over)?;
        for piece in bytes.chunks(PIECE) {
            let (since, mut sent) = (Instant::now(), 0);
            while sent < piece.len() {
                match (&self.client).write(&piece[sent..]) {
                    Ok(n @ 1..) if since.elapsed() < limit => sent += n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    _ => return Err(Over),
                }
            }
        }
        Ok(())
    }

    fn run(&mut self, raw: Raw) -> Result<(), Over> {
        let text = raw.text.trim_start_matches([' ', '\t']);
        if !text.starts_with('@') {
            let Some(pid) = self.target else { return self.answer_ourselves(&raw) };
            return if self.is_ours(text)? { Ok(()) } else { self.pass(pid, &raw) };
        }
        let (prefix, command) = text.split_once([' ', '\t']).unwrap_or((text, ""));
        let (is_both_ways, name) = prefix[1..].strip_prefix('@').map_or((false, &prefix[1..]), |name| (true, name));
        let Some(target) = self.find(name) else {
            return self.fails(&format!("Can't find the target PID matching the prefix '{prefix}'\n"));
        };
        let raw = Raw { text: command.to_owned(), payload: raw.payload };
        let is_alone = command.trim_matches([' ', '\t']).is_empty() && raw.payload.is_none();
        match target {
            Some(pid) if is_both_ways => self.join(pid, if is_alone && self.talk.is_last() { None } else { Some(raw) }),
            None if is_both_ways => self.fails("'@@' is for a worker: '@@1'\n"),
            _ if is_alone => {
                self.target = target;
                self.prompt()
            }
            Some(pid) => self.pass(pid, &raw),
            None => self.answer_ourselves(&raw),
        }
    }

    /// Which process `name` is: `1`, `!<pid>`, `master`. `Some(None)`: this one. `None`: there is none.
    fn find(&self, name: &str) -> Option<Option<u32>> {
        match name {
            "" | "0" | "master" => Some(None),
            // The one that serves; those that a reload has replaced have only their pid.
            "1" => self.board.read().procs.first().map(|p| Some(p.pid)),
            _ => {
                let pid: u32 = name.strip_prefix('!')?.parse().ok()?;
                self.board.read().procs.iter().any(|p| p.pid == pid).then_some(Some(pid))
            }
        }
    }

    /// Commands about this connection are the master's own, whoever the others are for. No empty line follows them.
    fn is_ours(&mut self, text: &str) -> Result<bool, Over> {
        let Some(command) = parse_line(text).ok().and_then(|mut all| all.pop()) else { return Ok(false) };
        match command {
            Command::Prompt(change) => {
                self.is_timed ^= change.timed;
                self.is_prompt = match change.mode {
                    Some(PromptMode::NonInteractive) => {
                        self.fails(PROMPT_USAGE)?;
                        return Ok(true);
                    }
                    Some(mode) => mode == PromptMode::Prompt,
                    None => change.timed || !self.is_prompt,
                };
            }
            Command::PromptHelp => {
                self.fails(PROMPT_USAGE)?;
                return Ok(true);
            }
            Command::Quit => return Err(Over),
            Command::SetLevel(_) | Command::SetSeverity(_) | Command::SetTimeoutCli(_) | Command::ExpertMode(Some(_)) | Command::ExperimentalMode(Some(_)) => {
                match execute_alone(&command, &mut self.state) {
                    Some(reply) if reply.error => {
                        self.fails(&reply.text)?;
                        return Ok(true);
                    }
                    _ => {}
                }
            }
            _ => return Ok(false),
        }
        self.prompt()?;
        Ok(true)
    }

    /// What went wrong before anybody had the command. The rest of its line may count on it, and is not executed.
    fn fails(&mut self, why: &str) -> Result<(), Over> {
        self.talk.skip_line();
        self.send(why.as_bytes())?;
        self.prompt()
    }

    fn prompt(&self) -> Result<(), Over> {
        if !self.is_prompt {
            return Ok(());
        }
        let seen = self.board.read();
        let mut out = String::new();
        let proc = self.target.map(|pid| seen.procs.iter().find(|p| p.pid == pid));
        if self.is_timed {
            // (The master is as old as this program.)
            let _ = match proc {
                Some(None) => write!(out, "[gone] "),
                Some(Some(p)) => write!(out, "[{}] ", clock(p.since.elapsed())),
                None => write!(out, "[{}] ", clock(super::age())),
            };
        }
        match self.target {
            None => out.push_str(if seen.failed > 0 { "master[ReloadFailed]" } else { "master" }),
            Some(pid) => _ = write!(out, "{pid}"),
        }
        let flags = [(self.state.experimental(), 'x'), (self.state.expert(), 'e')];
        let flags: String = flags.iter().filter(|(on, _)| *on).map(|(_, c)| *c).collect();
        if !flags.is_empty() {
            let _ = write!(out, "({flags})");
        }
        out.push_str("> ");
        self.send(out.as_bytes())
    }

    fn answer(&self, reply: Response) -> Result<(), Over> {
        self.send(uniproxy_api::talk::as_lines(reply.text).as_bytes())?;
        self.send(b"\n")?;
        self.prompt()
    }

    fn answer_ourselves(&mut self, raw: &Raw) -> Result<(), Over> {
        if self.is_ours(&raw.text)? {
            return Ok(());
        }
        let words: Vec<&str> = raw.text.split([' ', '\t']).filter(|w| !w.is_empty()).collect();
        let is_operator = self.state.level() >= Level::Operator;
        let text = match words[..] {
            [] => String::new(),
            ["show", "proc"] | ["show", "proc", "debug"] | ["reload"] | ["hard-reload"] if !is_operator => return self.answer(self.error(DENIED)),
            ["show", "proc"] | ["show", "proc", "debug"] => show_proc(&self.board.read()),
            ["show", "proc", ..] => return self.answer(self.error("'show proc' only supports 'debug' as argument\n")),
            ["show", "startup-logs"] => self.board.read().last.log.to_string(),
            ["show", "version"] => concat!(env!("CARGO_PKG_VERSION"), "\n").into(),
            ["show", "cli", "sockets"] => {
                let address = crate::admin::as_haproxy(self.addr);
                // (A session that has lowered its level sees the one of the socket.)
                render_cli_sockets(&[CliSocket { address, level: self.state.socket_level() }])
            }
            ["reload"] | ["hard-reload"] => {
                let said = self.reload(words[0] == "hard-reload");
                self.send(said.as_bytes())?;
                // As with HAProxy, where the master begins anew.
                return Err(Over);
            }
            ["help", ..] => HELP.into(),
            _ => match parse_line(&raw.text).ok().and_then(|mut all| all.pop()).and_then(|c| execute_alone(&c, &mut self.state)) {
                Some(reply) => return self.answer(reply),
                None => return self.answer(self.error(&format!("Unknown command: '{}'. For a worker: '@1 {}'.\n{HELP}", words[0], raw.text.trim()))),
            },
        };
        self.answer(Response { text, ..Response::default() })
    }

    fn error(&self, text: &str) -> Response {
        let tag = match self.state.severity() {
            Severity::None => "",
            Severity::Number => "[3]: ",
            Severity::String => "[ERR]: ",
        };
        Response { text: format!("{tag}{text}"), error: true, ..Response::default() }
    }

    /// Orders a reload and waits for what becomes of it.
    fn reload(&self, is_hard: bool) -> String {
        // One that has begun already may have read the configuration before it was as the client has it now.
        let number = BEGUN.load(SeqCst) + 1;
        if !supervisor::order_reload(is_hard) {
            return "Success=0\n--\nThe process is stopping.\n".into();
        }
        let since = Instant::now();
        while since.elapsed() < RELOAD {
            std::thread::sleep(Duration::from_millis(20));
            let last = self.board.read().last;
            if last.number >= number {
                return format!("Success={}\n--\n{}", u8::from(last.is_good), last.log);
            }
        }
        format!("Success=0\n--\nThe reload is not over after {} seconds: see 'show proc'.\n", RELOAD.as_secs())
    }

    /// Before the commands for a worker: there this connection may do anything, and here it may not.
    fn terms(&self) -> String {
        let mut out = String::new();
        match self.state.level() {
            Level::Admin => {}
            level => _ = write!(out, "{} -;", level.as_str()),
        }
        match self.state.severity() {
            Severity::None => {}
            Severity::Number => out.push_str("set severity-output number -;"),
            Severity::String => out.push_str("set severity-output string -;"),
        }
        for (name, on) in [("expert-mode", self.state.expert()), ("experimental-mode", self.state.experimental())] {
            if on {
                let _ = write!(out, "{name} on -;");
            }
        }
        out
    }

    fn connect(&self, pid: u32) -> Option<UnixStream> {
        let found: Option<Proc> = self.board.read().procs.into_iter().find(|p| p.pid == pid);
        let worker = line::connect(&*found?.line?).ok()?;
        worker.set_write_timeout(Some(ANSWER)).ok()?;
        Some(worker)
    }

    /// Has a worker execute one command.
    fn pass(&mut self, pid: u32, raw: &Raw) -> Result<(), Over> {
        let Some(mut worker) = self.connect(pid) else { return self.fails(&format!("The worker {pid} takes no commands\n")) };
        // (One that does not want to read all of it says why.)
        let _ = worker.write_all(format!("{}{}", self.terms(), raw.written()).as_bytes());
        let _ = worker.shutdown(Shutdown::Write);
        worker.set_read_timeout(Some(ANSWER)).map_err(|_| Over)?;
        let mut room = vec![0; PIECE];
        loop {
            match worker.read(&mut room) {
                Ok(n @ 1..) => self.send(&room[..n])?,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                _ => return self.prompt(),
            }
        }
    }

    /// `@@1`: the client and the worker talk to each other until the worker ends it. With `first` the rest of the line
    /// is what the worker executes; without it, it gets all lines from now on.
    fn join(&mut self, pid: u32, first: Option<Raw>) -> Result<(), Over> {
        const TURN: Duration = Duration::from_millis(20);
        let Some(mut worker) = self.connect(pid) else { return self.fails(&format!("The worker {pid} takes no commands\n")) };
        let begin = match first {
            Some(raw) => match self.talk.whole_line(raw) {
                RawStep::Pass(raw) => format!("{}{}", self.terms(), raw.written()).into_bytes(),
                _ => return Err(Over),
            },
            None => {
                let mode = [if self.is_prompt { " p" } else { " i" }, if self.is_timed { " timed" } else { "" }].concat();
                let before = std::mem::replace(&mut self.talk, Talk::new(limits())).into_rest();
                [format!("{}prompt{mode}\n", self.terms()).into_bytes(), before].concat()
            }
        };
        let _ = worker.write_all(&begin);
        worker.set_read_timeout(Some(TURN)).map_err(|_| Over)?;
        self.client.set_read_timeout(Some(TURN)).map_err(|_| Over)?;
        let (mut room, mut is_open) = (vec![0; PIECE], true);
        let is_nothing = |e: &std::io::Error| matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted);
        loop {
            match worker.read(&mut room) {
                Ok(n @ 1..) => self.send(&room[..n])?,
                Err(e) if is_nothing(&e) => {}
                _ => break,
            }
            if !is_open {
                continue;
            }
            match self.client.read(&mut room) {
                Ok(n @ 1..) => _ = worker.write_all(&room[..n]),
                Err(e) if is_nothing(&e) => {}
                _ => {
                    is_open = false;
                    let _ = worker.shutdown(Shutdown::Write);
                }
            }
        }
        self.last = Instant::now();
        self.prompt()
    }
}

fn limits() -> Limits {
    Limits { max_payload_len: PAYLOAD, ..Limits::default() }
}

/// `0:00:02:07`
fn clock(up: Duration) -> String {
    let s = up.as_secs();
    format!("{}:{:02}:{:02}:{:02}", s / 86400, s / 3600 % 24, s / 60 % 60, s % 60)
}

/// The table of `cli_io_handler_show_proc`, with its spaces at the ends of the lines.
fn show_proc(seen: &super::Seen) -> String {
    let row = |pid: u32, kind: &str, reloads: &str, up: Duration| {
        let s = up.as_secs();
        let up = format!("{}d{:02}h{:02}m{:02}s", s / 86400, s / 3600 % 24, s / 60 % 60, s % 60);
        format!("{pid:<15} {kind:<15} {reloads:<15} {up:<15} {:<15}\n", env!("CARGO_PKG_VERSION"))
    };
    let mut out = format!("#{:<14} {:<15} {:<15} {:<15} {:<15}\n", "<PID>", "<type>", "<reloads>", "<uptime>", "<version>");
    out.push_str(&row(std::process::id(), "master", &format!("{} [failed: {}]", seen.reloads, seen.failed), super::age()));
    out.push_str("# workers\n");
    for (i, p) in seen.procs.iter().enumerate() {
        if i == 1 {
            out.push_str("# old workers\n");
        }
        out.push_str(&row(p.pid, "worker", &p.reloads.to_string(), p.since.elapsed()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_are_listed_as_with_haproxy() {
        let proc = |pid, reloads| Proc { pid, reloads, since: Instant::now(), line: None };
        let seen = super::super::Seen { procs: vec![proc(1271, 0), proc(1233, 3)], reloads: 5, ..Default::default() };
        let said = show_proc(&seen);
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines[0], "#<PID>          <type>          <reloads>       <uptime>        <version>      ");
        assert_eq!(lines[1].split_whitespace().skip(1).take(4).collect::<Vec<_>>(), ["master", "5", "[failed:", "0]"]);
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!((lines[2], lines[4]), ("# workers", "# old workers"));
        assert_eq!(lines[3], format!("1271            worker          0               0d00h00m00s     {version:<15}"));
        assert!(lines[5].starts_with("1233            worker          3               0d"));
        assert_eq!(lines.len(), 6);
    }
}
