//! The command sockets (`listen.command_sockets`): HAProxy's stats socket, for the tools that are made for it.
//! What is said there is decided by [`uniproxy_api::Talk`]; here are the connections, and the limits:
//!
//! - A connection that waits for a command has a place among [`MOST`], as those of the HTTP endpoint have
//!   (see [`crate::waiting`]): whoever opens many and says nothing takes the places of its own.
//! - [`MOST`] commands run at once, each for a limited time, and what they answer counts for the same
//!   memory as the answers over HTTP.
//! - Who does not read its answer loses the connection after the time that it may be silent.
//! - Who is known, by the rights of the socket's file or by its token, is not held up by those who are not.
//!
//! A worker that a reload has replaced ends the connections that wait: a command that it took would change
//! nothing for new clients. A command that runs goes on to its end, and one that is on its way when this begins is
//! still answered.

use std::cell::Cell;
use std::net::IpAddr;
use std::rc::Rc;
use std::time::Duration;

use uniproxy_api::{Command, EventsOptions, Level, Limits, Response, Session, Severity, Step, Talk};
use uniproxy_buf::Buf;
use uniproxy_io::ferry::Ferry;
use uniproxy_rt::{self as rt, LocalAccept, OwnCalls, TcpStream};

use crate::api::{self, Api};
use crate::budget::{BytesGuard, MAX_ADMIN_REPLY, MAX_UNAUTH_API_REPLY};
use crate::waiting::Waiting;
use crate::{Endpoint, Place, RUN_TIMEOUT, Unanswered, pages, request};

/// Connections that may wait for a command at once, and commands that may run.
const MOST: usize = 64;

/// The payload that HAProxy takes without a setting, `tune.cli.max-payload-size`.
const PAYLOAD: usize = 128 * 1024;

/// Sent at once, and within the time that a connection may be silent.
const PIECE: usize = 64 * 1024;

/// How often a ring that is followed is looked at.
const FOLLOW: Duration = Duration::from_millis(100);

/// How long the end of the process waits for the first command of a connection, and for the next one.
const LAST_WORDS: [Duration; 2] = [Duration::from_secs(1), Duration::from_millis(50)];

const LOCKED: &str = "This socket has a token: 'auth <token>' comes first.\n";
const BUSY: &str = "Too many commands run at once, try again later.\n";

/// A command socket, for the thread that serves it.
pub struct CommandSocket {
    pub accept: LocalAccept,
    pub rules: SocketRules,
}

/// What holds for the connections of a socket.
pub struct SocketRules {
    /// What a connection may do.
    pub level: Level,
    /// The format of what is said about a command, until the connection sets another one.
    pub severity: Severity,
    /// What a connection has to say before it may do anything.
    pub token: Option<String>,
}

/// What all connections share.
struct Shared {
    endpoint: Endpoint,
    waiting: Waiting,
    running: Rc<Cell<usize>>,
    /// How long a connection may be silent, until it sets another time.
    silence: Duration,
}

/// The first byte that the master gets on a connection that it has sent: from then on it is the worker's.
pub const HELLO: u8 = b'1';

/// Serves `sockets`, and the connections that the master sends on `line`, until the process is told to stop.
pub(crate) fn serve(endpoint: Endpoint, sockets: Vec<CommandSocket>, line: Option<Ferry>, silence: Duration) {
    let shared = Rc::new(Shared { endpoint, waiting: Waiting::new(MOST), running: Rc::default(), silence });
    if let Some(line) = line {
        rt::spawn(serve_master(shared.clone(), line));
    }
    for CommandSocket { accept, rules } in sockets {
        let shared = shared.clone();
        rt::spawn(async move {
            let rules = Rc::new(rules);
            while let Some((s, peer)) = accept.accept_until_shutdown().await {
                let talk = Connection::new(shared.clone(), rules.clone(), s, peer.ip());
                rt::spawn(talk.serve());
                // One that has to go for it closes its connection first.
                rt::yield_now().await;
            }
        });
    }
}

/// The master has looked at who gives the commands, and lowers the level of a connection itself.
async fn serve_master(shared: Rc<Shared>, line: Ferry) {
    let Ok(calls) = line.sock().map(OwnCalls::from_sock) else { return };
    let rules = Rc::new(SocketRules { level: Level::Admin, severity: Severity::None, token: None });
    let mut room = [0; 64];
    loop {
        let next = std::pin::pin!(calls.read(|_| line.recv(&mut room)));
        let Some(got) = rt::until_shutdown(next).await else { return };
        let socks = match got {
            // There is no master any more.
            Ok((0, _)) => return,
            Ok((_, socks)) => socks,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => continue,
            Err(_) => return,
        };
        for sock in socks {
            let talk = Connection::new(shared.clone(), rules.clone(), TcpStream::from_sock(sock), None);
            rt::spawn(async move {
                if talk.send_bytes(vec![HELLO]).await.is_ok() {
                    talk.serve().await;
                }
            });
        }
        rt::yield_now().await;
    }
}

struct Connection {
    shared: Rc<Shared>,
    socket: Rc<SocketRules>,
    s: TcpStream,
    /// `None`: a program of this machine, through a unix socket.
    from: Option<IpAddr>,
    talk: Talk,
    session: Session,
    /// The token has not been said yet.
    is_locked: bool,
    /// It has come for an answer and has none yet.
    fresh: Option<Unanswered>,
}

/// The connection is over.
struct Over;

impl Connection {
    fn new(shared: Rc<Shared>, socket: Rc<SocketRules>, s: TcpStream, from: Option<IpAddr>) -> Connection {
        let session = Session::new(socket.level).with_severity(socket.severity);
        let is_locked = socket.token.is_some();
        let mut new = Connection { shared, socket, s, from, talk: Talk::new(Limits::default()), session, is_locked, fresh: Some(Unanswered::new()) };
        new.set_limits();
        new
    }

    /// The rights of a unix socket's file say who may come, and so does a token.
    fn is_known(&self) -> bool {
        self.from.is_none() || self.socket.token.is_some() && !self.is_locked
    }

    /// Long payloads are for commands that only an administrator may give.
    fn set_limits(&mut self) {
        let is_admin = self.is_known() && !self.is_locked && self.session.level() >= Level::Admin;
        let max_payload_len = if is_admin { request::body_limit().max(PAYLOAD) } else { Limits::default().max_payload_len };
        self.talk.set_limits(Limits { max_payload_len, ..Limits::default() });
    }

    fn silence(&self) -> Duration {
        self.session.timeout_cli().map_or(self.shared.silence, |s| Duration::from_secs(s.into()))
    }

    async fn serve(mut self) {
        while self.step().await.is_ok() {}
    }

    async fn step(&mut self) -> Result<(), Over> {
        match self.talk.next(&self.session) {
            Step::More => self.receive().await,
            Step::Say(text) => self.send(text.into()).await,
            Step::End(text) => {
                self.send(text.into()).await?;
                Err(Over)
            }
            Step::Run(command) => {
                let _answers = Unanswered::new();
                self.fresh = None;
                self.run(command).await?;
                // The others on this thread have their turn between two commands.
                rt::yield_now().await;
                Ok(())
            }
        }
    }

    async fn receive(&mut self) -> Result<(), Over> {
        let (place, _) = self.shared.waiting.enter(self.from);
        let next = rt::timeout(self.silence(), self.s.recv(rt::buf_pool().get()));
        let mut next = std::pin::pin!(place.hold(next));
        let mut got = rt::until_shutdown(next.as_mut()).await;
        if got.is_none() {
            let [first, later] = LAST_WORDS;
            got = rt::timeout(if self.fresh.is_some() { first } else { later }, next).await.ok();
        }
        match got {
            Some(Some(Ok((Ok(1..), buf)))) => {
                self.talk.feed(buf.as_slice());
                Ok(())
            }
            _ => Err(Over),
        }
    }

    /// Sends `text`, as long as there is somebody who reads it.
    async fn send(&self, text: String) -> Result<(), Over> {
        self.send_bytes(text.into_bytes()).await
    }

    async fn send_bytes(&self, bytes: Vec<u8>) -> Result<(), Over> {
        for piece in bytes.chunks(PIECE) {
            let sent = rt::timeout(self.silence(), self.s.send_all(Buf::from_vec(piece.to_vec()))).await;
            if !matches!(sent, Ok((Ok(()), _))) {
                return Err(Over);
            }
        }
        Ok(())
    }

    async fn run(&mut self, command: Option<Command>) -> Result<(), Over> {
        let command = match command {
            None => return self.answer(Response::default()).await,
            Some(Command::Auth(token)) if self.is_locked => {
                let right = self.socket.token.as_deref().unwrap_or_default();
                if !pages::constant_time_eq(token.0.as_bytes(), right.as_bytes()) {
                    // One try for each connection.
                    self.send("Permission denied\n\n".into()).await?;
                    return Err(Over);
                }
                self.is_locked = false;
                self.set_limits();
                return self.answer(Response::default()).await;
            }
            Some(Command::Quit) => return Err(Over),
            Some(_) if self.is_locked => return self.answer(refused(LOCKED)).await,
            Some(command) => command,
        };
        let endpoint = self.shared.endpoint.clone();
        // The commands of many tools that begin at the same moment run one after the other, as they always did
        // with HAProxy.
        let budget = &endpoint.budget;
        let is_known = self.is_known();
        let seat = in_turn(|| if is_known { Some(None) } else { budget.take_unauth_slot().map(Some) }).await;
        let place = in_turn(|| Place::take(&self.shared.running, MOST)).await;
        let (Some(_seat), Some(_place)) = (seat, place) else { return self.answer(refused(BUSY)).await };
        if let Command::ShowEvents(options @ EventsOptions { ring: Some(ring), wait: true, help: false, .. }) = &command
            && self.session.level() >= Level::Operator
        {
            return match api::events::follow(&*endpoint.admin.events, ring, options.seek_new) {
                Some(next) => self.follow(options, next).await,
                None => self.answer(refused("No such event sink\n")).await,
            };
        }
        // (Who is known gets as much as an administrator over HTTP: it is the memory of the same people.)
        let (who, most) = if is_known { (Level::Admin, MAX_ADMIN_REPLY) } else { (Level::User, MAX_UNAUTH_API_REPLY) };
        let mut bytes = budget.reserve(who);
        let run = rt::timeout(RUN_TIMEOUT, api::run_one(&mut Api::new(&endpoint.admin), &command, &mut self.session)).await;
        let reply = run.unwrap_or_else(|_| refused("The command did not finish in time.\n"));
        let (reply, is_whole) = cut(reply, most, &mut bytes);
        self.set_limits();
        self.answer(reply).await?;
        if is_whole { Ok(()) } else { Err(Over) }
    }

    async fn answer(&mut self, reply: Response) -> Result<(), Over> {
        let up = self.shared.endpoint.admin.started.elapsed();
        let (text, is_over) = self.talk.after(reply, &self.session, up);
        self.send(text).await?;
        if is_over { Err(Over) } else { Ok(()) }
    }

    /// `show events <ring> -w`: the lines of a ring as they come, until the client says something or ends its side.
    async fn follow(&mut self, options: &EventsOptions, mut next: crate::Follower) -> Result<(), Over> {
        loop {
            let lines = next();
            if !lines.is_empty() {
                self.send(uniproxy_api::events::text(&lines, options)).await?;
                continue;
            }
            let word = {
                let word = std::pin::pin!(rt::timeout(FOLLOW, self.s.recv(rt::small_buf_pool().get())));
                rt::until_shutdown(word).await
            };
            match word {
                Some(Err(_)) => {}
                // Any key stops it, and is no command.
                Some(Ok((Ok(1..), _))) => return self.answer(Response::default()).await,
                _ => return Err(Over),
            }
        }
    }
}

/// Waits for one of the places that `take` gives, for a while.
async fn in_turn<T>(take: impl Fn() -> Option<T>) -> Option<T> {
    const AGAIN: Duration = Duration::from_millis(5);
    for _ in 0..2000 {
        if let Some(taken) = take() {
            return Some(taken);
        }
        rt::sleep(AGAIN).await;
    }
    None
}

fn refused(text: &str) -> Response {
    Response { text: text.into(), error: true, ..Response::default() }
}

/// The answer as far as there is room for it, and whether that is all of it.
fn cut(reply: Response, most: usize, bytes: &mut BytesGuard) -> (Response, bool) {
    if reply.text.len() <= most && bytes.try_grow(reply.text.len()) {
        return (reply, true);
    }
    let mut text = String::new();
    api::append_bounded(&mut text, &reply.text, most, bytes);
    (Response { text, ..reply }, false)
}

#[cfg(test)]
mod tests;
