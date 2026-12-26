//! What rules have to ask somebody else for: the address of a name (`do-resolve`), the standing of
//! the client's certificate (`do-ocsp-request`), or a SPOE agent (`send-spoe-group` and events).
//! The rules stop until the answer is there, then go on with it; it is kept here for the rest of
//! the evaluation.

use std::net::IpAddr;

use super::Edits;

/// What `do-resolve` asks for: the name, the `resolvers` section that answers, and whether IPv4
/// addresses go first (`ipv4`; `ipv6` is the default, as in HAProxy).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Lookup {
    pub resolvers: String,
    pub name: String,
    pub ipv4_first: bool,
}

/// Whether a SPOE call was triggered by an implicit event or an explicit `send-spoe-group`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AgentCall {
    Event(String),
    Group(String),
}

/// Result of one SPOE exchange: either the actions returned in ACK or a HAProxy SPOE error code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentOutcome {
    Actions(Vec<uniproxy_spoe::Action>),
    Error(u32),
}

/// What the rules want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    Address(Lookup),
    /// `do-ocsp-request`: whether the certificate that the client has shown is revoked. `chain`: all
    /// that the client has sent, one after the other. All of it is DER.
    Revocation { cert: Vec<u8>, chain: Option<Vec<u8>> },
    /// SPOE event or `send-spoe-group`: already-encoded messages for `engine`.
    Agent {
        engine: String,
        call: AgentCall,
        messages: Vec<uniproxy_spoe::Message>,
    },
}

/// The answer to a [`Question`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `None`: the name has no address.
    Address(Option<IpAddr>),
    /// `good`, `revoked`, `unknown` or `inapplicable`, and the code of what went wrong (0: nothing).
    Revocation { standing: &'static str, reason: u8 },
    /// Reply from a SPOE agent, with the elapsed processing time in milliseconds.
    Agent { outcome: AgentOutcome, process_ms: u64 },
}

/// The questions of one evaluation: the one that stopped it, and the answers that came.
#[derive(Clone, Default)]
pub(crate) struct Lookups {
    wanted: Option<Question>,
    answers: Vec<(Question, Answer)>,
}

impl Edits {
    /// The question that stopped the evaluation ([`Suspend::Lookup`](super::Suspend::Lookup)).
    pub fn wanted(&self) -> Option<&Question> {
        self.lookups.as_ref()?.wanted.as_ref()
    }

    /// The answer to `question` if one is known.
    pub fn answer_to(&self, question: &Question) -> Option<&Answer> {
        let found = self.lookups.as_ref()?.answers.iter().find(|(q, _)| q == question);
        found.map(|(_, answer)| answer)
    }

    /// The question that the evaluation stopped for and its answer, once that is there. The rule that has
    /// asked takes it: asked again it might ask something else (`uuid()`, `rand()`, a rate), and would so
    /// never come to an end.
    pub(crate) fn take_answered(&mut self, is_mine: impl Fn(&Question) -> bool) -> Option<Answer> {
        let lookups = self.lookups.as_mut()?;
        let question = lookups.wanted.take_if(|q| is_mine(q))?;
        let found = lookups.answers.iter().find(|(q, _)| *q == question).map(|(_, answer)| answer.clone());
        if found.is_none() {
            lookups.wanted = Some(question);
        }
        found
    }

    /// Keeps the answer to a question that the evaluation waited for.
    pub fn learn(&mut self, question: Question, answer: Answer) {
        if self.answer_to(&question).is_none() {
            self.lookups.get_or_insert_with(Default::default).answers.push((question, answer));
        }
    }

    pub(crate) fn want(&mut self, question: Question) {
        self.lookups.get_or_insert_with(Default::default).wanted = Some(question);
    }
}
