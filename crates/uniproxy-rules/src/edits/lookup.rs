//! What rules have to ask somebody else for: the address of a name (`do-resolve`), the standing of
//! the client's certificate (`do-ocsp-request`). The rules stop until the answer is there, then go on
//! with it; it is kept here for the rest of the evaluation.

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

/// What the rules want to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    Address(Lookup),
    /// `do-ocsp-request`: whether the certificate that the client has shown is revoked. `chain`: all
    /// that the client has sent, one after the other. All of it is DER.
    Revocation { cert: Vec<u8>, chain: Option<Vec<u8>> },
}

/// The answer to a [`Question`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `None`: the name has no address.
    Address(Option<IpAddr>),
    /// `good`, `revoked`, `unknown` or `inapplicable`, and the code of what went wrong (0: nothing).
    Revocation { standing: &'static str, reason: u8 },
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
