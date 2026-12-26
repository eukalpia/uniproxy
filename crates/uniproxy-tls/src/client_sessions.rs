//! The sessions that we resume with servers. rustls would resume one until its ticket ends, and does not look at the
//! certificate of the server again: not whether it has ended since, nor whether the list that says it is not revoked is
//! still current. So every session has the last second in which a full handshake would have taken the certificate, and
//! after that it is forgotten: the full handshake that follows decides.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientSessionStore, Tls12ClientSessionValue, Tls13ClientSessionValue};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, DistinguishedName, NamedGroup, SignatureScheme};

use crate::crl_info::Terms;
use crate::ocsp_der as der;
use crate::tickets::{note_cert_expiry, now_secs_u64, term_of_step};

/// Names of servers that are remembered. (As many as rustls keeps.)
const NAMES: usize = 32;
/// Tickets of each: one is used once, so as many connections can be resumed at the same time.
const TICKETS: usize = 8;

/// A session, and the last second (Unix) in which it is resumed.
type Until<T> = (u64, T);

/// What is known of the servers behind one name.
#[derive(Default)]
struct Known {
    group: Option<NamedGroup>,
    tls12: Option<Until<Tls12ClientSessionValue>>,
    /// The oldest first.
    tls13: VecDeque<Until<Tls13ClientSessionValue>>,
}

#[derive(Default)]
struct Names {
    known: HashMap<ServerName<'static>, Known>,
    /// In the order in which they came.
    order: VecDeque<ServerName<'static>>,
}

impl Names {
    fn entry(&mut self, name: ServerName<'static>) -> &mut Known {
        if !self.known.contains_key(&name) {
            if self.order.len() >= NAMES
                && let Some(oldest) = self.order.pop_front()
            {
                self.known.remove(&oldest);
            }
            self.order.push_back(name.clone());
        }
        self.known.entry(name).or_default()
    }
}

/// The sessions of one configuration.
#[derive(Default)]
pub(crate) struct Sessions(Mutex<Names>);

impl std::fmt::Debug for Sessions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sessions")
    }
}

impl Sessions {
    fn names(&self) -> MutexGuard<'_, Names> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether a session with this end is resumed now. The handshake that does it knows the end from then on, for the new
/// tickets that it brings.
fn is_current(until: u64) -> bool {
    let current = now_secs_u64().is_some_and(|now| now <= until);
    if current {
        note_cert_expiry(until);
    }
    current
}

impl ClientSessionStore for Sessions {
    fn set_kx_hint(&self, name: ServerName<'static>, group: NamedGroup) {
        self.names().entry(name).group = Some(group);
    }

    fn kx_hint(&self, name: &ServerName<'_>) -> Option<NamedGroup> {
        self.names().known.get(name)?.group
    }

    fn set_tls12_session(&self, name: ServerName<'static>, session: Tls12ClientSessionValue) {
        if let Some(until) = term_of_step() {
            self.names().entry(name).tls12 = Some((until, session));
        }
    }

    fn tls12_session(&self, name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        // (One that is over stays until the next takes its place.)
        self.names().known.get(name)?.tls12.as_ref().filter(|(until, _)| is_current(*until)).map(|(_, session)| session.clone())
    }

    fn remove_tls12_session(&self, name: &ServerName<'static>) {
        if let Some(known) = self.names().known.get_mut(name) {
            known.tls12 = None;
        }
    }

    fn insert_tls13_ticket(&self, name: ServerName<'static>, session: Tls13ClientSessionValue) {
        let Some(until) = term_of_step() else { return };
        let mut names = self.names();
        let tickets = &mut names.entry(name).tls13;
        if tickets.len() >= TICKETS {
            tickets.pop_front();
        }
        tickets.push_back((until, session));
    }

    fn take_tls13_ticket(&self, name: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        let mut names = self.names();
        let tickets = &mut names.known.get_mut(name)?.tls13;
        // (The newest: it has the longest to live.)
        std::iter::from_fn(|| tickets.pop_back()).find(|(until, _)| is_current(*until)).map(|(_, session)| session)
    }
}

/// The last second (Unix) in which a chain that has been verified at `now` would be verified again: the earliest end of a
/// certificate, or of a revocation list that it needs. What had ended at `now` already was no part of the proof.
fn term(leaf: &CertificateDer<'_>, others: &[CertificateDer<'_>], lists: &Terms, now: u64) -> u64 {
    let ends = std::iter::once(leaf).chain(others).flat_map(|cert| {
        // One that cannot be read here may be needed: then no session is resumed.
        let Some(cert) = der::cert(cert) else { return [now, now] };
        [u64::try_from(cert.not_after).unwrap_or(0), lists.until(cert.issuer)].map(|end| if end < now { u64::MAX } else { end })
    });
    ends.min().unwrap_or(now)
}

/// Checks the certificates of servers as `inner` does, and notes for the sessions until when they are good.
#[derive(Debug)]
pub(crate) struct NotingServer {
    pub inner: Arc<dyn ServerCertVerifier>,
    pub lists: Terms,
}

impl ServerCertVerifier for NotingServer {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(leaf, others, name, ocsp, now)?;
        note_cert_expiry(term(leaf, others, &self.lists, now.as_secs()));
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_remembers_a_bounded_number_of_names_and_the_latest_stay() {
        let sessions = Sessions::default();
        let name = |i: usize| ServerName::try_from(format!("s{i}.test")).unwrap();
        for i in 0..1000 {
            sessions.set_kx_hint(name(i), NamedGroup::X25519);
            sessions.set_kx_hint(name(i), NamedGroup::secp256r1);
        }
        let names = sessions.names();
        assert_eq!((names.known.len(), names.order.len()), (NAMES, NAMES));
        drop(names);
        assert_eq!(sessions.kx_hint(&name(999)), Some(NamedGroup::secp256r1));
        assert_eq!(sessions.kx_hint(&name(1000 - NAMES - 1)), None);
    }

    #[test]
    fn a_chain_that_cannot_be_read_ends_at_once() {
        let broken = CertificateDer::from(&b"no certificate"[..]);
        assert_eq!(term(&broken, &[], &Terms::default(), 1000), 1000);
    }
}
