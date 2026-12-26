//! Session tickets: what a server knows of a session, sealed, for the client to keep.
//!
//! The keys are random and change all the time, or they are those of a file that several processes
//! share (`tls-ticket-keys`). The file is one of HAProxy, the tickets are not: rustls has a session of
//! its own form. Every ticket is sealed with a key of its own, made of the key here and of random bytes,
//! so no number of tickets wears a key out.
//!
//! rustls does not ask who comes back with a ticket for a certificate, it believes the ticket. So one
//! that was given under other rules for clients must not open: the key of a ticket depends on them.

use std::cell::Cell;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce};
use ring::digest::{self, Digest};
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::SignatureScheme;
use rustls::server::ProducesTickets;

use crate::crl_info::Terms;
use crate::error::Error;
use crate::faults::Faults;
use crate::server::ClientAuthPem;

/// The first byte of a ticket.
const VERSION: u8 = 3;

/// What a handshake has found out about the certificate of the peer. The sessions that come out of it have it, too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shown {
    /// The last second (Unix) in which a full handshake would find the same.
    pub until: u64,
    /// What is wrong with it, if it was let pass nevertheless.
    pub faults: Faults,
}

impl Shown {
    /// No certificate was presented, or none was checked.
    pub const NOTHING: Shown = Shown { until: u64::MAX, faults: Faults { leaf: 0, ca: 0, ca_depth: 0, last: 0 } };
    /// How many bytes it has in a ticket.
    const LEN: usize = 8 + 4;

    pub fn good(until: u64) -> Shown {
        Shown { until, ..Shown::NOTHING }
    }

    fn is_current(&self, now: u64) -> bool {
        self.until == Shown::NOTHING.until || now <= self.until
    }

    /// Whether it still holds now. If the clock cannot be read, only what has no end does.
    pub fn is_current_now(&self) -> bool {
        self.is_current(now().unwrap_or(u64::MAX))
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.until.to_be_bytes());
        out.extend_from_slice(&self.faults.bytes());
    }

    fn read(bytes: &[u8]) -> Option<(Shown, &[u8])> {
        let (until, rest) = bytes.split_first_chunk()?;
        let (faults, rest) = rest.split_first_chunk()?;
        Some((Shown { until: u64::from_be_bytes(*until), faults: Faults::of_bytes(*faults) }, rest))
    }
}

thread_local! {
    /// What is known of the certificate of the peer whose handshake step is running on this thread, if one is known.
    /// `None`: no step is running.
    static SHOWN: Cell<Option<Option<Shown>>> = const { Cell::new(None) };
}

/// Runs a `step` of the handshake that `slot` belongs to: what is recorded during it (by the verification of a
/// certificate, or by the resumption of a session) is there afterwards.
pub(crate) fn with_shown<T>(slot: &Cell<Option<Shown>>, step: impl FnOnce() -> T) -> T {
    struct Guard<'a> {
        slot: &'a Cell<Option<Shown>>,
        prev: Option<Option<Shown>>,
    }
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            let current = SHOWN.with(|c| c.replace(self.prev));
            self.slot.set(current.flatten());
        }
    }
    let prev = SHOWN.with(|c| c.replace(Some(slot.get())));
    let _guard = Guard { slot, prev };
    step()
}

/// Records what the running handshake has found out about the certificate of the peer. Outside of a step
/// nothing is recorded: the next connection of the thread must not have it.
pub(crate) fn note_shown(shown: Shown) {
    SHOWN.with(|c| c.set(c.get().map(|_| Some(shown))));
}

/// What was recorded for the running handshake.
pub(crate) fn shown() -> Shown {
    shown_in_step().unwrap_or(Shown::NOTHING)
}

/// The same for a session that is to be kept. `None`: no step is running, so nobody knows when it ends.
pub(crate) fn shown_in_step() -> Option<Shown> {
    SHOWN.with(Cell::get).map(|shown| shown.unwrap_or(Shown::NOTHING))
}

/// The last second (Unix) in which a full handshake would take a verified client certificate chain:
/// the earliest `notAfter`, or the end of a revocation list that one of them needs.
/// Fails closed (`0`) if any certificate does not parse or predates the Unix epoch.
pub(crate) fn chain_until(
    end_entity: &rustls::pki_types::CertificateDer<'_>,
    intermediates: &[rustls::pki_types::CertificateDer<'_>],
    lists: &Terms,
) -> u64 {
    let mut earliest = u64::MAX;
    for cert in std::iter::once(end_entity).chain(intermediates.iter()) {
        let Ok((_, parsed)) = x509_parser::parse_x509_certificate(cert.as_ref()) else {
            return 0;
        };
        let not_after = u64::try_from(parsed.validity().not_after.timestamp()).unwrap_or(0);
        earliest = earliest.min(not_after).min(lists.until(parsed.issuer().as_raw()));
    }
    earliest
}

/// Whether every certificate in `chain` is within its validity window right now.
pub(crate) fn chain_valid_now(chain: &[rustls::pki_types::CertificateDer<'_>]) -> bool {
    let Some(now) = now() else {
        return false;
    };
    let Ok(now_i64) = i64::try_from(now) else {
        return false;
    };
    chain.iter().all(|cert| {
        x509_parser::parse_x509_certificate(cert.as_ref()).is_ok_and(|(_, parsed)| {
            let v = parsed.validity();
            v.not_before.timestamp() <= now_i64 && now_i64 <= v.not_after.timestamp()
        })
    })
}

const NAME: usize = 16;
/// When it was made, in seconds since the epoch.
const ISSUED: usize = 8;
const SALT: usize = 32;
/// What is not secret. The rest is sealed together with it.
const HEAD: usize = 1 + NAME + ISSUED + SALT;
/// The clocks of those who share a file differ by no more, in seconds.
const SKEW: u64 = 60;
/// The lengths of a key in a file: for AES-128 and for AES-256 in HAProxy.
const LENGTHS: [usize; 2] = [48, 80];
const FEWEST: usize = 3;

/// The rules for clients under which a ticket is given.
#[derive(Debug)]
pub(crate) struct Rules(Digest);

impl Rules {
    pub fn of(client: Option<&ClientAuthPem<'_>>, client_sigalgs: &[SignatureScheme]) -> Rules {
        let mut all = digest::Context::new(&digest::SHA256);
        // (All fields by their names: one that is new here must not be forgotten.)
        if let Some(ClientAuthPem { ca_pem, required, crl_pem, verify_pem, ignored }) = client {
            all.update(&[1, u8::from(*required), u8::from(crl_pem.is_some()), u8::from(verify_pem.is_some())]);
            for pem in [Some(*ca_pem), *crl_pem, *verify_pem].into_iter().flatten() {
                all.update(&(pem.len() as u64).to_be_bytes());
                all.update(pem);
            }
            // What one listener lets pass another does not.
            all.update(&ignored.leaf.bytes());
            all.update(&ignored.ca.bytes());
            // Client signature algorithms restrict which certificates may authenticate; rustls
            // skips verification on resumption, so the allowed set is part of the ticket rules.
            let mut sigs: Vec<u16> = client_sigalgs.iter().map(|&s| u16::from(s)).collect();
            sigs.sort_unstable();
            sigs.dedup();
            all.update(&(sigs.len() as u64).to_be_bytes());
            for s in sigs {
                all.update(&s.to_be_bytes());
            }
        }
        Rules(all.finish())
    }

    /// The same at the listener `name`: nobody comes with what one listener has given to another.
    pub fn at(self, name: Option<&str>) -> Rules {
        let Some(name) = name else { return self };
        let mut all = digest::Context::new(&digest::SHA256);
        all.update(self.0.as_ref());
        all.update(name.as_bytes());
        Rules(all.finish())
    }
}

struct Key {
    /// Its first bytes. The tickets tell them.
    name: [u8; NAME],
    secret: hkdf::Prk,
}

impl Key {
    fn new(bytes: &[u8]) -> Option<Key> {
        let secret = hkdf::Salt::new(hkdf::HKDF_SHA256, b"uniproxy session ticket").extract(bytes);
        Some(Key { name: *bytes.first_chunk()?, secret })
    }

    fn random() -> Option<Key> {
        let mut bytes = [0; LENGTHS[0]];
        SystemRandom::new().fill(&mut bytes).ok()?;
        Key::new(&bytes)
    }

    /// The key of one ticket.
    fn of(&self, salt: &[u8], rules: &Rules) -> Option<LessSafeKey> {
        Some(LessSafeKey::new(self.secret.expand(&[salt, rules.0.as_ref()], &AES_256_GCM).ok()?.into()))
    }

    fn seal(&self, session: &[u8], rules: &Rules, now: u64, shown: Shown) -> Option<Vec<u8>> {
        if !shown.is_current(now) {
            return None;
        }
        let mut salt = [0; SALT];
        SystemRandom::new().fill(&mut salt).ok()?;
        let head = [&[VERSION][..], &self.name, &now.to_be_bytes(), &salt].concat();
        let mut ticket = Vec::with_capacity(HEAD + Shown::LEN + session.len() + 16);
        ticket.extend_from_slice(&head);
        shown.write(&mut ticket);
        ticket.extend_from_slice(session);
        // The key is used once, so the nonce need not differ.
        let nonce = Nonce::assume_unique_for_key([0; 12]);
        let tag = self.of(&salt, rules)?.seal_in_place_separate_tag(nonce, Aad::from(&head), &mut ticket[HEAD..]).ok()?;
        ticket.extend_from_slice(tag.as_ref());
        Some(ticket)
    }
}

/// What is in `ticket`, if one of `keys` has sealed it under these rules less than `lifetime` ago
/// and a full handshake would still take the client certificate bound to it.
fn open<'k>(mut keys: impl Iterator<Item = &'k Key>, ticket: &[u8], rules: &Rules, lifetime: Duration, now: u64) -> Option<Vec<u8>> {
    let (head, sealed) = ticket.split_at_checked(HEAD)?;
    let (version, rest) = head.split_first()?;
    let (name, rest) = rest.split_at(NAME);
    let (issued, salt) = rest.split_first_chunk()?;
    let issued = u64::from_be_bytes(*issued);
    if *version != VERSION || issued > now.saturating_add(SKEW) || now.saturating_sub(issued) >= lifetime.as_secs() {
        return None;
    }
    let key = keys.find(|key| key.name == name)?;
    let mut plain = sealed.to_vec();
    let len = key.of(salt, rules)?.open_in_place(Nonce::assume_unique_for_key([0; 12]), Aad::from(head), &mut plain).ok()?.len();
    plain.truncate(len);
    let (shown, session) = Shown::read(&plain)?;
    if !shown.is_current(now) {
        return None;
    }
    if shown != Shown::NOTHING {
        note_shown(shown);
    }
    Some(session.to_vec())
}

fn now() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// The keys of a file, in its order. All of them open tickets, and the last but one seals: so a new
/// key can come to all who share the file before one of them uses it.
pub struct TicketKeys(Vec<Key>);

impl fmt::Debug for TicketKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TicketKeys({})", self.0.len())
    }
}

impl TicketKeys {
    /// `text`: a key in every line, in base64. No error tells anything of a key.
    pub fn parse(text: &str) -> Result<TicketKeys, Error> {
        let mut keys: Vec<Key> = Vec::new();
        let mut first = None;
        for (n, line) in (1..).zip(text.lines()) {
            let wrong = |what: &str| Error::Param(format!("строка {n}: {what}"));
            let bytes = STANDARD.decode(line.trim()).map_err(|_| wrong("ключ не в base64"))?;
            if !LENGTHS.contains(&bytes.len()) {
                return Err(wrong(&format!("ключ из {} байт: нужно 48 или 80", bytes.len())));
            }
            if *first.get_or_insert(bytes.len()) != bytes.len() {
                return Err(wrong("ключ не той длины, что первый"));
            }
            let key = Key::new(&bytes).ok_or_else(|| wrong("ключ слишком короткий"))?;
            if keys.iter().any(|k| k.name == key.name) {
                return Err(wrong("первые 16 байт ключа (его имя) уже есть у другого"));
            }
            keys.push(key);
        }
        if keys.len() < FEWEST {
            return Err(Error::Param(format!("нужно не меньше {FEWEST} ключей, есть {}", keys.len())));
        }
        Ok(TicketKeys(keys))
    }
}

/// Tickets with the keys of a file.
#[derive(Debug)]
pub(crate) struct OfFile {
    pub keys: Arc<TicketKeys>,
    pub rules: Rules,
    pub lifetime: Duration,
}

impl ProducesTickets for OfFile {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        self.lifetime.as_secs() as u32
    }

    fn encrypt(&self, session: &[u8]) -> Option<Vec<u8>> {
        self.keys.0.iter().nth_back(1)?.seal(session, &self.rules, now()?, shown())
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        open(self.keys.0.iter(), ticket, &self.rules, self.lifetime, now()?)
    }
}

/// Tickets with random keys. One seals for the lifetime of a ticket and opens for another one. Then
/// nobody can open what was said in those sessions, not even who has got hold of this process.
pub(crate) struct Random {
    rules: Rules,
    lifetime: Duration,
    turn: RwLock<Turn>,
}

struct Turn {
    current: Key,
    until: Instant,
    previous: Option<Key>,
}

impl fmt::Debug for Random {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Random")
    }
}

impl Random {
    pub fn new(rules: Rules, lifetime: Duration) -> Result<Random, Error> {
        let current = Key::random().ok_or_else(|| Error::Param("the system gives no random bytes".into()))?;
        Ok(Random { rules, lifetime, turn: RwLock::new(Turn { current, until: Instant::now() + lifetime, previous: None }) })
    }
}

impl ProducesTickets for Random {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        self.lifetime.as_secs() as u32
    }

    fn encrypt(&self, session: &[u8]) -> Option<Vec<u8>> {
        if self.lifetime.is_zero() {
            return None;
        }
        let is_over = |turn: &Turn| Instant::now() >= turn.until;
        let turn = self.turn.read().unwrap_or_else(PoisonError::into_inner);
        if !is_over(&turn) {
            return turn.current.seal(session, &self.rules, now()?, shown());
        }
        drop(turn);
        let next = Key::random()?;
        let mut turn = self.turn.write().unwrap_or_else(PoisonError::into_inner);
        if is_over(&turn) {
            let now_inst = Instant::now();
            let keep_prev = turn.until.checked_add(self.lifetime).is_some_and(|end| now_inst < end);
            let old = std::mem::replace(&mut turn.current, next);
            turn.previous = keep_prev.then_some(old);
            turn.until = now_inst + self.lifetime;
        }
        turn.current.seal(session, &self.rules, now()?, shown())
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let turn = self.turn.read().unwrap_or_else(PoisonError::into_inner);
        open(std::iter::once(&turn.current).chain(&turn.previous), ticket, &self.rules, self.lifetime, now()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::faults::{CertErrors, Ignored};

    const HOUR: Duration = Duration::from_secs(3600);

    fn everybody() -> Rules {
        Rules::of(None, &[])
    }

    #[test]
    fn only_a_whole_ticket_is_opened_and_only_with_its_key() {
        let (key, other) = (Key::random().unwrap(), Key::random().unwrap());
        let ticket = key.seal(b"session", &everybody(), 1000, Shown::NOTHING).unwrap();
        let opens = |keys: &[&Key], ticket: &[u8]| open(keys.iter().copied(), ticket, &everybody(), HOUR, 1000);
        assert_eq!(opens(&[&other, &key], &ticket).as_deref(), Some(&b"session"[..]));
        assert!(opens(&[&other], &ticket).is_none());
        for i in 0..ticket.len() {
            let mut changed = ticket.clone();
            changed[i] ^= 1;
            assert!(opens(&[&key], &changed).is_none(), "byte {i}");
            assert!(opens(&[&key], &ticket[..i]).is_none(), "{i} bytes");
        }
        assert_ne!(ticket, key.seal(b"session", &everybody(), 1000, Shown::NOTHING).unwrap());
    }

    #[test]
    fn a_ticket_opens_only_under_the_rules_for_clients_that_it_was_given_under() {
        let with = |ca_pem, required, crl_pem, verify_pem, sigs: &[SignatureScheme]| {
            Rules::of(Some(&ClientAuthPem { ca_pem, required, crl_pem, verify_pem, ignored: Ignored::default() }), sigs)
        };
        let of = |ca_pem, required, crl_pem| with(ca_pem, required, crl_pem, None, &[]);
        let ignoring = |leaf, ca| Rules::of(Some(&ClientAuthPem { ca_pem: b"ca", required: true, crl_pem: None, verify_pem: None, ignored: Ignored { leaf, ca } }), &[]);
        let (none, expired) = (CertErrors::NONE, CertErrors::read("CERT_HAS_EXPIRED").unwrap());
        let p256 = SignatureScheme::ECDSA_NISTP256_SHA256;
        let p384 = SignatureScheme::ECDSA_NISTP384_SHA384;
        let all = [
            everybody(),
            of(b"ca", false, None),
            of(b"ca", true, None),
            of(b"c", true, Some(b"a")),
            of(b"ca", true, Some(b"")),
            of(b"cb", true, None),
            with(b"ca", true, None, Some(b"root"), &[]),
            with(b"ca", true, None, Some(b"other"), &[]),
            with(b"ca", true, Some(b"root"), None, &[]),
            with(b"ca", true, None, None, &[p384]),
            with(b"ca", true, None, None, &[p256, p384]),
            ignoring(expired, none),
            ignoring(none, expired),
            ignoring(CertErrors::ALL, CertErrors::ALL),
            everybody().at(Some("internal")),
            everybody().at(Some("")),
            of(b"ca", true, None).at(Some("internal")),
            of(b"ca", true, None).at(Some("stats")),
        ];
        let key = Key::random().unwrap();
        for (i, given) in all.iter().enumerate() {
            let ticket = key.seal(b"session", given, 1000, Shown::NOTHING).unwrap();
            for (j, now) in all.iter().enumerate() {
                assert_eq!(open([&key].into_iter(), &ticket, now, HOUR, 1000).is_some(), i == j, "{i} {j}");
            }
        }
        // Same allowed client_sigalgs set in a different order shares tickets across nodes.
        let a = with(b"ca", true, None, None, &[p256, p384]);
        let b = with(b"ca", true, None, None, &[p384, p256, p384]);
        let ticket = key.seal(b"session", &a, 1000, Shown::NOTHING).unwrap();
        assert_eq!(open([&key].into_iter(), &ticket, &b, HOUR, 1000).as_deref(), Some(&b"session"[..]));
    }

    #[test]
    fn a_ticket_has_its_time() {
        let key = Key::random().unwrap();
        let ticket = key.seal(b"session", &everybody(), 10_000, Shown::NOTHING).unwrap();
        let opens = |now| open([&key].into_iter(), &ticket, &everybody(), HOUR, now).is_some();
        assert!(opens(10_000) && opens(13_599) && !opens(13_600));
        assert!(opens(9_940) && !opens(9_939), "the clock of who has made it may be a little ahead");
    }

    #[test]
    fn a_ticket_bound_to_a_client_certificate_stops_opening_after_not_after() {
        let key = Key::random().unwrap();
        let faults = Faults { leaf: 23, ca: 19, ca_depth: 1, last: 10 };
        let shown = Shown { until: 10_500, faults };
        let ticket = key.seal(b"session", &everybody(), 10_000, shown).unwrap();
        let slot = Cell::new(None);
        let opens = |now| with_shown(&slot, || open([&key].into_iter(), &ticket, &everybody(), HOUR, now));
        assert_eq!(opens(10_000).as_deref(), Some(&b"session"[..]));
        assert_eq!(slot.get(), Some(shown), "what was found is known again");
        assert_eq!(opens(10_500).as_deref(), Some(&b"session"[..]));
        assert!(opens(10_501).is_none(), "expired client cert must not open even within ticket lifetime");
        assert!(key.seal(b"session", &everybody(), 10_501, shown).is_none());
    }

    #[test]
    fn a_random_key_goes_after_two_lifetimes() {
        let tickets = Random::new(everybody(), HOUR).unwrap();
        let end_turn = || tickets.turn.write().unwrap().until = Instant::now();
        let first = tickets.encrypt(b"first").unwrap();
        end_turn();
        assert_eq!(tickets.decrypt(&first).as_deref(), Some(&b"first"[..]));
        let second = tickets.encrypt(b"second").unwrap();
        assert_ne!(first[1..1 + NAME], second[1..1 + NAME], "another key");
        assert!(tickets.decrypt(&first).is_some() && tickets.decrypt(&second).is_some());
        end_turn();
        tickets.encrypt(b"third").unwrap();
        assert!(tickets.decrypt(&first).is_none() && tickets.decrypt(&second).is_some());
    }

    #[test]
    fn a_random_key_is_dropped_immediately_after_long_idle() {
        let tickets = Random::new(everybody(), Duration::from_secs(2)).unwrap();
        let old = tickets.encrypt(b"old").unwrap();
        // Simulate idle longer than two lifetimes past the key's turn.
        tickets.turn.write().unwrap().until = Instant::now().checked_sub(Duration::from_secs(3)).unwrap();
        let fresh = tickets.encrypt(b"fresh").unwrap();
        assert!(tickets.turn.read().unwrap().previous.is_none(), "stale key must not stay in previous");
        assert!(tickets.decrypt(&old).is_none());
        assert_eq!(tickets.decrypt(&fresh).as_deref(), Some(&b"fresh"[..]));
    }
}
