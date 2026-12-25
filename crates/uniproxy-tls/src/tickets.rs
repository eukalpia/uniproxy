//! Session tickets: what a server knows of a session, sealed, for the client to keep.
//!
//! The keys are random and change all the time, or they are those of a file that several processes
//! share (`tls-ticket-keys`). The file is one of HAProxy, the tickets are not: rustls has a session of
//! its own form. Every ticket is sealed with a key of its own, made of the key here and of random bytes,
//! so no number of tickets wears a key out.
//!
//! rustls does not ask who comes back with a ticket for a certificate, it believes the ticket. So one
//! that was given under other rules for clients must not open: the key of a ticket depends on them.

use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce};
use ring::digest::{self, Digest};
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::server::ProducesTickets;

use crate::error::Error;
use crate::server::ClientAuthPem;

/// The first byte of a ticket.
const VERSION: u8 = 1;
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
    pub fn of(client: Option<&ClientAuthPem<'_>>) -> Rules {
        let mut all = digest::Context::new(&digest::SHA256);
        // (All fields by their names: one that is new here must not be forgotten.)
        if let Some(ClientAuthPem { ca_pem, required, crl_pem, verify_pem }) = client {
            all.update(&[1, u8::from(*required), u8::from(crl_pem.is_some()), u8::from(verify_pem.is_some())]);
            for pem in [Some(*ca_pem), *crl_pem, *verify_pem].into_iter().flatten() {
                all.update(&(pem.len() as u64).to_be_bytes());
                all.update(pem);
            }
        }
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

    fn seal(&self, session: &[u8], rules: &Rules, now: u64) -> Option<Vec<u8>> {
        let mut salt = [0; SALT];
        SystemRandom::new().fill(&mut salt).ok()?;
        let head = [&[VERSION][..], &self.name, &now.to_be_bytes(), &salt].concat();
        let mut ticket = [&head, session].concat();
        // The key is used once, so the nonce need not differ.
        let nonce = Nonce::assume_unique_for_key([0; 12]);
        let tag = self.of(&salt, rules)?.seal_in_place_separate_tag(nonce, Aad::from(&head), &mut ticket[HEAD..]).ok()?;
        ticket.extend_from_slice(tag.as_ref());
        Some(ticket)
    }
}

/// What is in `ticket`, if one of `keys` has sealed it under these rules less than `lifetime` ago.
fn open<'k>(mut keys: impl Iterator<Item = &'k Key>, ticket: &[u8], rules: &Rules, lifetime: Duration, now: u64) -> Option<Vec<u8>> {
    let (head, sealed) = ticket.split_at_checked(HEAD)?;
    let (version, rest) = head.split_first()?;
    let (name, rest) = rest.split_at(NAME);
    let (issued, salt) = rest.split_first_chunk()?;
    let issued = u64::from_be_bytes(*issued);
    if *version != VERSION || issued > now + SKEW || now.saturating_sub(issued) >= lifetime.as_secs() {
        return None;
    }
    let key = keys.find(|key| key.name == name)?;
    let mut session = sealed.to_vec();
    let len = key.of(salt, rules)?.open_in_place(Nonce::assume_unique_for_key([0; 12]), Aad::from(head), &mut session).ok()?.len();
    session.truncate(len);
    Some(session)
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
        self.keys.0.iter().nth_back(1)?.seal(session, &self.rules, now()?)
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
        let is_over = |turn: &Turn| Instant::now() >= turn.until;
        let turn = self.turn.read().unwrap_or_else(PoisonError::into_inner);
        if !is_over(&turn) {
            return turn.current.seal(session, &self.rules, now()?);
        }
        drop(turn);
        let next = Key::random()?;
        let mut turn = self.turn.write().unwrap_or_else(PoisonError::into_inner);
        if is_over(&turn) {
            turn.previous = Some(std::mem::replace(&mut turn.current, next));
            turn.until = Instant::now() + self.lifetime;
        }
        turn.current.seal(session, &self.rules, now()?)
    }

    fn decrypt(&self, ticket: &[u8]) -> Option<Vec<u8>> {
        let turn = self.turn.read().unwrap_or_else(PoisonError::into_inner);
        open(std::iter::once(&turn.current).chain(&turn.previous), ticket, &self.rules, self.lifetime, now()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    fn everybody() -> Rules {
        Rules::of(None)
    }

    #[test]
    fn only_a_whole_ticket_is_opened_and_only_with_its_key() {
        let (key, other) = (Key::random().unwrap(), Key::random().unwrap());
        let ticket = key.seal(b"session", &everybody(), 1000).unwrap();
        let opens = |keys: &[&Key], ticket: &[u8]| open(keys.iter().copied(), ticket, &everybody(), HOUR, 1000);
        assert_eq!(opens(&[&other, &key], &ticket).as_deref(), Some(&b"session"[..]));
        assert!(opens(&[&other], &ticket).is_none());
        for i in 0..ticket.len() {
            let mut changed = ticket.clone();
            changed[i] ^= 1;
            assert!(opens(&[&key], &changed).is_none(), "byte {i}");
            assert!(opens(&[&key], &ticket[..i]).is_none(), "{i} bytes");
        }
        assert_ne!(ticket, key.seal(b"session", &everybody(), 1000).unwrap());
    }

    #[test]
    fn a_ticket_opens_only_under_the_rules_for_clients_that_it_was_given_under() {
        let with = |ca_pem, required, crl_pem, verify_pem| Rules::of(Some(&ClientAuthPem { ca_pem, required, crl_pem, verify_pem }));
        let of = |ca_pem, required, crl_pem| with(ca_pem, required, crl_pem, None);
        let all = [
            everybody(),
            of(b"ca", false, None),
            of(b"ca", true, None),
            of(b"c", true, Some(b"a")),
            of(b"ca", true, Some(b"")),
            of(b"cb", true, None),
            with(b"ca", true, None, Some(b"root")),
            with(b"ca", true, None, Some(b"other")),
            with(b"ca", true, Some(b"root"), None),
        ];
        let key = Key::random().unwrap();
        for (i, given) in all.iter().enumerate() {
            let ticket = key.seal(b"session", given, 1000).unwrap();
            for (j, now) in all.iter().enumerate() {
                assert_eq!(open([&key].into_iter(), &ticket, now, HOUR, 1000).is_some(), i == j, "{i} {j}");
            }
        }
    }

    #[test]
    fn a_ticket_has_its_time() {
        let key = Key::random().unwrap();
        let ticket = key.seal(b"session", &everybody(), 10_000).unwrap();
        let opens = |now| open([&key].into_iter(), &ticket, &everybody(), HOUR, now).is_some();
        assert!(opens(10_000) && opens(13_599) && !opens(13_600));
        assert!(opens(9_940) && !opens(9_939), "the clock of who has made it may be a little ahead");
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
}
