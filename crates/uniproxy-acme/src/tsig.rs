//! Signatures of DNS messages with a shared key (TSIG, RFC 8945): of the update that is sent, and of the
//! answer, which is not believed without one.

use ring::hmac;
use uniproxy_dns::Name;
use uniproxy_dns::wire::{Message, RData};

/// How far the clocks of both sides may be apart, in seconds (RFC 8945, 10).
const FUDGE: u16 = 300;
const TYPE_TSIG: u16 = 250;
const CLASS_ANY: u16 = 255;

/// The algorithm of the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TsigAlg {
    #[default]
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl TsigAlg {
    fn name(self) -> &'static str {
        match self {
            TsigAlg::HmacSha256 => "hmac-sha256",
            TsigAlg::HmacSha384 => "hmac-sha384",
            TsigAlg::HmacSha512 => "hmac-sha512",
        }
    }

    fn of_ring(self) -> hmac::Algorithm {
        match self {
            TsigAlg::HmacSha256 => hmac::HMAC_SHA256,
            TsigAlg::HmacSha384 => hmac::HMAC_SHA384,
            TsigAlg::HmacSha512 => hmac::HMAC_SHA512,
        }
    }
}

/// A key and its name, which both sides know.
pub(crate) struct Tsig {
    name: Name,
    alg_name: Name,
    key: hmac::Key,
}

/// The fields of a signature, as they are in the message.
struct Signature<'a> {
    time: u64,
    fudge: u16,
    mac: &'a [u8],
    original_id: u16,
    error: u16,
    other: &'a [u8],
}

/// Reads the data of a TSIG record. Its algorithm must be `alg`.
fn read<'a>(data: &'a [u8], alg: &Name) -> Option<Signature<'a>> {
    let (name, mut rest) = data.split_at_checked(alg.as_wire().len())?;
    if !name.eq_ignore_ascii_case(alg.as_wire()) {
        return None;
    }
    let mut take = |n: usize| {
        let (part, after) = rest.split_at_checked(n)?;
        rest = after;
        Some(part)
    };
    let number = |b: &[u8]| b.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
    let time = number(take(6)?);
    let fudge = number(take(2)?) as u16;
    let len = number(take(2)?) as usize;
    let mac = take(len)?;
    let original_id = number(take(2)?) as u16;
    let error = number(take(2)?) as u16;
    let len = number(take(2)?) as usize;
    let other = take(len)?;
    rest.is_empty().then_some(Signature { time, fudge, mac, original_id, error, other })
}

impl Tsig {
    pub fn new(name: Name, alg: TsigAlg, secret: &[u8]) -> Tsig {
        let alg_name = Name::parse(alg.name()).unwrap_or_else(|_| name.clone());
        Tsig { name, alg_name, key: hmac::Key::new(alg.of_ring(), secret) }
    }

    /// What is signed besides the message (RFC 8945, 4.3.3).
    fn variables(&self, s: &Signature<'_>) -> Vec<u8> {
        let mut out = self.name.as_wire().to_vec();
        out.extend_from_slice(&CLASS_ANY.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(self.alg_name.as_wire());
        out.extend_from_slice(&s.time.to_be_bytes()[2..]);
        out.extend_from_slice(&s.fudge.to_be_bytes());
        out.extend_from_slice(&s.error.to_be_bytes());
        out.extend_from_slice(&(s.other.len() as u16).to_be_bytes());
        out.extend_from_slice(s.other);
        out
    }

    /// Signs `message` at `now` (seconds since the epoch). Returned is the signature, which that of the answer
    /// is made of, too.
    pub fn sign(&self, message: &mut Vec<u8>, now: u64) -> Vec<u8> {
        self.append(message, &[], now)
    }

    /// `before`: what is signed before the message.
    fn append(&self, message: &mut Vec<u8>, before: &[u8], now: u64) -> Vec<u8> {
        let id = [message[0], message[1]];
        let mut s = Signature { time: now, fudge: FUDGE, mac: &[], original_id: u16::from_be_bytes(id), error: 0, other: &[] };
        let mac = hmac::sign(&self.key, &[before, message, &self.variables(&s)].concat());
        s.mac = mac.as_ref();
        let mut data = self.alg_name.as_wire().to_vec();
        data.extend_from_slice(&s.time.to_be_bytes()[2..]);
        data.extend_from_slice(&s.fudge.to_be_bytes());
        data.extend_from_slice(&(s.mac.len() as u16).to_be_bytes());
        data.extend_from_slice(s.mac);
        data.extend_from_slice(&id);
        data.extend_from_slice(&[0, 0, 0, 0]); // no error, no other data
        message.extend_from_slice(self.name.as_wire());
        message.extend_from_slice(&TYPE_TSIG.to_be_bytes());
        message.extend_from_slice(&CLASS_ANY.to_be_bytes());
        message.extend_from_slice(&0u32.to_be_bytes());
        message.extend_from_slice(&(data.len() as u16).to_be_bytes());
        message.extend_from_slice(&data);
        let additional = u16::from_be_bytes([message[10], message[11]]).wrapping_add(1);
        message[10..12].copy_from_slice(&additional.to_be_bytes());
        mac.as_ref().to_vec()
    }

    /// Whether `answer` is signed with this key, for the request whose signature was `request`, about `now`.
    /// What is wrong is told otherwise.
    pub fn check(&self, answer: &[u8], request: &[u8], now: u64) -> Result<(), String> {
        const NONE: &str = "the answer is not signed";
        let (at, record) = Message::decode_last_additional(answer).map_err(|e| format!("a broken answer: {e:?}"))?.ok_or(NONE)?;
        let RData::Other(data) = &record.data else { return Err(NONE.into()) };
        if (record.rtype, record.class, record.ttl) != (TYPE_TSIG, CLASS_ANY, 0) {
            return Err(NONE.into());
        }
        if record.name != self.name {
            return Err("the answer is signed with another key".into());
        }
        let s = read(data, &self.alg_name).ok_or("the signature of the answer is broken or of another algorithm")?;
        match (s.error, s.mac.is_empty()) {
            (16, _) => return Err("the server says that the signature is wrong (BADSIG): another secret".into()),
            (17, _) => return Err("the server does not know the key (BADKEY): its name or algorithm is another".into()),
            (_, true) => return Err(NONE.into()),
            _ => {}
        }
        // The message as it was before it was signed.
        let mut plain = answer[..at].to_vec();
        plain[..2].copy_from_slice(&s.original_id.to_be_bytes());
        let additional = u16::from_be_bytes([plain[10], plain[11]]).wrapping_sub(1);
        plain[10..12].copy_from_slice(&additional.to_be_bytes());
        let signed = [&(request.len() as u16).to_be_bytes(), request, &plain, &self.variables(&s)].concat();
        hmac::verify(&self.key, &signed, s.mac).map_err(|_| "the signature of the answer is wrong".to_string())?;
        match s.error {
            0 if s.time.abs_diff(now) <= u64::from(s.fudge.min(FUDGE)) => Ok(()),
            0 | 18 => Err("the clocks here and at the server are too far apart (BADTIME)".into()),
            other => Err(format!("the server refuses the signature: error {other}")),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use uniproxy_dns::update::{Change, encode_txt_update};

    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    fn key(alg: TsigAlg) -> Tsig {
        Tsig::new(name("uniproxy.key"), alg, b"0123456789abcdef0123456789abcdef")
    }

    /// The other side: takes a request apart as a server does, and signs what it answers.
    pub(crate) fn answered(tsig: &Tsig, request: &[u8], rcode: u8, now: u64) -> Vec<u8> {
        let (_, record) = Message::decode_last_additional(request).unwrap().expect("a signature");
        let RData::Other(data) = &record.data else { panic!() };
        let mac = read(data, &tsig.alg_name).unwrap().mac.to_vec();
        let mut answer = vec![request[0], request[1], 0xa8, rcode, 0, 0, 0, 0, 0, 0, 0, 0];
        tsig.append(&mut answer, &[&(mac.len() as u16).to_be_bytes(), &mac[..]].concat(), now);
        answer
    }

    /// Whether `request` is signed with `tsig`, as a server finds it.
    pub(crate) fn is_signed(tsig: &Tsig, request: &[u8]) -> bool {
        let Ok(Some((at, record))) = Message::decode_last_additional(request) else { return false };
        let RData::Other(data) = &record.data else { return false };
        let Some(s) = read(data, &tsig.alg_name) else { return false };
        let mut plain = request[..at].to_vec();
        plain[11] -= 1;
        record.name == tsig.name && hmac::verify(&tsig.key, &[plain, tsig.variables(&s)].concat(), s.mac).is_ok()
    }

    fn request() -> Vec<u8> {
        encode_txt_update(0x1234, &name("example.com"), &name("_acme-challenge.example.com"), b"value", Change::Add { ttl: 60 })
    }

    /// Computed by another program (Python's `hmac` over bytes put together by RFC 8945, 4.3.3).
    #[test]
    fn the_signature_is_that_of_the_rfc() {
        let expected = [
            (TsigAlg::HmacSha256, "63053a0f7b7c5c485a9bd7c7212f1bdfb065d3ecea194971ee1b52e66fc3d7b6"),
            (TsigAlg::HmacSha384, "01bba9a7cbbd6d29d01470b47dcc470750ed1fc87b460f03987100a5fdd7e2c30b73214217bafa417daa0992ff1be9c0"),
            (TsigAlg::HmacSha512, "99801de67ae1f018b4ccc740145c856503c1848461eaa0ae4a5d389e3f44abdefa72b0901cefdc2491f6864989852057a2e9f2915dee2308ee88c41e365fc2db"),
        ];
        for (alg, want) in expected {
            let mut m = request();
            let before = m.len();
            let mac = key(alg).sign(&mut m, 1_700_000_000);
            assert_eq!(mac.iter().map(|b| format!("{b:02x}")).collect::<String>(), want, "{alg:?}");
            assert_eq!(m[11], 1, "one additional record");
            assert!(is_signed(&key(alg), &m) && m.len() > before);
        }
    }

    #[test]
    fn an_answer_counts_only_with_the_right_signature() {
        const NOW: u64 = 1_700_000_000;
        let tsig = key(TsigAlg::HmacSha256);
        let mut m = request();
        let mac = tsig.sign(&mut m, NOW);
        let good = answered(&tsig, &m, 0, NOW);
        assert_eq!(tsig.check(&good, &mac, NOW), Ok(()));
        assert_eq!(tsig.check(&good, &mac, NOW + 299), Ok(()));
        assert!(tsig.check(&good, &mac, NOW + 301).unwrap_err().contains("BADTIME"));
        assert!(tsig.check(&good, &[0; 32], NOW).is_err(), "it answers another request");
        // A server that refuses says so in the flags, which are signed as well.
        for i in 0..good.len() {
            let mut forged = good.clone();
            forged[i] ^= 1;
            // (The id is not signed: the signature has the original one, and the caller compares it.)
            assert_eq!(tsig.check(&forged, &mac, NOW).is_ok(), i < 2, "byte {i}");
        }
        assert!(tsig.check(&good[..12], &mac, NOW).is_err());
        let mut unsigned = good[..12].to_vec();
        unsigned[11] = 0;
        assert_eq!(tsig.check(&unsigned, &mac, NOW), Err("the answer is not signed".into()));
        for cut in 0..good.len() {
            assert!(tsig.check(&good[..cut], &mac, NOW).is_err());
        }
        assert!(tsig.check(&[&good[..], b"x"].concat(), &mac, NOW).is_err(), "nothing is behind the signature");
        let other = Tsig::new(name("uniproxy.key"), TsigAlg::HmacSha256, b"another secret");
        assert!(tsig.check(&answered(&other, &m, 0, NOW), &mac, NOW).is_err());
    }
}
