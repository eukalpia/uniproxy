//! The anonymized mode (`set anon`): names and addresses in what a session prints become hashes
//! under the session's key, so that two outputs can still be compared. The hash is 24 bits, as
//! in HAProxy, but its values are not HAProxy's.

use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;

/// What is between the words of an answer. A colon is not here: IPv6 addresses are words too.
const BETWEEN: &[char] = &[' ', '\t', '\n', ',', '=', '/', '#', '(', ')', '|', ';', '[', ']', '"', '\'', '<', '>', '%'];

/// `text` with every one of `names` and every IP address replaced by its hash under `key`.
pub(super) fn hide(text: &str, key: u32, names: &[String]) -> String {
    let names = words_of(names);
    let mut out = String::with_capacity(text.len());
    for piece in text.split_inclusive(BETWEEN) {
        let word = piece.strip_suffix(BETWEEN).unwrap_or(piece);
        push_word(&mut out, word, key, &names);
        out.push_str(&piece[word.len()..]);
    }
    out
}

/// The names, and the words that each is met as when it has something of [`BETWEEN`] or a colon
/// in it. A number that is only a part of a name, such as a port, tells nothing.
fn words_of(names: &[String]) -> HashSet<&str> {
    let parts = names.iter().flat_map(|n| n.split(BETWEEN).flat_map(|w| w.split(':').chain([w])));
    let telling = parts.filter(|p| !p.bytes().all(|b| b.is_ascii_digit()));
    telling.chain(names.iter().map(String::as_str)).filter(|n| !n.is_empty()).collect()
}

fn push_word(out: &mut String, word: &str, key: u32, names: &HashSet<&str>) {
    let is_ip = |w: &str| w.parse::<IpAddr>().is_ok();
    if names.contains(word) || is_ip(word) {
        return out.push_str(&hash(key, word));
    }
    if let Some((ip, port)) = word.rsplit_once(':')
        && is_ip(ip)
    {
        out.push_str(&hash(key, ip));
        out.push(':');
        return out.push_str(port);
    }
    for (i, part) in word.split(':').enumerate() {
        if i > 0 {
            out.push(':');
        }
        if names.contains(part) {
            out.push_str(&hash(key, part));
        } else {
            out.push_str(part);
        }
    }
}

/// Six hex digits: a keyed hash of `word`, the same for the same key and word.
fn hash(key: u32, word: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ u64::from(key);
    for b in word.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 29;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 32;
    format!("{:06x}", h & 0x00ff_ffff)
}

/// A key for a session that has none. The standard library's hasher has a random state.
pub(super) fn random_key() -> u32 {
    (RandomState::new().hash_one(0) as u32).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(word: &str) -> String {
        hash(7, word)
    }

    fn hidden(text: &str, names: &[&str]) -> String {
        let names: Vec<String> = names.iter().map(|n| (*n).to_string()).collect();
        hide(text, 7, &names)
    }

    #[test]
    fn names_and_addresses_are_hashed_and_the_rest_is_kept() {
        let out = hidden("be1/srv1 10.0.0.7:80 weight=1 status=UP api\n", &["api", "be1", "srv1"]);
        assert_eq!(out, format!("{}/{} {}:80 weight=1 status=UP {}\n", h("be1"), h("srv1"), h("10.0.0.7"), h("api")));
    }

    #[test]
    fn an_ipv6_address_is_hidden_however_it_is_written() {
        assert_eq!(hidden("[2001:db8::1]:443", &[]), format!("[{}]:443", h("2001:db8::1")));
        assert_eq!(hidden("src=2001:db8::1", &[]), format!("src={}", h("2001:db8::1")));
        assert_eq!(hidden("1:2:3:4:5:6:7:8:443", &[]), format!("{}:443", h("1:2:3:4:5:6:7:8")));
        assert_eq!(hidden("fe80::1%en0", &[]), format!("{}%en0", h("fe80::1")));
    }

    #[test]
    fn a_name_with_separators_is_hidden_whole_and_in_parts() {
        let names = ["shop.test/cart", "app.internal:8080", "/run/pay.sock"];
        assert_eq!(hidden("shop.test/cart", &names), format!("{}/{}", h("shop.test"), h("cart")));
        assert_eq!(hidden("app.internal:8080", &names), h("app.internal:8080"));
        assert_eq!(hidden("app.internal:9090 8080", &names), format!("{}:9090 8080", h("app.internal")));
        assert_eq!(hidden("unix:/run/pay.sock", &names), format!("unix:/{}/{}", h("run"), h("pay.sock")));
    }

    #[test]
    fn the_key_decides_the_hash() {
        assert_eq!(hash(1, "x"), hash(1, "x"));
        assert_ne!(hash(1, "x"), hash(2, "x"));
        assert_eq!(hash(1, "x").len(), 6);
        assert_ne!(random_key(), random_key());
    }
}
