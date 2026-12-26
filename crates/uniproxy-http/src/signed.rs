//! `signed`: only links that somebody with a key has signed are let through, and only until their end
//! (`secure_link` of nginx). The signature is taken out of the request: the server and the cache see one
//! address, however many links there are to it.
//!
//! The rules of the site have run before: what they have made of the address is what must be signed, and it
//! is what goes on. So nothing can be opened by a signature that is for something else.

use std::borrow::Cow;
use std::net::IpAddr;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use ring::{digest, hmac};
use uniproxy_config::Config;
use uniproxy_config::model::{KeySource, LinkForm, LinkKey, LinkPlace, LinkText, SignedUse};
use uniproxy_h1::Header;
use uniproxy_route::Router;

use crate::policies::{OfRoute, Policies};

/// A client may have the cookie of a link more than once: for a directory, and for one in it.
const MOST_COOKIES: usize = 4;

/// The digits of an end: enough for thirty thousand years.
const MOST_DIGITS: usize = 12;

/// The `signed` of a site or a route, with its keys.
pub(crate) struct Links {
    form: Form,
    /// The digest of the keys, and what else there is to compare.
    is: (Vec<u8>, LinkForm),
}

/// Whether the same signature is good for both.
impl PartialEq for Links {
    fn eq(&self, other: &Links) -> bool {
        self.is == other.is
    }
}

enum Form {
    Hmac { keys: Vec<hmac::Key>, place: LinkPlace, prefix: Option<usize>, client: bool },
    Md5 { keys: Vec<Vec<u8>>, text: Vec<LinkText>, signature: String, expires: String },
}

/// The `signed` of all sites and routes. Empty when nobody has one.
#[derive(Default)]
pub(crate) struct AllLinks(Policies<Links>);

impl AllLinks {
    /// `dir`: where relative paths of keys begin.
    pub(crate) fn compile(config: &Config, router: &Router, dir: Option<&Path>, errors: &mut Vec<String>) -> AllLinks {
        let of_routes = || router.route_ids().map(|id| &router.route_config(id).signed);
        if config.sites.iter().all(|s| s.signed.is_none()) && of_routes().all(Option::is_none) {
            return AllLinks::default();
        }
        let mut own = |used: &Option<SignedUse>| match used {
            Some(SignedUse::On(signed)) => Links::of(signed, dir).map_err(|e| errors.push(e)).ok(),
            _ => None,
        };
        let sites = config.sites.iter().map(|s| own(&s.signed)).collect();
        let routes = router.route_ids().zip(of_routes()).map(|(id, used)| {
            let of_route = match used {
                None => OfRoute::Site,
                // (With an error in it the configuration is not used.)
                Some(_) => own(used).map_or(OfRoute::Off, OfRoute::Own),
            };
            (router.site_of(id).index(), of_route)
        });
        AllLinks(Policies::new(sites, routes.collect()))
    }

    /// What a request that came to `site` and has the route `route` needs: each of them takes its signature out.
    pub(crate) fn of(&self, site: usize, route: usize) -> impl Iterator<Item = &Links> {
        self.0.of(site, route)
    }
}

/// A request that may have a signature.
pub(crate) struct Asked<'a> {
    /// Path and query.
    pub origin: &'a [u8],
    pub host: &'a [u8],
    pub headers: &'a [Header<'a>],
    pub client: Option<IpAddr>,
    /// Seconds since 1970.
    pub now: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Checked {
    /// It goes on with this path and query, and without the cookies of that name.
    Good { origin: Vec<u8>, without: Option<String> },
    /// The signature is good, and its time is over.
    Ended,
    /// There is none, or it is for something else.
    Bad,
}

/// `<end>-<signature>`
struct Token<'a> {
    end: &'a [u8],
    signature: Vec<u8>,
}

impl<'a> Token<'a> {
    fn of(text: &'a [u8]) -> Option<Token<'a>> {
        let dash = text.iter().take(MOST_DIGITS + 1).position(|b| *b == b'-')?;
        let (end, signature) = (&text[..dash], &text[dash + 1..]);
        // (32 bytes are 43 letters.)
        if signature.len() != 43 || seconds(end).is_none() {
            return None;
        }
        Some(Token { end, signature: URL_SAFE_NO_PAD.decode(signature).ok()? })
    }
}

/// The number that an end is.
fn seconds(end: &[u8]) -> Option<u64> {
    if end.is_empty() || end.len() > MOST_DIGITS || !end.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(end).ok()?.parse().ok()
}

/// Path and query, with the question mark.
fn split(origin: &[u8]) -> (&[u8], &[u8]) {
    origin.split_at(origin.iter().position(|b| *b == b'?').unwrap_or(origin.len()))
}

/// `origin` without the parameters `names`, and their values. `None`: one of them is not there, or is there
/// twice: then it is not clear which one counts.
fn take_out<'a, const N: usize>(origin: &'a [u8], names: [&str; N]) -> Option<(Vec<u8>, [&'a [u8]; N])> {
    let (path, query) = split(origin);
    let mut found: [Option<&[u8]>; N] = [None; N];
    let mut left = Vec::with_capacity(origin.len());
    left.extend_from_slice(path);
    let mut mark = b'?';
    for one in query.get(1..)?.split(|b| *b == b'&') {
        let (name, value) = match one.iter().position(|b| *b == b'=') {
            Some(at) => (&one[..at], &one[at + 1..]),
            None => (one, &b""[..]),
        };
        if let Some(at) = names.iter().position(|n| n.as_bytes() == name) {
            if found[at].replace(value).is_some() {
                return None;
            }
        } else if !one.is_empty() {
            left.push(std::mem::replace(&mut mark, b'&'));
            left.extend_from_slice(one);
        }
    }
    let mut values = [&b""[..]; N];
    for (value, found) in values.iter_mut().zip(found) {
        *value = found?;
    }
    Some((left, values))
}

/// The values of the cookies `name`.
pub(crate) fn cookies<'a>(headers: &[Header<'a>], name: &str) -> impl Iterator<Item = &'a [u8]> {
    let of = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(b"cookie")).flat_map(|h| h.value.split(|b| *b == b';'));
    of.filter_map(move |one| one.trim_ascii().strip_prefix(name.as_bytes())?.strip_prefix(b"="))
}

/// The value of a `Cookie` field without the cookies `name`; `None`: nothing is left.
pub(crate) fn without_cookie(value: &[u8], name: &str) -> Option<Vec<u8>> {
    let is_it = |one: &[u8]| one.strip_prefix(name.as_bytes()).is_some_and(|rest| rest.first() == Some(&b'='));
    let left: Vec<&[u8]> = value.split(|b| *b == b';').map(<[u8]>::trim_ascii).filter(|one| !one.is_empty() && !is_it(one)).collect();
    (!left.is_empty()).then(|| left.join(&b"; "[..]))
}

/// The first `n` segments of `path` with the slash behind them.
fn first_segments(path: &[u8], n: usize) -> Option<&[u8]> {
    let (at, _) = path.iter().enumerate().filter(|(_, b)| **b == b'/').nth(n)?;
    Some(&path[..=at])
}

/// `$uri` of nginx: every `%XX` is its byte, and several slashes are one. (Dots are not resolved: a path with
/// `/../` does not get this far.)
pub(crate) fn as_nginx_reads(path: &[u8]) -> Vec<u8> {
    let hex = |b: Option<&u8>| (*b? as char).to_digit(16).map(|d| d as u8);
    let mut out: Vec<u8> = Vec::with_capacity(path.len());
    let mut at = 0;
    while let Some(&b) = path.get(at) {
        let escaped = (b == b'%').then(|| Some(hex(path.get(at + 1))? << 4 | hex(path.get(at + 2))?)).flatten();
        at += if escaped.is_some() { 3 } else { 1 };
        let b = escaped.unwrap_or(b);
        if !(b == b'/' && out.last() == Some(&b'/')) {
            out.push(b);
        }
    }
    out
}

/// The client as it is written in a text that is signed.
fn name_of(client: Option<IpAddr>) -> String {
    client.map(|ip| ip.to_canonical().to_string()).unwrap_or_default()
}

impl Links {
    fn of(signed: &uniproxy_config::model::Signed, dir: Option<&Path>) -> Result<Links, String> {
        let is_hmac = matches!(signed.form, LinkForm::Hmac { .. });
        let keys: Vec<Vec<u8>> = signed.keys.iter().map(|key| read(key, dir, is_hmac)).collect::<Result<_, _>>()?;
        let of_keys = keys.iter().flat_map(|key| digest::digest(&digest::SHA256, key).as_ref().to_vec()).collect();
        let form = match &signed.form {
            LinkForm::Hmac { place, prefix, client } => Form::Hmac {
                keys: keys.iter().map(|key| hmac::Key::new(hmac::HMAC_SHA256, key)).collect(),
                place: place.clone(),
                prefix: prefix.map(usize::from),
                client: *client,
            },
            LinkForm::Md5 { text, signature, expires } => Form::Md5 { keys, text: text.clone(), signature: signature.clone(), expires: expires.clone() },
        };
        Ok(Links { form, is: (of_keys, signed.form.clone()) })
    }

    /// Whether the signature is a segment of the path, by which the route was chosen.
    pub(crate) fn is_in_path(&self) -> bool {
        matches!(self.form, Form::Hmac { place: LinkPlace::Path, .. })
    }

    /// Path and query without the signature that is a segment of the path, whether it is good or not. `None`: there is
    /// none.
    pub(crate) fn out_of_path(&self, origin: &[u8]) -> Option<Vec<u8>> {
        self.is_in_path().then(|| segment(origin).map(|(origin, _)| origin)).flatten()
    }

    pub(crate) fn check(&self, asked: &Asked<'_>) -> Checked {
        self.checked(asked).unwrap_or(Checked::Bad)
    }

    /// `None`: there is no signature.
    fn checked(&self, asked: &Asked<'_>) -> Option<Checked> {
        match &self.form {
            Form::Md5 { keys, text, signature, expires } => {
                let (origin, [signature, end]) = match text.contains(&LinkText::Expires) {
                    true => take_out(asked.origin, [signature, expires])?,
                    // (A parameter that is not signed says nothing.)
                    false => take_out(asked.origin, [signature]).map(|(origin, [signature])| (origin, [signature, &b""[..]]))?,
                };
                let ends = text.contains(&LinkText::Expires).then(|| seconds(end));
                let (Some(Some(_)) | None) = ends else { return None };
                let signature: [u8; 16] = URL_SAFE_NO_PAD.decode(signature).or_else(|_| URL_SAFE.decode(signature)).ok()?.try_into().ok()?;
                // All keys are tried, whichever is the one.
                let good = keys.iter().fold(false, |good, key| good | uniproxy_auth::is_md5_of(&filled(text, asked, &origin, end, key), &signature));
                Some(verdict(good, ends.flatten().is_some_and(|end| asked.now > end), origin, None))
            }
            Form::Hmac { keys, place, prefix, client } => {
                let client = client.then(|| name_of(asked.client));
                let is_good = |token: &Token<'_>, origin: &[u8]| {
                    let (what, address): (&[u8], &[u8]) = match prefix {
                        None => (b"link", origin),
                        Some(n) => match first_segments(split(origin).0, *n) {
                            Some(first) => (b"prefix", first),
                            None => return false,
                        },
                    };
                    let mut text = [what, b"\n", token.end, b"\n", address].concat();
                    if let Some(client) = &client {
                        text.push(b'\n');
                        text.extend_from_slice(client.as_bytes());
                    }
                    keys.iter().fold(false, |good, key| good | hmac::verify(key, &text, &token.signature).is_ok())
                };
                let is_over = |token: &Token<'_>| seconds(token.end).is_none_or(|end| asked.now > end);
                match place {
                    LinkPlace::Query(name) => {
                        let (origin, [token]) = take_out(asked.origin, [name])?;
                        let token = Token::of(token)?;
                        Some(verdict(is_good(&token, &origin), is_over(&token), origin, None))
                    }
                    LinkPlace::Path => {
                        let (origin, token) = segment(asked.origin)?;
                        Some(verdict(is_good(&token, &origin), is_over(&token), origin, None))
                    }
                    LinkPlace::Cookie(name) => {
                        let tokens = cookies(asked.headers, name).take(MOST_COOKIES).filter_map(Token::of);
                        let mut ended = false;
                        for token in tokens.filter(|token| is_good(token, asked.origin)) {
                            if !is_over(&token) {
                                return Some(verdict(true, false, asked.origin.to_vec(), Some(name.clone())));
                            }
                            ended = true;
                        }
                        ended.then_some(Checked::Ended)
                    }
                }
            }
        }
    }
}

/// The signature that is a segment of the path, the first one that looks like one, and `origin` without it.
fn segment(origin: &[u8]) -> Option<(Vec<u8>, Token<'_>)> {
    let (path, query) = split(origin);
    let mut at = 0;
    let (at, len, token) = path.split(|b| *b == b'/').find_map(|segment| {
        let begin = at;
        at += segment.len() + 1;
        Some((begin, segment.len(), Token::of(segment)?))
    })?;
    let after = path.get(at + len..)?.strip_prefix(b"/")?;
    Some(([&path[..at], after, query].concat(), token))
}

/// Who has no good signature is not told whether it would have ended.
fn verdict(good: bool, ended: bool, origin: Vec<u8>, without: Option<String>) -> Checked {
    match (good, ended) {
        (false, _) => Checked::Bad,
        (true, true) => Checked::Ended,
        (true, false) => Checked::Good { origin, without },
    }
}

/// The text that is signed with MD5. `origin` is without the signature.
fn filled(text: &[LinkText], asked: &Asked<'_>, origin: &[u8], end: &[u8], key: &[u8]) -> Vec<u8> {
    let path = split(origin).0;
    let mut out = Vec::with_capacity(256);
    for piece in text {
        let piece: Cow<'_, [u8]> = match piece {
            LinkText::Plain(plain) => plain.as_bytes().into(),
            LinkText::Expires => end.into(),
            LinkText::Uri => as_nginx_reads(path).into(),
            LinkText::Path => path.into(),
            LinkText::Target => origin.into(),
            LinkText::Host => crate::decide::host_without_port(asked.host).to_ascii_lowercase().into(),
            LinkText::Client => name_of(asked.client).into_bytes().into(),
            LinkText::Key => key.into(),
        };
        out.extend_from_slice(&piece);
    }
    out
}

/// The bytes of a key. What goes wrong is told without them.
fn read(key: &LinkKey, dir: Option<&Path>, is_hmac: bool) -> Result<Vec<u8>, String> {
    let path = match &key.source {
        KeySource::Text(text) => return Ok(text.0.clone().into_bytes()),
        KeySource::File(path) => dir.map_or_else(|| path.clone(), |dir| dir.join(path)),
    };
    let wrong = |e: String| format!("{}:{}:{}: signed: {}: {e}", key.file, key.line, key.col, path.display());
    let mut text = Vec::new();
    let file = std::fs::File::open(&path).map_err(|e| wrong(e.to_string()))?;
    std::io::Read::read_to_end(&mut std::io::Read::take(file, LinkKey::LONGEST as u64 + 3), &mut text).map_err(|e| wrong(e.to_string()))?;
    for end in *b"\n\r" {
        text.pop_if(|last| *last == end);
    }
    LinkKey::check(&text, is_hmac).map_err(wrong)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use uniproxy_config::model::{Secret, Signed};

    use super::*;

    const KEY: &str = "0123456789abcdef";

    fn links(form: LinkForm) -> Links {
        let key = LinkKey { source: KeySource::Text(Secret(KEY.into())), file: String::new(), line: 1, col: 1 };
        Links::of(&Signed { keys: vec![key], form }, None).unwrap()
    }

    fn forms() -> Vec<Links> {
        let hmac = |place, prefix| links(LinkForm::Hmac { place, prefix, client: false });
        let text = vec![LinkText::Expires, LinkText::Uri, LinkText::Host, LinkText::Key];
        vec![
            hmac(LinkPlace::Query("s".into()), None),
            hmac(LinkPlace::Query("s".into()), Some(1)),
            hmac(LinkPlace::Path, Some(2)),
            hmac(LinkPlace::Path, None),
            hmac(LinkPlace::Cookie("s".into()), Some(1)),
            links(LinkForm::Md5 { text, signature: "s".into(), expires: "e".into() }),
        ]
    }

    #[test]
    fn what_nginx_calls_the_uri() {
        for (path, uri) in [("/a%20b", "/a b"), ("//a///b/", "/a/b/"), ("/%d0%BF", "/\u{43f}"), ("/100%", "/100%"), ("/%zz%4", "/%zz%4"), ("/%2541", "/%41"), ("/a/%2f%2Fb%2f/c", "/a/b/c")] {
            assert_eq!(String::from_utf8(as_nginx_reads(path.as_bytes())).unwrap(), uri, "{path}");
        }
    }

    #[test]
    fn a_text_without_an_end_is_for_ever() {
        let forever = links(LinkForm::Md5 { text: vec![LinkText::Uri, LinkText::Key], signature: "s".into(), expires: "e".into() });
        // printf '/a0123456789abcdef' | openssl md5 -binary | openssl base64
        let asked = |origin| Asked { origin, host: b"", headers: &[], client: None, now: 5_000_000_000 };
        let good = Checked::Good { origin: b"/a?e=1".to_vec(), without: None };
        assert_eq!(forever.check(&asked(b"/a?e=1&s=MzRPTLdOaRnPkhsP1sKawA")), good);
        assert_eq!(forever.check(&asked(b"/b?e=1&s=MzRPTLdOaRnPkhsP1sKawA")), Checked::Bad);
    }

    proptest! {
        /// Whatever a client sends that nobody has signed is refused.
        #[test]
        fn nothing_is_good_by_chance(origin in "/([a-z/%?&=;.-]|s=|e=|[0-9]{1,14}-[A-Za-z0-9_-]{43}){0,12}", cookie in "([a-z=; ]|s=[0-9]{1,14}-[A-Za-z0-9_-]{43}){0,6}") {
            let headers = [Header { name: b"cookie", value: cookie.as_bytes() }];
            for links in forms() {
                let asked = Asked { origin: origin.as_bytes(), host: b"a.test", headers: &headers, client: None, now: 0 };
                prop_assert_eq!(links.check(&asked), Checked::Bad);
            }
        }

        #[test]
        fn what_is_left_has_no_signature_and_all_the_rest(before in "[a-z]{0,3}(&[a-z]=[a-z]?){0,3}", after in "([b-r]=[a-z]?&?){0,3}") {
            let origin = format!("/p?{before}&sig=X&{after}");
            let (left, [value]) = take_out(origin.as_bytes(), ["sig"]).unwrap();
            prop_assert_eq!(value, b"X");
            let kept: Vec<&str> = before.split('&').chain(after.split('&')).filter(|p| !p.is_empty()).collect();
            let kept = if kept.is_empty() { String::new() } else { format!("?{}", kept.join("&")) };
            prop_assert_eq!(String::from_utf8(left).unwrap(), format!("/p{kept}"));
        }
    }
}
