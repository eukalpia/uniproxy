//! Choosing a precompressed variant from `Accept-Encoding` (RFC 9110 12.5.3 and 12.4.2).

use crate::fields::trim;

/// The codings the server can serve precompressed, best first for its own purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    Br,
    Zstd,
    Gzip,
}

impl Coding {
    /// The token in `Content-Encoding` and in `Accept-Encoding`.
    pub fn token(self) -> &'static str {
        match self {
            Coding::Br => "br",
            Coding::Zstd => "zstd",
            Coding::Gzip => "gzip",
        }
    }

    /// The suffix of the precompressed file beside the original: `index.html.br`.
    pub fn suffix(self) -> &'static str {
        match self {
            Coding::Br => ".br",
            Coding::Zstd => ".zst",
            Coding::Gzip => ".gz",
        }
    }
}

/// Codings in an order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Codings {
    list: [Option<Coding>; 3],
}

impl Codings {
    pub fn iter(&self) -> impl Iterator<Item = Coding> + '_ {
        self.list.iter().flatten().copied()
    }
}

/// What the fields say of each coding, in thousandths; `None` where nothing is said.
#[derive(Default)]
struct Likes {
    br: Option<u16>,
    zstd: Option<u16>,
    gzip: Option<u16>,
    identity: Option<u16>,
    /// `*`, which stands for every coding that is not named.
    star: Option<u16>,
}

/// The codings of `offered` that the client takes, best first. Its q-values decide; ties keep
/// the order of `offered`. One with q=0 is left out, and so is one that it likes less than
/// `identity`, if it says how much it likes that. `values` are the values of all
/// `Accept-Encoding` fields.
///
/// Without the field there is none, although RFC 9110 12.5.3 would allow any: such a client is
/// most often one that would write the compressed bytes to a file. A field that does not parse
/// gives none either, so the response stays as it is.
pub fn accepted<'v>(values: impl Iterator<Item = &'v [u8]>, offered: &[Coding]) -> Codings {
    let mut out = Codings::default();
    let Some(likes) = parse(values) else { return out };
    let bar = likes.identity.or(likes.star).unwrap_or(0);
    let like = |c: Coding| {
        let named = match c {
            Coding::Br => likes.br,
            Coding::Zstd => likes.zstd,
            Coding::Gzip => likes.gzip,
        };
        named.or(likes.star).filter(|q| *q > 0 && *q >= bar)
    };
    for slot in 0..out.list.len() {
        let left = offered.iter().copied().filter(|c| !out.list.contains(&Some(*c)));
        // The first of those that it likes best.
        let best = left.filter_map(|c| Some((like(c)?, c))).reduce(|a, b| if b.0 > a.0 { b } else { a });
        if let Some(place) = out.list.get_mut(slot) {
            *place = best.map(|(_, c)| c);
        }
    }
    out
}

/// `None` when any element is malformed: then the whole field counts as malformed.
fn parse<'v>(values: impl Iterator<Item = &'v [u8]>) -> Option<Likes> {
    let mut likes = Likes::default();
    for element in values.flat_map(|v| v.split(|&b| b == b',')) {
        let element = trim(element);
        if element.is_empty() {
            // Empty list elements are allowed (RFC 9110 5.6.1).
            continue;
        }
        let mut parts = element.split(|&b| b == b';');
        let token = trim(parts.next()?);
        if token.is_empty() || !token.iter().all(|&b| is_tchar(b)) {
            return None;
        }
        let mut q = None;
        for param in parts {
            let param = trim(param);
            let is_q = param.get(..2).is_some_and(|n| n.eq_ignore_ascii_case(b"q="));
            if !is_q || q.is_some() {
                return None;
            }
            q = Some(qvalue(param.get(2..)?)?);
        }
        let is = |name: &[u8]| token.eq_ignore_ascii_case(name);
        let known = if is(b"br") {
            &mut likes.br
        } else if is(b"zstd") {
            &mut likes.zstd
        } else if is(b"gzip") || is(b"x-gzip") {
            // RFC 9110 8.4.1.3: they mean the same.
            &mut likes.gzip
        } else if is(b"identity") {
            &mut likes.identity
        } else if is(b"*") {
            &mut likes.star
        } else {
            continue;
        };
        *known = (*known).max(Some(q.unwrap_or(1000)));
    }
    Some(likes)
}

/// `qvalue` of RFC 9110 12.4.2, in thousandths. At most three decimals.
fn qvalue(v: &[u8]) -> Option<u16> {
    let (int, frac) = match v.split_first()? {
        (&b'0', rest) => (0u16, rest),
        (&b'1', rest) => (1000u16, rest),
        _ => return None,
    };
    if frac.is_empty() {
        return Some(int);
    }
    let digits = frac.strip_prefix(b".")?;
    if digits.len() > 3 || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if int == 1000 {
        return digits.iter().all(|&d| d == b'0').then_some(1000);
    }
    Some((0..3).fold(0u16, |n, i| n * 10 + u16::from(digits.get(i).map_or(0, |d| d - b'0'))))
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}
