//! Pure decisions: what a request may do with the cache, and whether a response may be
//! stored, with what lifetime. No state lives here, so every rule is testable on its own.

use crate::config::CacheConfig;
use crate::date::parse_http_date;
use crate::headers::{CacheControl, is, parse_u64, split_list, trim_ows};
use crate::key::{Primary, Variants, parse_vary};
use crate::view::{Header, RequestView, ResponseView};

/// HAProxy caps stored and served ages at 2^31 (CACHE_ENTRY_MAX_AGE).
pub(crate) const AGE_CAP: u64 = 1 << 31;

/// Hop-by-hop fields are never stored (RFC 9110 section 7.6.1), nor are the Age and
/// Content-Length fields, which the cache computes itself.
const DROPPED: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "age",
    "content-length",
];

/// What a request can do with the cache, plus the data needed to key it.
#[derive(Debug, Clone)]
pub(crate) struct RequestInfo {
    pub head: bool,
    pub may_lookup: bool,
    pub may_store: bool,
    pub authorization: bool,
    pub primary: Primary,
    pub variants: Variants,
    pub if_none_match: Vec<Vec<u8>>,
    pub if_modified_since: Option<u64>,
}

impl RequestInfo {
    /// Returns `None` when the request must bypass the cache altogether: a method other
    /// than GET or HEAD, HTTP/1.0, a body, or a repeated Referer or Origin (malformed, so
    /// the key cannot be built).
    pub(crate) fn parse(req: &RequestView<'_>) -> Option<Self> {
        let head = if req.method == b"GET" {
            false
        } else if req.method == b"HEAD" {
            true
        } else {
            return None;
        };
        if !req.version_at_least_1_1 || req.has_body {
            return None;
        }

        let mut cc = CacheControl::default();
        let mut cc_seen = false;
        let mut pragma_no_cache = false;
        let mut authorization = false;
        let mut accept_encoding = Vec::new();
        let mut referer = Vec::new();
        let mut origin = Vec::new();
        let mut if_none_match = Vec::new();
        let mut if_modified_since = None;
        let mut for_the_server = false;

        for (name, value) in req.headers {
            if is(name, "transfer-encoding") {
                return None;
            }
            if is(name, "content-length") {
                if trim_ows(value) != b"0" {
                    return None;
                }
            } else if is(name, "authorization") {
                authorization = true;
            } else if is(name, "cache-control") {
                cc_seen = true;
                cc.absorb(value);
            } else if is(name, "pragma") {
                pragma_no_cache |= split_list(value).iter().any(|t| is(t, "no-cache"));
            } else if is(name, "accept-encoding") {
                accept_encoding.push(*value);
            } else if is(name, "referer") {
                referer.push(*value);
            } else if is(name, "origin") {
                origin.push(*value);
            } else if is(name, "if-match") || is(name, "if-unmodified-since") {
                // Whether the representation is still the one that the client knows.
                for_the_server = true;
            } else if is(name, "if-none-match") {
                if_none_match.push(value.to_vec());
            } else if is(name, "if-modified-since") && if_modified_since.is_none() {
                if_modified_since = Some(value.to_vec());
            }
        }

        if referer.len() > 1 || origin.len() > 1 {
            return None;
        }

        // RFC 9111 section 5.2.1 and HAProxy: no-cache (and the request freshness
        // directives) skip the lookup, but the response may still refresh the entry.
        // Pragma counts only when there is no Cache-Control at all.
        let skip_lookup = cc.no_cache || cc.request_bypass || (!cc_seen && pragma_no_cache);

        let variants = Variants::new(
            &accept_encoding,
            referer.first().copied(),
            origin.first().copied(),
        );

        Some(Self {
            head,
            may_lookup: !authorization && !skip_lookup && !for_the_server,
            may_store: !head && !cc.no_store,
            authorization,
            primary: Primary::of(req),
            variants,
            if_none_match,
            if_modified_since: if_modified_since.as_deref().and_then(parse_http_date),
        })
    }
}

/// Everything the cache keeps for a response it has decided to store.
#[derive(Debug)]
pub(crate) struct Decision {
    pub headers: Vec<Header>,
    pub etag: Option<Vec<u8>>,
    pub last_modified: Option<u64>,
    pub vary: u8,
    pub initial_age: u64,
    pub lifetime: u64,
    pub content_length: Option<u64>,
    /// Sum of stored header name and value lengths: the object size before the body.
    pub header_bytes: usize,
}

/// Decides whether a 200 response to a GET may be stored, and how long it lives. `most` is the
/// largest object, headers and body, for which there is a place in memory or on the disk.
///
/// `now` is the time the head was received, which stands in for the request time (no
/// response delay is measured, so the corrected age uses only Date and Age).
pub(crate) fn evaluate(
    cfg: &CacheConfig,
    resp: &ResponseView<'_>,
    now: u64,
    authorization: bool,
    most: u64,
) -> Option<Decision> {
    if resp.status != 200 {
        return None;
    }

    // Connection can name extra hop-by-hop fields, so collect them first.
    const CACHE_FIELDS: [&[u8]; 7] = [b"cache-control", b"pragma", b"expires", b"age", b"date", b"vary", b"set-cookie"];
    let mut named_hop_by_hop: Vec<Vec<u8>> = Vec::new();
    for (name, value) in resp.headers {
        if is(name, "connection") {
            for token in split_list(value) {
                let lower = token.to_ascii_lowercase();
                // A response whose Connection header nominates a cache-controlling field would
                // lose that directive when stored or forwarded; refuse to cache it.
                if CACHE_FIELDS.contains(&lower.as_slice()) {
                    return None;
                }
                named_hop_by_hop.push(lower);
            }
        }
    }

    let mut cc = CacheControl::default();
    let mut vary_lines: Vec<&[u8]> = Vec::new();
    let mut date: Option<u64> = None;
    let mut expires: Option<&[u8]> = None;
    let mut age: Option<u64> = None;
    let mut etag: Option<Vec<u8>> = None;
    let mut has_last_modified = false;
    let mut last_modified: Option<u64> = None;
    let mut content_length: Option<u64> = None;
    let mut headers = Vec::new();

    for (name, value) in resp.headers {
        if is(name, "set-cookie") {
            return None;
        }
        if is(name, "cache-control") {
            cc.absorb(value);
            // Fall through: Cache-Control is stored for the 304 copy and for clients.
        } else if is(name, "pragma") {
            if split_list(value).iter().any(|t| is(t, "no-cache")) {
                return None;
            }
        } else if is(name, "vary") {
            vary_lines.push(value);
        } else if is(name, "date") {
            // An unparsable Date cannot be reconciled with Age, so refuse (RFC 9111 4.2.3).
            date = Some(parse_http_date(trim_ows(value))?);
        } else if is(name, "expires") {
            expires.get_or_insert(value);
        } else if is(name, "age") {
            if age.is_some() {
                return None;
            }
            age = Some(parse_u64(trim_ows(value))?);
            continue;
        } else if is(name, "etag") {
            etag.get_or_insert_with(|| trim_ows(value).to_vec());
        } else if is(name, "last-modified") {
            has_last_modified = true;
            last_modified = last_modified.or_else(|| parse_http_date(trim_ows(value)));
        } else if is(name, "content-length") {
            let n = parse_u64(trim_ows(value))?;
            if content_length.is_some_and(|prev| prev != n) {
                return None;
            }
            content_length = Some(n);
            continue;
        }

        let lname = name.to_ascii_lowercase();
        let dropped = DROPPED.iter().any(|d| d.as_bytes() == lname.as_slice())
            || named_hop_by_hop.contains(&lname);
        if !dropped {
            headers.push(Header {
                name: lname,
                value: trim_ows(value).to_vec(),
            });
        }
    }

    // Vary: only when enabled, and only for the three headers the key understands.
    let vary = if vary_lines.is_empty() {
        0
    } else if !cfg.process_vary {
        return None;
    } else {
        parse_vary(&vary_lines)?
    };

    if cc.invalid || cc.no_store || cc.private || cc.no_cache {
        return None;
    }
    // A shared cache may keep an Authorization response only when the origin said so.
    if authorization && !(cc.public || cc.s_maxage.is_some()) {
        return None;
    }

    let date_value = date.unwrap_or(now);
    let explicit = if let Some(s) = cc.s_maxage {
        Some(s)
    } else if let Some(m) = cc.max_age {
        Some(m)
    } else {
        expires.map(|raw| {
            // An unparsable Expires means "already expired" (RFC 9111 section 5.3).
            parse_http_date(trim_ows(raw)).map_or(0, |at| at.saturating_sub(date_value))
        })
    };
    let has_validator = etag.is_some() || has_last_modified;
    let lifetime = match explicit {
        Some(l) => l.min(cfg.max_age),
        // HAProxy: without explicit freshness, a validator buys the max-age heuristic.
        None if has_validator => cfg.max_age,
        None => return None,
    };
    if lifetime == 0 {
        return None;
    }

    let apparent_age = now.saturating_sub(date_value);
    let initial_age = apparent_age.max(age.unwrap_or(0)).min(AGE_CAP);
    if initial_age >= lifetime {
        return None;
    }

    let header_bytes: usize = headers.iter().map(|h| h.name.len() + h.value.len()).sum();
    if (header_bytes as u64).saturating_add(content_length.unwrap_or(0)) > most {
        return None;
    }

    Some(Decision {
        headers,
        etag,
        last_modified,
        vary,
        initial_age,
        lifetime,
        content_length,
        header_bytes,
    })
}

/// The entity tag and the time of the last change among stored `headers`, as [`evaluate`] reads them.
pub(crate) fn validators(headers: &[Header]) -> (Option<Vec<u8>>, Option<u64>) {
    let of = |name: &str| headers.iter().filter(|h| is(&h.name, name)).map(|h| trim_ows(&h.value)).collect::<Vec<_>>();
    (of("etag").first().map(|tag| tag.to_vec()), of("last-modified").into_iter().find_map(parse_http_date))
}

/// Current age (RFC 9111 section 4.2.3) of an entry received at `response_time`.
pub(crate) fn current_age(initial_age: u64, response_time: u64, now: u64) -> u64 {
    initial_age + now.saturating_sub(response_time)
}

/// The Age header value to send, capped like HAProxy.
pub(crate) fn served_age(initial_age: u64, response_time: u64, now: u64) -> u64 {
    current_age(initial_age, response_time, now).min(AGE_CAP)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> CacheConfig {
        CacheConfig::new(1 << 20)
    }

    #[test]
    fn current_age_adds_residence_time_and_never_underflows() {
        assert_eq!(current_age(5, 100, 110), 15);
        assert_eq!(current_age(5, 100, 90), 5);
    }

    #[test]
    fn served_age_is_capped() {
        assert_eq!(served_age(u64::MAX / 2, 0, 0), AGE_CAP);
    }

    #[test]
    fn max_age_alone_admits_a_response() {
        let headers: &[(&[u8], &[u8])] = &[(b"cache-control", b"max-age=10")];
        let d = evaluate(
            &cfg(),
            &ResponseView {
                status: 200,
                headers,
            },
            1000,
            false,
            1 << 20,
        )
        .unwrap();
        assert_eq!(d.lifetime, 10);
        assert_eq!(d.initial_age, 0);
    }
}
