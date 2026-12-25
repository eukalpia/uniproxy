//! Сопоставление условий `Matcher` с `RequestView`. Без аллокаций.

use uniproxy_config::model::{Matcher, PathMatch, ValueMatch};

use crate::{HeaderLookup, RequestView};

/// Все условия маршрута должны выполняться одновременно (логическое И).
pub(crate) fn route_matches(m: &Matcher, req: &RequestView<'_>) -> bool {
    path_matches(&m.path, req.path)
        && (m.methods.is_empty() || m.methods.iter().any(|x| x.as_bytes() == req.method))
        && m.headers
            .iter()
            .all(|(name, vm)| header_matches(req.headers, name, vm))
        && m.query
            .iter()
            .all(|(name, vm)| query_matches(req.query, name, vm))
}

/// `Exact` — путь целиком. `Prefix("/v1")` (из `/v1/*`) — только потомки сегмента:
/// `/v1`, `/v1/`, `/v1/x`; `/v1x` и `/v10` не совпадают (как PathPrefix в Traefik). `Prefix("")` совпадает со всем.
pub(crate) fn path_matches(pm: &PathMatch, path: &[u8]) -> bool {
    match pm {
        PathMatch::Exact(p) => path == p.as_bytes(),
        PathMatch::Prefix(p) if p.is_empty() => true,
        PathMatch::Prefix(p) => {
            // A prefix that ends in a slash has its boundary in it already.
            let p = p.as_bytes();
            path.starts_with(p) && (path.len() == p.len() || p.ends_with(b"/") || path[p.len()] == b'/')
        }
    }
}

/// Совпадает, если хотя бы одно поле с этим именем подходит (см. `HeaderLookup`).
fn header_matches(headers: &dyn HeaderLookup, name: &str, vm: &ValueMatch) -> bool {
    headers.any(name.as_bytes(), &mut |value| match vm {
        ValueMatch::Present => true,
        ValueMatch::Exact(x) => value == x.as_bytes(),
    })
}

/// Строка запроса разбирается по `&` и первому `=` без декодирования. Совпадает, если
/// хотя бы одно вхождение параметра подходит.
fn query_matches(query: &[u8], name: &str, vm: &ValueMatch) -> bool {
    let name = name.as_bytes();
    query.split(|&b| b == b'&').any(|pair| {
        let (key, value) = match pair.iter().position(|&b| b == b'=') {
            Some(i) => (&pair[..i], &pair[i + 1..]),
            None => (pair, &pair[pair.len()..]),
        };
        key == name
            && match vm {
                ValueMatch::Present => true,
                ValueMatch::Exact(x) => value == x.as_bytes(),
            }
    })
}
