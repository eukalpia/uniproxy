//! Сжатие и распаковка сайта из `compression` и `decompression` фронтенда и бэкендов. Сайт сжимает
//! и распаковывает одинаково: строки разных секций должны совпадать.

use crate::interp::compression::Direction;
use crate::interp::{Ctx, Mode, Proxy};
use uniproxy_config::model::{ByteSize, Compress, CompressAlgo, Decompress, Opening};

/// One direction of compression: the algorithms, the types and the smallest body.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Lane {
    algos: Vec<CompressAlgo>,
    types: Vec<String>,
    /// In bytes; 0 is HAProxy's default.
    min: u64,
}

/// What one section compresses, and the line that says it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Plan {
    res: Option<Lane>,
    req: Option<Lane>,
    offload: bool,
    line: usize,
}

fn algo_of(name: &str) -> Option<CompressAlgo> {
    match name {
        "gzip" => Some(CompressAlgo::Gzip),
        "deflate" => Some(CompressAlgo::Deflate),
        "br" => Some(CompressAlgo::Brotli),
        _ => None,
    }
}

/// The first line of `compression` in the section, if it declares any compression option.
fn compression_line(p: &Proxy) -> Option<usize> {
    let c = &p.compress;
    [
        p.compress_algos.as_ref().map(|x| x.1),
        p.compress_types.as_ref().map(|x| x.1),
        c.algo_req.as_ref().map(|x| x.1),
        c.types_req.as_ref().map(|x| x.1),
        c.minsize_req.map(|x| x.1),
        c.minsize_res.map(|x| x.1),
        c.direction.map(|x| x.1),
    ]
    .into_iter()
    .flatten()
    .min()
}

/// Whether a section says anything about compression.
fn declares(p: &Proxy) -> bool {
    compression_line(p).is_some()
}

/// What `p` compresses. `None`: nothing (a warning says why, when the section says something).
fn plan(p: &Proxy, cx: &mut Ctx<'_>) -> Option<Plan> {
    let line = compression_line(p)?;
    let names = p.compress_algos.as_ref();
    let c = &p.compress;
    let direction = c.direction.map_or(Direction::Both, |(d, _)| d);
    let res_algos: Vec<CompressAlgo> = names.map_or_else(Vec::new, |(list, _)| list.iter().filter_map(|n| algo_of(n)).collect());
    let req_algo = c.algo_req.as_ref().and_then(|(n, _)| algo_of(n));
    let res_on = !res_algos.is_empty() && direction != Direction::Request;
    let req_on = req_algo.is_some() && direction != Direction::Response;
    if !res_on && !req_on {
        cx.diags.warn(line, "compression без алгоритмов ничего не сжимает: нужен algo или algo-req (как в HAProxy)");
        return None;
    }
    let types = |t: Option<&(Vec<String>, usize)>| t.map_or_else(|| vec!["*/*".to_string()], |(t, _)| t.clone());
    let res = res_on.then(|| Lane {
        algos: res_algos,
        types: types(p.compress_types.as_ref()),
        min: c.minsize_res.map_or(0, |(b, _)| b),
    });
    let req = match req_algo {
        Some(algo) if req_on => Some(Lane {
            algos: vec![algo],
            types: types(c.types_req.as_ref()),
            min: c.minsize_req.map_or(0, |(b, _)| b),
        }),
        _ => None,
    };
    Some(Plan { res, req, offload: c.offload, line })
}

/// The one compression of the site from the plans of its sections.
pub(super) fn site_compress(front: &Proxy, backs: &[&Proxy], cx: &mut Ctx<'_>) -> Option<Compress> {
    let sources = std::iter::once((front, true)).chain(backs.iter().map(|b| (*b, false)));
    let mut found: Vec<(Plan, bool)> = Vec::new();
    let mut disabled_backs: Vec<usize> = Vec::new();
    for (p, from_front) in sources {
        if let Some(plan) = plan(p, cx) {
            found.push((plan, from_front));
        } else if !from_front
            && let Some(line) = compression_line(p)
        {
            disabled_backs.push(line);
        }
    }
    let first = found.first()?.0.clone();
    if let Some((other, _)) = found.iter().find(|(pl, _)| *pl != first) {
        cx.diags.error(
            other.line,
            "сжатие на фронтенде и бэкендах сайта задано по-разному: UniProxy задаёт одно сжатие на сайт",
        );
    } else if let Some(&line) = disabled_backs.first() {
        cx.diags.error(
            line,
            "сжатие на фронтенде и бэкендах сайта задано по-разному: UniProxy задаёт одно сжатие на сайт",
        );
    }
    if let Some((pl, _)) = found.iter().find(|(_, front)| !front)
        && backs.iter().any(|b| !declares(b))
    {
        cx.diags.warn(pl.line, "сжатие бэкенда применяется ко всем маршрутам сайта: UniProxy задаёт сжатие на сайт");
    }
    let lanes: Vec<&Lane> = [first.res.as_ref(), first.req.as_ref()].into_iter().flatten().collect();
    let types = lanes[0].types.clone();
    if lanes.iter().any(|l| l.types != types) {
        cx.diags.error(first.line, "type-req и type-res разные: у UniProxy один список типов на сайт");
    }
    let min = lanes[0].min;
    if lanes.iter().any(|l| l.min != min) {
        cx.diags.error(first.line, "minsize-req и minsize-res разные: у UniProxy один порог размера на сайт");
    }
    Some(Compress {
        algorithms: first.res.map_or_else(Vec::new, |l| l.algos),
        types,
        // HAProxy's default is 0, which the configuration cannot say: the smallest size is 1 byte.
        min_size: ByteSize(min.max(1)),
        level: None,
        offload: first.offload,
        requests: first.req.map(|l| l.algos[0]),
    })
}

/// One direction of decompression: how it is opened, with which algorithms, and the line of the mode.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Side {
    mode: Opening,
    algos: Vec<CompressAlgo>,
    line: usize,
}

/// The side of `names` (algorithm names as written) in `mode`. `None`: nothing is opened. A mode
/// without an algorithm opens nothing, as in HAProxy: the list is empty and that is said.
fn side(mode: Opening, names: Option<&(Vec<String>, usize)>, line: usize, cx: &mut Ctx<'_>) -> Option<Side> {
    if mode == Opening::Off {
        return None;
    }
    let Some((names, _)) = names.filter(|(n, _)| !n.is_empty()) else {
        cx.diags.warn(line, "decompression без algo-req или algo-res ничего не распаковывает (как в HAProxy)");
        return None;
    };
    let mut algos = Vec::new();
    for name in names {
        // raw-deflate is deflate here: our decoder takes both forms.
        let algo = if name == "raw-deflate" { CompressAlgo::Deflate } else { algo_of(name)? };
        if !algos.contains(&algo) {
            algos.push(algo);
        }
    }
    Some(Side { mode, algos, line })
}

/// The decompression of the site from `decompression` of the frontend (requests) and the backends
/// (responses). Mode `none` is off. A direction that is off has no say in the algorithms.
pub(super) fn site_decompress(front: &Proxy, backs: &[&Proxy], cx: &mut Ctx<'_>) -> Option<Decompress> {
    for p in std::iter::once(front).chain(backs.iter().copied()) {
        if p.mode == Mode::Tcp && decompression_line(p).is_some() {
            tcp_frontend_check(p, cx);
            return None;
        }
    }
    let req = front
        .decompression
        .mode_req
        .and_then(|(mode, line)| side(mode, front.decompression.algo_req.as_ref(), line, cx));
    let mut res: Option<Side> = None;
    let mut first_back = true;
    for b in backs.iter().filter(|b| b.decompression.mode_res.is_some()) {
        let (mode, line) = b.decompression.mode_res.unwrap_or((Opening::Off, b.line));
        let this = side(mode, b.decompression.algo_res.as_ref(), line, cx);
        if first_back {
            res = this;
            first_back = false;
        } else if this != res {
            cx.diags.error(line, "распаковка ответов бэкендов сайта задана по-разному: UniProxy задаёт одну на сайт");
            break;
        }
    }
    if let (Some(q), Some(r)) = (&req, &res)
        && q.algos != r.algos
    {
        cx.diags.error(r.line, "decompression algo-req и algo-res разные: UniProxy распаковывает одним списком алгоритмов на сайт");
    }
    if let Some(r) = &res
        && backs.iter().any(|b| b.decompression.mode_res.is_none())
    {
        cx.diags.warn(
            r.line,
            "распаковка ответов бэкенда применяется ко всем маршрутам сайта: UniProxy задаёт распаковку на сайт",
        );
    }
    let first = req.clone().or(res.clone())?;
    cx.diags.warn(
        first.line,
        "у HAProxy нет предела роста распакованного тела; UniProxy ставит max_ratio: 100 (не больше чем в 100 раз больше того, что пришло)",
    );
    Some(Decompress {
        request: req.as_ref().map_or(Opening::Off, |s| s.mode),
        response: res.as_ref().map_or(Opening::Off, |s| s.mode),
        algorithms: first.algos,
        max_ratio: Some(100),
    })
}

/// The first line of `decompression` in the section, if it has any.
fn decompression_line(p: &Proxy) -> Option<usize> {
    let d = &p.decompression;
    [d.algo_req.as_ref().map(|x| x.1), d.algo_res.as_ref().map(|x| x.1), d.mode_req.map(|x| x.1), d.mode_res.map(|x| x.1)]
        .into_iter()
        .flatten()
        .min()
}

/// A frontend in `mode tcp` must not carry `decompression` (or `compression`): its bodies are not HTTP.
pub(crate) fn tcp_frontend_check(p: &Proxy, cx: &mut Ctx<'_>) {
    if let Some(line) = decompression_line(p) {
        cx.diags.error(line, "decompression не переносится для mode tcp: UniProxy распаковывает только тела HTTP");
    }
    if let Some(line) = compression_line(p) {
        cx.diags.warn(line, "compression не переносится для mode tcp: UniProxy сжимает только тела HTTP");
    }
}
