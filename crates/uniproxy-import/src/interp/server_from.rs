//! `from` of `server` and `default-server`, and `default-server name NAME`: which settings a server
//! begins with. HAProxy copies them from what it has read so far, so only sections above can be
//! named.

use std::collections::HashMap;

use super::server::{Server, ServerParams};
use super::{Ctx, Proxy};
use crate::lexer::Word;
use crate::sections::Kind;

/// What others can copy of a section that has been read.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    unnamed: ServerParams,
    /// Its named `default-server` lines and its servers.
    by_name: HashMap<String, ServerParams>,
}

/// The sections that have been read. Of a backend and a `defaults` with one name the backend is meant.
#[derive(Debug, Clone, Default)]
pub struct Origins {
    backends: HashMap<String, Origin>,
    defaults: HashMap<String, Origin>,
}

impl Origins {
    /// Keeps what a later line may copy of `p`.
    pub fn keep(&mut self, p: &Proxy) {
        let Some(name) = &p.name else { return };
        let of_kind = match p.kind {
            Kind::Defaults => &mut self.defaults,
            Kind::Backend | Kind::Listen => &mut self.backends,
            _ => return,
        };
        of_kind.entry(name.clone()).or_insert_with(|| origin_of(p));
    }

    fn get(&self, name: &str) -> Option<&Origin> {
        self.backends.get(name).or_else(|| self.defaults.get(name))
    }
}

fn origin_of(p: &Proxy) -> Origin {
    let servers = p.servers.iter().map(|s| (s.name.clone(), s.params.clone()));
    let named = p.named_defaults.iter().map(|(name, params)| (name.clone(), params.clone()));
    Origin { unnamed: p.default_server.clone(), by_name: servers.chain(named).collect() }
}

/// Reads a `from` at the beginning of `args`. The settings to begin with, or `usual` without one, and
/// the words after it. `None`: an error has been told.
pub(super) fn begin<'w>(p: &Proxy, args: &'w [Word], usual: impl FnOnce() -> ServerParams, line: usize, cx: &mut Ctx<'_>) -> Option<(ServerParams, &'w [Word])> {
    let [from, rest @ ..] = args else { return Some((usual(), args)) };
    if from.text != "from" {
        return Some((usual(), args));
    }
    let Some((origin, rest)) = rest.split_first() else {
        cx.diags.error(line, "from: нужно none, be:[СЕКЦИЯ] или srv:[СЕКЦИЯ/]СЕРВЕР");
        return None;
    };
    if rest.first().is_some_and(|w| w.text == "from") {
        cx.diags.error(line, "from: может быть только один раз");
        return None;
    }
    match copied(p, &origin.text, cx) {
        // The number and the name belong to one server.
        Ok(params) => Some((ServerParams { id: None, guid: None, ..params }, rest)),
        Err(why) => {
            cx.diags.error(line, format!("from: {why}"));
            None
        }
    }
}

fn copied(p: &Proxy, origin: &str, cx: &Ctx<'_>) -> Result<ServerParams, String> {
    let section = |name: &str| cx.origins.get(name).ok_or_else(|| format!("выше нет секции backend, listen или defaults \"{name}\""));
    if origin == "none" {
        return Ok(ServerParams::default());
    }
    if let Some(name) = origin.strip_prefix("be:") {
        return Ok(if name.is_empty() { p.default_server.clone() } else { section(name)?.unnamed.clone() });
    }
    let Some(server) = origin.strip_prefix("srv:") else {
        return Err(format!("\"{origin}\": нужно none, be:[СЕКЦИЯ] или srv:[СЕКЦИЯ/]СЕРВЕР"));
    };
    let (own, found);
    let (of, name) = match server.split_once('/') {
        Some((of, name)) => {
            found = section(of)?;
            (found, name)
        }
        None => {
            own = origin_of(p);
            (&own, server)
        }
    };
    of.by_name.get(name).cloned().ok_or_else(|| format!("нет сервера или default-server с именем \"{name}\""))
}

/// `default-server name NAME ...`: the name, if there is one, and the words after it.
pub(super) fn own_name<'w>(args: &'w [Word], servers: &[Server], line: usize, cx: &mut Ctx<'_>) -> Option<(Option<String>, &'w [Word])> {
    let [first, rest @ ..] = args else { return Some((None, args)) };
    if first.text != "name" {
        return Some((None, args));
    }
    let Some((name, rest)) = rest.split_first() else {
        cx.diags.error(line, "default-server name: нужно имя");
        return None;
    };
    if servers.iter().any(|s| s.name == name.text) {
        cx.diags.error(line, format!("default-server name: имя \"{}\" уже есть у сервера этой секции", name.text));
        return None;
    }
    Some((Some(name.text.clone()), rest))
}
