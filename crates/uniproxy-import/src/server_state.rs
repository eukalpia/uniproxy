//! `server-state-base`, `server-state-file`, `load-server-state-from-file` and
//! `server-state-file-name` (configuration.txt 3.x and 4.x): the file that keeps the state of the
//! servers. The global file becomes `server_state`, and that of a backend the `server_state` of its
//! routes and pools.

use crate::bases::join;
use crate::interp::{Ctx, GlobalOpts};
use crate::sections::Directive;

/// `server-state-base <dir>` and `server-state-file <file>` of the global section.
pub fn global(d: &Directive, cx: &mut Ctx<'_>, globals: &mut GlobalOpts) {
    let [_, arg] = d.words.as_slice() else {
        cx.diags.error(d.line, format!("{}: нужен один путь", d.words[0].text));
        return;
    };
    let (slot, name) = if d.words[0].text == "server-state-base" {
        (&mut globals.server_state_base, "server-state-base")
    } else {
        (&mut globals.server_state_file, "server-state-file")
    };
    if slot.is_some() {
        cx.diags.error(d.line, format!("{name} задан дважды"));
        return;
    }
    if !arg.text.starts_with('/') {
        cx.diags.warn(
            d.line,
            format!("{name} с относительным путём: UniProxy считает его от каталога конфига, HAProxy — от текущего каталога"),
        );
    }
    *slot = Some((arg.text.clone(), d.line));
}

/// The file of `server_state`: `server-state-file` with `server-state-base` in front of it, as
/// HAProxy joins them. `None` when the configuration names no file.
pub fn file_of(globals: &GlobalOpts) -> Option<String> {
    let (file, _) = globals.server_state_file.as_ref()?;
    let base = globals.server_state_base.as_ref().map(|(b, _)| b.as_str());
    Some(join(base, file))
}

/// `load-server-state-from-file` and `server-state-file-name` of a backend: kept with the backend,
/// and turned into its `server_state` by [`pool_state`].
pub fn proxy(p: &mut crate::interp::Proxy, d: &Directive, cx: &mut Ctx<'_>) {
    let kw = d.words[0].text.as_str();
    if kw == "server-state-file-name" {
        match d.words.get(1) {
            Some(w) => p.persist.state_file = Some((w.text.clone(), d.line)),
            None => cx.diags.error(d.line, "server-state-file-name: нужен файл или use-backend-name"),
        }
        return;
    }
    match d.words.get(1).map(|w| w.text.as_str()) {
        Some(v @ ("global" | "local" | "none")) => p.persist.load_state = Some((v.to_string(), d.line)),
        _ => cx.diags.error(d.line, "load-server-state-from-file: ожидалось global, local или none"),
    }
}

/// Where the state of a backend's servers is read from (`server_state` of the route or pool):
/// `global` by default, `none` is off, and `local` is a file named by `server-state-file-name`, or
/// by the backend's name when none is given.
pub fn pool_state(back: &crate::interp::Proxy, cx: &mut Ctx<'_>) -> Option<uniproxy_config::model::PoolState> {
    use uniproxy_config::model::PoolState;
    match back.persist.load_state.as_ref().map(|(v, _)| v.as_str()) {
        None | Some("global") => Some(PoolState::Global),
        Some("none") => Some(PoolState::Off),
        Some(_) => {
            let file = match &back.persist.state_file {
                Some((f, _)) if f != "use-backend-name" => f.clone(),
                _ => match &back.name {
                    Some(name) => name.clone(),
                    None => {
                        cx.diags.error(back.line, "load-server-state-from-file local: у бэкенда нет имени, и файл состояния не назван");
                        return None;
                    }
                },
            };
            Some(PoolState::File(file.into()))
        }
    }
}

/// Joins the relative file of each route's and TCP pool's `server_state` with `server-state-base`,
/// as HAProxy joins the names of `server-state-file-name`. Absolute files are kept as they are.
pub fn join_bases(sites: &mut [uniproxy_config::model::Site], tcp: &mut [uniproxy_config::model::TcpListener], base: Option<&str>) {
    use uniproxy_config::model::{Action, PoolState};
    let join_pool = |state: &mut PoolState| {
        if let PoolState::File(file) = state {
            *file = join(base, &file.to_string_lossy()).into();
        }
    };
    for site in sites.iter_mut() {
        for route in site.routes.iter_mut() {
            if let Action::Proxy(p) = &mut route.action {
                join_pool(&mut p.server_state);
            }
        }
    }
    for listener in tcp.iter_mut() {
        join_pool(&mut listener.pool.server_state);
        for route in listener.routes.iter_mut() {
            join_pool(&mut route.pool.server_state);
        }
    }
}
