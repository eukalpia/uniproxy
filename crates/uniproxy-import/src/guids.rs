//! `guid` and `id` of the haproxy.cfg. A guid is unique among proxies, servers and listeners, a number
//! among proxies, and among the servers of a backend. A repeat is an error at the later line, and it names
//! the earlier one, as in HAProxy.

use std::collections::{HashMap, HashSet};

use uniproxy_config::model::Ident;

use crate::interp::{Ctx, Proxy};
use crate::routes::Built;

pub(crate) fn check(proxies: &[Proxy], cx: &mut Ctx<'_>) {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut found: Vec<(String, usize)> = Vec::new();
    for p in proxies {
        if let Some(g) = &p.ident.guid {
            found.push((g.value.clone(), g.line));
        }
        for s in &p.servers {
            if let Some(g) = &s.params.guid {
                found.push((g.clone(), s.line));
            }
        }
        let mut last = 0;
        // (The addresses of one `bind` have one prefix.)
        for b in p.binds.iter().filter(|b| std::mem::replace(&mut last, b.line) != b.line) {
            // The listener's guid is its prefix and `-0`: that is what the loader will make of it.
            if let Some(g) = &b.extra.sock.names.guid_prefix {
                found.push((format!("{}-0", g.value), g.line));
            }
        }
    }
    for (value, line) in found {
        if let Some(first) = seen.get(&value) {
            cx.diags.error(line, format!("guid \"{value}\" уже занят: строка {first}"));
        } else {
            seen.insert(value, line);
        }
    }
    unique(proxies.iter().filter_map(|p| p.ident.id_at.map(|(line, _)| (p.ident.id, line))), "прокси", cx);
    for p in proxies {
        unique(p.servers.iter().filter_map(|s| Some((s.params.id?, s.line))), "сервера", cx);
    }
}

fn unique(ids: impl Iterator<Item = (u32, usize)>, whose: &str, cx: &mut Ctx<'_>) {
    let mut seen: HashMap<u32, usize> = HashMap::new();
    for (id, line) in ids {
        if let Some(first) = seen.insert(id, line) {
            cx.diags.error(line, format!("id {id} уже занят: строка {first}, а номер {whose} один"));
        }
    }
}

/// One backend may be several routes here, and one frontend several listeners. Its number and its guids,
/// and those of its servers, are left to the first of them.
pub(crate) fn once(built: &mut Built, cx: &mut Ctx<'_>) {
    let mut guids: HashSet<String> = HashSet::new();
    let mut is_new = |guid: &str| guids.insert(guid.to_owned());
    let mut ids: HashSet<u32> = HashSet::new();
    let mut ident = |i: &mut Ident, is_new: &mut dyn FnMut(&str) -> bool| {
        if i.id_at.is_some() && !ids.insert(i.id) {
            (i.id, i.id_at) = (0, None);
        }
        i.guid.take_if(|g| !is_new(&g.value));
    };
    for p in built.sites.iter_mut().flat_map(|s| &mut s.routes).filter_map(|r| r.action.proxy_mut()) {
        ident(&mut p.ident, &mut is_new);
        p.backends.iter_mut().for_each(|b| _ = b.guid.take_if(|g| !is_new(&g.value)));
    }
    for l in &mut built.tcp {
        ident(&mut l.ident, &mut is_new);
        l.listen_opts.names.guid_prefix.take_if(|g| !is_new(&format!("{}-0", g.value)));
        l.routes.iter_mut().for_each(|r| ident(&mut r.ident, &mut is_new));
        l.pools_mut().flat_map(|p| &mut p.backends).for_each(|b| _ = b.guid.take_if(|g| !is_new(&g.value)));
    }
    let mains = built.http.iter_mut().chain(built.https.iter_mut()).map(|(_, o)| o).chain(built.more.iter_mut().map(|l| &mut l.opts));
    for opts in mains {
        opts.names.guid_prefix.take_if(|g| !is_new(&format!("{}-0", g.value)));
    }
    // Two frontends of HAProxy, each with numbers of its own, are one here.
    if let (Some((_, http)), Some((_, https))) = (&built.http, &mut built.https)
        && let (Some(_), Some((line, _))) = (http.names.id_at, https.names.id_at)
        && http.names.id == https.names.id
    {
        cx.diags.warn(line, format!("bind id {}: такой номер есть и у слушателя без TLS, а фронтенд здесь один: у этого слушателя номер будет автоматическим", http.names.id));
        (https.names.id, https.names.id_at) = (0, None);
    }
}
