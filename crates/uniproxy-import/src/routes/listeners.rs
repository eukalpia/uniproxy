//! Which address of the output each frontend of `mode http` gets. HAProxy keeps the rules of its frontends
//! apart, whatever ports they have; here those on one address share it with all their sites.
//!
//! One address without TLS and one with it are the main ones (`listen.http`, `listen.https`): they have
//! one set of sites, which suits the usual pair of frontends for one web site. Every other address goes to
//! `listen.more` with the sites of its own frontends. So does one of the pair, if the two want different
//! things of the same host.

use std::collections::HashSet;

use uniproxy_config::model::{Address, ListenOptions, MoreListen, Site, TlsMode};

use super::front_rules::{self, FrontRules};
use super::listen::{self, Slot};
use super::{same_but_tls, site, stats_page};
use crate::interp::{Bind, Ctx, HttpAction, Proxy};

/// A frontend with the sites that come out of it, each with its line.
pub(super) struct Front<'a> {
    pub p: &'a Proxy,
    pub sites: Vec<(Site, usize)>,
}

/// Where the clients of a group come in.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    Main,
    /// The name in `listen.more`.
    More(String),
}

/// The frontends that listen on the same addresses, all in the clear or all with TLS.
struct Group {
    ssl: bool,
    addrs: Vec<Address>,
    line: usize,
    opts: Slot<ListenOptions>,
    /// By their places among the frontends.
    fronts: Vec<usize>,
    place: Place,
}

/// The addresses of the output.
pub(super) struct Listeners(Vec<Group>);

/// The addresses of the binds of one kind, as one listener has them, and whether they are those of both
/// families. `:80` and `0.0.0.0:80` with `[::]:80` are one address here, and one that lies within another
/// needs no socket of its own.
fn joined(binds: &[&Bind]) -> (Vec<Address>, bool) {
    let any = |b: &Bind, v6: bool| match &b.addr {
        Address::Any { port } => (!v6).then_some(*port),
        Address::Ip(a) if a.ip().is_unspecified() && a.is_ipv6() == v6 => Some(a.port()),
        _ => None,
    };
    let both: Vec<u16> = binds.iter().filter_map(|b| any(b, true)).filter(|port| binds.iter().any(|b| any(b, false) == Some(*port))).collect();
    let mut addrs: Vec<Address> = Vec::new();
    for b in binds {
        let addr = match b.addr.port() {
            Some(port) if both.contains(&port) => Address::Any { port },
            _ => b.addr.clone(),
        };
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }
    let wide: Vec<Option<u16>> = addrs.iter().filter(|a| matches!(a, Address::Any { .. })).map(Address::port).collect();
    addrs.retain(|a| matches!(a, Address::Any { .. } | Address::Unix(_)) || !wide.contains(&a.port()));
    (addrs, !both.is_empty())
}

impl Listeners {
    /// Sorts the frontends by their addresses, and chooses the main ones.
    pub(super) fn of(fronts: &[Front<'_>], cx: &mut Ctx<'_>) -> Listeners {
        let mut all = Listeners(Vec::new());
        for (i, f) in fronts.iter().enumerate() {
            for ssl in [false, true] {
                all.join(i, f.p, ssl, cx);
            }
        }
        all.choose_main(fronts);
        let mut taken: HashSet<String> = HashSet::from(["http".into(), "https".into()]);
        for g in all.0.iter_mut().filter(|g| g.place != Place::Main) {
            g.place = Place::More(name_for(g, fronts[g.fronts[0]].p, &mut taken));
        }
        all
    }

    fn join(&mut self, i: usize, p: &Proxy, ssl: bool, cx: &mut Ctx<'_>) {
        let binds: Vec<&Bind> = p.binds.iter().filter(|b| b.ssl == ssl).collect();
        let Some(first) = binds.first() else { return };
        let (addrs, both_families) = joined(&binds);
        let same = |g: &Group| g.ssl == ssl && g.addrs.len() == addrs.len() && g.addrs.iter().all(|a| addrs.contains(a));
        let at = match self.0.iter().position(same) {
            Some(at) => at,
            None => {
                if let Some((g, addr)) = self.0.iter().filter(|g| g.ssl == ssl).find_map(|g| Some((g, g.addrs.iter().find(|a| addrs.iter().any(|b| b.overlaps(a)))?))) {
                    let msg = format!("адрес {addr} есть и у фронтенда со строки {}, а остальные адреса у них разные: у адреса один набор сайтов. Дайте фронтендам одинаковые bind или раздельные адреса", g.line);
                    cx.diags.error(first.line, msg);
                    return;
                }
                self.0.push(Group { ssl, addrs, line: first.line, opts: None, fronts: Vec::new(), place: Place::More(String::new()) });
                self.0.len() - 1
            }
        };
        let g = &mut self.0[at];
        g.fronts.push(i);
        for b in binds {
            listen::merge_sock(&mut g.opts, p, b, both_families, g.addrs.len() > 1 || both_families, cx);
        }
    }

    /// The main addresses are those that the only group of their kind has. Of several groups it is that
    /// which cannot do without (HTTP/3 and crt-list are there only), or that with the usual port, or the
    /// first. A section with nothing but its page of statistics makes room for all others.
    fn choose_main(&mut self, fronts: &[Front<'_>]) {
        let is_page = |g: &Group| g.fronts.iter().all(|i| stats_page::is_all(fronts[*i].p));
        let tls = self.pick(|g| g.ssl && !is_page(g), &[&|g| needs_main(g, fronts), &|g| g.addrs.iter().any(|a| a.port() == Some(443))]);
        // The one that goes with it: the same frontend, if there is one.
        let pair: Vec<usize> = tls.map(|t| self.0[t].fronts.clone()).unwrap_or_default();
        let plain = self.pick(|g| !g.ssl && !is_page(g), &[&|g| g.addrs.iter().any(|a| a.port() == Some(80)), &|g| g.fronts.iter().any(|i| pair.contains(i))]);
        let (mut main, mut other) = ([plain, tls], [None, None]);
        if let [Some(plain), Some(tls)] = main
            && self.quarrel(plain, tls, fronts, false)
        {
            // Who asks an authority for certificates is asked over `listen.http`.
            let asks = self.0[tls].fronts.iter().flat_map(|i| &fronts[*i].sites).any(|(s, _)| matches!(s.tls, TlsMode::Auto { .. }));
            main = if needs_main(&self.0[tls], fronts) || !asks { [None, Some(tls)] } else { [Some(plain), None] };
            other = [Some(plain), Some(tls)];
        }
        for ssl in [false, true] {
            // (What a quarrel has emptied stays empty.)
            if main[usize::from(ssl)].is_none() && other[usize::from(ssl)].is_none() {
                let page = self.pick(|g| g.ssl == ssl && is_page(g), &[]);
                main[usize::from(ssl)] = page.filter(|page| match main[usize::from(!ssl)] {
                    Some(beside) => !self.quarrel(*page, beside, fronts, true),
                    None => true,
                });
            }
        }
        main.into_iter().flatten().for_each(|i| self.0[i].place = Place::Main);
    }

    /// The first group that `fits`, of those the first that has the most important of `wishes` that any has.
    fn pick(&self, fits: impl Fn(&Group) -> bool, wishes: &[&dyn Fn(&Group) -> bool]) -> Option<usize> {
        let of = |wish: &dyn Fn(&Group) -> bool| self.0.iter().position(|g| fits(g) && wish(g));
        wishes.iter().find_map(|wish| of(*wish)).or_else(|| of(&|_| true))
    }

    /// Whether two groups want different things of one host. A page of statistics that only one of them has
    /// for all hosts is a quarrel if `pages`: otherwise it gives way (see `stats_page::is_lost`).
    fn quarrel(&self, a: usize, b: usize, fronts: &[Front<'_>], pages: bool) -> bool {
        let sites = |g: usize| self.0[g].fronts.iter().flat_map(|i| fronts[*i].sites.iter().map(move |(s, _)| (*i, s)));
        sites(a).any(|(i, one)| {
            sites(b).any(|(j, two)| {
                let only_page = stats_page::is_page_only(one) || stats_page::is_page_only(two);
                i != j && one.host == two.host && !same_but_tls(one, two) && (pages || !only_page)
            })
        })
    }

    fn of_front(&self, i: usize) -> impl Iterator<Item = &Group> {
        self.0.iter().filter(move |g| g.fronts.contains(&i))
    }

    /// Whether the frontend is on `listen.http`, and whether it is on `listen.https`.
    pub(super) fn main_of(&self, i: usize) -> (bool, bool) {
        let on = |ssl: bool| self.of_front(i).any(|g| g.ssl == ssl && g.place == Place::Main);
        (on(false), on(true))
    }

    /// The address and the options of `listen.http` or of `listen.https`.
    pub(super) fn main(&self, ssl: bool) -> Option<(Address, ListenOptions)> {
        self.0.iter().find(|g| g.ssl == ssl && g.place == Place::Main).map(Group::written)
    }

    /// What the statistics and `fe_name` call the frontend.
    pub(super) fn names_of(&self, i: usize) -> Vec<String> {
        let name = |g: &Group| match &g.place {
            Place::Main if g.ssl => "https".to_owned(),
            Place::Main => "http".to_owned(),
            Place::More(name) => name.clone(),
        };
        self.of_front(i).map(name).collect()
    }

    /// `listen.more`, and the sites on each. An address that has none is not opened, and that is said.
    pub(super) fn more(&self, fronts: &[Front<'_>], lists: &HashSet<String>, cx: &mut Ctx<'_>) -> (Vec<MoreListen>, Vec<Site>) {
        let (mut listeners, mut all) = (Vec::new(), Vec::new());
        for g in &self.0 {
            let Place::More(name) = &g.place else { continue };
            let of_group = || g.fronts.iter().map(|i| &fronts[*i]);
            let FrontRules { acls, rules, .. } = front_rules::of_address(&of_group().map(|f| f.p).collect::<Vec<_>>(), lists, cx);
            let mut shelf = Shelf::default();
            for f in of_group() {
                if g.ssl {
                    check_tls(f.p, cx);
                }
                let alone = f.sites.is_empty().then(|| only_redirects(f.p, cx)).flatten();
                for (site, line) in f.sites.iter().cloned().chain(alone) {
                    let mut site = Site { listener: Some(name.clone()), ..on_transport(site, g.ssl) };
                    stats_page::guard(&mut site, &rules, &acls, cx);
                    shelf.put(site, line, (!g.ssl, g.ssl), cx);
                }
            }
            if shelf.sites.is_empty() {
                let addrs = g.addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
                cx.diags.warn(g.line, format!("адрес {addrs} не открывается: у его фронтенда нет ни одного сайта"));
                continue;
            }
            let (address, opts) = g.written();
            listeners.push(MoreListen { name: name.clone(), address, tls: g.ssl, opts, acls, tcp_request: rules });
            all.extend(shelf.sites);
        }
        (listeners, all)
    }
}

impl Group {
    /// The first address, and the options with the others.
    fn written(&self) -> (Address, ListenOptions) {
        let opts = self.opts.as_ref().map(|(o, _)| o.clone()).unwrap_or_default();
        (self.addrs[0].clone(), ListenOptions { also: self.addrs[1..].to_vec(), ..opts })
    }
}

/// HTTP/3 and the lines of crt-list are only at `listen.https`.
fn needs_main(g: &Group, fronts: &[Front<'_>]) -> bool {
    g.fronts.iter().map(|i| fronts[*i].p).any(|p| !p.quic.is_empty() || !site::crt_lists_of(p).is_empty())
}

fn check_tls(p: &Proxy, cx: &mut Ctx<'_>) {
    const ONLY: &str = "бывает только у одного адреса с TLS (listen.https), а он у другого фронтенда";
    let line = p.binds.iter().find(|b| b.ssl).map_or(p.line, |b| b.line);
    if !site::crt_lists_of(p).is_empty() {
        cx.diags.error(line, format!("bind: crt-list {ONLY}"));
    }
    if let Some(q) = p.quic.first() {
        cx.diags.error(q.line, format!("bind quic: HTTP/3 {ONLY}"));
    }
}

/// The site of a frontend for those of its clients that speak TLS, or for the others.
pub(super) fn on_transport(site: Site, tls: bool) -> Site {
    if tls { site } else { Site { tls: TlsMode::Off, client_auth: None, ..site } }
}

/// The frontend's own name where it is one here, with something added where another one has it.
fn name_for(g: &Group, p: &Proxy, taken: &mut HashSet<String>) -> String {
    let own = p.name.as_deref().unwrap_or("web");
    let own: String = own.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') { c } else { '-' }).take(40).collect();
    // The same frontend may have an address of the other kind.
    let of_kind = if g.ssl && p.binds.iter().any(|b| !b.ssl) { format!("{own}-tls") } else { own };
    let port = g.addrs[0].port().map(|port| format!("{of_kind}-{port}"));
    let numbered = (2..).map(|n| format!("{of_kind}-{n}"));
    let name = std::iter::once(of_kind.clone()).chain(port).chain(numbered).find(|n| !taken.contains(n)).unwrap_or(of_kind);
    taken.insert(name.clone());
    name
}

/// The site of a frontend that has none because all it does is send everybody to HTTPS.
fn only_redirects(p: &Proxy, cx: &mut Ctx<'_>) -> Option<(Site, usize)> {
    super::plain::to_https(p).filter(|r| r.always)?;
    let rule = p.http_rules.iter().find_map(|r| match &r.action {
        HttpAction::Verbatim { response: false, text } if r.frontend => Some((text, r.line)),
        _ => None,
    })?;
    super::plain::answer_is_plain(p, cx);
    cx.diags.warn(p.line, "фронтенд только перенаправляет на HTTPS: маршрут его сайта написан для формы, до него запросы не доходят");
    Some((site::of_rule(p, rule.0, rule.1, cx), rule.1))
}

/// The sites of one address, or of the two main ones.
#[derive(Default)]
pub(super) struct Shelf {
    pub sites: Vec<Site>,
    /// Of each: whether a frontend without TLS has it, whether one with TLS has, and its line.
    pub transport: Vec<(bool, bool, usize)>,
}

impl Shelf {
    /// Adds a site of a frontend on these transports. Another one for the same host must want the same.
    pub(super) fn put(&mut self, mut site: Site, line: usize, (plain, tls): (bool, bool), cx: &mut Ctx<'_>) {
        let Some(idx) = self.sites.iter().position(|s| s.host == site.host) else {
            self.transport.push((plain, tls, line));
            self.sites.push(site);
            return;
        };
        // Пара фронтендов HTTP и HTTPS с одинаковыми правилами — один сайт.
        if same_but_tls(&self.sites[idx], &site) {
            if self.sites[idx].tls == TlsMode::Off {
                self.sites[idx].tls = site.tls;
            }
            self.transport[idx].0 |= plain;
            self.transport[idx].1 |= tls;
            return;
        }
        let first = self.transport[idx].2;
        if stats_page::is_page_only(&site) || stats_page::is_page_only(&self.sites[idx]) {
            let same_transport = (plain, tls) == (self.transport[idx].0, self.transport[idx].1);
            if !stats_page::is_page_only(&site) {
                std::mem::swap(&mut self.sites[idx], &mut site);
                self.transport[idx] = (plain, tls, line);
            }
            stats_page::is_lost(&site, &self.sites[idx], same_transport, cx);
            return;
        }
        let msg = format!("хост {} уже обслуживается фронтендом на строке {first}: UniProxy держит один набор маршрутов на хост", site.host);
        cx.diags.error(line, msg);
    }
}
