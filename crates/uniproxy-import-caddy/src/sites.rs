//! The blocks of sites: on which addresses they are, with which certificates, and what one host has to say on both
//! ports together.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::rc::Rc;

use uniproxy_import_base::text::quote;

use crate::address::{self, Address};
use crate::cond::{Atom, Cond, Deps};
use crate::emit;
use crate::errors;
use crate::flow::{Cx, Flow, Item, Rule, State, items};
use crate::log::{self, Log, Output};
use crate::matcher::{Named, Part, Set, definitions};
use crate::tls::{self, Acme, Cert, Shared, Tls};
use crate::tree::{Spot, Stmt, Word};

/// The parts of a block that are not handlers.
#[derive(Debug)]
struct Block {
    addresses: Vec<Address>,
    binds: Vec<String>,
    tls: Tls,
    has_tls: bool,
    log: Option<Log>,
    errors: Vec<(u16, String)>,
    items: Vec<Item>,
    spot: Spot,
}

/// Where connections are taken: a port, with TLS or without, on some addresses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    port: u16,
    tls: bool,
    binds: Vec<String>,
}

impl Place {
    /// As `listen` has it.
    fn yaml(&self) -> String {
        let one = |bind: &String| match bind.strip_prefix("unix/") {
            Some(path) => quote(&format!("unix:{}", path.split('|').next().unwrap_or(path))),
            None if bind.contains(':') => quote(&format!("[{}]:{}", bind.trim_matches(['[', ']']), self.port)),
            None => quote(&format!("{bind}:{}", self.port)),
        };
        match self.binds.as_slice() {
            [] => quote(&format!(":{}", self.port)),
            [bind] => one(bind),
            all => format!("[{}]", all.iter().map(one).collect::<Vec<_>>().join(", ")),
        }
    }
}

/// An address of `listen.more` with its hosts and their blocks.
struct More {
    name: String,
    place: Place,
    hosts: Vec<(String, usize)>,
}

/// The blocks that make a site: that for clients without TLS, and that for the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct Made {
    plain: Option<usize>,
    tls: Option<usize>,
    /// Clients without TLS are not sent to HTTPS, and there is nothing for them.
    alone: bool,
}

/// The rule that keeps the address of a connection before the request says who it is for.
const PEER: &str = "session set-var(sess.peer) src";

/// Everything that the sites give.
#[derive(Debug, Default)]
pub struct Out {
    pub listen: String,
    pub sites: String,
    pub snippets: String,
    /// Keys of the block `tls`.
    pub tls: Vec<(&'static str, String)>,
    pub acme: Vec<(String, Acme)>,
    pub log: String,
}

pub fn read(cx: &mut Cx<'_>, all: &[Stmt]) -> Option<Out> {
    let mut shared = Shared::default();
    let blocks: Vec<Block> = all.iter().filter_map(|stmt| block(cx, stmt, &mut shared)).collect();
    // (Without one of them the others would not say the same.)
    if blocks.len() != all.len() {
        return None;
    }
    let mut hosts: BTreeMap<Place, Vec<(String, usize)>> = BTreeMap::new();
    for (i, block) in blocks.iter().enumerate() {
        for address in &block.addresses {
            let (port, tls) = address.place(&cx.options, block.has_tls);
            let place = Place { port, tls, binds: block.binds.clone() };
            let here = hosts.entry(place).or_default();
            if let Some((_, other)) = here.iter().find(|(h, _)| *h == address.host) {
                block.spot.error(cx.diags, format!("сайт {} на порту {port} уже есть (строка {})", address.host, blocks[*other].spot.line));
                return None;
            }
            here.push((address.host.clone(), i));
        }
    }
    let mut site = Sites { cx, blocks, hosts, shared, out: Out::default(), made: Vec::new(), fields: Vec::new() };
    site.write();
    Some(site.out)
}

fn block(cx: &mut Cx<'_>, stmt: &Stmt, shared: &mut Shared) -> Option<Block> {
    let mut addresses = Vec::new();
    for word in stmt.words.iter().flat_map(|w| w.text.split(',')).filter(|w| !w.is_empty()) {
        match address::parse(word) {
            Ok(address) => addresses.push(address),
            Err(why) => {
                stmt.spot.error(cx.diags, why);
                return None;
            }
        }
    }
    if addresses.is_empty() {
        stmt.spot.error(cx.diags, "у сайта нет адреса");
        return None;
    }
    let mut out = Block { addresses, binds: cx.options.default_bind.clone(), tls: Tls::default(), has_tls: false, log: None, errors: Vec::new(), items: Vec::new(), spot: stmt.spot.clone() };
    out.tls.acme = Acme { email: cx.options.email.clone(), ca: cx.options.acme_ca.clone(), profile: None, curve: cx.options.key_curve };
    if cx.options.local_certs {
        out.tls.cert = Cert::Internal;
    }
    let (mut handlers, mut pages) = (Vec::new(), Vec::new());
    for sub in stmt.body() {
        match sub.name() {
            "tls" => {
                tls::read(cx, sub, &mut out.tls, shared);
                out.has_tls = true;
            }
            "bind" => {
                out.binds = sub.args().iter().map(|b| (*b).to_owned()).collect();
                if sub.block.is_some() {
                    sub.spot.warn(cx.diags, "bind: протоколы одни на все адреса, их задаёт servers protocols");
                }
            }
            "log" => {
                if out.log.is_some() {
                    sub.spot.warn(cx.diags, "второй log у сайта не переносится: действует первый, больше целей задаёт log.targets");
                } else {
                    out.log = Some(log::read(cx, sub));
                }
            }
            "handle_errors" => pages.push(sub),
            _ => handlers.push(sub.clone()),
        }
    }
    for bind in &mut out.binds {
        *bind = bind.trim_start_matches("tcp/").trim_start_matches("tcp4/").trim_start_matches("tcp6/").to_owned();
        if bind == "localhost" {
            *bind = "127.0.0.1".into();
        }
        let is_addr = bind.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok();
        if !is_addr && !bind.starts_with("unix//") {
            stmt.spot.error(cx.diags, format!("bind {bind}: переносятся IP-адреса и unix//путь"));
        }
    }
    let known = definitions(&handlers, &Named::new(), cx.diags);
    let root = handlers.iter().find(|s| s.name() == "root").and_then(|s| match s.args().as_slice() {
        ["*", root] | [root] => Some((*root).to_owned()),
        _ => None,
    });
    out.errors = errors::pages(cx, &pages, &known, root.as_deref());
    out.items = items(cx, &handlers, &Named::new(), true, 0);
    Some(out)
}

struct Sites<'a, 'b> {
    cx: &'b mut Cx<'a>,
    blocks: Vec<Block>,
    hosts: BTreeMap<Place, Vec<(String, usize)>>,
    shared: Shared,
    out: Out,
    /// What has been made of blocks, as YAML for any indent of its own, and the routes that others ask.
    made: Vec<(Made, String, String)>,
    /// The fields of `log_append`, as YAML.
    fields: Vec<(Made, String)>,
}

impl Sites<'_, '_> {
    fn write(&mut self) {
        let options = self.cx.options.clone();
        // The main addresses are those with the ports of HTTP and HTTPS.
        let find = |tls: bool, port: u16| {
            let of: Vec<&Place> = self.hosts.keys().filter(|p| p.tls == tls).collect();
            of.iter().find(|p| p.port == port).or(of.first().filter(|_| of.len() == 1 || !tls)).map(|p| (*p).clone())
        };
        let https = find(true, options.https_port);
        let mut http = find(false, options.http_port);
        if https.is_some() {
            // Another port without TLS would send clients on to HTTPS.
            http = http.filter(|p| p.port == options.http_port);
            let has_names = self.hosts.iter().any(|(place, hosts)| place.tls && hosts.iter().any(|(h, _)| h != "*"));
            if http.is_none() && options.redirects && has_names {
                let binds = https.as_ref().map(|p| p.binds.iter().filter(|b| !b.starts_with("unix")).cloned().collect()).unwrap_or_default();
                http = Some(Place { port: options.http_port, tls: false, binds });
            }
        }
        let main: Vec<(String, Made)> = self.main_sites(http.as_ref(), https.as_ref());
        let more: Vec<More> = self
            .hosts
            .iter()
            .filter(|(p, _)| Some(*p) != http.as_ref() && Some(*p) != https.as_ref())
            .enumerate()
            .map(|(i, (p, hosts))| {
                let is_only = self.hosts.keys().filter(|q| q.port == p.port).count() == 1;
                let name = if is_only { format!("port_{}", p.port) } else { format!("port_{}_{i}", p.port) };
                More { name, place: p.clone(), hosts: hosts.clone() }
            })
            .collect();

        let mut all: Vec<(String, Made)> = main;
        for More { name, place, hosts } in &more {
            all.extend(hosts.iter().map(|(host, i)| (format!("{host}@{name}"), if place.tls { Made { tls: Some(*i), ..Made::default() } } else { Made { plain: Some(*i), ..Made::default() } })));
        }
        self.logs();
        // A block with several addresses is written once.
        let mut shared: Vec<(Made, String)> = Vec::new();
        for (key, made) in &all {
            let count = all.iter().filter(|(_, m)| m == made).count();
            let Some((body, helpers)) = self.body(*made) else { continue };
            let snippet = shared.iter().find(|(m, _)| m == made).map(|(_, name)| name.clone());
            let _ = writeln!(self.out.sites, "  {}:", quote(key));
            self.site_head(key, *made, http.is_some());
            if count == 1 {
                self.out.sites.push_str(&indented(&body, "    "));
                self.out.sites.push_str(&indented(&helpers, "      "));
                continue;
            }
            let name = snippet.unwrap_or_else(|| {
                let name = format!("site_{}", shared.len() + 1);
                let _ = writeln!(self.out.snippets, "  {name}:");
                self.out.snippets.push_str(&indented(&body, "    "));
                name.clone()
            });
            let _ = writeln!(self.out.sites, "    import: {name}");
            if !shared.iter().any(|(m, _)| m == made) {
                shared.push((*made, name));
                if !helpers.is_empty() {
                    self.out.sites.push_str("    routes:\n");
                    self.out.sites.push_str(&indented(&helpers, "      "));
                }
            }
        }
        if let (Some(_), true) = (&https, options.redirects) {
            self.redirects(&more, &all, options.http_port);
        }
        self.unreached();
        self.tls_keys(http.is_some());
        self.listen(http.as_ref(), https.as_ref(), &more);
    }

    /// Tells of the directives that no request comes to: Caddy does not run them either.
    fn unreached(&mut self) {
        // (An error has cut the way short.)
        if self.cx.diags.has_errors() {
            return;
        }
        for block in &self.blocks {
            // What `php_fastcgi` leaves to it is in its route.
            let has_php = block.items.iter().any(|i| i.name == "php_fastcgi");
            let mut left: Vec<&Item> = block.items.iter().collect();
            while let Some(item) = left.pop() {
                if self.cx.reached.contains(&(item.name.clone(), item.spot().clone())) {
                    left.extend(&item.inner);
                } else if !(has_php && item.name == "file_server") {
                    item.spot().warn(self.cx.diags, format!("{}: сюда запрос не доходит, раньше отвечает другая директива (порядок у Caddy свой, а не тот, что в файле). В Caddy строка тоже не действует", item.stmt.name()));
                }
            }
        }
    }

    /// The hosts of the main addresses, and the blocks of each.
    fn main_sites(&self, http: Option<&Place>, https: Option<&Place>) -> Vec<(String, Made)> {
        let of = |place: Option<&Place>| place.and_then(|p| self.hosts.get(p)).cloned().unwrap_or_default();
        let (plain, tls) = (of(http), of(https));
        let find = |all: &[(String, usize)], host: &str| all.iter().find(|(h, _)| h == host).map(|(_, i)| *i);
        let mut out: Vec<(String, Made)> = Vec::new();
        for (host, _) in tls.iter().chain(&plain) {
            if out.iter().any(|(h, _)| h == host) {
                continue;
            }
            let (plain, tls) = (find(&plain, host), find(&tls, host));
            let alone = tls.is_some() && plain.is_none() && http.is_some() && (!self.cx.options.redirects || host == "*");
            out.push((host.clone(), Made { plain, tls, alone }));
        }
        // In the order of the file.
        out.sort_by_key(|(_, m)| m.tls.or(m.plain));
        out
    }

    fn listen(&mut self, http: Option<&Place>, https: Option<&Place>, more: &[More]) {
        let options = &self.cx.options;
        let trust = options.proxy_protocol.as_ref().map(|from| match from.as_slice() {
            [] => "proxy_protocol: accept".to_owned(),
            from => format!("proxy_protocol: {{from: [{}]}}", from.iter().map(|n| quote(n)).collect::<Vec<_>>().join(", ")),
        });
        let peer = self.cx.wants_peer;
        let value = |place: &Place, tls: bool, is_more: bool| {
            let mut keys = vec![format!("address: {}", place.yaml())];
            keys.extend(tls.then(|| "tls: true".to_owned()));
            keys.extend(trust.clone());
            keys.extend((is_more && peer).then(|| format!("tcp_request: [{}]", quote(PEER))));
            if keys.len() == 1 { place.yaml() } else { format!("{{{}}}", keys.join(", ")) }
        };
        let out = &mut self.out.listen;
        out.push_str("listen:\n");
        let _ = writeln!(out, "  http: {}", http.map_or("off".into(), |p| value(p, false, false)));
        let _ = writeln!(out, "  https: {}", https.map_or("off".into(), |p| value(p, false, false)));
        let is_socket = https.is_some_and(|p| p.binds.iter().any(|b| b.starts_with("unix")));
        if https.is_some() && options.http3 && !is_socket && options.proxy_protocol.is_none() {
            out.push_str("  http3: on\n");
        }
        if peer {
            let _ = writeln!(out, "  tcp_request:\n    - {}", quote(PEER));
        }
        if !more.is_empty() {
            out.push_str("  more:\n");
            for More { name, place, .. } in more {
                let _ = writeln!(out, "    {name}: {}", value(place, place.tls, true));
            }
        }
    }

    /// The certificate of a site, its clients and its log.
    fn site_head(&mut self, key: &str, made: Made, has_http: bool) {
        let host = key.split('@').next().unwrap_or(key).to_owned();
        let is_more = key.contains('@');
        let mut lines = String::new();
        match made.tls {
            None if is_more => {}
            None => lines.push_str("    tls: off\n"),
            Some(i) => {
                let (tls, spot) = (self.blocks[i].tls.clone(), self.blocks[i].spot.clone());
                match self.certificate(&host, &tls, &spot) {
                    Some(value) => _ = writeln!(lines, "    tls: {value}"),
                    None => return,
                }
                // (`redirect` is what a site does without being told.)
                if has_http && !is_more && (made.plain.is_some() || made.alone) {
                    lines.push_str("    http: serve\n");
                }
                if let Some(clients) = &tls.clients {
                    let _ = writeln!(lines, "    client_auth: {clients}");
                }
            }
        }
        lines.push_str(&self.log_of(made));
        self.out.sites.push_str(&lines);
    }

    fn certificate(&mut self, host: &str, tls: &Tls, spot: &Spot) -> Option<String> {
        let has_set = !self.shared.certs.is_empty();
        let is_named = host != "*" && !address::is_ip(host);
        let internal = tls.cert == Cert::Internal || tls.cert == Cert::Unsaid && self.cx.options.certs && (address::is_local(host.trim_start_matches("*.")) || address::is_ip(host));
        let fail = |cx: &mut Cx<'_>, text: String| {
            spot.error(cx.diags, text);
            None
        };
        match &tls.cert {
            Cert::Files(cert, key) => Some(format!("{{cert: {}, key: {}}}", quote(cert), quote(key))),
            _ if internal && !is_named => fail(self.cx, format!("{host}: UniProxy выпускает свои сертификаты только на имена, а не на адреса и не на все сайты сразу. Нужны имя или tls <файл> <ключ>")),
            _ if internal && host.starts_with("*.") && host.matches('.').count() < 2 => fail(self.cx, format!("{host}: сертификат на такой шаблон клиенты не принимают, перечислите имена")),
            _ if internal => {
                self.cx.once(spot, "tls internal: корневой сертификат у UniProxy свой, клиентам нужно установить его вместо корня Caddy (uniproxy --ca-cert)");
                Some("internal".into())
            }
            _ if has_set => Some("auto".into()),
            _ if !self.cx.options.certs => fail(self.cx, format!("{host}: auto_https выключает автоматические сертификаты, а своего у сайта нет. Допишите tls <файл> <ключ>, или http:// перед адресом, если TLS здесь не нужен")),
            _ if !is_named => fail(self.cx, format!("сайту {host} по HTTPS нужен свой сертификат: tls <файл> <ключ>")),
            _ if host.starts_with("*.") => fail(self.cx, format!("{host}: публичный сертификат на шаблон выдают только через запись в DNS, а провайдеров DNS в UniProxy нет. Допишите tls <файл> <ключ>, или после импорта tls.acme_challenge: dns-01")),
            _ => {
                let global = Acme { email: self.cx.options.email.clone(), ca: self.cx.options.acme_ca.clone(), profile: None, curve: self.cx.options.key_curve };
                if tls.acme == global {
                    return Some("auto".into());
                }
                let known = self.out.acme.iter().find(|(_, a)| *a == tls.acme).map(|(name, _)| name.clone());
                let name = known.unwrap_or_else(|| {
                    let name = format!("acme_{}", self.out.acme.len() + 1);
                    self.out.acme.push((name.clone(), tls.acme.clone()));
                    name
                });
                Some(format!("{{acme: {name}}}"))
            }
        }
    }

    /// The handlers of a site, as YAML without an indent, and the routes that others ask.
    fn body(&mut self, made: Made) -> Option<(String, String)> {
        if let Some((_, body, helpers)) = self.made.iter().find(|(m, _, _)| *m == made) {
            return Some((body.clone(), helpers.clone()));
        }
        let main = made.tls.or(made.plain)?;
        let items = match (made.plain, made.tls) {
            (Some(plain), Some(tls)) if plain != tls => {
                let (a, b) = (&self.blocks[plain], &self.blocks[tls]);
                if !a.errors.is_empty() && a.errors != b.errors {
                    a.spot.warn(self.cx.diags, "handle_errors для HTTP и HTTPS разные: страницы ошибок у сайта одни, взяты те, что для HTTPS");
                }
                both(&a.items, &b.items, &a.spot)
            }
            _ => self.blocks[main].items.clone(),
        };
        let spot = self.blocks[main].spot.clone();
        let mut flow = Flow::new(self.cx);
        flow.walk(&items, State::new());
        flow.site_heads();
        let mut site = std::mem::take(&mut flow.site);
        let first = first_rules(self.cx, &site, made, &spot);
        site.request.splice(0..0, first);
        if site.compress.is_some() && site.plain_ways {
            spot.warn(self.cx.diags, "encode стоит не на всех путях сайта, а сжатие в UniProxy одно на сайт: ответы остальных путей (только текстовые типы) тоже будут сжиматься");
        }
        if site.compress.is_some() && site.routes.is_empty() {
            site.compress = None;
        }
        emit::check(&site, self.cx.diags);
        let (mut body, mut helpers) = (String::new(), String::new());
        let errors = self.blocks[main].errors.clone();
        emit::site(&mut body, "", &site, &errors);
        site.helpers.iter().for_each(|r| emit::route(&mut helpers, "", r));
        // (`route` indents by two: a list below its key.)
        let helpers: String = helpers.lines().map(|l| format!("{}\n", l.strip_prefix("  ").unwrap_or(l))).collect();
        if !site.fields.is_empty() {
            let fields: Vec<String> = site.fields.iter().map(|(n, v)| format!("{}: {}", quote(n), quote(v))).collect();
            self.fields.push((made, format!("{{{}}}", fields.join(", "))));
        }
        self.made.push((made, body.clone(), helpers.clone()));
        Some((body, helpers))
    }

    /// Sites on other ports with TLS: their clients come to port 80 as well, and are sent there.
    fn redirects(&mut self, more: &[More], all: &[(String, Made)], http_port: u16) {
        let mut done: Vec<String> = Vec::new();
        for More { place, hosts, .. } in more.iter().filter(|m| m.place.tls) {
            for (host, _) in hosts {
                if host == "*" || done.contains(host) || all.iter().any(|(key, _)| key == host) {
                    continue;
                }
                done.push(host.clone());
                let to = format!("redirect location https://%[req.hdr(host),host_only]:{}%[pathq] code 308", place.port);
                let _ = writeln!(self.out.sites, "  {}:  # с порта {http_port} на {}, как в Caddy\n    tls: off\n    http_request:\n      - {}\n    routes:\n      - files: /var/empty  # отвечает правило", quote(host), place.port, quote(&to));
            }
        }
    }

    fn tls_keys(&mut self, has_http: bool) {
        let options = &self.cx.options;
        let mut keys: Vec<(&'static str, String)> = Vec::new();
        keys.extend(options.email.iter().map(|e| ("acme_email", quote(e))));
        keys.extend(options.acme_ca.iter().map(|ca| ("acme_ca", quote(ca))));
        keys.extend(options.key_curve.map(|c| ("acme_key_curve", c.to_owned())));
        keys.extend(self.shared.keys.iter().map(|(k, v, _)| (*k, v.clone())));
        // Nobody can ask on port 80 then.
        if !has_http && self.out.sites.contains("tls: auto") && !keys.iter().any(|(k, _)| *k == "acme_challenge") {
            keys.push(("acme_challenge", "tls-alpn-01".into()));
        }
        if !self.shared.certs.is_empty() {
            keys.push(("certs", format!("[{}]", self.shared.certs.join(", "))));
        }
        self.out.tls = keys;
    }

    /// The log of the proxy: that of the first site that has a file, or else of the first that has one.
    fn logs(&mut self) {
        let access = |l: &&Log| matches!(l.output, Output::Access(_));
        let logs: Vec<&Log> = self.blocks.iter().filter_map(|b| b.log.as_ref()).filter(access).collect();
        let is_file = |l: &&&Log| matches!(&l.output, Output::Access(a) if a.starts_with('"'));
        self.out.log = match logs.iter().find(is_file).or(logs.first()) {
            Some(Log { output: Output::Access(place), format, .. }) => format!("log: {{access: {place}, format: {format}}}\n"),
            _ => "log: {access: off}\n".into(),
        };
    }
}

impl Sites<'_, '_> {
    /// The lines about the log of a site, as far as it is not the common one.
    fn log_of(&mut self, made: Made) -> String {
        let Some(i) = made.tls.or(made.plain) else { return String::new() };
        let common = self.out.log.clone();
        let fields = self.fields.iter().find(|(m, _)| *m == made).map(|(_, f)| f.clone());
        let (log, spot) = (self.blocks[i].log.clone(), self.blocks[i].spot.clone());
        let mut keys: Vec<String> = Vec::new();
        let Some(log) = log.filter(|l| l.output != Output::Nowhere) else {
            return if common.contains("access: off") { String::new() } else { "    log: off\n".into() };
        };
        match &log.output {
            Output::Access(place) if common.contains(&format!("access: {place},")) => {
                if !common.contains(&format!("format: {}}}", log.format)) {
                    keys.push(format!("format: {}", log.format));
                }
            }
            Output::Access(place) if place.starts_with('"') => {
                spot.warn(self.cx.diags, format!("log: свой файл {place} не переносится, файл журнала в UniProxy один на все сайты, и строки этого сайта идут туда же"));
                keys.push(format!("format: {}", log.format));
            }
            Output::Access(place) => keys.push(format!("targets: [{}], format: {}", quote(&format!("{place} format raw local0 info")), log.format)),
            Output::Target(target) => keys.push(format!("targets: [{}], format: {}", quote(target), log.format)),
            Output::Nowhere => {}
        }
        keys.extend(fields.map(|f| format!("fields: {f}")));
        let mut out = String::new();
        if !keys.is_empty() {
            let own = keys.iter().any(|k| k.starts_with("targets"));
            let _ = writeln!(out, "    log: {{{}{}}}", if own { "" } else { "global: true, " }, keys.join(", "));
        }
        if log.errors_alone {
            out.push_str("    options: {dontlog_normal: true}\n");
        }
        out
    }
}

/// The rules that stand before all others.
fn first_rules(cx: &mut Cx<'_>, site: &crate::flow::SiteOut, made: Made, spot: &Spot) -> Vec<Rule> {
    let mut out = Vec::new();
    let mut push = |text: String, cond: Cond| out.push(Rule { text, cond, changes: Deps::new(), spot: spot.clone() });
    // Who the client is, when a trusted proxy says it in a field of its own. The best of them speaks last.
    if !cx.options.trusted.is_empty() {
        for name in cx.options.ip_headers.clone().iter().rev().filter(|n| !n.eq_ignore_ascii_case("x-forwarded-for")) {
            let peer = cx.peer();
            let trusted = Atom::new(&format!("{peer} -m ip {}", cx.options.trusted.join(" ")), []);
            let given = Atom::new(&format!("req.hdr({name}) -m found"), []);
            if let Ok(cond) = Cond::of(trusted).and(&Cond::of(given)) {
                push(format!("set-src req.hdr_ip({name})"), cond);
            }
        }
    }
    if made.alone {
        push("return status 404".into(), Cond::of(Atom::new("ssl_fc", []).not()));
    }
    if site.wants_original {
        push("set-var(txn.orig_uri) pathq".into(), Cond::always());
    }
    if site.wants_path {
        push(format!("set-var(txn.path) {}", crate::flow::PLAIN_PATH), Cond::always());
    }
    out
}

/// The directives of a host that says one thing without TLS and another with it.
fn both(plain: &[Item], tls: &[Item], spot: &Spot) -> Vec<Item> {
    let http = Rc::new(Set { name: None, parts: vec![Part::Protocol("http".into())], spot: spot.clone() });
    // An answer to all is one rule.
    if let [only] = plain
        && only.set.is_none()
        && matches!(only.name.as_str(), "redir" | "respond" | "abort" | "error")
    {
        let mut out = vec![Item { set: Some(http), ..only.clone() }];
        out.extend(tls.iter().cloned());
        return out;
    }
    let word = |text: &str| Word { text: text.to_owned(), plain: true };
    let stmt = Stmt { words: vec![word("route")], block: None, spot: spot.clone() };
    let end = Item { name: "respond".into(), set: None, args: vec![word("200")], stmt: Stmt { words: vec![word("respond"), word("200")], ..stmt.clone() }, inner: Vec::new() };
    let mut inner = plain.to_vec();
    inner.push(end);
    let mut out = vec![Item { name: "route".into(), set: Some(http), args: Vec::new(), stmt, inner }];
    out.extend(tls.iter().cloned());
    out
}

fn indented(text: &str, ind: &str) -> String {
    text.lines().map(|line| if line.is_empty() { "\n".to_owned() } else { format!("{ind}{line}\n") }).collect()
}
