//! Блок `listen`, слушатели и проверка конфликтов портов.

use std::collections::HashSet;

use crate::error::{Diags, Pos, first_at};
use crate::model::*;
use crate::syntax::{Entry, Kind, Node};
use crate::value;

use super::command_sockets::decode_command_sockets;
use super::http3::decode_listen_http3;
use super::listen_more::{decode_more, split_key};
use super::listen_opts::{ListenSockets, Role, decode_listener};
use super::rules::{decode_acls, decode_rule_list};
use super::tls::decode_admin_tls;
use super::util::{fields, get, text, typed};

const LISTEN_KEYS: &[&str] = &["http", "https", "http3", "admin", "command_sockets", "acls", "tcp_request", "quic_initial", "more"];

/// Слушатель для проверки конфликтов портов.
#[derive(Clone)]
pub(super) struct Listener {
    pub(super) addr: Address,
    /// `None` значит значение по умолчанию.
    pub(super) pos: Option<Pos>,
    /// Для значений по умолчанию: имя ключа, например `listen.http`.
    pub(super) default_label: Option<&'static str>,
}

impl Listener {
    fn origin(&self) -> String {
        match (self.pos, self.default_label) {
            (Some(p), _) => first_at(p),
            (None, Some(label)) => format!("первое объявление: {label}, значение по умолчанию (выключить: {label}: off)"),
            (None, None) => String::new(),
        }
    }
}

/// Слушатель сайтов.
pub(super) enum Web {
    On(Listener),
    /// `off`: порт не открывается.
    Off,
    /// Не разобрался, ошибка уже записана.
    Bad,
}

impl Web {
    pub(super) fn listener(&self) -> Option<&Listener> {
        match self {
            Web::On(l) => Some(l),
            Web::Off | Web::Bad => None,
        }
    }

    pub(super) fn is_off(&self) -> bool {
        matches!(self, Web::Off)
    }
}

/// Блок `listen`. `admin` — `None`, если эндпоинт выключен (так по умолчанию) или не разобрался.
pub(super) struct ListenBlock {
    pub(super) http: Web,
    pub(super) https: Web,
    /// С местом в файле.
    pub(super) http3: Option<(Http3Listen, Pos)>,
    pub(super) admin: Option<Listener>,
    pub(super) admin_tls: Option<AdminTls>,
    pub(super) admin_names: Vec<String>,
    /// С местом каждого в файле.
    pub(super) command_sockets: Vec<(CommandSocket, Pos)>,
    pub(super) sockets: ListenSockets,
    pub(super) acls: Vec<NamedText>,
    pub(super) tcp_request: Vec<RuleText>,
    pub(super) quic_initial: Vec<RuleText>,
    /// `listen.more` с местом каждого имени.
    pub(super) more: Vec<(MoreListen, Pos)>,
    /// Кто-то из них не разобрался: о сайтах, у которых нет адреса, тогда не говорят.
    pub(super) more_is_bad: bool,
}

impl ListenBlock {
    /// Whether the clients of a site at this address (`None`: at the main ones) may come over TLS. One that is not
    /// known is an error elsewhere.
    pub(super) fn may_have_tls(&self, listener: Option<&str>) -> bool {
        match listener {
            None => !self.https.is_off(),
            Some(name) => self.more.iter().find(|(l, _)| l.name == name).is_none_or(|(l, _)| l.tls),
        }
    }

    /// Адреса сверх первых, адреса `listen.more` и сокеты команд, для проверки портов. `web`: открыты ли главные.
    pub(super) fn further(&self, web: [bool; 2]) -> impl Iterator<Item = Listener> {
        let main = [(&self.http, &self.sockets.http, web[0]), (&self.https, &self.sockets.https, web[1])];
        let main = main.into_iter().filter(|(.., open)| *open).filter_map(|(l, opts, _)| Some((l.listener()?.pos, &opts.also)));
        let main = main.flat_map(|(pos, also)| also.iter().map(move |addr| (addr, pos)));
        let more = self.more.iter().flat_map(|(l, pos)| l.opts.all(&l.address).map(move |addr| (addr, Some(*pos))));
        let commands = self.command_sockets.iter().map(|(s, pos)| (&s.address, Some(*pos)));
        main.chain(more).chain(commands).map(|(addr, pos)| Listener { addr: addr.clone(), pos, default_label: None })
    }

    /// Правила о клиентах сайта до их первого запроса, и ACL для них (как `Listen::rules_before`).
    pub(super) fn rules_before(&self, site: &Site) -> (&[RuleText], &[NamedText]) {
        let of_site = self.more.iter().find(|(l, _)| site.listener.as_ref() == Some(&l.name));
        of_site.map_or((&self.tcp_request, &self.acls), |(l, _)| (&l.tcp_request, &l.acls))
    }
}

impl Default for ListenBlock {
    fn default() -> Self {
        ListenBlock {
            http: Web::On(default_http()),
            https: Web::On(default_https()),
            http3: None,
            admin: None,
            admin_tls: None,
            admin_names: Vec::new(),
            command_sockets: Vec::new(),
            sockets: ListenSockets::default(),
            acls: Vec::new(),
            tcp_request: Vec::new(),
            quic_initial: Vec::new(),
            more: Vec::new(),
            more_is_bad: false,
        }
    }
}

fn default_http() -> Listener {
    Listener {
        addr: Address::Any { port: 80 },
        pos: None,
        default_label: Some("listen.http"),
    }
}

fn default_https() -> Listener {
    Listener {
        addr: Address::Any { port: 443 },
        pos: None,
        default_label: Some("listen.https"),
    }
}

pub(super) fn check_listener_conflicts(listeners: &[(Listener, Pos)], d: &mut Diags) {
    for i in 0..listeners.len() {
        for j in 0..i {
            let (earlier, _) = &listeners[j];
            let (later, fallback) = &listeners[i];
            if earlier.addr.overlaps(&later.addr) {
                let what = later.addr.port().map_or_else(|| format!("сокет {}", later.addr), |p| format!("порт {p}"));
                let pos = later.pos.unwrap_or(*fallback);
                d.err(
                    pos,
                    format!("{what} уже занят"),
                    Some(earlier.origin()),
                );
                break;
            }
        }
    }
}

/// `listen.admin.names: [host, ...]`: names that the admin endpoint answers to, besides localhost
/// and IP addresses. A name is what a `Host` header carries without its port, so it has no `/`,
/// `:` or space. Kept in lower case, as they are compared without case.
fn decode_admin_names(d: &mut Diags, node: &Node) -> Vec<String> {
    let Kind::Map(entries) = &node.kind else { return Vec::new() };
    let Some(e) = get(entries, "names") else { return Vec::new() };
    let Kind::Seq(items) = &e.value.kind else {
        d.err(e.value.pos, "names: ожидался список имён", Some("например: names: [admin.example.com]".into()));
        return Vec::new();
    };
    let mut names = Vec::new();
    for item in items {
        let Some(name) = text(d, item) else { continue };
        if name.is_empty() || name.contains(['/', ':']) || name.chars().any(char::is_whitespace) {
            d.err(item.pos, format!("имя \"{name}\" не годится: без /, : и пробелов"), Some("порт в имени не пишут: имя — то, что стоит в Host до двоеточия".into()));
            continue;
        }
        names.push(name.to_ascii_lowercase());
    }
    names
}

pub(super) fn decode_listen(d: &mut Diags, node: &Node) -> ListenBlock {
    let Some(entries) = fields(d, node, LISTEN_KEYS) else {
        return ListenBlock { http: Web::Bad, https: Web::Bad, ..ListenBlock::default() };
    };
    let mut block = ListenBlock::default();
    if let Some(e) = get(entries, "admin") {
        block.admin_tls = decode_admin_tls(d, &e.value).flatten();
        block.admin_names = decode_admin_names(d, &e.value);
    }
    if let Some(e) = get(entries, "command_sockets") {
        block.command_sockets = decode_command_sockets(d, &e.value);
    }
    if let Some(e) = get(entries, "acls") {
        block.acls = decode_acls(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "tcp_request") {
        block.tcp_request = decode_rule_list(d, &e.value).unwrap_or_default();
    }
    if let Some(e) = get(entries, "quic_initial") {
        block.quic_initial = decode_rule_list(d, &e.value).unwrap_or_default();
        let off = |e: &Entry| matches!(&e.value.kind, Kind::Scalar { text, .. } if text == "off");
        if get(entries, "http3").is_none_or(off) {
            d.err(e.value.pos, "правила quic_initial — о клиентах HTTP/3, а listen.http3 выключен", Some("включите: http3: on".into()));
        }
    }
    let mut one = |key: &str, role: Role, opts: &mut ListenOptions| -> Option<Web> {
        let node = &get(entries, key)?.value;
        if matches!(&node.kind, Kind::Scalar { text, .. } if text == "off") {
            return Some(Web::Off);
        }
        let Some((addr, o)) = decode_listener(d, node, role) else { return Some(Web::Bad) };
        if key == "http"
            && let Some(name) = o.of_tls()
        {
            d.err(node.pos, format!("listen.http: {name} есть только у TLS"), Some("он пишется у listen.https".into()));
            return Some(Web::Bad);
        }
        *opts = o;
        Some(Web::On(Listener { addr, pos: Some(node.pos), default_label: None }))
    };
    if let Some(Web::On(l)) = one("admin", Role::Admin, &mut block.sockets.admin) {
        block.admin = Some(l);
    }
    if let Some(w) = one("http", Role::Web, &mut block.sockets.http) {
        block.http = w;
    }
    if let Some(w) = one("https", Role::Web, &mut block.sockets.https) {
        block.https = w;
    }
    if let Some(e) = get(entries, "more") {
        block.more = decode_more(d, &e.value);
        block.more_is_bad = !matches!(&e.value.kind, Kind::Map(all) if all.len() == block.more.len());
    }
    if let Some(e) = get(entries, "http3") {
        block.http3 = decode_listen_http3(d, &e.value, &block.https, &block.sockets.https);
    }
    block
}

/// Откуда у сайта без своих файлов возьмётся сертификат.
pub(super) struct CertSources<'a> {
    /// У `tls` есть общие сертификаты. Есть ли среди них нужное имя, видно только при запуске, когда файлы
    /// прочитаны.
    pub(super) shared: bool,
    pub(super) tls: Option<&'a GlobalTls>,
    pub(super) acme: &'a [NamedAcme],
}

impl CertSources<'_> {
    /// Нужен ли сайту открытый `listen.http`. (О секции, которой нет, сказано раньше.)
    pub(super) fn need_http(&self, site: &Site) -> bool {
        // (Общие сертификаты не заменят того, что выдаётся по требованию.)
        let (section, shared) = match &site.tls {
            TlsMode::Auto { section } => (section, self.shared),
            TlsMode::OnDemand { section } => (section, false),
            _ => return false,
        };
        if site.dns_provider.is_some() {
            return false;
        }
        let challenge = match self.acme.iter().find(|a| a.name == *section) {
            Some(a) => Some(a.section.challenge),
            None => self.tls.filter(|_| section == super::acme::DEFAULT).map(|t| t.acme_challenge),
        };
        !shared && challenge == Some(AcmeChallengeType::Http01)
    }
}

/// Согласует `tls` сайтов с выключенными слушателями. При `https: off` сайт без своего `tls`
/// работает по HTTP; всё, что просит недоступный порт явно, — ошибка. (Сайты `listen.more` — в `listen_more`.)
pub(super) fn match_sites(d: &mut Diags, listen: &ListenBlock, sites_entry: Option<&Entry>, sites: &mut [Site], certs: &CertSources<'_>) {
    let (http_off, https_off) = (listen.http.is_off(), listen.https.is_off());
    if https_off {
        for s in sites.iter_mut().filter(|s| s.listener.is_none() && matches!(s.tls, TlsMode::Auto { .. })) {
            s.tls = TlsMode::Off;
        }
    }
    let Some(Entry { value: Node { kind: Kind::Map(entries), .. }, .. }) = sites_entry else { return };
    let need_http: HashSet<&str> = sites.iter().filter(|s| s.listener.is_none() && certs.need_http(s)).map(|s| s.host.as_str()).collect();
    for site in entries.iter().filter(|site| split_key(&site.key).1.is_none()) {
        let Kind::Map(keys) = &site.value.kind else { continue };
        let tls = get(keys, "tls").map(|e| &e.value);
        let client_auth = get(keys, "client_auth");
        let pos = tls.map_or_else(|| client_auth.map_or(site.value.pos, |e| e.key_pos), |n| n.pos);
        let off = matches!(tls, Some(Node { kind: Kind::Scalar { text, .. }, .. }) if text == "off");
        let problem = match (http_off, https_off) {
            (true, true) => "сайт недоступен: listen.http и listen.https выключены",
            (_, true) if !off && (tls.is_some() || client_auth.is_some()) => "сайту нужен HTTPS, а listen.https выключен",
            (true, _) if off => "сайт работает только по HTTP (tls: off), а listen.http выключен",
            (true, _) if need_http.contains(site.key.to_ascii_lowercase().as_str()) => "автоматический сертификат выдаётся через HTTP, а listen.http выключен: задайте tls: {cert, key}",
            _ => continue,
        };
        d.err(pos, problem, None);
    }
}

pub(super) fn decode_listen_addr(d: &mut Diags, node: &Node) -> Option<Address> {
    let addr = typed(d, node, value::parse_address)?;
    if let Address::Name { .. } = addr {
        d.err(node.pos, "адрес listen должен быть :порт, IP:порт или unix:/путь", None);
        return None;
    }
    Some(addr)
}
