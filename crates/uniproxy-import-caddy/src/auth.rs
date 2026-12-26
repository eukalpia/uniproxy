//! `basic_auth` and `forward_auth`.

use uniproxy_import_base::text::quote;

use crate::cond::{Atom, Cond, Dep};
use crate::flow::{Action, Asked, Flow, Item, RouteOut, State};
use crate::upstream::{self, Upstream};
use crate::values::{has_placeholder, short};
use crate::words::word;

impl Flow<'_, '_> {
    /// Users with hashes: a list of the configuration, and a rule that asks for one of them.
    pub fn basic_auth(&mut self, st: &mut State, item: &Item, cond: &Cond) {
        let spot = item.spot().clone();
        let texts = item.texts();
        let (kind, realm) = match texts.as_slice() {
            [] => ("bcrypt", "restricted"),
            [kind] => (*kind, "restricted"),
            [kind, realm] => (*kind, *realm),
            _ => return spot.error(self.cx.diags, "basic_auth: вид хеша и область, лишнее слово"),
        };
        if kind != "bcrypt" {
            return spot.error(self.cx.diags, format!("basic_auth {kind}: UniProxy проверяет bcrypt, но не {kind}. Сделайте хеши заново: caddy hash-password --algorithm bcrypt"));
        }
        let mut users: Vec<(String, String)> = Vec::new();
        for line in item.stmt.body() {
            let args = line.args();
            let [hash] = args.as_slice() else {
                line.spot.error(self.cx.diags, "basic_auth: имя и хеш");
                continue;
            };
            let user = line.name();
            // (A secret does not go into a message.)
            let is_bcrypt = hash.len() == 60 && ["$2a$", "$2b$", "$2y$"].iter().any(|p| hash.starts_with(p));
            if !is_bcrypt {
                line.spot.error(self.cx.diags, format!("basic_auth: у {user} не хеш bcrypt ($2a$…, 60 знаков)"));
                continue;
            }
            if user.is_empty() || user.contains(':') || has_placeholder(user) || users.iter().any(|(u, _)| u == user) {
                line.spot.error(self.cx.diags, format!("basic_auth: имя \"{user}\" не переносится или уже есть"));
                continue;
            }
            users.push((user.to_owned(), (*hash).to_owned()));
        }
        if users.is_empty() {
            // (Caddy does not start with such a list. An empty one would let nobody in here.)
            return spot.error(self.cx.diags, "basic_auth: ни одного пользователя");
        }
        let name = match self.cx.lists.iter().find(|(_, known)| *known == users) {
            Some((name, _)) => name.clone(),
            None => {
                let name = format!("users_{}", self.cx.lists.len() + 1);
                self.cx.lists.push((name.clone(), users));
                name
            }
        };
        let unknown = Cond::of(Atom::new(&format!("http_auth({name})"), [Dep::Header("authorization".into())]).not());
        let Some(cond) = self.sane(cond.and(&unknown), &spot) else { return };
        self.rule(st, format!("auth realm {}", word(if realm == "if" || realm == "unless" { "restricted" } else { realm })), cond, [], &spot);
    }

    /// A question to another service before the request goes on.
    pub fn forward_auth(&mut self, st: &mut State, item: &Item, cond: Cond) {
        let spot = item.spot().clone();
        let mut servers: Vec<Upstream> = Vec::new();
        let (mut uri, mut copied, mut renamed) = ("/".to_owned(), Vec::<String>::new(), Vec::new());
        let mut add = |flow: &mut Self, text: &str| match upstream::parse(text) {
            Ok(all) => servers.extend(all),
            Err(why) => spot.error(flow.cx.diags, why),
        };
        for text in item.texts() {
            add(self, text);
        }
        for sub in item.stmt.body() {
            let (args, spot) = (sub.args(), &sub.spot);
            match (sub.name(), args.as_slice()) {
                ("to", all) => all.iter().for_each(|text| add(self, text)),
                ("uri", [to]) if !has_placeholder(to) => uri = (*to).to_owned(),
                ("uri", _) => return spot.error(self.cx.diags, "forward_auth uri: переносится постоянный путь"),
                ("copy_headers", all) => {
                    let below = sub.body().iter().map(|s| s.name());
                    for field in all.iter().copied().chain(below) {
                        let (from, to) = field.split_once('>').unwrap_or((field, field));
                        let is_name = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
                        if !is_name(from) || !is_name(to) {
                            return spot.error(self.cx.diags, format!("copy_headers {field}: имя заголовка не переносится"));
                        }
                        if !copied.iter().any(|c| c.eq_ignore_ascii_case(from)) {
                            copied.push(from.to_owned());
                        }
                        if !from.eq_ignore_ascii_case(to) {
                            renamed.push((from.to_owned(), to.to_owned()));
                        }
                    }
                }
                ("header_up", [name, value]) => {
                    // What UniProxy says to the service by itself.
                    let inner = value.strip_prefix('{').and_then(|v| v.strip_suffix('}')).map(short);
                    let known = matches!(
                        (name.to_ascii_lowercase().as_str(), inner.as_deref()),
                        ("x-forwarded-method" | "x-original-method", Some("method")) | ("x-forwarded-uri" | "x-original-uri", Some("uri")) | ("x-forwarded-host", Some("host" | "hostport")) | ("x-forwarded-proto", Some("scheme")) | ("x-forwarded-for" | "x-real-ip", Some("remote_host" | "client_ip" | "remote")) | ("host", Some("host" | "hostport" | "upstream_hostport"))
                    );
                    if !known {
                        spot.error(self.cx.diags, format!("forward_auth: заголовок {name} для сервиса входа не переносится, UniProxy пишет X-Forwarded-Method, -Uri, -Host, -Proto и -For"));
                    }
                }
                (name, _) => spot.error(self.cx.diags, format!("forward_auth: \"{name}\" не переносится")),
            }
        }
        if servers.is_empty() {
            return spot.error(self.cx.diags, "forward_auth: нет сервера");
        }
        if !uri.starts_with('/') {
            return spot.error(self.cx.diags, "forward_auth uri: путь начинается с /");
        }
        let Some(to) = self.servers_yaml(&servers, &spot) else { return };
        let cond = self.kept(st, cond, &spot);
        // What stands before the question is done before it.
        if !st.pending.is_empty() && self.settle(st, &spot).is_none() {
            return;
        }
        let known = self.site.helpers.iter().find(|h| matches!(&h.action, Action::Keys(keys) if keys[0].1 == to)).and_then(|h| h.name.clone());
        let name = known.unwrap_or_else(|| {
            let name = self.new_name("auth");
            let keys = vec![("to", to), ("health", "off".to_owned())];
            self.site.helpers.push(RouteOut { name: Some(name.clone()), cond: Cond::always(), request: Vec::new(), response: Vec::new(), after: Vec::new(), action: Action::Keys(keys), more: Vec::new(), spot: spot.clone() });
            name
        });
        let copied: Vec<String> = copied.iter().map(|c| quote(c)).collect();
        let copied = if copied.is_empty() { String::new() } else { format!(", copy_headers: [{}]", copied.join(", ")) };
        let value = format!("{{route: {}, uri: {}{copied}}}", quote(&name), quote(&uri));
        st.asked.push((cond, Asked { value, renamed, spot }));
        st.at_site = false;
    }
}
