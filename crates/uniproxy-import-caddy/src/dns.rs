//! `dns <provider> ...`: who writes the TXT record of dns-01. A setting that is not known is not repeated in a
//! message: where a name is missing, the word in its place may be the token.

use std::path::Path;

use uniproxy_import_base::text::quote;

use crate::flow::Cx;
use crate::json;
use crate::secret::{self, plain};
use crate::tree::{Spot, Stmt, Word};

/// The value of `dns_provider`. `None`: an error, which has been told.
pub fn provider(cx: &mut Cx<'_>, stmt: &Stmt) -> Option<String> {
    let found = by_name(cx, stmt);
    cx.options.dns_is_wrong |= found.is_none();
    found
}

fn by_name(cx: &mut Cx<'_>, stmt: &Stmt) -> Option<String> {
    let spot = &stmt.spot;
    let Some((name, args)) = stmt.words.get(1..).and_then(<[Word]>::split_first) else {
        // The common one, which has to have a name.
        let common = cx.options.dns.clone().filter(|common| common.words.len() > 1);
        let Some(common) = common else {
            spot.error(cx.diags, format!("{}: не сказано, какой провайдер DNS, и глобальной настройки dns нет", stmt.name()));
            return None;
        };
        cx.options.dns_is_used = true;
        return by_name(cx, &common);
    };
    match name.text.as_str() {
        "cloudflare" => cloudflare(cx, stmt, args),
        "rfc2136" => rfc2136(cx, stmt, args),
        "acmedns" => acme_dns(cx, stmt, args),
        "acmeproxy" => webhook(cx, stmt, args),
        _ => {
            spot.error(cx.diags, "dns: такого провайдера в UniProxy нет. Есть cloudflare, rfc2136, acmedns и acmeproxy; для остальных — webhook (протокол httpreq из lego), CNAME _acme-challenge на acme-dns или свой сертификат: tls <файл> <ключ>");
            None
        }
    }
}

/// The lines of the block, one value in each, and no arguments besides them.
struct Settings<'a> {
    provider: &'static str,
    all: Vec<(&'a str, &'a Word, &'a Spot)>,
    spot: &'a Spot,
}

impl<'a> Settings<'a> {
    fn of(cx: &mut Cx<'_>, stmt: &'a Stmt, args: &[Word], provider: &'static str, known: &[&str]) -> Option<Settings<'a>> {
        let mut all = Vec::new();
        for sub in stmt.body() {
            match sub.words.as_slice() {
                [_, value] if known.contains(&sub.name()) && sub.block.is_none() => all.push((sub.name(), value, &sub.spot)),
                _ => {
                    sub.spot.error(cx.diags, format!("dns {provider}: переносятся {}, с одним значением у каждого", known.join(", ")));
                    return None;
                }
            }
        }
        if !args.is_empty() {
            stmt.spot.error(cx.diags, format!("dns {provider}: лишние слова в строке, здесь нужен {}", if known.is_empty() { "конец строки" } else { "блок {…}" }));
            return None;
        }
        Some(Settings { provider, all, spot: &stmt.spot })
    }

    fn get(&self, key: &str) -> Option<(&'a Word, &'a Spot)> {
        self.all.iter().find(|(name, ..)| *name == key).map(|(_, word, spot)| (*word, *spot))
    }

    fn need(&self, cx: &mut Cx<'_>, key: &str) -> Option<(&'a Word, &'a Spot)> {
        let found = self.get(key);
        if found.is_none() {
            self.spot.error(cx.diags, format!("dns {}: нет {key}", self.provider));
        }
        found
    }

    /// A value that is no secret.
    fn plain(&self, cx: &mut Cx<'_>, key: &str) -> Option<String> {
        let (word, spot) = self.need(cx, key)?;
        plain(cx, word, &format!("dns {}: {key}", self.provider), spot)
    }
}

fn cloudflare(cx: &mut Cx<'_>, stmt: &Stmt, args: &[Word]) -> Option<String> {
    let (first, args) = match args.split_first() {
        Some((token, rest)) => (Some((token, &stmt.spot)), rest),
        None => (None, args),
    };
    let set = Settings::of(cx, stmt, args, "cloudflare", &["api_token", "zone_token"])?;
    if let Some((_, spot)) = set.get("zone_token") {
        spot.warn(cx.diags, "dns cloudflare: zone_token не переносится, UniProxy ходит с одним токеном: дайте ему право Zone / Zone / Read или допишите к token zone_id: <номер зоны>");
    }
    let (token, spot) = match first {
        Some(token) => token,
        None => set.need(cx, "api_token")?,
    };
    let token = secret::reference(cx, token, "dns cloudflare: токен", ("cloudflare", "token"), spot)?;
    Some(format!("{{cloudflare: {{token: {token}}}}}"))
}

fn rfc2136(cx: &mut Cx<'_>, stmt: &Stmt, args: &[Word]) -> Option<String> {
    let set = Settings::of(cx, stmt, args, "rfc2136", &["server", "key_name", "key_alg", "key"])?;
    let server = set.plain(cx, "server")?;
    if server.parse::<std::net::SocketAddr>().is_err() && server.parse::<std::net::IpAddr>().is_err() {
        set.need(cx, "server")?.1.error(cx.diags, "dns rfc2136: server: UniProxy нужен IP-адрес сервера имён, с портом или без него, а не имя");
        return None;
    }
    let mut keys = vec![format!("server: {}", quote(&server)), format!("key: {}", quote(&set.plain(cx, "key_name")?))];
    if let Some((_, spot)) = set.get("key_alg") {
        let name = set.plain(cx, "key_alg")?.trim_end_matches('.').to_ascii_lowercase();
        if !["hmac-sha256", "hmac-sha384", "hmac-sha512"].contains(&name.as_str()) {
            spot.error(cx.diags, "dns rfc2136: key_alg: UniProxy подписывает обновления hmac-sha256, hmac-sha384 и hmac-sha512. Для другого вида заведите на сервере имён новый ключ");
            return None;
        }
        keys.push(format!("algorithm: {name}"));
    }
    let (key, spot) = set.need(cx, "key")?;
    keys.push(format!("secret: {}", secret::reference(cx, key, "dns rfc2136: ключ", ("tsig", "secret"), spot)?));
    Some(format!("{{rfc2136: {{{}}}}}", keys.join(", ")))
}

fn acme_dns(cx: &mut Cx<'_>, stmt: &Stmt, args: &[Word]) -> Option<String> {
    let spot = &stmt.spot;
    // `acmedns <file>`, or the same in the block.
    let in_block = match stmt.body() {
        [only] if only.name() == "config_file_path" && only.block.is_none() => only.words.get(1..).unwrap_or_default(),
        _ => &[],
    };
    if let ([file], []) | ([], [file]) = (args, in_block) {
        // The file is the one that UniProxy reads too, but it wants to hear where the server is.
        let path = plain(cx, file, "dns acmedns: файл", spot)?;
        let Ok(text) = cx.place.read(Path::new(&path)) else {
            spot.error(cx.diags, format!("dns acmedns: адрес сервера написан в файле {path}, а здесь он не читается. Импортируйте там, где он есть"));
            return None;
        };
        let mut urls = json::texts_of(&text, "server_url").unwrap_or_default();
        urls.dedup();
        let [url] = urls.as_slice() else {
            spot.error(cx.diags, format!("dns acmedns: в файле {path} нужен server_url, один на все записи"));
            return None;
        };
        return Some(format!("{{acme_dns: {{url: {}, accounts: {}}}}}", quote(url.trim_end_matches('/')), quote(&format!("file:{path}"))));
    }
    let set = Settings::of(cx, stmt, args, "acmedns", &["username", "password", "subdomain", "fulldomain", "server_url"])?;
    let url = set.plain(cx, "server_url")?;
    let mut account = String::new();
    for key in ["username", "password", "subdomain"] {
        let word = set.need(cx, key)?.0;
        let names: Vec<&str> = word.env.names.iter().chain(&word.env.missing).map(|name| &**name).collect();
        // (Only to know it again: nobody is shown this.)
        account.push_str(&format!("{}\n{}\n", word.text, names.join(",")));
    }
    let (file, is_new) = cx.secrets.file(("acme-dns", "json"), &account);
    if is_new {
        spot.warn(cx.diags, format!("dns acmedns: учётную запись UniProxy читает только из файла, в YAML записано file:{file}. Создайте его рядом с uniproxy.yaml с правами 0600: {{\"*\": {{\"username\": \"…\", \"password\": \"…\", \"subdomain\": \"…\"}}}}, со значениями из этого блока: без него UniProxy не запустится"));
    }
    Some(format!("{{acme_dns: {{url: {}, accounts: {}}}}}", quote(url.trim_end_matches('/')), quote(&format!("file:{file}"))))
}

/// acmeproxy speaks what `webhook` does: `httpreq` of lego.
fn webhook(cx: &mut Cx<'_>, stmt: &Stmt, args: &[Word]) -> Option<String> {
    let (inline, args) = args.split_first().unzip();
    let set = Settings::of(cx, stmt, args.unwrap_or_default(), "acmeproxy", &["endpoint", "username", "password"])?;
    let endpoint = match inline {
        Some(url) => plain(cx, url, "dns acmeproxy: адрес", &stmt.spot)?,
        None => set.plain(cx, "endpoint")?,
    };
    let mut keys = vec![format!("url: {}", quote(endpoint.trim_end_matches('/')))];
    if set.get("username").is_some() || set.get("password").is_some() {
        keys.push(format!("user: {}", quote(&set.plain(cx, "username")?)));
        let (password, spot) = set.need(cx, "password")?;
        keys.push(format!("password: {}", secret::reference(cx, password, "dns acmeproxy: пароль", ("webhook", "password"), spot)?));
    }
    Some(format!("{{webhook: {{{}}}}}", keys.join(", ")))
}
