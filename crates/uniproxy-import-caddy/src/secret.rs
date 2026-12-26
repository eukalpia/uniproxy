//! The secrets of a Caddyfile. UniProxy takes none in its configuration, so the configuration says where one is: in
//! a variable of the environment or in a file, which the operator writes. No message has the text of a secret.

use uniproxy_import_base::text::quote;

use crate::flow::Cx;
use crate::source;
use crate::tree::{Spot, Word};
use crate::values::has_placeholder;

/// Stands for `env:` until the configuration has been checked: a variable need not be set where it is imported.
const LATER: &str = "file:uniproxy-import.env.";

#[derive(Default)]
pub struct Secrets {
    /// The secrets that the Caddyfile has as they are, and the file that each is to be put in.
    files: Vec<(String, String)>,
    /// The variables that are named in the configuration.
    env: Vec<String>,
}

impl Secrets {
    /// The file for `text`, and whether nobody has heard of it yet. Another secret of its kind has another file.
    pub fn file(&mut self, (stem, end): (&str, &str), text: &str) -> (String, bool) {
        if let Some((_, name)) = self.files.iter().find(|(known, name)| known == text && name.starts_with(stem) && name.ends_with(end)) {
            return (name.clone(), false);
        }
        let of_kind = self.files.iter().filter(|(_, name)| name.starts_with(stem) && name.ends_with(end)).count();
        let name = if of_kind == 0 { format!("{stem}.{end}") } else { format!("{stem}-{}.{end}", of_kind + 1) };
        self.files.push((text.to_owned(), name.clone()));
        (name, true)
    }

    /// The configuration, which has been checked, with its variables.
    pub fn settle(&self, yaml: String) -> String {
        self.env.iter().fold(yaml, |yaml, name| yaml.replace(&quote(&format!("{LATER}{name}")), &quote(&format!("env:{name}"))))
    }
}

/// Where a secret is now.
enum Kept {
    Env(String),
    File(String),
    /// In the Caddyfile itself.
    Here,
}

fn kept(cx: &mut Cx<'_>, word: &Word, what: &str, spot: &Spot) -> Option<Kept> {
    let inside = |begin: &str| word.text.strip_prefix(begin)?.strip_suffix('}').filter(|name| !name.contains(['{', '}']));
    let from_env = word.env.names.iter().chain(&word.env.missing).next().filter(|_| word.env.whole).map(|name| name.to_string());
    if let Some(name) = from_env.or_else(|| inside("{env.").map(str::to_owned)) {
        let is_name = !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !is_name {
            spot.error(cx.diags, format!("{what}: имя переменной окружения — буквы, цифры и _"));
            return None;
        }
        return Some(Kept::Env(name));
    }
    if let Some(path) = inside("{file.").filter(|path| !path.is_empty() && !path.starts_with("uniproxy-import.env.")) {
        return Some(Kept::File(path.to_owned()));
    }
    let in_parts = !word.env.names.is_empty() || !word.env.missing.is_empty() || has_placeholder(&word.text);
    if in_parts || word.text.is_empty() {
        spot.error(cx.diags, format!("{what}: здесь нужно одно значение целиком: {{env.ИМЯ}}, {{file.ПУТЬ}} или сам секрет, без частей и других подстановок"));
        return None;
    }
    Some(Kept::Here)
}

/// A secret as the configuration names it, in quotes. `file`: how the file is called, if it needs one.
pub fn reference(cx: &mut Cx<'_>, word: &Word, what: &str, file: (&str, &str), spot: &Spot) -> Option<String> {
    Some(match kept(cx, word, what, spot)? {
        Kept::Env(name) => {
            if !cx.secrets.env.contains(&name) {
                spot.warn(cx.diags, format!("{what}: в YAML записано env:{name}. Переменная {name} нужна в окружении самого UniProxy: без неё он не запустится"));
                cx.secrets.env.push(name.clone());
            }
            quote(&format!("{LATER}{name}"))
        }
        Kept::File(path) => quote(&format!("file:{path}")),
        Kept::Here => {
            let (name, is_new) = cx.secrets.file(file, &word.text);
            if is_new {
                spot.warn(cx.diags, format!("{what}: секретов в своей конфигурации UniProxy не держит, в YAML записано file:{name}. Положите значение из этой строки в файл {name} рядом с uniproxy.yaml, одно, без кавычек, с правами 0600 (или замените на env:ИМЯ): без него UniProxy не запустится"));
            }
            quote(&format!("file:{name}"))
        }
    })
}

/// The path of a file with a secret, for what UniProxy reads from files alone.
pub fn file(cx: &mut Cx<'_>, word: &Word, what: &str, file: (&str, &str), spot: &Spot) -> Option<String> {
    let (key, from) = match kept(cx, word, what, spot)? {
        Kept::File(path) => return Some(quote(&path)),
        Kept::Env(name) => (format!("env:{name}"), format!("значение переменной {name}")),
        Kept::Here => (word.text.clone(), "значение из этой строки".to_owned()),
    };
    let (name, is_new) = cx.secrets.file(file, &key);
    if is_new {
        spot.warn(cx.diags, format!("{what}: UniProxy читает его только из файла. Положите {from} в файл {name} рядом с uniproxy.yaml, одно, без кавычек, с правами 0600"));
    }
    Some(quote(&name))
}

/// What stands next to a secret and is none: it goes into the configuration as it is.
pub fn plain(cx: &mut Cx<'_>, word: &Word, what: &str, spot: &Spot) -> Option<String> {
    if let Some(name) = word.env.missing.first() {
        spot.error(cx.diags, source::not_set(name));
        return None;
    }
    if has_placeholder(&word.text) {
        spot.error(cx.diags, format!("{what}: подстановки здесь не переносятся, нужно само значение или {{$ИМЯ}}"));
        return None;
    }
    for name in &word.env.names {
        spot.warn(cx.diags, source::copied(name));
    }
    Some(word.text.clone())
}
