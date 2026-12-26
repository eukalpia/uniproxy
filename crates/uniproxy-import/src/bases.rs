//! Directories that relative file paths start from: `crt-base`, `ca-base`, `key-base` and
//! `default-path origin` (configuration.txt 3.x). UniProxy resolves a relative path from the
//! directory of its own configuration file; a base given in haproxy.cfg is put in front of the
//! relative paths here, when the output is written.

use crate::interp::{Ctx, GlobalOpts, Proxy};
use crate::lexer::Word;

/// The base of each kind of file. `None`: the paths stay as they are.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Bases {
    pub crt: Option<String>,
    pub ca: Option<String>,
    pub key: Option<String>,
}

/// `crt-base`, `ca-base` and `key-base` as given; `default-path origin` for those not set.
pub fn of(g: &GlobalOpts) -> Bases {
    let origin = g.origin.as_ref().map(|(d, _)| d.clone());
    let pick = |own: &Option<(String, usize)>| own.as_ref().map(|(d, _)| d.clone()).or_else(|| origin.clone());
    Bases { crt: pick(&g.crt_base), ca: pick(&g.ca_base), key: pick(&g.key_base) }
}

/// `dir/file` for a relative `file`; an absolute one, a special `@...` reference (such as
/// `@system-ca`), or no base, is returned as it is.
pub fn join(base: Option<&str>, file: &str) -> String {
    match base {
        Some(dir) if !file.starts_with('/') && !file.starts_with('@') => {
            if dir.ends_with('/') {
                format!("{dir}{file}")
            } else {
                format!("{dir}/{file}")
            }
        }
        _ => file.to_string(),
    }
}

/// Puts `ca-base` in front of the relative CA and CRL files of the binds and servers.
pub fn apply_ca(proxies: &mut [Proxy], globals: &GlobalOpts) {
    let Some(base) = of(globals).ca else { return };
    let files = proxies.iter_mut().flat_map(|p| {
        let binds = p
            .binds
            .iter_mut()
            .flat_map(|b| [&mut b.extra.ca_file, &mut b.extra.crl_file, &mut b.extra.ca_verify])
            .flatten()
            .map(|(path, _)| path);
        let servers = p.servers.iter_mut().flat_map(|s| [&mut s.params.ca_file, &mut s.params.tls.crl]).flatten();
        binds.chain(servers)
    });
    for file in files {
        *file = join(Some(&base), file);
    }
}

/// `ca-base DIR`, `key-base DIR`, `default-path {current|config|parent|origin DIR}`.
pub fn global(g: &mut GlobalOpts, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) -> bool {
    match kw {
        "ca-base" | "key-base" => {
            let [dir] = args else {
                cx.diags.error(line, format!("{kw}: нужен один каталог"));
                return true;
            };
            let slot = if kw == "ca-base" { &mut g.ca_base } else { &mut g.key_base };
            if slot.is_some() {
                cx.diags.error(line, format!("{kw} задан дважды"));
            } else {
                *slot = Some((dir.text.clone(), line));
            }
        }
        "default-path" => match args {
            [w] if w.is("config") => {}
            // HAProxy takes them from the directory it was started in; UniProxy from its config's.
            [w] if w.is("current") => cx.diags.warn(
                line,
                "default-path current не переносится: относительные пути берутся от каталога конфига UniProxy, как у config",
            ),
            [w] if w.is("parent") => cx.diags.warn(
                line,
                "default-path parent не переносится: UniProxy берёт относительные пути от каталога своего конфига",
            ),
            [w, dir] if w.is("origin") => g.origin = Some((dir.text.clone(), line)),
            _ => cx.diags.error(line, "default-path: current, config, parent или origin DIR"),
        },
        _ => return false,
    }
    true
}
