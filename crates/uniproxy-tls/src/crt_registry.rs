//! The crt-list lines of the listeners (HTTPS and TCP), kept with the certificate book. A line names a
//! file of the book, so a commit of that file (`commit ssl cert`) changes the line too: the list that
//! a listener's handshakes read is built from the book before the commit changes anything, and
//! replaced after it. Each listener has its own lines, store and `strict-sni`; a file that several
//! listeners use is changed in all of them, or in none.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::book::CertBook;
use crate::cert::{Certified, ReloadableCerts};
use crate::crt_control::SniRow;
use crate::crt_line::Filter;
use crate::crt_list::{ClientCert, CrtList, LineCert};
use crate::crt_resolver::CrtShared;
use crate::error::Error;
use crate::served::{ServedCerts, Staple, State};

/// One line of a crt-list, as a listener has it.
#[derive(Clone)]
pub struct LineInput {
    /// The crt-list file that holds the line, as the configuration names it.
    pub file: String,
    /// The line number in that file; a runtime line takes the next one.
    pub number: usize,
    /// The line as the file has it (or as it was added), for `show ssl crt-list`.
    pub text: String,
    /// The certificate file of the book that the line names.
    pub cert_name: String,
    pub filters: Vec<Filter>,
    pub client: ClientCert,
    /// The configuration group of the line; 0 is the listener's own.
    pub group: usize,
}

/// The lines of one listener.
pub(crate) struct Listener {
    /// Names the listener in `show ssl sni`: `https` or `tcp <address>`.
    place: String,
    /// What the handshakes of the listener read.
    shared: Arc<CrtShared>,
    store: Arc<ReloadableCerts>,
    strict: bool,
    /// The crt-list files of the configuration, in order.
    files: Vec<String>,
    rows: Vec<LineInput>,
}

/// The lines of every listener that has some, in the order they were installed.
#[derive(Default)]
pub(crate) struct CrtState {
    lists: Vec<Listener>,
}

/// The list for `rows`, from the certificates of the book. `over`: the certificate that a
/// transaction is about to give a file, in place of the file's own.
fn build(book: &CertBook, store: &Arc<ReloadableCerts>, strict: bool, rows: &[LineInput], over: Option<(&str, &Arc<Certified>)>) -> Result<CrtList, String> {
    let mut lines = Vec::with_capacity(rows.len());
    for r in rows {
        let cert = match over {
            Some((name, cert)) if name == r.cert_name => cert.clone(),
            _ => book.cert_of(&r.cert_name).ok_or_else(|| format!("certificate '{}' has no certificate", r.cert_name))?,
        };
        lines.push(LineCert { certified: (*cert).clone(), file: r.cert_name.as_str().into(), filters: r.filters.clone(), client: r.client, group: r.group });
    }
    Ok(CrtList::from_lines(lines, store.clone(), strict))
}

/// Which lines of every listener use which file, for the book's status and for `del ssl cert`.
fn sync_users(state: &mut State) {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for l in &state.crt.lists {
        for r in &l.rows {
            map.entry(r.cert_name.clone()).or_default().push(format!("{}:{}", r.file, r.number));
        }
    }
    state.book.set_users(map);
}

fn kind_of(c: &Certified) -> &'static str {
    use rustls::SignatureAlgorithm::*;
    match c.key.key.algorithm() {
        RSA => "rsa",
        ECDSA => "ecdsa",
        ED25519 => "ed25519",
        _ => "other",
    }
}

/// The rows of `file` that `spec` names (`<certfile>` or `<certfile>:<line>`), by their index, in the
/// texts of HAProxy (`ssl_crtlist.c`).
fn hits_of(lis: &Listener, file: &str, spec: &str) -> Result<Vec<usize>, String> {
    let (cert, number) = match spec.rsplit_once(':') {
        Some((cert, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => (cert, n.parse::<usize>().ok()),
        Some(_) => return Err(format!("wrong line number after colons in '{spec}'!\n")),
        None => (spec, None),
    };
    let same: Vec<&LineInput> = lis.rows.iter().filter(|r| r.file == file && r.cert_name == cert).collect();
    if same.is_empty() {
        return Err(format!("certificate '{cert}' can't be found in crt-list '{file}'!\n"));
    }
    let hits: Vec<usize> = lis
        .rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r.file == file && r.cert_name == cert && number.is_none_or(|n| r.number == n))
        .map(|(i, _)| i)
        .collect();
    let numbers: Vec<String> = same.iter().map(|r| r.number.to_string()).collect();
    match (number, hits.len()) {
        (_, 1) => Ok(hits),
        (None, _) => Err(format!(
            "found the certificate '{cert}' in several entries, please specify a line number preceded by colons ({})!\n",
            numbers.join(", ")
        )),
        (Some(_), _) => Err(format!(
            "found a certificate '{cert}' but the line number is incorrect, please specify a correct line number preceded by colons ({})!\n",
            numbers.join(", ")
        )),
    }
}

/// Whether row `index` of a listener is one of its default lines (`*`, or the first line when no
/// line has one).
fn row_is_default(lis: &Listener, index: usize) -> bool {
    let star = |r: &LineInput| r.filters.iter().any(|f| f.name == "*" && !f.negated);
    if lis.rows.iter().any(star) { star(&lis.rows[index]) } else { index == 0 }
}

/// The rows that `del` removes, or the reason it may not: the certificate names no line, or it is
/// the default of the listener and the listener is not strict (HAProxy keeps that certificate).
fn plan_del(lis: &Listener, file: &str, spec: &str) -> Result<Vec<usize>, String> {
    let hits = hits_of(lis, file, spec)?;
    if !lis.strict && hits.iter().any(|&i| row_is_default(lis, i)) {
        let cert = &lis.rows[hits[0]].cert_name;
        let at: Vec<String> = hits.iter().map(|&i| format!("\t- {}/{}:{}\n", lis.place, file, lis.rows[i].number)).collect();
        return Err(format!(
            "certificate '{cert}' cannot be deleted, it is used as default certificate by the following frontends:\n{}",
            at.concat()
        ));
    }
    Ok(hits)
}

impl ServedCerts {
    /// Starts the lines of a listener: its name (`place`), the files of the configuration, the lines
    /// (their certificates must be in the book, see [`crt_register`](Self::crt_register)), and the
    /// store of the listener. Returns the listener's number and the list its handshakes read.
    pub fn crt_install(
        &self,
        place: &str,
        files: Vec<String>,
        rows: Vec<LineInput>,
        store: Arc<ReloadableCerts>,
        strict: bool,
    ) -> Result<(usize, Arc<CrtShared>), String> {
        let mut state = self.state();
        let list = build(&state.book, &store, strict, &rows, None)?;
        let shared = CrtShared::new(list);
        state.crt.lists.push(Listener { place: place.to_string(), shared: shared.clone(), store, strict, files, rows });
        sync_users(&mut state);
        Ok((state.crt.lists.len() - 1, shared))
    }

    /// Makes the file `name` of a line from PEM, unless the book has a file of that name.
    /// `Ok(false)`: the book had one.
    pub fn crt_register(&self, name: &str, cert: &[u8], key: &[u8]) -> Result<bool, Error> {
        self.crt_register_with(name, cert, key, Staple::default(), 0)
    }

    /// As [`crt_register`](Self::crt_register), with what the line says of the OCSP of its certificate.
    pub fn crt_register_with(&self, name: &str, cert: &[u8], key: &[u8], staple: Staple<'_>, now: i64) -> Result<bool, Error> {
        let certified = staple.on(cert, key, &[], now)?;
        Ok(self.state().book.register_line(name, certified))
    }

    /// Whether the book has a certificate under `name`.
    pub fn crt_has_cert(&self, name: &str) -> bool {
        self.state().book.cert_of(name).is_some()
    }

    /// The crt-list files of listener `l`.
    pub fn crt_files(&self, l: usize) -> Vec<String> {
        self.state().crt.lists.get(l).map(|x| x.files.clone()).unwrap_or_default()
    }

    /// The number a new line of `file` takes in listener `l`.
    pub fn crt_next_number(&self, l: usize, file: &str) -> usize {
        self.state().crt.lists.get(l).map_or(1, |x| x.rows.iter().filter(|r| r.file == file).map(|r| r.number).max().unwrap_or(0) + 1)
    }

    /// Adds a line to listener `l`, numbered after the lines of its file, and returns the number.
    /// `check` sees the new list before anything changes; `prepare` runs once the list is built and
    /// before it replaces the old one: it is where the line's configuration group is made. A failure
    /// in any of them changes nothing.
    pub fn crt_add(
        &self,
        l: usize,
        mut line: LineInput,
        check: impl FnOnce(&CrtList) -> Result<(), String>,
        prepare: impl FnOnce() -> Result<(), String>,
    ) -> Result<usize, String> {
        let _changes = self.changes.lock().unwrap_or_else(|p| p.into_inner());
        let (number, rows, list) = {
            let state = self.state();
            let lis = state.crt.lists.get(l).ok_or("no such crt-list listener")?;
            let number = lis.rows.iter().filter(|r| r.file == line.file).map(|r| r.number).max().unwrap_or(0) + 1;
            line.number = number;
            let mut rows = lis.rows.clone();
            rows.push(line);
            let list = build(&state.book, &lis.store, lis.strict, &rows, None)?;
            (number, rows, list)
        };
        check(&list)?;
        // `prepare` builds a configuration, which takes the state: it runs without the state held.
        prepare()?;
        let mut state = self.state();
        let lis = &mut state.crt.lists[l];
        lis.shared.replace(list);
        lis.rows = rows;
        sync_users(&mut state);
        Ok(number)
    }

    /// Whether `del ssl crt-list` of `spec` in `file` would succeed on listener `l`; nothing changes.
    pub fn crt_del_check(&self, l: usize, file: &str, spec: &str) -> Result<(), String> {
        let state = self.state();
        let lis = state.crt.lists.get(l).ok_or("no such crt-list listener")?;
        plan_del(lis, file, spec).map(|_| ())
    }

    /// `del ssl crt-list <file> <certfile[:line]>` on listener `l`: removes the lines of a certificate
    /// in a file. With several such lines, a line number is needed.
    pub fn crt_del(&self, l: usize, file: &str, spec: &str) -> Result<String, String> {
        let _changes = self.changes.lock().unwrap_or_else(|p| p.into_inner());
        let mut state = self.state();
        let lis = state.crt.lists.get(l).ok_or("no such crt-list listener")?;
        let hits = plan_del(lis, file, spec)?;
        let rows: Vec<LineInput> = lis.rows.iter().enumerate().filter(|(i, _)| !hits.contains(i)).map(|(_, r)| r.clone()).collect();
        let list = build(&state.book, &lis.store, lis.strict, &rows, None)?;
        let lis = &mut state.crt.lists[l];
        lis.shared.replace(list);
        lis.rows = rows;
        sync_users(&mut state);
        Ok(format!("Entry '{spec}' deleted in crtlist '{file}'!\n"))
    }

    /// The lines of `file` in listener `l`, as `show ssl crt-list` prints them. With `numbered`, the
    /// certificate of each line is followed by `:<line number>`. `None`: no such file there.
    pub fn crt_lines(&self, l: usize, file: &str, numbered: bool) -> Option<Vec<String>> {
        let state = self.state();
        let lis = state.crt.lists.get(l)?;
        if !lis.files.iter().any(|f| f == file) {
            return None;
        }
        Some(
            lis.rows
                .iter()
                .filter(|r| r.file == file)
                .map(|r| match (numbered, r.text.split_once(char::is_whitespace)) {
                    (false, _) => r.text.clone(),
                    (true, Some((cert, rest))) => format!("{cert}:{} {rest}", r.number),
                    (true, None) => format!("{}:{}", r.text, r.number),
                })
                .collect(),
        )
    }

    /// The crt-list lines that use the file `name`, as `<list>:<line>`.
    pub fn crt_users(&self, name: &str) -> Vec<String> {
        self.state().book.users_of(name)
    }

    /// Every name that the lines of listener `l` give, for `show ssl sni`.
    pub fn crt_sni(&self, l: usize) -> Vec<SniRow> {
        let state = self.state();
        let Some(lis) = state.crt.lists.get(l) else { return Vec::new() };
        let mut out = Vec::new();
        for r in &lis.rows {
            let Some(cert) = state.book.cert_of(&r.cert_name) else { continue };
            let info = crate::info::describe(&cert.key.cert[0]);
            let place = format!("{}/{}:{}", lis.place, r.file, r.number);
            let negative: Vec<&str> = r.filters.iter().filter(|f| f.negated).map(|f| f.name.as_str()).collect();
            let negative = negative.join(" ");
            let row = |sni: String, negative: String| SniRow {
                place: place.clone(),
                sni,
                negative,
                kind: kind_of(&cert),
                filename: r.cert_name.clone(),
                not_after: info.not_after.clone(),
                not_before: info.not_before.clone(),
            };
            if r.filters.is_empty() {
                out.extend(cert.names.iter().map(|name| row(name.clone(), String::new())));
            } else {
                out.extend(r.filters.iter().filter(|f| !f.negated).map(|f| row(f.name.clone(), negative.clone())));
            }
        }
        out
    }

    /// The lists for a commit of `name`, built before the commit changes anything: a commit that
    /// cannot be built for some listener is refused. Empty: no line uses the file.
    pub(crate) fn crt_preview(state: &State, name: &str) -> Result<Vec<(usize, CrtList)>, String> {
        let Some(cert) = state.book.pending(name) else { return Ok(Vec::new()) };
        Self::crt_lists_with(state, name, &cert)
    }

    /// The lists of the lines that use `name`, as they would be with `cert` for the file.
    pub(crate) fn crt_lists_with(state: &State, name: &str, cert: &Arc<Certified>) -> Result<Vec<(usize, CrtList)>, String> {
        let mut out = Vec::new();
        for (l, lis) in state.crt.lists.iter().enumerate() {
            if lis.rows.iter().any(|r| r.cert_name == name) {
                out.push((l, build(&state.book, &lis.store, lis.strict, &lis.rows, Some((name, cert)))?));
            }
        }
        Ok(out)
    }

    /// Replaces the lists after a commit of a file that lines use.
    pub(crate) fn crt_publish(state: &State, lists: Vec<(usize, CrtList)>) {
        for (l, list) in lists {
            state.crt.lists[l].shared.replace(list);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::CertStore;
    use crate::crt_line::Filter;
    use crate::crt_resolver::CrtResolver;
    use crate::params::TlsParams;
    use rustls::pki_types::{CertificateDer, ServerName};

    /// A self-signed certificate for `name`: its PEM chain with the key, and its DER.
    fn cert(name: &str) -> (String, Vec<u8>) {
        let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("cert");
        (format!("{}{}", ck.cert.pem(), ck.signing_key.serialize_pem()), ck.cert.der().to_vec())
    }

    /// A line of the list `file` for the certificate `cert_name`, with its SNI filters.
    fn line(file: &str, number: usize, cert_name: &str, filters: &[&str]) -> LineInput {
        let filters: Vec<Filter> = filters
            .iter()
            .map(|f| match f.strip_prefix('!') {
                Some(rest) => Filter { name: rest.to_string(), negated: true },
                None => Filter { name: f.to_string(), negated: false },
            })
            .collect();
        let text = std::iter::once(cert_name.to_string())
            .chain(filters.iter().map(|f| if f.negated { format!("!{}", f.name) } else { f.name.clone() }))
            .collect::<Vec<_>>()
            .join(" ");
        LineInput { file: file.into(), number, text, cert_name: cert_name.into(), filters, client: ClientCert::Never, group: 0 }
    }

    /// The certificate that a client gets for `name` in an in-memory handshake; `roots` are the
    /// certificates that the client trusts (each one is its own root).
    fn presented(cfg: Arc<rustls::ServerConfig>, name: &str, roots: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        presented_with_sni(cfg, Some(name), roots)
    }

    /// As [`presented`]; `None`: the client sends no name at all.
    fn presented_with_sni(cfg: Arc<rustls::ServerConfig>, name: Option<&str>, roots: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        let mut store = rustls::RootCertStore::empty();
        for der in roots {
            store.add(CertificateDer::from(der.clone())).map_err(|e| e.to_string())?;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let ccfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(store)
            .with_no_client_auth();
        let mut ccfg = ccfg;
        ccfg.enable_sni = name.is_some();
        let server_name = ServerName::try_from(name.unwrap_or("a.test").to_string()).map_err(|e| e.to_string())?;
        let mut client = rustls::ClientConnection::new(Arc::new(ccfg), server_name).map_err(|e| e.to_string())?;
        let mut server = rustls::ServerConnection::new(cfg).map_err(|e| e.to_string())?;
        for _ in 0..16 {
            while client.wants_write() {
                let mut wire = Vec::new();
                client.write_tls(&mut wire).map_err(|e| e.to_string())?;
                server.read_tls(&mut wire.as_slice()).map_err(|e| e.to_string())?;
            }
            server.process_new_packets().map_err(|e| e.to_string())?;
            while server.wants_write() {
                let mut wire = Vec::new();
                server.write_tls(&mut wire).map_err(|e| e.to_string())?;
                client.read_tls(&mut wire.as_slice()).map_err(|e| e.to_string())?;
            }
            client.process_new_packets().map_err(|e| e.to_string())?;
            if !client.is_handshaking() {
                return client.peer_certificates().and_then(|c| c.first()).map(|c| c.as_ref().to_vec()).ok_or_else(|| "no certificate".into());
            }
        }
        Err("the handshake did not end".into())
    }

    /// A listener whose lines are `rows`, with the store of the process; its configuration reads
    /// the lines as they are at each handshake.
    fn listener(all: &ServedCerts, rows: Vec<LineInput>) -> Arc<rustls::ServerConfig> {
        listener_with(all, rows, false)
    }

    fn listener_with(all: &ServedCerts, rows: Vec<LineInput>, strict: bool) -> Arc<rustls::ServerConfig> {
        let store = Arc::new(ReloadableCerts::new(CertStore::new()));
        let (_, shared) = all.crt_install("https", vec!["list".into()], rows, store, strict).expect("install");
        let resolver = Arc::new(CrtResolver::new(shared, 0));
        crate::server_config_params(resolver, &[b"http/1.1"], &TlsParams::default(), None).expect("config")
    }

    fn register(all: &ServedCerts, name: &str, pem: &str) {
        all.crt_register(name, pem.as_bytes(), pem.as_bytes()).expect("register");
    }

    /// A commit of a file that a line names changes what the next handshakes present, for an exact
    /// name and for a wildcard; a payload whose key does not match is refused and changes nothing;
    /// `del` of a file in use is refused and the users are listed.
    #[test]
    fn a_commit_of_a_file_changes_the_lines_that_name_it() {
        let all = ServedCerts::default();
        let (c1, c1_der) = cert("c.test");
        let (w1, w1_der) = cert("*.w.test");
        register(&all, "c.pem", &c1);
        register(&all, "w.pem", &w1);
        let cfg = listener(&all, vec![line("list", 1, "c.pem", &["c.test"]), line("list", 2, "w.pem", &["*.w.test"])]);
        let mut roots = vec![c1_der.clone(), w1_der.clone()];
        assert_eq!(presented(cfg.clone(), "c.test", &roots).unwrap(), c1_der);
        assert_eq!(presented(cfg.clone(), "a.w.test", &roots).unwrap(), w1_der);

        let (c2, c2_der) = cert("c.test");
        let (w2, w2_der) = cert("*.w.test");
        roots.extend([c2_der.clone(), w2_der.clone()]);
        all.set("c.pem", &c2).unwrap();
        all.commit("c.pem").unwrap();
        all.set("w.pem", &w2).unwrap();
        all.commit("w.pem").unwrap();
        assert_eq!(presented(cfg.clone(), "c.test", &roots).unwrap(), c2_der, "the exact line serves the commit");
        assert_eq!(presented(cfg.clone(), "a.w.test", &roots).unwrap(), w2_der, "the wildcard line serves the commit");

        // The certificate of one key and the key of another: refused by `set`, nothing changes.
        let mine = rcgen::generate_simple_self_signed(vec!["c.test".to_string()]).expect("cert");
        let other = rcgen::generate_simple_self_signed(vec!["c.test".to_string()]).expect("cert");
        let mismatched = format!("{}{}", mine.cert.pem(), other.signing_key.serialize_pem());
        let refused = all.set("c.pem", &mismatched).unwrap_err();
        assert!(refused.contains("inconsistencies"), "{refused}");
        assert_eq!(presented(cfg.clone(), "c.test", &roots).unwrap(), c2_der, "nothing changed");

        let in_use = all.del("c.pem").unwrap_err();
        assert!(in_use.contains("in use"), "{in_use}");
        assert_eq!(all.crt_users("c.pem"), vec!["list:1".to_string()]);
        assert_eq!(all.show("c.pem", false).unwrap().0.as_str(), "Used");
    }

    /// `new ssl cert X`, `set`, `commit`, then `add ssl crt-list L X`: the name is served to the next
    /// handshake, from the certificate in memory, and no file of that name is on disk.
    #[test]
    fn the_documented_sequence_serves_a_new_name_from_memory() {
        let all = ServedCerts::default();
        let (c1, c1_der) = cert("c.test");
        register(&all, "c.pem", &c1);
        let cfg = listener(&all, vec![line("list", 1, "c.pem", &["c.test"])]);
        let (n, n_der) = cert("n.test");
        all.new_file("n.pem").unwrap();
        all.set("n.pem", &n).unwrap();
        all.commit("n.pem").unwrap();
        let roots = vec![c1_der, n_der.clone()];
        assert!(presented(cfg.clone(), "n.test", &roots).is_err(), "not named yet: the default line answers, for another name");
        assert_eq!(all.crt_add(0, line("list", 2, "n.pem", &[]), |_| Ok(()), || Ok(())).unwrap(), 2);
        assert_eq!(presented(cfg, "n.test", &roots).unwrap(), n_der, "the next handshake knows the name");
        assert_eq!(all.crt_users("n.pem"), vec!["list:2".to_string()]);
    }

    /// `strict-sni`: a name that no line has, and a client that sends no name, get no certificate;
    /// a known name is served. Without it, the first line is the default certificate for both.
    #[test]
    fn strict_sni_refuses_an_unknown_name_and_a_nameless_client() {
        let all = ServedCerts::default();
        let (c1, c1_der) = cert("c.test");
        register(&all, "c.pem", &c1);
        let roots = vec![c1_der.clone()];
        let strict = listener_with(&all, vec![line("list", 1, "c.pem", &["c.test"])], true);
        assert_eq!(presented(strict.clone(), "c.test", &roots).unwrap(), c1_der, "a known name is served");
        // A refused client gets no certificate at all: the error is not the name check of one.
        let no_cert = |r: Result<Vec<u8>, String>| !r.expect_err("refused").contains("not valid for name");
        assert!(no_cert(presented(strict.clone(), "x.test", &roots)), "an unknown name gets no certificate");
        assert!(no_cert(presented_with_sni(strict, None, &roots)), "a client without a name gets no certificate");

        // Not strict: the default line's certificate is shown, and the client refuses it by name.
        let lax = listener_with(&all, vec![line("list", 1, "c.pem", &["c.test"])], false);
        let shown = presented(lax.clone(), "x.test", &roots).expect_err("the name check");
        assert!(shown.contains("not valid for name"), "not strict: the default line answers: {shown}");
        assert!(presented_with_sni(lax, None, &roots).is_err_and(|e| e.contains("not valid for name")));
    }
}
