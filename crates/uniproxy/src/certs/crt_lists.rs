//! The crt-list files of a listener (`crt_lists`, HTTPS or TCP): each line names a certificate, options
//! and SNI filters. The files are read here, at start and at every reload; the lines are grouped by
//! their effective TLS options, and each group gets one configuration. `control` changes them at run
//! time (`add|del ssl crt-list`), and takes only what the process already holds.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use uniproxy_config::model::ClientAuth;
use uniproxy_rt::note;
use uniproxy_tls::{
    ClientCert, ClientSetup, CrtResolver, CrtRouter, CrtShared, LineInput, ListenerTls, ReloadableCerts, ServedCerts, SignatureScheme,
    TlsParams, TrustKind, server_config_params,
};

use super::files::Files;

mod control;

/// What a listener's lines inherit when they do not say: its ALPN, its settings, and its client
/// certificates (`client_auth` of a TCP listener; an HTTPS listener asks no one by default).
#[derive(Clone)]
pub(crate) struct Inherit {
    pub alpn: Vec<String>,
    pub params: TlsParams,
    pub client: Option<ClientAuth>,
    /// Names the listener in the errors.
    pub place: String,
    /// It is for sites, which speak HTTP and nothing else.
    pub is_http: bool,
}

impl Inherit {
    /// What a line wants that the listener cannot do. (Of the two lists of a listener, one speaks HTTP and nothing else,
    /// and in the other nobody can tell which early data does no harm when it comes twice.)
    pub(super) fn refuses(&self, tls: &uniproxy_tls::LineTls) -> Option<String> {
        let is_http = |name: &str| matches!(name, "h2" | "http/1.1" | "http/1.0");
        let foreign = tls.alpn.iter().flatten().find(|name| self.is_http && !is_http(name));
        if let Some(name) = foreign {
            return Some(format!("alpn: \"{name}\": сайты говорят только на h2 и http/1.1"));
        }
        let kept = self.params.ticket_keys.is_none() && self.params.session_cache > 0;
        match (tls.early_data, self.is_http) {
            (true, false) => Some("allow-0rtt есть только у HTTPS".into()),
            (true, true) if !kept => Some("allow-0rtt не работает вместе с tls.ticket_keys и с tls.session_cache: 0".into()),
            _ => None,
        }
    }
}

/// The effective options of a line. Two lines with equal options share a configuration.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Effective {
    early_data: bool,
    alpn: Vec<String>,
    min: uniproxy_tls::TlsVersion,
    max: uniproxy_tls::TlsVersion,
    suites: Vec<String>,
    curves: Vec<String>,
    sigalgs: Vec<SignatureScheme>,
    client_sigalgs: Vec<SignatureScheme>,
    client: ClientCert,
    ca: Option<PathBuf>,
    crl: Option<PathBuf>,
    ca_names: bool,
}

/// What a line may not say, whatever the language of the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    MinAboveMax,
    VerifyWithoutCa,
}

impl Fault {
    /// The start-up text, in Russian like the other configuration errors.
    fn russian(self) -> &'static str {
        match self {
            Fault::MinAboveMax => "ssl-min-ver больше ssl-max-ver",
            Fault::VerifyWithoutCa => "verify без CA: нужен ca-file в строке или client_auth у слушателя",
        }
    }

    /// The text of a run-time reply.
    pub(super) fn english(self) -> &'static str {
        match self {
            Fault::MinAboveMax => "ssl-min-ver is above ssl-max-ver",
            Fault::VerifyWithoutCa => "verify needs a CA: ca-file on the line, or client_auth of the listener",
        }
    }
}

/// What `load` made: the lines as the handshakes read them, and the router of their groups.
pub(crate) struct Loaded {
    pub shared: Arc<CrtShared>,
    pub router: Arc<CrtRouter>,
}

/// The refusal of option lines over HTTP/3, at start and at run time.
pub(crate) const HTTP3_OPTIONS: &str = "crt_lists с параметрами TLS в строках (alpn, verify, ca-file, ssl-min-ver, ciphers, ...) не работают с HTTP/3: уберите параметры или listen.http3";

/// What one listener gives to [`load`].
pub(crate) struct Listener<'a> {
    /// `https`, or `tcp <address>`: names the listener in `show ssl sni`.
    pub place: &'a str,
    /// The crt-list files, relative to the configuration.
    pub paths: &'a [PathBuf],
    pub files: Files<'a>,
    /// The certificate store of the listener (the lines fall back to it, see `CrtResolver`).
    pub store: Arc<ReloadableCerts>,
    pub inherit: &'a Inherit,
    /// `listen.http3` is set: lines with options are refused.
    pub http3: bool,
    pub strict: bool,
    /// The hosts of the sites with client certificates (HTTPS): no line of another group may take them.
    pub client_sites: &'a [String],
}

/// Reads the crt-list files of a listener and starts its lines. The certificates of the lines are
/// files of the process's book, so a commit of one of them reaches the lines. `None` when there are
/// no lines and the listener is not strict.
pub(crate) fn load(all: &Arc<ServedCerts>, l: &Listener<'_>) -> Result<Option<Loaded>, String> {
    if l.paths.is_empty() && !l.strict {
        return Ok(None);
    }
    let own = listener_options(l.inherit);
    let mut groups: Vec<Effective> = Vec::new();
    let mut rows = Vec::new();
    let mut names = Vec::new();
    // Two lines for one file are one certificate: their keys must agree.
    let mut keys: HashMap<String, Option<String>> = HashMap::new();
    for path in l.paths {
        let what = format!("{}: crt_lists: {}", l.inherit.place, path.display());
        let text = l.files.read(path, &what)?;
        let text = String::from_utf8(text).map_err(|_| format!("{what}: файл не в UTF-8"))?;
        let parsed = uniproxy_tls::parse_crt_list(&text)
            .map_err(|errors| errors.iter().map(|(n, m)| format!("{what}, строка {n}: {m}")).collect::<Vec<_>>().join("\n"))?;
        for (n, m) in &parsed.notes {
            note!("warning: {what}, строка {n}: {m}");
        }
        let raw: Vec<&str> = text.lines().collect();
        let file = path.display().to_string();
        names.push(file.clone());
        for line in parsed.lines {
            let at = format!("{what}, строка {}", line.number);
            if let Some(why) = l.inherit.refuses(&line.tls) {
                return Err(format!("{at}: {why}"));
            }
            let effective = effective(&line.tls, &own).map_err(|f| format!("{at}: {}", f.russian()))?;
            if l.http3 && effective != own {
                return Err(format!("{at}: {HTTP3_OPTIONS}"));
            }
            match keys.get(&line.file) {
                Some(key) if *key != line.key => {
                    return Err(format!("{at}: у сертификата {} другой key, чем в предыдущей строке", line.file));
                }
                Some(_) => {}
                None => {
                    keys.insert(line.file.clone(), line.key.clone());
                }
            }
            let group = group_of(&mut groups, &own, &effective);
            load_cert(all, l.files, &line, &at)?;
            let text = raw.get(line.number - 1).map_or(String::new(), |t| t.trim().to_string());
            rows.push(LineInput {
                file: file.clone(),
                number: line.number,
                text,
                cert_name: line.file.clone(),
                filters: line.filters,
                client: effective.client,
                group,
            });
        }
    }
    let placed: Vec<(String, usize)> = rows.iter().map(|r| (r.file.clone(), r.number)).collect();
    let (listener, shared) =
        all.crt_install(l.place, names, rows, l.store.clone(), l.strict).map_err(|e| format!("{}: crt_lists: {e}", l.inherit.place))?;
    let sites: Vec<&str> = l.client_sites.iter().map(String::as_str).collect();
    if let Some((index, site)) = shared.current().client_conflict(&sites) {
        let (file, number) = &placed[index];
        return Err(format!(
            "crt-list {file}, строка {number}: имя сайта {site} с клиентскими сертификатами не может взять строка с другими параметрами TLS"
        ));
    }
    let mut others = Vec::new();
    for (g, eff) in groups.iter().enumerate() {
        others.push(build(eff, &shared, g + 1, all, Some(l.files), l.inherit)?);
    }
    let router = Arc::new(CrtRouter::new(shared.clone(), others));
    let control = control::Control {
        all: all.clone(),
        listener,
        shared: shared.clone(),
        router: router.clone(),
        inherit: l.inherit.clone(),
        own,
        groups: Mutex::new(groups),
        http3: l.http3,
        client_sites: l.client_sites.to_vec(),
    };
    all.add_crt_control(Arc::new(control));
    Ok(Some(Loaded { shared, router }))
}

/// The certificate file of a line is in the book: read from disk when the book has no file of that
/// name. Only at start: a run-time line takes what the book has.
fn load_cert(all: &ServedCerts, files: Files<'_>, line: &uniproxy_tls::CrtListLine, at: &str) -> Result<(), String> {
    if all.crt_has_cert(&line.file) {
        return Ok(());
    }
    let pair = files.pair(Path::new(&line.file), line.key.as_deref().map(Path::new), at)?;
    all.crt_register(&line.file, &pair.cert, &pair.key).map_err(|e| format!("{at}: {e}"))?;
    if !all.crt_has_cert(&line.file) {
        return Err(format!("{at}: сертификат {} пуст (new ssl cert без set и commit)", line.file));
    }
    Ok(())
}

/// The group number of `eff`: 0 for the listener's own options; a new one is appended.
pub(super) fn group_of(groups: &mut Vec<Effective>, own: &Effective, eff: &Effective) -> usize {
    if eff == own {
        return 0;
    }
    match groups.iter().position(|g| g == eff) {
        Some(i) => i + 1,
        None => {
            groups.push(eff.clone());
            groups.len()
        }
    }
}

/// The options that the listener gives to a line that says nothing.
fn listener_options(inherit: &Inherit) -> Effective {
    let (client, ca, crl, ca_names) = match &inherit.client {
        Some(c) => (
            if c.required { ClientCert::Required } else { ClientCert::Optional },
            Some(c.ca.clone()),
            c.crl.clone(),
            c.ca_names,
        ),
        None => (ClientCert::Never, None, None, true),
    };
    Effective {
        early_data: inherit.params.early_data,
        alpn: inherit.alpn.clone(),
        min: inherit.params.min,
        max: inherit.params.max,
        suites: inherit.params.cipher_suites.clone(),
        curves: inherit.params.curves.clone(),
        sigalgs: inherit.params.sigalgs.clone(),
        client_sigalgs: inherit.params.client_sigalgs.clone(),
        client,
        ca,
        crl,
        ca_names,
    }
}

/// The options of a line, with what it inherits from `own`.
pub(super) fn effective(tls: &uniproxy_tls::LineTls, own: &Effective) -> Result<Effective, Fault> {
    let mut eff = own.clone();
    eff.early_data |= tls.early_data;
    if let Some(alpn) = &tls.alpn {
        eff.alpn = alpn.clone();
    }
    if let Some(min) = tls.min_version {
        eff.min = min;
    }
    if let Some(max) = tls.max_version {
        eff.max = max;
    }
    if eff.min > eff.max {
        return Err(Fault::MinAboveMax);
    }
    if let Some(suites) = tls.cipher_suites() {
        eff.suites = suites;
    }
    if let Some(curves) = &tls.curves {
        eff.curves = curves.clone();
    }
    if let Some(sigalgs) = &tls.sigalgs {
        eff.sigalgs = sigalgs.clone();
    }
    if let Some(sigalgs) = &tls.client_sigalgs {
        eff.client_sigalgs = sigalgs.clone();
    }
    eff.client = match tls.verify {
        uniproxy_tls::Verify::Default => own.client,
        uniproxy_tls::Verify::None => ClientCert::Never,
        uniproxy_tls::Verify::Optional => ClientCert::Optional,
        uniproxy_tls::Verify::Required => ClientCert::Required,
    };
    if let Some(ca) = &tls.ca_file {
        eff.ca = Some(PathBuf::from(ca));
    }
    if let Some(crl) = &tls.crl_file {
        eff.crl = Some(PathBuf::from(crl));
    }
    if tls.no_ca_names {
        eff.ca_names = false;
    }
    if eff.client != ClientCert::Never && eff.ca.is_none() {
        return Err(Fault::VerifyWithoutCa);
    }
    Ok(eff)
}

/// The configuration of group `g`: the lines of the group are served by [`CrtResolver`] for it. A CA
/// or CRL file is taken from the process when it has one; `files` (at start only) reads the disk.
pub(super) fn build(
    eff: &Effective,
    shared: &Arc<CrtShared>,
    g: usize,
    all: &Arc<ServedCerts>,
    files: Option<Files<'_>>,
    inherit: &Inherit,
) -> Result<ListenerTls, String> {
    let params = TlsParams {
        early_data: eff.early_data,
        min: eff.min,
        max: eff.max,
        cipher_suites: eff.suites.clone(),
        curves: eff.curves.clone(),
        sigalgs: eff.sigalgs.clone(),
        client_sigalgs: eff.client_sigalgs.clone(),
        ..inherit.params.clone()
    };
    let alpn: Vec<&[u8]> = eff.alpn.iter().map(String::as_bytes).collect();
    let resolver = Arc::new(CrtResolver::new(shared.clone(), g));
    let what = format!("{}: crt_lists: группа {g}", inherit.place);
    let err = |e: &dyn std::fmt::Display| format!("{what}: {e}");
    if eff.client == ClientCert::Never {
        return server_config_params(resolver, &alpn, &params, None).map(ListenerTls::Fixed).map_err(|e| err(&e));
    }
    let Some(ca) = &eff.ca else { return Err(err(&Fault::VerifyWithoutCa.russian())) };
    let ca_name = ca.display().to_string();
    let ca_pem = match (all.trust_pem(TrustKind::Ca, &ca_name), files) {
        (Some(pem), _) => pem.to_vec(),
        (None, Some(files)) => files.read(ca, &what)?,
        (None, None) => return Err(format!("CA file '{ca_name}' does not exist!")),
    };
    let crl = match &eff.crl {
        Some(crl) => {
            let name = crl.display().to_string();
            let pem = match (all.trust_pem(TrustKind::Crl, &name), files) {
                (Some(pem), _) => pem.to_vec(),
                (None, Some(files)) => files.read(crl, &what)?,
                (None, None) => return Err(format!("CRL file '{name}' does not exist!")),
            };
            Some((name, pem))
        }
        None => None,
    };
    let setup = ClientSetup {
        ca: (&ca_name, &ca_pem),
        crl: crl.as_ref().map(|(name, pem)| (name.as_str(), pem.as_slice())),
        required: eff.client == ClientCert::Required,
        ignored: inherit.client.as_ref().map(|c| c.ignored).unwrap_or_default(),
        ca_names: eff.ca_names,
        verify: None,
        alpn: &alpn,
        params: &params,
    };
    let live = all.client_config(resolver, setup).map_err(|e| err(&e))?;
    Ok(ListenerTls::Live(live))
}

/// The resolver of group 0, the listener's own: its lines, then the store.
pub(crate) fn own_resolver(shared: &Arc<CrtShared>) -> Arc<CrtResolver> {
    Arc::new(CrtResolver::new(shared.clone(), 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory for one test's files, removed when the test ends.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir = std::env::temp_dir().join(format!("uniproxy-crt-lists-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }

        fn write(&self, file: &str, text: &str) {
            std::fs::write(self.0.join(file), text).unwrap();
        }

        /// A self-signed certificate for `name` and its key, in one PEM text.
        fn pem(&self, name: &str) -> String {
            let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
            format!("{}{}", ck.cert.pem(), ck.signing_key.serialize_pem())
        }

        /// A self-signed certificate for `name` in the file `stem.pem`.
        fn cert(&self, stem: &str, name: &str) {
            self.write(&format!("{stem}.pem"), &self.pem(name));
        }

        /// A CA certificate file, for `ca-file`; its PEM is returned too.
        fn ca(&self, file: &str) -> String {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let pem = params.self_signed(&key).unwrap().pem();
            self.write(file, &pem);
            pem
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn inherit(alpn: &[String]) -> Inherit {
        Inherit { alpn: alpn.to_vec(), params: TlsParams::default(), client: None, place: "listen.https".into(), is_http: true }
    }

    fn alpn_of_listener() -> Vec<String> {
        vec!["h2".to_string(), "http/1.1".to_string()]
    }

    /// Loads `list` (a file `list.txt` of `dir`) as an HTTPS listener of `all`.
    fn run(all: &Arc<ServedCerts>, dir: &Dir, list: &str, sites: &[String], http3: bool, strict: bool) -> Result<Option<Loaded>, String> {
        dir.write("list.txt", list);
        let inherit = inherit(&alpn_of_listener());
        let store = Arc::new(ReloadableCerts::new(uniproxy_tls::CertStore::new()));
        load(
            all,
            &Listener {
                place: "https",
                paths: &[PathBuf::from("list.txt")],
                files: Files::of(Some(&dir.0)),
                store,
                inherit: &inherit,
                http3,
                strict,
                client_sites: sites,
            },
        )
    }

    fn fresh() -> Arc<ServedCerts> {
        Arc::new(ServedCerts::default())
    }

    /// The certificate `name` in memory, as `new ssl cert` + `set` + `commit` give it.
    fn in_memory(all: &ServedCerts, name: &str, pem: &str) {
        all.crt_register(name, pem.as_bytes(), pem.as_bytes()).unwrap();
    }

    /// The CA `name` in memory, as `new ssl ca-file` + `set` + `commit` give it.
    fn ca_in_memory(all: &ServedCerts, name: &str, pem: &str) {
        use uniproxy_tls::TrustKind;
        all.new_trust(TrustKind::Ca, name).unwrap();
        all.set_trust(TrustKind::Ca, name, pem, false).unwrap();
        all.commit_trust(TrustKind::Ca, name).unwrap();
    }

    /// Lines with the same options share one group, whatever their key.
    #[test]
    fn lines_with_the_same_options_share_one_group_whatever_their_key() {
        let dir = Dir::new("same-group");
        dir.cert("ec1", "k.test");
        dir.cert("ec2", "k.test");
        let ca = dir.ca("ca.pem");
        let _ = ca;
        let list = "ec1.pem [verify required ca-file ca.pem] k.test\nec2.pem [verify required ca-file ca.pem] k.test\n";
        let loaded = run(&fresh(), &dir, list, &[], false, false).unwrap().unwrap();
        assert_eq!(loaded.router.groups(), 1, "one group for both lines");
        assert_eq!(loaded.shared.current().choice(Some("k.test")).group, 1);
    }

    /// A line takes what it names and inherits the rest from the listener; a line whose options
    /// come out equal to the listener's own is the listener's group.
    #[test]
    fn a_line_overrides_what_it_names_and_inherits_the_rest() {
        let dir = Dir::new("inherit");
        for (stem, name) in [("plain", "p.test"), ("h1", "h.test"), ("same", "s.test"), ("max", "m.test"), ("sig", "sig.test")] {
            dir.cert(stem, name);
        }
        let list = "plain.pem p.test\n\
                    h1.pem [alpn http/1.1] h.test\n\
                    same.pem [alpn h2,http/1.1] s.test\n\
                    max.pem [ssl-max-ver TLSv1.2] m.test\n\
                    sig.pem [sigalgs ECDSA+SHA256] sig.test\n";
        let loaded = run(&fresh(), &dir, list, &[], false, false).unwrap().unwrap();
        let group = |name| loaded.shared.current().choice(Some(name)).group;
        assert_eq!(group("p.test"), 0, "nothing said: the listener's own");
        assert_eq!(group("s.test"), 0, "the same as the listener's: its group");
        assert_ne!(group("h.test"), 0);
        assert_ne!(group("m.test"), 0);
        assert_ne!(group("h.test"), group("m.test"), "different options, different groups");
        assert!(![0, group("h.test"), group("m.test")].contains(&group("sig.test")));
        assert_eq!(loaded.router.groups(), 3);
        let (_, cfg) = loaded.router.claim(Some("h.test")).expect("a group of its own");
        assert_eq!(cfg.alpn_protocols, [&b"http/1.1"[..], b"http/1.0", b"acme-tls/1"], "the line's alpn, what goes with it, and that of a challenge");
    }

    /// A mistake in a line names the file and the line.
    #[test]
    fn a_bad_line_is_an_error_with_its_file_and_line() {
        let dir = Dir::new("errors");
        dir.cert("c", "c.test");
        let e = run(&fresh(), &dir, "c.pem c.test\nc.pem [verify required] c.test\n", &[], false, false).err().unwrap();
        assert!(e.contains("list.txt, строка 2") && e.contains("ca-file"), "{e}");
        let e = run(&fresh(), &dir, "c.pem [ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.2] c.test\n", &[], false, false).err().unwrap();
        assert!(e.contains("строка 1") && e.contains("ssl-min-ver"), "{e}");
        let e = run(&fresh(), &dir, "missing.pem c.test\n", &[], false, false).err().unwrap();
        assert!(e.contains("строка 1") && e.contains("missing.pem"), "{e}");
    }

    /// Two lines for one file with different keys are an error: the second key would be ignored.
    #[test]
    fn two_lines_with_one_file_and_different_keys_are_an_error() {
        let dir = Dir::new("keys");
        dir.cert("c", "c.test");
        let e = run(&fresh(), &dir, "c.pem c.test\nc.pem [key other.key] c.test\n", &[], false, false).err().unwrap();
        assert!(e.contains("строка 2") && e.contains("key"), "{e}");
    }

    /// A line of another group may not take a name of a site with client certificates, at start.
    #[test]
    fn a_line_of_another_group_may_not_take_a_site_with_client_certificates() {
        let dir = Dir::new("sites");
        dir.cert("a", "a.test");
        dir.ca("ca.pem");
        let list = "a.pem [verify optional ca-file ca.pem] a.test\n";
        let e = run(&fresh(), &dir, list, &["a.test".to_string()], false, false).err().unwrap();
        assert!(e.contains("list.txt, строка 1") && e.contains("a.test"), "{e}");
        // A name that a plain line of the listener takes is the listener's: the line with options may
        // take the other names. A lone line with options is the default one, which takes every name.
        dir.cert("b", "b.test");
        let plain = "b.pem b.test\na.pem [verify optional ca-file ca.pem] a.test\n";
        assert!(run(&fresh(), &dir, plain, &["b.test".to_string()], false, false).is_ok());
        let e = run(&fresh(), &dir, list, &["b.test".to_string()], false, false).err().unwrap();
        assert!(e.contains("b.test"), "the default line takes b.test: {e}");
    }

    /// `add ssl crt-list` takes what the process holds, returns the line number, and a refused line
    /// changes nothing.
    #[test]
    fn runtime_lines_are_added_shown_and_deleted_and_a_refused_one_changes_nothing() {
        let dir = Dir::new("runtime");
        dir.cert("a", "a.test");
        let all = fresh();
        let loaded = run(&all, &dir, "a.pem a.test\n", &[], false, false).unwrap().unwrap();
        let control = all.crt_controls().into_iter().next().expect("the lines are registered");
        let group = |name: &str| loaded.shared.current().choice(Some(name)).group;
        assert_eq!(control.files(), ["list.txt"]);
        assert_eq!(control.lines("list.txt", true), Some(vec!["a.pem:1 a.test".to_string()]));

        let b_pem = dir.pem("b.test");
        in_memory(&all, "b.pem", &b_pem);
        let ca = dir.ca("ca.pem");
        ca_in_memory(&all, "ca.pem", &ca);
        assert_eq!(control.add("list.txt", "b.pem [verify required ca-file ca.pem] b.test"), Ok(2), "the number it took");
        assert_eq!(group("b.test"), 1, "the next handshake knows the name");
        assert!(loaded.router.claim(Some("b.test")).is_some());
        let row = control.sni().into_iter().find(|r| r.sni == "b.test").expect("a row for the name");
        assert_eq!((row.place.as_str(), row.filename.as_str(), row.kind), ("https/list.txt:2", "b.pem", "ecdsa"));

        let refused = control.add("list.txt", "c.pem [verify optional ca-file nope.pem] c.test").unwrap_err();
        assert_eq!(refused, "certificate 'c.pem' does not exist!", "a certificate of the process only");
        assert_eq!(control.lines("list.txt", false).unwrap().len(), 2, "a refused line changes nothing");
        assert_eq!(group("c.test"), 0);
        assert!(control.add("nope.txt", "c.pem c.test").is_err(), "only the files of the configuration");
    }

    /// `add` reads nothing from the disk: a file that is only on the disk is not a certificate, and a
    /// CA that is only on the disk is not a CA.
    #[test]
    fn add_takes_no_file_from_the_disk() {
        let dir = Dir::new("no-disk");
        dir.cert("a", "a.test");
        dir.cert("probe", "probe.test");
        dir.ca("ca.pem");
        let all = fresh();
        let _ = run(&all, &dir, "a.pem a.test\n", &[], false, false).unwrap().unwrap();
        let control = all.crt_controls().into_iter().next().unwrap();
        assert_eq!(control.add("list.txt", "probe.pem probe.test").unwrap_err(), "certificate 'probe.pem' does not exist!");
        assert_eq!(
            control.add("list.txt", "a.pem [verify optional ca-file ca.pem] a.test").unwrap_err(),
            "CA file 'ca.pem' does not exist!"
        );
        assert!(control.add("list.txt", "a.pem [key a.pem] a.test").unwrap_err().starts_with("'key' is not supported"));
    }

    /// `del` of the default line of a listener that is not strict is refused, as in HAProxy; a strict
    /// listener has no default line to keep.
    #[test]
    fn deleting_the_default_line_is_refused_unless_strict() {
        let dir = Dir::new("default");
        dir.cert("a", "a.test");
        dir.cert("b", "b.test");
        let all = fresh();
        let _ = run(&all, &dir, "a.pem a.test\nb.pem b.test\n", &[], false, false).unwrap().unwrap();
        let control = all.crt_controls().into_iter().next().unwrap();
        let refused = control.del("list.txt", "a.pem").unwrap_err();
        assert!(refused.contains("used as default certificate"), "{refused}");
        assert_eq!(control.del("list.txt", "b.pem").unwrap(), "Entry 'b.pem' deleted in crtlist 'list.txt'!\n");

        let dir = Dir::new("default-strict");
        dir.cert("a", "a.test");
        dir.cert("b", "b.test");
        let all = fresh();
        let _ = run(&all, &dir, "a.pem a.test\nb.pem b.test\n", &[], false, true).unwrap().unwrap();
        let control = all.crt_controls().into_iter().next().unwrap();
        assert!(control.del("list.txt", "a.pem").is_ok(), "strict: no default line to keep");
    }

    /// The certificate of a line can be given a new one by a commit, and the line's group keeps the
    /// rest: the rule in the registry; here only the program's loader is checked to register it.
    #[test]
    fn a_certificate_of_a_line_is_registered_in_the_book_once() {
        let dir = Dir::new("book");
        dir.cert("a", "a.test");
        let all = fresh();
        let _ = run(&all, &dir, "a.pem a.test\n", &[], false, false).unwrap().unwrap();
        assert!(all.crt_has_cert("a.pem"));
        assert_eq!(all.crt_users("a.pem"), vec!["list.txt:1".to_string()]);
    }

    /// A line of a listener for sites names what they speak; that of a TCP listener names anything.
    #[test]
    fn a_line_with_a_protocol_that_the_sites_do_not_speak_is_refused() {
        let dir = Dir::new("alpn");
        dir.cert("a", "a.test");
        let all = Arc::new(ServedCerts::default());
        let e = run(&all, &dir, "a.pem [alpn imap] a.test\n", &[], false, false).err().expect("a site speaks no IMAP");
        assert!(e.contains("строка 1") && e.contains("imap"), "{e}");
        let tcp = Inherit { is_http: false, ..inherit(&["imap".to_string()]) };
        let line = |list: &str| uniproxy_tls::parse_crt_list(list).unwrap().lines.remove(0).tls;
        assert_eq!(tcp.refuses(&line("a.pem [alpn pop3]\n")), None);
        assert_eq!(inherit(&[]).refuses(&line("a.pem [alpn h2,http/1.0]\n")), None);
    }

    /// Early data comes with a session that the process keeps, and only where a repetition can be told from what it does.
    #[test]
    fn a_line_may_take_early_data_where_that_does_no_harm() {
        let dir = Dir::new("early");
        dir.cert("a", "a.test");
        dir.cert("b", "b.test");
        let loaded = run(&fresh(), &dir, "a.pem [allow-0rtt] a.test\nb.pem b.test\n", &[], false, false).unwrap().unwrap();
        let (_, cfg) = loaded.router.claim(Some("a.test")).expect("a group of its own");
        assert!(cfg.max_early_data_size > 0 && !cfg.ticketer.enabled());
        assert_eq!(loaded.shared.current().choice(Some("b.test")).group, 0);
        let tls = uniproxy_tls::parse_crt_list("a.pem [allow-0rtt]\n").unwrap().lines.remove(0).tls;
        assert!(inherit(&[]).refuses(&tls).is_none());
        let of = |change: fn(&mut Inherit)| {
            let mut inherit = inherit(&[]);
            change(&mut inherit);
            inherit.refuses(&tls).unwrap_or_default()
        };
        assert!(of(|i| i.is_http = false).contains("HTTPS"));
        assert!(of(|i| i.params.session_cache = 0).contains("session_cache"));
    }

    /// With `listen.http3`, a line with TLS options is refused at start and at run time with the same
    /// message; a line without options is accepted.
    #[test]
    fn a_line_with_options_is_refused_over_http3_at_start_and_at_run_time() {
        let dir = Dir::new("http3");
        dir.cert("c", "c.test");
        dir.cert("d", "d.test");
        dir.ca("ca.pem");
        let at_start = run(&fresh(), &dir, "d.pem [alpn http/1.1] d.test\n", &[], true, false).err().expect("refused at start");
        assert!(at_start.contains(HTTP3_OPTIONS), "{at_start}");

        let all = fresh();
        let _ = run(&all, &dir, "c.pem c.test\n", &[], true, false).unwrap().unwrap();
        let control = all.crt_controls().into_iter().next().expect("registered");
        in_memory(&all, "d.pem", &dir.pem("d.test"));
        ca_in_memory(&all, "ca.pem", &dir.ca("ca2.pem"));
        let at_run = control.add("list.txt", "d.pem [verify required ca-file ca.pem] d.test").unwrap_err();
        assert_eq!(at_run, HTTP3_OPTIONS, "the same message");
        assert_eq!(control.lines("list.txt", false).unwrap().len(), 1, "a refused line changes nothing");
        assert_eq!(control.add("list.txt", "d.pem d.test"), Ok(2), "a line without options is accepted");
    }
}
