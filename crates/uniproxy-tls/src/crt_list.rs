//! The certificates of the crt-list lines of one listener: which line a name goes to, and which
//! TLS configuration (group) that line uses.
//!
//! The rules are HAProxy's: an exact name wins over a wildcard, whether a line or the store of the
//! listener's own certificates has it; of the lines the first one wins, and before the store; a
//! negative filter takes a name out of the wildcard of its own line. Any other name (and no SNI)
//! goes to the default: the first line with `*`, or else the listener's own default certificate, or
//! else the first line. A name of the store has the listener's own options.
//!
//! Every lookup is a hash lookup. The maps are built once, in [`CrtList::new`].

use std::collections::HashMap;
use std::sync::Arc;

use rustls::sign::CertifiedKey;
use rustls::SignatureAlgorithm;
use rustls::SignatureScheme;

use crate::cert::{Certified, ReloadableCerts, as_served, certified_from_pem};
use crate::crt_line::Filter;
use crate::error::Error;

/// Whether a handshake for a line asks the client for a certificate, and needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientCert {
    /// No client certificate is asked for.
    Never,
    /// Asked for; a client without one may still connect.
    Optional,
    /// Asked for, and a handshake without one fails.
    Required,
}

/// A line with its files read, its group of TLS options, and what it asks of clients.
#[derive(Clone)]
pub struct ListedCert {
    pub file: Arc<str>,
    /// PEM chain and PEM key.
    pub cert: Vec<u8>,
    pub key: Vec<u8>,
    /// Empty: the names of the certificate.
    pub filters: Vec<Filter>,
    pub client: ClientCert,
    /// The configuration the line uses; 0 is the listener's own.
    pub group: usize,
}

/// The line that a name goes to, as far as the connection needs to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice {
    pub group: usize,
    pub client: ClientCert,
}

struct Entry {
    certified: Certified,
    /// The file of the certificate, as the line names it.
    file: Arc<str>,
    /// Negative filters, lower case. They apply to wildcards of this line only.
    negative: Vec<String>,
    /// The names that the line takes: exact names, and `*.parent` wildcards.
    positive: Vec<String>,
    group: usize,
    client: ClientCert,
}

/// The lines of one listener and the store that the names not named here fall back to.
pub struct CrtList {
    entries: Vec<Entry>,
    /// Exact names (lower case) to the lines that name them, in order.
    exact: HashMap<String, Vec<usize>>,
    /// Wildcard parents (`x` for `*.x`) to the lines with that wildcard, in order.
    wild: HashMap<String, Vec<usize>>,
    /// Lines given to a name that nothing else names, in order.
    defaults: Vec<usize>,
    /// The default is the first line, because no line is marked `*`.
    implicit: bool,
    store: Arc<ReloadableCerts>,
    strict: bool,
}

/// A line with its certificate already checked: what [`CrtList::from_lines`] takes.
pub(crate) struct LineCert {
    pub(crate) certified: Certified,
    pub(crate) file: Arc<str>,
    pub(crate) filters: Vec<Filter>,
    pub(crate) client: ClientCert,
    pub(crate) group: usize,
}

impl CrtList {
    /// Checks every certificate (the key must match, the names must be known) and builds the
    /// lookup maps. Lines with the same PEM share one parsed certificate.
    pub fn new(lines: Vec<ListedCert>, store: Arc<ReloadableCerts>) -> Result<CrtList, Error> {
        let mut parsed: HashMap<(Vec<u8>, Vec<u8>), Certified> = HashMap::new();
        let mut checked = Vec::with_capacity(lines.len());
        for line in lines {
            let certified = match parsed.get(&(line.cert.clone(), line.key.clone())) {
                Some(c) => c.clone(),
                None => {
                    let c = certified_from_pem(&line.cert, &line.key)?;
                    parsed.insert((line.cert.clone(), line.key.clone()), c.clone());
                    c
                }
            };
            checked.push(LineCert { certified, file: line.file, filters: line.filters, client: line.client, group: line.group });
        }
        Ok(CrtList::from_lines(checked, store, false))
    }

    /// The lookup maps over checked lines. `strict` (`strict-sni`): a name that no line and no
    /// store certificate has gets no certificate at all, not the default one.
    pub(crate) fn from_lines(lines: Vec<LineCert>, store: Arc<ReloadableCerts>, strict: bool) -> CrtList {
        let mut entries = Vec::with_capacity(lines.len());
        let mut exact: HashMap<String, Vec<usize>> = HashMap::new();
        let mut wild: HashMap<String, Vec<usize>> = HashMap::new();
        let mut defaults = Vec::new();
        for line in lines {
            let i = entries.len();
            let certified = line.certified;
            let mut positive: Vec<&str> = Vec::new();
            let mut negative = Vec::new();
            let mut default = false;
            if line.filters.is_empty() {
                positive.extend(certified.names.iter().map(String::as_str));
            }
            for f in &line.filters {
                match (f.name.as_str(), f.negated) {
                    ("*", _) => default = true,
                    (name, true) => negative.push(name.to_string()),
                    (name, false) => positive.push(name),
                }
            }
            for name in &positive {
                match name.strip_prefix("*.") {
                    Some(parent) => push(&mut wild, parent, i),
                    None => push(&mut exact, name, i),
                }
            }
            if default {
                defaults.push(i);
            }
            let positive = positive.iter().map(|p| p.to_string()).collect();
            entries.push(Entry { certified, file: line.file, negative, positive, group: line.group, client: line.client });
        }
        let implicit = defaults.is_empty() && !entries.is_empty();
        if implicit {
            defaults.push(0);
        }
        CrtList { entries, exact, wild, defaults, implicit, store, strict }
    }

    /// Whether unknown names get no certificate (`strict-sni`).
    pub fn strict(&self) -> bool {
        self.strict
    }

    /// The number of lines.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there is no line.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The line for the names that nobody has. `strict-sni`: there is none.
    fn default_line(&self) -> Option<usize> {
        self.defaults.first().copied().filter(|_| !self.strict)
    }

    /// Whether `index` is a default line: it has `*`, or it is the first line when none has.
    pub fn is_default(&self, index: usize) -> bool {
        self.defaults.contains(&index)
    }

    /// The first line of another group that takes a name of a site with client certificates, with
    /// the site's pattern. `sites`: the hosts of those sites (`name`, `*.parent` or `*`). A site's
    /// configuration is the one a handshake gets only when the lines route the name to the listener's
    /// own group, so a line of another group that routes such a name would skip the site's client
    /// check. An exact site is checked by routing, as if the store had no certificate for it; a wildcard
    /// site by the lines that can take its names.
    pub fn client_conflict(&self, sites: &[&str]) -> Option<(usize, String)> {
        for site in sites {
            if let Some(parent) = site.strip_prefix("*.") {
                for (i, e) in self.entries.iter().enumerate() {
                    if e.group == 0 {
                        continue;
                    }
                    let takes = (!self.strict && self.defaults.contains(&i))
                        || e.positive.iter().any(|p| match p.strip_prefix("*.") {
                            Some(q) => q == parent,
                            None => p.split_once('.').is_some_and(|(_, rest)| rest == parent),
                        });
                    if takes {
                        return Some((i, site.to_string()));
                    }
                }
            } else if *site == "*" {
                if let Some(i) = self.entries.iter().position(|e| e.group != 0) {
                    return Some((i, site.to_string()));
                }
            } else if let Some(i) = self.line_of(site).or(self.default_line())
                && self.entries[i].group != 0
            {
                return Some((i, site.to_string()));
            }
        }
        None
    }

    /// The lines with the very name `sni`, in order. Lower-case `sni`: rustls gives it so
    /// (`server/hs.rs`), and the maps hold lower-case names.
    fn exact(&self, sni: &str) -> impl Iterator<Item = usize> {
        self.exact.get(sni).into_iter().flatten().copied()
    }

    /// The lines with a wildcard for `sni`, in order, without those whose negative filter takes it out.
    fn wildcard(&self, sni: &str) -> impl Iterator<Item = usize> {
        let lines = sni.split_once('.').and_then(|(_, parent)| self.wild.get(parent));
        lines.into_iter().flatten().copied().filter(move |&i| !self.entries[i].negative.iter().any(|n| n == sni))
    }

    /// The line that names `sni` best.
    fn line_of(&self, sni: &str) -> Option<usize> {
        self.exact(sni).next().or_else(|| self.wildcard(sni).next())
    }

    /// Whether some line asks clients for a certificate (`verify` optional or required).
    pub fn asks_client_cert(&self) -> bool {
        self.entries.iter().any(|e| e.client != ClientCert::Never)
    }

    /// Whether a line names `sni` itself, exactly or by a wildcard; the default line does not count.
    pub fn names(&self, sni: &str) -> bool {
        self.line_of(sni).is_some()
    }

    /// Which options a client that asks for `sni` gets, and what is asked of it.
    pub fn choice(&self, sni: Option<&str>) -> Choice {
        const OWN: Choice = Choice { group: 0, client: ClientCert::Never };
        let of = |i: usize| Choice { group: self.entries[i].group, client: self.entries[i].client };
        let store = self.store.get();
        if let Some(sni) = sni {
            if let Some(i) = self.exact(sni).next() {
                return of(i);
            }
            if store.names(sni) {
                return OWN;
            }
            if let Some(i) = self.wildcard(sni).next() {
                return of(i);
            }
            if store.covers(sni) {
                return OWN;
            }
        }
        match self.default_line() {
            Some(i) if !(self.implicit && store.has_default()) => of(i),
            _ => OWN,
        }
    }

    /// The certificate for a client that asks for `sni` and has the options of `group`, in the order
    /// of [`choice`](Self::choice). What `group` has for the name comes even if a change has just
    /// given the name to another one: never a certificate of other options.
    pub(crate) fn key(&self, group: usize, sni: Option<&str>, schemes: &[SignatureScheme]) -> Option<Shown> {
        let store = self.store.get();
        let own = |key: Arc<CertifiedKey>| store.served(key);
        if let Some(sni) = sni {
            if let Some(shown) = self.pick(self.exact(sni), group, schemes) {
                return Some(shown);
            }
            if group == 0 && store.names(sni) {
                return store.pick(sni, schemes).map(own);
            }
            if let Some(shown) = self.pick(self.wildcard(sni), group, schemes) {
                return Some(shown);
            }
            if group == 0
                && let Some(key) = store.pick(sni, schemes)
            {
                return Some(own(key));
            }
        }
        if self.strict {
            return None;
        }
        let by_line = || self.pick(self.defaults.iter().copied(), group, schemes);
        let by_store = || store.default_key().filter(|_| group == 0).map(own);
        if self.implicit { by_store().or_else(by_line) } else { by_line().or_else(by_store) }
    }

    /// The certificate of the first of `lines` in `group` that the client can verify, RSA last. If it
    /// can verify none of them, the handshake says so with the first.
    fn pick(&self, lines: impl Iterator<Item = usize>, group: usize, schemes: &[SignatureScheme]) -> Option<Shown> {
        // (What is best so far: the key of a line, and how good it is.)
        let mut best: Option<(u8, usize)> = None;
        for i in lines.filter(|&i| self.entries[i].group == group) {
            let key = &self.entries[i].certified.key.key;
            let rank = match (key.choose_scheme(schemes).is_some(), key.algorithm() == SignatureAlgorithm::RSA) {
                (true, false) => 0,
                (true, true) => 1,
                (false, false) => 2,
                (false, true) => 3,
            };
            if best.is_none_or(|(b, _)| rank < b) {
                best = Some((rank, i));
            }
            if rank == 0 {
                break;
            }
        }
        best.map(|(_, i)| {
            let entry = &self.entries[i];
            (as_served(entry.certified.key.clone(), entry.certified.staple.map(|g| g.expires())), Some(entry.file.clone()))
        })
    }
}

/// A certificate, and its file in the configuration.
type Shown = (Arc<CertifiedKey>, Option<Arc<str>>);

fn push(map: &mut HashMap<String, Vec<usize>>, key: &str, i: usize) {
    match map.get_mut(key) {
        Some(v) => v.push(i),
        None => {
            map.insert(key.to_string(), vec![i]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::CertStore;
    use crate::crt_line::Filter;

    fn pem(name: &str) -> (Vec<u8>, Vec<u8>) {
        let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("cert");
        (ck.cert.pem().into_bytes(), ck.signing_key.serialize_pem().into_bytes())
    }

    fn filt(names: &[&str]) -> Vec<Filter> {
        names
            .iter()
            .map(|n| match n.strip_prefix('!') {
                Some(rest) => Filter { name: rest.to_string(), negated: true },
                None => Filter { name: n.to_string(), negated: false },
            })
            .collect()
    }

    fn line(pair: &(Vec<u8>, Vec<u8>), names: &[&str], group: usize, client: ClientCert) -> ListedCert {
        ListedCert { file: "a.pem".into(), cert: pair.0.clone(), key: pair.1.clone(), filters: filt(names), client, group }
    }

    fn empty_store() -> Arc<ReloadableCerts> {
        Arc::new(ReloadableCerts::new(CertStore::new()))
    }

    #[test]
    fn exact_beats_wildcard_first_line_wins_negation_and_default() {
        let p = pem("a.test");
        let list = CrtList::new(
            vec![
                line(&p, &["*.a.test"], 1, ClientCert::Never),
                line(&p, &["x.a.test"], 2, ClientCert::Required),
                line(&p, &["x.a.test"], 3, ClientCert::Never),
                line(&p, &["*.d.test", "!s.d.test"], 4, ClientCert::Never),
                line(&p, &["*"], 5, ClientCert::Optional),
            ],
            empty_store(),
        )
        .unwrap();
        let c = |sni| list.choice(sni);
        assert_eq!(c(Some("x.a.test")), Choice { group: 2, client: ClientCert::Required }, "exact, the first of two");
        assert_eq!(c(Some("y.a.test")).group, 1, "wildcard");
        assert_eq!(c(Some("s.d.test")).group, 5, "negated in its own wildcard line: the default");
        assert_eq!(c(Some("q.d.test")).group, 4);
        assert_eq!(c(None).group, 5, "no SNI: the default line");
        assert_eq!(c(Some("nowhere.test")), Choice { group: 5, client: ClientCert::Optional });
        assert_eq!(c(Some("a.b.a.test")).group, 5, "a wildcard covers one label only");
    }

    #[test]
    fn without_a_star_the_listeners_own_certificate_is_the_default_then_the_first_line() {
        let p = pem("a.test");
        let st = pem("st.test");
        let with_default = Arc::new(ReloadableCerts::new(CertStore::from_pem(&st.0, &st.1).unwrap()));
        let list = CrtList::new(vec![line(&p, &["x.test"], 1, ClientCert::Never), line(&p, &["y.test"], 2, ClientCert::Never)], with_default).unwrap();
        // The listener's own certificate answers the names nothing names, as HAProxy's first `crt` does.
        assert_eq!(list.choice(Some("zzz.test")).group, 0, "the store's default");
        assert_eq!(list.choice(None).group, 0);
        assert_eq!(list.choice(Some("st.test")), Choice { group: 0, client: ClientCert::Never }, "the store's name: the listener's own group");
        let bare = Arc::new(ReloadableCerts::new(CertStore::new()));
        let list = CrtList::new(vec![line(&p, &["x.test"], 1, ClientCert::Never), line(&p, &["y.test"], 2, ClientCert::Never)], bare).unwrap();
        assert_eq!(list.choice(Some("zzz.test")).group, 1, "no store default: the first line");
    }

    /// A certificate of the listener is as good as that of a line, and brings the listener's options.
    #[test]
    fn an_exact_name_of_the_store_wins_over_the_wildcard_of_a_line() {
        let (p, exact, wild) = (pem("a.test"), pem("x.a.test"), pem("*.b.test"));
        let mut store = CertStore::new();
        for (cert, key) in [&exact, &wild] {
            store.add_pem(cert, key).unwrap();
        }
        let lines = vec![
            line(&p, &["*.a.test", "y.b.test"], 1, ClientCert::Required),
            line(&p, &["x.a.test"], 2, ClientCert::Required),
            line(&p, &["*"], 3, ClientCert::Required),
        ];
        let store = Arc::new(ReloadableCerts::new(store));
        let of = |lines: &[ListedCert], sni| CrtList::new(lines.to_vec(), store.clone()).unwrap().choice(Some(sni)).group;
        assert_eq!(of(&lines, "x.a.test"), 2, "a line goes before the store");
        assert_eq!(of(&lines[..1], "x.a.test"), 0);
        assert_eq!(of(&lines[..1], "z.a.test"), 1);
        assert_eq!([of(&lines, "y.b.test"), of(&lines, "z.b.test"), of(&lines, "q.test")], [1, 0, 3]);
    }

    /// `strict-sni`: a name that nobody has goes to no line, so no line says anything of it.
    #[test]
    fn a_strict_list_has_no_default() {
        let p = pem("a.test");
        let list = |lines: &[ListedCert], strict| {
            let lines = lines.iter().map(|l| LineCert { certified: certified_from_pem(&l.cert, &l.key).unwrap(), file: l.file.clone(), filters: l.filters.clone(), client: l.client, group: l.group });
            CrtList::from_lines(lines.collect(), empty_store(), strict)
        };
        let lines = [line(&p, &["x.test", "*.w.test"], 1, ClientCert::Required), line(&p, &["*"], 2, ClientCert::Required)];
        const OWN: Choice = Choice { group: 0, client: ClientCert::Never };
        for lines in [&lines[..1], &lines] {
            let strict = list(lines, true);
            for name in [Some("q.test"), None] {
                assert_eq!(strict.choice(name), OWN);
                assert_ne!(list(lines, false).choice(name), OWN);
            }
            for name in ["x.test", "a.w.test"] {
                assert_eq!(strict.choice(Some(name)), Choice { group: 1, client: ClientCert::Required });
                assert_eq!(strict.client_conflict(&[name]), Some((0, name.into())));
            }
            assert_eq!(strict.client_conflict(&["q.test", "*.v.test"]), None);
            assert_eq!(strict.client_conflict(&["*.w.test"]), Some((0, "*.w.test".into())));
            assert!(list(lines, false).client_conflict(&["q.test"]).is_some());
            assert!(list(lines, false).client_conflict(&["*.v.test"]).is_some());
        }
    }

    /// 50 000 lines, compared with the rules applied by scanning every line in order. The lines
    /// name exact names, wildcards with negatives, and a few defaults; each line is its own group,
    /// so the group of the answer is the index of the line that wins.
    #[test]
    fn fifty_thousand_lines_agree_with_the_naive_rules() {
        let p = pem("a.test");
        let mut specs: Vec<Vec<String>> = Vec::new();
        for i in 0..50_000usize {
            let spec = match i % 3 {
                0 => vec![format!("h{}.test", i % 30_000)],
                1 => vec![format!("*.w{}.test", i % 997), format!("!n{i}.w{}.test", i % 997)],
                _ => vec![format!("h{}.test", (i * 7) % 30_000)],
            };
            specs.push(spec);
        }
        specs[4_999] = vec!["*".into()];
        specs[9_999] = vec!["*".into(), "h5.test".into()];
        let lines: Vec<ListedCert> = specs
            .iter()
            .enumerate()
            .map(|(i, names)| {
                let refs: Vec<&str> = names.iter().map(String::as_str).collect();
                line(&p, &refs, i, if i % 2 == 0 { ClientCert::Never } else { ClientCert::Required })
            })
            .collect();
        let list = CrtList::new(lines, empty_store()).unwrap();

        let naive = |sni: &str| -> usize {
            let filters = |i: usize| specs[i].iter().map(|s| s.as_str()).collect::<Vec<_>>();
            let negated = |i: usize, name: &str| filters(i).iter().any(|f| f.strip_prefix('!') == Some(name));
            for i in 0..specs.len() {
                if filters(i).contains(&sni) {
                    return i;
                }
            }
            if let Some((_, parent)) = sni.split_once('.') {
                for i in 0..specs.len() {
                    let hit = filters(i).iter().any(|f| f.strip_prefix("*.") == Some(parent));
                    if hit && !negated(i, sni) {
                        return i;
                    }
                }
            }
            specs.iter().position(|s| s.iter().any(|f| f == "*")).unwrap_or(0)
        };

        let mut names: Vec<String> = (0..30_000).step_by(37).map(|k| format!("h{k}.test")).collect();
        names.extend((0..997).step_by(11).map(|j| format!("x.w{j}.test")));
        names.extend((0..50_000).step_by(997).map(|i| format!("n{i}.w{}.test", i % 997)));
        names.push("none.test".into());
        for name in &names {
            assert_eq!(list.choice(Some(name)).group, naive(name), "{name}");
        }
        assert_eq!(list.choice(None).group, naive(""));
    }

    /// A name of a site with client certificates may not be taken by a line of another group: exact
    /// and wildcard sites, the `*` site, and the default line that takes every name nothing else names.
    #[test]
    fn a_line_of_another_group_may_not_take_a_site_with_client_certificates() {
        let p = pem("a.test");
        let other = |names: &[&str], group| line(&p, names, group, ClientCert::Optional);
        let plain = |names: &[&str]| line(&p, names, 0, ClientCert::Never);
        let conflict = |lines: Vec<LineCert>, sites: &[&str]| {
            let list = CrtList::from_lines(lines, Arc::new(ReloadableCerts::new(CertStore::new())), false);
            list.client_conflict(sites)
        };
        let lc = |l: ListedCert| LineCert { certified: certified_from_pem(&l.cert, &l.key).unwrap(), file: l.file, filters: l.filters, client: l.client, group: l.group };

        // An exact line of another group under a wildcard site of the same parent.
        assert_eq!(conflict(vec![lc(other(&["x.a.test"], 1))], &["*.a.test"]), Some((0, "*.a.test".into())));
        // A wildcard line of another group over an exact site.
        assert_eq!(conflict(vec![lc(other(&["*.a.test"], 1))], &["x.a.test"]), Some((0, "x.a.test".into())));
        // The `*` site: any line of another group takes a name it could.
        assert_eq!(conflict(vec![lc(plain(&["y.test"])), lc(other(&["z.test"], 1))], &["*"]), Some((1, "*".into())));
        assert_eq!(conflict(vec![lc(plain(&["y.test"]))], &["*"]), None, "only plain lines");
        // The default line of another group takes the name of an exact site that no plain line names.
        assert_eq!(conflict(vec![lc(other(&["x.test"], 1))], &["q.test"]), Some((0, "q.test".into())));
        // An exact site that a plain line names is the plain line's: no conflict.
        assert_eq!(conflict(vec![lc(plain(&["q.test"])), lc(other(&["x.test"], 1))], &["q.test"]), None);
        // Unrelated names are no conflict.
        assert_eq!(conflict(vec![lc(plain(&["w.test"])), lc(other(&["x.a.test"], 1))], &["*.b.test", "other.test"]), None);
    }
}

