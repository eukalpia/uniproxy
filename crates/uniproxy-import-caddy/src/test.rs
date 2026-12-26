//! What a matcher asks for, as a condition of UniProxy.

use crate::cel::{Expr, Test};
use crate::cond::{Atom, Cond, Dep, Deps};
use crate::flow::{Flow, Regexp, State};
use crate::glob;
use crate::matcher::{Looked, Part, Set};
use crate::tree::Spot;
use crate::values::Sample;
use crate::words::{arg, pattern, patterns};

/// The ranges that `private_ranges` stands for.
pub const PRIVATE: [&str; 6] = ["192.168.0.0/16", "172.16.0.0/12", "10.0.0.0/8", "127.0.0.1/8", "fd00::/8", "::1"];

/// Addresses and ranges, with `private_ranges` written out and as UniProxy wants them: with nothing but zeros
/// behind the prefix. The error is the word that is none.
pub fn ranges(all: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for text in all {
        let these: Vec<&str> = if text == "private_ranges" { PRIVATE.to_vec() } else { vec![text] };
        for one in these {
            let net = network(one).ok_or_else(|| one.to_owned())?;
            if !out.contains(&net) {
                out.push(net);
            }
        }
    }
    Ok(out)
}

fn network(text: &str) -> Option<String> {
    let (addr, prefix) = text.split_once('/').map_or((text, None), |(a, p)| (a, Some(p)));
    let addr: std::net::IpAddr = addr.parse().ok()?;
    let Some(prefix) = prefix else { return Some(addr.to_string()) };
    let prefix: u32 = prefix.parse().ok()?;
    let masked = match addr {
        std::net::IpAddr::V4(a) if prefix <= 32 => std::net::IpAddr::V4((u32::from(a) & u32::MAX.checked_shl(32 - prefix).unwrap_or(0)).into()),
        std::net::IpAddr::V6(a) if prefix <= 128 => std::net::IpAddr::V6((u128::from(a) & u128::MAX.checked_shl(128 - prefix).unwrap_or(0)).into()),
        _ => return None,
    };
    Some(format!("{masked}/{prefix}"))
}

impl Flow<'_, '_> {
    /// `None`: an error has been told of.
    pub fn test(&mut self, st: &mut State, set: &Set) -> Option<Cond> {
        let mut out = Cond::always();
        for part in &set.parts {
            let cond = self.part(st, part, set.name.as_deref(), &set.spot)?;
            let both = out.and(&cond);
            out = self.sane(both, &set.spot)?;
        }
        Some(out)
    }

    fn part(&mut self, st: &mut State, part: &Part, name: Option<&str>, spot: &Spot) -> Option<Cond> {
        match part {
            Part::Path(all) => self.paths(st, all, name, spot),
            Part::Host(all) => self.hosts(all, name, spot),
            Part::Method(all) => Some(Cond::of(Atom::new(&format!("method {}", patterns_of(all)), [Dep::Method]))),
            Part::RemoteIp(all) => {
                let peer = self.cx.peer();
                self.addresses(peer, all, spot)
            }
            // In Caddy that is who the proxies of the global options say, and nobody else.
            Part::ClientIp(_) if self.cx.options.trusted_by_some => {
                spot.error(self.cx.diags, "client_ip вместе с trusted_proxies у reverse_proxy: в UniProxy список доверенных один, и client_ip поверил бы и им. Назовите прокси в servers trusted_proxies или пишите remote_ip");
                None
            }
            Part::ClientIp(all) => self.addresses("src", all, spot),
            Part::Header(field, values) => {
                let sample = Sample::new(format!("req.fhdr({})", arg(field)), [Dep::Header(field.to_ascii_lowercase())]);
                match values {
                    None => Some(Cond::of(found(&sample).not())),
                    Some(values) if values.is_empty() || values.iter().any(|v| v == "*") => Some(Cond::of(found(&sample))),
                    Some(values) => self.wildcards(&sample, values, name, spot),
                }
            }
            Part::Query(param, _) if param.is_empty() => Some(Cond::of(Atom::new("query -m len gt 0", [Dep::Query]).not())),
            Part::Query(param, values) => {
                let sample = Sample::new(format!("url_param({}),url_dec", arg(param)), [Dep::Query]);
                if values.iter().any(|v| v == "*") {
                    return Some(Cond::of(found(&sample)));
                }
                self.no_placeholders(values, spot)?;
                Some(Cond::of(atom(&sample, &format!("-m str {}", patterns_of(values)))))
            }
            Part::Regexp(own, looked, re) => {
                let sample = match looked {
                    Looked::Path => self.path_var(st, spot),
                    Looked::Header(field) => Sample::new(format!("req.fhdr({})", arg(field)), [Dep::Header(field.to_ascii_lowercase())]),
                    Looked::Var(var) => self.variable(st, var, spot)?,
                };
                st.regexps.push(Regexp { name: own.clone().or(name.map(str::to_owned)), text: re.clone(), sample: sample.clone() });
                Some(Cond::of(atom(&sample, &format!("-m reg {}", pattern_of(re)))))
            }
            Part::Vars(var, values) => {
                let sample = self.variable(st, var, spot)?;
                self.no_placeholders(values, spot)?;
                Some(Cond::of(atom(&sample, &format!("-m str {}", patterns_of(values)))))
            }
            Part::Protocol(which) => self.protocol(which, spot),
            Part::File(_) => {
                spot.error(self.cx.diags, "матчер file: UniProxy не проверяет в условиях, есть ли файл. Переносятся try_files, file_server с этим матчером и handle, в котором только file_server");
                None
            }
            Part::Not(sets) => {
                let mut out = Cond::always();
                for set in sets {
                    let cond = self.test(st, &Set { name: None, ..set.clone() })?;
                    let without = cond.not().and_then(|not| out.and(&not));
                    out = self.sane(without, spot)?;
                }
                Some(out)
            }
            Part::Expression(expr) => self.expression(st, expr, spot),
        }
    }

    fn expression(&mut self, st: &mut State, expr: &Expr, spot: &Spot) -> Option<Cond> {
        match expr {
            Expr::Known(true) => Some(Cond::always()),
            Expr::Known(false) => Some(Cond::never()),
            Expr::Part(part) => self.part(st, part, None, spot),
            Expr::Not(inner) => {
                let not = self.expression(st, inner, spot)?.not();
                self.sane(not, spot)
            }
            Expr::All(all) => {
                let mut out = Cond::always();
                for one in all {
                    let cond = self.expression(st, one, spot)?;
                    let both = out.and(&cond);
                    out = self.sane(both, spot)?;
                }
                Some(out)
            }
            Expr::Any(all) => {
                let mut out = Cond::never();
                for one in all {
                    let cond = self.expression(st, one, spot)?;
                    let any = out.or(cond);
                    out = self.sane(any, spot)?;
                }
                Some(out)
            }
            Expr::Compare(name, test) => {
                // (The path that a condition sees is the one that no other spelling gets around.)
                let sample = match crate::values::short(name).as_str() {
                    "path" => Ok(self.path_var(st, spot)),
                    _ => self.sample(st, name),
                };
                let sample = match sample {
                    Ok(sample) => sample,
                    Err(why) => {
                        spot.error(self.cx.diags, why);
                        return None;
                    }
                };
                let test = match test {
                    Test::Is(values) => format!("-m str {}", patterns_of(values)),
                    Test::Order(how, n) => format!("-m int {how} {n}"),
                    Test::Begins(text) => format!("-m beg {}", pattern_of(text)),
                    Test::Ends(text) => format!("-m end {}", pattern_of(text)),
                    Test::Contains(text) => format!("-m sub {}", pattern_of(text)),
                    Test::Matches(re) => format!("-m reg {}", pattern_of(re)),
                };
                Some(Cond::of(atom(&sample, &test)))
            }
        }
    }

    /// `{vars.x}`, `x`, or a placeholder.
    fn variable(&mut self, st: &mut State, name: &str, spot: &Spot) -> Option<Sample> {
        let inner = name.strip_prefix('{').and_then(|n| n.strip_suffix('}')).map_or_else(|| format!("vars.{name}"), str::to_owned);
        self.sample(st, &inner).map_err(|why| spot.error(self.cx.diags, why)).ok()
    }

    pub fn no_placeholders(&mut self, all: &[String], spot: &Spot) -> Option<()> {
        match all.iter().find(|text| crate::values::has_placeholder(text)) {
            Some(text) => {
                spot.error(self.cx.diags, format!("подстановка в значении матчера не переносится: {text}"));
                None
            }
            None => Some(()),
        }
    }

    fn addresses(&mut self, of: &str, all: &[String], spot: &Spot) -> Option<Cond> {
        match ranges(all) {
            Ok(nets) => Some(Cond::of(Atom::new(&format!("{of} -m ip {}", nets.join(" ")), []))),
            Err(word) => {
                spot.error(self.cx.diags, format!("\"{word}\" — не адрес и не диапазон адресов"));
                None
            }
        }
    }

    fn protocol(&mut self, which: &str, spot: &Spot) -> Option<Cond> {
        let version = |all: &str| Cond::of(Atom::new(&format!("req.ver {all}"), []));
        Some(match which {
            "https" => Cond::of(Atom::new("ssl_fc", [])),
            "http" => Cond::of(Atom::new("ssl_fc", []).not()),
            "grpc" => Cond::of(Atom::new("req.fhdr(content-type) -m beg application/grpc", [Dep::Header("content-type".into())])),
            "http/1.0" => version("1.0"),
            "http/1.0+" => Cond::always(),
            "http/1.1" => version("1.1"),
            "http/1.1+" => version("1.1 2.0 3.0"),
            "http/2" => version("2.0"),
            "http/2+" => version("2.0 3.0"),
            "http/3" | "http/3+" => version("3.0"),
            other => {
                spot.error(self.cx.diags, format!("protocol {other} не переносится"));
                return None;
            }
        })
    }

    fn hosts(&mut self, all: &[String], name: Option<&str>, spot: &Spot) -> Option<Cond> {
        self.no_placeholders(all, spot)?;
        let deps = Deps::from([Dep::Header("host".into())]);
        let (wild, plain): (Vec<&String>, Vec<&String>) = all.iter().partition(|h| h.contains('*'));
        let mut tests = Vec::new();
        if !plain.is_empty() {
            tests.push(format!("req.hdr(host),host_only -i -m str {}", patterns(plain.iter().map(|h| h.as_str()))));
        }
        for host in wild {
            // One star is one label.
            let labels: Vec<String> = host.split('.').map(|l| if l == "*" { "[^.]+".to_owned() } else { glob::literal(l) }).collect();
            tests.push(format!("req.hdr(host),host_only -i -m reg {}", pattern_of(&format!("^{}$", labels.join("\\.")))));
        }
        Some(self.any_of(tests, deps, name))
    }

    fn paths(&mut self, st: &mut State, all: &[String], name: Option<&str>, spot: &Spot) -> Option<Cond> {
        // (`*` is every path, and so is `/*`.)
        if all.iter().any(|p| p == "*" || p == "/*") {
            return Some(Cond::always());
        }
        if st.try_files.is_some() {
            spot.error(self.cx.diags, "условие по пути после try_files: Caddy сначала переписывает путь на файл, и здесь путь уже другой (например, /index.html). Поместите try_files и file_server в handle, а этот путь — в свой handle");
            return None;
        }
        self.no_placeholders(all, spot)?;
        let (mut exact, mut begins, mut ends, mut holds, mut globs) = (vec![], vec![], vec![], vec![], vec![]);
        for path in all {
            if path.contains('%') || path.contains("//") {
                spot.error(self.cx.diags, format!("путь {path}: образцы с % и // не переносятся, UniProxy сравнивает раскодированный путь без двойных /"));
                return None;
            }
            if path.chars().any(|c| !c.is_ascii() && c.is_alphabetic()) {
                self.cx.once(spot, "путь не латиницей сравнивается с учётом регистра (Caddy его не различает)");
            }
            let stars = path.matches('*').count();
            let is_plain = !path.contains(['?', '[', '\\']);
            match (path.strip_prefix('*'), path.strip_suffix('*')) {
                (Some(rest), Some(_)) if stars == 2 && is_plain => holds.push(rest.trim_end_matches('*')),
                (_, Some(rest)) if stars == 1 && is_plain => begins.push(rest),
                (Some(rest), _) if stars == 1 && is_plain => ends.push(rest),
                _ if stars == 0 && is_plain => exact.push(path.as_str()),
                _ => match glob::text(path) {
                    Some(re) => globs.push(re),
                    None => {
                        spot.error(self.cx.diags, format!("путь {path}: образец не разбирается"));
                        return None;
                    }
                },
            }
        }
        let sample = self.path_var(st, spot);
        let mut tests = Vec::new();
        for (how, texts) in [("str", exact), ("beg", begins), ("end", ends), ("sub", holds)] {
            if !texts.is_empty() {
                tests.push(format!("{} -i -m {how} {}", sample.expr, patterns(texts)));
            }
        }
        if !globs.is_empty() {
            tests.push(format!("{} -i -m reg {}", sample.expr, patterns(globs.iter().map(String::as_str))));
        }
        Some(self.any_of(tests, sample.deps, name))
    }

    /// Values with a star at their beginning, at their end, or at both.
    fn wildcards(&mut self, sample: &Sample, values: &[String], name: Option<&str>, spot: &Spot) -> Option<Cond> {
        self.no_placeholders(values, spot)?;
        let (mut exact, mut begins, mut ends, mut holds) = (vec![], vec![], vec![], vec![]);
        for value in values {
            match (value.strip_prefix('*'), value.strip_suffix('*')) {
                (Some(rest), Some(_)) => holds.push(rest.strip_suffix('*').unwrap_or(rest)),
                (Some(rest), None) => ends.push(rest),
                (None, Some(rest)) => begins.push(rest),
                (None, None) => exact.push(value.as_str()),
            }
        }
        let all = [("str", exact), ("beg", begins), ("end", ends), ("sub", holds)];
        let tests = all.into_iter().filter(|(_, texts)| !texts.is_empty()).map(|(how, texts)| format!("{} -m {how} {}", sample.expr, patterns(texts))).collect();
        Some(self.any_of(tests, sample.deps.clone(), name))
    }

    /// One of several tests: they get a name, for which any of them will do.
    fn any_of(&mut self, tests: Vec<String>, deps: Deps, name: Option<&str>) -> Cond {
        if let [one] = tests.as_slice() {
            return Cond::of(Atom::new(one, deps));
        }
        if let Some((known, _)) = self.site.acls.iter().find(|(_, t)| *t == tests) {
            return Cond::of(Atom { text: known.clone(), negated: false, deps });
        }
        let wanted: String = name.unwrap_or("any").chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).take(48).collect();
        // (HAProxy has names of its own, all of them in capitals; `if`, `or` and the like are no names.)
        let taken = |n: &str| self.site.acls.iter().any(|(known, _)| known == n) || matches!(n, "if" | "unless" | "or" | "") || uniproxy_acl::cond::is_predefined(n);
        let name = if taken(&wanted) { (2..).map(|i| format!("{wanted}_{i}")).find(|n| !taken(n)).unwrap_or(wanted) } else { wanted };
        self.site.acls.push((name.clone(), tests));
        Cond::of(Atom { text: name, negated: false, deps })
    }
}

fn atom(sample: &Sample, test: &str) -> Atom {
    Atom::new(&format!("{} {test}", sample.expr), sample.deps.clone())
}

pub fn found(sample: &Sample) -> Atom {
    atom(sample, "-m found")
}

/// (`--` ends the flags only where a value could be taken for one.)
fn patterns_of(all: &[String]) -> String {
    patterns(all.iter().map(String::as_str))
}

fn pattern_of(text: &str) -> String {
    if text.starts_with('-') { patterns([text]) } else { pattern(text) }
}
