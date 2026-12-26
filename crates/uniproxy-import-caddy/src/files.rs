//! `root`, `try_files` and `file_server`: the `files` of a route.

use uniproxy_import_base::text::quote;

use crate::cond::{Atom, Cond, Deps};
use crate::flow::{Action, Flow, Item, Rule, State};
use crate::headers::Kind;
use crate::matcher::FileTest;
use crate::tree::Spot;
use crate::words::pattern;

/// The names that `try_files` looks for.
#[derive(Debug, Clone, PartialEq)]
pub struct TryFiles {
    pub names: Vec<String>,
    /// If none of them is there, the last one is taken all the same.
    pub to_last: bool,
    pub spot: Spot,
}

/// What a `file_server` says, without the directory.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Served {
    root: Option<String>,
    index: Option<Vec<String>>,
    listing: bool,
    precompressed: Vec<&'static str>,
    hide: Vec<(String, Spot)>,
    status: Option<u16>,
    pass: bool,
}

/// Files that are looked for before the servers behind them are asked.
#[derive(Debug, Clone, PartialEq)]
pub struct Front {
    pub served: Served,
    pub spot: Spot,
}

impl Flow<'_, '_> {
    /// `root`: it has been put before those of the blocks around, which it overrides.
    pub fn root(&mut self, st: &mut State, item: &Item, cond: Cond) {
        let [root] = item.texts()[..] else {
            item.spot().error(self.cx.diags, "root: нужен один каталог");
            return;
        };
        let cond = self.kept(st, cond, item.spot());
        st.roots.insert(st.root_at.min(st.roots.len()), (cond, root.to_owned()));
        st.root_at += 1;
    }

    pub fn try_files(&mut self, st: &mut State, item: &Item) {
        let spot = item.spot();
        let mut names: Vec<String> = item.texts().iter().map(|n| (*n).to_owned()).collect();
        let mut to_last = false;
        for sub in item.stmt.body() {
            match (sub.name(), sub.args().as_slice()) {
                ("policy", ["first_exist"]) => {}
                ("policy", ["first_exist_fallback"]) => to_last = true,
                ("policy", _) => sub.spot.error(self.cx.diags, "try_files: переносятся только policy first_exist и first_exist_fallback"),
                (name, _) => sub.spot.error(self.cx.diags, format!("try_files: неизвестно \"{name}\"")),
            }
        }
        if names.is_empty() {
            spot.error(self.cx.diags, "try_files: нет имён");
            return;
        }
        if st.try_files.is_some() {
            spot.error(self.cx.diags, "второй try_files на одном пути не переносится");
            return;
        }
        names.iter_mut().for_each(|n| *n = n.replace("{http.request.uri.path}", "{path}").replace("{uri}", "{path}"));
        st.try_files = Some(TryFiles { names, to_last, spot: spot.clone() });
    }

    fn served(&mut self, item: &Item) -> Option<Served> {
        let mut out = Served::default();
        match item.texts().as_slice() {
            [] => {}
            ["browse"] => out.listing = true,
            _ => {
                item.spot().error(self.cx.diags, "file_server: после матчера бывает только browse");
                return None;
            }
        }
        for sub in item.stmt.body() {
            let (args, spot) = (sub.args(), &sub.spot);
            match (sub.name(), args.as_slice()) {
                ("root", [root]) => out.root = Some((*root).to_owned()),
                ("index", names) if !names.is_empty() => out.index = Some(names.iter().map(|n| (*n).to_owned()).collect()),
                ("browse", args) => {
                    out.listing = true;
                    if !args.is_empty() || sub.block.is_some() {
                        spot.warn(self.cx.diags, "browse: свой шаблон, сортировка и пределы не переносятся, список каталога — вида UniProxy");
                    }
                }
                ("precompressed", formats) => {
                    let formats = if formats.is_empty() { &["br", "zstd", "gzip"] } else { formats };
                    for format in formats {
                        match ["br", "zstd", "gzip"].into_iter().find(|f| f == format) {
                            Some(f) if !out.precompressed.contains(&f) => out.precompressed.push(f),
                            Some(_) => {}
                            None => spot.warn(self.cx.diags, format!("precompressed {format}: таких копий UniProxy не ищет")),
                        }
                    }
                }
                ("hide", names) => out.hide.extend(names.iter().map(|n| ((*n).to_owned(), spot.clone()))),
                ("status", [code]) => match code.parse::<u16>().ok().filter(|c| (200..=599).contains(c)) {
                    Some(code) => out.status = Some(code),
                    None => spot.error(self.cx.diags, format!("status {code} не переносится: нужен код")),
                },
                ("pass_thru", []) => out.pass = true,
                ("disable_canonical_uris", []) => spot.warn(self.cx.diags, "disable_canonical_uris не переносится: каталог без / в конце получает перенаправление"),
                ("etag_file_extensions", _) => spot.warn(self.cx.diags, "etag_file_extensions не переносится: ETag UniProxy делает сам"),
                (name, _) => {
                    spot.error(self.cx.diags, format!("file_server: \"{name}\" не переносится"));
                    return None;
                }
            }
        }
        Some(out)
    }

    /// `file_server` for the requests of `cond`. What is left of the way: `None` if all of it ends here.
    pub fn file_server(&mut self, item: &Item, cond: Cond, mut st: State) -> Option<State> {
        let Some(served) = self.served(item) else { return Some(st) };
        if served.pass {
            if !cond.is_always() {
                item.spot().error(self.cx.diags, "file_server с матчером и pass_thru не переносится");
                return Some(st);
            }
            st.front = Some(Front { served, spot: item.spot().clone() });
            st.at_site = false;
            return Some(st);
        }
        let front = Front { served, spot: item.spot().clone() };
        if cond.is_always() {
            self.files_alone(st, front, item.spot());
            return None;
        }
        let mut inside = st.clone();
        if self.select(&mut inside, &cond, item.spot()).is_some() {
            self.files_alone(inside, front, item.spot());
        }
        st.at_site = false;
        Some(st)
    }

    /// `file_server` behind the matcher `file`, or a `handle` with nothing else in it: files if they are there, and
    /// for the rest what follows. That is one route with `files` and `to`.
    pub fn files_first(&mut self, item: &Item, st: &mut State) -> bool {
        let Some(test) = item.set.as_ref().and_then(|s| s.only_file()).cloned() else { return false };
        let server = match item.name.as_str() {
            "file_server" => item,
            _ => match item.inner.as_slice() {
                [only] if only.name == "file_server" && only.set.is_none() => only,
                _ => return false,
            },
        };
        let Some(served) = self.served(server) else { return true };
        let is_path = |test: &FileTest| test.policy.is_none() && test.names.iter().all(|n| matches!(n.as_str(), "{path}" | "{http.request.uri.path}"));
        if !is_path(&test) || st.front.is_some() || st.try_files.is_some() {
            item.spot().error(self.cx.diags, "матчер file с этим условием не переносится: только «есть ли запрошенный файл», один раз");
            return true;
        }
        let served = Served { root: served.root.or(test.root), ..served };
        st.front = Some(Front { served, spot: item.spot().clone() });
        st.at_site = false;
        true
    }

    /// Files and nobody behind them.
    pub fn files_alone(&mut self, st: State, front: Front, spot: &Spot) {
        self.with_root(st, &front.served.root.clone(), spot, |flow, mut st, root| {
            let served = &front.served;
            let fallback = match st.try_files.take() {
                Some(tried) => flow.fallback(&tried)?,
                None => Vec::new(),
            };
            flow.hide(&mut st, served, &root);
            let files = served.yaml(&root, &fallback);
            if let Some(code) = served.status {
                let good = Cond::of(Atom::new("status lt 300", []));
                st.answers.push(Rule { text: format!("set-status {code}"), cond: good, changes: Deps::new(), spot: spot.clone() });
            }
            flow.cx.once(spot, "files: Caddy отдаёт и файлы с точки в начале имени, и то, на что ведут ссылки из каталога наружу, и исходники PHP. UniProxy — нет; первые два разрешают files.hidden: true и files.symlinks: any");
            flow.end(st, Action::Keys(vec![("files", files)]), Kind::Files, spot);
            Some(())
        });
    }

    /// Goes on for each directory that `root` may have given.
    pub fn with_root(&mut self, mut st: State, own: &Option<String>, spot: &Spot, mut f: impl FnMut(&mut Self, State, String) -> Option<()>) {
        let roots = match own {
            Some(root) => vec![(Cond::always(), root.clone())],
            None => std::mem::take(&mut st.roots),
        };
        for (cond, root) in roots {
            if crate::values::has_placeholder(&root) {
                spot.error(self.cx.diags, format!("каталог {root}: подстановки в нём не переносятся, у маршрута один каталог"));
                return;
            }
            if cond.is_always() {
                f(self, st, root);
                return;
            }
            let mut inside = st.clone();
            if self.select(&mut inside, &cond, spot).is_some() {
                f(self, inside, root);
            }
        }
        spot.error(self.cx.diags, "file_server без root: Caddy взял бы каталог, в котором запущен. Напишите root");
    }

    /// The names of `try_files` as the `fallback` of `files`, which looks for the requested name first.
    fn fallback(&mut self, tried: &TryFiles) -> Option<Vec<String>> {
        let spot = &tried.spot;
        if tried.names[0] != "{path}" {
            spot.error(self.cx.diags, "try_files: первым переносится только {path}: UniProxy сначала ищет то, что запрошено");
            return None;
        }
        let mut out = Vec::new();
        for name in &tried.names[1..] {
            // A directory is looked into by itself.
            if name == "{path}/" || self.is_index(name) {
                continue;
            }
            if name.contains('?') {
                spot.error(self.cx.diags, format!("try_files {name}: строка запроса у файла не переносится"));
                return None;
            }
            if name.replace("{path}", "").contains(['{', '*']) {
                spot.error(self.cx.diags, format!("try_files {name}: переносится только подстановка {{path}}"));
                return None;
            }
            out.push(name.clone());
        }
        let ends = out.last().is_some_and(|n| !n.contains("{path}"));
        if !ends && tried.to_last {
            spot.error(self.cx.diags, "try_files: policy first_exist_fallback переносится, если последним стоит файл без подстановок");
            return None;
        }
        if out.len() > 10 {
            spot.error(self.cx.diags, "try_files: больше 10 имён");
            return None;
        }
        Some(out)
    }

    fn is_index(&self, name: &str) -> bool {
        name == "{path}/index.html"
    }

    /// `hide`: such paths are not found.
    fn hide(&mut self, st: &mut State, served: &Served, root: &str) {
        for (name, spot) in &served.hide {
            let below = name.strip_prefix(root.trim_end_matches('/')).filter(|rest| rest.starts_with('/'));
            let re = match (name.contains('/'), below) {
                (false, _) if name.starts_with('.') && !name.contains('*') && name != ".well-known" => continue,
                (false, _) => crate::glob::text(name).map(|re| format!("(?:^|/){}(?:/|$)", re.trim_start_matches('^').trim_end_matches('$'))),
                (true, Some(rest)) => crate::glob::text(rest).map(|re| format!("^{}(?:/|$)", re.trim_start_matches('^').trim_end_matches('$'))),
                (true, None) if name.starts_with('/') => {
                    spot.warn(self.cx.diags, format!("hide {name}: это не внутри {root}, такие файлы и так не отдаются"));
                    continue;
                }
                (true, None) => {
                    spot.error(self.cx.diags, format!("hide {name}: путь отсчитывается от каталога, в котором запущен Caddy. Напишите его целиком"));
                    continue;
                }
            };
            let Some(re) = re else {
                spot.error(self.cx.diags, format!("hide {name}: образец не разбирается"));
                continue;
            };
            let sample = self.path_var(st, spot);
            let cond = Cond::of(Atom::new(&format!("{} -i -m reg {}", sample.expr, pattern(&re)), sample.deps));
            self.rule(st, "return status 404".into(), cond, [], spot);
        }
    }
}

impl Served {
    pub fn yaml(&self, root: &str, fallback: &[String]) -> String {
        let list = |all: &[String]| format!("[{}]", all.iter().map(|n| quote(n)).collect::<Vec<_>>().join(", "));
        let index = self.index.clone().unwrap_or_else(|| vec!["index.html".into(), "index.txt".into()]);
        let mut out = format!("{{root: {}, index: {}", quote(root), list(&index));
        if !fallback.is_empty() {
            out.push_str(&format!(", fallback: {}", list(fallback)));
        }
        match self.precompressed.as_slice() {
            [] => out.push_str(", precompressed: false"),
            these => out.push_str(&format!(", precompressed: [{}]", these.join(", "))),
        }
        if self.listing {
            out.push_str(", listing: true");
        }
        out.push('}');
        out
    }
}

impl Served {
    /// The directory that is its own.
    pub fn own_root(&self) -> Option<String> {
        self.root.clone()
    }

    /// Nothing but where the files are and how they are looked for.
    pub fn is_plain(&self) -> bool {
        self.hide.iter().all(|(name, _)| name.starts_with('.') && !name.contains(['/', '*'])) && self.status.is_none()
    }
}

impl Served {
    /// The same with no file of its own for a directory.
    pub fn without_index(self) -> Served {
        Served { index: Some(self.index.unwrap_or_default().into_iter().filter(|n| !n.ends_with(".php")).collect()), ..self }
    }
}
