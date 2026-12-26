//! The handlers of a site as routes and rules.
//!
//! Caddy runs the directives of a site one after another, each if its matcher holds at that moment, until one of
//! them answers. UniProxy runs the rules of the site, chooses the first route whose condition holds, and runs the
//! rules of that route. So the directives are walked in the order in which Caddy runs them, and each place where
//! the way may part is followed on every side: what is done before the ways part becomes rules of the site, and
//! each end of a way becomes a route with the rules on the way to it. The routes stand in the order in which the
//! ends are found, so the first that matches is the one where Caddy would have ended.
//!
//! What a condition asks for may be changed by a rule on the way to it: a route is chosen before its rules
//! run. Then the way up to there is moved to the rules of the site ([`Flow::lift`]), under a mark that says which
//! requests are on it.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use uniproxy_import_base::diag::Diags;

use crate::cond::{Atom, Cond, Dep, Deps, TooLong};
use crate::files::{Front, TryFiles};
use crate::headers::HeadOp;
use crate::matcher::{self, Named, Set};
use crate::options::Options;
use crate::order::{Order, canonical};
use crate::source::Place;
use crate::tree::{Spot, Stmt, Word};
use crate::values::Sample;

/// The most steps over all ways of all sites: a few blocks that all may or may not match have many ways through.
const STEPS: usize = 50_000;

/// The most routes and rules of a site.
const ROUTES: usize = 500;
const RULES: usize = 5_000;

/// What is the same for all sites of a file.
pub struct Cx<'a> {
    pub diags: &'a mut Diags,
    pub place: &'a dyn Place,
    pub options: Options,
    pub order: Order,
    pub named_routes: HashMap<String, Stmt>,
    /// The lists of `basic_auth`: a name, and users with their hashes.
    pub lists: Vec<(String, Vec<(String, String)>)>,
    pub steps: usize,
    /// How many routes have been named: a name is unique in the whole configuration.
    pub names: usize,
    /// The address of the connection itself is asked for: behind trusted proxies `src` is who they say.
    pub wants_peer: bool,
    /// The directives that some request comes to.
    pub reached: HashSet<(String, Spot)>,
    /// What is to be said once has been said.
    pub said: Vec<&'static str>,
}

impl Cx<'_> {
    /// The sample with the address that a connection comes from, whoever it speaks for.
    pub fn peer(&mut self) -> &'static str {
        if self.options.trusted.is_empty() {
            return "src";
        }
        self.wants_peer = true;
        "var(sess.peer)"
    }

    pub fn once(&mut self, spot: &Spot, text: &'static str) {
        if !self.said.contains(&text) {
            self.said.push(text);
            spot.warn(self.diags, text);
        }
    }
}

/// A directive in the order of Caddy.
#[derive(Debug, Clone)]
pub struct Item {
    pub name: String,
    pub set: Option<Rc<Set>>,
    /// The words after the matcher.
    pub args: Vec<Word>,
    pub stmt: Stmt,
    /// The directives inside, for those that have some.
    pub inner: Vec<Item>,
}

impl Item {
    pub fn texts(&self) -> Vec<&str> {
        self.args.iter().map(|w| w.text.as_str()).collect()
    }

    pub fn spot(&self) -> &Spot {
        &self.stmt.spot
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    /// Without its condition.
    pub text: String,
    pub cond: Cond,
    /// What it changes.
    pub changes: Deps,
    pub spot: Spot,
}

impl Rule {
    pub fn line(&self) -> String {
        format!("{}{}", self.text, self.cond.suffix())
    }
}

/// What a route does. The values are YAML.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// The keys of a route with servers, or of one with files.
    Keys(Vec<(&'static str, String)>),
    /// A rule answers all that come here.
    Nothing,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RouteOut {
    pub name: Option<String>,
    pub cond: Cond,
    pub request: Vec<Rule>,
    pub response: Vec<Rule>,
    pub after: Vec<Rule>,
    pub action: Action,
    /// `max_body` and `forward_auth`.
    pub more: Vec<(&'static str, String)>,
    pub spot: Spot,
}

/// A site as far as its handlers go.
#[derive(Debug, Default)]
pub struct SiteOut {
    /// Several criteria under one name, any of which will do.
    pub acls: Vec<(String, Vec<String>)>,
    pub request: Vec<Rule>,
    pub after: Vec<Rule>,
    pub routes: Vec<RouteOut>,
    /// Routes that others ask by their names.
    pub helpers: Vec<RouteOut>,
    pub compress: Option<String>,
    /// Some way goes without `encode`.
    pub plain_ways: bool,
    /// Operations on headers for all routes, in the order of the directives.
    pub heads: Vec<HeadOp>,
    /// The path in its one spelling is asked for before any rule changes it.
    pub wants_path: bool,
    pub wants_original: bool,
    pub unique_id: bool,
    /// Fields of the log (`log_append`).
    pub fields: Vec<(String, String)>,
}

/// The path in its one spelling, in a variable.
#[derive(Debug, Clone, PartialEq)]
pub enum PathVar {
    /// As the client has sent it: `txn.path`, which the first rule of the site sets.
    Original,
    Known(String),
    /// A rule has changed the path since.
    Stale,
}

#[derive(Debug, Clone)]
pub struct Regexp {
    pub name: Option<String>,
    pub text: String,
    pub sample: Sample,
}

/// What `forward_auth` of a route says, as YAML, and the fields that get other names.
#[derive(Debug, Clone, PartialEq)]
pub struct Asked {
    pub value: String,
    pub renamed: Vec<(String, String)>,
    pub spot: Spot,
}

/// One way through the directives.
#[derive(Debug, Clone)]
pub struct State {
    /// Which requests go it, as the choice of the route sees them.
    pub cond: Cond,
    /// All requests go it: its rules are the site's.
    pub at_site: bool,
    /// Rules of the route that it will end in.
    pub pending: Vec<Rule>,
    /// What these change.
    pub changed: Deps,
    pub path: PathVar,
    pub heads: Vec<HeadOp>,
    /// The first that matches counts.
    pub roots: Vec<(Cond, String)>,
    /// How many of them the block has given that the way is in.
    pub root_at: usize,
    /// The largest bodies: all that match count.
    pub bodies: Vec<(Cond, u64)>,
    pub asked: Vec<(Cond, Asked)>,
    pub regexps: Vec<Regexp>,
    pub encoded: bool,
    pub try_files: Option<TryFiles>,
    /// Files in front of the servers that follow.
    pub front: Option<Front>,
    /// Rules on the answer of a server or a file, before those for its headers.
    pub answers: Vec<Rule>,
    /// Some of its requests have been answered already.
    pub thinned: bool,
    /// So many of the next `rewrite` have been done with the one before them.
    pub rewritten: usize,
}

impl State {
    pub fn new() -> State {
        State {
            cond: Cond::always(),
            at_site: true,
            pending: Vec::new(),
            changed: Deps::new(),
            path: PathVar::Original,
            heads: Vec::new(),
            roots: Vec::new(),
            root_at: 0,
            bodies: Vec::new(),
            asked: Vec::new(),
            regexps: Vec::new(),
            encoded: false,
            try_files: None,
            front: None,
            answers: Vec::new(),
            thinned: false,
            rewritten: 0,
        }
    }
}

/// The directives that come after a block that nothing in it has ended.
#[derive(Clone, Copy)]
pub struct Rest<'r> {
    items: &'r [Item],
    /// One of the `handle` of these has matched: the others are passed over.
    handled: bool,
    next: Option<&'r Rest<'r>>,
}

pub struct Flow<'a, 'b> {
    pub cx: &'b mut Cx<'a>,
    pub site: SiteOut,
    /// The variables of `map`, by their placeholders.
    pub mapped: HashMap<String, String>,
    vars: usize,
    /// Fields that the site writes, and some routes as well: the variables that say so.
    pub owned: Vec<String>,
    /// The number of the next block of headers.
    pub blocks: usize,
    /// The conditions of the blocks `handle_response` of the proxy that is being read.
    pub unanswered: Vec<Cond>,
    /// The last directive on the way.
    last: Spot,
    /// Rules of the site answer some requests.
    pub answered: bool,
    /// An error has ended the walk.
    pub stopped: bool,
}

impl<'a, 'b> Flow<'a, 'b> {
    pub fn new(cx: &'b mut Cx<'a>) -> Flow<'a, 'b> {
        Flow { cx, site: SiteOut::default(), mapped: HashMap::new(), vars: 0, owned: Vec::new(), blocks: 0, unanswered: Vec::new(), last: Spot::default(), answered: false, stopped: false }
    }

    /// All directives of a site.
    pub fn walk(&mut self, items: &[Item], st: State) {
        self.run(items, false, None, st);
    }

    pub fn new_var(&mut self, kind: &str) -> String {
        self.vars += 1;
        format!("txn.{kind}{}", self.vars)
    }

    /// Adds a rule at this point of the way.
    pub fn rule(&mut self, st: &mut State, text: String, cond: Cond, changes: impl IntoIterator<Item = Dep>, spot: &Spot) {
        if cond.is_never() {
            return;
        }
        let rule = Rule { text, cond, changes: changes.into_iter().collect(), spot: spot.clone() };
        if st.at_site {
            self.site.request.push(rule);
        } else {
            st.changed.extend(rule.changes.iter().cloned());
            st.pending.push(rule);
        }
    }

    /// A condition, or an error at `spot`.
    pub fn sane(&mut self, cond: Result<Cond, TooLong>, spot: &Spot) -> Option<Cond> {
        if cond.is_err() {
            spot.error(self.cx.diags, "условие слишком сложное: после раскрытия not и списков в нём больше 64 вариантов");
        }
        cond.ok()
    }

    /// The condition of a directive at this point of the way.
    pub fn cond_of(&mut self, st: &mut State, set: Option<&Rc<Set>>, spot: &Spot) -> Option<Cond> {
        match set {
            None => Some(Cond::always()),
            Some(set) => {
                if set.parts.is_empty() {
                    spot.error(self.cx.diags, "матчер пуст");
                    return None;
                }
                self.test(st, set)
            }
        }
    }

    /// The same as one test that later rules do not change the answer of.
    pub fn kept(&mut self, st: &mut State, cond: Cond, spot: &Spot) -> Cond {
        let lasts = cond.single().is_some_and(|a| a.deps.iter().all(|d| matches!(d, Dep::Var(_))));
        if cond.is_always() || cond.is_never() || lasts { cond } else { self.noted(st, cond, spot) }
    }

    /// The same, and only for the requests that come as far as this.
    pub fn noted(&mut self, st: &mut State, cond: Cond, spot: &Spot) -> Cond {
        let var = self.new_var("m");
        self.rule(st, format!("set-var({var}) bool(true)"), cond, [Dep::Var(var.clone())], spot);
        Cond::of(Atom::is_set(&var))
    }

    /// The way of the requests for which `cond` holds; `st` is that of the others, which come after them.
    pub fn branch(&mut self, st: &mut State, cond: &Cond, spot: &Spot) -> Option<State> {
        // What is moved to the rules of the site is done for both.
        if cond.depends_on(&st.changed) {
            self.lift(st, spot)?;
        }
        let mut inside = st.clone();
        st.at_site = false;
        self.select(&mut inside, cond, spot)?;
        Some(inside)
    }

    /// Only the requests for which `cond` holds go on this way.
    fn select(&mut self, st: &mut State, cond: &Cond, spot: &Spot) -> Option<()> {
        if cond.depends_on(&st.changed) {
            self.lift(st, spot)?;
        }
        let both = st.cond.and(cond);
        st.cond = self.sane(both, spot)?;
        st.at_site = false;
        Some(())
    }

    /// Moves the rules of the way so far to those of the site, which run before a route is chosen.
    fn lift(&mut self, st: &mut State, spot: &Spot) -> Option<()> {
        if !st.asked.is_empty() {
            spot.error(self.cx.diags, "условие зависит от того, что меняется после forward_auth: UniProxy выбирает маршрут до вопроса к сервису входа");
            return None;
        }
        // The requests of the routes before this one are not for this way, whatever its condition says.
        let mark = self.new_var("way");
        let all: Vec<&Cond> = self.site.routes.iter().map(|r| &r.cond).collect();
        let is_said = |i: usize, cond: &Cond| all.iter().enumerate().any(|(j, c)| j != i && cond.is_within(c) && (!c.is_within(cond) || j < i));
        let earlier: Vec<Cond> = all.iter().enumerate().filter(|(i, c)| !is_said(*i, c)).map(|(_, c)| (*c).clone()).collect();
        let changes = Deps::from([Dep::Var(mark.clone())]);
        for cond in earlier {
            self.site.request.push(Rule { text: format!("set-var({mark},ifnotexists) int(0)"), cond, changes: changes.clone(), spot: spot.clone() });
        }
        self.site.request.push(Rule { text: format!("set-var({mark},ifnotexists) int(1)"), cond: st.cond.clone(), changes, spot: spot.clone() });
        let here = Atom::new(&format!("var({mark}) -m int 1"), [Dep::Var(mark)]);
        // What the rules change must not bring a request back to an earlier route.
        let changed = std::mem::take(&mut st.changed);
        for route in &mut self.site.routes {
            if route.cond.depends_on(&changed)
                && let Ok(cond) = route.cond.and(&Cond::of(here.clone().not()))
            {
                route.cond = cond;
            }
        }
        let here = Cond::of(here);
        // An answer of these rules comes without a route: the headers are the site's as well.
        for op in std::mem::take(&mut st.heads) {
            let cond = here.and(&op.cond);
            let cond = self.sane(cond, &op.spot)?;
            self.site.heads.push(HeadOp { cond, ..op });
        }
        for rule in std::mem::take(&mut st.pending) {
            let cond = here.and(&rule.cond);
            let cond = self.sane(cond, &rule.spot)?;
            let text = self.marked_for_site(rule.text);
            self.site.request.push(Rule { text, cond, ..rule });
        }
        st.cond = here;
        Some(())
    }

    /// Does what the way has gathered now: what comes next runs before the rules of a route.
    pub fn settle(&mut self, st: &mut State, spot: &Spot) -> Option<()> {
        self.lift(st, spot)
    }

    /// The variable with the path as it is at this point, in one spelling: decoded, without double slashes.
    pub fn path_var(&mut self, st: &mut State, spot: &Spot) -> Sample {
        match &st.path {
            PathVar::Original => {
                self.site.wants_path = true;
                Sample::var("txn.path")
            }
            PathVar::Known(var) => Sample::var(var),
            PathVar::Stale => {
                let var = self.new_var("path");
                self.rule(st, format!("set-var({var}) {PLAIN_PATH}"), Cond::always(), [Dep::Var(var.clone())], spot);
                st.path = PathVar::Known(var.clone());
                Sample::var(&var)
            }
        }
    }

    fn run(&mut self, items: &[Item], handled: bool, next: Option<&Rest<'_>>, mut st: State) {
        st.root_at = 0;
        for (i, item) in items.iter().enumerate() {
            self.cx.steps += 1;
            if self.stopped {
                return;
            }
            if self.cx.steps > STEPS || self.site.routes.len() > ROUTES || self.site.request.len() > RULES {
                item.spot().error(self.cx.diags, "у запроса слишком много путей через эти блоки: каждый блок с матчером, из которого можно выйти, удваивает их число. Закончите блоки ответом или замените route на handle");
                self.stopped = true;
                return;
            }
            self.last = item.spot().clone();
            self.cx.reached.insert((item.name.clone(), self.last.clone()));
            let after = Rest { items: &items[i + 1..], handled, next };
            match item.name.as_str() {
                "handle" if handled => {}
                "handle" | "handle_path" | "route" | "invoke" => {
                    if item.name == "handle_path" && handled {
                        continue;
                    }
                    let is_handle = item.name.starts_with("handle");
                    let rest = Rest { handled: handled || is_handle, ..after };
                    if self.files_first(item, &mut st) {
                        continue;
                    }
                    let Some(cond) = self.cond_of(&mut st, item.set.as_ref(), item.spot()) else { continue };
                    if cond.is_never() {
                        continue;
                    }
                    if cond.is_always() {
                        // (The rules of a `route` or a `handle` for all are still those of the site.)
                        return self.run(&item.inner, false, Some(&rest), st);
                    }
                    if let Some(inside) = self.branch(&mut st, &cond, item.spot()) {
                        self.run(&item.inner, false, Some(&rest), inside);
                    }
                }
                _ => match self.step(item, &after, st) {
                    Some(left) => st = left,
                    None => return,
                },
            }
        }
        match next {
            Some(rest) => self.run(rest.items, rest.handled, rest.next, st),
            None => self.nothing_left(st),
        }
    }

    /// What Caddy answers when no handler has: an empty 200.
    fn nothing_left(&mut self, mut st: State) {
        let spot = self.last.clone();
        if let Some(front) = st.front.take() {
            return self.files_alone(st, front, &spot);
        }
        if st.try_files.is_some() {
            spot.error(self.cx.diags, "после try_files нет ни file_server, ни php_fastcgi, ни reverse_proxy, который принимал бы все пути");
            return;
        }
        self.rule(&mut st, "return status 200".into(), Cond::always(), [], &spot);
        self.end(st, Action::Nothing, crate::headers::Kind::Own, &spot);
    }

    /// Whether `rest` has a directive of this name that is not next.
    pub fn is_later(rest: &Rest<'_>, name: &str) -> bool {
        rest.items.iter().skip_while(|i| i.name == name).any(|i| i.name == name)
    }

    /// The directives of this name that follow at once.
    pub fn following<'r>(rest: &Rest<'r>, name: &str) -> &'r [Item] {
        let n = rest.items.iter().take_while(|i| i.name == name).count();
        &rest.items[..n]
    }

    /// The way ends in a route that does `action`. The settings that hold for some of its requests alone make
    /// routes of their own before it.
    pub fn end(&mut self, st: State, action: Action, kind: crate::headers::Kind, spot: &Spot) {
        let mut st = st;
        if let Some(at) = st.asked.iter().position(|(cond, _)| !cond.is_always()) {
            if st.asked.len() > 1 {
                spot.error(self.cx.diags, "несколько forward_auth на одном пути: UniProxy спрашивает один сервис");
                return;
            }
            let (cond, asked) = st.asked.remove(at);
            if let Some(inside) = self.branch(&mut st, &cond, spot) {
                let inside = State { asked: vec![(Cond::always(), asked)], ..inside };
                self.end(inside, action.clone(), kind, spot);
            }
        } else if st.asked.len() > 1 {
            spot.error(self.cx.diags, "несколько forward_auth на одном пути: UniProxy спрашивает один сервис");
            return;
        }
        st.bodies.sort_by_key(|(_, size)| *size);
        if let Some((cond, size)) = st.bodies.first().filter(|(cond, _)| !cond.is_always()).cloned() {
            if let Some(inside) = self.branch(&mut st, &cond, spot) {
                let inside = State { bodies: vec![(Cond::always(), size)], ..inside };
                self.end(inside, action.clone(), kind, spot);
            }
            st.bodies.remove(0);
            return self.end(st, action, kind, spot);
        }
        let mut more = Vec::new();
        if let Some((_, size)) = st.bodies.first() {
            more.push(("max_body", uniproxy_import_base::text::size(*size)));
        }
        if let Some((_, asked)) = st.asked.first().cloned() {
            more.push(("forward_auth", asked.value));
            // The fields that the service has set come under the names that it uses.
            let rename = asked.renamed.iter().flat_map(|(from, to)| {
                let rule = |text: String, cond: Cond| Rule { text, cond, changes: Deps::new(), spot: asked.spot.clone() };
                [
                    rule(format!("del-header {to}"), Cond::always()),
                    rule(format!("set-header {to} %[req.fhdr({from})]"), Cond::of(Atom::new(&format!("req.hdr({from}) -m found"), []))),
                    rule(format!("del-header {from}"), Cond::always()),
                ]
            });
            st.pending.splice(0..0, rename);
        }
        if !st.encoded && !matches!(action, Action::Nothing) {
            self.site.plain_ways = true;
        }
        let (heads, after) = self.heads_of(&st, kind);
        let response = st.answers.drain(..).chain(heads).collect();
        self.site.routes.push(RouteOut { name: None, cond: st.cond, request: st.pending, response, after, action, more, spot: spot.clone() });
    }

    /// A name for a route that others ask.
    pub fn new_name(&mut self, kind: &str) -> String {
        self.cx.names += 1;
        format!("{kind}_{}", self.cx.names)
    }
}

/// The path as the matchers of Caddy see it.
pub const PLAIN_PATH: &str = "path,url_dec,regsub(//+,/,g)";

/// The directives of a block as items, in the order of Caddy if they are `sorted`.
pub fn items(cx: &mut Cx<'_>, block: &[Stmt], around: &Named, sorted: bool, inside: usize) -> Vec<Item> {
    let known = Rc::new(matcher::definitions(block, around, cx.diags));
    let mut out = Vec::new();
    for stmt in block.iter().filter(|s| !s.name().starts_with('@')) {
        if let Some(item) = item(cx, stmt, &known, inside) {
            out.push(item);
        }
    }
    if sorted {
        let order = cx.order.clone();
        order.sort(&mut out, |item: &Item| (item.name.as_str(), item.set.as_ref()));
    }
    out
}

/// Named routes in named routes.
const DEEPEST: usize = 16;

fn item(cx: &mut Cx<'_>, stmt: &Stmt, known: &Rc<Named>, inside: usize) -> Option<Item> {
    let written = stmt.name();
    if cx.order.place(written).is_none() {
        let text = match written {
            "tls" | "bind" | "log" | "handle_errors" => format!("{written} пишется прямо в блоке сайта"),
            _ => format!("неизвестная директива \"{written}\": её нет в Caddy без плагинов, и что она делает, импорт не знает"),
        };
        stmt.spot.error(cx.diags, text);
        return None;
    }
    let (set, args) = matcher_token(cx, stmt, known)?;
    let mut item = Item { name: canonical(written).to_owned(), set, args, stmt: stmt.clone(), inner: Vec::new() };
    let texts = item.texts().join(" ");
    match written {
        "handle" | "route" => {
            if !texts.is_empty() {
                stmt.spot.error(cx.diags, format!("{written}: лишнее \"{texts}\""));
            }
            item.inner = items(cx, stmt.body(), known, written == "handle", inside);
        }
        "handle_path" => {
            let path = item.set.as_ref().and_then(|set| if set.name.is_none() { set.single_path().map(str::to_owned) } else { None });
            let Some(path) = path else {
                stmt.spot.error(cx.diags, "handle_path: нужен один путь, например /api/*");
                return None;
            };
            let prefix = path.trim_end_matches('*').to_owned();
            let word = |text: &str| Word { text: text.to_owned(), plain: true };
            let strip = Item { name: "uri".into(), set: None, args: vec![word("strip_prefix"), word(&prefix)], stmt: stmt.clone(), inner: Vec::new() };
            item.inner = vec![strip];
            item.inner.extend(items(cx, stmt.body(), known, true, inside));
        }
        "invoke" => {
            let Some(route) = cx.named_routes.get(&texts).cloned() else {
                stmt.spot.error(cx.diags, format!("invoke: нет маршрута &({texts})"));
                return None;
            };
            if inside >= DEEPEST {
                stmt.spot.error(cx.diags, "invoke: маршруты вызывают друг друга слишком глубоко");
                return None;
            }
            item.inner = items(cx, route.body(), &Named::new(), true, inside + 1);
        }
        _ => {}
    }
    Some(item)
}

/// The matcher of a directive, and the words after it.
fn matcher_token(cx: &mut Cx<'_>, stmt: &Stmt, known: &Named) -> Option<(Option<Rc<Set>>, Vec<Word>)> {
    let args = &stmt.words[1..];
    let all = || (None, args.to_vec());
    // The only word of these is what they are about, and not whom.
    let is_alone = args.len() == 1 && matches!(stmt.name(), "rewrite" | "redir" | "root");
    let Some(first) = args.first().map(|w| w.text.as_str()).filter(|_| stmt.name() != "try_files") else { return Some(all()) };
    if first == "*" {
        return Some((None, args[1..].to_vec()));
    }
    if let Some(name) = first.strip_prefix('@') {
        let Some(set) = known.get(name) else {
            stmt.spot.error(cx.diags, format!("матчер @{name} не определён"));
            return None;
        };
        return Some((Some(set.clone()), args[1..].to_vec()));
    }
    if first.starts_with('/') && !is_alone {
        return Some((Some(Rc::new(Set::of_path(first, &stmt.spot))), args[1..].to_vec()));
    }
    Some(all())
}
