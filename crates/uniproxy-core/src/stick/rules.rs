//! The `stick:` lines of a route or a listener, compiled against the stick tables of the
//! configuration, and what they do to a request or a connection: the server a match rule finds,
//! and the entries the store rules keep until a server has answered. HTTP routes and TCP
//! listeners share it; they differ only in the samples they can read ([`Reads`]).

use std::sync::Arc;

use uniproxy_acl::cond::{AclSet, Condition, Expr};
use uniproxy_acl::conv::Scratch;
use uniproxy_acl::ctx::Ctx;
use uniproxy_acl::sample::Sample;
use uniproxy_config::model::RuleText;
use uniproxy_rules::{Pos, StickKind, parse_sticks};
use uniproxy_stick::{DataType, StickTable, Value};

use super::Tables;
use super::key::{castable, converted, with_key};
use crate::lb::Server;

/// Most entries one request or connection stores, request and response together (HAProxy's
/// `store[8]`).
pub const MAX_STORES: usize = 8;

/// What the lines may read of the exchange: a request has its response, a connection only what
/// it has sent so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reads {
    /// HTTP: `store-response` sees the response.
    Request,
    /// TCP: no response is read yet, so `store-response` is an error.
    Connection,
}

/// One stick rule with its table.
pub struct StickRule {
    pub kind: StickKind,
    pub expr: Expr,
    pub table: Arc<StickTable>,
    pub cond: Option<Condition>,
}

/// The stick rules of one route or listener, in config order.
pub struct RouteSticks {
    pub rules: Vec<StickRule>,
    /// Some rule stores what the response carries: the rules need the response.
    pub stores_response: bool,
}

/// Compiles the stick lines whose servers are `servers`. `None` when there are no lines, or when
/// they have errors (the errors are in `errors`, each with its file and line).
pub fn compile(texts: &[RuleText], acls: &AclSet, tables: &Tables, servers: &[Arc<Server>], reads: Reads, errors: &mut Vec<String>) -> Option<Box<RouteSticks>> {
    if texts.is_empty() {
        return None;
    }
    let lines: Vec<(&str, Pos)> = texts.iter().map(|t| (t.text.as_str(), Pos { file: t.file.clone(), line: t.line as u32 })).collect();
    let parsed = match parse_sticks(&lines, acls) {
        Ok(p) => p,
        Err(es) => {
            errors.extend(es.iter().map(|e| format!("{}: {}", e.pos, e.message)));
            return None;
        }
    };
    let mut ok = true;
    let mut rules = Vec::with_capacity(parsed.len());
    for rule in parsed {
        let at = format!("{}:{}: stick {}", texts[rule.line].file, texts[rule.line].line, texts[rule.line].text);
        if rule.kind == StickKind::StoreResponse && reads == Reads::Connection {
            errors.push(format!("{at}: store-response в TCP не поддержан: ответ сервера здесь не читается"));
            ok = false;
            continue;
        }
        let table = match rule.table.as_deref() {
            Some(name) => tables.get(name),
            None if tables.len() == 1 => tables.values().next(),
            None => {
                errors.push(format!("{at}: нет table, а таблиц {}: укажите table <имя>", tables.len()));
                ok = false;
                continue;
            }
        };
        let Some(table) = table else {
            errors.push(format!("{at}: нет stick-таблицы \"{}\"", rule.table.as_deref().unwrap_or("")));
            ok = false;
            continue;
        };
        if !table.schema().data.iter().any(|(ty, _)| *ty == DataType::ServerId) {
            errors.push(format!("{at}: таблица \"{}\" не хранит server_id: добавьте server_id в store", table.schema().name));
            ok = false;
            continue;
        }
        if !castable(rule.expr.out(), table.schema().key_type) {
            errors.push(format!("{at}: тип {:?} не подходит к ключу таблицы \"{}\"", rule.expr.out(), table.schema().name));
            ok = false;
            continue;
        }
        rules.push(StickRule { kind: rule.kind, expr: rule.expr, table: Arc::clone(table), cond: rule.condition });
    }
    if !ok {
        return None;
    }
    if let Err(e) = check_ids(servers) {
        errors.push(format!("{}:{}: stick: {e}", texts[0].file, texts[0].line));
        return None;
    }
    let stores_response = rules.iter().any(|r| r.kind == StickKind::StoreResponse);
    Some(Box::new(RouteSticks { rules, stores_response }))
}

/// The servers must have different stick ids: a table keeps one id per server, and two servers
/// with the same id would be one server to it.
fn check_ids(servers: &[Arc<Server>]) -> Result<(), String> {
    let mut seen: Vec<(i32, &str)> = Vec::with_capacity(servers.len());
    for s in servers {
        let id = s.stick_id();
        if let Some((_, other)) = seen.iter().find(|(i, _)| *i == id) {
            return Err(format!("серверы \"{other}\" и \"{}\" получают один stick-id; переименуйте один из них", s.name()));
        }
        seen.push((id, s.name()));
    }
    Ok(())
}

/// Milliseconds on the clock of the stick tables, which starts at `epoch`.
pub fn clock(epoch: std::time::Instant) -> u64 {
    uniproxy_rt::now().saturating_duration_since(epoch).as_millis() as u64
}

/// The stick state of one request or connection: the server ids that match rules found, and the
/// entries to write once a server has answered.
#[derive(Default)]
pub struct Sticking {
    /// The servers that match rules found, in rule order.
    found: Vec<Named>,
    /// Entries to write once a server has answered.
    stores: Vec<Store>,
}

/// How an entry names a server: the id, and whether that is of its address (`srvkey: addr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    pub id: i32,
    pub by_address: bool,
}

impl Named {
    pub fn is(self, server: &Server) -> bool {
        self.id == server.stick_id_as(self.by_address)
    }
}

struct Store {
    table: Arc<StickTable>,
    /// The key, already in the table's key type.
    key: Sample<'static>,
    /// From a store-response rule.
    response: bool,
}

impl Sticking {
    /// The servers that match rules found, in order.
    pub fn hits(&self) -> &[Named] {
        &self.found
    }

    /// Whether a match rule has found `server`.
    pub fn found(&self, server: &Server) -> bool {
        self.found.iter().any(|named| named.is(server))
    }

    /// Whether there is nothing to write.
    pub fn is_empty(&self) -> bool {
        self.stores.is_empty()
    }

    /// Writes the stored entries with the server that answered.
    pub fn commit(self, server: &Server, now: u64) {
        for st in self.stores {
            let Some(entry) = with_key(st.table.schema().key_type, &st.key, |k| st.table.lookup_or_insert(k, now).ok()).flatten() else {
                continue;
            };
            // A failed write leaves the entry as it was.
            let id = server.stick_id_as(st.table.options().servers_by_address);
            let _ = entry.set(DataType::ServerId, 0, Value::Sint(id), now);
        }
    }

    fn has_store(&self, table: &Arc<StickTable>, response: bool) -> bool {
        self.stores.iter().any(|s| s.response == response && Arc::ptr_eq(&s.table, table))
    }
}

impl std::fmt::Debug for RouteSticks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteSticks").field("rules", &self.rules.len()).finish()
    }
}

impl RouteSticks {
    /// The request's rules: match rules look up the server of their entry, store-request rules
    /// take the key of the request.
    pub fn on_request(&self, ctx: &dyn Ctx, scratch: &mut Scratch, now: u64) -> Sticking {
        let mut st = Sticking::default();
        for rule in &self.rules {
            match rule.kind {
                StickKind::Match => match_rule(rule, ctx, scratch, now, &mut st),
                StickKind::StoreRequest => store_rule(rule, ctx, scratch, &mut st, false),
                StickKind::StoreResponse => {}
            }
        }
        st
    }

    /// The response's rules: store-response rules, which take their key from the response. A
    /// table can get one key from the request and one from the response.
    pub fn on_response(&self, ctx: &dyn Ctx, scratch: &mut Scratch, st: &mut Sticking) {
        for rule in self.rules.iter().filter(|r| r.kind == StickKind::StoreResponse) {
            store_rule(rule, ctx, scratch, st, true);
        }
    }
}

/// `stick match`: the entry of the key, if there is one, gives its server; the entry is
/// refreshed, as HAProxy's `stktable_touch_local` does.
fn match_rule(rule: &StickRule, ctx: &dyn Ctx, scratch: &mut Scratch, now: u64, st: &mut Sticking) {
    if rule.cond.as_ref().is_some_and(|c| !c.eval(ctx, scratch)) {
        return;
    }
    let Some(sample) = rule.expr.eval(ctx, scratch) else { return };
    let table = &rule.table;
    let found = with_key(table.schema().key_type, &sample, |k| table.lookup(k).ok().flatten())
        .flatten()
        .filter(|e| super::state::is_live(e, now));
    let Some(entry) = found else { return };
    entry.touch(now);
    if let Some(Value::Sint(id)) = entry.get(DataType::ServerId, now) {
        st.found.push(Named { id, by_address: table.options().servers_by_address });
    }
}

/// `stick store-request` and `stick store-response`. HAProxy keeps the first key per table and
/// kind, and at most [`MAX_STORES`] in all. The conditions of a table already stored are not
/// evaluated.
fn store_rule(rule: &StickRule, ctx: &dyn Ctx, scratch: &mut Scratch, st: &mut Sticking, response: bool) {
    if st.stores.len() >= MAX_STORES || st.has_store(&rule.table, response) {
        return;
    }
    if rule.cond.as_ref().is_some_and(|c| !c.eval(ctx, scratch)) {
        return;
    }
    let Some(sample) = rule.expr.eval(ctx, scratch) else { return };
    let Some(key) = converted(rule.table.schema().key_type, &sample) else { return };
    st.stores.push(Store { table: Arc::clone(&rule.table), key, response });
}
