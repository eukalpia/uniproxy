//! The `stick:` lines of a route, compiled against the stick tables of the configuration. Every
//! check that needs a table is made here, so that a mistake is an error at load time.

use std::sync::Arc;

use uniproxy_acl::cond::{AclSet, Condition, Expr};
use uniproxy_config::model::RuleText;
use uniproxy_core::lb::Server;
use uniproxy_rules::{Pos, StickKind, parse_sticks};
use uniproxy_stick::{DataType, StickTable};

use super::Tables;
use super::key::castable;

/// A route's stick rules, in config order.
pub(crate) struct RouteSticks {
    pub(super) rules: Vec<StickRt>,
    /// Some rule stores what the response carries: the rules need the response.
    pub(crate) stores_response: bool,
}

/// One stick rule with its table.
pub(super) struct StickRt {
    pub(super) kind: StickKind,
    pub(super) expr: Expr,
    pub(super) table: Arc<StickTable>,
    pub(super) cond: Option<Condition>,
}

/// Compiles the stick lines of a route whose servers are `servers`. `None` when the route has no
/// stick rules, or when they have errors (the errors are in `errors`).
pub(crate) fn compile(texts: &[RuleText], acls: &AclSet, tables: &Tables, servers: &[Arc<Server>], errors: &mut Vec<String>) -> Option<Box<RouteSticks>> {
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
        rules.push(StickRt { kind: rule.kind, expr: rule.expr, table: Arc::clone(table), cond: rule.condition });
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

/// The servers of a route must have different stick ids: a table keeps one id per server, and
/// two servers with the same id would be one server to it.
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
