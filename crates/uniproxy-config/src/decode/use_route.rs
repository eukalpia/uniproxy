//! `use_route` с именем: такой маршрут должен быть, и он не ведёт дальше.

use std::collections::HashMap;

use crate::error::{Diags, Pos};
use crate::model::{Action, Site};

pub(super) fn check(d: &mut Diags, sites: &[Site]) {
    let routes = || sites.iter().flat_map(|s| &s.routes);
    let named: HashMap<&str, &Action> = routes().filter_map(|r| Some((r.name.as_ref()?.name.as_str(), &r.action))).collect();
    for r in routes() {
        let Action::Use(name) = &r.action else { continue };
        // (A format is not known before a request comes.)
        if name.text.contains('%') {
            continue;
        }
        let at = Pos { line: name.line, col: name.col };
        match named.get(name.text.as_str()) {
            Some(Action::Use(_)) => d.err(at, format!("use_route: маршрут \"{}\" сам берёт другой маршрут", name.text), Some("назовите сразу тот, у которого есть to, files или redirect".into())),
            Some(Action::Stats(_)) => d.err(at, format!("use_route: маршрут \"{}\" — страница статистики, её находят только по её uri", name.text), None),
            Some(_) => {}
            None => d.err(at, format!("use_route: нет маршрута с именем \"{}\"", name.text), Some("имя маршрута — его ключ name".into())),
        }
    }
}
