//! `show table`, `set table`, `clear table`: the names, filters and data of stick tables.

use super::invalid;
use crate::command::{Command, DataFilter, TableQuery};

const MAX_DATA_FILTERS: usize = 4;

/// Parses `data.<type> <op> <value>` and `key <key>` filters, in any order.
pub(super) fn parse_filters(rest: &[&str]) -> Result<(Vec<DataFilter>, Option<String>), Command> {
    let mut filters = Vec::new();
    let mut key = None;
    let mut i = 0;
    while i < rest.len() {
        let tok = rest[i];
        if let Some(data_type) = tok.strip_prefix("data.") {
            let (Some(op), Some(value)) = (rest.get(i + 1), rest.get(i + 2)) else {
                return Err(invalid(format!("'{tok}' expects <operator> <value>.")));
            };
            if !matches!(*op, "eq" | "ne" | "le" | "ge" | "lt" | "gt") {
                return Err(invalid(format!(
                    "Unknown operator '{op}'. Use eq, ne, le, ge, lt or gt."
                )));
            }
            if data_type.is_empty() {
                return Err(invalid("'data.' needs a data type name."));
            }
            filters.push(DataFilter {
                data_type: data_type.to_string(),
                op: (*op).to_string(),
                value: (*value).to_string(),
            });
            if filters.len() > MAX_DATA_FILTERS {
                return Err(invalid(format!(
                    "Too many data filters: at most {MAX_DATA_FILTERS} are accepted."
                )));
            }
            i += 3;
        } else if tok == "key" {
            let Some(k) = rest.get(i + 1) else {
                return Err(invalid("'key' expects a key value."));
            };
            key = Some((*k).to_string());
            i += 2;
        } else {
            return Err(invalid(format!("Unexpected argument '{tok}'.")));
        }
    }
    Ok((filters, key))
}

pub(super) fn parse_show_table(rest: &[&str]) -> Command {
    let (name, tail) = match rest.first() {
        Some(&first) if first != "key" && !first.starts_with("data.") => {
            (Some(first.to_string()), &rest[1..])
        }
        _ => (None, rest),
    };
    match parse_filters(tail) {
        Ok((filters, key)) => Command::ShowTable(TableQuery { name, filters, key }),
        Err(e) => e,
    }
}

pub(super) fn parse_set_table(name: &str, rest: &[&str]) -> Command {
    let (key, pairs) = match rest {
        ["key", key, pairs @ ..] => (*key, pairs),
        ["ptr", ..] => {
            return Command::Unsupported {
                name: "set table ptr".into(),
            };
        }
        _ => return invalid("'set table' expects <table> key <key> [data.<type> <value>]*."),
    };
    if pairs.len() % 2 != 0 {
        return invalid("'set table': every data.<type> needs a value.");
    }
    let mut data = Vec::new();
    for pair in pairs.chunks(2) {
        let Some(dt) = pair[0].strip_prefix("data.") else {
            return invalid(format!(
                "'set table': expected data.<type>, got '{}'.",
                pair[0]
            ));
        };
        data.push((dt.to_string(), pair[1].to_string()));
    }
    Command::SetTable {
        name: name.into(),
        key: key.into(),
        data,
    }
}
