//! `show table`, `set table`, `clear table`: the names, filters and data of stick tables.

use super::invalid;
use crate::command::{Command, DataFilter, TableKey, TableQuery};

const MAX_DATA_FILTERS: usize = 4;

/// The word after `ptr`.
fn parse_ptr(text: Option<&&str>) -> Result<TableKey, Command> {
    let digits = text.and_then(|t| t.strip_prefix("0x")).ok_or_else(|| invalid("Pointer expected (0xffff notation)"))?;
    u64::from_str_radix(digits, 16).map(TableKey::Ptr).map_err(|_| invalid("Malformed ptr."))
}

/// Parses `data.<type> <op> <value>`, `key <key>` and `ptr <ptr>` filters, in any order.
pub(super) fn parse_filters(rest: &[&str]) -> Result<(Vec<DataFilter>, Option<TableKey>), Command> {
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
            key = Some(TableKey::from(*k));
            i += 2;
        } else if tok == "ptr" {
            key = Some(parse_ptr(rest.get(i + 1))?);
            i += 2;
        } else {
            return Err(invalid(format!("Unexpected argument '{tok}'.")));
        }
    }
    Ok((filters, key))
}

pub(super) fn parse_show_table(rest: &[&str]) -> Command {
    let (name, tail) = match rest.first() {
        Some(&first) if !matches!(first, "key" | "ptr") && !first.starts_with("data.") => {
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
        ["key", key, pairs @ ..] => (TableKey::from(*key), pairs),
        ["ptr", rest @ ..] => match parse_ptr(rest.first()) {
            Ok(ptr) => (ptr, rest.get(1..).unwrap_or_default()),
            Err(e) => return e,
        },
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
        key,
        data,
    }
}
