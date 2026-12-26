//! Building the stick tables of the configuration, and the data types of their `store` lines.

use std::sync::Arc;

use uniproxy_stick::{DataType, KeyType, StickTable, TableOptions, TableSchema};

use super::Tables;

/// Builds the tables of the config; errors name the file and line.
pub fn build_tables(config: &uniproxy_config::Config, threads: usize, errors: &mut Vec<String>) -> Tables {
    let mut out = Tables::new();
    for t in &config.stick_tables {
        let at = format!("{}:{}: stick_tables.{}", t.file, t.line, t.name);
        let key_type = match t.key_type.as_str() {
            "ip" => KeyType::Ip,
            "ipv6" => KeyType::Ipv6,
            "integer" => KeyType::Integer,
            "string" => KeyType::String,
            "binary" => KeyType::Binary,
            other => {
                errors.push(format!("{at}: type \"{other}\" (ip, ipv6, integer, string, binary)"));
                continue;
            }
        };
        let key_len = match key_type {
            KeyType::String | KeyType::Binary => t.len.unwrap_or(32) as usize,
            _ => 0,
        };
        let mut data = Vec::new();
        let mut gpc_rate_len = 0;
        let mut ok = true;
        for item in &t.store {
            match store_item(item) {
                Ok((ty, arg, extra)) => {
                    if let Some(n) = extra {
                        gpc_rate_len = n;
                    }
                    data.push((ty, arg));
                }
                Err(e) => {
                    errors.push(format!("{at}: store \"{item}\": {e}"));
                    ok = false;
                }
            }
        }
        if !ok {
            continue;
        }
        let schema = TableSchema {
            name: t.name.clone(),
            key_type,
            key_len,
            size: t.size as usize,
            expire: t.expire,
            nopurge: t.nopurge,
            peers: t.peers.is_some(),
            data,
            gpc_rate_len,
        };
        match StickTable::new(schema, threads.max(1)) {
            Ok(table) => {
                let options = TableOptions { byte_block: t.brates_factor, servers_by_address: t.servers_by_address };
                out.insert(t.name.clone(), Arc::new(table.with_options(options)));
            }
            Err(e) => errors.push(format!("{at}: {e}")),
        }
    }
    out
}

/// `http_req_rate(10s)`, `gpc(3)`, `gpc_rate(2,10s)`, `conn_cur`: (type, schema argument,
/// gpc_rate element count).
fn store_item(item: &str) -> Result<(DataType, Option<u32>, Option<u32>), String> {
    let (name, args) = match item.split_once('(') {
        Some((n, rest)) => (n.trim(), Some(rest.strip_suffix(')').ok_or("missing ')'")?)),
        None => (item.trim(), None),
    };
    let ty = DataType::from_name(name).ok_or_else(|| format!("unknown data type \"{name}\""))?;
    let ms = |s: &str| -> Result<u32, String> {
        let d = uniproxy_config::value::parse_duration(s.trim()).map_err(|e| e.message)?;
        u32::try_from(d.as_millis()).map_err(|_| "period too long".to_string())
    };
    let count = |s: &str| s.trim().parse::<u32>().map_err(|_| format!("\"{s}\" is not a count"));
    Ok(match (ty, args) {
        (DataType::GpcRate, Some(a)) => {
            let (n, period) = a.split_once(',').ok_or("gpc_rate(<count>,<period>)")?;
            (ty, Some(ms(period)?), Some(count(n)?))
        }
        (t, Some(a)) if t.is_array() => (t, Some(count(a)?), None),
        (t, Some(a)) if t.is_rate() => (t, Some(ms(a)?), None),
        (t, None) if t.is_rate() || t.is_array() => return Err("needs an argument".into()),
        (t, None) => (t, None, None),
        (_, Some(_)) => return Err("takes no argument".into()),
    })
}
