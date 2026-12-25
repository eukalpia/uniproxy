//! `id` and `guid` of a frontend, backend or listen section (HAProxy proxy keywords). Their
//! checks across the configuration are in the config crate and in guids.rs.

use uniproxy_config::model::Guid;

use super::{Ctx, Proxy, server::guid_is_valid};
use crate::lexer::Word;

/// `id <n>`: from 1 to 4294967295, written once. `guid <string>`: as a server's guid.
pub(super) fn proxy_ident(p: &mut Proxy, kw: &str, args: &[Word], line: usize, cx: &mut Ctx<'_>) {
    let Some(v) = args.first().map(|w| w.text.as_str()) else {
        cx.diags.error(line, format!("{kw}: нужно значение"));
        return;
    };
    if args.len() > 1 {
        cx.diags.error(line, format!("{kw}: лишние слова после значения"));
        return;
    }
    match kw {
        "id" => match v.parse::<u64>() {
            Ok(n @ 1..=4_294_967_295) if p.ident.id_at.is_none() => {
                p.ident.id = n as u32;
                p.ident.id_at = Some((line, 0));
            }
            Ok(_) if p.ident.id_at.is_some() => cx.diags.error(line, "id: уже задан в этой секции"),
            _ => cx.diags.error(line, "id: ожидалось число от 1 до 4294967295"),
        },
        _ => {
            if !guid_is_valid(v) {
                cx.diags.error(line, "guid: от 1 до 127 символов из букв, цифр, '.', ':', '_' и '-'");
            } else if p.ident.guid.is_some() {
                cx.diags.error(line, "guid: уже задан в этой секции");
            } else {
                p.ident.guid = Some(Guid { value: v.to_string(), line, col: 0 });
            }
        }
    }
}
