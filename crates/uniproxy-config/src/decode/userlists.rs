//! Блок `userlists`: пользователи и их хеши.

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};

use super::util::{block, fields, get, string_list, text, valid_ident};

const USER_KEYS: &[&str] = &["password", "insecure_password", "groups"];

/// `userlists: { <список>: { <пользователь>: "<хеш>" | {password|insecure_password, groups} } }`.
pub(super) fn decode_userlists(d: &mut Diags, node: &Node) -> Vec<UserlistDef> {
    let Some(lists) = block(d, node) else { return Vec::new() };
    let mut out = Vec::new();
    for l in lists {
        if !valid_ident(&l.key) {
            d.err(l.key_pos, format!("неверное имя списка \"{}\"", l.key), Some("буквы, цифры, _ - . (до 64)".into()));
            continue;
        }
        let Some(users) = block(d, &l.value) else { continue };
        if users.is_empty() {
            d.err(l.key_pos, format!("список \"{}\" пуст", l.key), None);
            continue;
        }
        let mut defs = Vec::new();
        for u in users {
            if !valid_ident(&u.key) {
                d.err(u.key_pos, format!("неверное имя пользователя \"{}\"", u.key), Some("буквы, цифры, _ - . (до 64)".into()));
                continue;
            }
            let (password, groups) = match &u.value.kind {
                Kind::Scalar { .. } => match text(d, &u.value) {
                    Some(h) => (UserPassword::Hash(h.to_string()), Vec::new()),
                    None => continue,
                },
                Kind::Map(_) => {
                    let Some(f) = fields(d, &u.value, USER_KEYS) else { continue };
                    let pw = match (get(f, "password"), get(f, "insecure_password")) {
                        (Some(p), None) => text(d, &p.value).map(|h| UserPassword::Hash(h.to_string())),
                        (None, Some(p)) => text(d, &p.value).map(|h| UserPassword::Insecure(h.to_string())),
                        (Some(_), Some(_)) => {
                            d.err(u.key_pos, "password и insecure_password нельзя использовать вместе", None);
                            None
                        }
                        (None, None) => {
                            d.err(u.key_pos, "нужен password (хеш) или insecure_password", None);
                            None
                        }
                    };
                    let groups = match get(f, "groups") {
                        Some(g) => string_list(d, &g.value, "groups").map(|v| v.into_iter().map(|(s, _)| s).collect::<Vec<_>>()),
                        None => Some(Vec::new()),
                    };
                    let (Some(pw), Some(groups)) = (pw, groups) else { continue };
                    if let Some(bad) = groups.iter().find(|g| !valid_ident(g)) {
                        d.err(u.key_pos, format!("неверное имя группы \"{bad}\""), None);
                        continue;
                    }
                    (pw, groups)
                }
                _ => {
                    d.err(u.value.pos, "ожидался хеш пароля или блок {password, groups}", None);
                    continue;
                }
            };
            defs.push(UserDef { name: u.key.clone(), password, groups, file: d.file().to_string(), line: u.key_pos.line });
        }
        out.push(UserlistDef { name: l.key.clone(), users: defs });
    }
    out
}
