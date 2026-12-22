//! Блоки TLS: глобальный `tls`, `client_auth` и ручной сертификат.

use std::path::PathBuf;

use crate::error::Diags;
use crate::model::*;
use crate::syntax::{Kind, Node};
use crate::value;

use super::util::{fields, get, null_error, path_text, required, text, typed, validate_email};

const TLS_GLOBAL_KEYS: &[&str] = &["acme_email", "acme_ca", "storage", "min_version"];

const CLIENT_AUTH_KEYS: &[&str] = &["ca", "verify"];

const MANUAL_TLS_KEYS: &[&str] = &["cert", "key"];

pub(super) fn decode_global_tls(d: &mut Diags, node: &Node) -> Option<GlobalTls> {
    let entries = fields(d, node, TLS_GLOBAL_KEYS)?;
    let acme_email = match get(entries, "acme_email") {
        Some(e) => Some(typed(d, &e.value, validate_email)?),
        None => None,
    };
    let acme_ca = match get(entries, "acme_ca") {
        Some(e) => Some(typed(d, &e.value, value::parse_acme_ca)?),
        None => None,
    };
    let storage = match get(entries, "storage") {
        Some(e) => Some(typed(d, &e.value, value::parse_dir)?),
        None => None,
    };
    let min_version = match get(entries, "min_version") {
        Some(e) => typed(d, &e.value, value::parse_min_tls_version)?,
        None => MinTlsVersion::default(),
    };
    Some(GlobalTls { acme_email, acme_ca, storage, min_version })
}

/// `client_auth: { ca: <PEM>, verify: required | optional }`.
pub(super) fn decode_client_auth(d: &mut Diags, node: &Node) -> Option<ClientAuth> {
    let entries = fields(d, node, CLIENT_AUTH_KEYS)?;
    let ca = required(d, entries, node.pos, "ca").and_then(|n| text(d, n)).map(PathBuf::from);
    let required_ = match get(entries, "verify") {
        Some(e) => match text(d, &e.value) {
            Some("required") => Some(true),
            Some("optional") => Some(false),
            Some(v) => {
                d.err(e.value.pos, format!("недопустимое значение \"{v}\""), Some("допустимо: required, optional".into()));
                None
            }
            None => None,
        },
        None => Some(true),
    };
    Some(ClientAuth { ca: ca?, required: required_? })
}

pub(super) fn decode_tls(d: &mut Diags, node: &Node) -> Option<TlsMode> {
    match &node.kind {
        Kind::Scalar { text, .. } => match text.as_str() {
            "auto" => Some(TlsMode::Auto),
            "off" => Some(TlsMode::Off),
            other => {
                d.err(
                    node.pos,
                    format!("недопустимое значение \"{other}\""),
                    Some("допустимо: auto, off или блок с полями cert и key".into()),
                );
                None
            }
        },
        Kind::Map(_) => {
            let entries = fields(d, node, MANUAL_TLS_KEYS)?;
            let cert_node = required(d, entries, node.pos, "cert");
            let key_node = required(d, entries, node.pos, "key");
            let cert = cert_node.and_then(|n| path_text(d, n));
            let key = key_node.and_then(|n| path_text(d, n));
            Some(TlsMode::Manual {
                cert: cert?,
                key: key?,
            })
        }
        Kind::Null => {
            null_error(d, node);
            None
        }
        Kind::Invalid => None,
        Kind::Seq(_) => {
            d.err(
                node.pos,
                "недопустимое значение",
                Some("допустимо: auto, off или блок с полями cert и key".into()),
            );
            None
        }
    }
}
