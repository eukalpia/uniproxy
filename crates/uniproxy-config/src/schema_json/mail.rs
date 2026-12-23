//! `mailers` and `alerts`: e-mail about the state of the servers.

use serde_json::{Value, json};

use super::object;

pub(super) fn mailers_schema() -> Value {
    json!({
        "type": "object",
        "description": "Секции mailers (HAProxy mailers): SMTP-серверы, куда уходят письма о смене состояния серверов.",
        "additionalProperties": object(json!({
            "servers": {
                "type": "array",
                "minItems": 1,
                "maxItems": 16,
                "items": { "type": "string", "minLength": 1, "description": "Адрес host:port или [ipv6]:port; имя хоста резолвится, как адреса серверов." },
                "description": "Каждое письмо отправляется каждому серверу по очереди."
            },
            "timeout": { "$ref": "#/$defs/duration", "description": "Весь диалог с одним сервером почты. По умолчанию 10s." }
        }), &["servers"])
    })
}

pub(super) fn alerts_schema() -> Value {
    object(json!({
        "mailers": { "type": "string", "minLength": 1, "description": "Имя секции mailers." },
        "from": { "type": "string", "pattern": "^[^\\s<>@]+@[^\\s<>@]+$", "description": "Адрес отправителя (конверт и заголовок From)." },
        "to": {
            "description": "Получатели (конверт и заголовок To): адрес или список.",
            "anyOf": [
                { "type": "string", "pattern": "^[^\\s<>@]+@[^\\s<>@]+$" },
                { "type": "array", "minItems": 1, "maxItems": 32, "items": { "type": "string", "pattern": "^[^\\s<>@]+@[^\\s<>@]+$" } }
            ]
        },
        "level": { "enum": ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"], "default": "alert", "description": "Самый серьёзный уровень, который уходит письмом. alert: письма о падении серверов." },
        "hostname": { "type": "string", "pattern": "^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$", "description": "Имя в EHLO и в Message-ID. По умолчанию имя машины." }
    }), &["mailers", "from", "to"])
}
