//! `dns`.

use serde_json::{Value, json};

use super::object;

pub(super) fn dns_schema() -> Value {
    let mut main = resolver();
    main["zones"] = json!({
        "type": "object",
        "additionalProperties": object(resolver(), &["servers"]),
        "description": "Свои DNS-серверы для домена и всего, что ниже: consul, corp.example. Остальное берётся из dns."
    });
    main["accept"] = json!({
        "enum": ["ipv4", "ipv6", "ipv4,ipv6", "ipv6,ipv4", "auto"],
        "default": "ipv4,ipv6",
        "description": "Адреса каких семейств вообще годятся, для всех имён процесса (dns-accept-family в HAProxy). Других не спрашивают и не берут. auto: IPv6, только пока у системы есть путь к нему."
    });
    let mut schema = object(main, &[]);
    schema["description"] = json!("Кого и как часто спрашивать об адресах серверов, заданных именем.");
    schema
}

/// `resolvers`: named servers for `do-resolve`, the keys of `dns` and `servers` required.
pub(super) fn resolvers_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": object(resolver(), &["servers"]),
        "description": "Именованные DNS-серверы для do-resolve (http-request, tcp-request content): имя, которое ищут по правилу, по ним."
    })
}

fn resolver() -> Value {
    let hold = |what: &str| json!({
        "anyOf": [{ "const": "forever" }, { "$ref": "#/$defs/duration" }],
        "default": "forever",
        "description": what
    });
    json!({
        "servers": {
            "description": "DNS-серверы: IP-адрес, порт по желанию. system (по умолчанию) — спрашивать систему, вместе с /etc/hosts и доменами поиска.",
            "anyOf": [{ "type": "string" }, { "type": "array", "minItems": 1, "items": { "type": "string" } }]
        },
        "every": { "$ref": "#/$defs/duration", "description": "Как часто искать имя. По умолчанию 10s." },
        "timeout": { "$ref": "#/$defs/duration", "description": "Сколько ждать ответа до следующей попытки. По умолчанию 1s." },
        "attempts": { "type": "integer", "minimum": 1, "maximum": 10, "default": 3 },
        "prefer": { "enum": ["ipv4", "ipv6"], "default": "ipv4", "description": "Какие адреса брать первыми." },
        "networks": { "type": "array", "items": { "type": "string" }, "description": "Адреса из этих сетей идут первыми." },
        "packet_size": { "type": "integer", "minimum": 512, "maximum": 8192, "default": 1232, "description": "Наибольший ответ по UDP; больший придёт по TCP." },
        "hold": object(json!({
            "nx": hold("Сколько держать последний адрес, если имени больше нет."),
            "refused": hold("То же, если сервер отказался отвечать."),
            "timeout": hold("То же, если ответа нет."),
            "other": hold("То же при любой другой ошибке."),
            "obsolete": { "$ref": "#/$defs/duration", "description": "Сколько держать адрес, которого нет в новом ответе (для DNS, отдающего адреса частями). По умолчанию нисколько." },
            "valid": { "$ref": "#/$defs/duration", "description": "Как долго считать удачный ответ do-resolve годным, прежде чем спросить снова. По умолчанию 10s." }
        }), &[])
    })
}
