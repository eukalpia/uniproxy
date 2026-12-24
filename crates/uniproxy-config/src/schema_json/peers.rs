//! `peers`: синхронизация стик-таблиц между машинами.

use serde_json::{Value, json};

use super::object;

pub(super) fn peers_schema() -> Value {
    json!({
        "type": "object",
        "description": "Секции peers (HAProxy peers): стик-таблицы с `peers: <имя>` обмениваются содержимым между членами по TCP.",
        "additionalProperties": object(json!({
            "localpeer": { "type": "string", "minLength": 1, "description": "Имя члена, который это машина. По умолчанию имя хоста." },
            "allow": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Сети (10.0.0.0/8) и адреса, которые могут подключаться сверх адресов членов (NAT). Без tls: подключение принимается только с адреса члена или отсюда." },
            "tls": object(json!({
                "cert": { "type": "string", "minLength": 1, "description": "PEM сертификата машины (цепочка)." },
                "key": { "type": "string", "minLength": 1, "description": "PEM ключа машины." },
                "ca": { "type": "string", "minLength": 1, "description": "PEM CA, которыми подписаны сертификаты членов. Клиенты и серверы проверяют друг друга." }
            }), &["cert", "key", "ca"]),
            "members": {
                "type": "object",
                "description": "Члены секции. Адрес локального члена — тот, на котором машина принимает соединения.",
                "minProperties": 1,
                "maxProperties": 64,
                "additionalProperties": object(json!({
                    "address": { "type": "string", "minLength": 1, "description": "IP:порт или :порт (локальный член, все адреса)." }
                }), &["address"])
            }
        }), &["members"])
    })
}
