//! `listen.more`, and the lists of addresses that the listeners of the sites take.

use serde_json::{Value, json};

/// One address or a list of them.
pub(super) fn addresses() -> Value {
    json!({
        "description": "Адрес слушателя: :порт, IP:порт или unix:/путь; или список адресов: у них общие сайты, лимиты и счётчики.",
        "anyOf": [
            { "$ref": "#/$defs/listenAddress" },
            { "type": "array", "minItems": 1, "maxItems": 64, "items": { "$ref": "#/$defs/listenAddress" } }
        ]
    })
}

/// `listen.more`. `listener`: the object form of `listen.http`.
pub(super) fn schema(mut listener: Value) -> Value {
    let props = &mut listener["properties"];
    props["tls"] = json!({ "type": "boolean", "default": false, "description": "true: только TLS, сертификаты — у сайтов этого адреса. false: только открытый HTTP." });
    props["acls"] = json!({ "$ref": "#/$defs/acls", "description": "Именованные ACL для tcp_request этого адреса." });
    props["tcp_request"] = json!({ "type": "array", "items": { "type": "string" }, "description": "Правила о клиенте до первого запроса на этом адресе. Правила listen.tcp_request сюда не относятся." });
    json!({
        "type": "object",
        "description": "Дополнительные адреса HTTP и HTTPS по имени: у каждого свои сайты (\"example.com@имя\"), лимиты, счётчики и правила. Запрос видит только сайты того адреса, на который пришёл.",
        "propertyNames": { "pattern": "^[A-Za-z0-9_.-]{1,64}$", "not": { "enum": ["http", "https"] } },
        "additionalProperties": { "anyOf": [addresses(), listener] }
    })
}
