//! Схема проверки здоровья бэкенда.

use serde_json::{Value, json};

pub(super) fn health_schema() -> Value {
    json!({
        "description": "off, имя проверки из раздела checks или блок. По умолчанию включено: every 5s, timeout 2s, rise 2, fall 3.",
        "anyOf": [
            { "enum": ["off"] },
            { "type": "string", "pattern": "^[^\\s]+$", "description": "Имя проверки из раздела checks." },
            {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "pattern": "^/" },
                    "every": { "$ref": "#/$defs/duration" },
                    "timeout": { "$ref": "#/$defs/duration" },
                    "rise": { "type": "integer", "minimum": 1 },
                    "fall": { "type": "integer", "minimum": 1 },
                    "fastinter": { "$ref": "#/$defs/duration", "description": "Интервал, пока переход состояния не случился. По умолчанию как every." },
                    "downinter": { "$ref": "#/$defs/duration", "description": "Интервал, пока сервер DOWN. По умолчанию как every." },
                    "init_state": { "enum": ["up", "down", "fully-up", "fully-down"], "description": "Состояние до первой проверки. По умолчанию fully-up." },
                    "log_checks": { "type": "boolean", "description": "Писать сбои и восстановления проверок в лог (option log-health-checks)." },
                    "agent": { "type": "object", "additionalProperties": false, "required": ["port"], "properties": { "port": { "type": "integer", "minimum": 1, "maximum": 65535 }, "inter": { "$ref": "#/$defs/duration", "description": "По умолчанию 2s." }, "send": { "type": "string" } } },
                    "sni": { "type": "string", "description": "SNI и имя сертификата для проверки по TLS (check_sni)." },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Проверки идут на этот порт, а не на порт сервера (HAProxy port). Не наследует TLS и заголовок PROXY сервера." },
                    "addr": { "type": "string", "description": "Проверки идут на этот IP-адрес, а не на адрес сервера (HAProxy addr). Не наследует TLS и заголовок PROXY сервера." },
                    "tls": { "type": "boolean", "description": "Проверка по TLS (true, check-ssl) или открытым текстом (false, no-check-ssl). Без ключа: как трафик, если проверка идёт на адрес сервера." },
                    "send_proxy": { "type": "boolean", "description": "Заголовок PROXY в проверке (true, check-send-proxy) или без него (false). Без ключа: как трафик, если проверка идёт на адрес сервера." },
                    "observe": { "enum": ["layer4", "layer7"], "description": "Пассивная проверка по трафику (observe)." },
                    "error_limit": { "type": "integer", "minimum": 1, "description": "Ошибок подряд до действия on_error. По умолчанию 10." },
                    "on_error": { "enum": ["fastinter", "fail-check", "sudden-death", "mark-down"], "description": "Действие при пороге ошибок. По умолчанию fail-check." },
                    "type": { "enum": ["tcp", "http", "redis", "smtp", "mysql", "pgsql", "ldap", "ssl_hello"], "description": "Вид проверки. По умолчанию http у маршрута и tcp у TCP-listener. mysql и pgsql берут user; mysql берёт mysql." },
                    "user": { "type": "string", "minLength": 1, "description": "Пользователь для mysql (необязательно; без него только приветствие) и pgsql (обязательно)." },
                    "mysql": { "enum": ["post41", "pre41"], "description": "Форма входа MySQL, только вместе с user. По умолчанию post41." },
                    "expect": { "type": "array", "items": { "type": "object", "minProperties": 1, "maxProperties": 2 }, "description": "Правила: status, rstatus, string, rstring, header; ключ с \"!\" инвертирует; comment: текст к причине сбоя." },
                    "disable_on_404": { "type": "boolean", "description": "404 переводит сервер в drain, а не в DOWN." },
                    "method": { "type": "string", "pattern": "^[A-Z]+$", "description": "HTTP-метод проверки. По умолчанию GET." },
                    "host": { "type": "string", "description": "Заголовок Host проверки." },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Дополнительные заголовки запроса проверки." },
                    "tcp": { "type": "array", "minItems": 1, "items": { "type": "object", "minProperties": 1, "maxProperties": 1 }, "description": "Шаги tcp-check: send, send_binary, expect (string, rstring или binary; необязательно comment)." }
                }
            }
        ]
    })
}

/// `to[].check`.
pub(super) fn server_check_schema() -> Value {
    json!({
        "description": "Что в проверках этого сервера иначе, чем в health. off: сервер не проверяется и считается живым. Имя: проверка из раздела checks вместо проверки маршрута.",
        "anyOf": [
            { "enum": ["off"] },
            { "type": "string", "pattern": "^[^\\s]+$", "description": "Имя проверки из раздела checks." },
            {
                "type": "object",
                "minProperties": 1,
                "additionalProperties": false,
                "properties": {
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "addr": { "type": "string" },
                    "tls": { "type": "boolean" },
                    "send_proxy": { "type": "boolean" },
                    "sni": { "type": "string" },
                    "every": { "$ref": "#/$defs/duration" },
                    "timeout": { "$ref": "#/$defs/duration" },
                    "fastinter": { "$ref": "#/$defs/duration" },
                    "downinter": { "$ref": "#/$defs/duration" },
                    "rise": { "type": "integer", "minimum": 1 },
                    "fall": { "type": "integer", "minimum": 1 }
                }
            }
        ]
    })
}
