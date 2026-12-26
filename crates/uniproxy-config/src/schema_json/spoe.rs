//! JSON Schema для блока `spoe` и подключений `spoe: [движок]`.

use serde_json::{Value, json};

use super::object;

pub(super) fn spoe_schema() -> Value {
    json!({
        "type": "object",
        "minProperties": 1,
        "description": "Движки SPOE (внешние агенты по протоколу SPOP: WAF, репутация IP, бот-детекция).",
        "propertyNames": { "pattern": "^[A-Za-z0-9_.-]{1,64}$" },
        "additionalProperties": engine_schema()
    })
}

pub(super) fn spoe_names_schema() -> Value {
    json!({
        "description": "Имена SPOE-движков из верхнего блока spoe (HAProxy filter spoe).",
        "anyOf": [
            { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$" },
            { "type": "array", "minItems": 1, "uniqueItems": true, "items": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$" } }
        ]
    })
}

fn engine_schema() -> Value {
    let var_part = "^[A-Za-z0-9_.]+$";
    object(
        json!({
            "to": {
                "description": "Адреса серверов агента (TCP host:port, [v6]:port или unix:/путь).",
                "anyOf": [
                    { "$ref": "#/$defs/address" },
                    { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/address" } }
                ]
            },
            "timeouts": object(json!({
                "hello": { "$ref": "#/$defs/duration", "description": "Таймаут подключения и рукопожатия AGENT-HELLO. По умолчанию 5s." },
                "idle": { "$ref": "#/$defs/duration", "description": "Сколько держится простаивающее соединение с агентом. По умолчанию 30s." },
                "processing": { "$ref": "#/$defs/duration", "description": "Таймаут обработки события целиком, включая ожидание соединения. По умолчанию 5s." }
            }), &[]),
            "max_frame_size": { "type": "integer", "minimum": 256, "maximum": 16777216, "default": 16380, "description": "Наибольший размер кадра SPOP в байтах (256..16 MiB). По умолчанию 16380." },
            "max_waiting_frames": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 20, "description": "Сколько кадров может ждать ACK одновременно на одном соединении при pipelining. По умолчанию 20." },
            "pipelining": { "type": "boolean", "default": true, "description": "Конвейерная отправка кадров NOTIFY без ожидания предыдущего ACK (если агент тоже поддерживает)." },
            "continue_on_error": { "type": "boolean", "default": false, "description": "Не отключать движок для остальной транзакции/сессии после ошибки (option continue-on-error)." },
            "force_set_var": { "type": "boolean", "default": false, "description": "Разрешить агенту создавать любые переменные, включая proc. (option force-set-var)." },
            "set_on_error": { "type": "string", "pattern": var_part, "description": "Имя переменной txn.<var_prefix>.<имя>, куда пишется код ошибки при сбое (option set-on-error)." },
            "set_process_time": { "type": "string", "pattern": var_part, "description": "Имя переменной txn.<var_prefix>.<имя> для времени последнего вызова в мс (option set-process-time)." },
            "set_total_time": { "type": "string", "pattern": var_part, "description": "Имя переменной txn.<var_prefix>.<имя> для суммарного времени SPOE в мс (option set-total-time)." },
            "register_var_names": { "type": "array", "minItems": 1, "uniqueItems": true, "items": { "type": "string", "pattern": var_part }, "description": "Имена переменных без области и префикса, которые агент вправе выставлять без force_set_var." },
            "var_prefix": { "type": "string", "pattern": var_part, "description": "Префикс переменных между областью и именем. По умолчанию имя движка." },
            "messages": {
                "type": "object",
                "minProperties": 1,
                "propertyNames": { "pattern": "^[A-Za-z0-9_.-]{1,64}$" },
                "additionalProperties": message_schema(),
                "description": "Сообщения SPOE, отправляемые на событиях или из групп."
            },
            "groups": {
                "type": "object",
                "minProperties": 1,
                "propertyNames": { "pattern": "^[A-Za-z0-9_.-]{1,64}$" },
                "additionalProperties": { "type": "array", "minItems": 1, "uniqueItems": true, "items": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$" } },
                "description": "Группы сообщений для правила send-spoe-group."
            },
            "health": {
                "description": "Активные SPOP-проверки серверов агента (HELLO с флагом healthcheck). По умолчанию выключены.",
                "anyOf": [
                    { "type": "boolean" },
                    { "enum": ["off"] },
                    object(json!({
                        "every": { "$ref": "#/$defs/duration", "description": "Интервал проверок. По умолчанию 5s." },
                        "timeout": { "$ref": "#/$defs/duration", "description": "Таймаут одной проверки. По умолчанию 2s." },
                        "rise": { "type": "integer", "minimum": 1, "default": 2 },
                        "fall": { "type": "integer", "minimum": 1, "default": 3 }
                    }), &[])
                ]
            },
            "log": {
                "description": "Журнал событий SPOE: off, global, true, false или блок.",
                "anyOf": [
                    { "type": "boolean" },
                    { "enum": ["off", "global"] },
                    object(json!({
                        "global": { "type": "boolean", "default": false },
                        "dontlog_normal": { "type": "boolean", "default": false },
                        "targets": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                        "to": { "type": "array", "items": { "type": "string", "pattern": "^[A-Za-z0-9_.-]+$" } },
                        "tag": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,32}$" }
                    }), &[])
                ]
            }
        }),
        &["to"],
    )
}

fn message_schema() -> Value {
    object(
        json!({
            "event": {
                "enum": [
                    "on-client-session",
                    "on-server-session",
                    "on-frontend-tcp-request",
                    "on-switching-rules",
                    "on-backend-tcp-request",
                    "on-tcp-response",
                    "on-frontend-http-request",
                    "on-backend-http-request",
                    "on-http-response"
                ],
                "description": "Событие потока, на котором отправляется сообщение."
            },
            "if": { "type": "string", "minLength": 1, "description": "Условие отправки сообщения (ACL или { выражение })." },
            "unless": { "type": "string", "minLength": 1, "description": "Обратное условие отправки сообщения. Вместе с if нельзя." },
            "acls": { "$ref": "#/$defs/acls", "description": "Именованные ACL этого сообщения." },
            "args": {
                "type": "array",
                "minItems": 1,
                "maxItems": 255,
                "items": { "type": "string", "minLength": 1 },
                "description": "Аргументы сообщения: \"имя=выражение\" или \"выражение\"."
            }
        }),
        &[],
    )
}
