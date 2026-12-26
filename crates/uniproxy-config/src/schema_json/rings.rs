//! `rings`: буферы журнала.

use serde_json::{Value, json};

use super::object;

pub(super) fn rings_schema() -> Value {
    json!({
        "type": "object",
        "description": "Кольцевые буферы журнала (HAProxy ring): цель log ring@<имя> пишет в буфер, буфер пересылается серверам по TCP.",
        "additionalProperties": object(json!({
            "description": { "type": "string", "minLength": 1, "maxLength": 256, "description": "Описание для show events. По умолчанию имя." },
            "format": { "enum": ["iso", "local", "raw", "rfc3164", "rfc5424", "short", "priority", "timed"], "description": "Формат строк в буфере. По умолчанию формат цели журнала." },
            "maxlen": { "$ref": "#/$defs/size", "description": "Строки длиннее обрезаются, от 80b до 64k." },
            "size": { "$ref": "#/$defs/size", "description": "Размер буфера, от 1k до 1g: 16k, 1m. Строка занимает в нём свою длину и 48 байт. По умолчанию 16k." },
            "timeouts": object(json!({
                "connect": { "$ref": "#/$defs/duration", "description": "Соединение с сервером. По умолчанию 1s." },
                "server": { "$ref": "#/$defs/duration", "description": "Запись на сервер, которая ждёт дольше, рвёт соединение. По умолчанию 5s." }
            }), &[]),
            "servers": {
                "type": "object",
                "description": "Серверы журнала, которым пересылаются строки буфера.",
                "additionalProperties": object(json!({
                    "address": { "type": "string", "minLength": 1, "description": "Адрес host:port по TCP, например 127.0.0.1:6514." },
                    "log_proto": { "enum": ["legacy", "octet-count"], "default": "legacy", "description": "Кадры: строка на LF или RFC 6587 с длиной." },
                    "max_reuse": { "type": "integer", "minimum": -1, "default": -1, "description": "После скольких строк сверх первой открывается новое соединение (max-reuse); -1 — без лимита." }
                }), &["address"])
            }
        }), &[])
    })
}
