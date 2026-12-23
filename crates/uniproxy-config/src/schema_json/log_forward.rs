//! `log_forwards`: приём и пересылка журнала.

use serde_json::{Value, json};

use super::object;

pub(super) fn log_forwards_schema() -> Value {
    json!({
        "type": "object",
        "description": "Пересылка журнала (HAProxy log-forward): принимает syslog по UDP и TCP и пишет в свои цели журнала.",
        "additionalProperties": object(json!({
            "bind": { "type": "array", "items": { "type": "string", "minLength": 1 }, "maxItems": 16, "description": "TCP-адреса (:порт, IP:порт) или unix:/путь, кадры RFC 6587 (длина или строка на LF)." },
            "dgram_bind": { "type": "array", "items": { "type": "string", "minLength": 1 }, "maxItems": 16, "description": "UDP-адреса (:порт, IP:порт): каждая датаграмма — одно сообщение." },
            "log": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Цели журнала, как у log.targets: udp@, tcp@, unix:, ring@имя." },
            "global": { "type": "boolean", "default": false, "description": "Добавить цели log верхнего уровня." },
            "maxconn": { "type": ["integer", "string"], "description": "Наибольшее число TCP-соединений на все адреса, от 1 до 100000. Лишние ждут. По умолчанию 10." },
            "timeout_client": { "$ref": "#/$defs/duration", "description": "Молчание соединения дольше этого срока — закрыть. По умолчанию 1h." },
            "assume_rfc6587_ntf": { "type": "boolean", "default": false, "description": "Кадры TCP всегда строки на LF (option assume-rfc6587-ntf)." },
            "dont_parse_log": { "type": "boolean", "default": false, "description": "Пересылать сообщения как пришли, без разбора заголовка (option dont-parse-log)." },
            "host": { "enum": ["replace", "fill", "keep", "append"], "default": "fill", "description": "Имя узла в пересланном сообщении (option host): replace — адрес отправителя, fill — он же, если имени нет, keep — как пришло, append — имя и адрес через запятую." }
        }), &[])
    })
}
