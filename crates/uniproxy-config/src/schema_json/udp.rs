//! `udp`: листенеры датаграмм.

use serde_json::{Value, json};

use super::{count_schema, object, sites};

/// Параметры сокета, которые есть у датаграмм.
fn listen_schema() -> Value {
    object(
        json!({
            "address": { "$ref": "#/$defs/address" },
            "interface": { "type": "string", "minLength": 1, "maxLength": 15, "description": "Только с этого интерфейса (Linux)." },
            "v4v6": { "type": "boolean", "default": false, "description": "Сокет IPv6 принимает и IPv4." },
            "v6only": { "type": "boolean", "default": false },
            "transparent": { "type": "boolean", "default": false, "description": "Адрес может быть чужим (Linux, CAP_NET_ADMIN)." },
            "id": { "type": "integer", "minimum": 1, "maximum": 4294967295_u64 },
            "name": { "type": "string", "minLength": 1 },
            "label": { "type": "string", "minLength": 1 },
            "guid_prefix": { "type": "string", "minLength": 1 }
        }),
        &["address"],
    )
}

pub(super) fn udp_schema() -> Value {
    let listener = object(
        json!({
            "listen": { "anyOf": [{ "$ref": "#/$defs/address" }, listen_schema()] },
            "name": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Имя в статистике и журнале: udp:<имя>. Без него — udp:<адрес>." },
            "to": { "$ref": "#/$defs/backends" },
            "balance": { "$ref": "#/$defs/tcpBalance", "description": "Сервер выбирается на первой датаграмме сеанса. По умолчанию round-robin." },
            "hash": { "$ref": "#/$defs/hash", "description": "Для balance source и hash: hash-type, hash-balance-factor." },
            "health": { "$ref": "#/$defs/health", "description": "По умолчанию проверок нет. dns: имя, udp: {send, contains}, port: порт TCP или type." },
            "timeout": { "$ref": "#/$defs/duration", "description": "Сколько сеанс может молчать. По умолчанию 60s." },
            "responses": { "type": "integer", "minimum": 0, "maximum": 1000000, "description": "Сколько ответов ждать на каждую датаграмму клиента: после них сеанс кончается. Для DNS — 1." },
            "max_sessions": count_schema("Наибольшее число сеансов. По умолчанию 65536, или меньше, если мало открытых файлов."),
            "max_sessions_per_client": count_schema("То же для одного адреса IPv4 или сети IPv6 /64. По умолчанию четверть от max_sessions, но не меньше 1024."),
            "send_proxy": { "enum": ["off", "v2"], "description": "Заголовок PROXY protocol v2 перед первой датаграммой сеанса. По умолчанию off." },
            "server_socket": { "$ref": "#/$defs/serverSocket", "description": "Только source, transparent и interface." },
            "server_state": { "type": "string", "description": "Откуда читается состояние серверов при старте: global, off или путь к файлу состояния." },
            "allbackups": { "type": "boolean", "default": false, "description": "Все резервные серверы принимают клиентов, а не только первый свободный." },
            "alerts": { "$ref": "#/$defs/alerts", "description": "Письма о смене состояния серверов этого листенера." },
            "acls": { "$ref": "#/$defs/acls" },
            "tcp_request": { "type": "array", "items": { "type": "string", "pattern": "^\\s*connection\\s" }, "description": "Правила о клиенте на первой датаграмме сеанса: connection accept, reject, silent-drop, track-sc0 src ..." },
            "id": { "type": "integer", "minimum": 1, "maximum": 4294967295_u64, "description": "Номер прокси (HAProxy id). Уникален во всей конфигурации." },
            "guid": { "type": "string", "minLength": 1, "maxLength": 127, "pattern": "^[A-Za-z0-9._:-]+$", "description": "Глобальное имя (HAProxy guid). Уникально во всей конфигурации." },
            "log": { "anyOf": [{ "type": "boolean" }, sites::site_log_schema()], "description": "Писать в журнал доступа строку о каждом сеансе, когда он кончился. По умолчанию true." },
            "dontlog_normal": { "type": "boolean", "description": "Не писать сеансы, которые закончились хорошо." },
            "dontlog_null": { "type": "boolean", "description": "Не писать сеансы, в которых клиент не прислал ни байта." }
        }),
        &["listen", "to"],
    );
    json!({ "type": "array", "minItems": 1, "description": "UDP-листенеры: DNS, syslog, игры, WireGuard, QUIC насквозь.", "items": listener })
}
