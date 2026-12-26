//! `listen.http3` и `limits.http3`.

use serde_json::{Value, json};

use super::{address, object};

pub(super) fn listen_schema() -> Value {
    json!({
        "description": "HTTP/3 (QUIC, UDP) для сайтов с HTTPS. on: на адресе listen.https. По умолчанию off.",
        "anyOf": [
            { "enum": ["on", "off"] },
            { "$ref": "#/$defs/listenAddress" },
            object(json!({
                "address": address("Адрес: :порт или IP:порт. По умолчанию — адрес listen.https."),
                "early_data": { "type": "boolean", "default": false, "description": "Как у listen.https: запрос до конца рукопожатия (0-RTT) от клиента, который возвращается." },
                "interface": { "type": "string", "maxLength": 15, "description": "Интерфейс, SO_BINDTODEVICE (Linux, нужны права)." },
                "v4v6": { "type": "boolean", "description": "IPv4 и IPv6 на одном сокете." },
                "v6only": { "type": "boolean", "description": "Только IPv6." },
                "transparent": { "type": "boolean", "description": "IP_TRANSPARENT (Linux, нужен CAP_NET_ADMIN)." },
                "advertise": {
                    "anyOf": [{ "enum": ["on", "off"] }, { "type": "integer", "minimum": 1, "maximum": 65535 }],
                    "default": "on",
                    "description": "Сообщать о HTTP/3 в поле alt-svc ответов по HTTPS. Порт — если снаружи он другой."
                }
            }), &[])
        ]
    })
}

pub(super) fn limits_schema() -> Value {
    object(json!({
        "max_streams": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "Запросов на соединение одновременно. По умолчанию 100." },
        "max_total_streams": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Запросов на одно соединение, затем клиент открывает новое. Без ключа — без ограничения." },
        "stream_window": { "$ref": "#/$defs/size", "description": "Непрочитанных байт одного запроса, от 64k до 4m. По умолчанию 512k." },
        "connection_window": { "$ref": "#/$defs/size", "description": "Непрочитанных байт всех запросов соединения, от 64k до 16m: столько памяти займёт один клиент. По умолчанию 1m." },
        "send_window": { "$ref": "#/$defs/size", "description": "Отправленных байт, получение которых клиент ещё не подтвердил, от 64k до 16m. По умолчанию 1m." },
        "idle_timeout": { "$ref": "#/$defs/duration", "description": "Тишина, после которой соединение закончено, от 1s до 10m. По умолчанию 30s." },
        "congestion": { "enum": ["cubic", "newreno", "bbr"], "default": "cubic", "description": "Управление перегрузкой." },
        "stateless_resets_per_second": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Сколько раз в секунду ответить, что соединения здесь уже нет (Stateless Reset), на все потоки вместе (tune.quic.sec.stateless-reset-rate в HAProxy). По умолчанию 50 на поток." },
        "retry_from": { "type": "integer", "minimum": 0, "maximum": 100000, "description": "Незаконченных рукопожатий на поток, начиная с которых клиент сначала подтверждает адрес. 0: всегда. По умолчанию 100." },
        "retry_from_total": { "type": "integer", "minimum": 0, "maximum": 1000000, "description": "То же, что retry_from, но рукопожатия считаются на всех потоках вместе (tune.quic.fe.sec.retry-threshold в HAProxy). Без ключа считает только retry_from." },
        "send_memory": { "$ref": "#/$defs/size", "description": "Неподтверждённых ответов у всех соединений HTTP/3 вместе, от 1m (tune.quic.mem.tx-max в HAProxy). Без ключа каждое соединение ограничено только send_window." },
        "max_handshakes": { "type": "integer", "minimum": 1, "maximum": 100000, "description": "Рукопожатий на поток одновременно, сверх — без ответа. По умолчанию 1000." },
        "max_resets_per_second": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Отменённых клиентом запросов в секунду, сверх — соединение закрывается. По умолчанию 100." },
        "glitches_threshold": { "type": "integer", "minimum": 1, "maximum": 100000, "description": "Нарушений протокола на соединение, затем оно закрывается. По умолчанию 100." },
        "migration": { "type": "boolean", "description": "Клиент может продолжить с другого адреса. По умолчанию true." },
        "segmentation": { "type": "boolean", "description": "Много датаграмм одним системным вызовом. По умолчанию true." },
        "websocket": { "type": "boolean", "description": "WebSocket внутри соединения HTTP/3 (RFC 9220). По умолчанию true." }
    }), &[])
}
