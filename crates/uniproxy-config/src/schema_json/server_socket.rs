//! `server_socket` of a route or a TCP listener, and `socket` of a server.

use serde_json::{Value, json};

use super::{keepalive_schema, object};

pub(super) fn server_socket_schema() -> Value {
    object(json!({
        "source": { "type": "string", "minLength": 1, "description": "IP-адрес, с которого подключаться к серверам: сам по себе, с портом или с диапазоном портов, 10.0.0.5:10000-20000 (HAProxy source). Проверки идут с него же." },
        "transparent": { "type": "string", "minLength": 1, "description": "Адрес, который сервер увидит вместо нашего: clientip — клиента, client — клиента вместе с портом, свой IP или формат, например %[req.hdr_ip(x-forwarded-for,-1)] (HAProxy source ... usesrc). off — выключено. Только Linux; ответы сервера должны возвращаться через эту машину." },
        "interface": { "type": "string", "minLength": 1, "maxLength": 15, "description": "Интерфейс, через который идти к серверам (Linux)." },
        "namespace": { "type": "string", "minLength": 1, "maxLength": 255, "description": "Сетевое пространство имён, как его называет ip netns (Linux; нужен root или CAP_SYS_ADMIN при запуске)." },
        "keepalive": keepalive_schema("Keep-alive TCP (option srvtcpka)."),
        "nolinger": { "type": "boolean", "default": false, "description": "Закрывать соединения сбросом (option nolinger)." },
        "tcp_user_timeout": { "$ref": "#/$defs/duration", "description": "Сколько отправленному ждать подтверждения, прежде чем считать соединение потерянным (HAProxy tcp-ut; Linux)." },
        "tfo": { "type": "boolean", "default": false, "description": "TCP Fast Open: первые данные уходят с первым пакетом (Linux)." },
        "congestion_control": { "type": "string", "pattern": "^[A-Za-z0-9_-]{1,15}$", "description": "Алгоритм, который решает, как быстро слать, например bbr (HAProxy cc; Linux, FreeBSD)." },
        "tcp_md5": { "type": "string", "minLength": 1, "maxLength": 80, "description": "Пароль, которым подписан каждый пакет (RFC 2385, HAProxy tcp-md5sig; Linux)." },
        "socks4": { "type": "string", "minLength": 1, "description": "Прокси SOCKS4, через который подключаться к серверам, IP-адрес с портом, например 127.0.0.1:1080 (HAProxy socks4). SOCKS4 знает только серверы с адресами IPv4. off — напрямую." }
    }), &[])
}
