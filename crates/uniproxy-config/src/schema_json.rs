//! JSON Schema (draft 2020-12) для редакторов. Описывает YAML-формат v1.
//!
//! Схема подсказывает редактору структуру и форматы значений. Полную проверку
//! (шаблоны хостов, конфликты портов, дубликаты) делает `from_yaml`.

use serde_json::{Value, json};

mod dns;
mod health;
mod sites;

const DURATION: &str = "^[1-9][0-9]*(ms|s|m|h)$";
const SIZE: &str = "^[1-9][0-9]*(b|k|m|g)$";
const RATE: &str = "^[1-9][0-9]*/(s|m|h) per (ip|header:[a-z0-9_.-]+)$";
const BALANCE: &str = "^(round-robin|least-conn|random( draws [0-9]+)?|source|uri( len [0-9]+| depth [0-9]+| whole| path-only)*|first|header:[a-z0-9_.-]+|hdr\\([a-z0-9_.-]+\\)( use_domain_only)?|url_param:[^ ]+)$";
const TCP_BALANCE: &str = "^(round-robin|least-conn|random|source|first)$";

fn address(desc: &str) -> Value {
    json!({ "type": "string", "minLength": 1, "description": desc })
}

/// Объектная форма `listen`: адрес и параметры сокета. PROXY protocol только у HTTP.
fn listen_object(web: bool) -> Value {
    let mut props = json!({
        "address": address("Адрес слушателя: :порт или IP:порт."),
        "backlog": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "Очередь listen(2). По умолчанию 1024." },
        "defer_accept": { "type": "boolean", "description": "Linux TCP_DEFER_ACCEPT: принимать, когда пришли данные." },
        "tfo": { "type": "boolean", "description": "TCP Fast Open на слушающем сокете." },
        "mss": { "type": "integer", "minimum": 88, "maximum": 65535, "description": "TCP_MAXSEG слушающего сокета (Linux)." },
        "interface": { "type": "string", "maxLength": 15, "description": "Интерфейс, SO_BINDTODEVICE (Linux, нужны права)." },
        "v4v6": { "type": "boolean", "description": "IPv4 и IPv6 на одном сокете." },
        "v6only": { "type": "boolean", "description": "Только IPv6. По умолчанию для IPv6-адресов." },
        "transparent": { "type": "boolean", "description": "IP_TRANSPARENT (Linux, нужен CAP_NET_ADMIN)." },
        "tcp_user_timeout": { "$ref": "#/$defs/duration" },
        "keepalive": keepalive_schema("Keep-alive принятых соединений."),
        "nolinger": { "type": "boolean", "description": "Принятые соединения закрываются сбросом." }
    });
    if web {
        props["proxy_protocol"] = json!({ "enum": ["accept"], "description": "Читать заголовок PROXY protocol от клиента." });
    }
    object(props, &["address"])
}

/// `listen.admin` в объектной форме: сокет, и TLS эндпоинта, если он нужен.
fn admin_listen_object() -> Value {
    let mut v = listen_object(false);
    v["properties"]["tls"] = object(
        json!({
            "cert": { "type": "string", "minLength": 1, "description": "PEM сертификата эндпоинта (цепочка)." },
            "key": { "type": "string", "minLength": 1, "description": "PEM ключа эндпоинта." }
        }),
        &["cert", "key"],
    );
    v["properties"]["client_auth"] = object(
        json!({
            "ca": { "type": "string", "minLength": 1, "description": "PEM с CA клиентских сертификатов." },
            "verify": { "enum": ["required", "optional"], "default": "required" },
            "crl": { "type": "string", "minLength": 1, "description": "PEM со списками отзыва (CRL) для этих CA." }
        }),
        &["ca"],
    );
    v
}

fn keepalive_schema(desc: &str) -> Value {
    json!({
        "description": desc,
        "anyOf": [
            { "type": "boolean" },
            {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "idle": { "$ref": "#/$defs/duration" },
                    "interval": { "$ref": "#/$defs/duration" },
                    "count": { "type": "integer", "minimum": 1, "maximum": 100 }
                }
            }
        ]
    })
}

fn object(props: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": props,
    })
}

/// Возвращает JSON Schema v1 как текст с переводом строки в конце.
pub(crate) fn json_schema() -> String {
    let mut text = serde_json::to_string_pretty(&schema()).expect("schema serializes to JSON");
    text.push('\n');
    text
}

fn schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Конфиг UniProxy, схема v1",
        "description": "Строгий YAML 1.2. Значения yes, no, on, off — строки; логические значения только true и false. Шаблон хоста с * берите в кавычки.",
        "type": "object",
        "additionalProperties": false,
        "anyOf": [{ "required": ["sites"] }, { "required": ["tcp"] }],
        "properties": {
            "listen": { "$ref": "#/$defs/listen" },
            "tls": { "$ref": "#/$defs/globalTls" },
            "log": { "$ref": "#/$defs/log" },
            "limits": { "$ref": "#/$defs/limits" },
            "trusted_proxies": {
                "type": "array",
                "items": { "type": "string", "pattern": "^[0-9a-fA-F:.]+(/[0-9]{1,3})?$" },
                "description": "Прокси перед нами (CDN, балансировщик), чьим X-Forwarded-* верить: адреса и диапазоны."
            },
            "dns": dns::dns_schema(),
            "api": api_schema(),
            "http_errors": http_errors_schema(),
            "stick_tables": stick_tables_schema(),
            "run": run_schema(),
            "userlists": userlists_schema(),
            "sites": sites::sites_schema(),
            "tcp": tcp_schema(),
        },
        "$defs": {
            "duration": { "type": "string", "pattern": DURATION },
            "size": { "type": "string", "pattern": SIZE },
            "rate": { "type": "string", "pattern": RATE },
            "balance": { "type": "string", "pattern": BALANCE },
            "tcpBalance": { "type": "string", "pattern": TCP_BALANCE },
            "address": address("Адрес: :порт, host:порт, [v6]:порт или unix:/путь."),
            "listen": listen_schema(),
            "listenAddress": address("Адрес слушателя: :порт или IP:порт, по умолчанию :80 и :443."),
            "globalTls": global_tls_schema(),
            "log": log_schema(),
            "limits": limits_schema(),
            "acls": acls_schema(),
            "site": sites::site_schema(),
            "route": sites::route_schema(),
            "captureSpec": capture_spec_schema(),
            "backends": sites::backends_schema(),
            "retryOn": sites::retry_on_schema(),
            "redispatch": sites::redispatch_schema(),
            "cookie": sites::cookie_schema(),
            "backendTls": sites::backend_tls_schema(),
            "backendItem": sites::backend_item_schema(),
            "redirect": redirect_schema(),
            "health": health::health_schema(),
            "httpTimeouts": http_timeouts_schema(),
            "headerRules": header_rules_schema(),
            "tcpListener": tcp_listener_schema(),
            "hash": sites::hash_schema(),
        }
    })
}

fn api_schema() -> Value {
    object(json!({
        "token": { "type": "string", "description": "Токен для команд runtime API, меняющих состояние (не короче 24 символов), или env:ИМЯ." }
    }), &[])
}

fn http_errors_schema() -> Value {
    json!({
        "type": "object",
        "description": "Секции страниц ошибок HAProxy (http-errors): имя → коды. Сайт импортирует секцию через errorfiles.",
        "additionalProperties": {
            "type": "object",
            "propertyNames": { "enum": ["200", "400", "401", "403", "404", "405", "407", "408", "410", "411", "413", "414", "421", "422", "425", "429", "431", "500", "501", "502", "503", "504"] },
            "additionalProperties": {
                "description": "Путь к файлу с полным HTTP-ответом (errorfile) или блок {loc, code} (errorloc, errorloc303).",
                "anyOf": [
                    { "type": "string", "minLength": 1 },
                    object(json!({
                        "loc": { "type": "string", "minLength": 1, "description": "Адрес для Location." },
                        "code": { "enum": [302, 303], "default": 302 }
                    }), &["loc"])
                ]
            }
        }
    })
}

fn stick_tables_schema() -> Value {
    json!({
        "type": "object",
        "description": "Stick-таблицы HAProxy для track-sc и sc_*.",
        "additionalProperties": object(json!({
            "type": { "enum": ["ip", "ipv6", "integer", "string", "binary"] },
            "len": { "type": "integer", "minimum": 1, "maximum": 1024 },
            "size": { "type": ["string", "integer"], "description": "Число записей: 100000, 100k, 1m." },
            "expire": { "$ref": "#/$defs/duration" },
            "store": { "type": "array", "items": { "type": "string" }, "description": "conn_cur, http_req_rate(10s), gpc0, ..." }
        }), &["type", "size"])
    })
}

fn run_schema() -> Value {
    object(json!({
        "user": { "type": "string", "description": "Пользователь после открытия портов (вместо root)." },
        "group": { "type": "string", "description": "Группа; по умолчанию основная группа user." },
        "chroot": { "type": "string", "pattern": "^/", "description": "Каталог chroot." },
        "pidfile": { "type": "string", "pattern": "^/", "description": "Файл с pid мастера: пишется при старте, удаляется при выходе." },
        "hard_stop_after": { "$ref": "#/$defs/duration", "description": "Сколько ждать соединения после SIGTERM/SIGINT, по умолчанию 30s." },
        "cpu_map": { "enum": ["auto", "off"], "description": "auto: поток i привязывается к i-му CPU (только Linux). По умолчанию off." }
    }), &[])
}

fn userlists_schema() -> Value {
    json!({
        "type": "object",
        "description": "Списки пользователей для http_auth(<имя>) и http-request auth.",
        "additionalProperties": {
            "type": "object",
            "minProperties": 1,
            "additionalProperties": {
                "anyOf": [
                    { "type": "string", "description": "Хеш crypt(3): $6$, $5$ или $2b$." },
                    object(json!({
                        "password": { "type": "string" },
                        "insecure_password": { "type": "string" },
                        "groups": { "type": "array", "minItems": 1, "items": { "type": "string" } }
                    }), &[])
                ]
            }
        }
    })
}

fn tcp_schema() -> Value {
    json!({
        "type": "array",
        "description": "TCP-listener-ы.",
        "items": { "$ref": "#/$defs/tcpListener" }
    })
}

fn listen_schema() -> Value {
    object(json!({
        "http": { "anyOf": [{ "enum": ["off"] }, { "$ref": "#/$defs/listenAddress" }, listen_object(true)] },
        "https": { "anyOf": [{ "enum": ["off"] }, { "$ref": "#/$defs/listenAddress" }, listen_object(true)] },
        "admin": { "anyOf": [{ "enum": ["off"] }, { "$ref": "#/$defs/listenAddress" }, admin_listen_object()] }
    }), &[])
}

fn global_tls_schema() -> Value {
    object(json!({
        "acme_email": { "type": "string", "format": "email", "description": "Почта для ACME." },
        "acme_ca": { "type": "string", "pattern": "^https://", "description": "Каталог ACME, по умолчанию Let's Encrypt." },
        "storage": { "type": "string", "description": "Каталог для аккаунта и сертификатов ACME." },
        "certs": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Файлы PEM (цепочка и ключ вместе, или рядом <файл>.key) и каталоги с ними." },
        "min_version": { "enum": ["1.2", "1.3"], "description": "Наименьшая версия TLS, по умолчанию \"1.2\"." },
        "max_version": { "enum": ["1.2", "1.3"], "description": "Наибольшая версия TLS, по умолчанию \"1.3\"." },
        "cipher_suites": { "type": "array", "minItems": 1, "items": { "type": "string" }, "description": "Наборы шифров TLS 1.2 и 1.3, по IANA или OpenSSL; пусто — все." },
        "curves": { "type": "array", "minItems": 1, "items": { "type": "string" }, "description": "X25519, P-256, P-384; пусто — все." },
        "tickets": { "type": "boolean", "default": true, "description": "Билеты сессии TLS; false — только кеш session ID." }
    }), &[])
}

fn log_schema() -> Value {
    object(json!({
        "access": { "type": "string", "description": "stdout, stderr, off или путь к файлу." },
        "format": log_format(&["httplog", "httpslog", "tcplog", "clf"], "Вид строк о запросах. По умолчанию default."),
        "tcp_format": log_format(&["tcplog", "clf"], "Вид строк о соединениях tcp-слушателей. По умолчанию как format, а при формате HAProxy — tcplog."),
        "separate_errors": { "type": "boolean", "description": "Строки об ошибках, таймаутах, повторах и ответах 5xx уходят в targets с уровнем err, а не info (option log-separate-errors). По умолчанию false." },
        "tag": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,32}$", "description": "Syslog-тег, по умолчанию uniproxy." },
        "targets": {
            "type": "array",
            "description": "Директивы syslog в синтаксисе HAProxy `log` без слова log, например \"udp@10.0.0.5:514 local0 info\". Каждая строка журнала доступа уходит во все цели.",
            "items": { "type": "string", "minLength": 1 }
        }
    }), &[])
}

/// A layout of the log: ours, one of the `known` ones of HAProxy, or a log-format string.
fn log_format(known: &[&str], description: &str) -> Value {
    let names: Vec<&str> = ["default", "json"].iter().chain(known).copied().collect();
    json!({ "description": description, "anyOf": [{ "enum": names }, { "type": "string", "pattern": "%" }] })
}

fn acls_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": { "anyOf": [{ "type": "string" }, { "type": "array", "minItems": 1, "items": { "type": "string" } }] },
        "description": "Именованные ACL в синтаксисе HAProxy: условие или список, из которого подходит любое."
    })
}

fn limits_schema() -> Value {
    object(json!({
        "max_header": { "$ref": "#/$defs/size", "description": "По умолчанию 16k." },
        "max_body": { "$ref": "#/$defs/size", "description": "Без ограничения, если не задано." },
        "max_connections": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Клиентских HTTP/HTTPS-соединений на процесс. По умолчанию 100000." },
        "max_compressions": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Одновременно сжимаемых ответов на процесс. По умолчанию 256." },
        "header_timeout": { "$ref": "#/$defs/duration", "description": "За сколько клиент должен прислать заголовки запроса. По умолчанию 10s." }
    }), &[])
}

fn capture_spec_schema() -> Value {
    object(json!({
        "header": { "type": "string", "pattern": "^[A-Za-z0-9_-]+$", "description": "Заголовок; без него слот объявлен (declare capture) и заполняется правилом capture ... id." },
        "len": { "type": "integer", "minimum": 1, "maximum": 4096 }
    }), &["len"])
}

fn redirect_schema() -> Value {
    object(json!({
        "to": { "type": "string", "pattern": "^https?://[^\\s]+$" },
        "code": { "enum": [301, 302, 303, 307, 308], "default": 302 }
    }), &["to"])
}

fn http_timeouts_schema() -> Value {
    object(json!({
        "connect": { "$ref": "#/$defs/duration", "description": "По умолчанию 5s." },
        "request": { "$ref": "#/$defs/duration", "description": "По умолчанию 30s." },
        "idle": { "$ref": "#/$defs/duration", "description": "По умолчанию 60s." },
        "queue": { "$ref": "#/$defs/duration", "description": "Ожидание в очереди, когда все бэкенды заняты. По умолчанию 5s." },
        "tarpit": { "$ref": "#/$defs/duration", "description": "Сколько держится соединение, которое tarpit задержал. По умолчанию 5s." },
        "tunnel": { "$ref": "#/$defs/duration", "description": "Допустимое молчание после смены протокола (WebSocket). По умолчанию как idle." }
    }), &[])
}

fn header_rules_schema() -> Value {
    object(json!({
        "set": { "type": "object", "additionalProperties": { "type": "string" } },
        "remove": { "type": "array", "items": { "type": "string" } }
    }), &[])
}

fn tcp_listener_schema() -> Value {
    object(json!({
        "listen": { "anyOf": [{ "$ref": "#/$defs/address" }, listen_object(false)] },
        "server_keepalive": keepalive_schema("Keep-alive соединений к бэкендам (option srvtcpka)."),
        "server_nolinger": { "type": "boolean", "description": "Соединения к бэкендам закрываются сбросом (option nolinger)." },
        "source": { "type": "string", "description": "IP-адрес, с которого подключаться к бэкендам, с портом или без (source)." },
        "server_tfo": { "type": "boolean", "description": "TCP Fast Open при подключении к бэкендам (Linux)." },
        "to": { "$ref": "#/$defs/backends" },
        "balance": { "$ref": "#/$defs/tcpBalance" },
        "health": {
            "anyOf": [
                { "enum": ["off"] },
                {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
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
                        "observe": { "enum": ["layer4", "layer7"], "description": "Пассивная проверка по трафику (observe)." },
                        "error_limit": { "type": "integer", "minimum": 1, "description": "Ошибок подряд до действия on_error. По умолчанию 10." },
                        "on_error": { "enum": ["fastinter", "fail-check", "sudden-death", "mark-down"], "description": "Действие при пороге ошибок. По умолчанию fail-check." },
                        "type": { "enum": ["tcp", "redis", "smtp"], "description": "Вид проверки. По умолчанию tcp." },
                        "tcp": { "type": "array", "minItems": 1, "items": { "type": "object", "minProperties": 1, "maxProperties": 1 }, "description": "Шаги tcp-check: send, send_binary, expect." }
                    }
                }
            ]
        },
        "timeouts": object(json!({
            "connect": { "$ref": "#/$defs/duration" },
            "idle": { "$ref": "#/$defs/duration" },
            "queue": { "$ref": "#/$defs/duration" }
        }), &[]),
        "backend_tls": { "$ref": "#/$defs/backendTls" },
        "acls": { "$ref": "#/$defs/acls" },
        "tcp_request": { "type": "array", "items": { "type": "string" }, "description": "Правила tcp-request: connection ..., session ..., content ..., inspect-delay 5s." },
        "accept_proxy": { "type": "boolean", "description": "Читать заголовок PROXY protocol от клиента. По умолчанию false." },
        "send_proxy": { "enum": ["off", "v1", "v2"], "description": "Отправлять бэкенду заголовок PROXY protocol. По умолчанию off." },
        "max_connections": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Максимум одновременных соединений. По умолчанию 100000." },
        "retries": { "type": "integer", "minimum": 0, "maximum": 10, "description": "Повторы подключения к другим бэкендам при ошибке. По умолчанию 3." },
        "log": { "type": "boolean", "description": "Писать соединения в журнал доступа. По умолчанию true." },
        "dontlog_normal": { "type": "boolean", "description": "Не писать соединения, которые закончились хорошо (option dontlog-normal)." },
        "dontlog_null": { "type": "boolean", "description": "Не писать соединения, по которым клиент не прислал ни байта (option dontlognull)." }
    }), &["listen", "to"])
}

