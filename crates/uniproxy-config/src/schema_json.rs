//! JSON Schema (draft 2020-12) для редакторов. Описывает YAML-формат v1.
//!
//! Схема подсказывает редактору структуру и форматы значений. Полную проверку
//! (шаблоны хостов, конфликты портов, дубликаты) делает `from_yaml`.

use serde_json::{Value, json};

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
            "api": object(json!({
                "token": { "type": "string", "description": "Токен для команд runtime API, меняющих состояние (не короче 24 символов), или env:ИМЯ." }
            }), &[]),
            "http_errors": {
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
            },
            "stick_tables": {
                "type": "object",
                "description": "Stick-таблицы HAProxy для track-sc и sc_*.",
                "additionalProperties": object(json!({
                    "type": { "enum": ["ip", "ipv6", "integer", "string", "binary"] },
                    "len": { "type": "integer", "minimum": 1, "maximum": 1024 },
                    "size": { "type": ["string", "integer"], "description": "Число записей: 100000, 100k, 1m." },
                    "expire": { "$ref": "#/$defs/duration" },
                    "store": { "type": "array", "items": { "type": "string" }, "description": "conn_cur, http_req_rate(10s), gpc0, ..." }
                }), &["type", "size"])
            },
            "run": object(json!({
                "user": { "type": "string", "description": "Пользователь после открытия портов (вместо root)." },
                "group": { "type": "string", "description": "Группа; по умолчанию основная группа user." },
                "chroot": { "type": "string", "pattern": "^/", "description": "Каталог chroot." },
                "pidfile": { "type": "string", "pattern": "^/", "description": "Файл с pid мастера: пишется при старте, удаляется при выходе." },
                "hard_stop_after": { "$ref": "#/$defs/duration", "description": "Сколько ждать соединения после SIGTERM/SIGINT, по умолчанию 30s." },
                "cpu_map": { "enum": ["auto", "off"], "description": "auto: поток i привязывается к i-му CPU (только Linux). По умолчанию off." }
            }), &[]),
            "userlists": {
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
            },
            "sites": {
                "type": "object",
                "description": "Сайты по имени хоста. Имя хоста в нижнем регистре; шаблон *.example.com берите в кавычки.",
                "additionalProperties": { "$ref": "#/$defs/site" }
            },
            "tcp": {
                "type": "array",
                "description": "TCP-listener-ы.",
                "items": { "$ref": "#/$defs/tcpListener" }
            }
        },
        "$defs": {
            "duration": { "type": "string", "pattern": DURATION },
            "size": { "type": "string", "pattern": SIZE },
            "rate": { "type": "string", "pattern": RATE },
            "balance": { "type": "string", "pattern": BALANCE },
            "tcpBalance": { "type": "string", "pattern": TCP_BALANCE },
            "address": address("Адрес: :порт, host:порт, [v6]:порт или unix:/путь."),
            "listen": object(json!({
                "http": { "anyOf": [{ "$ref": "#/$defs/listenAddress" }, listen_object(true)] },
                "https": { "anyOf": [{ "$ref": "#/$defs/listenAddress" }, listen_object(true)] },
                "admin": { "anyOf": [{ "$ref": "#/$defs/listenAddress" }, listen_object(false)] }
            }), &[]),
            "listenAddress": address("Адрес слушателя: :порт или IP:порт, по умолчанию :80 и :443."),
            "globalTls": object(json!({
                "acme_email": { "type": "string", "format": "email", "description": "Почта для ACME." },
                "acme_ca": { "type": "string", "pattern": "^https://", "description": "Каталог ACME, по умолчанию Let's Encrypt." },
                "storage": { "type": "string", "description": "Каталог для аккаунта и сертификатов ACME." },
                "min_version": { "enum": ["1.2", "1.3"], "description": "Наименьшая версия TLS, по умолчанию \"1.2\"." }
            }), &[]),
            "log": object(json!({
                "access": { "type": "string", "description": "stdout, stderr, off или путь к файлу." },
                "format": { "enum": ["default", "json"] },
                "tag": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,32}$", "description": "Syslog-тег, по умолчанию uniproxy." },
                "targets": {
                    "type": "array",
                    "description": "Директивы syslog в синтаксисе HAProxy `log` без слова log, например \"udp@10.0.0.5:514 local0 info\". Каждая строка журнала доступа уходит во все цели.",
                    "items": { "type": "string", "minLength": 1 }
                }
            }), &[]),
            "limits": object(json!({
                "max_header": { "$ref": "#/$defs/size", "description": "По умолчанию 16k." },
                "max_body": { "$ref": "#/$defs/size", "description": "Без ограничения, если не задано." },
                "max_connections": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Клиентских HTTP/HTTPS-соединений на процесс. По умолчанию 100000." },
                "max_compressions": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Одновременно сжимаемых ответов на процесс. По умолчанию 256." }
            }), &[]),
            "site": {
                "type": "object",
                "additionalProperties": false,
                "oneOf": [
                    { "required": ["to"], "not": { "required": ["routes"] } },
                    { "required": ["routes"], "not": { "required": ["to"] } }
                ],
                "properties": {
                    "to": { "$ref": "#/$defs/backends", "description": "Короткая форма: один маршрут /*." },
                    "balance": { "$ref": "#/$defs/balance", "description": "Только вместе с to. По умолчанию round-robin." },
                    "health": { "$ref": "#/$defs/health", "description": "Только вместе с to." },
                    "timeouts": { "$ref": "#/$defs/httpTimeouts", "description": "Только вместе с to." },
                    "backend_tls": { "$ref": "#/$defs/backendTls", "description": "Только вместе с to." },
                    "cookie": { "$ref": "#/$defs/cookie", "description": "Только вместе с to." },
                    "retries": { "type": "integer", "minimum": 0, "maximum": 10, "description": "Только вместе с to. Повторы при отказе подключения. По умолчанию 3." },
                    "retry_on": { "$ref": "#/$defs/retryOn", "description": "Только вместе с to." },
                    "redispatch": { "$ref": "#/$defs/redispatch", "description": "Только вместе с to." },
                    "persist": { "type": "boolean", "default": false, "description": "Только вместе с to. option persist." },
                    "use_server": { "type": "array", "items": { "type": "string" }, "description": "Только вместе с to. Строки «имя [if|unless условие]»." },
                    "force_persist": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " }, "description": "Только вместе с to." },
                    "ignore_persist": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " }, "description": "Только вместе с to." },
                    "allbackups": { "type": "boolean", "default": false, "description": "Только вместе с to." },
                    "prefer_last_server": { "type": "boolean", "default": false, "description": "Только вместе с to." },
                    "fullconn": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Только вместе с to." },
                    "pool_max_conn": { "type": "integer", "minimum": -1, "description": "Только вместе с to. -1 — без лимита." },
                    "pool_purge_delay": { "$ref": "#/$defs/duration", "description": "Только вместе с to." },
                    "compress": {
                        "description": "Сжатие ответов. По умолчанию выключено.",
                        "anyOf": [
                            { "enum": ["on", "off"] },
                            object(json!({
                                "algorithms": { "type": "array", "minItems": 1, "uniqueItems": true, "items": { "enum": ["br", "gzip", "deflate"] } },
                                "types": { "type": "array", "minItems": 1, "items": { "type": "string", "pattern": "^[^/;\\s]+/[^/;\\s]+$" } },
                                "min_size": { "$ref": "#/$defs/size" },
                                "level": { "type": "integer", "minimum": 1, "maximum": 11 }
                            }), &[])
                        ]
                    },
                    "client_auth": object(json!({
                        "ca": { "type": "string", "minLength": 1, "description": "PEM с CA клиентских сертификатов." },
                        "verify": { "enum": ["required", "optional"], "default": "required" }
                    }), &["ca"]),
                    "cache": object(json!({
                        "size": { "$ref": "#/$defs/size", "description": "Объём кеша на поток." },
                        "max_object": { "$ref": "#/$defs/size", "description": "По умолчанию size/256, не больше size/2." },
                        "max_age": { "$ref": "#/$defs/duration", "description": "По умолчанию 60s." },
                        "vary": { "type": "boolean", "default": true }
                    }), &["size"]),
                    "routes": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/route" } },
                    "tls": {
                        "description": "auto (по умолчанию), off или блок с cert и key.",
                        "anyOf": [
                            { "enum": ["auto", "off"] },
                            object(json!({
                                "cert": { "type": "string", "minLength": 1 },
                                "key": { "type": "string", "minLength": 1 }
                            }), &["cert", "key"])
                        ]
                    },
                    "rate_limit": { "$ref": "#/$defs/rate" },
                    "http": { "enum": ["redirect", "serve"], "description": "Обычный HTTP при наличии HTTPS: redirect (по умолчанию) или serve." },
                    "response_headers": { "$ref": "#/$defs/headerRules", "description": "Заголовки ответа для всех маршрутов сайта." },
                    "acls": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Именованные ACL в синтаксисе HAProxy." },
                    "http_request": { "type": "array", "items": { "type": "string" }, "description": "Правила http-request (синтаксис HAProxy)." },
                    "http_response": { "type": "array", "items": { "type": "string" }, "description": "Правила http-response (синтаксис HAProxy)." },
                    "http_after_response": { "type": "array", "items": { "type": "string" }, "description": "Правила http-after-response: после http-response, на каждом ответе." },
                    "errorfiles": { "type": "string", "minLength": 1, "description": "Имя секции http_errors, которую сайт импортирует." },
                    "errors": { "description": "Страницы этого сайта; перекрывают импортированную секцию.", "type": "object",
                        "propertyNames": { "enum": ["200", "400", "401", "403", "404", "405", "407", "408", "410", "411", "413", "414", "421", "422", "425", "429", "431", "500", "501", "502", "503", "504"] },
                        "additionalProperties": { "anyOf": [ { "type": "string", "minLength": 1 }, object(json!({ "loc": { "type": "string", "minLength": 1 }, "code": { "enum": [302, 303], "default": 302 } }), &["loc"]) ] }
                    },
                    "unique_id": object(json!({
                        "format": { "type": "string", "minLength": 1, "description": "Строка log-format: id запроса." },
                        "header": { "type": "string", "pattern": "^[A-Za-z0-9_-]+$", "description": "Заголовок, в который уходит id на бэкенд." }
                    }), &["format"]),
                    "captures": object(json!({
                        "request": { "type": "array", "maxItems": 16, "items": { "$ref": "#/$defs/captureSpec" } },
                        "response": { "type": "array", "maxItems": 16, "items": { "$ref": "#/$defs/captureSpec" } }
                    }), &[]),
                    "options": object(json!({
                        "connection": { "enum": ["keep-alive", "close", "server-close"], "default": "keep-alive" },
                        "dontlog_normal": { "type": "boolean", "default": false },
                        "originalto": { "type": "boolean", "default": false },
                        "send_name_header": { "type": "string", "pattern": "^[A-Za-z0-9_-]+$" },
                        "restrict_req_hdr_names": { "enum": ["preserve", "delete", "reject"], "default": "preserve" }
                    }), &[])
                }
            },
            "route": {
                "type": "object",
                "additionalProperties": false,
                "oneOf": [{ "required": ["to"] }, { "required": ["redirect"] }],
                "properties": {
                    "path": { "type": "string", "pattern": "^/", "description": "Точный путь или префикс /v1/*. По умолчанию /*." },
                    "methods": { "type": "array", "items": { "type": "string", "pattern": "^[A-Z]+$" } },
                    "header": {
                        "type": "object",
                        "description": "Условия по заголовкам запроса. * — заголовок должен быть.",
                        "additionalProperties": { "type": "string" }
                    },
                    "query": {
                        "type": "object",
                        "description": "Условия по параметрам запроса. * — параметр должен быть.",
                        "additionalProperties": { "type": "string" }
                    },
                    "to": { "$ref": "#/$defs/backends" },
                    "redirect": { "$ref": "#/$defs/redirect" },
                    "balance": { "$ref": "#/$defs/balance", "description": "По умолчанию round-robin." },
                    "health": { "$ref": "#/$defs/health" },
                    "timeouts": { "$ref": "#/$defs/httpTimeouts" },
                    "backend_tls": { "$ref": "#/$defs/backendTls" },
                    "cookie": { "$ref": "#/$defs/cookie", "description": "Постоянство по cookie (только для проксирования)." },
                    "retries": { "type": "integer", "minimum": 0, "maximum": 10, "description": "Повторы при отказе подключения. По умолчанию 3." },
                    "retry_on": { "$ref": "#/$defs/retryOn" },
                    "redispatch": { "$ref": "#/$defs/redispatch" },
                    "persist": { "type": "boolean", "default": false, "description": "option persist: слать на сервер cookie, даже если он недоступен." },
                    "use_server": { "type": "array", "items": { "type": "string" }, "description": "Строки «имя [if|unless условие]»." },
                    "force_persist": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " } },
                    "ignore_persist": { "type": "array", "items": { "type": "string", "pattern": "^(if|unless) " } },
                    "allbackups": { "type": "boolean", "default": false },
                    "prefer_last_server": { "type": "boolean", "default": false },
                    "fullconn": { "type": "integer", "minimum": 1, "maximum": 10000000 },
                    "pool_max_conn": { "type": "integer", "minimum": -1 },
                    "pool_purge_delay": { "$ref": "#/$defs/duration" },
                    "headers": { "$ref": "#/$defs/headerRules", "description": "Только для проксирования." },
                    "response_headers": { "$ref": "#/$defs/headerRules", "description": "Заголовки ответа клиенту." },
                    "http_request": { "type": "array", "items": { "type": "string" } },
                    "http_response": { "type": "array", "items": { "type": "string" } },
                    "http_after_response": { "type": "array", "items": { "type": "string" }, "description": "Правила http-after-response маршрута." }
                }
            },
            "captureSpec": object(json!({
                "header": { "type": "string", "pattern": "^[A-Za-z0-9_-]+$", "description": "Заголовок; без него слот объявлен (declare capture) и заполняется правилом capture ... id." },
                "len": { "type": "integer", "minimum": 1, "maximum": 4096 }
            }), &["len"]),
            "backends": {
                "description": "Один адрес, один блок или непустой список.",
                "anyOf": [
                    { "$ref": "#/$defs/backendItem" },
                    { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/backendItem" } }
                ]
            },
            "retryOn": {
                "description": "Какие отказы повторять (retry-on): слова через пробел или список.",
                "anyOf": [
                    { "type": "string" },
                    { "type": "array", "items": { "anyOf": [
                        { "enum": ["none", "conn-failure", "empty-response", "junk-response", "response-timeout", "0rtt-rejected", "all-retryable-errors"] },
                        { "enum": [401, 403, 404, 408, 425, 429, 500, 501, 502, 503, 504] },
                        { "type": "string", "enum": ["401", "403", "404", "408", "425", "429", "500", "501", "502", "503", "504"] }
                    ] } }
                ]
            },
            "redispatch": {
                "description": "option redispatch: true, false или целое (интервал). По умолчанию false.",
                "anyOf": [ { "type": "boolean" }, { "type": "integer" } ]
            },
            "cookie": object(json!({
                "name": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Имя cookie." },
                "mode": { "enum": ["insert", "rewrite", "prefix"], "default": "insert", "description": "insert: UniProxy ставит cookie; rewrite: значение cookie сервера заменяется id; prefix: id ставится перед значением cookie сервера." },
                "preserve": { "type": "boolean", "default": false, "description": "Только insert: cookie, которую ставит сам сервер, не трогается." },
                "indirect": { "type": "boolean", "default": false, "description": "Убрать cookie из запроса к серверу." },
                "nocache": { "type": "boolean", "default": false, "description": "Cache-Control: private к ответу с Set-Cookie." },
                "httponly": { "type": "boolean", "default": false },
                "secure": { "type": "boolean", "default": false },
                "domain": { "type": "string", "maxLength": 253, "description": "Атрибут Domain." },
                "maxidle": { "$ref": "#/$defs/duration", "description": "Просрочка после простоя." },
                "maxlife": { "$ref": "#/$defs/duration", "description": "Просрочка с первого визита." },
                "dynamic": { "type": "boolean", "default": false },
                "dynamic_cookie_key": { "type": "string", "description": "Ключ для id серверов; нужен при dynamic: true." }
            }), &["name"]),
            "backendTls": object(json!({
                "verify": { "type": "boolean", "default": true, "description": "false — только для тестовых стендов." },
                "ca": { "type": "string", "minLength": 1, "description": "PEM с доверенными CA (частная PKI)." },
                "sni": { "type": "string", "minLength": 1, "description": "Имя для SNI и проверки сертификата." }
            }), &[]),
            "backendItem": {
                "anyOf": [
                    { "$ref": "#/$defs/address" },
                    object(json!({
                        "addr": { "$ref": "#/$defs/address" },
                        "weight": { "type": "integer", "minimum": 1, "maximum": 256, "default": 1 },
                        "backup": { "type": "boolean", "default": false },
                        "max_connections": { "type": "integer", "minimum": 1, "maximum": 10000000 },
                        "tls": { "type": "boolean", "default": false, "description": "TLS к бэкенду; то же, что https:// в адресе." },
                        "slowstart": { "$ref": "#/$defs/duration", "description": "После возврата в строй вес растёт от нуля до полного за это время." },
                        "cookie": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Значение persistence-cookie этого сервера." },
                        "name": { "type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$", "description": "Имя для use_server." },
                        "minconn": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Нижний предел лимита при fullconn." }
                    }), &["addr"])
                ]
            },
            "redirect": object(json!({
                "to": { "type": "string", "pattern": "^https?://[^\\s]+$" },
                "code": { "enum": [301, 302, 303, 307, 308], "default": 302 }
            }), &["to"]),
            "health": {
                "description": "off или блок. По умолчанию включено: every 5s, timeout 2s, rise 2, fall 3.",
                "anyOf": [
                    { "enum": ["off"] },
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
                            "observe": { "enum": ["layer4", "layer7"], "description": "Пассивная проверка по трафику (observe)." },
                            "error_limit": { "type": "integer", "minimum": 1, "description": "Ошибок подряд до действия on_error. По умолчанию 10." },
                            "on_error": { "enum": ["fastinter", "fail-check", "sudden-death", "mark-down"], "description": "Действие при пороге ошибок. По умолчанию fail-check." },
                            "type": { "enum": ["tcp", "http", "redis", "smtp"], "description": "Вид проверки. По умолчанию http." },
                            "expect": { "type": "array", "items": { "type": "object", "minProperties": 1, "maxProperties": 1 }, "description": "Правила: status, rstatus, string, rstring, header; ключ с \"!\" инвертирует." },
                            "disable_on_404": { "type": "boolean", "description": "404 переводит сервер в drain, а не в DOWN." },
                            "method": { "type": "string", "pattern": "^[A-Z]+$", "description": "HTTP-метод проверки. По умолчанию GET." },
                            "host": { "type": "string", "description": "Заголовок Host проверки." },
                            "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Дополнительные заголовки запроса проверки." },
                            "tcp": { "type": "array", "minItems": 1, "items": { "type": "object", "minProperties": 1, "maxProperties": 1 }, "description": "Шаги tcp-check: send, send_binary, expect." }
                        }
                    }
                ]
            },
            "httpTimeouts": object(json!({
                "connect": { "$ref": "#/$defs/duration", "description": "По умолчанию 5s." },
                "request": { "$ref": "#/$defs/duration", "description": "По умолчанию 30s." },
                "idle": { "$ref": "#/$defs/duration", "description": "По умолчанию 60s." },
                "queue": { "$ref": "#/$defs/duration", "description": "Ожидание в очереди, когда все бэкенды заняты. По умолчанию 5s." },
                "tarpit": { "$ref": "#/$defs/duration", "description": "Сколько держится соединение, которое tarpit задержал. По умолчанию 5s." }
            }), &[]),
            "headerRules": object(json!({
                "set": { "type": "object", "additionalProperties": { "type": "string" } },
                "remove": { "type": "array", "items": { "type": "string" } }
            }), &[]),
            "tcpListener": object(json!({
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
                "acls": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Именованные ACL для tcp_request." },
                "tcp_request": { "type": "array", "items": { "type": "string" }, "description": "Правила tcp-request: connection ..., session ..., content ..., inspect-delay 5s." },
                "accept_proxy": { "type": "boolean", "description": "Читать заголовок PROXY protocol от клиента. По умолчанию false." },
                "send_proxy": { "enum": ["off", "v1", "v2"], "description": "Отправлять бэкенду заголовок PROXY protocol. По умолчанию off." },
                "max_connections": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Максимум одновременных соединений. По умолчанию 100000." },
                "retries": { "type": "integer", "minimum": 0, "maximum": 10, "description": "Повторы подключения к другим бэкендам при ошибке. По умолчанию 3." }
            }), &["listen", "to"])
        }
    })
}
