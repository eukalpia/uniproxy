//! JSON Schema (draft 2020-12) для редакторов. Описывает YAML-формат v1.
//!
//! Схема подсказывает редактору структуру и форматы значений. Полную проверку
//! (шаблоны хостов, конфликты портов, дубликаты) делает `from_yaml`.

use serde_json::{Value, json};

const DURATION: &str = "^[1-9][0-9]*(ms|s|m|h)$";
const SIZE: &str = "^[1-9][0-9]*(b|k|m|g)$";
const RATE: &str = "^[1-9][0-9]*/(s|m|h) per (ip|header:[a-z0-9_.-]+)$";
const BALANCE: &str = "^(round-robin|least-conn|random|source|uri|first|header:[a-z0-9_.-]+)$";
const TCP_BALANCE: &str = "^(round-robin|least-conn|random|source|first)$";

fn address(desc: &str) -> Value {
    json!({ "type": "string", "minLength": 1, "description": desc })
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
                "http": { "$ref": "#/$defs/listenAddress" },
                "https": { "$ref": "#/$defs/listenAddress" },
                "admin": { "$ref": "#/$defs/listenAddress" }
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
                    "http_response": { "type": "array", "items": { "type": "string" }, "description": "Правила http-response (синтаксис HAProxy)." }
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
                    "headers": { "$ref": "#/$defs/headerRules", "description": "Только для проксирования." },
                    "response_headers": { "$ref": "#/$defs/headerRules", "description": "Заголовки ответа клиенту." },
                    "http_request": { "type": "array", "items": { "type": "string" } },
                    "http_response": { "type": "array", "items": { "type": "string" } }
                }
            },
            "backends": {
                "description": "Один адрес, один блок или непустой список.",
                "anyOf": [
                    { "$ref": "#/$defs/backendItem" },
                    { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/backendItem" } }
                ]
            },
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
                        "slowstart": { "$ref": "#/$defs/duration", "description": "После возврата в строй вес растёт от нуля до полного за это время." }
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
                            "fall": { "type": "integer", "minimum": 1 }
                        }
                    }
                ]
            },
            "httpTimeouts": object(json!({
                "connect": { "$ref": "#/$defs/duration", "description": "По умолчанию 5s." },
                "request": { "$ref": "#/$defs/duration", "description": "По умолчанию 30s." },
                "idle": { "$ref": "#/$defs/duration", "description": "По умолчанию 60s." },
                "queue": { "$ref": "#/$defs/duration", "description": "Ожидание в очереди, когда все бэкенды заняты. По умолчанию 5s." }
            }), &[]),
            "headerRules": object(json!({
                "set": { "type": "object", "additionalProperties": { "type": "string" } },
                "remove": { "type": "array", "items": { "type": "string" } }
            }), &[]),
            "tcpListener": object(json!({
                "listen": { "$ref": "#/$defs/address" },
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
                                "fall": { "type": "integer", "minimum": 1 }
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
